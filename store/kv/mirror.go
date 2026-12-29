package kv

import (
	"context"
	"sort"
	"strings"

	"github.com/fastabc/fastiam/store/internal/memstate"
)

// Close implements store.Store. Watch streams opened via WatchRevisions are
// owned by the caller's context; the borrowed backend lifecycle belongs to the host.
func (s *Store) Close() error {
	return nil
}

// WatchRevisions emits the latest stored revision if newer than afterRevision,
// then streams subsequent bumps. Resume after closure with the last revision
// received. Backend versions are separate watch cursors.
func (s *Store) WatchRevisions(ctx context.Context, afterRevision int64) (<-chan int64, error) {
	var cursor int64
	var err error
	if b, ok := s.backend.(interface {
		watchCursor(context.Context, string) (int64, error)
	}); ok {
		// A quiet policy key may predate compaction. Subscribe from the
		// store high-water mark and reread the key below to bridge the gap.
		cursor, err = b.watchCursor(ctx, s.revKey())
	} else {
		_, cursor, err = s.readRevision(ctx)
	}
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	rawCh, err := s.backend.Watch(ctx, s.revKey(), cursor)
	if err != nil {
		cancel()
		return nil, err
	}
	// A bump can leave the backend's bounded history between Get and Watch.
	// Read again after subscribing and deduplicate queued events below.
	current, _, err := s.readRevision(ctx)
	if err != nil {
		cancel()
		return nil, err
	}
	out := make(chan int64, 16)
	if current > afterRevision && current > 0 {
		out <- current
		afterRevision = current
	}
	go func() {
		defer close(out)
		defer cancel()
		for ev := range rawCh {
			if ev.Kind != EventPut || ev.Entry.Key != s.revKey() {
				continue
			}
			rev, err := decodeRevision(ev.Entry.Value)
			if err != nil {
				return
			}
			if rev <= afterRevision {
				continue
			}
			select {
			case out <- rev:
				afterRevision = rev
			case <-ctx.Done():
				return
			}
		}
	}()
	return out, nil
}

// committedView binds the frozen data and owned key versions to the namespace
// epoch from the very same authoritative List or complete memory Watch batch.
type committedView struct {
	state    *memstate.State
	versions map[string]int64
	epoch    transactionEpoch
}

type versionLister interface {
	listVersions(ctx context.Context, prefix string) (map[string]int64, error)
}

func versionsMatch(prefix string, cached map[string]int64, current map[string]int64) bool {
	count := 0
	for k, ver := range current {
		if !isOwnedRelKey(strings.TrimPrefix(k, prefix)) {
			continue
		}
		count++
		if cached[k] != ver {
			return false
		}
	}
	return count == len(cached)
}

// consistentState returns an immutable snapshot reflecting the latest committed
// backend state. Backends implementing versionLister (MemoryBackend and
// ObjectStoreBackend with KeysOnly:true) verify key versions without copying or
// decrypting unchanged object payloads.
func (s *Store) consistentState(ctx context.Context) (*committedView, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if vl, ok := s.backend.(versionLister); ok {
		s.viewMu.Lock()
		cached := s.view
		s.viewMu.Unlock()
		if cached != nil {
			vers, err := vl.listVersions(ctx, s.prefix)
			if err != nil {
				return nil, err
			}
			if versionsMatch(s.prefix, cached.versions, vers) {
				return cached, nil
			}
		}
	}
	entries, err := s.backend.List(ctx, s.prefix)
	if err != nil {
		return nil, err
	}
	s.viewMu.Lock()
	defer s.viewMu.Unlock()
	// The complete, consistent List (including missing keys) is authoritative;
	// a matching set of key versions lets us reuse its immutable decoded data.
	if s.view != nil {
		same := true
		count := 0
		for _, entry := range entries {
			if !isOwnedRelKey(strings.TrimPrefix(entry.Key, s.prefix)) {
				continue
			}
			count++
			if entry.Version != s.view.versions[entry.Key] {
				same = false
				break
			}
		}
		if same && count == len(s.view.versions) {
			return s.view, nil
		}
	}
	next, _, err := s.decodeSnapshot(entries)
	if err == nil {
		s.view = next
	}
	return next, err
}

func (s *Store) decodeSnapshot(entries []Entry) (*committedView, int64, error) {
	next := memstate.New()
	// The platform root is an immutable invariant of memstate, not optional
	// tenant data. An explicit persisted root (if present) replaces the
	// initial default via applySnapshotRecord below. Child scope records
	// alone must never erase that required parent.

	versions := make(map[string]int64, len(entries))
	var maxVer int64
	var epoch transactionEpoch
	sort.Slice(entries, func(i, j int) bool { return entries[i].Key < entries[j].Key })
	for _, e := range entries {
		if e.Version > maxVer {
			maxVer = e.Version
		}
		rel := strings.TrimPrefix(e.Key, s.prefix)
		if !isOwnedRelKey(rel) {
			continue
		}
		versions[e.Key] = e.Version
		if rel == transactionEpochSuffix {
			var err error
			epoch, err = parseTransactionEpoch(e)
			if err != nil {
				return nil, 0, err
			}
			continue
		}
		if err := applySnapshotRecord(next, rel, e.Value); err != nil {
			return nil, 0, err
		}
	}
	next.Freeze()
	return &committedView{state: next, versions: versions, epoch: epoch}, maxVer, nil
}
