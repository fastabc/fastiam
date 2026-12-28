package kv

import (
	"context"
	"maps"
	"sort"
	"strings"

	"github.com/fastabc/fastiam/store/internal/memstate"
)

// Close cancels the mirror Watch stream cleanly.
func (s *Store) Close() error {
	s.mirrorMu.Lock()
	s.closed = true
	cancel := s.mirrorCancel
	s.mirrorCancel = nil
	s.mirrorWatch = nil
	s.mirrorSynced = false
	s.mirrorMu.Unlock()
	if cancel != nil {
		cancel()
	}
	return nil
}

// WatchRevisions emits the latest stored revision if newer than afterRevision,
// then streams subsequent bumps. Resume after closure with the last revision
// received. Backend versions are separate watch cursors.
func (s *Store) WatchRevisions(ctx context.Context, afterRevision int64) (<-chan int64, error) {
	if s.initErr != nil {
		return nil, s.initErr
	}
	var cursor int64
	var err error
	if b, ok := s.backend.(*ObjectStoreBackend); ok {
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

func (v *committedView) copy() *committedView {
	return &committedView{state: v.state, versions: maps.Clone(v.versions), epoch: v.epoch}
}

// syncMirror returns a frozen consistent *memstate.State and a snapshot of owned KV versions.
// While the Watch stream stays healthy, syncMirror drains buffered Watch events in O(1)
// without calling backend.List. If the Watch stream closes (compaction/overflow), it
// performs a single List resync and re-establishes Watch.
func (s *Store) syncMirror(ctx context.Context) (*committedView, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.initErr != nil {
		return nil, s.initErr
	}

	s.mirrorMu.Lock()
	defer s.mirrorMu.Unlock()

	if s.mirrorSynced && s.mirrorWatch != nil {
		if err := s.drainCommittedWatchLocked(); err != nil {
			s.resetMirrorLocked()
			return nil, err
		}
		if s.mirrorSynced {
			return s.mirror.copy(), nil
		}
	}

	return s.fullResyncLocked(ctx)
}

// consistentState is used where Store promises a single committed transaction view.
// Remote Watch events describe individual keys, not atomic batches, so draining a
// temporarily empty channel cannot establish either completeness or freshness.
func (s *Store) consistentState(ctx context.Context) (*committedView, error) {
	if _, ok := s.backend.(*MemoryBackend); ok {
		return s.syncMirror(ctx)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.initErr != nil {
		return nil, s.initErr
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

// MemoryBackend publishes the complete batch synchronously while holding its write
// lock. Acquire the matching read lock before draining so we cannot stop mid-batch.
func (s *Store) drainCommittedWatchLocked() error {
	if b, ok := s.backend.(*MemoryBackend); ok {
		b.mu.RLock()
		defer b.mu.RUnlock()
	}
	return s.drainWatchLocked()
}

func (s *Store) resetMirrorLocked() {
	if s.mirrorCancel != nil {
		s.mirrorCancel()
		s.mirrorCancel = nil
	}
	s.mirrorWatch = nil
	s.mirrorSynced = false
}

func (s *Store) drainWatchLocked() error {
	var working *memstate.State
	for {
		select {
		case ev, ok := <-s.mirrorWatch:
			if !ok {
				s.resetMirrorLocked()
				return nil
			}
			if !strings.HasPrefix(ev.Entry.Key, s.prefix) {
				continue
			}
			rel := strings.TrimPrefix(ev.Entry.Key, s.prefix)
			if !isOwnedRelKey(rel) {
				continue
			}
			if rel == transactionEpochSuffix {
				if ev.Kind == EventDelete {
					return errTransactionEpoch
				}
				epoch, err := parseTransactionEpoch(ev.Entry)
				if err != nil || epoch.value <= s.mirror.epoch.value {
					return errTransactionEpoch
				}
				s.mirror.epoch = epoch
				s.mirror.versions[ev.Entry.Key] = ev.Entry.Version
				continue
			}
			if working == nil {
				working = s.mirror.state.CloneShallow()
			}
			deleted := ev.Kind == EventDelete
			if err := applyKVRecord(working, rel, ev.Entry.Value, deleted); err != nil {
				return err
			}
			if deleted {
				delete(s.mirror.versions, ev.Entry.Key)
			} else {
				s.mirror.versions[ev.Entry.Key] = ev.Entry.Version
			}
		default:
			if working != nil {
				working.Freeze()
				s.mirror.state = working
			}
			return nil
		}
	}
}

func (s *Store) fullResyncLocked(ctx context.Context) (*committedView, error) {
	s.resetMirrorLocked()
	entries, err := s.backend.List(ctx, s.prefix)
	if err != nil {
		return nil, err
	}

	next, maxVer, err := s.decodeSnapshot(entries)
	if err != nil {
		return nil, err
	}

	if !s.closed {
		wctx, cancel := context.WithCancel(context.Background())
		ch, err := s.backend.Watch(wctx, s.prefix, maxVer)
		if err != nil {
			cancel()
			return nil, err
		}
		s.mirror = next.copy()
		s.mirrorWatch = ch
		s.mirrorCancel = cancel
		s.mirrorSynced = true
		// Drain any concurrent events committed between List and Watch.
		if err := s.drainCommittedWatchLocked(); err != nil {
			s.resetMirrorLocked()
			return nil, err
		}
		if s.mirrorSynced {
			return s.mirror.copy(), nil
		}
		// Compaction/overflow between List and Watch invalidates the mirror,
		// not the atomic view returned by List inside this call.
	}
	return next, nil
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
