package kv

import (
	"context"
	"maps"
	"sort"
	"strings"

	"github.com/fastabc/fastiam/domain/authz"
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
	_, cursor, err := s.readRevision(ctx)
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

// syncMirror returns a frozen consistent *memstate.State and a snapshot of owned KV versions.
// While the Watch stream stays healthy, syncMirror drains buffered Watch events in O(1)
// without calling backend.List. If the Watch stream closes (compaction/overflow), it
// performs a single List resync and re-establishes Watch.
func (s *Store) syncMirror(ctx context.Context) (*memstate.State, map[string]int64, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if s.initErr != nil {
		return nil, nil, s.initErr
	}

	s.mirrorMu.Lock()
	defer s.mirrorMu.Unlock()

	if s.mirrorSynced && s.mirrorWatch != nil {
		if err := s.drainWatchLocked(); err != nil {
			s.resetMirrorLocked()
			return nil, nil, err
		}
		if s.mirrorSynced {
			return s.mirror, maps.Clone(s.mirrorVersions), nil
		}
	}

	return s.fullResyncLocked(ctx)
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
			if working == nil {
				working = s.mirror.CloneShallow()
			}
			deleted := ev.Kind == EventDelete
			if err := applyKVRecord(working, rel, ev.Entry.Value, deleted); err != nil {
				return err
			}
			if deleted {
				delete(s.mirrorVersions, ev.Entry.Key)
			} else {
				s.mirrorVersions[ev.Entry.Key] = ev.Entry.Version
			}
		default:
			if working != nil {
				working.Freeze()
				s.mirror = working
			}
			return nil
		}
	}
}

func (s *Store) fullResyncLocked(ctx context.Context) (*memstate.State, map[string]int64, error) {
	s.resetMirrorLocked()
	entries, err := s.backend.List(ctx, s.prefix)
	if err != nil {
		return nil, nil, err
	}

	next := memstate.New()
	hasExplicitScopes := false
	for _, e := range entries {
		rel := strings.TrimPrefix(e.Key, s.prefix)
		if isOwnedRelKey(rel) && strings.HasPrefix(rel, "scopes/") {
			hasExplicitScopes = true
			break
		}
	}
	if hasExplicitScopes {
		next.Scopes = make(map[string]authz.ScopeNode)
		next.ScopeDeletedEpoch = make(map[string]int64)
	}

	versions := make(map[string]int64, len(entries))
	var maxVer int64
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
		if err := applyKVRecord(next, rel, e.Value, false); err != nil {
			return nil, nil, err
		}
	}
	next.Freeze()

	if !s.closed {
		wctx, cancel := context.WithCancel(context.Background())
		ch, err := s.backend.Watch(wctx, s.prefix, maxVer)
		if err != nil {
			cancel()
			return nil, nil, err
		}
		s.mirror = next
		s.mirrorVersions = versions
		s.mirrorWatch = ch
		s.mirrorCancel = cancel
		s.mirrorSynced = true
		// Drain any concurrent events committed between List and Watch.
		if err := s.drainWatchLocked(); err != nil {
			s.resetMirrorLocked()
			return nil, nil, err
		}
		return s.mirror, maps.Clone(s.mirrorVersions), nil
	}
	return next, versions, nil
}
