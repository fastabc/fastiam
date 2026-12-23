// Package kv defines a minimal versioned key-value + Watch SPI and a Store
// adapter so distributed KV backends can power fastiam without reverse dependencies.
package kv

import (
	"context"
	"encoding/binary"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/fastabc/fastiam/domain"
)

// Entry represents a versioned KV record with monotonic CAS version (0 means absent).
type Entry struct {
	Key     string
	Value   []byte
	Version int64
}

// EventKind identifies a Watch notification mutation.
type EventKind string

const (
	EventPut    EventKind = "put"
	EventDelete EventKind = "delete"
)

// WatchEvent carries a single KV mutation observed after a revision.
type WatchEvent struct {
	Kind  EventKind
	Entry Entry
}

// Backend provides versioned storage and change notifications for kv.Store.
type Backend interface {
	Get(ctx context.Context, key string) (Entry, error)
	// List returns a consistent snapshot of the complete prefix.
	List(ctx context.Context, prefix string) ([]Entry, error)
	// CommitCAS atomically checks the entire prefix against the full keys and
	// versions returned by List, including additions and removals, then applies
	// changes (full key to value, nil deletes). A mismatch returns domain.ErrConflict.
	// On any error, no change or watch event may be published.
	CommitCAS(ctx context.Context, prefix string, expected map[string]int64, changes map[string][]byte) error
	PutCAS(ctx context.Context, key string, value []byte, expectedVersion int64) (newVersion int64, err error)
	DeleteCAS(ctx context.Context, key string, expectedVersion int64) error
	// Watch closes the stream if it cannot keep up. Resubscribe after a fresh
	// read to catch up instead of assuming every historical event is available.
	Watch(ctx context.Context, prefix string, afterVersion int64) (<-chan WatchEvent, error)
	NextRevision(ctx context.Context, counterKey string) (int64, error)
}

// MemoryBackend is a concurrency-safe reference Backend with real Watch fan-out.
type MemoryBackend struct {
	mu      sync.RWMutex
	version int64
	data    map[string]Entry
	subs    map[*watchSub]struct{}
	history []WatchEvent
}

type watchSub struct {
	prefix string
	ch     chan WatchEvent
}

// NewMemoryBackend creates an empty in-memory KV backend.
func NewMemoryBackend() *MemoryBackend {
	return &MemoryBackend{
		data: make(map[string]Entry),
		subs: make(map[*watchSub]struct{}),
	}
}

func (b *MemoryBackend) Get(ctx context.Context, key string) (Entry, error) {
	if err := ctx.Err(); err != nil {
		return Entry{}, err
	}
	b.mu.RLock()
	e, ok := b.data[key]
	b.mu.RUnlock()
	if !ok {
		return Entry{Key: key, Version: 0}, domain.ErrNotFound
	}
	e.Value = slices.Clone(e.Value)
	return e, nil
}

func (b *MemoryBackend) List(ctx context.Context, prefix string) ([]Entry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b.mu.RLock()
	var out []Entry
	for k, e := range b.data {
		if strings.HasPrefix(k, prefix) {
			cp := e
			cp.Value = slices.Clone(e.Value)
			out = append(out, cp)
		}
	}
	b.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

func (b *MemoryBackend) PutCAS(ctx context.Context, key string, value []byte, expectedVersion int64) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.data[key].Version != expectedVersion {
		return 0, domain.ErrConflict
	}
	b.putLocked(key, value)
	return b.version, nil
}

func (b *MemoryBackend) putLocked(key string, value []byte) {
	b.version++
	entry := Entry{Key: key, Value: slices.Clone(value), Version: b.version}
	b.data[key] = entry
	ev := WatchEvent{Kind: EventPut, Entry: entry}
	b.appendHistoryAndBroadcastLocked(ev)
}

func (b *MemoryBackend) DeleteCAS(ctx context.Context, key string, expectedVersion int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	cur, ok := b.data[key]
	if !ok {
		if expectedVersion == 0 {
			return nil
		}
		return domain.ErrNotFound
	}
	if cur.Version != expectedVersion {
		return domain.ErrConflict
	}
	b.deleteLocked(key)
	return nil
}

func (b *MemoryBackend) deleteLocked(key string) {
	delete(b.data, key)
	b.version++
	ev := WatchEvent{Kind: EventDelete, Entry: Entry{Key: key, Version: b.version}}
	b.appendHistoryAndBroadcastLocked(ev)
}

func (b *MemoryBackend) CommitCAS(ctx context.Context, prefix string, expected map[string]int64, changes map[string][]byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	count := 0
	for key, entry := range b.data {
		if strings.HasPrefix(key, prefix) {
			if expected[key] != entry.Version {
				return domain.ErrConflict
			}
			count++
		}
	}
	if count != len(expected) {
		return domain.ErrConflict
	}
	for key := range changes {
		if !strings.HasPrefix(key, prefix) {
			return domain.ErrInvalid
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for key, value := range changes {
		if value != nil {
			b.putLocked(key, value)
		} else if _, ok := b.data[key]; ok {
			b.deleteLocked(key)
		}
	}
	return nil
}

func (b *MemoryBackend) NextRevision(ctx context.Context, counterKey string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	b.mu.Lock()
	var n int64 = 1
	if cur, ok := b.data[counterKey]; ok && len(cur.Value) == 8 {
		n = int64(binary.BigEndian.Uint64(cur.Value)) + 1
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(n))
	b.putLocked(counterKey, buf[:])
	b.mu.Unlock()
	return n, nil
}

func (b *MemoryBackend) Watch(ctx context.Context, prefix string, afterVersion int64) (<-chan WatchEvent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b.mu.Lock()
	sub := &watchSub{prefix: prefix, ch: make(chan WatchEvent, max(64, len(b.history)))}
	for _, ev := range b.history {
		if ev.Entry.Version > afterVersion && strings.HasPrefix(ev.Entry.Key, prefix) {
			cp := ev
			cp.Entry.Value = slices.Clone(ev.Entry.Value)
			sub.ch <- cp
		}
	}
	b.subs[sub] = struct{}{}
	b.mu.Unlock()

	go func() {
		<-ctx.Done()
		b.mu.Lock()
		if _, ok := b.subs[sub]; ok {
			delete(b.subs, sub)
			close(sub.ch)
		}
		b.mu.Unlock()
	}()
	return sub.ch, nil
}

func (b *MemoryBackend) appendHistoryAndBroadcastLocked(ev WatchEvent) {
	b.history = append(b.history, ev)
	if len(b.history) > 1024 {
		b.history = b.history[len(b.history)-1024:]
	}
	for sub := range b.subs {
		if !strings.HasPrefix(ev.Entry.Key, sub.prefix) {
			continue
		}
		cp := ev
		cp.Entry.Value = slices.Clone(ev.Entry.Value)
		select {
		case sub.ch <- cp:
		default:
			delete(b.subs, sub)
			close(sub.ch)
		}
	}
}
