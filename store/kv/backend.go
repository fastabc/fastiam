// Package kv defines a minimal versioned key-value + Watch SPI and a Store
// adapter so distributed KV backends can power fastiam without reverse dependencies.
package kv

import (
	"context"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/fastabc/fastiam/domain"
)

const maxMemoryHistory = 1024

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

// Backend provides versioned key-value storage, key-set CAS commits, and Watch notifications for kv.Store.
type Backend interface {
	Get(ctx context.Context, key string) (Entry, error)
	// List returns a consistent snapshot of keys under prefix.
	List(ctx context.Context, prefix string) ([]Entry, error)
	// CommitCAS atomically verifies ONLY the keys present in expected (version 0
	// asserts absence) and applies changes (full key -> value; nil deletes).
	// Unrelated keys and nested namespaces outside expected must never cause spurious conflicts.
	// Every key in expected and changes must start with prefix.
	// A failed precondition or capacity rejection publishes no changes. I/O
	// or durability errors can have an unknown outcome: reconcile against
	// an authoritative read before retrying. Never expose a partial batch.
	CommitCAS(ctx context.Context, prefix string, expected map[string]int64, changes map[string][]byte) error
	// Watch streams mutations matching prefix strictly after afterVersion.
	// It closes the stream if afterVersion fell behind compacted history or the
	// subscriber cannot keep up; callers then resync via List and resubscribe.
	Watch(ctx context.Context, prefix string, afterVersion int64) (<-chan WatchEvent, error)
	// Close releases backend resources and closes any open Watch streams.
	Close() error
}

// MemoryBackend is a concurrency-safe reference Backend with real Watch fan-out.
type MemoryBackend struct {
	mu      sync.RWMutex
	closed  bool
	version int64
	data    map[string]Entry
	subs    map[*watchSub]struct{}
	history []WatchEvent
}

type watchSub struct {
	prefix       string
	afterVersion int64
	ch           chan WatchEvent
	stop         func() bool
}

var _ Backend = (*MemoryBackend)(nil)

// NewMemoryBackend creates an empty in-memory KV backend.
func NewMemoryBackend() *MemoryBackend {
	return &MemoryBackend{
		data: make(map[string]Entry),
		subs: make(map[*watchSub]struct{}),
	}
}

func (b *MemoryBackend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	b.closed = true
	for sub := range b.subs {
		b.removeSubLocked(sub)
	}
	return nil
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

func (b *MemoryBackend) listVersions(ctx context.Context, prefix string) (map[string]int64, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make(map[string]int64, len(b.data))
	for k, e := range b.data {
		if strings.HasPrefix(k, prefix) {
			out[k] = e.Version
		}
	}
	return out, nil
}

func (b *MemoryBackend) putLocked(key string, value []byte) {
	b.version++
	entry := Entry{Key: key, Value: slices.Clone(value), Version: b.version}
	b.data[key] = entry
	ev := WatchEvent{Kind: EventPut, Entry: entry}
	b.appendHistoryAndBroadcastLocked(ev)
}

func (b *MemoryBackend) deleteLocked(key string) {
	delete(b.data, key)
	b.version++
	ev := WatchEvent{Kind: EventDelete, Entry: Entry{Key: key, Version: b.version}}
	b.appendHistoryAndBroadcastLocked(ev)
}

func (b *MemoryBackend) CommitCAS(ctx context.Context, prefix string, expected map[string]int64, changes map[string][]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if b.closed {
		return domain.ErrConflict
	}
	for key, wantVer := range expected {
		if !strings.HasPrefix(key, prefix) {
			return domain.ErrInvalid
		}
		if b.data[key].Version != wantVer {
			return domain.ErrConflict
		}
	}
	for key := range changes {
		if !strings.HasPrefix(key, prefix) {
			return domain.ErrInvalid
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Deterministic application order keeps Watch history reproducible.
	keys := make([]string, 0, len(changes))
	for k := range changes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, key := range keys {
		value := changes[key]
		if value != nil {
			b.putLocked(key, value)
		} else if _, ok := b.data[key]; ok {
			b.deleteLocked(key)
		}
	}
	return nil
}

// The history buffer is shared by every prefix, including quiet policy keys.
func (b *MemoryBackend) watchCursor(ctx context.Context, _ string) (int64, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.version, ctx.Err()
}

func (b *MemoryBackend) Watch(ctx context.Context, prefix string, afterVersion int64) (<-chan WatchEvent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b.mu.Lock()
	if err := ctx.Err(); err != nil {
		b.mu.Unlock()
		return nil, err
	}
	if b.closed {
		b.mu.Unlock()
		ch := make(chan WatchEvent)
		close(ch)
		return ch, nil
	}
	// If history was compacted past afterVersion, close immediately so the caller
	// knows to resync via List rather than silently skipping compacted mutations.
	if len(b.history) > 0 && afterVersion < b.history[0].Entry.Version-1 {
		b.mu.Unlock()
		ch := make(chan WatchEvent)
		close(ch)
		return ch, nil
	}
	sub := &watchSub{prefix: prefix, afterVersion: afterVersion, ch: make(chan WatchEvent, max(64, len(b.history)))}
	for _, ev := range b.history {
		if ev.Entry.Version > afterVersion && strings.HasPrefix(ev.Entry.Key, prefix) {
			cp := ev
			cp.Entry.Value = slices.Clone(ev.Entry.Value)
			sub.ch <- cp
		}
	}
	b.subs[sub] = struct{}{}
	sub.stop = context.AfterFunc(ctx, func() {
		b.mu.Lock()
		b.removeSubLocked(sub)
		b.mu.Unlock()
	})
	b.mu.Unlock()
	return sub.ch, nil
}

func (b *MemoryBackend) removeSubLocked(sub *watchSub) {
	if _, ok := b.subs[sub]; !ok {
		return
	}
	delete(b.subs, sub)
	sub.stop()
	close(sub.ch)
}

func (b *MemoryBackend) appendHistoryAndBroadcastLocked(ev WatchEvent) {
	b.history = append(b.history, ev)
	if len(b.history) > maxMemoryHistory {
		drop := len(b.history) - maxMemoryHistory
		copy(b.history, b.history[drop:])
		clear(b.history[maxMemoryHistory:])
		b.history = b.history[:maxMemoryHistory]
	}
	for sub := range b.subs {
		if ev.Entry.Version <= sub.afterVersion || !strings.HasPrefix(ev.Entry.Key, sub.prefix) {
			continue
		}
		cp := ev
		cp.Entry.Value = slices.Clone(ev.Entry.Value)
		select {
		case sub.ch <- cp:
		default:
			b.removeSubLocked(sub)
		}
	}
}
