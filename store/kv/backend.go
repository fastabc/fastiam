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

// Backend is the minimal zero-dependency KV + Watch SPI required by kv.Store.
type Backend interface {
	Get(ctx context.Context, key string) (Entry, error)
	List(ctx context.Context, prefix string) ([]Entry, error)
	PutCAS(ctx context.Context, key string, value []byte, expectedVersion int64) (newVersion int64, err error)
	DeleteCAS(ctx context.Context, key string, expectedVersion int64) error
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
	cur, ok := b.data[key]
	curVer := int64(0)
	if ok {
		curVer = cur.Version
	}
	if curVer != expectedVersion {
		b.mu.Unlock()
		return 0, domain.ErrConflict
	}
	b.version++
	entry := Entry{Key: key, Value: slices.Clone(value), Version: b.version}
	b.data[key] = entry
	ev := WatchEvent{Kind: EventPut, Entry: entry}
	b.appendHistoryAndBroadcastLocked(ev)
	ver := b.version
	b.mu.Unlock()
	return ver, nil
}

func (b *MemoryBackend) DeleteCAS(ctx context.Context, key string, expectedVersion int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b.mu.Lock()
	cur, ok := b.data[key]
	if !ok {
		b.mu.Unlock()
		if expectedVersion == 0 {
			return nil
		}
		return domain.ErrNotFound
	}
	if cur.Version != expectedVersion {
		b.mu.Unlock()
		return domain.ErrConflict
	}
	delete(b.data, key)
	b.version++
	ev := WatchEvent{Kind: EventDelete, Entry: Entry{Key: key, Version: b.version}}
	b.appendHistoryAndBroadcastLocked(ev)
	b.mu.Unlock()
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
	b.version++
	entry := Entry{Key: counterKey, Value: buf[:], Version: b.version}
	b.data[counterKey] = entry
	b.appendHistoryAndBroadcastLocked(WatchEvent{Kind: EventPut, Entry: entry})
	b.mu.Unlock()
	return n, nil
}

func (b *MemoryBackend) Watch(ctx context.Context, prefix string, afterVersion int64) (<-chan WatchEvent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sub := &watchSub{prefix: prefix, ch: make(chan WatchEvent, 64)}
	b.mu.Lock()
	for _, ev := range b.history {
		if ev.Entry.Version > afterVersion && strings.HasPrefix(ev.Entry.Key, prefix) {
			cp := ev
			cp.Entry.Value = slices.Clone(ev.Entry.Value)
			select {
			case sub.ch <- cp:
			default:
			}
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
		}
	}
}
