package coord

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"
)

type memKey struct{ space, value string }
type memItem struct {
	value   []byte
	expires time.Time
}
type memBucket struct {
	start        time.Time
	window       time.Duration
	limit, count int
}

// Memory implements Coordinator for a single process with bounded capacity.
type Memory struct {
	mu     sync.Mutex
	max    int
	now    func() time.Time
	closed bool
	done   chan struct{}
	items  map[memKey]memItem
	limits map[string]memBucket
	rev    map[RevisionChannel]int64
	subs   map[chan int64]RevisionChannel
}

var _ Coordinator = (*Memory)(nil)

// NewMemory constructs a bounded process-local Coordinator.
func NewMemory(maxEntries int) *Memory {
	if maxEntries <= 0 {
		maxEntries = 4096
	}
	return &Memory{
		max:    maxEntries,
		now:    time.Now,
		done:   make(chan struct{}),
		items:  make(map[memKey]memItem),
		limits: make(map[string]memBucket),
		subs:   make(map[chan int64]RevisionChannel),
		rev:    make(map[RevisionChannel]int64),
	}
}

func (m *Memory) Ephemeral() EphemeralStore      { return m }
func (m *Memory) Limiter() Limiter               { return m }
func (m *Memory) Revisions() RevisionBroadcaster { return m }

func (m *Memory) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.closed {
		return ErrClosed
	}
	return nil
}

func validKey(k string) bool {
	return len(k) > 0 && len(k) <= MaxKeyBytes && !strings.ContainsRune(k, 0)
}

func (m *Memory) Set(ctx context.Context, namespace, name string, value []byte, ttl time.Duration) error {
	if !validKey(namespace) || !validKey(name) || ttl <= 0 || len(value) > MaxValueBytes {
		return ErrInvalidInput
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.check(ctx); err != nil {
		return err
	}
	now := m.now()
	k := memKey{namespace, name}
	if _, ok := m.items[k]; !ok && len(m.items) >= m.max {
		for ek, v := range m.items {
			if !now.Before(v.expires) {
				delete(m.items, ek)
			}
		}
		if len(m.items) >= m.max {
			return ErrCapacity
		}
	}
	m.items[k] = memItem{value: slices.Clone(value), expires: now.Add(ttl)}
	return nil
}

func (m *Memory) GetAndDelete(ctx context.Context, namespace, name string) ([]byte, bool, error) {
	if !validKey(namespace) || !validKey(name) {
		return nil, false, ErrInvalidInput
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.check(ctx); err != nil {
		return nil, false, err
	}
	k := memKey{namespace, name}
	v, ok := m.items[k]
	delete(m.items, k)
	if !ok || !m.now().Before(v.expires) {
		return nil, false, nil
	}
	return v.value, true, nil
}

func (m *Memory) Take(ctx context.Context, name string, limit int, window time.Duration) (bool, time.Duration, error) {
	if !validKey(name) || limit <= 0 || window <= 0 {
		return false, 0, ErrInvalidInput
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.check(ctx); err != nil {
		return false, 0, err
	}
	now := m.now()
	b, ok := m.limits[name]
	if !(ok && now.Before(b.start.Add(b.window)) && b.window == window && b.limit == limit) {
		if !ok && len(m.limits) >= m.max {
			for ek, v := range m.limits {
				if !now.Before(v.start.Add(v.window)) {
					delete(m.limits, ek)
				}
			}
			if len(m.limits) >= m.max {
				return false, 0, ErrCapacity
			}
		}
		b = memBucket{start: now, window: window, limit: limit}
	}
	if b.count >= limit {
		return false, b.start.Add(window).Sub(now), nil
	}
	b.count++
	m.limits[name] = b
	return true, 0, nil
}

func (m *Memory) Reset(ctx context.Context, name string) error {
	if !validKey(name) {
		return ErrInvalidInput
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.check(ctx); err != nil {
		return err
	}
	delete(m.limits, name)
	return nil
}

func (m *Memory) PublishRevision(ctx context.Context, channel RevisionChannel, rev int64) error {
	if !channel.Valid() || rev <= 0 {
		return ErrInvalidInput
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.check(ctx); err != nil {
		return err
	}
	if _, exists := m.rev[channel]; !exists && len(m.rev) >= m.max {
		return ErrCapacity
	}
	if rev <= m.rev[channel] {
		return nil
	}
	m.rev[channel] = rev
	for ch, subscribed := range m.subs {
		if subscribed != channel {
			continue
		}
		select {
		case <-ch:
		default:
		}
		ch <- rev
	}
	return nil
}

func (m *Memory) SubscribeRevisions(ctx context.Context, channel RevisionChannel) (<-chan int64, error) {
	if !channel.Valid() {
		return nil, ErrInvalidInput
	}
	m.mu.Lock()
	if err := m.check(ctx); err != nil {
		m.mu.Unlock()
		return nil, err
	}
	if len(m.subs) >= m.max {
		m.mu.Unlock()
		return nil, ErrCapacity
	}
	ch := make(chan int64, 1)
	if rev := m.rev[channel]; rev > 0 {
		ch <- rev
	}
	m.subs[ch] = channel
	m.mu.Unlock()
	go func() {
		select {
		case <-ctx.Done():
		case <-m.done:
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if _, ok := m.subs[ch]; ok {
			delete(m.subs, ch)
			close(ch)
		}
	}()
	return ch, nil
}

func (m *Memory) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	m.closed = true
	close(m.done)
	for ch := range m.subs {
		close(ch)
		delete(m.subs, ch)
	}
	clear(m.items)
	clear(m.limits)
	clear(m.rev)
	return nil
}
