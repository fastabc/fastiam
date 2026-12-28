// Package coord defines optional coordination primitives shared by IAM replicas.
// The memory backend is intentionally process-local.
package coord

import (
	"context"
	"errors"
	"time"
)

const (
	// MaxKeyBytes caps namespace and key lengths accepted by Coordinator implementations.
	// Namespaces and keys must be non-empty and cannot contain NUL.
	MaxKeyBytes = 512
	// MaxValueBytes caps ephemeral payload size (16 KiB) accepted by EphemeralStore.Set.
	MaxValueBytes = 16 << 10
)

var (
	ErrClosed       = errors.New("coord: coordinator closed")
	ErrCapacity     = errors.New("coord: capacity exceeded")
	ErrInvalidInput = errors.New("coord: invalid input")
)

// EphemeralStore holds short-lived single-use state (OAuth state, step-up proofs).
type EphemeralStore interface {
	Set(ctx context.Context, namespace, key string, value []byte, ttl time.Duration) error
	GetAndDelete(ctx context.Context, namespace, key string) ([]byte, bool, error)
}

// Limiter atomically consumes a budget before work starts (login throttling, TOTP replay defense).
type Limiter interface {
	Take(ctx context.Context, key string, limit int, window time.Duration) (allowed bool, retryAfter time.Duration, err error)
	Reset(ctx context.Context, key string) error
}

// RevisionChannel separates independently advancing revision counters.
type RevisionChannel string

const (
	PolicyRevision RevisionChannel = "policy"
)

func (c RevisionChannel) Valid() bool {
	return c != "" && len(c) <= 64
}

// RevisionBroadcaster reports the largest known revision per channel.
// Receivers fetch a committed snapshot before adopting it.
type RevisionBroadcaster interface {
	PublishRevision(ctx context.Context, channel RevisionChannel, rev int64) error
	SubscribeRevisions(ctx context.Context, channel RevisionChannel) (<-chan int64, error)
}

// Coordinator bundles ephemeral state, atomic rate limiting, and revision broadcasts.
type Coordinator interface {
	Ephemeral() EphemeralStore
	Limiter() Limiter
	Revisions() RevisionBroadcaster
	Close() error
}
