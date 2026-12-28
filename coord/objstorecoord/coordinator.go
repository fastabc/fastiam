// Package objstorecoord implements fastiam/coord.Coordinator on any
// fastkit/objstore.Store (memory, file, bbolt, or etcd) using atomic CAS
// transactions and watch streams without requiring an external Redis cluster.
package objstorecoord

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fastabc/fastiam/coord"
	"github.com/fastabc/fastkit/objstore"
)

const (
	kindEphemeral = "iam.coord.Ephemeral"
	kindLimiter   = "iam.coord.Limiter"
	kindRevision  = "iam.coord.Revision"

	defaultMaxRetries = 64
)

// Config configures a Coordinator backed by a host-owned objstore.Store.
type Config struct {
	// Scope names the dedicated physical objstore Scope used by this
	// coordinator (for example "_iam_coord"). Required; no implicit default.
	Scope string
	// Now optionally overrides wall clock time for deterministic tests.
	Now func() time.Time
	// MaxRetries caps CAS retry attempts under write contention (default 64).
	MaxRetries int
}

// Coordinator borrows an objstore.Store to share single-use ephemeral state,
// atomic rate limits, and monotonic revision notifications across replicas.
// Close stops only this coordinator's subscriptions and never closes the store.
type Coordinator struct {
	st         objstore.Store
	scope      string
	nowFn      func() time.Time
	maxRetries int

	closed atomic.Bool
	ctx    context.Context
	cancel context.CancelFunc

	mu        sync.Mutex // gates subscription admission against Close
	closeOnce sync.Once
	wg        sync.WaitGroup
}

var (
	_ coord.Coordinator         = (*Coordinator)(nil)
	_ coord.EphemeralStore      = (*Coordinator)(nil)
	_ coord.Limiter             = (*Coordinator)(nil)
	_ coord.RevisionBroadcaster = (*Coordinator)(nil)
)

// New constructs a Coordinator borrowing st. The caller owns st's lifecycle.
func New(st objstore.Store, cfg Config) (*Coordinator, error) {
	if st == nil || cfg.Scope == "" || cfg.Scope != strings.TrimSpace(cfg.Scope) {
		return nil, fmt.Errorf("%w: store and explicit scope required", coord.ErrInvalidInput)
	}
	if err := (objstore.Key{Scope: cfg.Scope, Kind: kindEphemeral, Name: "probe"}).Validate(); err != nil {
		return nil, fmt.Errorf("%w: invalid scope", coord.ErrInvalidInput)
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	retries := cfg.MaxRetries
	if retries <= 0 {
		retries = defaultMaxRetries
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Coordinator{
		st:         st,
		scope:      cfg.Scope,
		nowFn:      nowFn,
		maxRetries: retries,
		ctx:        ctx,
		cancel:     cancel,
	}, nil
}

func (c *Coordinator) Ephemeral() coord.EphemeralStore      { return c }
func (c *Coordinator) Limiter() coord.Limiter               { return c }
func (c *Coordinator) Revisions() coord.RevisionBroadcaster { return c }

// Close terminates active revision subscriptions and rejects subsequent calls.
// It never closes the borrowed objstore.Store. Idempotent.
func (c *Coordinator) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed.Store(true)
		c.cancel()
		c.mu.Unlock()
		c.wg.Wait()
	})
	return nil
}

func (c *Coordinator) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.closed.Load() {
		return coord.ErrClosed
	}
	return nil
}

func validKey(k string) bool {
	return len(k) > 0 && len(k) <= coord.MaxKeyBytes && !strings.ContainsRune(k, 0)
}

func hashedName(parts ...string) string {
	h := sha256.New()
	for i, p := range parts {
		if i > 0 {
			_, _ = h.Write([]byte{0})
		}
		_, _ = h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (c *Coordinator) ephemeralKey(namespace, key string) objstore.Key {
	return objstore.Key{Scope: c.scope, Kind: kindEphemeral, Name: hashedName(namespace, key)}
}

func (c *Coordinator) limiterKey(key string) objstore.Key {
	return objstore.Key{Scope: c.scope, Kind: kindLimiter, Name: hashedName(key)}
}

func (c *Coordinator) revisionKey(channel coord.RevisionChannel) objstore.Key {
	return objstore.Key{Scope: c.scope, Kind: kindRevision, Name: hashedName(string(channel))}
}

type ephemeralRecord struct {
	ExpiresAtNano int64  `json:"exp"`
	Payload       []byte `json:"val"`
}

// unixNano requires an exact representation; time.Time.UnixNano is undefined
// outside the int64 nanosecond range.
func unixNano(t time.Time) (int64, bool) {
	n := t.UnixNano()
	return n, time.Unix(0, n).Equal(t)
}

func decodeEphemeral(data []byte) (ephemeralRecord, error) {
	var rec ephemeralRecord
	if err := json.Unmarshal(data, &rec); err != nil || rec.ExpiresAtNano == 0 || len(rec.Payload) > coord.MaxValueBytes {
		return ephemeralRecord{}, errors.New("objstorecoord: invalid ephemeral record")
	}
	return rec, nil
}

func (c *Coordinator) Set(ctx context.Context, namespace, key string, value []byte, ttl time.Duration) error {
	if !validKey(namespace) || !validKey(key) || ttl <= 0 || len(value) > coord.MaxValueBytes {
		return coord.ErrInvalidInput
	}
	if err := c.check(ctx); err != nil {
		return err
	}
	exp, ok := unixNano(c.nowFn().UTC().Add(ttl))
	if !ok || exp == 0 {
		return coord.ErrInvalidInput
	}
	raw, err := json.Marshal(ephemeralRecord{
		ExpiresAtNano: exp,
		Payload:       slices.Clone(value),
	})
	if err != nil {
		return err
	}
	_, err = c.st.Apply(ctx, []objstore.Change{{
		Object:        objstore.Object{Key: c.ephemeralKey(namespace, key), Data: raw},
		Unconditional: true,
	}})
	return err
}

func (c *Coordinator) GetAndDelete(ctx context.Context, namespace, key string) ([]byte, bool, error) {
	if !validKey(namespace) || !validKey(key) {
		return nil, false, coord.ErrInvalidInput
	}
	if err := c.check(ctx); err != nil {
		return nil, false, err
	}
	k := c.ephemeralKey(namespace, key)
	for range c.maxRetries {
		if err := c.check(ctx); err != nil {
			return nil, false, err
		}
		obj, err := c.st.Get(ctx, k)
		if errors.Is(err, objstore.ErrNotFound) {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, err
		}
		rec, err := decodeEphemeral(obj.Data)
		if err != nil {
			return nil, false, err
		}
		// Exact-revision CAS delete ensures at most one replica wins consumption.
		_, delErr := c.st.Apply(ctx, []objstore.Change{{
			Object: objstore.Object{Key: k, Revision: obj.Revision},
			Delete: true,
		}})
		if errors.Is(delErr, objstore.ErrConflict) {
			if objstore.IsFenceRejected(delErr) {
				return nil, false, delErr
			}
			continue
		}
		if delErr != nil {
			return nil, false, delErr
		}
		if !c.nowFn().UTC().Before(time.Unix(0, rec.ExpiresAtNano).UTC()) {
			return nil, false, nil
		}
		return slices.Clone(rec.Payload), true, nil
	}
	return nil, false, objstore.ErrConflict
}

// PruneExpired removes up to limit expired ephemeral and limiter records using
// exact-revision CAS deletes so live replacements are never removed.
func (c *Coordinator) PruneExpired(ctx context.Context, limit int) (int, error) {
	if err := c.check(ctx); err != nil {
		return 0, err
	}
	if limit <= 0 {
		limit = 256
	}
	now := c.nowFn().UTC()
	pruned := 0
	for _, kind := range []string{kindEphemeral, kindLimiter} {
		if pruned >= limit {
			break
		}
		objs, err := c.st.List(ctx, objstore.Range{Scope: c.scope, Kind: kind})
		if err != nil {
			return pruned, err
		}
		for _, obj := range objs {
			if pruned >= limit {
				break
			}
			if err := c.check(ctx); err != nil {
				return pruned, err
			}
			var expiry time.Time
			if kind == kindEphemeral {
				rec, err := decodeEphemeral(obj.Data)
				if err != nil {
					return pruned, err
				}
				expiry = time.Unix(0, rec.ExpiresAtNano)
			} else {
				_, end, err := decodeLimiter(obj.Data)
				if err != nil {
					return pruned, err
				}
				expiry = end
			}
			if now.Before(expiry) {
				continue
			}
			if err := c.st.DeleteIfRevision(ctx, obj.Key, obj.Revision); err == nil {
				pruned++
			} else if objstore.IsFenceRejected(err) || (!errors.Is(err, objstore.ErrConflict) && !errors.Is(err, objstore.ErrNotFound)) {
				return pruned, err
			}
		}
	}
	return pruned, nil
}
