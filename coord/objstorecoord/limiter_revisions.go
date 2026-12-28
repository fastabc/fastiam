package objstorecoord

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/fastabc/fastiam/coord"
	"github.com/fastabc/fastkit/objstore"
)

type limiterBucket struct {
	StartNano  int64 `json:"start"`
	WindowNano int64 `json:"win"`
	Limit      int   `json:"lim"`
	Count      int   `json:"cnt"`
}

func decodeLimiter(data []byte) (limiterBucket, time.Time, error) {
	var b limiterBucket
	if err := json.Unmarshal(data, &b); err != nil || b.WindowNano <= 0 || b.Limit <= 0 || b.Count <= 0 || b.Count > b.Limit {
		return limiterBucket{}, time.Time{}, errors.New("objstorecoord: invalid limiter record")
	}
	end := time.Unix(0, b.StartNano).Add(time.Duration(b.WindowNano))
	if exp, ok := unixNano(end); !ok || exp == 0 {
		return limiterBucket{}, time.Time{}, errors.New("objstorecoord: invalid limiter expiry")
	}
	return b, end, nil
}

func (c *Coordinator) Take(ctx context.Context, key string, limit int, window time.Duration) (bool, time.Duration, error) {
	if !validKey(key) || limit <= 0 || window <= 0 {
		return false, 0, coord.ErrInvalidInput
	}
	if err := c.check(ctx); err != nil {
		return false, 0, err
	}
	k := c.limiterKey(key)
	for range c.maxRetries {
		if err := c.check(ctx); err != nil {
			return false, 0, err
		}
		now := c.nowFn().UTC()
		startNano, ok := unixNano(now)
		if !ok {
			return false, 0, coord.ErrInvalidInput
		}
		if exp, ok := unixNano(now.Add(window)); !ok || exp == 0 {
			return false, 0, coord.ErrInvalidInput
		}
		var curRev int64
		var bucket limiterBucket
		var winEnd time.Time
		exists := false

		obj, err := c.st.Get(ctx, k)
		if err == nil {
			curRev = obj.Revision
			bucket, winEnd, err = decodeLimiter(obj.Data)
			if err != nil {
				return false, 0, err
			}
			exists = true
		} else if !errors.Is(err, objstore.ErrNotFound) {
			return false, 0, err
		}

		active := exists && now.Before(winEnd) && time.Duration(bucket.WindowNano) == window && bucket.Limit == limit
		if active && bucket.Count >= limit {
			retryAfter := winEnd.Sub(now)
			if retryAfter <= 0 {
				retryAfter = time.Nanosecond
			}
			return false, retryAfter, nil
		}

		next := bucket
		if !active {
			next = limiterBucket{
				StartNano:  startNano,
				WindowNano: int64(window),
				Limit:      limit,
				Count:      1,
			}
		} else {
			next.Count++
		}
		raw, err := json.Marshal(next)
		if err != nil {
			return false, 0, err
		}
		_, applyErr := c.st.Apply(ctx, []objstore.Change{{
			Object: objstore.Object{Key: k, Revision: curRev, Data: raw},
		}})
		if applyErr == nil {
			return true, 0, nil
		}
		if errors.Is(applyErr, objstore.ErrConflict) && !objstore.IsFenceRejected(applyErr) {
			continue
		}
		return false, 0, applyErr
	}
	return false, 0, objstore.ErrConflict
}

func (c *Coordinator) Reset(ctx context.Context, key string) error {
	if !validKey(key) {
		return coord.ErrInvalidInput
	}
	if err := c.check(ctx); err != nil {
		return err
	}
	err := c.st.Delete(ctx, c.limiterKey(key))
	if errors.Is(err, objstore.ErrNotFound) {
		return nil
	}
	return err
}

type revisionRecord struct {
	Revision int64 `json:"rev"`
}

func decodeRevision(data []byte) (int64, error) {
	var rec revisionRecord
	if err := json.Unmarshal(data, &rec); err != nil || rec.Revision <= 0 {
		return 0, errors.New("objstorecoord: invalid revision record")
	}
	return rec.Revision, nil
}

func (c *Coordinator) PublishRevision(ctx context.Context, channel coord.RevisionChannel, rev int64) error {
	if !channel.Valid() || rev <= 0 {
		return coord.ErrInvalidInput
	}
	if err := c.check(ctx); err != nil {
		return err
	}
	k := c.revisionKey(channel)
	for range c.maxRetries {
		if err := c.check(ctx); err != nil {
			return err
		}
		var curObjRev int64
		var curVal int64
		obj, err := c.st.Get(ctx, k)
		if err == nil {
			curObjRev = obj.Revision
			curVal, err = decodeRevision(obj.Data)
			if err != nil {
				return err
			}
		} else if !errors.Is(err, objstore.ErrNotFound) {
			return err
		}
		if rev <= curVal {
			return nil
		}
		raw, err := json.Marshal(revisionRecord{Revision: rev})
		if err != nil {
			return err
		}
		_, applyErr := c.st.Apply(ctx, []objstore.Change{{
			Object: objstore.Object{Key: k, Revision: curObjRev, Data: raw},
		}})
		if applyErr == nil {
			return nil
		}
		if errors.Is(applyErr, objstore.ErrConflict) && !objstore.IsFenceRejected(applyErr) {
			continue
		}
		return applyErr
	}
	return objstore.ErrConflict
}

func (c *Coordinator) SubscribeRevisions(ctx context.Context, channel coord.RevisionChannel) (<-chan int64, error) {
	if !channel.Valid() {
		return nil, coord.ErrInvalidInput
	}

	// Register before touching the backend. Close cannot return while an
	// admitted subscription is opening, nor race Wait with a later Add.
	c.mu.Lock()
	if err := c.check(ctx); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	c.wg.Add(1)
	c.mu.Unlock()

	subCtx, cancel := context.WithCancel(ctx)
	stopParent := context.AfterFunc(c.ctx, cancel)
	out := make(chan int64, 1)
	ready := make(chan error, 1)
	target := c.revisionKey(channel)
	r := objstore.Range{Scope: target.Scope, Kind: target.Kind, NamePrefix: target.Name}
	go func() {
		defer func() {
			stopParent()
			cancel()
			close(out)
			c.wg.Done()
		}()
		// Keep Subscribe's synchronous initialization error contract, but
		// allow Follow to reconnect with backoff after a successful baseline.
		initialized := false
		signalReady := func(err error) {
			if !initialized {
				initialized = true
				ready <- err
			}
		}
		var last int64
		push := func(v int64) {
			if v <= last {
				return
			}
			last = v
			select {
			case <-out:
			default:
			}
			out <- v
		}
		err := objstore.Follow(subCtx, c.st, objstore.FollowOptions{
			Ranges: []objstore.Range{r},
			OnReset: func(_ context.Context, view objstore.View) error {
				for _, obj := range view.Objects[r] {
					if obj.Key != target {
						continue
					}
					rev, err := decodeRevision(obj.Data)
					if err != nil {
						return err
					}
					push(rev)
				}
				signalReady(nil)
				return nil
			},
			OnBatch: func(_ context.Context, batch objstore.RevisionBatch) error {
				for _, ev := range batch.Events {
					if ev.Type != objstore.EventPut || ev.Object.Key != target {
						continue
					}
					rev, err := decodeRevision(ev.Object.Data)
					if err != nil {
						return err
					}
					push(rev)
				}
				return nil
			},
			OnDisconnect: func(err error) {
				if !initialized {
					signalReady(err)
					cancel()
				}
			},
		})
		signalReady(err)
	}()
	initErr := <-ready
	if err := c.check(ctx); err != nil {
		cancel()
		return nil, err
	}
	if initErr != nil {
		cancel()
		return nil, initErr
	}
	return out, nil
}
