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
		var curRev int64
		var bucket limiterBucket
		exists := false

		obj, err := c.st.Get(ctx, k)
		if err == nil {
			curRev = obj.Revision
			if json.Unmarshal(obj.Data, &bucket) == nil {
				exists = true
			}
		} else if !errors.Is(err, objstore.ErrNotFound) {
			return false, 0, err
		}

		winEnd := time.Unix(0, bucket.StartNano).UTC().Add(time.Duration(bucket.WindowNano))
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
				StartNano:  now.UnixNano(),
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
			var rec revisionRecord
			if json.Unmarshal(obj.Data, &rec) == nil {
				curVal = rec.Revision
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
	if err := c.check(ctx); err != nil {
		return nil, err
	}
	target := c.revisionKey(channel)
	r := objstore.Range{Scope: target.Scope, Kind: target.Kind, NamePrefix: target.Name}

	view, err := c.st.View(ctx, []objstore.Range{r})
	if err != nil {
		return nil, err
	}
	var initial int64
	for _, obj := range view.Objects[r] {
		if obj.Key == target {
			var rec revisionRecord
			if json.Unmarshal(obj.Data, &rec) == nil && rec.Revision > initial {
				initial = rec.Revision
			}
		}
	}

	subCtx, cancel := context.WithCancel(ctx)
	stopParent := context.AfterFunc(c.ctx, cancel)

	watchCh, err := objstore.WatchFrom(subCtx, c.st, view.Revision, r)
	if errors.Is(err, errors.ErrUnsupported) {
		watchCh, err = c.st.Watch(subCtx, r)
	}
	if err != nil {
		stopParent()
		cancel()
		return nil, err
	}

	out := make(chan int64, 1)
	if initial > 0 {
		out <- initial
	}

	c.wg.Add(1)
	go func() {
		defer func() {
			stopParent()
			cancel()
			close(out)
			c.wg.Done()
		}()
		last := initial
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
		for {
			select {
			case <-subCtx.Done():
				return
			case batch, ok := <-watchCh:
				if !ok {
					// Watch history compacted or stream reset: resync current value once and resubscribe.
					if subCtx.Err() != nil || c.closed.Load() {
						return
					}
					v2, rErr := c.st.View(subCtx, []objstore.Range{r})
					if rErr != nil {
						return
					}
					for _, obj := range v2.Objects[r] {
						if obj.Key == target {
							var rec revisionRecord
							if json.Unmarshal(obj.Data, &rec) == nil {
								push(rec.Revision)
							}
						}
					}
					nextCh, wErr := objstore.WatchFrom(subCtx, c.st, v2.Revision, r)
					if errors.Is(wErr, errors.ErrUnsupported) {
						nextCh, wErr = c.st.Watch(subCtx, r)
					}
					if wErr != nil {
						return
					}
					watchCh = nextCh
					continue
				}
				for _, ev := range batch.Events {
					if ev.Type != objstore.EventPut || ev.Object.Key != target {
						continue
					}
					var rec revisionRecord
					if json.Unmarshal(ev.Object.Data, &rec) == nil {
						push(rec.Revision)
					}
				}
			}
		}
	}()
	return out, nil
}
