package kv

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastkit/objstore"
)

// DefaultObjStoreKind is the collection used by FastIAM's object-store adapter.
const DefaultObjStoreKind = "iam.KVEntry"

// ObjectStoreConfig names the physical storage location, not an IAM realm or an
// encryption policy. Scope is required: a wrong implicit fallback would open a
// fresh set of identities on restart. Kind defaults to DefaultObjStoreKind.
type ObjectStoreConfig struct {
	Scope string
	Kind  string
}

func (cfg ObjectStoreConfig) normalized() (ObjectStoreConfig, error) {
	if cfg.Scope == "" || cfg.Scope != strings.TrimSpace(cfg.Scope) || cfg.Kind != strings.TrimSpace(cfg.Kind) {
		return ObjectStoreConfig{}, fmt.Errorf("%w: explicit object-store namespace required", domain.ErrInvalid)
	}
	if cfg.Kind == "" {
		cfg.Kind = DefaultObjStoreKind
	}
	if err := (objstore.Key{Scope: cfg.Scope, Kind: cfg.Kind, Name: "probe"}).Validate(); err != nil {
		return ObjectStoreConfig{}, fmt.Errorf("%w: invalid object-store namespace", domain.ErrInvalid)
	}
	return cfg, nil
}

// ObjectStoreBackend borrows an object store. Close stops only this adapter's watches.
type ObjectStoreBackend struct {
	st          objstore.Store
	scope, kind string
	ctx         context.Context
	cancel      context.CancelFunc
	mu          sync.Mutex
	watches     sync.WaitGroup
}

var _ Backend = (*ObjectStoreBackend)(nil)

// NewObjectStoreBackend borrows st. The host owns its lifecycle and must reuse
// the same scope, kind and kv.WithPrefix across restarts and replicas.
func NewObjectStoreBackend(st objstore.Store, cfg ObjectStoreConfig) (*ObjectStoreBackend, error) {
	if st == nil {
		return nil, fmt.Errorf("%w: object store required", domain.ErrInvalid)
	}
	cfg, err := cfg.normalized()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &ObjectStoreBackend{st: st, scope: cfg.Scope, kind: cfg.Kind, ctx: ctx, cancel: cancel}, nil
}

func (b *ObjectStoreBackend) key(name string) objstore.Key {
	return objstore.Key{Scope: b.scope, Kind: b.kind, Name: name}
}

func (b *ObjectStoreBackend) selector(prefix string) objstore.Range {
	return objstore.Range{Scope: b.scope, Kind: b.kind, NamePrefix: prefix}
}

func (b *ObjectStoreBackend) Get(ctx context.Context, key string) (Entry, error) {
	obj, err := b.st.Get(ctx, b.key(key))
	if errors.Is(err, objstore.ErrNotFound) || errors.Is(err, objstore.ErrInvalidKey) {
		return Entry{Key: key}, domain.ErrNotFound
	}
	if err != nil {
		return Entry{}, err
	}
	return Entry{Key: key, Value: obj.Data, Version: obj.Revision}, nil
}

func (b *ObjectStoreBackend) List(ctx context.Context, prefix string) ([]Entry, error) {
	r := b.selector(prefix)
	view, err := b.st.View(ctx, []objstore.Range{r})
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(view.Objects[r]))
	for _, obj := range view.Objects[r] {
		out = append(out, Entry{Key: obj.Key.Name, Value: obj.Data, Version: obj.Revision})
	}
	return out, nil
}

func (b *ObjectStoreBackend) listVersions(ctx context.Context, prefix string) (map[string]int64, error) {
	r := b.selector(prefix)
	r.KeysOnly = true
	view, err := b.st.View(ctx, []objstore.Range{r})
	if err != nil {
		return nil, err
	}
	objs := view.Objects[r]
	out := make(map[string]int64, len(objs))
	for _, obj := range objs {
		out[obj.Key.Name] = obj.Revision
	}
	return out, nil
}

func (b *ObjectStoreBackend) CommitCAS(ctx context.Context, prefix string, expected map[string]int64, changes map[string][]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if b.ctx.Err() != nil {
		return domain.ErrConflict
	}
	ops, err := ObjectChanges(ObjectStoreConfig{Scope: b.scope, Kind: b.kind}, prefix, expected, changes, objstore.MaxTransactionChanges(b.st))
	if err != nil || len(ops) == 0 {
		return err
	}
	_, err = b.st.Apply(ctx, ops)
	if errors.Is(err, objstore.ErrConflict) && !objstore.IsFenceRejected(err) {
		return domain.ErrConflict
	}
	return err
}

// Watch translates complete revisions to KV events. A closed stream tells
// callers to resnapshot, including when a wrapper cannot resume watches.
func (b *ObjectStoreBackend) Watch(ctx context.Context, prefix string, afterVersion int64) (<-chan WatchEvent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := make(chan WatchEvent, 64)
	b.mu.Lock()
	if b.ctx.Err() != nil {
		b.mu.Unlock()
		close(out)
		return out, nil
	}
	b.watches.Add(1)
	b.mu.Unlock()
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(b.ctx, cancel)
	finish := func() { stop(); cancel(); close(out); b.watches.Done() }
	r := b.selector(prefix)
	ch, err := objstore.WatchFrom(ctx, b.st, afterVersion, r)
	if err != nil {
		finish()
		if errors.Is(err, errors.ErrUnsupported) {
			return out, nil
		}
		return nil, err
	}
	go func() {
		defer finish()
		for {
			select {
			case <-ctx.Done():
				return
			case batch, ok := <-ch:
				if !ok || batch.Revision <= afterVersion {
					return
				}
				afterVersion = batch.Revision
				for _, ev := range batch.Events {
					if !r.Matches(ev.Object.Key) {
						continue
					}
					e := WatchEvent{Kind: EventPut, Entry: Entry{Key: ev.Object.Key.Name, Version: batch.Revision, Value: ev.Object.Data}}
					if ev.Type == objstore.EventDelete {
						e.Kind = EventDelete
						e.Entry.Value = nil
					}
					select {
					case out <- e:
					default:
						return
					}
				}
			}
		}
	}()
	return out, nil
}

func (b *ObjectStoreBackend) Close() error {
	b.mu.Lock()
	b.cancel()
	b.mu.Unlock()
	b.watches.Wait()
	return nil
}

func (b *ObjectStoreBackend) watchCursor(ctx context.Context, prefix string) (int64, error) {
	r := b.selector(prefix)
	r.KeysOnly = true
	r.Limit = 1
	view, err := b.st.View(ctx, []objstore.Range{r})
	return view.Revision, err
}
