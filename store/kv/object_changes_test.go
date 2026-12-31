package kv_test

import (
	"errors"
	"testing"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/store/kv"
	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/memory"
)

func TestObjectChanges(t *testing.T) {
	cfg := kv.ObjectStoreConfig{Scope: "tenant"}
	expected := map[string]int64{"p/a": 0, "p/c": 3, "p/d": 5}
	value := []byte{1}
	changes := map[string][]byte{"p/a": nil, "p/b": {}, "p/c": nil, "p/e": value}
	ops, err := kv.ObjectChanges(cfg, "p/", expected, changes, 5)
	if err != nil || len(ops) != 5 {
		t.Fatalf("ops=%v err=%v", ops, err)
	}
	if !ops[0].CheckOnly || ops[0].Delete || ops[1].Object.Data == nil || !ops[1].Unconditional || !ops[2].Delete || !ops[3].CheckOnly || !ops[4].Unconditional {
		t.Fatalf("wrong write set: %#v", ops)
	}
	for i, op := range ops {
		if op.Object.Key.Scope != "tenant" || op.Object.Key.Kind != kv.DefaultObjStoreKind || op.Object.Key.Name != "p/"+string(rune('a'+i)) {
			t.Fatalf("wrong key: %#v", op)
		}
	}
	value[0] = 2
	if ops[4].Object.Data[0] != 1 {
		t.Fatal("data aliases caller")
	}
	if _, err = kv.ObjectChanges(cfg, "p/", expected, changes, 4); !errors.Is(err, objstore.ErrTransactionTooLarge) {
		t.Fatalf("limit error: %v", err)
	}
	if _, err = kv.ObjectChanges(cfg, "other/", expected, changes, 5); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("prefix error: %v", err)
	}
	if _, err = kv.ObjectChanges(kv.ObjectStoreConfig{}, "p/", expected, changes, 5); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("namespace error: %v", err)
	}
}

func TestObjectChangesComposesWithHostTransaction(t *testing.T) {
	ctx := t.Context()
	st := memory.New()
	defer st.Close()
	cfg := kv.ObjectStoreConfig{Scope: "tenant"}
	host := objstore.Key{Scope: "host", Kind: "state", Name: "ready"}
	before := map[string]int64{"iam/state": 0}
	ops, err := kv.ObjectChanges(cfg, "iam/", before, map[string][]byte{"iam/state": []byte("applied")}, 2)
	if err != nil {
		t.Fatal(err)
	}
	// A failed host assertion must leave the IAM record absent.
	batch := append(ops, objstore.Change{CheckOnly: true, Object: objstore.Object{Key: host, Revision: 99}})
	if _, err := st.Apply(ctx, batch); !errors.Is(err, objstore.ErrConflict) {
		t.Fatalf("failed host assertion: %v", err)
	}
	if _, err := st.Get(ctx, ops[0].Object.Key); !errors.Is(err, objstore.ErrNotFound) {
		t.Fatalf("IAM key after failed transaction: %v", err)
	}
	batch[len(batch)-1] = objstore.Change{Object: objstore.Object{Key: host, Data: []byte("ready")}}
	rev, err := st.Apply(ctx, batch)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []objstore.Key{host, ops[0].Object.Key} {
		got, err := st.Get(ctx, key)
		if err != nil || got.Revision != rev {
			t.Fatalf("committed %v at revision %d: got %d, %v", key, rev, got.Revision, err)
		}
	}
}
