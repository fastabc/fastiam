package consumer_test

import (
	"context"
	"testing"

	gormstore "github.com/fastabc/fastiam/store/gorm"
)

var (
	_                                               = gormstore.VerifySchema
	_ func(*gormstore.Store, context.Context) error = (*gormstore.Store).VerifySchema
)

func TestGORMDialectSDK(t *testing.T) {
	if d := gormstore.NormalizeDialect(" POSTGRES "); d != gormstore.Postgres || gormstore.Rebind(d, "a=?") != "a=$1" {
		t.Fatal("unexpected dialect behaviour")
	}
}

func TestGORMSchemaBaseline(t *testing.T) {
	if got := gormstore.CurrentSchemaVersion; got != 1 {
		t.Fatalf("schema baseline = %d, want 1", got)
	}
}
