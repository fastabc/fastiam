package consumer_test

import (
	gormstore "github.com/fastabc/fastiam/store/gorm"
	"testing"
)

func TestGORMDialectSDK(t *testing.T) {
	if d := gormstore.NormalizeDialect(" POSTGRES "); d != gormstore.Postgres || gormstore.Rebind(d, "a=?") != "a=$1" {
		t.Fatal("unexpected dialect behaviour")
	}
}
