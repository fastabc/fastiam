package gormstore

import (
	"reflect"
	"strings"
	"testing"

	"github.com/fastabc/fastiam/store"
)

func TestSchemaV1Statements(t *testing.T) {
	if CurrentSchemaVersion != 1 {
		t.Fatalf("CurrentSchemaVersion = %d, want 1", CurrentSchemaVersion)
	}
	for _, d := range []Dialect{SQLite, Postgres, MySQL, MariaDB, TiDB} {
		statements, err := SchemaStatements(d, store.TableOptions{})
		if err != nil {
			t.Fatal(err)
		}
		again, err := SchemaStatements(d, store.TableOptions{})
		if err != nil || !reflect.DeepEqual(statements, again) {
			t.Fatalf("non-deterministic schema statements for %s: %v", d, err)
		}
		joined := strings.Join(statements, "\n")
		if strings.Contains(joined, "ALTER TABLE") || strings.Contains(joined, "_iam_migrations") ||
			!strings.Contains(joined, "client_credentials_json") || !strings.Contains(joined, "constraint_json") ||
			!strings.Contains(joined, "idx_iam_aud_ri") {
			t.Fatalf("schema baseline missing current fields/index or contains legacy DDL for %s", d)
		}
		if !strings.Contains(statements[len(statements)-1], schemaVersionKey) {
			t.Fatalf("schema completion marker must be the final statement for %s", d)
		}
	}
}
