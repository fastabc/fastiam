package gormstore

import (
	"errors"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/store"
	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

func TestSchemaDriftModelsMatchMigrations(t *testing.T) {
	stmts, err := SchemaStatements(SQLite, store.TableOptions{})
	if err != nil {
		t.Fatalf("SchemaStatements: %v", err)
	}
	createTableRE := regexp.MustCompile(`(?is)^CREATE TABLE IF NOT EXISTS (\S+)\s*\((.*)\)\s*$`)
	tables := make(map[string]string)
	for _, s := range stmts {
		m := createTableRE.FindStringSubmatch(strings.TrimSpace(s))
		if len(m) == 3 {
			tables[m[1]] = m[2]
		}
	}
	if len(tables) != len(modelTableSuffixes) {
		t.Fatalf("DDL tables = %d, want %d", len(tables), len(modelTableSuffixes))
	}

	models := []any{
		realmModel{},
		scopeNodeModel{},
		clientModel{},
		authTokenModel{},
		identityProviderModel{},
		accountModel{},
		credentialModel{},
		externalIdentityModel{},
		sessionModel{},
		invitationModel{},
		groupModel{},
		groupMemberModel{},
		policyRoleModel{},
		policyBindingModel{},
		resourceGrantModel{},
		auditEventModel{},
		loginEventModel{},
		sysKVModel{},
	}

	namer := newPrefixNamer(store.NormalizedTableOptions{Prefix: store.DefaultTablePrefix})
	sizeRE := regexp.MustCompile(`(?i)\b(?:VAR)?CHAR\((\d+)\)`)
	pkClauseRE := regexp.MustCompile(`(?i)PRIMARY KEY\s*\(([^)]+)\)`)

	for _, mdl := range models {
		rt := reflect.TypeOf(mdl)
		tableName := namer.TableName(rt.Name())
		body, ok := tables[tableName]
		if !ok {
			t.Fatalf("missing CREATE TABLE for model %s (%s)", rt.Name(), tableName)
		}
		colLines := make(map[string]string)
		ddlPKs := make(map[string]bool)
		if m := pkClauseRE.FindStringSubmatch(body); len(m) == 2 {
			for _, part := range strings.Split(m[1], ",") {
				col := strings.Trim(strings.TrimSpace(part), "\"`")
				ddlPKs[strings.ToLower(col)] = true
			}
		}
		for _, line := range strings.Split(body, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(strings.ToUpper(trimmed), "PRIMARY KEY") || strings.HasPrefix(strings.ToUpper(trimmed), "CONSTRAINT ") {
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) < 2 {
				continue
			}
			col := strings.ToLower(strings.Trim(fields[0], "\"`"))
			colLines[col] = trimmed
			if strings.Contains(strings.ToUpper(trimmed), "PRIMARY KEY") {
				ddlPKs[col] = true
			}
		}

		modelPKs := make(map[string]bool)
		ns := schema.NamingStrategy{}
		for i := range rt.NumField() {
			f := rt.Field(i)
			colName := strings.ToLower(ns.ColumnName("", f.Name))
			ddlLine, exists := colLines[colName]
			if !exists {
				t.Errorf("%s.%s (column %q) missing in DDL for %s", rt.Name(), f.Name, colName, tableName)
				continue
			}
			tag := f.Tag.Get("gorm")
			if strings.Contains(tag, "primaryKey") {
				modelPKs[colName] = true
			}
			if idx := strings.Index(tag, "size:"); idx >= 0 {
				rest := tag[idx+len("size:"):]
				if semi := strings.IndexByte(rest, ';'); semi >= 0 {
					rest = rest[:semi]
				}
				if m := sizeRE.FindStringSubmatch(ddlLine); len(m) == 2 {
					if m[1] != rest {
						t.Errorf("%s.%s column %q size drift: model size=%s, DDL=%s", rt.Name(), f.Name, colName, rest, ddlLine)
					}
				} else {
					t.Errorf("%s.%s column %q has model size:%s but DDL has no VARCHAR/CHAR width: %s", rt.Name(), f.Name, colName, rest, ddlLine)
				}
			}
		}
		if !reflect.DeepEqual(modelPKs, ddlPKs) {
			t.Errorf("%s (%s) primary key drift: model=%v, DDL=%v", rt.Name(), tableName, modelPKs, ddlPKs)
		}
	}
}

func TestTableOptionsDialectsSchemaAndPrefix(t *testing.T) {
	// Auto trailing '_' normalization.
	resolved, err := ValidateTableOptionsForDialect(SQLite, store.TableOptions{Prefix: "app_auth"})
	if err != nil || resolved.Prefix != "app_auth_" || resolved.Schema != "" {
		t.Fatalf("Prefix normalization: %+v err=%v", resolved, err)
	}

	// Non-Postgres dialects must fail closed on non-empty Schema.
	for _, d := range []Dialect{SQLite, MySQL, MariaDB, TiDB} {
		if _, err := ValidateTableOptionsForDialect(d, store.TableOptions{Schema: "iam", NoPrefix: true}); !errors.Is(err, domain.ErrInvalid) {
			t.Errorf("dialect %s accepted Schema='iam': err=%v", d, err)
		}
	}

	// Postgres with Schema + NoPrefix produces "iam"."realms" and all 18 tables.
	pgStmts, err := SchemaStatements(Postgres, store.TableOptions{Schema: "iam", NoPrefix: true})
	if err != nil {
		t.Fatalf("Postgres Schema+NoPrefix SchemaStatements: %v", err)
	}
	joined := strings.Join(pgStmts, "\n")
	if !strings.Contains(joined, `CREATE TABLE IF NOT EXISTS "iam"."realms"`) {
		t.Fatalf("expected qualified Postgres table \"iam\".\"realms\" in DDL")
	}
	if !strings.Contains(joined, `REFERENCES "iam"."realms"(id)`) {
		t.Fatalf("expected qualified FK REFERENCES \"iam\".\"realms\"(id) in DDL")
	}
	names, err := TableNames(store.TableOptions{Schema: "iam", NoPrefix: true})
	if err != nil || len(names) != 18 {
		t.Fatalf("TableNames: len=%d err=%v", len(names), err)
	}
	foundRealms := false
	for _, n := range names {
		if n == "iam.realms" {
			foundRealms = true
		}
	}
	if !foundRealms {
		t.Fatalf("TableNames missing iam.realms: %v", names)
	}

	// All 5 dialects generate valid DDL including MySQL path(191) index prefix.
	for _, d := range []Dialect{SQLite, Postgres, MySQL, MariaDB, TiDB} {
		stmts, err := SchemaStatements(d, store.TableOptions{Prefix: "app"})
		if err != nil || len(stmts) < 18 {
			t.Fatalf("SchemaStatements(%s): len=%d err=%v", d, len(stmts), err)
		}
		if IsMySQLFamily(d) && !strings.Contains(strings.Join(stmts, "\n"), "path(191)") {
			t.Errorf("dialect %s missing MySQL path(191) prefix index", d)
		}
	}
}

type fakeSQLStateErr string

func (e fakeSQLStateErr) Error() string    { return "driver error (localized)" }
func (e fakeSQLStateErr) SQLState() string { return string(e) }

func TestMapErrHandlesSQLStateAndForeignKey(t *testing.T) {
	st := &Store{}
	for _, err := range []error{
		gorm.ErrDuplicatedKey,
		gorm.ErrForeignKeyViolated,
		fakeSQLStateErr("23505"),
		fakeSQLStateErr("23503"),
		errors.New("Error 1062 (23000): localized duplicate"),
		errors.New("Error 1451 (23000): localized fk"),
	} {
		if got := st.mapErr(err); !errors.Is(got, domain.ErrConflict) {
			t.Errorf("mapErr(%v) = %v, want ErrConflict", err, got)
		}
	}
	if got := st.mapErr(gorm.ErrRecordNotFound); !errors.Is(got, domain.ErrNotFound) {
		t.Errorf("mapErr(ErrRecordNotFound) = %v, want ErrNotFound", got)
	}
}
