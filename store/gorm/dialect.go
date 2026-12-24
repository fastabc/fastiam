// Package gormstore implements fastiam/store.Store over GORM across SQLite,
// PostgreSQL, MySQL, MariaDB, and TiDB with configurable table prefixing.
// It imports zero concrete SQL drivers; callers supply a gorm.Dialector or *gorm.DB.
package gormstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/store"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/schema"
)

// Dialect identifies the target SQL engine.
type Dialect string

const (
	SQLite   Dialect = "sqlite"
	Postgres Dialect = "postgres"
	MySQL    Dialect = "mysql"
	MariaDB  Dialect = "mariadb"
	TiDB     Dialect = "tidb"
)

// NormalizeDialect canonicalizes a dialect identifier to lowercase trimmed form.
func NormalizeDialect(raw string) Dialect {
	return Dialect(strings.ToLower(strings.TrimSpace(raw)))
}

// IsMySQLFamily reports whether d uses MySQL-compatible SQL syntax (MySQL, MariaDB, or TiDB).
func IsMySQLFamily(d Dialect) bool {
	switch NormalizeDialect(string(d)) {
	case MySQL, MariaDB, TiDB:
		return true
	default:
		return false
	}
}

// QuoteIdent quotes a SQL identifier safely for d.
func QuoteIdent(d Dialect, ident string) string {
	if IsMySQLFamily(d) {
		return "`" + strings.ReplaceAll(ident, "`", "``") + "`"
	}
	return `"` + strings.ReplaceAll(ident, `"`, `""`) + `"`
}

// Rebind translates ? placeholders to $1, $2, ... for PostgreSQL while skipping quoted literals.
func Rebind(d Dialect, query string) string {
	if NormalizeDialect(string(d)) != Postgres || !strings.ContainsRune(query, '?') {
		return query
	}
	var b strings.Builder
	b.Grow(len(query) + 8)
	arg := 1
	inSingle := false
	inDouble := false
	for i := 0; i < len(query); i++ {
		ch := query[i]
		switch {
		case ch == '\'' && !inDouble:
			if inSingle && i+1 < len(query) && query[i+1] == '\'' {
				b.WriteString("''")
				i++
				continue
			}
			inSingle = !inSingle
			b.WriteByte(ch)
		case ch == '"' && !inSingle:
			if inDouble && i+1 < len(query) && query[i+1] == '"' {
				b.WriteString(`""`)
				i++
				continue
			}
			inDouble = !inDouble
			b.WriteByte(ch)
		case ch == '?' && !inSingle && !inDouble:
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(arg))
			arg++
		default:
			b.WriteByte(ch)
		}
	}
	return b.String()
}

// RowLockMode describes row-locking intent for transactional SELECT statements.
type RowLockMode uint8

const (
	RowLockNone RowLockMode = iota
	RowLockUpdate
	RowLockUpdateSkipLocked
	RowLockRangeUpdate
)

// DialectAdapter encapsulates engine-specific GORM SQL behaviors.
type DialectAdapter interface {
	Dialect() Dialect
	SnapshotTxOptions() *sql.TxOptions
	ApplyRowLock(stmt *gorm.DB, mode RowLockMode) *gorm.DB
	IsDuplicateKeyError(err error) bool
	AfterAutoMigrate(ctx context.Context, db *gorm.DB) error
	NeedsMySQLRowsAffectedRecheck() bool
	QuoteIdent(ident string) string
}

// BaseAdapter provides ANSI-SQL defaults for DialectAdapter.
type BaseAdapter struct {
	Name Dialect
}

func (a BaseAdapter) Dialect() Dialect { return a.Name }

func (BaseAdapter) SnapshotTxOptions() *sql.TxOptions {
	return &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead}
}

func (BaseAdapter) ApplyRowLock(stmt *gorm.DB, mode RowLockMode) *gorm.DB {
	switch mode {
	case RowLockUpdateSkipLocked:
		return stmt.Clauses(clause.Locking{Strength: "UPDATE", Options: "SKIP LOCKED"})
	case RowLockUpdate, RowLockRangeUpdate:
		return stmt.Clauses(clause.Locking{Strength: "UPDATE"})
	default:
		return stmt
	}
}

func (BaseAdapter) IsDuplicateKeyError(err error) bool {
	return errors.Is(err, gorm.ErrDuplicatedKey)
}

func (BaseAdapter) AfterAutoMigrate(context.Context, *gorm.DB) error { return nil }
func (BaseAdapter) NeedsMySQLRowsAffectedRecheck() bool              { return false }

func (a BaseAdapter) QuoteIdent(ident string) string {
	return QuoteIdent(a.Name, ident)
}

// SQLiteAdapter implements DialectAdapter for SQLite.
type SQLiteAdapter struct{ BaseAdapter }

func (SQLiteAdapter) Dialect() Dialect { return SQLite }

func (SQLiteAdapter) SnapshotTxOptions() *sql.TxOptions {
	return &sql.TxOptions{ReadOnly: true}
}

func (SQLiteAdapter) ApplyRowLock(stmt *gorm.DB, _ RowLockMode) *gorm.DB { return stmt }

func (SQLiteAdapter) IsDuplicateKeyError(err error) bool {
	return err != nil && (errors.Is(err, gorm.ErrDuplicatedKey) || strings.Contains(err.Error(), "UNIQUE constraint failed"))
}

// PostgresAdapter implements DialectAdapter for PostgreSQL.
type PostgresAdapter struct {
	BaseAdapter
}

func (a PostgresAdapter) Dialect() Dialect {
	if a.Name != "" {
		return a.Name
	}
	return Postgres
}

func (PostgresAdapter) IsDuplicateKeyError(err error) bool {
	return err != nil && (errors.Is(err, gorm.ErrDuplicatedKey) || strings.Contains(err.Error(), "duplicate key value"))
}

// MySQLAdapter implements DialectAdapter for MySQL, MariaDB, and TiDB.
type MySQLAdapter struct {
	BaseAdapter
}

func (a MySQLAdapter) Dialect() Dialect {
	if a.Name != "" {
		return a.Name
	}
	return MySQL
}

func (MySQLAdapter) IsDuplicateKeyError(err error) bool {
	return err != nil && (errors.Is(err, gorm.ErrDuplicatedKey) || strings.Contains(err.Error(), "Duplicate entry"))
}

func (MySQLAdapter) NeedsMySQLRowsAffectedRecheck() bool { return true }

func (MySQLAdapter) QuoteIdent(ident string) string {
	return QuoteIdent(MySQL, ident)
}

// ResolveAdapter selects the matching DialectAdapter for dialect and db.
func ResolveAdapter(dialect Dialect, db *gorm.DB) DialectAdapter {
	switch NormalizeDialect(string(dialect)) {
	case SQLite:
		return SQLiteAdapter{BaseAdapter: BaseAdapter{Name: SQLite}}
	case Postgres:
		return PostgresAdapter{BaseAdapter: BaseAdapter{Name: Postgres}}
	case MySQL:
		return MySQLAdapter{BaseAdapter: BaseAdapter{Name: MySQL}}
	case MariaDB:
		return MySQLAdapter{BaseAdapter: BaseAdapter{Name: MariaDB}}
	case TiDB:
		return MySQLAdapter{BaseAdapter: BaseAdapter{Name: TiDB}}
	}
	if db != nil && db.Dialector != nil {
		switch NormalizeDialect(db.Dialector.Name()) {
		case SQLite:
			return SQLiteAdapter{BaseAdapter: BaseAdapter{Name: SQLite}}
		case Postgres:
			return PostgresAdapter{BaseAdapter: BaseAdapter{Name: Postgres}}
		case MySQL:
			return MySQLAdapter{BaseAdapter: BaseAdapter{Name: MySQL}}
		case MariaDB:
			return MySQLAdapter{BaseAdapter: BaseAdapter{Name: MariaDB}}
		case TiDB:
			return MySQLAdapter{BaseAdapter: BaseAdapter{Name: TiDB}}
		}
	}
	return BaseAdapter{Name: NormalizeDialect(string(dialect))}
}

// modelTableSuffixes maps each IAM GORM struct name to its unprefixed SQL table name.
var modelTableSuffixes = map[string]string{
	"realmModel":            "realms",
	"scopeNodeModel":        "scope_nodes",
	"clientModel":           "clients",
	"authTokenModel":        "auth_tokens",
	"identityProviderModel": "identity_providers",
	"accountModel":          "accounts",
	"credentialModel":       "credentials",
	"externalIdentityModel": "external_identities",
	"sessionModel":          "sessions",
	"invitationModel":       "invitations",
	"groupModel":            "groups",
	"groupMemberModel":      "group_members",
	"policyRoleModel":       "policy_roles",
	"policyBindingModel":    "policy_bindings",
	"resourceGrantModel":    "resource_grants",
	"auditEventModel":       "audit_events",
	"loginEventModel":       "login_events",
	"sysKVModel":            "sys_kv",
}

// ValidateTableOptionsForDialect validates opts and ensures Schema is only used on supported dialects.
func ValidateTableOptionsForDialect(d Dialect, opts store.TableOptions) (store.NormalizedTableOptions, error) {
	resolved, err := opts.Resolve()
	if err != nil {
		return store.NormalizedTableOptions{}, err
	}
	normD := NormalizeDialect(string(d))
	if resolved.Schema != "" && normD != Postgres {
		return store.NormalizedTableOptions{}, fmt.Errorf("%w: sql schema %q is not supported on dialect %q", domain.ErrInvalid, resolved.Schema, normD)
	}
	return resolved, nil
}

// QualifyTable returns the dialect-safe table reference for suffix under resolved options.
func QualifyTable(d Dialect, resolved store.NormalizedTableOptions, suffix string) string {
	base := resolved.Prefix + suffix
	if resolved.Schema != "" {
		return QuoteIdent(d, resolved.Schema) + "." + QuoteIdent(d, base)
	}
	return base
}

// prefixNamer maps the 18 IAM model structs to [schema.]<prefix><suffix> without global state.
type prefixNamer struct {
	schema.NamingStrategy
	sqlSchema string
	prefix    string
}

func newPrefixNamer(resolved store.NormalizedTableOptions) prefixNamer {
	return prefixNamer{
		NamingStrategy: schema.NamingStrategy{TablePrefix: resolved.Prefix},
		sqlSchema:      resolved.Schema,
		prefix:         resolved.Prefix,
	}
}

func (p prefixNamer) TableName(name string) string {
	if suffix, ok := modelTableSuffixes[name]; ok {
		if p.sqlSchema != "" {
			return p.sqlSchema + "." + p.prefix + suffix
		}
		return p.prefix + suffix
	}
	return p.NamingStrategy.TableName(name)
}

// TableNames returns all 18 canonical IAM table names for opts in sorted order.
func TableNames(opts store.TableOptions) ([]string, error) {
	resolved, err := opts.Resolve()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(modelTableSuffixes))
	for _, suffix := range modelTableSuffixes {
		if resolved.Schema != "" {
			out = append(out, resolved.Schema+"."+resolved.Prefix+suffix)
		} else {
			out = append(out, resolved.Prefix+suffix)
		}
	}
	sort.Strings(out)
	return out, nil
}
