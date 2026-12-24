package gormstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/fastabc/fastiam/store"
)

const (
	migrationLockSuffix   = "migrations"
	legacyMigrationSuffix = "iam_migrations"
)

type ddlStatement struct {
	sql       string
	indexName string // non-empty for CREATE [UNIQUE] INDEX on MySQL-family idempotency
	tableName string // unquoted table name without schema (for information_schema.statistics)
}

type migration struct {
	version        int
	name           string
	statements     func(d Dialect, resolved store.NormalizedTableOptions) []ddlStatement
	alreadyApplied func(ctx context.Context, q rowQuerier, d Dialect, resolved store.NormalizedTableOptions) (bool, error)
}

type rowQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

var processMigMu sync.Mutex

func migrationBaseTableName(prefix string) string {
	return "_" + prefix + migrationLockSuffix
}

func legacyMigrationBaseTableName(prefix string) string {
	return "_" + prefix + legacyMigrationSuffix
}

func qualifyMigrationTable(d Dialect, resolved store.NormalizedTableOptions, base string) string {
	if resolved.Schema != "" {
		return QuoteIdent(d, resolved.Schema) + "." + QuoteIdent(d, base)
	}
	return base
}

func iamMigrations() []migration {
	return []migration{
		{
			version:    1,
			name:       "iam_core_v1",
			statements: coreV1DDL,
		},
		{
			version: 2,
			name:    "client_credentials_binding",
			statements: func(d Dialect, resolved store.NormalizedTableOptions) []ddlStatement {
				tbl := QualifyTable(d, resolved, "clients")
				return []ddlStatement{{sql: fmt.Sprintf("ALTER TABLE %s ADD COLUMN client_credentials_json TEXT NULL", tbl)}}
			},
			alreadyApplied: func(ctx context.Context, q rowQuerier, d Dialect, resolved store.NormalizedTableOptions) (bool, error) {
				return columnExists(ctx, q, d, resolved.Schema, resolved.Prefix+"clients", "client_credentials_json")
			},
		},
		{
			version: 3,
			name:    "resource_grant_constraints",
			statements: func(d Dialect, resolved store.NormalizedTableOptions) []ddlStatement {
				tbl := QualifyTable(d, resolved, "resource_grants")
				return []ddlStatement{{sql: fmt.Sprintf("ALTER TABLE %s ADD COLUMN constraint_json TEXT NULL", tbl)}}
			},
			alreadyApplied: func(ctx context.Context, q rowQuerier, d Dialect, resolved store.NormalizedTableOptions) (bool, error) {
				return columnExists(ctx, q, d, resolved.Schema, resolved.Prefix+"resource_grants", "constraint_json")
			},
		},
	}
}

// SchemaStatements returns the ordered, dialect-adapted DDL statements for all 18 IAM tables
// and secondary indexes using opts' validated SQL schema and table prefix.
func SchemaStatements(dialect Dialect, opts store.TableOptions) ([]string, error) {
	d := normalizeMigrationDialect(dialect)
	resolved, err := ValidateTableOptionsForDialect(d, opts)
	if err != nil {
		return nil, err
	}
	ddls := coreV1DDL(d, resolved)
	out := make([]string, len(ddls))
	for i, s := range ddls {
		out[i] = s.sql
	}
	return out, nil
}

// ApplyMigrations applies all pending versioned IAM migrations idempotently to db.
func ApplyMigrations(ctx context.Context, db *sql.DB, dialect Dialect, opts store.TableOptions) error {
	if db == nil {
		return errors.New("gormstore: nil *sql.DB")
	}
	d := normalizeMigrationDialect(dialect)
	resolved, err := ValidateTableOptionsForDialect(d, opts)
	if err != nil {
		return err
	}
	migBase := migrationBaseTableName(resolved.Prefix)
	migTable := qualifyMigrationTable(d, resolved, migBase)

	processMigMu.Lock()
	defer processMigMu.Unlock()

	if d == Postgres && resolved.Schema != "" {
		if _, err := db.ExecContext(ctx, `CREATE SCHEMA IF NOT EXISTS `+QuoteIdent(d, resolved.Schema)); err != nil {
			return fmt.Errorf("gormstore: ensure schema %s: %w", resolved.Schema, err)
		}
	}

	if _, err := db.ExecContext(ctx, migrationTableDDL(d, migTable)); err != nil {
		return fmt.Errorf("gormstore: ensure %s: %w", migTable, err)
	}

	// Smooth upgrade from v0.1.x "_<prefix>iam_migrations" table when present and new table is empty.
	if err := adoptLegacyMigrationsIfPresent(ctx, db, d, resolved, migTable); err != nil {
		return err
	}

	migs := iamMigrations()
	if IsMySQLFamily(d) {
		return applyMySQLFamily(ctx, db, d, resolved, migTable, migs)
	}
	return applyTransactional(ctx, db, d, resolved, migTable, migs)
}

func adoptLegacyMigrationsIfPresent(ctx context.Context, db *sql.DB, d Dialect, resolved store.NormalizedTableOptions, migTable string) error {
	cur, err := readMigrationVersion(ctx, db, migTable)
	if err != nil || cur > 0 {
		return err
	}
	legacyBase := legacyMigrationBaseTableName(resolved.Prefix)
	exists, err := tableExists(ctx, db, d, resolved.Schema, legacyBase)
	if err != nil || !exists {
		return err
	}
	legacyTable := qualifyMigrationTable(d, resolved, legacyBase)
	var copySQL string
	if IsMySQLFamily(d) {
		copySQL = fmt.Sprintf(`INSERT IGNORE INTO %s (version, name, applied_at) SELECT version, name, applied_at FROM %s WHERE version > 0`, migTable, legacyTable)
	} else {
		copySQL = fmt.Sprintf(`INSERT INTO %s (version, name, applied_at) SELECT version, name, applied_at FROM %s WHERE version > 0 ON CONFLICT (version) DO NOTHING`, migTable, legacyTable)
	}
	if _, err := db.ExecContext(ctx, copySQL); err != nil {
		return fmt.Errorf("gormstore: adopt legacy migrations from %s: %w", legacyTable, err)
	}
	return nil
}

func applyTransactional(ctx context.Context, db *sql.DB, d Dialect, resolved store.NormalizedTableOptions, migTable string, migs []migration) error {
	lockName := resolved.Schema + "." + resolved.Prefix + migrationLockSuffix
	for _, m := range migs {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("gormstore: begin migration v%d (%s): %w", m.version, m.name, err)
		}
		if err := applyStepInTx(ctx, tx, d, resolved, migTable, lockName, m); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("gormstore: commit migration v%d (%s): %w", m.version, m.name, err)
		}
	}
	return nil
}

func applyStepInTx(ctx context.Context, tx *sql.Tx, d Dialect, resolved store.NormalizedTableOptions, migTable, lockName string, m migration) error {
	if d == Postgres {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, lockName); err != nil {
			return fmt.Errorf("gormstore: pg advisory lock: %w", err)
		}
	}
	cur, err := readMigrationVersion(ctx, tx, migTable)
	if err != nil {
		return err
	}
	if m.version <= cur {
		return nil
	}
	stmts := m.statements(d, resolved)
	if m.alreadyApplied != nil {
		exists, err := m.alreadyApplied(ctx, tx, d, resolved)
		if err != nil {
			return fmt.Errorf("gormstore: inspect v%d (%s): %w", m.version, m.name, err)
		}
		if exists {
			stmts = nil
		}
	}
	for i, stmt := range stmts {
		if _, err := tx.ExecContext(ctx, stmt.sql); err != nil {
			return fmt.Errorf("gormstore: apply v%d (%s) stmt %d: %w", m.version, m.name, i+1, err)
		}
	}
	q := Rebind(d, `INSERT INTO `+migTable+` (version, name, applied_at) VALUES (?, ?, ?) ON CONFLICT (version) DO NOTHING`)
	if _, err := tx.ExecContext(ctx, q, m.version, m.name, time.Now().UTC()); err != nil {
		return fmt.Errorf("gormstore: record v%d (%s): %w", m.version, m.name, err)
	}
	return nil
}

func applyMySQLFamily(ctx context.Context, db *sql.DB, d Dialect, resolved store.NormalizedTableOptions, migTable string, migs []migration) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("gormstore: pin mysql conn: %w", err)
	}
	defer conn.Close()
	lockName := resolved.Prefix + migrationLockSuffix
	if d == MySQL || d == MariaDB {
		var got sql.NullInt64
		if err := conn.QueryRowContext(ctx, `SELECT GET_LOCK(?, 30)`, lockName).Scan(&got); err != nil {
			return fmt.Errorf("gormstore: mysql get_lock: %w", err)
		}
		if !got.Valid || got.Int64 != 1 {
			return errors.New("gormstore: failed to acquire mysql migration lock")
		}
		defer func() {
			_, _ = conn.ExecContext(context.WithoutCancel(ctx), `SELECT RELEASE_LOCK(?)`, lockName)
		}()
	} else if d == TiDB {
		// Seed a sentinel lock row (version=0) and hold a pessimistic row lock across migration steps.
		if _, err := conn.ExecContext(ctx, `INSERT IGNORE INTO `+migTable+` (version, name, applied_at) VALUES (0, '__lock__', ?)`, time.Now().UTC()); err != nil {
			return fmt.Errorf("gormstore: tidb seed migration lock: %w", err)
		}
		lockTx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("gormstore: tidb begin migration lock: %w", err)
		}
		var sentinel int
		if err := lockTx.QueryRowContext(ctx, `SELECT version FROM `+migTable+` WHERE version = 0 FOR UPDATE`).Scan(&sentinel); err != nil {
			_ = lockTx.Rollback()
			return fmt.Errorf("gormstore: tidb acquire migration lock: %w", err)
		}
		defer func() { _ = lockTx.Rollback() }()
	}
	cur, err := readMigrationVersion(ctx, conn, migTable)
	if err != nil {
		return err
	}
	for _, m := range migs {
		if m.version <= cur {
			continue
		}
		stmts := m.statements(d, resolved)
		if m.alreadyApplied != nil {
			exists, err := m.alreadyApplied(ctx, conn, d, resolved)
			if err != nil {
				return fmt.Errorf("gormstore: inspect v%d (%s): %w", m.version, m.name, err)
			}
			if exists {
				stmts = nil
			}
		}
		for i, stmt := range stmts {
			if stmt.indexName != "" {
				exists, idxErr := indexExistsMySQL(ctx, conn, stmt.tableName, stmt.indexName)
				if idxErr != nil {
					return fmt.Errorf("gormstore: inspect index %s: %w", stmt.indexName, idxErr)
				}
				if exists {
					continue
				}
			}
			if _, err := conn.ExecContext(ctx, stmt.sql); err != nil {
				return fmt.Errorf("gormstore: apply v%d (%s) stmt %d: %w", m.version, m.name, i+1, err)
			}
		}
		q := `INSERT IGNORE INTO ` + migTable + ` (version, name, applied_at) VALUES (?, ?, ?)`
		if _, err := conn.ExecContext(ctx, q, m.version, m.name, time.Now().UTC()); err != nil {
			return fmt.Errorf("gormstore: record v%d (%s): %w", m.version, m.name, err)
		}
		cur = m.version
	}
	return nil
}

func readMigrationVersion(ctx context.Context, q rowQuerier, migTable string) (int, error) {
	var ver sql.NullInt64
	if err := q.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM `+migTable+` WHERE version > 0`).Scan(&ver); err != nil {
		return 0, fmt.Errorf("gormstore: read migration version: %w", err)
	}
	if !ver.Valid {
		return 0, nil
	}
	return int(ver.Int64), nil
}

func tableExists(ctx context.Context, q rowQuerier, d Dialect, sqlSchema, table string) (bool, error) {
	switch d {
	case SQLite:
		var count int
		err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&count)
		return count > 0, err
	case Postgres:
		var count int
		var err error
		if sqlSchema != "" {
			err = q.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = $1 AND table_name = $2`, sqlSchema, table).Scan(&count)
		} else {
			err = q.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = $1`, table).Scan(&count)
		}
		return count > 0, err
	default:
		var count int
		err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ?`, table).Scan(&count)
		return count > 0, err
	}
}

func indexExistsMySQL(ctx context.Context, q rowQuerier, table, indexName string) (bool, error) {
	var count int
	err := q.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?`,
		table, indexName,
	).Scan(&count)
	return count > 0, err
}

func columnExists(ctx context.Context, q rowQuerier, d Dialect, sqlSchema, table, column string) (bool, error) {
	switch d {
	case SQLite:
		rows, err := q.QueryContext(ctx, `PRAGMA table_info(`+QuoteIdent(SQLite, table)+`)`)
		if err != nil {
			return false, err
		}
		defer rows.Close()
		for rows.Next() {
			var cid, notNull, pk int
			var name, colType string
			var dflt sql.NullString
			if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
				return false, err
			}
			if strings.EqualFold(name, column) {
				return true, nil
			}
		}
		return false, rows.Err()
	case Postgres:
		var count int
		var err error
		if sqlSchema != "" {
			err = q.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = $1 AND table_name = $2 AND column_name = $3`,
				sqlSchema, table, column,
			).Scan(&count)
		} else {
			err = q.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2`,
				table, column,
			).Scan(&count)
		}
		return count > 0, err
	default:
		var count int
		err := q.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?`,
			table, column,
		).Scan(&count)
		return count > 0, err
	}
}

func migrationTableDDL(d Dialect, migTable string) string {
	return fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
  version INTEGER PRIMARY KEY NOT NULL,
  name VARCHAR(128) NOT NULL,
  applied_at %s NOT NULL
)%s`, migTable, tsType(d), mysqlTableOptions(d))
}

func normalizeMigrationDialect(dialect Dialect) Dialect {
	d := NormalizeDialect(string(dialect))
	switch d {
	case Postgres, MySQL, MariaDB, TiDB, SQLite:
		return d
	default:
		return SQLite
	}
}

func tsType(d Dialect) string {
	switch d {
	case Postgres:
		return "TIMESTAMPTZ"
	case MySQL, MariaDB, TiDB:
		return "DATETIME(6)"
	default:
		return "DATETIME"
	}
}

func sha256ColType(d Dialect) string {
	switch d {
	case Postgres:
		return "VARCHAR(64)"
	case MySQL, MariaDB, TiDB:
		return "CHAR(64) CHARACTER SET ascii COLLATE ascii_bin"
	default:
		return "CHAR(64)"
	}
}

func asciiVarchar(d Dialect, width int) string {
	typ := fmt.Sprintf("VARCHAR(%d)", width)
	switch d {
	case Postgres:
		return typ + ` COLLATE "C"`
	case MySQL, MariaDB, TiDB:
		return typ + " CHARACTER SET ascii COLLATE ascii_bin"
	default:
		return typ
	}
}

func mysqlTableOptions(d Dialect) string {
	if IsMySQLFamily(d) {
		return " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
	}
	return ""
}

// coreV1DDL produces cross-5-dialect idempotent DDL for the 18 core IAM tables,
// staying 100% aligned with models.go as the single schema source of truth.
func coreV1DDL(d Dialect, resolved store.NormalizedTableOptions) []ddlStatement {
	p := resolved.Prefix
	ts := tsType(d)
	sha := sha256ColType(d)
	tokHashCol := asciiVarchar(d, 128)
	pathCol := asciiVarchar(d, 700)
	tblOpt := mysqlTableOptions(d)
	qKey := QuoteIdent(d, "key")
	qSystem := QuoteIdent(d, "system")
	qType := QuoteIdent(d, "type")
	qBuiltIn := QuoteIdent(d, "built_in")

	tbl := func(suffix string) string {
		return QualifyTable(d, resolved, suffix)
	}
	raw := func(sql string) ddlStatement { return ddlStatement{sql: sql} }
	createIdx := func(unique bool, suffix, tableSuffix, cols, partialWhere string) ddlStatement {
		kind := "INDEX"
		if unique {
			kind = "UNIQUE INDEX"
		}
		ifNotExists := "IF NOT EXISTS "
		if IsMySQLFamily(d) {
			ifNotExists = ""
		}
		name := "idx_" + p + suffix
		if unique {
			name = "ux_" + p + suffix
		}
		stmt := fmt.Sprintf("CREATE %s %s%s ON %s (%s)", kind, ifNotExists, name, tbl(tableSuffix), cols)
		if partialWhere != "" && (d == Postgres || d == SQLite) {
			stmt += " WHERE " + partialWhere
		}
		return ddlStatement{sql: stmt, indexName: name, tableName: p + tableSuffix}
	}

	scopePathIdxCols := "deleted_at_epoch, path"
	if d == Postgres {
		scopePathIdxCols = "deleted_at_epoch, path varchar_pattern_ops"
	} else if IsMySQLFamily(d) {
		scopePathIdxCols = "deleted_at_epoch, path(191)"
	}

	realmsTbl := tbl("realms")
	groupsTbl := tbl("groups")

	return []ddlStatement{
		// 1. realms
		raw(fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
  id VARCHAR(64) PRIMARY KEY NOT NULL,
  name VARCHAR(255) NOT NULL,
  description TEXT NOT NULL,
  %s BOOLEAN NOT NULL DEFAULT FALSE,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  root_scope_id VARCHAR(128) NOT NULL DEFAULT '',
  boundary_json TEXT NOT NULL,
  auth_policy_json TEXT NOT NULL,
  session_policy_json TEXT NOT NULL,
  metadata_json TEXT NOT NULL,
  retired_at %s NULL,
  created_at %s NOT NULL,
  updated_at %s NOT NULL
)%s`, realmsTbl, qSystem, ts, ts, ts, tblOpt)),

		// 2. scope_nodes
		raw(fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
  id VARCHAR(128) PRIMARY KEY NOT NULL,
  parent_id VARCHAR(128) NOT NULL DEFAULT '',
  path %s NOT NULL,
  depth INTEGER NOT NULL,
  kind VARCHAR(64) NOT NULL,
  slug VARCHAR(128) NOT NULL,
  name VARCHAR(255) NOT NULL,
  boundary_json TEXT NOT NULL,
  owner_id VARCHAR(128) NOT NULL DEFAULT '',
  attributes_json TEXT NOT NULL,
  deleted_at_epoch BIGINT NOT NULL DEFAULT 0,
  deleted_at %s NULL,
  created_at %s NOT NULL,
  updated_at %s NOT NULL
)%s`, tbl("scope_nodes"), pathCol, ts, ts, ts, tblOpt)),
		createIdx(true, "scope_slug", "scope_nodes", "deleted_at_epoch, parent_id, slug", ""),
		createIdx(false, "scope_path", "scope_nodes", scopePathIdxCols, ""),
		createIdx(false, "scope_kind", "scope_nodes", "deleted_at_epoch, kind, depth", ""),

		// 3. clients (composite PK (realm_id, id) matching memory & kv)
		raw(fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
  realm_id VARCHAR(64) NOT NULL,
  id VARCHAR(128) NOT NULL,
  name VARCHAR(255) NOT NULL,
  description TEXT NOT NULL,
  kind VARCHAR(32) NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  public BOOLEAN NOT NULL DEFAULT FALSE,
  require_pkce BOOLEAN NOT NULL DEFAULT TRUE,
  secret_hash VARCHAR(512) NOT NULL DEFAULT '',
  redirect_uris_json TEXT NOT NULL,
  allowed_scopes_json TEXT NOT NULL,
  workload_spiffe_uri VARCHAR(512) NULL,
  allowed_permissions_json TEXT NOT NULL,
  client_credentials_json TEXT NULL,
  metadata_json TEXT NOT NULL,
  revision BIGINT NOT NULL DEFAULT 1,
  created_at %s NOT NULL,
  updated_at %s NOT NULL,
  PRIMARY KEY (realm_id, id),
  CONSTRAINT fk_%scli_r FOREIGN KEY (realm_id) REFERENCES %s(id) ON DELETE RESTRICT
)%s`, tbl("clients"), ts, ts, p, realmsTbl, tblOpt)),
		createIdx(true, "cli_spiffe", "clients", "workload_spiffe_uri", ""),

		// 4. auth_tokens
		raw(fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
  token_hash %s NOT NULL,
  kind VARCHAR(32) NOT NULL,
  realm_id VARCHAR(64) NOT NULL,
  account_id VARCHAR(128) NOT NULL,
  client_id VARCHAR(128) NOT NULL DEFAULT '',
  payload_json TEXT NOT NULL,
  expires_at %s NOT NULL,
  revoked_at %s NULL,
  created_at %s NOT NULL,
  PRIMARY KEY (token_hash, kind),
  CONSTRAINT fk_%stok_r FOREIGN KEY (realm_id) REFERENCES %s(id) ON DELETE RESTRICT
)%s`, tbl("auth_tokens"), tokHashCol, ts, ts, ts, p, realmsTbl, tblOpt)),
		createIdx(false, "tok_owner", "auth_tokens", "realm_id, account_id, kind", ""),
		createIdx(false, "tok_exp", "auth_tokens", "expires_at", ""),

		// 5. identity_providers
		raw(fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
  realm_id VARCHAR(64) NOT NULL,
  id VARCHAR(128) NOT NULL,
  name VARCHAR(255) NOT NULL,
  kind VARCHAR(32) NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  auto_register BOOLEAN NOT NULL DEFAULT FALSE,
  default_role_ids_json TEXT NOT NULL,
  config_cipher TEXT NOT NULL,
  public_config_json TEXT NOT NULL,
  created_at %s NOT NULL,
  updated_at %s NOT NULL,
  PRIMARY KEY (realm_id, id),
  CONSTRAINT fk_%sidp_r FOREIGN KEY (realm_id) REFERENCES %s(id) ON DELETE RESTRICT
)%s`, tbl("identity_providers"), ts, ts, p, realmsTbl, tblOpt)),

		// 6. accounts
		raw(fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
  id VARCHAR(128) PRIMARY KEY NOT NULL,
  realm_id VARCHAR(64) NOT NULL,
  kind VARCHAR(32) NOT NULL,
  username VARCHAR(128) NULL,
  email VARCHAR(255) NOT NULL,
  display_name VARCHAR(255) NOT NULL,
  avatar_url VARCHAR(512) NOT NULL DEFAULT '',
  admin_state VARCHAR(24) NOT NULL DEFAULT 'enabled',
  attributes_json TEXT NOT NULL,
  last_login_at %s NULL,
  last_login_ip VARCHAR(128) NOT NULL DEFAULT '',
  last_login_method VARCHAR(64) NOT NULL DEFAULT '',
  failed_login_attempts INTEGER NOT NULL DEFAULT 0,
  last_login_failure_at %s NULL,
  locked_until %s NULL,
  expires_at %s NULL,
  created_at %s NOT NULL,
  updated_at %s NOT NULL,
  CONSTRAINT fk_%sacc_r FOREIGN KEY (realm_id) REFERENCES %s(id) ON DELETE RESTRICT
)%s`, tbl("accounts"), ts, ts, ts, ts, ts, ts, p, realmsTbl, tblOpt)),
		createIdx(true, "acc_r_email", "accounts", "realm_id, email", ""),
		createIdx(true, "acc_r_user", "accounts", "realm_id, username", ""),
		createIdx(false, "acc_r_sk", "accounts", "realm_id, admin_state, kind, id", ""),

		// 7. credentials
		raw(fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
  id VARCHAR(128) PRIMARY KEY NOT NULL,
  realm_id VARCHAR(64) NOT NULL,
  account_id VARCHAR(128) NOT NULL,
  %s VARCHAR(32) NOT NULL,
  name VARCHAR(255) NOT NULL DEFAULT '',
  prefix VARCHAR(64) NOT NULL DEFAULT '',
  secret_hash TEXT NOT NULL,
  token_lookup_hash VARCHAR(160) NULL,
  scope_id VARCHAR(128) NOT NULL DEFAULT '',
  permissions_json TEXT NOT NULL,
  expires_at %s NULL,
  revoked_at %s NULL,
  last_used_at %s NULL,
  created_at %s NOT NULL,
  CONSTRAINT fk_%scred_r FOREIGN KEY (realm_id) REFERENCES %s(id) ON DELETE RESTRICT
)%s`, tbl("credentials"), qType, ts, ts, ts, ts, p, realmsTbl, tblOpt)),
		createIdx(false, "cred_lkp", "credentials", "realm_id, account_id, "+qType, ""),
		createIdx(true, "cred_tok", "credentials", "token_lookup_hash", ""),
		createIdx(false, "cred_sc", "credentials", "scope_id", ""),

		// 8. external_identities
		raw(fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
  id %s PRIMARY KEY NOT NULL,
  realm_id VARCHAR(64) NOT NULL,
  provider_id VARCHAR(128) NOT NULL,
  issuer VARCHAR(255) NOT NULL,
  subject VARCHAR(255) NOT NULL,
  account_id VARCHAR(128) NOT NULL,
  email VARCHAR(255) NOT NULL DEFAULT '',
  email_verified BOOLEAN NOT NULL DEFAULT FALSE,
  created_at %s NOT NULL,
  CONSTRAINT fk_%sext_r FOREIGN KEY (realm_id) REFERENCES %s(id) ON DELETE RESTRICT
)%s`, tbl("external_identities"), sha, ts, p, realmsTbl, tblOpt)),
		createIdx(false, "ext_r_acc", "external_identities", "realm_id, account_id", ""),

		// 9. sessions
		raw(fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
  id VARCHAR(128) PRIMARY KEY NOT NULL,
  realm_id VARCHAR(64) NOT NULL,
  account_id VARCHAR(128) NOT NULL,
  client_id VARCHAR(128) NOT NULL DEFAULT '',
  binding_key VARCHAR(160) NOT NULL DEFAULT '',
  token_hash %s NOT NULL,
  ip VARCHAR(128) NOT NULL DEFAULT '',
  user_agent VARCHAR(512) NOT NULL DEFAULT '',
  last_seen_at %s NULL,
  expires_at %s NOT NULL,
  revoked_at %s NULL,
  created_at %s NOT NULL,
  CONSTRAINT fk_%ssess_r FOREIGN KEY (realm_id) REFERENCES %s(id) ON DELETE RESTRICT
)%s`, tbl("sessions"), tokHashCol, ts, ts, ts, ts, p, realmsTbl, tblOpt)),
		createIdx(true, "sess_tok", "sessions", "token_hash", ""),
		createIdx(false, "sess_acc", "sessions", "realm_id, account_id, created_at DESC, id", ""),
		createIdx(false, "sess_bnd", "sessions", "realm_id, binding_key, account_id", ""),
		createIdx(false, "sess_exp", "sessions", "expires_at", ""),

		// 10. invitations
		raw(fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
  id VARCHAR(128) PRIMARY KEY NOT NULL,
  realm_id VARCHAR(64) NOT NULL,
  scope_id VARCHAR(128) NOT NULL,
  email VARCHAR(255) NOT NULL DEFAULT '',
  account_id VARCHAR(128) NOT NULL DEFAULT '',
  role_id VARCHAR(128) NOT NULL DEFAULT '',
  role_digest VARCHAR(128) NOT NULL DEFAULT '',
  token_hash %s NOT NULL,
  invited_by VARCHAR(128) NOT NULL DEFAULT '',
  max_uses INTEGER NOT NULL,
  used_count INTEGER NOT NULL DEFAULT 0,
  status VARCHAR(32) NOT NULL,
  issued_at %s NOT NULL,
  expires_at %s NOT NULL,
  revoked_at %s NULL,
  CONSTRAINT fk_%sinv_r FOREIGN KEY (realm_id) REFERENCES %s(id) ON DELETE RESTRICT
)%s`, tbl("invitations"), tokHashCol, ts, ts, ts, p, realmsTbl, tblOpt)),
		createIdx(true, "inv_tok", "invitations", "token_hash", ""),
		createIdx(false, "inv_rs", "invitations", "realm_id, scope_id, status", ""),
		createIdx(false, "inv_sc", "invitations", "scope_id", ""),
		createIdx(false, "inv_ra", "invitations", "realm_id, account_id", ""),
		createIdx(false, "inv_rr", "invitations", "realm_id, role_id, status, expires_at", ""),
		createIdx(false, "inv_role", "invitations", "role_id, status, expires_at", ""),
		createIdx(false, "inv_exp", "invitations", "expires_at", ""),

		// 11. groups
		raw(fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
  id VARCHAR(128) PRIMARY KEY NOT NULL,
  realm_id VARCHAR(64) NOT NULL,
  scope_id VARCHAR(128) NOT NULL,
  parent_id VARCHAR(128) NOT NULL DEFAULT '',
  name VARCHAR(255) NOT NULL,
  description TEXT NOT NULL,
  created_at %s NOT NULL,
  updated_at %s NOT NULL,
  CONSTRAINT fk_%sgrp_r FOREIGN KEY (realm_id) REFERENCES %s(id) ON DELETE RESTRICT
)%s`, groupsTbl, ts, ts, p, realmsTbl, tblOpt)),
		createIdx(false, "grp_rs", "groups", "realm_id, scope_id", ""),
		createIdx(false, "grp_sc", "groups", "scope_id", ""),
		createIdx(false, "grp_rp", "groups", "realm_id, parent_id", ""),

		// 12. group_members
		raw(fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
  group_id VARCHAR(128) NOT NULL,
  account_id VARCHAR(128) NOT NULL,
  created_at %s NOT NULL,
  PRIMARY KEY (group_id, account_id),
  CONSTRAINT fk_%sgmem_g FOREIGN KEY (group_id) REFERENCES %s(id) ON DELETE CASCADE
)%s`, tbl("group_members"), ts, p, groupsTbl, tblOpt)),
		createIdx(false, "gmem_acc", "group_members", "account_id", ""),

		// 13. policy_roles
		raw(fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
  id VARCHAR(128) PRIMARY KEY NOT NULL,
  realm_id VARCHAR(64) NOT NULL DEFAULT '',
  scope_id VARCHAR(128) NOT NULL,
  system_realm_only BOOLEAN NOT NULL DEFAULT FALSE,
  allowed_scope_kinds_json TEXT NOT NULL,
  name VARCHAR(255) NOT NULL,
  description TEXT NOT NULL,
  %s BOOLEAN NOT NULL DEFAULT FALSE,
  inherits_from VARCHAR(128) NOT NULL DEFAULT '',
  rules_json TEXT NOT NULL,
  condition_json TEXT NOT NULL,
  created_at %s NOT NULL,
  updated_at %s NOT NULL
)%s`, tbl("policy_roles"), qBuiltIn, ts, ts, tblOpt)),
		createIdx(false, "prole_rs", "policy_roles", "realm_id, scope_id, system_realm_only", ""),
		createIdx(false, "prole_sc", "policy_roles", "scope_id", ""),
		createIdx(false, "prole_inh", "policy_roles", "inherits_from", ""),

		// 14. policy_bindings
		raw(fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
  id VARCHAR(128) PRIMARY KEY NOT NULL,
  scope_id VARCHAR(128) NOT NULL,
  realm_id VARCHAR(64) NOT NULL,
  subject_type VARCHAR(32) NOT NULL,
  subject_id VARCHAR(128) NOT NULL,
  role_id VARCHAR(128) NOT NULL,
  inheritable BOOLEAN NOT NULL DEFAULT FALSE,
  starts_at %s NULL,
  expires_at %s NULL,
  reason TEXT NOT NULL,
  created_at %s NOT NULL
)%s`, tbl("policy_bindings"), ts, ts, ts, tblOpt)),
		createIdx(true, "pbind", "policy_bindings", "realm_id, scope_id, subject_type, subject_id, role_id", ""),
		createIdx(false, "pbind_sc", "policy_bindings", "scope_id", ""),
		createIdx(false, "pbind_rs", "policy_bindings", "realm_id, subject_type, subject_id", ""),
		createIdx(false, "pbind_rr", "policy_bindings", "realm_id, role_id", ""),
		createIdx(false, "pbind_rl", "policy_bindings", "role_id", ""),
		createIdx(false, "pbind_ex", "policy_bindings", "expires_at", "expires_at IS NOT NULL"),

		// 15. resource_grants
		raw(fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
  id VARCHAR(128) PRIMARY KEY NOT NULL,
  scope_id VARCHAR(128) NOT NULL,
  realm_id VARCHAR(64) NOT NULL,
  resource_type VARCHAR(64) NOT NULL,
  resource_id VARCHAR(191) NOT NULL,
  subject_type VARCHAR(32) NOT NULL,
  subject_id VARCHAR(128) NOT NULL,
  action VARCHAR(128) NOT NULL,
  effect VARCHAR(16) NOT NULL,
  constraint_json TEXT NULL,
  starts_at %s NULL,
  expires_at %s NULL,
  reason TEXT NOT NULL,
  created_at %s NOT NULL
)%s`, tbl("resource_grants"), ts, ts, ts, tblOpt)),
		createIdx(true, "rgrant", "resource_grants", "realm_id, scope_id, resource_type, resource_id, subject_type, subject_id, action", ""),
		createIdx(false, "rgr_res", "resource_grants", "realm_id, scope_id, resource_type, resource_id", ""),
		createIdx(false, "rgr_sc", "resource_grants", "scope_id", ""),
		createIdx(false, "rgr_sub", "resource_grants", "realm_id, subject_type, subject_id", ""),
		createIdx(false, "rgr_ex", "resource_grants", "expires_at", "expires_at IS NOT NULL"),

		// 16. audit_events (immutable history, no FK on realm/scope)
		raw(fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
  id VARCHAR(128) PRIMARY KEY NOT NULL,
  occurred_at %s NOT NULL,
  realm_id VARCHAR(64) NOT NULL,
  actor_id VARCHAR(128) NOT NULL,
  actor_name VARCHAR(255) NOT NULL,
  ip VARCHAR(128) NOT NULL DEFAULT '',
  request_id VARCHAR(128) NOT NULL DEFAULT '',
  scope_id VARCHAR(128) NOT NULL,
  resource_type VARCHAR(64) NOT NULL DEFAULT '',
  resource_id VARCHAR(128) NOT NULL DEFAULT '',
  action VARCHAR(128) NOT NULL,
  target VARCHAR(255) NOT NULL DEFAULT '',
  result VARCHAR(32) NOT NULL,
  before_json TEXT NOT NULL,
  after_json TEXT NOT NULL
)%s`, tbl("audit_events"), ts, tblOpt)),
		createIdx(false, "aud_rt", "audit_events", "realm_id, occurred_at DESC, id DESC", ""),
		createIdx(false, "aud_rst", "audit_events", "realm_id, scope_id, occurred_at DESC, id DESC", ""),
		createIdx(false, "aud_rat", "audit_events", "realm_id, actor_id, occurred_at DESC", ""),
		createIdx(false, "aud_rrt", "audit_events", "realm_id, resource_type, resource_id, occurred_at DESC", ""),
		createIdx(false, "aud_t", "audit_events", "occurred_at", ""),

		// 17. login_events (immutable authentication trail)
		raw(fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
  id VARCHAR(128) PRIMARY KEY NOT NULL,
  realm_id VARCHAR(64) NOT NULL,
  account_id VARCHAR(128) NOT NULL DEFAULT '',
  session_id VARCHAR(128) NOT NULL DEFAULT '',
  identifier VARCHAR(255) NOT NULL DEFAULT '',
  occurred_at %s NOT NULL,
  ip VARCHAR(128) NOT NULL DEFAULT '',
  method VARCHAR(32) NOT NULL,
  result VARCHAR(32) NOT NULL,
  failure_reason VARCHAR(128) NOT NULL DEFAULT '',
  user_agent VARCHAR(512) NOT NULL DEFAULT ''
)%s`, tbl("login_events"), ts, tblOpt)),
		createIdx(false, "lgn_rt", "login_events", "realm_id, occurred_at DESC, id DESC", ""),
		createIdx(false, "lgn_ra", "login_events", "realm_id, account_id, occurred_at DESC", ""),
		createIdx(false, "lgn_ri", "login_events", "realm_id, ip, occurred_at DESC", ""),
		createIdx(false, "lgn_t", "login_events", "occurred_at", ""),

		// 18. sys_kv
		raw(fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
  %s VARCHAR(128) PRIMARY KEY NOT NULL,
  int_val BIGINT NOT NULL DEFAULT 0,
  value_json TEXT NOT NULL,
  updated_at %s NOT NULL
)%s`, tbl("sys_kv"), qKey, ts, tblOpt)),
	}
}
