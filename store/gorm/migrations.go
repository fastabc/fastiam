package gormstore

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	"github.com/fastabc/fastiam/store"
)

// CurrentSchemaVersion identifies the fresh IAM schema baseline.
const CurrentSchemaVersion = 1

const schemaVersionKey = "meta:schema_version"

type schemaDB interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func schemaOptions(d Dialect, opts store.TableOptions) (Dialect, store.NormalizedTableOptions, error) {
	d = NormalizeDialect(string(d))
	switch d {
	case "":
		d = SQLite
	case SQLite, Postgres, MySQL, MariaDB, TiDB:
	default:
		return "", store.NormalizedTableOptions{}, fmt.Errorf("%w: unsupported SQL dialect %q", domain.ErrInvalid, d)
	}
	resolved, err := ValidateTableOptionsForDialect(d, opts)
	return d, resolved, err
}

// SchemaStatements returns the complete fresh IAM baseline for a host-managed
// initializer, including seed rows and the final schema version marker.
// Execute it only in a fresh namespace with exclusive initialization ownership.
// Use ApplyMigrations for idempotent, guarded initialization.
func SchemaStatements(dialect Dialect, opts store.TableOptions) ([]string, error) {
	d, resolved, err := schemaOptions(dialect, opts)
	if err != nil {
		return nil, err
	}
	return schemaV1Statements(d, resolved), nil
}

func schemaV1Statements(d Dialect, resolved store.NormalizedTableOptions) []string {
	out := schemaV1DDL(d, resolved)
	sys := QualifyTable(d, resolved, "sys_kv")
	now := "CURRENT_TIMESTAMP"
	if IsMySQLFamily(d) {
		now = "UTC_TIMESTAMP(6)"
	}
	seedMeta := func(key string, version int) string {
		return fmt.Sprintf("INSERT INTO %s (%s, int_val, value_json, updated_at) VALUES ('%s', %d, '{}', %s)", sys, QuoteIdent(d, "key"), key, version, now)
	}
	root := authz.RootScopeID
	return append(out,
		seedMeta(sysKeyPolicyVersion, 1),
		fmt.Sprintf("INSERT INTO %s (id, parent_id, path, depth, kind, slug, name, boundary_json, owner_id, attributes_json, deleted_at_epoch, created_at, updated_at) VALUES ('%s', '', '/%s', 0, 'platform', '%s', 'Root', '[]', '', '{}', 0, %s, %s)", QualifyTable(d, resolved, "scope_nodes"), root, root, root, now, now),
		seedMeta(schemaVersionKey, CurrentSchemaVersion),
	)
}

// ApplyMigrations initializes the current baseline exactly once. A legacy,
// incomplete or incompatible IAM namespace is rejected, never adopted or
// upgraded. MySQL-family DDL is not transactional; failed initialization may
// leave unmarked tables that must be handled explicitly by the host.
func ApplyMigrations(ctx context.Context, db *sql.DB, dialect Dialect, opts store.TableOptions) error {
	if db == nil {
		return errors.New("gormstore: nil *sql.DB")
	}
	d, resolved, err := schemaOptions(dialect, opts)
	if err != nil {
		return err
	}
	switch d {
	case SQLite:
		return initializeSQLite(ctx, db, resolved)
	case Postgres:
		return initializePostgres(ctx, db, resolved)
	default:
		return initializeMySQLFamily(ctx, db, d, resolved)
	}
}

// VerifySchema checks the version marker and presence of the canonical IAM
// tables without writing to the database. It is not a complete physical DDL
// audit; legacy and unmarked namespaces are rejected.
func VerifySchema(ctx context.Context, db *sql.DB, dialect Dialect, opts store.TableOptions) error {
	if db == nil {
		return errors.New("gormstore: nil *sql.DB")
	}
	d, resolved, err := schemaOptions(dialect, opts)
	if err != nil {
		return err
	}
	ready, err := schemaReady(ctx, db, d, resolved)
	if err != nil {
		return err
	}
	if !ready {
		return errors.New("gormstore: schema is not initialized")
	}
	return nil
}

// schemaReady distinguishes an empty IAM namespace from a complete, explicitly
// initialized schema. Unrelated host tables do not prevent initialization.
func schemaReady(ctx context.Context, q schemaDB, d Dialect, resolved store.NormalizedTableOptions) (bool, error) {
	legacy := []string{"_" + resolved.Prefix + "migrations", "_" + resolved.Prefix + "iam_migrations"}
	names := make([]string, 0, len(modelTableSuffixes)+len(legacy))
	for _, suffix := range modelTableSuffixes {
		names = append(names, resolved.Prefix+suffix)
	}
	sort.Strings(names)
	coreCount := len(names)
	names = append(names, legacy...)
	args := make([]any, 0, len(names)+1)
	var query string
	switch d {
	case SQLite:
		query = "SELECT name, type FROM sqlite_master WHERE type IN ('table','view') AND name IN ("
	case Postgres:
		query = "SELECT table_name, table_type FROM information_schema.tables WHERE table_schema = "
		if resolved.Schema == "" {
			query += "current_schema()"
		} else {
			query += "?"
			args = append(args, resolved.Schema)
		}
		query += " AND table_name IN ("
	default:
		query = "SELECT table_name, table_type FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name IN ("
	}
	query += strings.TrimSuffix(strings.Repeat("?,", len(names)), ",") + ")"
	for _, name := range names {
		args = append(args, name)
	}
	rows, err := q.QueryContext(ctx, Rebind(d, query), args...)
	if err != nil {
		return false, fmt.Errorf("gormstore: inspect schema namespace (%s): %w", d, err)
	}
	present := make(map[string]bool, len(names))
	for rows.Next() {
		var name, kind string
		if err := rows.Scan(&name, &kind); err != nil {
			_ = rows.Close()
			return false, err
		}
		present[name] = kind == "table" || kind == "BASE TABLE"
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return false, err
	}
	if err := rows.Close(); err != nil {
		return false, err
	}
	for _, name := range legacy {
		if _, found := present[name]; found {
			return false, errors.New("gormstore: legacy migration namespace is incompatible with the current schema")
		}
	}
	if len(present) == 0 {
		return false, nil
	}
	for _, name := range names[:coreCount] {
		if !present[name] {
			return false, fmt.Errorf("gormstore: incomplete or incompatible schema: missing table %s", name)
		}
	}
	var version int64
	markerQuery := fmt.Sprintf("SELECT int_val FROM %s WHERE %s = ?", QualifyTable(d, resolved, "sys_kv"), QuoteIdent(d, "key"))
	if err := q.QueryRowContext(ctx, Rebind(d, markerQuery), schemaVersionKey).Scan(&version); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, errors.New("gormstore: existing schema has no initialization marker")
		}
		return false, fmt.Errorf("gormstore: read schema marker: %w", err)
	}
	if version != CurrentSchemaVersion {
		return false, fmt.Errorf("gormstore: schema version %d does not match expected %d", version, CurrentSchemaVersion)
	}
	return true, nil
}

func initializeSchema(ctx context.Context, q schemaDB, d Dialect, resolved store.NormalizedTableOptions) error {
	ready, err := schemaReady(ctx, q, d, resolved)
	if err != nil || ready {
		return err
	}
	if d == Postgres && resolved.Schema != "" {
		if _, err := q.ExecContext(ctx, "CREATE SCHEMA IF NOT EXISTS "+QuoteIdent(d, resolved.Schema)); err != nil {
			return fmt.Errorf("gormstore: ensure schema: %w", err)
		}
	}
	for i, stmt := range schemaV1Statements(d, resolved) {
		if _, err := q.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("gormstore: initialize schema v%d statement %d: %w", CurrentSchemaVersion, i+1, err)
		}
	}
	return nil
}

func discardSQLConn(conn *sql.Conn) {
	_ = conn.Raw(func(any) error { return driver.ErrBadConn })
}

// rollbackSQLite never returns a connection with uncertain transaction state
// to the host pool. Cleanup must outlive a canceled request, but stay bounded.
func rollbackSQLite(ctx context.Context, conn *sql.Conn) error {
	clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := conn.ExecContext(clean, "ROLLBACK"); err != nil {
		discardSQLConn(conn)
		return fmt.Errorf("gormstore: rollback SQLite transaction: %w", err)
	}
	return nil
}

func initializeSQLite(ctx context.Context, db *sql.DB, resolved store.NormalizedTableOptions) (err error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			if cleanupErr := rollbackSQLite(ctx, conn); cleanupErr != nil {
				err = errors.Join(err, cleanupErr)
			}
		}
	}()
	if err := initializeSchema(ctx, conn, SQLite, resolved); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return err
	}
	committed = true
	return nil
}

func initializePostgres(ctx context.Context, db *sql.DB, resolved store.NormalizedTableOptions) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	schema := resolved.Schema
	if schema == "" {
		if err := tx.QueryRowContext(ctx, "SELECT current_schema()").Scan(&schema); err != nil {
			return fmt.Errorf("gormstore: resolve default schema: %w", err)
		}
	}
	// Serialize initialization even when multiple prefixes create one schema.
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", "fastiam:init:"+schema); err != nil {
		return fmt.Errorf("gormstore: acquire schema lock: %w", err)
	}
	if err := initializeSchema(ctx, tx, Postgres, resolved); err != nil {
		return err
	}
	return tx.Commit()
}

func initializeMySQLFamily(ctx context.Context, db *sql.DB, d Dialect, resolved store.NormalizedTableOptions) (err error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	var name string
	if err := conn.QueryRowContext(ctx, "SELECT DATABASE()").Scan(&name); err != nil {
		return fmt.Errorf("gormstore: resolve database: %w", err)
	}
	sum := sha256.Sum256([]byte(name + ":" + resolved.Prefix))
	lock := "fastiam_init_" + hex.EncodeToString(sum[:24])
	var acquired sql.NullInt64
	if err := conn.QueryRowContext(ctx, "SELECT GET_LOCK(?, 30)", lock).Scan(&acquired); err != nil {
		discardSQLConn(conn)
		return fmt.Errorf("gormstore: acquire schema lock: %w", err)
	}
	if !acquired.Valid || acquired.Int64 != 1 {
		return errors.New("gormstore: failed to acquire schema lock")
	}
	// MySQL, MariaDB and TiDB (6.1+) advisory locks survive DDL's implicit
	// commits. Release using the same connection, even after cancellation.
	defer func() {
		clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		var released sql.NullInt64
		releaseErr := conn.QueryRowContext(clean, "SELECT RELEASE_LOCK(?)", lock).Scan(&released)
		if releaseErr == nil && (!released.Valid || released.Int64 != 1) {
			releaseErr = errors.New("schema lock not released")
		}
		if releaseErr != nil {
			discardSQLConn(conn)
			err = errors.Join(err, fmt.Errorf("gormstore: release schema lock: %w", releaseErr))
		}
	}()
	return initializeSchema(ctx, conn, d, resolved)
}
