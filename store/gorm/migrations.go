package gormstore

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/fastabc/fastiam/store"
)

const migrationLockSuffix = "migrations"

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
		{
			version: 4,
			name:    "audit_events_ip_index",
			statements: func(d Dialect, resolved store.NormalizedTableOptions) []ddlStatement {
				tbl := QualifyTable(d, resolved, "audit_events")
				name := "idx_" + resolved.Prefix + "aud_ri"
				ifNotExists := "IF NOT EXISTS "
				if IsMySQLFamily(d) {
					ifNotExists = ""
				}
				return []ddlStatement{{
					sql:       fmt.Sprintf("CREATE INDEX %s%s ON %s (realm_id, ip, occurred_at DESC)", ifNotExists, name, tbl),
					indexName: name,
					tableName: resolved.Prefix + "audit_events",
				}}
			},
			alreadyApplied: func(ctx context.Context, q rowQuerier, d Dialect, resolved store.NormalizedTableOptions) (bool, error) {
				return indexExists(ctx, q, d, resolved.Schema, resolved.Prefix+"audit_events", "idx_"+resolved.Prefix+"aud_ri")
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

	migs := iamMigrations()
	if IsMySQLFamily(d) {
		return applyMySQLFamily(ctx, db, d, resolved, migTable, migs)
	}
	return applyTransactional(ctx, db, d, resolved, migTable, migs)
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

func mysqlMigrationLockName(ctx context.Context, conn *sql.Conn, prefix string) (string, error) {
	var dbName sql.NullString
	if err := conn.QueryRowContext(ctx, `SELECT DATABASE()`).Scan(&dbName); err != nil {
		return "", fmt.Errorf("gormstore: read mysql database name: %w", err)
	}
	raw := dbName.String + ":" + prefix + migrationLockSuffix
	if len(raw) <= 64 {
		return raw, nil
	}
	sum := sha256.Sum256([]byte(raw))
	return "fastiam_mig_" + hex.EncodeToString(sum[:24]), nil
}

func applyMySQLFamily(ctx context.Context, db *sql.DB, d Dialect, resolved store.NormalizedTableOptions, migTable string, migs []migration) error {
	if d == TiDB {
		// Seed sentinel lock row and run each step inside a single transaction connection
		// so MaxOpenConns == 1 pools cannot deadlock acquiring a second connection.
		if _, err := db.ExecContext(ctx, `INSERT IGNORE INTO `+migTable+` (version, name, applied_at) VALUES (0, '__lock__', ?)`, time.Now().UTC()); err != nil {
			return fmt.Errorf("gormstore: tidb seed migration lock: %w", err)
		}
		for _, m := range migs {
			lockTx, err := db.BeginTx(ctx, nil)
			if err != nil {
				return fmt.Errorf("gormstore: tidb begin migration v%d (%s): %w", m.version, m.name, err)
			}
			var sentinel int
			if err := lockTx.QueryRowContext(ctx, `SELECT version FROM `+migTable+` WHERE version = 0 FOR UPDATE`).Scan(&sentinel); err != nil {
				_ = lockTx.Rollback()
				return fmt.Errorf("gormstore: tidb acquire migration lock: %w", err)
			}
			cur, err := readMigrationVersion(ctx, lockTx, migTable)
			if err != nil {
				_ = lockTx.Rollback()
				return err
			}
			if m.version <= cur {
				_ = lockTx.Rollback()
				continue
			}
			stmts := m.statements(d, resolved)
			if m.alreadyApplied != nil {
				exists, err := m.alreadyApplied(ctx, lockTx, d, resolved)
				if err != nil {
					_ = lockTx.Rollback()
					return fmt.Errorf("gormstore: inspect v%d (%s): %w", m.version, m.name, err)
				}
				if exists {
					stmts = nil
				}
			}
			for i, stmt := range stmts {
				if stmt.indexName != "" {
					exists, idxErr := indexExistsMySQL(ctx, lockTx, stmt.tableName, stmt.indexName)
					if idxErr != nil {
						_ = lockTx.Rollback()
						return fmt.Errorf("gormstore: inspect index %s: %w", stmt.indexName, idxErr)
					}
					if exists {
						continue
					}
				}
				if _, err := lockTx.ExecContext(ctx, stmt.sql); err != nil {
					_ = lockTx.Rollback()
					return fmt.Errorf("gormstore: apply v%d (%s) stmt %d: %w", m.version, m.name, i+1, err)
				}
			}
			q := `INSERT IGNORE INTO ` + migTable + ` (version, name, applied_at) VALUES (?, ?, ?)`
			if _, err := lockTx.ExecContext(ctx, q, m.version, m.name, time.Now().UTC()); err != nil {
				_ = lockTx.Rollback()
				return fmt.Errorf("gormstore: record v%d (%s): %w", m.version, m.name, err)
			}
			if err := lockTx.Commit(); err != nil {
				return fmt.Errorf("gormstore: commit v%d (%s): %w", m.version, m.name, err)
			}
		}
		return nil
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("gormstore: pin mysql conn: %w", err)
	}
	defer conn.Close()
	lockName, err := mysqlMigrationLockName(ctx, conn, resolved.Prefix)
	if err != nil {
		return err
	}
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

func indexExists(ctx context.Context, q rowQuerier, d Dialect, sqlSchema, table, indexName string) (bool, error) {
	switch d {
	case SQLite:
		rows, err := q.QueryContext(ctx, `PRAGMA index_list(`+QuoteIdent(SQLite, table)+`)`)
		if err != nil {
			return false, err
		}
		defer rows.Close()
		for rows.Next() {
			var seq int
			var name string
			var unique int
			var origin string
			var partial int
			if err := rows.Scan(&seq, &name, &unique, &origin, &partial); err != nil {
				return false, err
			}
			if strings.EqualFold(name, indexName) {
				return true, nil
			}
		}
		return false, rows.Err()
	case Postgres:
		var count int
		var err error
		if sqlSchema != "" {
			err = q.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM pg_indexes WHERE schemaname = $1 AND tablename = $2 AND indexname = $3`,
				sqlSchema, table, indexName,
			).Scan(&count)
		} else {
			err = q.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM pg_indexes WHERE schemaname = current_schema() AND tablename = $1 AND indexname = $2`,
				table, indexName,
			).Scan(&count)
		}
		return count > 0, err
	default:
		return indexExistsMySQL(ctx, q, table, indexName)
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
