package gormstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	"github.com/fastabc/fastiam/store"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

var _ store.Store = (*Store)(nil)

var lastDeletedEpoch atomic.Int64

// Options configures a GORM-backed IAM Store.
type Options struct {
	Dialect     Dialect
	Table       store.TableOptions
	Adapter     DialectAdapter
	AutoMigrate bool
	PrepareStmt bool
	LogLevel    logger.LogLevel
	Owned       bool
}

// Store implements all 12 fastiam/store.Store ports over GORM with configurable table prefixing and SQL schema.
type Store struct {
	db          *gorm.DB
	dialect     Dialect
	adapter     DialectAdapter
	schema      string
	prefix      string
	owned       bool
	transaction bool
	fence       *policyFence
	writeTx     bool // WithTx only: read-only snapshots must never issue FOR UPDATE.
}

// Open opens a Store using dialector. Close releases the underlying *sql.DB only when opts.Owned is true.
func Open(dialector gorm.Dialector, opts Options) (*Store, error) {
	if dialector == nil {
		return nil, errors.New("gormstore: nil dialector")
	}
	dialect := NormalizeDialect(string(opts.Dialect))
	if dialect == "" {
		dialect = NormalizeDialect(dialector.Name())
	}
	if dialect == "" {
		dialect = SQLite
	}
	resolved, err := ValidateTableOptionsForDialect(dialect, opts.Table)
	if err != nil {
		return nil, err
	}
	lvl := opts.LogLevel
	if lvl == 0 {
		lvl = logger.Silent
	}
	gcfg := &gorm.Config{
		NamingStrategy:       newPrefixNamer(resolved),
		Logger:               logger.Default.LogMode(lvl),
		TranslateError:       true,
		DisableAutomaticPing: true,
		PrepareStmt:          opts.PrepareStmt,
	}
	if opts.PrepareStmt {
		gcfg.PrepareStmtMaxSize = 128
		// Avoid GORM's non-stoppable time-based LRU sweeper goroutine.
		gcfg.PrepareStmtTTL = 10 * 365 * 24 * time.Hour
	}
	db, err := gorm.Open(dialector, gcfg)
	if err != nil {
		return nil, fmt.Errorf("gormstore: open %s: %w", dialect, err)
	}
	adapter := opts.Adapter
	if adapter == nil {
		adapter = ResolveAdapter(dialect, db)
	}
	st := &Store{
		db:      db,
		dialect: dialect,
		adapter: adapter,
		schema:  resolved.Schema,
		prefix:  resolved.Prefix,
		owned:   opts.Owned,
	}
	if opts.AutoMigrate {
		if err := st.AutoMigrate(context.Background()); err != nil {
			_ = st.Close()
			return nil, err
		}
	}
	return st, nil
}

// New wraps an existing host-managed *gorm.DB while isolating prefixNamer and schema cache
// on top of db.ConnPool. It never takes ownership of the underlying pool.
func New(db *gorm.DB, opts Options) (*Store, error) {
	if db == nil || db.Dialector == nil {
		return nil, errors.New("gormstore: nil *gorm.DB")
	}
	dialect := NormalizeDialect(string(opts.Dialect))
	if dialect == "" {
		dialect = NormalizeDialect(db.Dialector.Name())
	}
	if dialect == "" {
		dialect = SQLite
	}
	resolved, err := ValidateTableOptionsForDialect(dialect, opts.Table)
	if err != nil {
		return nil, err
	}
	lvl := opts.LogLevel
	if lvl == 0 {
		lvl = logger.Silent
	}
	gcfg := &gorm.Config{
		ConnPool:             db.ConnPool,
		NamingStrategy:       newPrefixNamer(resolved),
		Logger:               logger.Default.LogMode(lvl),
		TranslateError:       true,
		DisableAutomaticPing: true,
		PrepareStmt:          opts.PrepareStmt,
	}
	if opts.PrepareStmt {
		gcfg.PrepareStmtMaxSize = 128
		gcfg.PrepareStmtTTL = 10 * 365 * 24 * time.Hour
	}
	gdb, err := gorm.Open(db.Dialector, gcfg)
	if err != nil {
		return nil, fmt.Errorf("gormstore: wrap *gorm.DB (%s): %w", dialect, err)
	}
	adapter := opts.Adapter
	if adapter == nil {
		adapter = ResolveAdapter(dialect, gdb)
	}
	st := &Store{
		db:      gdb,
		dialect: dialect,
		adapter: adapter,
		schema:  resolved.Schema,
		prefix:  resolved.Prefix,
		owned:   false,
	}
	if opts.AutoMigrate {
		if err := st.AutoMigrate(context.Background()); err != nil {
			return nil, err
		}
	}
	return st, nil
}

// DB exposes the underlying *gorm.DB for host transactional integration.
func (s *Store) DB() *gorm.DB { return s.db }

// Prefix returns the effective SQL table prefix (e.g. "iam_", "app_", or "" with NoPrefix).
func (s *Store) Prefix() string { return s.prefix }

// Schema returns the optional SQL schema name (empty when using connection default schema).
func (s *Store) Schema() string { return s.schema }

// AutoMigrate applies the 3 versioned cross-dialect IAM migrations, runs DialectAdapter.AfterAutoMigrate,
// and idempotently seeds meta:policy_version=1 and the root ScopeNode.
func (s *Store) AutoMigrate(ctx context.Context) error {
	sqlDB, err := s.db.DB()
	if err != nil {
		return fmt.Errorf("gormstore: automigrate sql db: %w", err)
	}
	tableOpts := store.TableOptions{Schema: s.schema, Prefix: s.prefix, NoPrefix: s.prefix == ""}
	if err := ApplyMigrations(ctx, sqlDB, s.dialect, tableOpts); err != nil {
		return fmt.Errorf("gormstore: apply migrations (%s): %w", s.dialect, err)
	}
	if s.adapter != nil {
		if err := s.adapter.AfterAutoMigrate(ctx, s.db); err != nil {
			return fmt.Errorf("gormstore: after automigrate (%s): %w", s.dialect, err)
		}
	}
	now := time.Now().UTC()
	if err := s.db.WithContext(ctx).Clauses(clause.OnConflict{DoNothing: true}).
		Create(&sysKVModel{
			Key:       sysKeyPolicyVersion,
			IntVal:    1,
			ValueJSON: "{}",
			UpdatedAt: now,
		}).Error; err != nil {
		return fmt.Errorf("gormstore: seed %s: %w", sysKeyPolicyVersion, err)
	}
	if err := s.db.WithContext(ctx).Clauses(clause.OnConflict{DoNothing: true}).
		Create(&scopeNodeModel{
			ID:             authz.RootScopeID,
			ParentID:       "",
			Path:           "/" + authz.RootScopeID,
			Depth:          0,
			Kind:           "platform",
			Slug:           authz.RootScopeID,
			Name:           "Root",
			BoundaryJSON:   "[]",
			AttributesJSON: "{}",
			CreatedAt:      now,
			UpdatedAt:      now,
		}).Error; err != nil {
		return fmt.Errorf("gormstore: seed root scope: %w", err)
	}
	return nil
}

// Close closes the underlying *sql.DB only when this Store owns it.
func (s *Store) Close() error {
	if !s.owned || s.db == nil {
		return nil
	}
	sqlDB, err := s.db.DB()
	if err != nil {
		return err
	}
	if cache, ok := s.db.ConnPool.(*gorm.PreparedStmtDB); ok {
		cache.Close()
	}
	return sqlDB.Close()
}

type sqlStateError interface {
	SQLState() string
}

func (s *Store) mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return domain.ErrNotFound
	}
	if errors.Is(err, gorm.ErrDuplicatedKey) || errors.Is(err, gorm.ErrForeignKeyViolated) ||
		(s.adapter != nil && s.adapter.IsDuplicateKeyError(err)) {
		return domain.ErrConflict
	}
	var stErr sqlStateError
	if errors.As(err, &stErr) {
		switch stErr.SQLState() {
		case "23505", "23503":
			return domain.ErrConflict
		}
	}
	msg := err.Error()
	if strings.Contains(msg, "UNIQUE constraint failed") ||
		strings.Contains(msg, "FOREIGN KEY constraint failed") ||
		strings.Contains(msg, "duplicate key value") ||
		strings.Contains(msg, "Duplicate entry") ||
		strings.Contains(msg, "SQLSTATE 23505") ||
		strings.Contains(msg, "SQLSTATE 23503") ||
		strings.Contains(msg, "Error 1062") ||
		strings.Contains(msg, "Error 1451") ||
		strings.Contains(msg, "Error 1452") {
		return domain.ErrConflict
	}
	return err
}

func (s *Store) checkAffectedOrExists(ctx context.Context, res *gorm.DB, model any, where string, args ...any) error {
	if res.Error != nil {
		return s.mapErr(res.Error)
	}
	if res.RowsAffected > 0 {
		return nil
	}
	if s.adapter != nil && s.adapter.NeedsMySQLRowsAffectedRecheck() {
		exists, err := hasReference(s.db.WithContext(ctx), model, where, args...)
		if err != nil {
			return s.mapErr(err)
		}
		if exists {
			return nil
		}
	}
	return domain.ErrNotFound
}

func whereChunkedIn(q *gorm.DB, column string, values []string) *gorm.DB {
	if len(values) == 0 {
		return q
	}
	if len(values) <= 500 {
		return q.Where(column+" IN ?", values)
	}
	var parts []string
	var args []any
	for i := 0; i < len(values); i += 500 {
		end := min(i+500, len(values))
		parts = append(parts, column+" IN ?")
		args = append(args, values[i:end])
	}
	return q.Where("("+strings.Join(parts, " OR ")+")", args...)
}

func whereChunkedNotIn(q *gorm.DB, column string, values []string) *gorm.DB {
	for i := 0; i < len(values); i += 500 {
		end := min(i+500, len(values))
		q = q.Where(column+" NOT IN ?", values[i:end])
	}
	return q
}

func makePage[T any](items []T, total, limit, offset int) domain.Page[T] {
	p := domain.NewPage(items)
	p.Total = total
	p.Limit = limit
	p.Offset = max(0, offset)
	return p
}

func mustMarshal(v any, fallback string) string {
	b, err := json.Marshal(v)
	if err != nil || string(b) == "null" {
		return fallback
	}
	return string(b)
}

func unmarshalJSONStrict[T any](field, raw string, out *T) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	if err := json.Unmarshal([]byte(raw), out); err != nil {
		return fmt.Errorf("gormstore: corrupt %s JSON: %w", field, err)
	}
	return nil
}

func nullableString(s string) *string {
	if s == "" {
		return nil
	}
	v := s
	return &v
}

func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func searchPattern(q string) string {
	return "%" + escapeLike(strings.ToLower(q)) + "%"
}

func escapeLike(s string) string {
	return strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(s)
}

func applyPage(q *gorm.DB, limit, offset int) *gorm.DB {
	if offset < 0 {
		offset = 0
	}
	if limit > 0 {
		return q.Offset(offset).Limit(limit)
	}
	if offset > 0 {
		return q.Offset(offset).Limit(1<<31 - 1)
	}
	return q
}

func (s *Store) pruneBefore(ctx context.Context, model any, pkCol, timeCol string, before time.Time) (int64, error) {
	db := s.db.WithContext(ctx)
	var total int64
	for {
		var ids []string
		if err := db.Model(model).Where(timeCol+" < ?", before).Order(timeCol+" ASC").Limit(500).Pluck(pkCol, &ids).Error; err != nil {
			return total, err
		}
		if len(ids) == 0 {
			return total, nil
		}
		res := db.Where(pkCol+" IN ? AND "+timeCol+" < ?", ids, before).Delete(model)
		if res.Error != nil {
			return total, res.Error
		}
		total += res.RowsAffected
		if len(ids) < 500 {
			return total, nil
		}
	}
}

func nextDeletedEpoch(now time.Time) int64 {
	candidate := now.UnixNano()
	if candidate <= 0 {
		candidate = 1
	}
	for {
		prev := lastDeletedEpoch.Load()
		next := candidate
		if next <= prev {
			next = prev + 1
		}
		if lastDeletedEpoch.CompareAndSwap(prev, next) {
			return next
		}
	}
}
