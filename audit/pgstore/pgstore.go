package pgstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"time"

	"github.com/abeta-dev/go-app-kit/audit"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ErrMissingDB aliases audit.ErrMissingDB for symmetry with outbox/pgstore.ErrMissingDB.
var ErrMissingDB = audit.ErrMissingDB

// DBOperator abstracts PostgreSQL execution and single-row tail-hash lookup
// across *pgxpool.Pool, *pgx.Conn, and pgx.Tx.
type DBOperator interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// TxBeginner is optionally implemented by *pgxpool.Pool and *pgx.Conn so Store can
// serialize multi-replica tail lookup + append inside a single PostgreSQL transaction
// protected by pg_advisory_xact_lock(hashtextextended('audit:<table>:' || tenant_id, 0)).
type TxBeginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Option configures a PostgreSQL audit Store.
type Option func(*Store)

// WithTableName specifies a custom table name for audit logs (default: "audit_logs").
// The identifier is strictly validated via audit.ValidateTableName before SQL interpolation.
func WithTableName(name string) Option {
	return func(s *Store) {
		if err := audit.ValidateTableName(name); err != nil {
			s.initErr = err
			return
		}
		s.tableName = name
	}
}

// WithAdvisoryLock explicitly enables or disables PostgreSQL per-tenant advisory
// transaction locking (SELECT pg_advisory_xact_lock(hashtextextended($1, 0))) in LockTenant.
// When db implements TxBeginner (such as *pgxpool.Pool or *pgx.Conn), advisory locking
// is enabled automatically by default; pass WithAdvisoryLock(true) when wrapping an
// already-open pgx.Tx to acquire the lock inside the caller's transaction.
func WithAdvisoryLock(enable bool) Option {
	return func(s *Store) {
		s.advisoryLock = enable
		s.advisoryLockSet = true
	}
}

// Store implements audit.Store, audit.TailLoader, and audit.ChainLocker backed by a
// range-partitioned PostgreSQL audit_logs table.
type Store struct {
	db              DBOperator
	tableName       string
	insertQuery     string
	tailQuery       string
	tenantTailQuery string
	advisoryLock    bool
	advisoryLockSet bool
	initErr         error
}

var (
	_ audit.Store       = (*Store)(nil)
	_ audit.TailLoader  = (*Store)(nil)
	_ audit.ChainLocker = (*Store)(nil)
)

const (
	advisoryLockQuery = `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`
	rollbackTimeout   = 3 * time.Second
)

func (s *Store) advisoryLockKey(tenantID string) string {
	return "audit:" + s.tableName + ":" + tenantID
}

// NewStore creates a PostgreSQL audit.Store adapter backed by db.
func NewStore(db DBOperator, opts ...Option) (*Store, error) {
	if db == nil {
		return nil, ErrMissingDB
	}

	s := &Store{
		db:        db,
		tableName: "audit_logs",
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if s.initErr != nil {
		return nil, s.initErr
	}
	if !s.advisoryLockSet {
		_, s.advisoryLock = db.(TxBeginner)
	}

	s.insertQuery = fmt.Sprintf(`
		INSERT INTO %s (
			id, actor_id, actor_email, actor_role, ip_address, user_agent,
			action, entity_type, entity_id, before_state, after_state, diff,
			comment, metadata, created_at
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			$7, $8, $9, $10, $11, $12,
			$13, $14, $15
		)
	`, s.tableName)
	s.tailQuery = fmt.Sprintf(
		`SELECT COALESCE(metadata->>'hash', ''), created_at, id FROM %s WHERE COALESCE(metadata->>'tenant_id', '') = '' AND COALESCE(metadata->>'hash', '') <> '' ORDER BY created_at DESC, id DESC LIMIT 1`,
		s.tableName,
	)
	s.tenantTailQuery = fmt.Sprintf(
		`SELECT COALESCE(metadata->>'hash', ''), created_at, id FROM %s WHERE COALESCE(metadata->>'tenant_id', '') = $1 AND COALESCE(metadata->>'hash', '') <> '' ORDER BY created_at DESC, id DESC LIMIT 1`,
		s.tableName,
	)

	return s, nil
}

func (s *Store) withOperator(op DBOperator) *Store {
	cp := *s
	cp.db = op
	cp.advisoryLock = false
	cp.advisoryLockSet = true
	return &cp
}

// LockTenant implements audit.ChainLocker, serializing multi-replica audit appends
// per tenant via 64-bit namespaced pg_advisory_xact_lock(hashtextextended($1, 0)).
//
// When advisory locking is enabled and db implements TxBeginner, LockTenant opens a
// PostgreSQL transaction, acquires the per-tenant advisory lock, executes fn against a
// transaction-bound Store, and commits atomically (rolling back with a bounded
// context.WithoutCancel timeout on error). When WithAdvisoryLock(true) is configured
// on an existing transaction operator, it acquires the advisory lock on s.db directly
// and executes fn(s). Otherwise it returns (false, nil).
func (s *Store) LockTenant(ctx context.Context, tenantID string, fn func(tx audit.Store) error) (bool, error) {
	if !s.advisoryLock {
		return false, nil
	}

	lockKey := s.advisoryLockKey(tenantID)
	if beginner, ok := s.db.(TxBeginner); ok {
		tx, err := beginner.Begin(ctx)
		if err != nil {
			return true, fmt.Errorf("audit/pgstore: failed to begin audit transaction: %w", err)
		}
		committed := false
		defer func() {
			if !committed {
				rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
				defer cancel()
				_ = tx.Rollback(rbCtx)
			}
		}()

		if _, err := tx.Exec(ctx, advisoryLockQuery, lockKey); err != nil {
			return true, fmt.Errorf("audit/pgstore: failed to acquire tenant advisory lock: %w", err)
		}
		if err := fn(s.withOperator(tx)); err != nil {
			return true, err
		}
		if err := tx.Commit(ctx); err != nil {
			return true, fmt.Errorf("audit/pgstore: failed to commit audit transaction: %w", err)
		}
		committed = true
		return true, nil
	}

	if _, err := s.db.Exec(ctx, advisoryLockQuery, lockKey); err != nil {
		return true, fmt.Errorf("audit/pgstore: failed to acquire tenant advisory lock: %w", err)
	}
	return true, fn(s)
}

// Append persists a single hash-chained audit event into PostgreSQL.
func (s *Store) Append(ctx context.Context, event audit.Event) error {
	if event.ID == uuid.Nil {
		event.ID = uuid.Must(uuid.NewV7())
	}
	if event.CreatedAt.IsZero() {
		event.CreatedAt = time.Now().UTC()
	}
	event.CreatedAt = event.CreatedAt.UTC().Truncate(time.Microsecond)

	var beforeJSON, afterJSON, diffJSON []byte
	var err error
	if len(event.BeforeState) > 0 {
		if beforeJSON, err = json.Marshal(event.BeforeState); err != nil {
			return fmt.Errorf("audit/pgstore: failed to marshal before_state: %w", err)
		}
	}
	if len(event.AfterState) > 0 {
		if afterJSON, err = json.Marshal(event.AfterState); err != nil {
			return fmt.Errorf("audit/pgstore: failed to marshal after_state: %w", err)
		}
	}
	if len(event.Diff) > 0 {
		if diffJSON, err = json.Marshal(event.Diff); err != nil {
			return fmt.Errorf("audit/pgstore: failed to marshal diff: %w", err)
		}
	}

	meta := make(map[string]string, len(event.Metadata)+3)
	maps.Copy(meta, event.Metadata)
	if event.PrevHash != "" {
		meta["prev_hash"] = event.PrevHash
	} else if _, ok := meta["prev_hash"]; !ok {
		meta["prev_hash"] = ""
	}
	if event.Hash != "" {
		meta["hash"] = event.Hash
	}
	if event.TenantID != "" {
		meta["tenant_id"] = event.TenantID
	} else {
		delete(meta, "tenant_id")
	}
	metaJSON, _ := json.Marshal(meta)

	_, err = s.db.Exec(ctx, s.insertQuery,
		event.ID,
		event.Actor.ID,
		event.Actor.Email,
		event.Actor.Role,
		event.Actor.IPAddress,
		event.Actor.UserAgent,
		event.Action,
		event.EntityType,
		event.EntityID,
		beforeJSON,
		afterJSON,
		diffJSON,
		event.Comment,
		metaJSON,
		event.CreatedAt,
	)
	if err != nil {
		return fmt.Errorf("audit/pgstore: failed to insert audit log: %w", err)
	}
	return nil
}

// LastTail implements audit.TailLoader, returning the most recent persisted non-empty
// audit hash together with its monotonic ordering coordinates (CreatedAt, ID) for
// tenantID (or the global chain when tenantID is empty). Returns a zero TailState when
// no prior rows exist.
func (s *Store) LastTail(ctx context.Context, tenantID string) (audit.TailState, error) {
	var row pgx.Row
	if tenantID != "" {
		row = s.db.QueryRow(ctx, s.tenantTailQuery, tenantID)
	} else {
		row = s.db.QueryRow(ctx, s.tailQuery)
	}

	var tail audit.TailState
	if err := row.Scan(&tail.Hash, &tail.CreatedAt, &tail.ID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return audit.TailState{}, nil
		}
		return audit.TailState{}, fmt.Errorf("audit/pgstore: failed to query tail hash: %w", err)
	}
	tail.CreatedAt = tail.CreatedAt.UTC().Truncate(time.Microsecond)
	return tail, nil
}

// LastHash loads the most recent persisted non-empty audit hash for tenantID
// (or the global chain when tenantID is empty). Returns ("", nil) when no prior rows exist.
func (s *Store) LastHash(ctx context.Context, tenantID string) (string, error) {
	tail, err := s.LastTail(ctx, tenantID)
	if err != nil {
		return "", err
	}
	return tail.Hash, nil
}

// DecodeJSONMap decodes a PostgreSQL JSONB object column (such as before_state or
// after_state) using json.Decoder with UseNumber enabled so int64 values > 2^53
// retain exact numeric precision for audit.ComputeHashV2 verification.
func DecodeJSONMap(data []byte) (map[string]any, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("audit/pgstore: failed to decode json map: %w", err)
	}
	return out, nil
}

// DecodeDiff decodes a PostgreSQL JSONB diff column using json.Decoder with
// UseNumber enabled so int64 values > 2^53 retain exact numeric precision for
// audit.ComputeHashV2 verification.
func DecodeDiff(data []byte) (map[string]audit.FieldDiff, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var out map[string]audit.FieldDiff
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("audit/pgstore: failed to decode diff: %w", err)
	}
	return out, nil
}

// Config configures a PostgreSQL-backed audit.Recorder created via NewRecorder.
type Config struct {
	DB                  DBOperator
	TableName           string
	Workers             int
	QueueSize           int
	Logger              *slog.Logger
	QueueFullPolicy     audit.QueueFullPolicy
	SyncFallbackTimeout time.Duration
	// HashVersion, when non-zero, is passed to audit.WithHashVersion. Leave it zero and pass
	// audit.WithHashKey in opts for a keyed HashVersionV3 chain; with neither, NewRecorder
	// fails with audit.ErrHashKeyRequired. Set audit.HashVersionV2 to keep an unkeyed chain.
	HashVersion audit.HashVersion
}

// NewRecorder constructs a PostgreSQL Store and wraps it in a driver-agnostic audit.Recorder.
// Pass audit.WithHashKey in opts (recommended) or set Config.HashVersion explicitly;
// otherwise it fails closed with audit.ErrHashKeyRequired.
func NewRecorder(cfg Config, opts ...audit.RecorderOption) (audit.Recorder, error) {
	var storeOpts []Option
	if cfg.TableName != "" {
		storeOpts = append(storeOpts, WithTableName(cfg.TableName))
	}
	store, err := NewStore(cfg.DB, storeOpts...)
	if err != nil {
		return nil, err
	}

	recOpts := make([]audit.RecorderOption, 0, 6+len(opts))
	if cfg.Workers > 0 {
		recOpts = append(recOpts, audit.WithWorkers(cfg.Workers))
	}
	if cfg.QueueSize > 0 {
		recOpts = append(recOpts, audit.WithQueueSize(cfg.QueueSize))
	}
	if cfg.Logger != nil {
		recOpts = append(recOpts, audit.WithLogger(cfg.Logger))
	}
	if cfg.QueueFullPolicy != "" {
		recOpts = append(recOpts, audit.WithQueueFullPolicy(cfg.QueueFullPolicy))
	}
	if cfg.SyncFallbackTimeout > 0 {
		recOpts = append(recOpts, audit.WithRecorderSyncFallbackTimeout(cfg.SyncFallbackTimeout))
	}
	if cfg.HashVersion != 0 {
		recOpts = append(recOpts, audit.WithHashVersion(cfg.HashVersion))
	}
	recOpts = append(recOpts, opts...)

	return audit.NewRecorder(store, recOpts...)
}
