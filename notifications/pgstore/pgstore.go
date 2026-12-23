// SPDX-License-Identifier: MIT

package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/abeta-dev/go-app-kit/notifications"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var (
	// ErrMissingDB is returned by NewStore when db is nil.
	ErrMissingDB = errors.New("notifications/pgstore: database operator is required")
	// ErrInvalidTableName is returned when a table name does not match a strict SQL identifier.
	ErrInvalidTableName = errors.New("notifications/pgstore: invalid table name")

	tableNameRegex = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*(\.[a-zA-Z_][a-zA-Z0-9_]*)?$`)
)

// ValidateTableName validates a SQL table name (optionally schema-qualified)
// against a strict identifier regex to prevent SQL injection.
func ValidateTableName(name string) error {
	if !tableNameRegex.MatchString(name) {
		return fmt.Errorf("%w: %q does not match identifier pattern '^[a-zA-Z_][a-zA-Z0-9_]*(\\.[a-zA-Z_][a-zA-Z0-9_]*)?$'", ErrInvalidTableName, name)
	}
	return nil
}

// DBOperator abstracts PostgreSQL operations across *pgxpool.Pool, *pgx.Conn, and pgx.Tx.
type DBOperator interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Option configures a PostgreSQL notifications PushDeviceStore.
type Option func(*Store)

// WithTableName configures a custom table name for push devices (default: "push_devices").
// Strictly validated via ValidateTableName before SQL interpolation.
func WithTableName(name string) Option {
	return func(s *Store) {
		if err := ValidateTableName(name); err != nil {
			s.initErr = err
			return
		}
		s.tableName = name
	}
}

// WithClock overrides wall-clock time for deterministic timestamp assignment in tests.
func WithClock(now func() time.Time) Option {
	return func(s *Store) {
		if now != nil {
			s.now = now
		}
	}
}

type storeQueries struct {
	upsert     string
	revoke     string
	listActive string
}

// Store is the PostgreSQL implementation of notifications.PushDeviceStore enforcing
// UNIQUE (tenant_id, device_id) atomic ownership rebinding (including consent_version),
// RFC 8291 P-256 subscription validation, tenant-scoped revocation, and device_id ordering.
type Store struct {
	db        DBOperator
	tableName string
	now       func() time.Time
	initErr   error
	queries   storeQueries
}

var _ notifications.PushDeviceStore = (*Store)(nil)

// NewStore creates a validated PostgreSQL notifications.PushDeviceStore backed by db.
func NewStore(db DBOperator, opts ...Option) (*Store, error) {
	if db == nil {
		return nil, ErrMissingDB
	}

	s := &Store{
		db:        db,
		tableName: "push_devices",
		now:       time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if s.initErr != nil {
		return nil, s.initErr
	}
	s.precomputeQueries()
	return s, nil
}

func (s *Store) precomputeQueries() {
	s.queries.upsert = fmt.Sprintf(`
		INSERT INTO %s (
			id, tenant_id, user_id, device_id, transport, platform,
			web_push, token, locale, timezone, app_version, consent_version,
			failure_count, last_seen_at, revoked_at, created_at, updated_at
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			$7, $8, $9, $10, $11, $12,
			0, $13, NULL, $13, $13
		)
		ON CONFLICT (tenant_id, device_id) DO UPDATE SET
			user_id         = EXCLUDED.user_id,
			transport       = EXCLUDED.transport,
			platform        = EXCLUDED.platform,
			web_push        = EXCLUDED.web_push,
			token           = EXCLUDED.token,
			locale          = EXCLUDED.locale,
			timezone        = EXCLUDED.timezone,
			app_version     = EXCLUDED.app_version,
			consent_version = EXCLUDED.consent_version,
			failure_count   = 0,
			last_seen_at    = EXCLUDED.last_seen_at,
			revoked_at      = NULL,
			updated_at      = EXCLUDED.updated_at
		RETURNING id, tenant_id, user_id, device_id, transport, platform,
			web_push, token, locale, timezone, app_version, consent_version,
			failure_count, last_seen_at, revoked_at, created_at, updated_at
	`, s.tableName)

	s.queries.revoke = fmt.Sprintf(`
		UPDATE %s
		SET revoked_at = $1, updated_at = $1
		WHERE tenant_id = $2 AND user_id = $3 AND device_id = $4 AND revoked_at IS NULL
	`, s.tableName)

	s.queries.listActive = fmt.Sprintf(`
		SELECT id, tenant_id, user_id, device_id, transport, platform,
			web_push, token, locale, timezone, app_version, consent_version,
			failure_count, last_seen_at, revoked_at, created_at, updated_at
		FROM %s
		WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL
		ORDER BY device_id ASC
	`, s.tableName)
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanPushDevice(scanner rowScanner) (notifications.PushDevice, error) {
	var (
		dev         notifications.PushDevice
		transport   string
		platform    string
		webPushJSON []byte
	)
	if err := scanner.Scan(
		&dev.ID,
		&dev.TenantID,
		&dev.UserID,
		&dev.DeviceID,
		&transport,
		&platform,
		&webPushJSON,
		&dev.Token,
		&dev.Locale,
		&dev.Timezone,
		&dev.AppVersion,
		&dev.ConsentVersion,
		&dev.FailureCount,
		&dev.LastSeenAt,
		&dev.RevokedAt,
		&dev.CreatedAt,
		&dev.UpdatedAt,
	); err != nil {
		return notifications.PushDevice{}, err
	}
	dev.Transport = notifications.PushTransport(transport)
	dev.Platform = notifications.PushPlatform(platform)
	dev.LastSeenAt = dev.LastSeenAt.UTC()
	dev.CreatedAt = dev.CreatedAt.UTC()
	dev.UpdatedAt = dev.UpdatedAt.UTC()
	if dev.RevokedAt != nil {
		rev := dev.RevokedAt.UTC()
		dev.RevokedAt = &rev
	}
	if len(webPushJSON) > 0 {
		var wp notifications.WebPushSubscription
		if err := json.Unmarshal(webPushJSON, &wp); err != nil {
			return notifications.PushDevice{}, fmt.Errorf("failed to decode web_push json: %w", err)
		}
		dev.WebPush = &wp
	}
	return dev, nil
}

// UpsertDevice validates device (including RFC 8291 P-256 curve validation for web_vapid)
// and atomically inserts or rebinds (tenant_id, device_id), updating or clearing consent_version.
func (s *Store) UpsertDevice(ctx context.Context, device notifications.PushDevice) (notifications.PushDevice, error) {
	if err := ctx.Err(); err != nil {
		return notifications.PushDevice{}, err
	}
	if err := notifications.ValidatePushDevice(device); err != nil {
		return notifications.PushDevice{}, err
	}

	id := strings.TrimSpace(device.ID)
	if id == "" {
		id = uuid.Must(uuid.NewV7()).String()
	}
	tenantID := strings.TrimSpace(device.TenantID)
	userID := strings.TrimSpace(device.UserID)
	deviceID := strings.TrimSpace(device.DeviceID)
	platform := strings.TrimSpace(string(device.Platform))
	token := strings.TrimSpace(device.Token)
	locale := strings.TrimSpace(device.Locale)
	timezone := strings.TrimSpace(device.Timezone)
	appVersion := strings.TrimSpace(device.AppVersion)
	consentVersion := strings.TrimSpace(device.ConsentVersion)

	var webPushJSON []byte
	if device.Transport == notifications.PushTransportWebVAPID {
		wp := *device.WebPush
		wp.Endpoint = strings.TrimSpace(wp.Endpoint)
		wp.Keys.P256DH = strings.TrimSpace(wp.Keys.P256DH)
		wp.Keys.Auth = strings.TrimSpace(wp.Keys.Auth)
		webPushJSON, _ = json.Marshal(wp)
		token = ""
	}

	now := s.now().UTC().Truncate(time.Microsecond)
	row := s.db.QueryRow(ctx, s.queries.upsert,
		id,
		tenantID,
		userID,
		deviceID,
		string(device.Transport),
		platform,
		webPushJSON,
		token,
		locale,
		timezone,
		appVersion,
		consentVersion,
		now,
	)
	persisted, err := scanPushDevice(row)
	if err != nil {
		return notifications.PushDevice{}, fmt.Errorf("notifications/pgstore: failed to upsert push device: %w", err)
	}
	return persisted, nil
}

// RevokeDevice marks an active device revoked when it belongs to (tenantID, userID).
func (s *Store) RevokeDevice(ctx context.Context, tenantID, userID, deviceID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	tenantID = strings.TrimSpace(tenantID)
	userID = strings.TrimSpace(userID)
	deviceID = strings.TrimSpace(deviceID)
	if tenantID == "" || userID == "" || deviceID == "" {
		return nil
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	if _, err := s.db.Exec(ctx, s.queries.revoke, now, tenantID, userID, deviceID); err != nil {
		return fmt.Errorf("notifications/pgstore: failed to revoke push device: %w", err)
	}
	return nil
}

// ListActiveDevices returns all non-revoked push devices for (tenantID, userID)
// ordered deterministically by device_id ascending.
func (s *Store) ListActiveDevices(ctx context.Context, tenantID, userID string) ([]notifications.PushDevice, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	tenantID = strings.TrimSpace(tenantID)
	userID = strings.TrimSpace(userID)
	if tenantID == "" || userID == "" {
		return []notifications.PushDevice{}, nil
	}

	rows, err := s.db.Query(ctx, s.queries.listActive, tenantID, userID)
	if err != nil {
		return nil, fmt.Errorf("notifications/pgstore: failed to list active push devices: %w", err)
	}
	defer rows.Close()

	devices := make([]notifications.PushDevice, 0)
	for rows.Next() {
		dev, err := scanPushDevice(rows)
		if err != nil {
			return nil, fmt.Errorf("notifications/pgstore: failed to scan push device: %w", err)
		}
		devices = append(devices, dev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("notifications/pgstore: row iteration error: %w", err)
	}
	return devices, nil
}
