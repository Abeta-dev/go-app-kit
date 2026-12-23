// SPDX-License-Identifier: MIT

package pgstore_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/notifications"
	"github.com/abeta-dev/go-app-kit/notifications/pgstore"
	"github.com/abeta-dev/go-libs/urlguard"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeRow struct {
	values  []any
	scanErr error
}

func (r *fakeRow) Scan(dest ...any) error {
	if r.scanErr != nil {
		return r.scanErr
	}
	return assignDeviceScan(r.values, dest)
}

type fakeRows struct {
	rows    [][]any
	idx     int
	scanErr error
	iterErr error
}

func (r *fakeRows) Close()                                       {}
func (r *fakeRows) Err() error                                   { return r.iterErr }
func (r *fakeRows) CommandTag() pgconn.CommandTag                { return pgconn.NewCommandTag("SELECT") }
func (r *fakeRows) FieldDescriptions() []pgconn.FieldDescription { return nil }
func (r *fakeRows) Values() ([]any, error)                       { return nil, nil }
func (r *fakeRows) RawValues() [][]byte                          { return nil }
func (r *fakeRows) Conn() *pgx.Conn                              { return nil }
func (r *fakeRows) TypeMap() *pgtype.Map                         { return nil }

func (r *fakeRows) Next() bool {
	if r.idx < len(r.rows) {
		r.idx++
		return true
	}
	return false
}

func (r *fakeRows) Scan(dest ...any) error {
	if r.scanErr != nil {
		return r.scanErr
	}
	return assignDeviceScan(r.rows[r.idx-1], dest)
}

func assignDeviceScan(row []any, dest []any) error {
	*(dest[0].(*string)) = row[0].(string)
	*(dest[1].(*string)) = row[1].(string)
	*(dest[2].(*string)) = row[2].(string)
	*(dest[3].(*string)) = row[3].(string)
	*(dest[4].(*string)) = row[4].(string)
	*(dest[5].(*string)) = row[5].(string)
	if row[6] != nil {
		*(dest[6].(*[]byte)) = append([]byte(nil), row[6].([]byte)...)
	}
	*(dest[7].(*string)) = row[7].(string)
	*(dest[8].(*string)) = row[8].(string)
	*(dest[9].(*string)) = row[9].(string)
	*(dest[10].(*string)) = row[10].(string)
	*(dest[11].(*string)) = row[11].(string)
	*(dest[12].(*int)) = row[12].(int)
	*(dest[13].(*time.Time)) = row[13].(time.Time)
	if row[14] != nil {
		t := row[14].(*time.Time)
		if t != nil {
			cp := *t
			*(dest[14].(**time.Time)) = &cp
		}
	}
	*(dest[15].(*time.Time)) = row[15].(time.Time)
	*(dest[16].(*time.Time)) = row[16].(time.Time)
	return nil
}

type storedRow struct {
	id             string
	tenantID       string
	userID         string
	deviceID       string
	transport      string
	platform       string
	webPushJSON    []byte
	token          string
	locale         string
	timezone       string
	appVersion     string
	consentVersion string
	failureCount   int
	lastSeenAt     time.Time
	revokedAt      *time.Time
	createdAt      time.Time
	updatedAt      time.Time
}

func (r storedRow) toSlice() []any {
	return []any{
		r.id, r.tenantID, r.userID, r.deviceID,
		r.transport, r.platform, r.webPushJSON, r.token,
		r.locale, r.timezone, r.appVersion, r.consentVersion,
		r.failureCount, r.lastSeenAt, r.revokedAt, r.createdAt, r.updatedAt,
	}
}

type fakePushDB struct {
	mu          sync.Mutex
	rows        map[string]storedRow // key: tenant_id + ":" + device_id
	queries     []string
	upsertArgs  [][]any
	execErr     error
	queryErr    error
	queryRowFn  func(ctx context.Context, sql string, args ...any) pgx.Row
	rowsScanErr error
	rowsIterErr error
}

func newFakePushDB() *fakePushDB {
	return &fakePushDB{
		rows: make(map[string]storedRow),
	}
}

func (db *fakePushDB) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	db.mu.Lock()
	defer db.mu.Unlock()
	db.queries = append(db.queries, sql)
	if db.execErr != nil {
		return pgconn.CommandTag{}, db.execErr
	}
	now := args[0].(time.Time)
	tenantID := args[1].(string)
	userID := args[2].(string)
	deviceID := args[3].(string)
	key := tenantID + ":" + deviceID
	row, ok := db.rows[key]
	if !ok || row.userID != userID || row.revokedAt != nil {
		return pgconn.NewCommandTag("UPDATE 0"), nil
	}
	rev := now
	row.revokedAt = &rev
	row.updatedAt = now
	db.rows[key] = row
	return pgconn.NewCommandTag("UPDATE 1"), nil
}

func (db *fakePushDB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	db.mu.Lock()
	defer db.mu.Unlock()
	db.queries = append(db.queries, sql)
	db.upsertArgs = append(db.upsertArgs, append([]any(nil), args...))
	if db.queryRowFn != nil {
		return db.queryRowFn(ctx, sql, args...)
	}
	id := args[0].(string)
	tenantID := args[1].(string)
	userID := args[2].(string)
	deviceID := args[3].(string)
	transport := args[4].(string)
	platform := args[5].(string)
	var wpJSON []byte
	if args[6] != nil {
		switch v := args[6].(type) {
		case json.RawMessage:
			wpJSON = append([]byte(nil), v...)
		case []byte:
			wpJSON = append([]byte(nil), v...)
		}
	}
	token := args[7].(string)
	locale := args[8].(string)
	timezone := args[9].(string)
	appVersion := args[10].(string)
	consentVersion := args[11].(string)
	now := args[12].(time.Time)

	key := tenantID + ":" + deviceID
	existing, exists := db.rows[key]
	rec := storedRow{
		id:             id,
		tenantID:       tenantID,
		userID:         userID,
		deviceID:       deviceID,
		transport:      transport,
		platform:       platform,
		webPushJSON:    wpJSON,
		token:          token,
		locale:         locale,
		timezone:       timezone,
		appVersion:     appVersion,
		consentVersion: consentVersion,
		failureCount:   0,
		lastSeenAt:     now,
		revokedAt:      nil,
		createdAt:      now,
		updatedAt:      now,
	}
	if exists {
		// Mirror PostgreSQL ON CONFLICT (tenant_id, device_id) DO UPDATE preserving id & created_at.
		rec.id = existing.id
		rec.createdAt = existing.createdAt
	}
	db.rows[key] = rec
	return &fakeRow{values: rec.toSlice()}
}

func (db *fakePushDB) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	db.mu.Lock()
	defer db.mu.Unlock()
	db.queries = append(db.queries, sql)
	if db.queryErr != nil {
		return nil, db.queryErr
	}
	tenantID := args[0].(string)
	userID := args[1].(string)
	matched := make([]storedRow, 0)
	for _, r := range db.rows {
		if r.tenantID == tenantID && r.userID == userID && r.revokedAt == nil {
			matched = append(matched, r)
		}
	}
	slices.SortFunc(matched, func(a, b storedRow) int {
		return strings.Compare(a.deviceID, b.deviceID)
	})
	out := make([][]any, 0, len(matched))
	for _, r := range matched {
		out = append(out, r.toSlice())
	}
	return &fakeRows{
		rows:    out,
		scanErr: db.rowsScanErr,
		iterErr: db.rowsIterErr,
	}, nil
}

func makeValidWebPushSub(t *testing.T, endpoint string) notifications.WebPushSubscription {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	auth := make([]byte, 16)
	_, err = io.ReadFull(rand.Reader, auth)
	require.NoError(t, err)
	return notifications.WebPushSubscription{
		Endpoint: endpoint,
		Keys: notifications.WebPushKeys{
			P256DH: base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
			Auth:   base64.RawURLEncoding.EncodeToString(auth),
		},
	}
}

func TestNewStoreAndTableValidation(t *testing.T) {
	_, err := pgstore.NewStore(nil)
	assert.ErrorIs(t, err, pgstore.ErrMissingDB)

	for _, valid := range []string{"push_devices", "app.push_devices", "_internal_1.devices_2"} {
		assert.NoError(t, pgstore.ValidateTableName(valid))
	}
	for _, bad := range []string{"", "1bad", "push_devices; DROP TABLE x", "a.b.c", "push-devices"} {
		assert.ErrorIs(t, pgstore.ValidateTableName(bad), pgstore.ErrInvalidTableName)
	}

	db := newFakePushDB()
	_, err = pgstore.NewStore(db, pgstore.WithTableName("push_devices; DROP TABLE x"))
	assert.ErrorIs(t, err, pgstore.ErrInvalidTableName)

	fixed := time.Date(2026, 12, 23, 10, 0, 0, 123456789, time.UTC)
	store, err := pgstore.NewStore(db, nil,
		pgstore.WithTableName("app.push_devices"),
		pgstore.WithClock(nil),
		pgstore.WithClock(func() time.Time { return fixed }),
	)
	require.NoError(t, err)

	dev, err := store.UpsertDevice(context.Background(), notifications.PushDevice{
		TenantID: "t1", UserID: "u1", DeviceID: "dev-1",
		Transport: notifications.PushTransportFCMAndroid, Platform: notifications.PushPlatformAndroid,
		Token: "tok-1",
	})
	require.NoError(t, err)
	assert.Equal(t, fixed.Truncate(time.Microsecond), dev.CreatedAt)
	require.Len(t, db.queries, 1)
	assert.Contains(t, db.queries[0], "INSERT INTO app.push_devices (")
	assert.Contains(t, db.queries[0], "ON CONFLICT (tenant_id, device_id) DO UPDATE SET")
	assert.Contains(t, db.queries[0], "consent_version = EXCLUDED.consent_version")
	assert.Contains(t, db.queries[0], "COALESCE(consent_version, '')")
	// Non-web_vapid passes untyped nil for web_push (SQL NULL in Simple & Extended protocols)
	require.Len(t, db.upsertArgs, 1)
	assert.Nil(t, db.upsertArgs[0][6])
}

func TestStore_UpsertRebindConsentP256RevokeAndList(t *testing.T) {
	ctx := context.Background()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()

	db := newFakePushDB()
	t1 := time.Date(2026, 12, 23, 8, 0, 0, 0, time.UTC)
	now := t1
	store, err := pgstore.NewStore(db, pgstore.WithClock(func() time.Time { return now }))
	require.NoError(t, err)

	// Context cancellation & validation (must never hit DB)
	_, err = store.UpsertDevice(canceledCtx, notifications.PushDevice{})
	assert.ErrorIs(t, err, context.Canceled)
	assert.ErrorIs(t, store.RevokeDevice(canceledCtx, "t1", "u1", "d1"), context.Canceled)
	_, err = store.ListActiveDevices(canceledCtx, "t1", "u1")
	assert.ErrorIs(t, err, context.Canceled)

	zeroKey := base64.RawURLEncoding.EncodeToString(make([]byte, 65))
	validAuth := base64.RawURLEncoding.EncodeToString(make([]byte, 16))
	_, err = store.UpsertDevice(ctx, notifications.PushDevice{
		TenantID: "t1", UserID: "u1", DeviceID: "d-bad",
		Transport: notifications.PushTransportWebVAPID,
		WebPush: &notifications.WebPushSubscription{
			Endpoint: "https://fcm.googleapis.com/fcm/send/bad",
			Keys:     notifications.WebPushKeys{P256DH: zeroKey, Auth: validAuth},
		},
	})
	assert.ErrorIs(t, err, notifications.ErrInvalidPushSubscription)
	// Untrimmed " web_vapid " must also fail P-256 validation before touching PostgreSQL
	_, err = store.UpsertDevice(ctx, notifications.PushDevice{
		TenantID: "t1", UserID: "u1", DeviceID: "d-bad-ws",
		Transport: notifications.PushTransport("  web_vapid  "),
		WebPush: &notifications.WebPushSubscription{
			Endpoint: "https://fcm.googleapis.com/fcm/send/bad",
			Keys:     notifications.WebPushKeys{P256DH: zeroKey, Auth: validAuth},
		},
	})
	assert.ErrorIs(t, err, notifications.ErrInvalidPushSubscription)
	// Unknown transport, control chars, and DDL VARCHAR overflows must fail before touching PostgreSQL
	_, err = store.UpsertDevice(ctx, notifications.PushDevice{
		TenantID: "t1", UserID: "u1", DeviceID: "d-bad-transport",
		Transport: notifications.PushTransport("custom_unknown"), Token: "tok",
	})
	assert.ErrorIs(t, err, notifications.ErrInvalidPushSubscription)
	_, err = store.UpsertDevice(ctx, notifications.PushDevice{
		TenantID: "t1", UserID: "u1", DeviceID: "d-bad-consent",
		Transport: notifications.PushTransportFCMAndroid, Token: "tok",
		ConsentVersion: strings.Repeat("v", 65),
	})
	assert.ErrorIs(t, err, notifications.ErrInvalidPushSubscription)
	assert.Empty(t, db.queries, "invalid P-256 subscription must fail before touching PostgreSQL")

	// Empty inputs on RevokeDevice / ListActiveDevices are clean no-ops
	require.NoError(t, store.RevokeDevice(ctx, "", "u1", "d1"))
	emptyList, err := store.ListActiveDevices(ctx, "t1", "   ")
	require.NoError(t, err)
	assert.Empty(t, emptyList)
	assert.Empty(t, db.queries)

	// Upsert valid WebPush device with ConsentVersion + ExpirationTime
	sub := makeValidWebPushSub(t, "  https://fcm.googleapis.com/fcm/send/ok  ")
	exp := int64(1900000000)
	sub.ExpirationTime = &exp
	saved, err := store.UpsertDevice(ctx, notifications.PushDevice{
		TenantID:       "  t1  ",
		UserID:         "  user-a  ",
		DeviceID:       "  shared-dev  ",
		Transport:      notifications.PushTransportWebVAPID,
		Platform:       notifications.PushPlatformWebDesktop,
		WebPush:        &sub,
		Token:          "cleared-for-webpush",
		Locale:         "en-IN",
		Timezone:       "Asia/Kolkata",
		AppVersion:     "1.2.3",
		ConsentVersion: "2026-01-v1",
	})
	require.NoError(t, err)
	assert.NotEmpty(t, saved.ID)
	assert.Equal(t, "user-a", saved.UserID)
	assert.Equal(t, "2026-01-v1", saved.ConsentVersion)
	assert.Empty(t, saved.Token)
	require.NotNil(t, saved.WebPush)
	assert.Equal(t, "https://fcm.googleapis.com/fcm/send/ok", saved.WebPush.Endpoint)
	require.NotNil(t, saved.WebPush.ExpirationTime)
	assert.Equal(t, exp, *saved.WebPush.ExpirationTime)
	// Verify web_push argument is json.RawMessage (required for pgx.QueryExecModeSimpleProtocol / PgBouncer)
	require.NotEmpty(t, db.upsertArgs)
	_, isRawJSON := db.upsertArgs[0][6].(json.RawMessage)
	assert.True(t, isRawJSON, "web_push arg must be json.RawMessage for PgBouncer QueryExecModeSimpleProtocol")

	// Atomic shared-device ownership rebind to user-b clearing ConsentVersion
	now = t1.Add(10 * time.Minute)
	rebound, err := store.UpsertDevice(ctx, notifications.PushDevice{
		ID:             "explicit-ignored-on-conflict",
		TenantID:       "t1",
		UserID:         "user-b",
		DeviceID:       "shared-dev",
		Transport:      notifications.PushTransportFCMAndroid,
		Platform:       notifications.PushPlatformAndroid,
		Token:          "fcm-b",
		Timezone:       "America/New_York",
		ConsentVersion: "",
	})
	require.NoError(t, err)
	assert.Equal(t, saved.ID, rebound.ID)
	assert.Equal(t, saved.CreatedAt, rebound.CreatedAt)
	assert.Equal(t, now, rebound.UpdatedAt)
	assert.Equal(t, "user-b", rebound.UserID)
	assert.Empty(t, rebound.ConsentVersion)
	assert.Nil(t, rebound.WebPush)
	assert.Equal(t, "fcm-b", rebound.Token)

	// User A no longer owns shared-dev; User B owns it
	listA, err := store.ListActiveDevices(ctx, "t1", "user-a")
	require.NoError(t, err)
	assert.Empty(t, listA)

	// Add more devices out of order for user-b -> ListActiveDevices orders by device_id ASC
	_, err = store.UpsertDevice(ctx, notifications.PushDevice{
		TenantID: "t1", UserID: "user-b", DeviceID: "dev-z",
		Transport: notifications.PushTransportAPNSIOS, Platform: notifications.PushPlatformIOS,
		Token: "apns-z", ConsentVersion: "2026-06-v2",
	})
	require.NoError(t, err)
	_, err = store.UpsertDevice(ctx, notifications.PushDevice{
		TenantID: "t1", UserID: "user-b", DeviceID: "dev-a",
		Transport: notifications.PushTransportFCMWeb, Platform: notifications.PushPlatformWebDesktop,
		Token: "fcm-a",
	})
	require.NoError(t, err)

	listB, err := store.ListActiveDevices(ctx, "t1", "user-b")
	require.NoError(t, err)
	require.Len(t, listB, 3)
	assert.Equal(t, []string{"dev-a", "dev-z", "shared-dev"}, []string{listB[0].DeviceID, listB[1].DeviceID, listB[2].DeviceID})
	assert.Equal(t, "2026-06-v2", listB[1].ConsentVersion)

	// Revoking with wrong user is a no-op
	require.NoError(t, store.RevokeDevice(ctx, "t1", "user-other", "dev-z"))
	listB, err = store.ListActiveDevices(ctx, "t1", "user-b")
	require.NoError(t, err)
	assert.Len(t, listB, 3)

	// Revoking matching user removes from active list, emits AND revoked_at IS NULL, and preserves RevokedAt on repeat calls
	revokeTime := t1.Add(20 * time.Minute)
	now = revokeTime
	require.NoError(t, store.RevokeDevice(ctx, "t1", "user-b", "dev-z"))
	assert.Contains(t, db.queries[len(db.queries)-1], "AND revoked_at IS NULL")
	require.NotNil(t, db.rows["t1:dev-z"].revokedAt)
	assert.Equal(t, revokeTime, *db.rows["t1:dev-z"].revokedAt)

	now = revokeTime.Add(time.Hour)
	require.NoError(t, store.RevokeDevice(ctx, "t1", "user-b", "dev-z"))
	assert.Equal(t, revokeTime, *db.rows["t1:dev-z"].revokedAt, "repeated RevokeDevice must preserve original RevokedAt")

	listB, err = store.ListActiveDevices(ctx, "t1", "user-b")
	require.NoError(t, err)
	require.Len(t, listB, 2)
	assert.Equal(t, []string{"dev-a", "shared-dev"}, []string{listB[0].DeviceID, listB[1].DeviceID})
}

func TestStore_ErrorPathsAndDispatcherIntegration(t *testing.T) {
	ctx := context.Background()

	// 1. Upsert scan error, corrupt web_push JSON, and non-nil RevokedAt UTC conversion
	dbErr := newFakePushDB()
	storeErr, err := pgstore.NewStore(dbErr)
	require.NoError(t, err)

	dbErr.queryRowFn = func(context.Context, string, ...any) pgx.Row {
		return &fakeRow{scanErr: errors.New("db upsert failed")}
	}
	_, err = storeErr.UpsertDevice(ctx, notifications.PushDevice{
		TenantID: "t1", UserID: "u1", DeviceID: "d1",
		Transport: notifications.PushTransportFCMAndroid, Token: "tok",
	})
	assert.ErrorContains(t, err, "notifications/pgstore: failed to upsert push device")

	ist := time.FixedZone("IST", 5*3600+30*60)
	revIST := time.Date(2026, 12, 23, 15, 30, 0, 0, ist)
	dbErr.queryRowFn = func(context.Context, string, ...any) pgx.Row {
		row := storedRow{
			id: "id-1", tenantID: "t1", userID: "u1", deviceID: "d1",
			transport:   string(notifications.PushTransportWebVAPID),
			webPushJSON: []byte("{corrupt"),
			revokedAt:   &revIST,
			lastSeenAt:  revIST, createdAt: revIST, updatedAt: revIST,
		}
		return &fakeRow{values: row.toSlice()}
	}
	_, err = storeErr.UpsertDevice(ctx, notifications.PushDevice{
		TenantID: "t1", UserID: "u1", DeviceID: "d1",
		Transport: notifications.PushTransportFCMAndroid, Token: "tok",
	})
	assert.ErrorContains(t, err, "failed to decode web_push json")

	// SQL 'null'::jsonb must decode to nil WebPush (never a non-nil empty struct)
	dbErr.queryRowFn = func(context.Context, string, ...any) pgx.Row {
		row := storedRow{
			id: "id-null", tenantID: "t1", userID: "u1", deviceID: "d-null",
			transport:   string(notifications.PushTransportFCMAndroid),
			webPushJSON: []byte(" null "),
			token:       "tok",
			lastSeenAt:  revIST, createdAt: revIST, updatedAt: revIST,
		}
		return &fakeRow{values: row.toSlice()}
	}
	nullWPDev, err := storeErr.UpsertDevice(ctx, notifications.PushDevice{
		TenantID: "t1", UserID: "u1", DeviceID: "d-null",
		Transport: notifications.PushTransportFCMAndroid, Token: "tok",
	})
	require.NoError(t, err)
	assert.Nil(t, nullWPDev.WebPush)

	// 2. Revoke Exec error, List Query error, List Scan error, List rows.Err()
	dbErr.execErr = errors.New("revoke failed")
	err = storeErr.RevokeDevice(ctx, "t1", "u1", "d1")
	assert.ErrorContains(t, err, "notifications/pgstore: failed to revoke push device")

	dbErr.queryErr = errors.New("query failed")
	_, err = storeErr.ListActiveDevices(ctx, "t1", "u1")
	assert.ErrorContains(t, err, "notifications/pgstore: failed to list active push devices")

	dbErr.queryErr = nil
	dbErr.queryRowFn = nil
	_, err = storeErr.UpsertDevice(ctx, notifications.PushDevice{
		TenantID: "t1", UserID: "u1", DeviceID: "d1",
		Transport: notifications.PushTransportFCMAndroid, Token: "tok",
	})
	require.NoError(t, err)

	dbErr.rowsScanErr = errors.New("scan boom")
	_, err = storeErr.ListActiveDevices(ctx, "t1", "u1")
	assert.ErrorContains(t, err, "notifications/pgstore: failed to scan push device")

	dbErr.rowsScanErr = nil
	dbErr.rowsIterErr = errors.New("iter boom")
	_, err = storeErr.ListActiveDevices(ctx, "t1", "u1")
	assert.ErrorContains(t, err, "notifications/pgstore: row iteration error")

	// 3. End-to-end PushDispatcher integration with pgstore + automatic 410 pruning
	liveDB := newFakePushDB()
	liveStore, err := pgstore.NewStore(liveDB)
	require.NoError(t, err)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/gone") {
			w.WriteHeader(http.StatusGone)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	pub, priv, err := notifications.GenerateVAPIDKeys()
	require.NoError(t, err)
	wpSender, err := notifications.NewWebPushSender(notifications.WebPushConfig{
		Subject:         "mailto:push@abeta.dev",
		PublicKey:       pub,
		PrivateKey:      priv,
		AllowedHosts:    []string{"*"},
		URLGuardOptions: []urlguard.Option{urlguard.WithAllowHTTP(), urlguard.WithAllowPrivateIPs()},
	})
	require.NoError(t, err)

	okSub := makeValidWebPushSub(t, srv.URL+"/ok")
	goneSub := makeValidWebPushSub(t, srv.URL+"/gone")
	_, err = liveStore.UpsertDevice(ctx, notifications.PushDevice{
		TenantID: "t1", UserID: "u-disp", DeviceID: "d-1",
		Transport: notifications.PushTransportWebVAPID, WebPush: &okSub,
	})
	require.NoError(t, err)
	_, err = liveStore.UpsertDevice(ctx, notifications.PushDevice{
		TenantID: "t1", UserID: "u-disp", DeviceID: "d-2",
		Transport: notifications.PushTransportWebVAPID, WebPush: &goneSub,
	})
	require.NoError(t, err)

	dispatcher := notifications.NewPushDispatcher(liveStore, wpSender, nil)
	res, err := dispatcher.DispatchWithOptions(ctx, "t1", "u-disp", notifications.PushPayload{
		Title: "Order Shipped", Body: "Shipment departed.",
	})
	require.NoError(t, err)
	assert.Equal(t, 1, res.Sent)
	assert.Equal(t, 1, res.Pruned)
	assert.Equal(t, 0, res.Failed)

	remaining, err := liveStore.ListActiveDevices(ctx, "t1", "u-disp")
	require.NoError(t, err)
	require.Len(t, remaining, 1)
	assert.Equal(t, "d-1", remaining[0].DeviceID)
}
