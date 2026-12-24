package mongo

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/notifications"
	"go.mongodb.org/mongo-driver/v2/bson"
)

func validTestWebPushSubscription(t *testing.T, exp *int64) *notifications.WebPushSubscription {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	auth := make([]byte, 16)
	for i := range auth {
		auth[i] = byte(i + 1)
	}
	return &notifications.WebPushSubscription{
		Endpoint:       "https://fcm.googleapis.com/fcm/send/test-sub-1",
		ExpirationTime: exp,
		Keys: notifications.WebPushKeys{
			P256DH: base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
			Auth:   base64.RawURLEncoding.EncodeToString(auth),
		},
	}
}

func TestPushDeviceStoreUpsertAndRebind(t *testing.T) {
	t0 := time.Date(2026, 12, 24, 10, 0, 0, 500_000, time.UTC)
	t1 := t0.Add(5 * time.Minute)
	now := t0
	exp := int64(1799999999000)

	var stored *pushDeviceDoc
	var lastFilter bson.D
	var lastUpdate bson.D

	fc := &fakeColl{
		fauUpsert: func(filter, update any, out any) (bool, error) {
			lastFilter = filter.(bson.D)
			lastUpdate = update.(bson.D)
			setDoc := lastUpdate[0].Value.(bson.D)
			unsetDoc := lastUpdate[1].Value.(bson.D)
			insDoc := lastUpdate[2].Value.(bson.D)

			if stored == nil {
				stored = &pushDeviceDoc{
					ID:        insDoc[0].Value.(string),
					TenantID:  insDoc[1].Value.(string),
					DeviceID:  insDoc[2].Value.(string),
					CreatedAt: insDoc[3].Value.(time.Time),
				}
			}
			for _, elem := range setDoc {
				switch elem.Key {
				case "user_id":
					stored.UserID = elem.Value.(string)
				case "transport":
					stored.Transport = elem.Value.(string)
				case "platform":
					stored.Platform = elem.Value.(string)
				case "token":
					stored.Token = elem.Value.(string)
				case "locale":
					stored.Locale = elem.Value.(string)
				case "timezone":
					stored.Timezone = elem.Value.(string)
				case "app_version":
					stored.AppVersion = elem.Value.(string)
				case "consent_version":
					stored.ConsentVersion = elem.Value.(string)
				case "failure_count":
					stored.FailureCount = elem.Value.(int)
				case "last_seen_at":
					stored.LastSeenAt = elem.Value.(time.Time)
				case "updated_at":
					stored.UpdatedAt = elem.Value.(time.Time)
				case "web_push":
					stored.WebPush = elem.Value.(*webPushSubscriptionDoc)
				}
			}
			for _, elem := range unsetDoc {
				switch elem.Key {
				case "revoked_at":
					stored.RevokedAt = nil
				case "web_push":
					stored.WebPush = nil
				}
			}
			*(out.(*pushDeviceDoc)) = *stored
			return true, nil
		},
	}

	store := newPushDeviceStore(fc, nil, WithPushDeviceClock(nil), WithPushDeviceClock(func() time.Time { return now }))
	wp := validTestWebPushSubscription(t, &exp)

	// 1. Initial insert of a web_vapid device with whitespace padding and explicit ExpirationTime.
	created, err := store.UpsertDevice(context.Background(), notifications.PushDevice{
		TenantID:       " tenant-1 ",
		UserID:         " user-a ",
		DeviceID:       " dev-shared ",
		Transport:      notifications.PushTransportWebVAPID,
		Platform:       notifications.PushPlatformWebDesktop,
		WebPush:        wp,
		Token:          "ignored-for-web-vapid",
		Locale:         " en-IN ",
		Timezone:       " Asia/Kolkata ",
		AppVersion:     " 1.2.3 ",
		ConsentVersion: " v2026.1 ",
	})
	if err != nil {
		t.Fatalf("UpsertDevice insert: %v", err)
	}
	if created.ID == "" || created.TenantID != "tenant-1" || created.UserID != "user-a" || created.DeviceID != "dev-shared" {
		t.Fatalf("unexpected created identity: %+v", created)
	}
	if created.Token != "" || created.WebPush == nil || created.WebPush.ExpirationTime == nil || *created.WebPush.ExpirationTime != exp {
		t.Fatalf("expected web_push subscription preserved and token cleared: %+v", created)
	}
	if created.ConsentVersion != "v2026.1" || created.FailureCount != 0 || created.RevokedAt != nil {
		t.Fatalf("unexpected metadata: %+v", created)
	}
	if !created.CreatedAt.Equal(t0.Truncate(time.Millisecond)) || !created.UpdatedAt.Equal(t0.Truncate(time.Millisecond)) {
		t.Fatalf("unexpected timestamps: %+v", created)
	}
	if len(lastFilter) != 2 || lastFilter[0].Key != "tenant_id" || lastFilter[1].Key != "device_id" {
		t.Fatalf("unexpected upsert filter: %+v", lastFilter)
	}

	// Mutating caller's ExpirationTime pointer must not alias stored document.
	wantExp := exp
	*wp.ExpirationTime = 123
	if *created.WebPush.ExpirationTime != wantExp {
		t.Fatal("returned WebPush.ExpirationTime aliased caller pointer")
	}

	// Simulate revocation on stored doc, then rebind shared device to user-b on FCM transport.
	revTime := t0.Add(time.Minute)
	stored.RevokedAt = &revTime
	stored.FailureCount = 3
	now = t1

	rebound, err := store.UpsertDevice(context.Background(), notifications.PushDevice{
		ID:        "caller-supplied-new-id-ignored-on-update",
		TenantID:  "tenant-1",
		UserID:    "user-b",
		DeviceID:  "dev-shared",
		Transport: notifications.PushTransportFCMAndroid,
		Platform:  notifications.PushPlatformAndroid,
		Token:     "fcm-token-b",
		Timezone:  "UTC",
	})
	if err != nil {
		t.Fatalf("UpsertDevice rebind: %v", err)
	}
	if rebound.ID != created.ID {
		t.Fatalf("update must preserve original _id: got %q want %q", rebound.ID, created.ID)
	}
	if !rebound.CreatedAt.Equal(created.CreatedAt) {
		t.Fatalf("update must preserve createdAt: got %v want %v", rebound.CreatedAt, created.CreatedAt)
	}
	if rebound.UserID != "user-b" || rebound.Transport != notifications.PushTransportFCMAndroid || rebound.Token != "fcm-token-b" {
		t.Fatalf("unexpected rebound fields: %+v", rebound)
	}
	if rebound.WebPush != nil || rebound.RevokedAt != nil || rebound.FailureCount != 0 || rebound.ConsentVersion != "" {
		t.Fatalf("rebind must clear web_push, revoked_at, failure_count, and consent_version: %+v", rebound)
	}
	if !rebound.LastSeenAt.Equal(t1.Truncate(time.Millisecond)) || !rebound.UpdatedAt.Equal(t1.Truncate(time.Millisecond)) {
		t.Fatalf("rebind timestamps not updated: %+v", rebound)
	}
}

func TestPushDeviceStoreUpsertErrorsAndRetry(t *testing.T) {
	ctx := context.Background()

	// Nil receiver and canceled context.
	var nilStore *PushDeviceStore
	if _, err := nilStore.UpsertDevice(ctx, notifications.PushDevice{}); !errors.Is(err, ErrNilCollection) {
		t.Fatalf("nil store UpsertDevice: %v", err)
	}
	s := newPushDeviceStore(&fakeColl{})
	if _, err := s.UpsertDevice(canceledCtx(), notifications.PushDevice{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled UpsertDevice: %v", err)
	}

	// Invalid device rejected via NormalizePushDevice.
	if _, err := s.UpsertDevice(ctx, notifications.PushDevice{TenantID: "t1", UserID: "u1", DeviceID: "d1", Transport: "bad"}); !errors.Is(err, notifications.ErrInvalidPushSubscription) {
		t.Fatalf("expected ErrInvalidPushSubscription, got %v", err)
	}

	validDev := notifications.PushDevice{
		ID:        "explicit-id",
		TenantID:  "t1",
		UserID:    "u1",
		DeviceID:  "d1",
		Transport: notifications.PushTransportFCMWeb,
		Token:     "tok-1",
	}

	// SERVER-14322 duplicate-key retry resets partial decode state and succeeds on second attempt
	// (also exercises default wall clock when s.now == nil).
	attempts := 0
	retryStore := newPushDeviceStore(&fakeColl{
		fauUpsert: func(_, _ any, out any) (bool, error) {
			attempts++
			if attempts == 1 {
				*(out.(*pushDeviceDoc)) = pushDeviceDoc{ConsentVersion: "stale-from-failed-attempt"}
				return false, dupKeyErr()
			}
			*(out.(*pushDeviceDoc)) = pushDeviceDoc{
				ID:        "explicit-id",
				TenantID:  "t1",
				UserID:    "u1",
				DeviceID:  "d1",
				Transport: string(notifications.PushTransportFCMWeb),
				Token:     "tok-1",
				CreatedAt: time.Now().UTC(),
				UpdatedAt: time.Now().UTC(),
			}
			return true, nil
		},
	})
	got, err := retryStore.UpsertDevice(ctx, validDev)
	if err != nil || attempts != 2 || got.ID != "explicit-id" || got.ConsentVersion != "" {
		t.Fatalf("retry upsert: got=%+v attempts=%d err=%v", got, attempts, err)
	}

	// Driver error propagates wrapped.
	errStore := newPushDeviceStore(&fakeColl{
		fauUpsert: func(_, _ any, _ any) (bool, error) { return false, errBoom },
	})
	if _, err := errStore.UpsertDevice(ctx, validDev); !errors.Is(err, errBoom) {
		t.Fatalf("expected errBoom, got %v", err)
	}

	// Empty post-image (!found, nil) fails closed.
	emptyStore := newPushDeviceStore(&fakeColl{
		fauUpsert: func(_, _ any, _ any) (bool, error) { return false, nil },
	})
	if _, err := emptyStore.UpsertDevice(ctx, validDev); err == nil {
		t.Fatal("expected error when findOneAndUpsert returns no document")
	}

	// Direct toPushDevice check for non-nil RevokedAt UTC normalization.
	ist := time.FixedZone("IST", 5*3600+30*60)
	rev := time.Date(2026, 12, 24, 15, 30, 0, 0, ist)
	revDoc := pushDeviceDoc{
		ID:        "d-rev",
		RevokedAt: &rev,
	}
	mapped := revDoc.toPushDevice()
	if mapped.RevokedAt == nil || mapped.RevokedAt.Location() != time.UTC || !mapped.RevokedAt.Equal(rev.UTC()) {
		t.Fatalf("expected UTC RevokedAt, got %+v", mapped.RevokedAt)
	}
}

func TestPushDeviceStoreRevokeListDeleteAndIndexes(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 12, 0, 0, 999_000, time.UTC)

	var nilStore *PushDeviceStore
	if err := nilStore.EnsureIndexes(ctx); !errors.Is(err, ErrNilCollection) {
		t.Fatalf("nil EnsureIndexes: %v", err)
	}
	if err := nilStore.RevokeDevice(ctx, "t1", "u1", "d1"); !errors.Is(err, ErrNilCollection) {
		t.Fatalf("nil RevokeDevice: %v", err)
	}
	if _, err := nilStore.ListActiveDevices(ctx, "t1", "u1"); !errors.Is(err, ErrNilCollection) {
		t.Fatalf("nil ListActiveDevices: %v", err)
	}
	if _, err := nilStore.DeleteUserDevices(ctx, "t1", "u1"); !errors.Is(err, ErrNilCollection) {
		t.Fatalf("nil DeleteUserDevices: %v", err)
	}

	var gotSpecs []indexSpec
	var revokeFilter bson.D
	var revokeUpsert bool
	var listFilter bson.D
	var listSort bson.D
	var delFilter bson.D

	fc := &fakeColl{
		onCreateIndexes: func(specs []indexSpec) error {
			gotSpecs = specs
			return nil
		},
		update: func(filter, _ any, upsert bool) (int64, error) {
			revokeFilter = filter.(bson.D)
			revokeUpsert = upsert
			return 1, nil
		},
		onFind: func(filter any, sort bson.D, _ int64, out any) error {
			listFilter = filter.(bson.D)
			listSort = sort
			*(out.(*[]pushDeviceDoc)) = []pushDeviceDoc{
				{
					ID:        "id-a",
					TenantID:  "t1",
					UserID:    "u1",
					DeviceID:  "dev-a",
					Transport: string(notifications.PushTransportFCMAndroid),
					Token:     "tok-a",
					CreatedAt: now,
					UpdatedAt: now,
				},
				{
					ID:        "id-b",
					TenantID:  "t1",
					UserID:    "u1",
					DeviceID:  "dev-b",
					Transport: string(notifications.PushTransportWebVAPID),
					WebPush: &webPushSubscriptionDoc{
						Endpoint: "https://fcm.googleapis.com/fcm/send/b",
						Keys:     webPushKeysDoc{P256DH: "p", Auth: "a"},
					},
					CreatedAt: now,
					UpdatedAt: now,
				},
			}
			return nil
		},
		delMany: func(filter any) (int64, error) {
			delFilter = filter.(bson.D)
			return 3, nil
		},
	}

	store := newPushDeviceStore(fc, WithPushDeviceClock(func() time.Time { return now }))

	// EnsureIndexes verifies unique (tenant_id, device_id) and lookup (tenant_id, user_id, revoked_at, device_id).
	if err := store.EnsureIndexes(ctx); err != nil {
		t.Fatalf("EnsureIndexes: %v", err)
	}
	if len(gotSpecs) != 2 || !gotSpecs[0].Unique || len(gotSpecs[0].Keys) != 2 || len(gotSpecs[1].Keys) != 4 {
		t.Fatalf("unexpected index specs: %+v", gotSpecs)
	}

	// Blank inputs are safe no-ops.
	if err := store.RevokeDevice(ctx, "", "u1", "d1"); err != nil {
		t.Fatalf("blank tenant RevokeDevice: %v", err)
	}
	if err := store.RevokeDevice(ctx, "t1", " ", "d1"); err != nil {
		t.Fatalf("blank user RevokeDevice: %v", err)
	}
	if err := store.RevokeDevice(ctx, "t1", "u1", ""); err != nil {
		t.Fatalf("blank device RevokeDevice: %v", err)
	}
	if list, err := store.ListActiveDevices(ctx, " ", "u1"); err != nil || list == nil || len(list) != 0 {
		t.Fatalf("blank tenant ListActiveDevices: list=%#v err=%v", list, err)
	}
	if list, err := store.ListActiveDevices(ctx, "t1", ""); err != nil || list == nil || len(list) != 0 {
		t.Fatalf("blank user ListActiveDevices: list=%#v err=%v", list, err)
	}
	if n, err := store.DeleteUserDevices(ctx, "", "u1"); err != nil || n != 0 {
		t.Fatalf("blank tenant DeleteUserDevices: n=%d err=%v", n, err)
	}
	if n, err := store.DeleteUserDevices(ctx, "t1", " "); err != nil || n != 0 {
		t.Fatalf("blank user DeleteUserDevices: n=%d err=%v", n, err)
	}

	// Scoped RevokeDevice.
	if err := store.RevokeDevice(ctx, " t1 ", " u1 ", " dev-a "); err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	if revokeUpsert || len(revokeFilter) != 4 || revokeFilter[0].Value != "t1" || revokeFilter[1].Value != "u1" || revokeFilter[2].Value != "dev-a" || revokeFilter[3].Key != "revoked_at" || revokeFilter[3].Value != nil {
		t.Fatalf("unexpected revoke filter/upsert: upsert=%v filter=%+v", revokeUpsert, revokeFilter)
	}

	// Scoped ListActiveDevices ordered by device_id ascending.
	devices, err := store.ListActiveDevices(ctx, " t1 ", " u1 ")
	if err != nil {
		t.Fatalf("ListActiveDevices: %v", err)
	}
	if len(devices) != 2 || devices[0].DeviceID != "dev-a" || devices[1].DeviceID != "dev-b" || devices[1].WebPush == nil {
		t.Fatalf("unexpected active devices: %+v", devices)
	}
	if len(listFilter) != 3 || listFilter[2].Key != "revoked_at" || listFilter[2].Value != nil || len(listSort) != 1 || listSort[0].Key != "device_id" || listSort[0].Value != 1 {
		t.Fatalf("unexpected list filter/sort: filter=%+v sort=%+v", listFilter, listSort)
	}

	// Hard-delete all devices for (tenant, user).
	deleted, err := store.DeleteUserDevices(ctx, " t1 ", " u1 ")
	if err != nil || deleted != 3 {
		t.Fatalf("DeleteUserDevices: deleted=%d err=%v", deleted, err)
	}
	if len(delFilter) != 2 || delFilter[0].Value != "t1" || delFilter[1].Value != "u1" {
		t.Fatalf("unexpected delete filter: %+v", delFilter)
	}

	// Driver error propagation.
	failStore := newPushDeviceStore(&fakeColl{
		update:  func(_, _ any, _ bool) (int64, error) { return 0, errBoom },
		onFind:  func(_ any, _ bson.D, _ int64, _ any) error { return errBoom },
		delMany: func(_ any) (int64, error) { return 0, errBoom },
	})
	if err := failStore.RevokeDevice(ctx, "t1", "u1", "d1"); !errors.Is(err, errBoom) {
		t.Fatalf("RevokeDevice error: %v", err)
	}
	if _, err := failStore.ListActiveDevices(ctx, "t1", "u1"); !errors.Is(err, errBoom) {
		t.Fatalf("ListActiveDevices error: %v", err)
	}
	if _, err := failStore.DeleteUserDevices(ctx, "t1", "u1"); !errors.Is(err, errBoom) {
		t.Fatalf("DeleteUserDevices error: %v", err)
	}
}
