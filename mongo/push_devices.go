package mongo

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/abeta-dev/go-app-kit/notifications"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"
	mdb "go.mongodb.org/mongo-driver/v2/mongo"
)

// DefaultPushDeviceCollection is the conventional collection name for push device registrations.
const DefaultPushDeviceCollection = "push_devices"

// PushDeviceStore is a MongoDB-backed notifications.PushDeviceStore enforcing unique
// (tenant_id, device_id) atomic ownership rebinding (clearing revoked_at, updating
// user_id/transport/credentials/consent_version/last_seen_at/updated_at, and preserving
// _id and created_at on update), tenant-and-user-scoped idempotent revocation,
// deterministic device_id-ordered active-device listing, and DPDP/GDPR hard deletion.
type PushDeviceStore struct {
	c   collection
	now func() time.Time
}

var _ notifications.PushDeviceStore = (*PushDeviceStore)(nil)

// PushDeviceOption configures a PushDeviceStore.
type PushDeviceOption func(*PushDeviceStore)

// WithPushDeviceClock overrides the clock used for timestamps (deterministic tests).
func WithPushDeviceClock(now func() time.Time) PushDeviceOption {
	return func(s *PushDeviceStore) {
		if now != nil {
			s.now = now
		}
	}
}

// NewPushDeviceStore builds a PushDeviceStore over coll.
func NewPushDeviceStore(coll *mdb.Collection, opts ...PushDeviceOption) (*PushDeviceStore, error) {
	c, err := newDriverCollection(coll)
	if err != nil {
		return nil, err
	}
	return newPushDeviceStore(c, opts...), nil
}

func newPushDeviceStore(c collection, opts ...PushDeviceOption) *PushDeviceStore {
	s := &PushDeviceStore{c: c}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

func (s *PushDeviceStore) currentTime() time.Time {
	if s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

func pushDeviceIndexSpecs() []indexSpec {
	return []indexSpec{
		{
			Keys:   bson.D{{Key: "tenant_id", Value: 1}, {Key: "device_id", Value: 1}},
			Unique: true,
		},
		{
			Keys: bson.D{
				{Key: "tenant_id", Value: 1},
				{Key: "user_id", Value: 1},
				{Key: "revoked_at", Value: 1},
				{Key: "device_id", Value: 1},
			},
		},
	}
}

// EnsurePushDeviceIndexes creates the unique (tenant_id, device_id) index and the
// active-device lookup index (tenant_id, user_id, revoked_at, device_id) idempotently.
func EnsurePushDeviceIndexes(ctx context.Context, coll *mdb.Collection) error {
	return ensureIndexes(ctx, coll, pushDeviceIndexSpecs())
}

// EnsureIndexes creates the unique (tenant_id, device_id) index and the
// active-device lookup index (tenant_id, user_id, revoked_at, device_id) idempotently.
func (s *PushDeviceStore) EnsureIndexes(ctx context.Context) error {
	if err := checkStoreReady(ctx, s != nil && s.c != nil); err != nil {
		return err
	}
	return s.c.createIndexes(ctx, pushDeviceIndexSpecs())
}

type webPushKeysDoc struct {
	P256DH string `bson:"p256dh"`
	Auth   string `bson:"auth"`
}

type webPushSubscriptionDoc struct {
	Endpoint       string         `bson:"endpoint"`
	ExpirationTime *int64         `bson:"expiration_time,omitempty"`
	Keys           webPushKeysDoc `bson:"keys"`
}

type pushDeviceDoc struct {
	ID             string                  `bson:"_id"`
	TenantID       string                  `bson:"tenant_id"`
	UserID         string                  `bson:"user_id"`
	DeviceID       string                  `bson:"device_id"`
	Transport      string                  `bson:"transport"`
	Platform       string                  `bson:"platform"`
	WebPush        *webPushSubscriptionDoc `bson:"web_push,omitempty"`
	Token          string                  `bson:"token,omitempty"`
	Locale         string                  `bson:"locale,omitempty"`
	Timezone       string                  `bson:"timezone,omitempty"`
	AppVersion     string                  `bson:"app_version,omitempty"`
	ConsentVersion string                  `bson:"consent_version,omitempty"`
	FailureCount   int                     `bson:"failure_count"`
	LastSeenAt     time.Time               `bson:"last_seen_at"`
	RevokedAt      *time.Time              `bson:"revoked_at,omitempty"`
	CreatedAt      time.Time               `bson:"created_at"`
	UpdatedAt      time.Time               `bson:"updated_at"`
}

func toWebPushDoc(wp *notifications.WebPushSubscription) *webPushSubscriptionDoc {
	if wp == nil {
		return nil
	}
	doc := &webPushSubscriptionDoc{
		Endpoint: wp.Endpoint,
		Keys: webPushKeysDoc{
			P256DH: wp.Keys.P256DH,
			Auth:   wp.Keys.Auth,
		},
	}
	if wp.ExpirationTime != nil {
		exp := *wp.ExpirationTime
		doc.ExpirationTime = &exp
	}
	return doc
}

func fromWebPushDoc(doc *webPushSubscriptionDoc) *notifications.WebPushSubscription {
	if doc == nil {
		return nil
	}
	wp := &notifications.WebPushSubscription{
		Endpoint: doc.Endpoint,
		Keys: notifications.WebPushKeys{
			P256DH: doc.Keys.P256DH,
			Auth:   doc.Keys.Auth,
		},
	}
	if doc.ExpirationTime != nil {
		exp := *doc.ExpirationTime
		wp.ExpirationTime = &exp
	}
	return wp
}

func (d *pushDeviceDoc) toPushDevice() notifications.PushDevice {
	dev := notifications.PushDevice{
		ID:             d.ID,
		TenantID:       d.TenantID,
		UserID:         d.UserID,
		DeviceID:       d.DeviceID,
		Transport:      notifications.PushTransport(d.Transport),
		Platform:       notifications.PushPlatform(d.Platform),
		WebPush:        fromWebPushDoc(d.WebPush),
		Token:          d.Token,
		Locale:         d.Locale,
		Timezone:       d.Timezone,
		AppVersion:     d.AppVersion,
		ConsentVersion: d.ConsentVersion,
		FailureCount:   d.FailureCount,
		LastSeenAt:     d.LastSeenAt.UTC(),
		CreatedAt:      d.CreatedAt.UTC(),
		UpdatedAt:      d.UpdatedAt.UTC(),
	}
	if d.RevokedAt != nil {
		rev := d.RevokedAt.UTC()
		dev.RevokedAt = &rev
	}
	return dev
}

// UpsertDevice validates and normalizes device via notifications.NormalizePushDevice and
// atomically inserts or rebinds (tenant_id, device_id), clearing revoked_at and resetting
// failure_count while preserving _id and created_at on updates. Retries up to 3 bounded
// context-aware attempts on MongoDB SERVER-14322 E11000 concurrent upsert races.
func (s *PushDeviceStore) UpsertDevice(ctx context.Context, device notifications.PushDevice) (notifications.PushDevice, error) {
	if err := checkStoreReady(ctx, s != nil && s.c != nil); err != nil {
		return notifications.PushDevice{}, err
	}
	normalized, err := notifications.NormalizePushDevice(device)
	if err != nil {
		return notifications.PushDevice{}, err
	}

	id := normalized.ID
	if id == "" {
		id = uuid.Must(uuid.NewV7()).String()
	}

	now := s.currentTime().Truncate(time.Millisecond)
	filter := bson.D{
		{Key: "tenant_id", Value: normalized.TenantID},
		{Key: "device_id", Value: normalized.DeviceID},
	}
	setDoc := bson.D{
		{Key: "user_id", Value: normalized.UserID},
		{Key: "transport", Value: string(normalized.Transport)},
		{Key: "platform", Value: string(normalized.Platform)},
		{Key: "token", Value: normalized.Token},
		{Key: "locale", Value: normalized.Locale},
		{Key: "timezone", Value: normalized.Timezone},
		{Key: "app_version", Value: normalized.AppVersion},
		{Key: "consent_version", Value: normalized.ConsentVersion},
		{Key: "failure_count", Value: 0},
		{Key: "last_seen_at", Value: now},
		{Key: "updated_at", Value: now},
	}
	unsetDoc := bson.D{{Key: "revoked_at", Value: ""}}
	if wpDoc := toWebPushDoc(normalized.WebPush); wpDoc != nil {
		setDoc = append(setDoc, bson.E{Key: "web_push", Value: wpDoc})
	} else {
		unsetDoc = append(unsetDoc, bson.E{Key: "web_push", Value: ""})
	}
	update := bson.D{
		{Key: "$set", Value: setDoc},
		{Key: "$unset", Value: unsetDoc},
		{Key: "$setOnInsert", Value: bson.D{
			{Key: "_id", Value: id},
			{Key: "tenant_id", Value: normalized.TenantID},
			{Key: "device_id", Value: normalized.DeviceID},
			{Key: "created_at", Value: now},
		}},
	}

	var doc pushDeviceDoc
	var found bool
	err = retryDuplicateKey(ctx, defaultUpsertRetryAttempts, func() error {
		doc = pushDeviceDoc{}
		var uErr error
		found, uErr = s.c.findOneAndUpsert(ctx, filter, update, &doc)
		return uErr
	})
	if err != nil {
		return notifications.PushDevice{}, fmt.Errorf("mongo: failed to upsert push device: %w", err)
	}
	if !found {
		return notifications.PushDevice{}, errors.New("mongo: push device upsert returned no document")
	}
	return doc.toPushDevice(), nil
}

// RevokeDevice marks an active push device revoked only when owned by (tenantID, userID).
// Repeated revocations are idempotent no-ops that preserve the original revoked_at timestamp.
// Blank tenantID, userID, or deviceID is a safe no-op.
func (s *PushDeviceStore) RevokeDevice(ctx context.Context, tenantID, userID, deviceID string) error {
	if err := checkStoreReady(ctx, s != nil && s.c != nil); err != nil {
		return err
	}
	tenantID = strings.TrimSpace(tenantID)
	userID = strings.TrimSpace(userID)
	deviceID = strings.TrimSpace(deviceID)
	if tenantID == "" || userID == "" || deviceID == "" {
		return nil
	}
	now := s.currentTime().Truncate(time.Millisecond)
	filter := bson.D{
		{Key: "tenant_id", Value: tenantID},
		{Key: "user_id", Value: userID},
		{Key: "device_id", Value: deviceID},
		{Key: "revoked_at", Value: nil},
	}
	update := bson.D{{Key: "$set", Value: bson.D{
		{Key: "revoked_at", Value: now},
		{Key: "updated_at", Value: now},
	}}}
	if _, err := s.c.updateOne(ctx, filter, update, false); err != nil {
		return fmt.Errorf("mongo: failed to revoke push device: %w", err)
	}
	return nil
}

// ListActiveDevices returns all non-revoked push devices for (tenantID, userID)
// ordered deterministically by device_id ascending. Blank tenantID or userID returns
// an empty non-nil slice.
func (s *PushDeviceStore) ListActiveDevices(ctx context.Context, tenantID, userID string) ([]notifications.PushDevice, error) {
	if err := checkStoreReady(ctx, s != nil && s.c != nil); err != nil {
		return nil, err
	}
	tenantID = strings.TrimSpace(tenantID)
	userID = strings.TrimSpace(userID)
	if tenantID == "" || userID == "" {
		return []notifications.PushDevice{}, nil
	}
	filter := bson.D{
		{Key: "tenant_id", Value: tenantID},
		{Key: "user_id", Value: userID},
		{Key: "revoked_at", Value: nil},
	}
	var docs []pushDeviceDoc
	if err := s.c.find(ctx, filter, bson.D{{Key: "device_id", Value: 1}}, 0, &docs); err != nil {
		return nil, fmt.Errorf("mongo: failed to list active push devices: %w", err)
	}
	out := make([]notifications.PushDevice, 0, len(docs))
	for i := range docs {
		out = append(out, docs[i].toPushDevice())
	}
	return out, nil
}

// DeleteUserDevices hard-deletes all push device registrations (active and revoked)
// belonging to (tenantID, userID) for DPDP/GDPR account erasure, returning the number
// of deleted documents. Blank tenantID or userID is a safe no-op returning (0, nil).
func (s *PushDeviceStore) DeleteUserDevices(ctx context.Context, tenantID, userID string) (int64, error) {
	if err := checkStoreReady(ctx, s != nil && s.c != nil); err != nil {
		return 0, err
	}
	tenantID = strings.TrimSpace(tenantID)
	userID = strings.TrimSpace(userID)
	if tenantID == "" || userID == "" {
		return 0, nil
	}
	filter := bson.D{
		{Key: "tenant_id", Value: tenantID},
		{Key: "user_id", Value: userID},
	}
	deleted, err := s.c.deleteMany(ctx, filter)
	if err != nil {
		return 0, fmt.Errorf("mongo: failed to delete user push devices: %w", err)
	}
	return deleted, nil
}
