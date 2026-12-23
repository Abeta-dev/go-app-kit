package mongo

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/abeta-dev/go-libs/runtimesettings"
	"go.mongodb.org/mongo-driver/v2/bson"
	mdb "go.mongodb.org/mongo-driver/v2/mongo"
)

// DefaultRuntimeSettingsCollection is the conventional collection name for runtime settings.
const DefaultRuntimeSettingsCollection = "runtime_settings"

var (
	// ErrEmptySettingKey is returned by RuntimeSettingsStore operations when key is empty or whitespace.
	ErrEmptySettingKey = errors.New("mongo: runtime setting key must not be empty")
	// ErrInvalidSettingKey is returned when key contains embedded whitespace, control, or format characters.
	ErrInvalidSettingKey = errors.New("mongo: runtime setting key contains invalid characters")
	// ErrSettingVersionConflict is returned by RuntimeSettingsStore.SetIfVersion when the stored
	// version does not match expectedVersion (including create-only expectedVersion == 0 conflicts).
	ErrSettingVersionConflict = errors.New("mongo: runtime setting version conflict")
)

// RuntimeSettingRecord represents one persisted runtime setting entry and its optimistic
// concurrency version and update metadata. String and GoString redact Value so accidental
// logging of a RuntimeSettingRecord never exposes secret configuration values.
type RuntimeSettingRecord struct {
	Key       string    `bson:"_id" json:"key"`
	Value     string    `bson:"value" json:"value"`
	Version   int64     `bson:"version,omitempty" json:"version,omitempty"`
	UpdatedBy string    `bson:"updated_by,omitempty" json:"updated_by,omitempty"`
	UpdatedAt time.Time `bson:"updated_at" json:"updated_at,omitzero"`
}

// String formats the setting metadata with Value redacted to prevent accidental secret leakage in logs.
func (r RuntimeSettingRecord) String() string {
	return fmt.Sprintf("RuntimeSettingRecord{Key:%q, Value:[REDACTED], Version:%d, UpdatedBy:%q}", r.Key, r.Version, r.UpdatedBy)
}

// GoString implements fmt.GoStringer with Value redacted for %#v formatting.
func (r RuntimeSettingRecord) GoString() string {
	return r.String()
}

// RuntimeSettingsStore is a MongoDB-backed runtimesettings.Source with writable
// CRUD and optimistic-concurrency CAS operations keyed by setting name (_id).
// Because _id is uniquely indexed by MongoDB in every collection, no secondary index is required.
type RuntimeSettingsStore struct {
	c   collection
	now func() time.Time
}

var (
	_ runtimesettings.Source         = (*RuntimeSettingsStore)(nil)
	_ runtimesettings.WritableSource = (*RuntimeSettingsStore)(nil)
)

// RuntimeSettingsOption configures a RuntimeSettingsStore.
type RuntimeSettingsOption func(*RuntimeSettingsStore)

// WithRuntimeSettingsClock overrides the clock used to stamp UpdatedAt on Set and SetIfVersion
// (deterministic tests). When unset, MongoDB server time ($currentDate / $$NOW) is used.
func WithRuntimeSettingsClock(now func() time.Time) RuntimeSettingsOption {
	return func(s *RuntimeSettingsStore) {
		if now != nil {
			s.now = now
		}
	}
}

// NewRuntimeSettingsStore builds a RuntimeSettingsStore over coll.
func NewRuntimeSettingsStore(coll *mdb.Collection, opts ...RuntimeSettingsOption) (*RuntimeSettingsStore, error) {
	c, err := newDriverCollection(coll)
	if err != nil {
		return nil, err
	}
	return newRuntimeSettingsStore(c, opts...), nil
}

func newRuntimeSettingsStore(c collection, opts ...RuntimeSettingsOption) *RuntimeSettingsStore {
	s := &RuntimeSettingsStore{c: c}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

func normalizeSettingKey(raw string) (string, error) {
	key := strings.TrimSpace(raw)
	if key == "" {
		return "", ErrEmptySettingKey
	}
	if strings.ContainsFunc(key, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.In(r, unicode.Cf)
	}) {
		return "", ErrInvalidSettingKey
	}
	return key, nil
}

func (s *RuntimeSettingsStore) settingUpdateDoc(value, updatedBy string) bson.D {
	setFields := bson.D{
		{Key: "value", Value: value},
		{Key: "updated_by", Value: strings.TrimSpace(updatedBy)},
	}
	if s.now != nil {
		setFields = append(setFields, bson.E{Key: "updated_at", Value: s.now().UTC()})
		return bson.D{
			{Key: "$set", Value: setFields},
			{Key: "$inc", Value: bson.D{{Key: "version", Value: int64(1)}}},
		}
	}
	return bson.D{
		{Key: "$set", Value: setFields},
		{Key: "$inc", Value: bson.D{{Key: "version", Value: int64(1)}}},
		{Key: "$currentDate", Value: bson.D{{Key: "updated_at", Value: true}}},
	}
}

// Load returns all persisted runtime settings as a key-value map, satisfying
// github.com/abeta-dev/go-libs/runtimesettings.Source directly.
func (s *RuntimeSettingsStore) Load(ctx context.Context) (map[string]string, error) {
	entries, err := s.ListEntries(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(entries))
	for _, entry := range entries {
		out[entry.Key] = entry.Value
	}
	return out, nil
}

// Set creates or updates the runtime setting keyed by key with value and optional
// operator identifier updatedBy, atomically incrementing its monotonic Version counter.
// Retries up to 3 bounded context-aware attempts on SERVER-14322 E11000 upsert races.
func (s *RuntimeSettingsStore) Set(ctx context.Context, key, value, updatedBy string) error {
	if err := checkStoreReady(ctx, s != nil && s.c != nil); err != nil {
		return err
	}
	k, err := normalizeSettingKey(key)
	if err != nil {
		return err
	}
	filter := bson.D{{Key: "_id", Value: k}}
	update := s.settingUpdateDoc(value, updatedBy)
	err = retryDuplicateKey(ctx, defaultUpsertRetryAttempts, func() error {
		_, uErr := s.c.updateOne(ctx, filter, update, true)
		return uErr
	})
	if err != nil {
		return fmt.Errorf("mongo: failed to upsert runtime setting: %w", err)
	}
	return nil
}

// SetIfVersion performs an optimistic-concurrency compare-and-swap write on key.
// Passing expectedVersion == 0 creates the key atomically only if it does not yet exist
// (initializing Version to 1 and wrapping caller values in $literal against BSON expression
// injection). Passing expectedVersion > 0 updates the key only if its persisted Version
// matches expectedVersion, atomically incrementing Version to expectedVersion+1.
// Returns ErrSettingVersionConflict on version mismatch, negative expectedVersion, or duplicate create.
func (s *RuntimeSettingsStore) SetIfVersion(ctx context.Context, key, value, updatedBy string, expectedVersion int64) (RuntimeSettingRecord, error) {
	if err := checkStoreReady(ctx, s != nil && s.c != nil); err != nil {
		return RuntimeSettingRecord{}, err
	}
	k, err := normalizeSettingKey(key)
	if err != nil {
		return RuntimeSettingRecord{}, err
	}
	if expectedVersion < 0 {
		return RuntimeSettingRecord{}, ErrSettingVersionConflict
	}
	var doc RuntimeSettingRecord
	var found bool
	if expectedVersion == 0 {
		var updatedAtExpr any = "$$NOW"
		if s.now != nil {
			updatedAtExpr = s.now().UTC()
		}
		filter := bson.D{
			{Key: "_id", Value: k},
			{Key: "version", Value: insertOnlyStatus},
		}
		update := bson.A{bson.D{{Key: "$set", Value: bson.D{
			{Key: "value", Value: bsonLiteral(value)},
			{Key: "updated_by", Value: bsonLiteral(strings.TrimSpace(updatedBy))},
			{Key: "version", Value: int64(1)},
			{Key: "updated_at", Value: updatedAtExpr},
		}}}}
		found, err = s.c.findOneAndUpsert(ctx, filter, update, &doc)
		if IsDuplicateKey(err) {
			return RuntimeSettingRecord{}, ErrSettingVersionConflict
		}
	} else {
		filter := bson.D{
			{Key: "_id", Value: k},
			{Key: "version", Value: expectedVersion},
		}
		found, err = s.c.findOneAndUpdate(ctx, filter, s.settingUpdateDoc(value, updatedBy), nil, &doc)
	}
	if err != nil {
		return RuntimeSettingRecord{}, fmt.Errorf("mongo: failed to compare-and-swap runtime setting: %w", err)
	}
	if !found {
		return RuntimeSettingRecord{}, ErrSettingVersionConflict
	}
	doc.UpdatedAt = doc.UpdatedAt.UTC()
	return doc, nil
}

// Delete removes the runtime setting for key; deleting a missing key is a no-op.
func (s *RuntimeSettingsStore) Delete(ctx context.Context, key string) error {
	if err := checkStoreReady(ctx, s != nil && s.c != nil); err != nil {
		return err
	}
	k, err := normalizeSettingKey(key)
	if err != nil {
		return err
	}
	if _, err := s.c.deleteOne(ctx, bson.D{{Key: "_id", Value: k}}); err != nil {
		return fmt.Errorf("mongo: failed to delete runtime setting: %w", err)
	}
	return nil
}

// GetEntry loads one runtime setting record and reports whether it exists.
func (s *RuntimeSettingsStore) GetEntry(ctx context.Context, key string) (RuntimeSettingRecord, bool, error) {
	if err := checkStoreReady(ctx, s != nil && s.c != nil); err != nil {
		return RuntimeSettingRecord{}, false, err
	}
	k, err := normalizeSettingKey(key)
	if err != nil {
		return RuntimeSettingRecord{}, false, err
	}
	var doc RuntimeSettingRecord
	found, err := s.c.findOne(ctx, bson.D{{Key: "_id", Value: k}}, nil, &doc)
	if err != nil {
		return RuntimeSettingRecord{}, false, fmt.Errorf("mongo: failed to get runtime setting: %w", err)
	}
	if !found {
		return RuntimeSettingRecord{}, false, nil
	}
	doc.UpdatedAt = doc.UpdatedAt.UTC()
	return doc, true, nil
}

// ListEntries returns every persisted runtime setting record ordered by key.
func (s *RuntimeSettingsStore) ListEntries(ctx context.Context) ([]RuntimeSettingRecord, error) {
	if err := checkStoreReady(ctx, s != nil && s.c != nil); err != nil {
		return nil, err
	}
	var docs []RuntimeSettingRecord
	if err := s.c.find(ctx, bson.D{}, bson.D{{Key: "_id", Value: 1}}, 0, &docs); err != nil {
		return nil, fmt.Errorf("mongo: failed to list runtime settings: %w", err)
	}
	out := make([]RuntimeSettingRecord, 0, len(docs))
	for _, doc := range docs {
		key := strings.TrimSpace(doc.Key)
		if key == "" {
			continue
		}
		doc.Key = key
		doc.UpdatedAt = doc.UpdatedAt.UTC()
		out = append(out, doc)
	}
	return out, nil
}
