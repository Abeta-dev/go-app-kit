package mongo

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/abeta-dev/go-libs/runtimesettings"
	"go.mongodb.org/mongo-driver/v2/bson"
	mdb "go.mongodb.org/mongo-driver/v2/mongo"
)

// DefaultRuntimeSettingsCollection is the conventional collection name for runtime settings.
const DefaultRuntimeSettingsCollection = "runtime_settings"

// ErrEmptySettingKey is returned by RuntimeSettingsStore operations when key is empty or whitespace.
var ErrEmptySettingKey = errors.New("mongo: runtime setting key must not be empty")

// RuntimeSettingRecord represents one persisted runtime setting entry and its update metadata.
type RuntimeSettingRecord struct {
	Key       string    `bson:"_id" json:"key"`
	Value     string    `bson:"value" json:"value"`
	UpdatedBy string    `bson:"updated_by,omitempty" json:"updated_by,omitempty"`
	UpdatedAt time.Time `bson:"updated_at" json:"updated_at"`
}

// RuntimeSettingsStore is a MongoDB-backed runtimesettings.Source with writable
// CRUD operations keyed by setting name (_id). Because _id is uniquely indexed by
// MongoDB in every collection, no secondary index is required.
type RuntimeSettingsStore struct {
	c   collection
	now func() time.Time
}

var _ runtimesettings.Source = (*RuntimeSettingsStore)(nil)

// RuntimeSettingsOption configures a RuntimeSettingsStore.
type RuntimeSettingsOption func(*RuntimeSettingsStore)

// WithRuntimeSettingsClock overrides the clock used to stamp UpdatedAt on Set
// (deterministic tests). When unset, time.Now is used.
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
	s := &RuntimeSettingsStore{c: c, now: time.Now}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

func (s *RuntimeSettingsStore) ready(ctx context.Context) error {
	if s == nil || s.c == nil {
		return ErrNilCollection
	}
	return ctx.Err()
}

func normalizeSettingKey(raw string) (string, error) {
	key := strings.TrimSpace(raw)
	if key == "" {
		return "", ErrEmptySettingKey
	}
	return key, nil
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
// operator identifier updatedBy. Retries once on SERVER-14322 E11000 upsert races.
func (s *RuntimeSettingsStore) Set(ctx context.Context, key, value, updatedBy string) error {
	if err := s.ready(ctx); err != nil {
		return err
	}
	k, err := normalizeSettingKey(key)
	if err != nil {
		return err
	}
	filter := bson.D{{Key: "_id", Value: k}}
	update := bson.D{{Key: "$set", Value: bson.D{
		{Key: "value", Value: value},
		{Key: "updated_by", Value: strings.TrimSpace(updatedBy)},
		{Key: "updated_at", Value: s.now().UTC()},
	}}}
	_, err = s.c.updateOne(ctx, filter, update, true)
	if IsDuplicateKey(err) {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		_, err = s.c.updateOne(ctx, filter, update, true)
	}
	if err != nil {
		return fmt.Errorf("mongo: failed to upsert runtime setting: %w", err)
	}
	return nil
}

// Delete removes the runtime setting for key; deleting a missing key is a no-op.
func (s *RuntimeSettingsStore) Delete(ctx context.Context, key string) error {
	if err := s.ready(ctx); err != nil {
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
	if err := s.ready(ctx); err != nil {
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
	if err := s.ready(ctx); err != nil {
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
