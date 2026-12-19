package mongo

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/abeta-dev/go-libs/featureflag"
	"go.mongodb.org/mongo-driver/v2/bson"
	mdb "go.mongodb.org/mongo-driver/v2/mongo"
)

// Conventional collection names for feature-flag persistence.
const (
	DefaultFlagCollection     = "feature_flags"
	DefaultOverrideCollection = "feature_flag_overrides"
)

// FeatureFlagStore is a MongoDB-backed featureflag.Store: global flags live in one
// collection keyed by flag key, tenant overrides in another keyed by (tenant, flag).
type FeatureFlagStore struct {
	flags     collection
	overrides collection
	now       func() time.Time
}

var _ featureflag.Store = (*FeatureFlagStore)(nil)

// FeatureFlagOption configures a FeatureFlagStore.
type FeatureFlagOption func(*FeatureFlagStore)

// WithFeatureFlagClock overrides the clock used to stamp zero UpdatedAt values.
func WithFeatureFlagClock(now func() time.Time) FeatureFlagOption {
	return func(s *FeatureFlagStore) {
		if now != nil {
			s.now = now
		}
	}
}

// NewFeatureFlagStore builds a FeatureFlagStore over the flag and override collections.
func NewFeatureFlagStore(flags, overrides *mdb.Collection, opts ...FeatureFlagOption) (*FeatureFlagStore, error) {
	fc, err := newDriverCollection(flags)
	if err != nil {
		return nil, err
	}
	oc, err := newDriverCollection(overrides)
	if err != nil {
		return nil, err
	}
	return newFeatureFlagStore(fc, oc, opts...), nil
}

func newFeatureFlagStore(flags, overrides collection, opts ...FeatureFlagOption) *FeatureFlagStore {
	s := &FeatureFlagStore{flags: flags, overrides: overrides, now: time.Now}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// EnsureFeatureFlagIndexes creates the unique (tenant, flag) index on the override collection.
func EnsureFeatureFlagIndexes(ctx context.Context, overrides *mdb.Collection) error {
	return ensureIndexes(ctx, overrides, []indexSpec{
		{Keys: bson.D{{Key: "tenant_id", Value: 1}, {Key: "flag_key", Value: 1}}, Unique: true},
	})
}

type flagDoc struct {
	Key         string    `bson:"_id"`
	Category    string    `bson:"category,omitempty"`
	Description string    `bson:"description,omitempty"`
	Enabled     bool      `bson:"enabled"`
	RolloutPct  int       `bson:"rollout_pct"`
	DefaultOn   bool      `bson:"default_on"`
	UpdatedAt   time.Time `bson:"updated_at"`
}

type overrideDoc struct {
	TenantID  string    `bson:"tenant_id"`
	FlagKey   string    `bson:"flag_key"`
	Enabled   bool      `bson:"enabled"`
	Reason    string    `bson:"reason,omitempty"`
	UpdatedAt time.Time `bson:"updated_at"`
}

// LoadFlags returns every global flag ordered by key.
func (s *FeatureFlagStore) LoadFlags(ctx context.Context) ([]featureflag.Flag, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var docs []flagDoc
	if err := s.flags.find(ctx, bson.D{}, bson.D{{Key: "_id", Value: 1}}, 0, &docs); err != nil {
		return nil, fmt.Errorf("mongo: failed to load feature flags: %w", err)
	}
	out := make([]featureflag.Flag, 0, len(docs))
	for _, d := range docs {
		out = append(out, featureflag.Flag{
			Key: d.Key, Category: d.Category, Description: d.Description,
			Enabled: d.Enabled, RolloutPct: d.RolloutPct, DefaultOn: d.DefaultOn,
			UpdatedAt: d.UpdatedAt.UTC(),
		})
	}
	return out, nil
}

// LoadOverrides returns the tenant's overrides ordered by flag key.
func (s *FeatureFlagStore) LoadOverrides(ctx context.Context, tenantID string) ([]featureflag.Override, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	tenant := strings.TrimSpace(tenantID)
	if tenant == "" {
		return nil, featureflag.ErrEmptyTenantID
	}
	var docs []overrideDoc
	err := s.overrides.find(ctx, bson.D{{Key: "tenant_id", Value: tenant}}, bson.D{{Key: "flag_key", Value: 1}}, 0, &docs)
	if err != nil {
		return nil, fmt.Errorf("mongo: failed to load feature flag overrides: %w", err)
	}
	out := make([]featureflag.Override, 0, len(docs))
	for _, d := range docs {
		out = append(out, featureflag.Override{
			TenantID: d.TenantID, FlagKey: d.FlagKey, Enabled: d.Enabled,
			Reason: d.Reason, UpdatedAt: d.UpdatedAt.UTC(),
		})
	}
	return out, nil
}

func validateFlagKey(raw string) (string, error) {
	key := strings.TrimSpace(raw)
	if key == "" || strings.ContainsFunc(key, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) {
		return "", featureflag.ErrInvalidFlagKey
	}
	return key, nil
}

// UpsertFlag creates or replaces a global flag.
func (s *FeatureFlagStore) UpsertFlag(ctx context.Context, flag featureflag.Flag) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	key, err := validateFlagKey(flag.Key)
	if err != nil {
		return err
	}
	if flag.RolloutPct < 0 || flag.RolloutPct > 100 {
		return featureflag.ErrInvalidRolloutPct
	}
	updated := flag.UpdatedAt
	if updated.IsZero() {
		updated = s.now()
	}
	update := bson.D{{Key: "$set", Value: bson.D{
		{Key: "category", Value: flag.Category},
		{Key: "description", Value: flag.Description},
		{Key: "enabled", Value: flag.Enabled},
		{Key: "rollout_pct", Value: flag.RolloutPct},
		{Key: "default_on", Value: flag.DefaultOn},
		{Key: "updated_at", Value: updated.UTC()},
	}}}
	if _, err := s.flags.updateOne(ctx, bson.D{{Key: "_id", Value: key}}, update, true); err != nil {
		return fmt.Errorf("mongo: failed to upsert feature flag: %w", err)
	}
	return nil
}

// SetOverride creates or replaces a tenant override. Retries once on MongoDB
// E11000 duplicate-key races (SERVER-14322) when concurrent upserts contend on
// the unique (tenant_id, flag_key) index.
func (s *FeatureFlagStore) SetOverride(ctx context.Context, o featureflag.Override) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	tenant := strings.TrimSpace(o.TenantID)
	if tenant == "" {
		return featureflag.ErrEmptyTenantID
	}
	key, err := validateFlagKey(o.FlagKey)
	if err != nil {
		return err
	}
	updated := o.UpdatedAt
	if updated.IsZero() {
		updated = s.now()
	}
	update := bson.D{{Key: "$set", Value: bson.D{
		{Key: "enabled", Value: o.Enabled},
		{Key: "reason", Value: o.Reason},
		{Key: "updated_at", Value: updated.UTC()},
	}}}
	filter := bson.D{{Key: "tenant_id", Value: tenant}, {Key: "flag_key", Value: key}}
	_, err = s.overrides.updateOne(ctx, filter, update, true)
	if isDuplicateKey(err) {
		_, err = s.overrides.updateOne(ctx, filter, update, true)
	}
	if err != nil {
		return fmt.Errorf("mongo: failed to set feature flag override: %w", err)
	}
	return nil
}

// DeleteOverride removes a tenant override; deleting a missing override is not an error.
func (s *FeatureFlagStore) DeleteOverride(ctx context.Context, tenantID, flagKey string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	tenant := strings.TrimSpace(tenantID)
	if tenant == "" {
		return featureflag.ErrEmptyTenantID
	}
	key, err := validateFlagKey(flagKey)
	if err != nil {
		return err
	}
	filter := bson.D{{Key: "tenant_id", Value: tenant}, {Key: "flag_key", Value: key}}
	if _, err := s.overrides.deleteOne(ctx, filter); err != nil {
		return fmt.Errorf("mongo: failed to delete feature flag override: %w", err)
	}
	return nil
}
