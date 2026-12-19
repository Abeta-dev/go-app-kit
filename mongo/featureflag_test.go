package mongo

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/abeta-dev/go-libs/featureflag"
	"go.mongodb.org/mongo-driver/v2/bson"
)

func TestFeatureFlagLoad(t *testing.T) {
	flags, overrides := &fakeColl{}, &fakeColl{}
	s := newFeatureFlagStore(flags, overrides, nil, WithFeatureFlagClock(nil))
	ctx := context.Background()

	out, err := s.LoadFlags(ctx)
	if err != nil || len(out) != 0 {
		t.Fatalf("empty: %v %v", out, err)
	}
	flags.onFind = func(_ any, sort bson.D, _ int64, o any) error {
		if sort[0].Key != "_id" {
			t.Fatalf("sort: %v", sort)
		}
		*(o.(*[]flagDoc)) = []flagDoc{{Key: "a", Enabled: true, RolloutPct: 50, Category: "c", Description: "d", DefaultOn: true}}
		return nil
	}
	out, err = s.LoadFlags(ctx)
	if err != nil || len(out) != 1 || out[0].Key != "a" || !out[0].Enabled || out[0].RolloutPct != 50 {
		t.Fatalf("flags: %+v %v", out, err)
	}
	flags.onFind = func(any, bson.D, int64, any) error { return errBoom }
	if _, err := s.LoadFlags(ctx); !errors.Is(err, errBoom) {
		t.Fatalf("err: %v", err)
	}
	if _, err := s.LoadFlags(canceledCtx()); !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx: %v", err)
	}

	overrides.onFind = func(filter any, _ bson.D, _ int64, o any) error {
		if filter.(bson.D)[0].Value != "t" {
			t.Fatalf("tenant must be trimmed: %v", filter)
		}
		*(o.(*[]overrideDoc)) = []overrideDoc{{TenantID: "t", FlagKey: "a", Enabled: true, Reason: "r"}}
		return nil
	}
	ov, err := s.LoadOverrides(ctx, " t ")
	if err != nil || len(ov) != 1 || ov[0].FlagKey != "a" || ov[0].Reason != "r" {
		t.Fatalf("overrides: %+v %v", ov, err)
	}
	if _, err := s.LoadOverrides(ctx, " "); !errors.Is(err, featureflag.ErrEmptyTenantID) {
		t.Fatalf("tenant: %v", err)
	}
	overrides.onFind = func(any, bson.D, int64, any) error { return errBoom }
	if _, err := s.LoadOverrides(ctx, "t"); !errors.Is(err, errBoom) {
		t.Fatalf("err: %v", err)
	}
	if _, err := s.LoadOverrides(canceledCtx(), "t"); !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx: %v", err)
	}
}

func TestFeatureFlagWrites(t *testing.T) {
	now := time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)
	flags, overrides := &fakeColl{}, &fakeColl{}
	s := newFeatureFlagStore(flags, overrides, WithFeatureFlagClock(func() time.Time { return now }))
	ctx := context.Background()

	var set bson.D
	flags.update = func(filter, update any, upsert bool) (int64, error) {
		if !upsert || filter.(bson.D)[0].Value != "k" {
			t.Fatalf("flag upsert: %v %v", filter, upsert)
		}
		set = update.(bson.D)[0].Value.(bson.D)
		return 1, nil
	}
	if err := s.UpsertFlag(ctx, featureflag.Flag{Key: " k ", RolloutPct: 10}); err != nil {
		t.Fatal(err)
	}
	if !set[5].Value.(time.Time).Equal(now) {
		t.Fatalf("zero UpdatedAt must be stamped: %v", set)
	}
	explicit := now.Add(time.Hour)
	if err := s.UpsertFlag(ctx, featureflag.Flag{Key: "k", UpdatedAt: explicit}); err != nil || !set[5].Value.(time.Time).Equal(explicit) {
		t.Fatalf("explicit UpdatedAt: %v %v", err, set)
	}
	for _, bad := range []featureflag.Flag{{Key: " "}, {Key: "a b"}, {Key: "a\x7f"}, {Key: "a\u00a0b"}, {Key: "a\u2003b"}, {Key: "a\u0085b"}, {Key: "a\x00b"}} {
		if err := s.UpsertFlag(ctx, bad); !errors.Is(err, featureflag.ErrInvalidFlagKey) {
			t.Fatalf("key %q: %v", bad.Key, err)
		}
	}
	if err := s.UpsertFlag(ctx, featureflag.Flag{Key: "k", RolloutPct: 101}); !errors.Is(err, featureflag.ErrInvalidRolloutPct) {
		t.Fatalf("pct: %v", err)
	}
	if err := s.UpsertFlag(ctx, featureflag.Flag{Key: "k", RolloutPct: -1}); !errors.Is(err, featureflag.ErrInvalidRolloutPct) {
		t.Fatalf("pct: %v", err)
	}
	flags.update = func(any, any, bool) (int64, error) { return 0, errBoom }
	if err := s.UpsertFlag(ctx, featureflag.Flag{Key: "k"}); !errors.Is(err, errBoom) {
		t.Fatalf("err: %v", err)
	}
	if err := s.UpsertFlag(canceledCtx(), featureflag.Flag{Key: "k"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx: %v", err)
	}

	overrides.update = func(filter, _ any, upsert bool) (int64, error) {
		f := filter.(bson.D)
		if !upsert || f[0].Value != "t" || f[1].Value != "k" {
			t.Fatalf("override upsert: %v", f)
		}
		return 1, nil
	}
	if err := s.SetOverride(ctx, featureflag.Override{TenantID: " t ", FlagKey: " k ", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetOverride(ctx, featureflag.Override{TenantID: "t", FlagKey: "k", UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	// SERVER-14322 concurrent upsert E11000 race retries once and succeeds.
	retryCalls := 0
	overrides.update = func(_, _ any, _ bool) (int64, error) {
		retryCalls++
		if retryCalls == 1 {
			return 0, dupKeyErr()
		}
		return 1, nil
	}
	if err := s.SetOverride(ctx, featureflag.Override{TenantID: "t", FlagKey: "k", Enabled: true}); err != nil || retryCalls != 2 {
		t.Fatalf("SERVER-14322 retry: err=%v calls=%d", err, retryCalls)
	}
	if err := s.SetOverride(ctx, featureflag.Override{FlagKey: "k"}); !errors.Is(err, featureflag.ErrEmptyTenantID) {
		t.Fatalf("tenant: %v", err)
	}
	for _, badKey := range []string{"", " ", "a b", "a\u00a0b", "a\u0085b", "a\x00b"} {
		if err := s.SetOverride(ctx, featureflag.Override{TenantID: "t", FlagKey: badKey}); !errors.Is(err, featureflag.ErrInvalidFlagKey) {
			t.Fatalf("SetOverride key %q: %v", badKey, err)
		}
	}
	overrides.update = func(any, any, bool) (int64, error) { return 0, errBoom }
	if err := s.SetOverride(ctx, featureflag.Override{TenantID: "t", FlagKey: "k"}); !errors.Is(err, errBoom) {
		t.Fatalf("err: %v", err)
	}
	if err := s.SetOverride(canceledCtx(), featureflag.Override{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx: %v", err)
	}

	if err := s.DeleteOverride(ctx, "t", "k"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteOverride(ctx, " ", "k"); !errors.Is(err, featureflag.ErrEmptyTenantID) {
		t.Fatalf("tenant: %v", err)
	}
	for _, badKey := range []string{" ", "a b", "a\u00a0b", "a\u0085b", "a\x00b"} {
		if err := s.DeleteOverride(ctx, "t", badKey); !errors.Is(err, featureflag.ErrInvalidFlagKey) {
			t.Fatalf("DeleteOverride key %q: %v", badKey, err)
		}
	}
	overrides.del = func(any) (int64, error) { return 0, errBoom }
	if err := s.DeleteOverride(ctx, "t", "k"); !errors.Is(err, errBoom) {
		t.Fatalf("err: %v", err)
	}
	if err := s.DeleteOverride(canceledCtx(), "t", "k"); !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx: %v", err)
	}
}
