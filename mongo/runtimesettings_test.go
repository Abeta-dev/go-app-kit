package mongo

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abeta-dev/go-libs/runtimesettings"
	"go.mongodb.org/mongo-driver/v2/bson"
	mdb "go.mongodb.org/mongo-driver/v2/mongo"
)

func TestRuntimeSettingsStoreConstructorAndRedaction(t *testing.T) {
	if _, err := NewRuntimeSettingsStore(nil); !errors.Is(err, ErrNilCollection) {
		t.Fatalf("nil coll: %v", err)
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	store, err := NewRuntimeSettingsStore(&mdb.Collection{}, nil, WithRuntimeSettingsClock(nil), WithRuntimeSettingsClock(func() time.Time { return now }))
	if err != nil || store == nil || !store.now().Equal(now) {
		t.Fatalf("constructor: store=%v err=%v", store, err)
	}
	defaultStore, err := NewRuntimeSettingsStore(&mdb.Collection{})
	if err != nil || defaultStore.now != nil {
		t.Fatalf("default store must use server clock (nil now): err=%v", err)
	}

	rec := RuntimeSettingRecord{
		Key:       "webhook.secret",
		Value:     "super-secret-signing-key-999",
		Version:   3,
		UpdatedBy: "ops-1",
		UpdatedAt: now,
	}
	for _, formatted := range []string{rec.String(), fmt.Sprintf("%+v", rec), fmt.Sprintf("%#v", rec)} {
		if strings.Contains(formatted, "super-secret-signing-key-999") {
			t.Fatalf("formatted RuntimeSettingRecord leaked secret value: %s", formatted)
		}
		if !strings.Contains(formatted, "[REDACTED]") {
			t.Fatalf("formatted RuntimeSettingRecord missing [REDACTED]: %s", formatted)
		}
	}
}

func TestRuntimeSettingsStoreGuardsAndValidation(t *testing.T) {
	ctx := context.Background()
	canceled := canceledCtx()

	// Nil receiver and zero-value store fail closed with ErrNilCollection.
	for _, s := range []*RuntimeSettingsStore{nil, {}} {
		if _, err := s.Load(ctx); !errors.Is(err, ErrNilCollection) {
			t.Fatalf("Load guard: %v", err)
		}
		if err := s.Set(ctx, "k", "v", "op"); !errors.Is(err, ErrNilCollection) {
			t.Fatalf("Set guard: %v", err)
		}
		if _, err := s.SetIfVersion(ctx, "k", "v", "op", 0); !errors.Is(err, ErrNilCollection) {
			t.Fatalf("SetIfVersion guard: %v", err)
		}
		if err := s.Delete(ctx, "k"); !errors.Is(err, ErrNilCollection) {
			t.Fatalf("Delete guard: %v", err)
		}
		if _, _, err := s.GetEntry(ctx, "k"); !errors.Is(err, ErrNilCollection) {
			t.Fatalf("GetEntry guard: %v", err)
		}
		if _, err := s.ListEntries(ctx); !errors.Is(err, ErrNilCollection) {
			t.Fatalf("ListEntries guard: %v", err)
		}
	}

	s := newRuntimeSettingsStore(&fakeColl{})
	if _, err := s.Load(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("Load canceled: %v", err)
	}
	if err := s.Set(canceled, "k", "v", "op"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Set canceled: %v", err)
	}
	if _, err := s.SetIfVersion(canceled, "k", "v", "op", 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("SetIfVersion canceled: %v", err)
	}
	if err := s.Delete(canceled, "k"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Delete canceled: %v", err)
	}
	if _, _, err := s.GetEntry(canceled, "k"); !errors.Is(err, context.Canceled) {
		t.Fatalf("GetEntry canceled: %v", err)
	}
	if _, err := s.ListEntries(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("ListEntries canceled: %v", err)
	}

	for _, blank := range []string{"", "   ", "\t\n"} {
		if err := s.Set(ctx, blank, "v", "op"); !errors.Is(err, ErrEmptySettingKey) {
			t.Fatalf("Set blank %q: %v", blank, err)
		}
		if _, err := s.SetIfVersion(ctx, blank, "v", "op", 0); !errors.Is(err, ErrEmptySettingKey) {
			t.Fatalf("SetIfVersion blank %q: %v", blank, err)
		}
		if err := s.Delete(ctx, blank); !errors.Is(err, ErrEmptySettingKey) {
			t.Fatalf("Delete blank %q: %v", blank, err)
		}
		if _, _, err := s.GetEntry(ctx, blank); !errors.Is(err, ErrEmptySettingKey) {
			t.Fatalf("GetEntry blank %q: %v", blank, err)
		}
	}

	for _, invalid := range []string{"bad key", "bad\x00key", "bad\nkey", "bad\u202ekey"} {
		if err := s.Set(ctx, invalid, "v", "op"); !errors.Is(err, ErrInvalidSettingKey) {
			t.Fatalf("Set invalid %q: %v", invalid, err)
		}
		if _, err := s.SetIfVersion(ctx, invalid, "v", "op", 0); !errors.Is(err, ErrInvalidSettingKey) {
			t.Fatalf("SetIfVersion invalid %q: %v", invalid, err)
		}
		if err := s.Delete(ctx, invalid); !errors.Is(err, ErrInvalidSettingKey) {
			t.Fatalf("Delete invalid %q: %v", invalid, err)
		}
		if _, _, err := s.GetEntry(ctx, invalid); !errors.Is(err, ErrInvalidSettingKey) {
			t.Fatalf("GetEntry invalid %q: %v", invalid, err)
		}
	}

	if _, err := s.SetIfVersion(ctx, "k", "v", "op", -1); !errors.Is(err, ErrSettingVersionConflict) {
		t.Fatalf("negative expectedVersion must return ErrSettingVersionConflict: %v", err)
	}
}

func TestRuntimeSettingsStoreCRUDAndErrors(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nonUTC := time.FixedZone("IST", 5*3600+30*60)
	ctx := context.Background()

	var (
		gotFilter bson.D
		gotUpdate bson.D
		gotUpsert bool
		delFilter bson.D
	)
	f := &fakeColl{
		update: func(filter, update any, upsert bool) (int64, error) {
			gotFilter = filter.(bson.D)
			gotUpdate = update.(bson.D)
			gotUpsert = upsert
			return 1, nil
		},
		del: func(filter any) (int64, error) {
			delFilter = filter.(bson.D)
			return 1, nil
		},
		onFindOne: func(filter any, _ bson.D, out any) (bool, error) {
			if filter.(bson.D)[0].Value == "missing" {
				return false, nil
			}
			*(out.(*RuntimeSettingRecord)) = RuntimeSettingRecord{
				Key:       "max.retries",
				Value:     "$5",
				Version:   2,
				UpdatedBy: "ops-1",
				UpdatedAt: now.In(nonUTC),
			}
			return true, nil
		},
		onFind: func(_ any, sort bson.D, _ int64, out any) error {
			if len(sort) != 1 || sort[0].Key != "_id" || sort[0].Value != 1 {
				t.Errorf("expected sort {_id: 1}, got %+v", sort)
			}
			*(out.(*[]RuntimeSettingRecord)) = []RuntimeSettingRecord{
				{Key: "   ", Value: "ignored"},
				{Key: "alpha", Value: "1", Version: 1, UpdatedBy: "ops-1", UpdatedAt: now.In(nonUTC)},
				{Key: " beta ", Value: "true", Version: 3, UpdatedAt: now},
			}
			return nil
		},
	}

	// Default server-clock store uses $currentDate: {updated_at: true} and $inc: {version: 1}.
	srvStore := newRuntimeSettingsStore(f)
	if err := srvStore.Set(ctx, "server.key", "$5", "ops-srv"); err != nil {
		t.Fatalf("Set server clock: %v", err)
	}
	if len(gotUpdate) != 3 || gotUpdate[1].Key != "$inc" || gotUpdate[2].Key != "$currentDate" {
		t.Fatalf("expected $set + $inc + $currentDate, got %+v", gotUpdate)
	}

	// Clock-injected store sets explicit UTC updated_at and increments version.
	s := newRuntimeSettingsStore(f, WithRuntimeSettingsClock(func() time.Time { return now.In(nonUTC) }))
	if err := s.Set(ctx, " max.retries ", "$5", " ops-1 "); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if !gotUpsert || gotFilter[0].Key != "_id" || gotFilter[0].Value != "max.retries" {
		t.Fatalf("unexpected filter/upsert: %+v upsert=%v", gotFilter, gotUpsert)
	}
	setFields := gotUpdate[0].Value.(bson.D)
	if setFields[0].Value != "$5" || setFields[1].Value != "ops-1" || !setFields[2].Value.(time.Time).Equal(now) {
		t.Fatalf("unexpected $set payload: %+v", setFields)
	}
	incFields := gotUpdate[1].Value.(bson.D)
	if incFields[0].Key != "version" || incFields[0].Value != int64(1) {
		t.Fatalf("unexpected $inc payload: %+v", incFields)
	}

	// GetEntry found and missing.
	rec, ok, err := s.GetEntry(ctx, " max.retries ")
	if err != nil || !ok || rec.Key != "max.retries" || rec.Value != "$5" || rec.Version != 2 || rec.UpdatedBy != "ops-1" || rec.UpdatedAt.Location() != time.UTC {
		t.Fatalf("GetEntry found: rec=%+v ok=%v err=%v", rec, ok, err)
	}
	if rec, ok, err := s.GetEntry(ctx, "missing"); err != nil || ok || rec.Key != "" {
		t.Fatalf("GetEntry missing: rec=%+v ok=%v err=%v", rec, ok, err)
	}

	// ListEntries and Load skip blank keys and normalize UTC timestamps.
	entries, err := s.ListEntries(ctx)
	if err != nil || len(entries) != 2 || entries[0].Key != "alpha" || entries[0].UpdatedAt.Location() != time.UTC || entries[1].Key != "beta" {
		t.Fatalf("ListEntries: %+v err=%v", entries, err)
	}
	loaded, err := s.Load(ctx)
	if err != nil || len(loaded) != 2 || loaded["alpha"] != "1" || loaded["beta"] != "true" {
		t.Fatalf("Load: %+v err=%v", loaded, err)
	}

	// Delete removes trimmed key.
	if err := s.Delete(ctx, " alpha "); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if delFilter[0].Key != "_id" || delFilter[0].Value != "alpha" {
		t.Fatalf("Delete filter: %+v", delFilter)
	}

	// SERVER-14322 E11000 retry succeeds on 3rd attempt.
	calls := 0
	f.update = func(_, _ any, _ bool) (int64, error) {
		calls++
		if calls < 3 {
			return 0, dupKeyErr()
		}
		return 1, nil
	}
	if err := s.Set(ctx, "race.key", "ok", "ops"); err != nil || calls != 3 {
		t.Fatalf("Set SERVER-14322 retry: err=%v calls=%d", err, calls)
	}

	// Context canceled between SERVER-14322 retries aborts immediately.
	retryCtx, cancelRetry := context.WithCancel(ctx)
	cancelCalls := 0
	f.update = func(_, _ any, _ bool) (int64, error) {
		cancelCalls++
		cancelRetry()
		return 0, dupKeyErr()
	}
	if err := s.Set(retryCtx, "race.cancel", "ok", "ops"); !errors.Is(err, context.Canceled) || cancelCalls != 1 {
		t.Fatalf("Set cancel retry: err=%v calls=%d", err, cancelCalls)
	}

	// Propagated errors across all operations.
	f.update = func(_, _ any, _ bool) (int64, error) { return 0, errBoom }
	if err := s.Set(ctx, "k", "v", "op"); !errors.Is(err, errBoom) {
		t.Fatalf("Set err: %v", err)
	}
	f.del = func(any) (int64, error) { return 0, errBoom }
	if err := s.Delete(ctx, "k"); !errors.Is(err, errBoom) {
		t.Fatalf("Delete err: %v", err)
	}
	f.onFindOne = func(any, bson.D, any) (bool, error) { return false, errBoom }
	if _, _, err := s.GetEntry(ctx, "k"); !errors.Is(err, errBoom) {
		t.Fatalf("GetEntry err: %v", err)
	}
	f.onFind = func(any, bson.D, int64, any) error { return errBoom }
	if _, err := s.ListEntries(ctx); !errors.Is(err, errBoom) {
		t.Fatalf("ListEntries err: %v", err)
	}
	if _, err := s.Load(ctx); !errors.Is(err, errBoom) {
		t.Fatalf("Load err: %v", err)
	}
}

func TestRuntimeSettingsStoreSetIfVersion(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nonUTC := time.FixedZone("IST", 5*3600+30*60)
	ctx := context.Background()

	var (
		gotCreateFilter bson.D
		gotCreatePipe   bson.A
		gotUpdateFilter bson.D
	)
	f := &fakeColl{
		fauUpsert: func(filter, update any, out any) (bool, error) {
			gotCreateFilter = filter.(bson.D)
			gotCreatePipe = update.(bson.A)
			*(out.(*RuntimeSettingRecord)) = RuntimeSettingRecord{
				Key:       "api.limit",
				Value:     "$100",
				Version:   1,
				UpdatedBy: "ops-1",
				UpdatedAt: now.In(nonUTC),
			}
			return true, nil
		},
		fau: func(filter, _ any, _ bson.D, out any) (bool, error) {
			gotUpdateFilter = filter.(bson.D)
			*(out.(*RuntimeSettingRecord)) = RuntimeSettingRecord{
				Key:       "api.limit",
				Value:     "200",
				Version:   2,
				UpdatedBy: "ops-2",
				UpdatedAt: now.In(nonUTC),
			}
			return true, nil
		},
	}

	// Server-clock create-only CAS (expectedVersion == 0) uses $$NOW and $literal.
	srvStore := newRuntimeSettingsStore(f)
	rec, err := srvStore.SetIfVersion(ctx, "api.limit", "$100", "ops-1", 0)
	if err != nil || rec.Version != 1 || rec.Value != "$100" || rec.UpdatedAt.Location() != time.UTC {
		t.Fatalf("SetIfVersion create (server clock): rec=%+v err=%v", rec, err)
	}
	if len(gotCreateFilter) != 2 || gotCreateFilter[1].Key != "version" || gotCreateFilter[1].Value != insertOnlyStatus {
		t.Fatalf("unexpected create-only filter: %+v", gotCreateFilter)
	}
	stage := gotCreatePipe[0].(bson.D)[0].Value.(bson.D)
	if stage[0].Value.(bson.D)[0].Key != "$literal" || stage[3].Value != "$$NOW" {
		t.Fatalf("create-only pipeline must wrap value in $literal and use $$NOW: %+v", stage)
	}

	// Clock-injected create-only CAS stamps explicit UTC timestamp.
	clkStore := newRuntimeSettingsStore(f, WithRuntimeSettingsClock(func() time.Time { return now.In(nonUTC) }))
	if _, err := clkStore.SetIfVersion(ctx, "api.limit", "$100", "ops-1", 0); err != nil {
		t.Fatalf("SetIfVersion create (injected clock): %v", err)
	}
	clkStage := gotCreatePipe[0].(bson.D)[0].Value.(bson.D)
	if !clkStage[3].Value.(time.Time).Equal(now) {
		t.Fatalf("clock-injected create pipeline must use UTC clock: %+v", clkStage)
	}

	// Duplicate create maps E11000 to ErrSettingVersionConflict; empty post-image also conflicts.
	f.fauUpsert = func(_, _ any, _ any) (bool, error) { return false, dupKeyErr() }
	if _, err := srvStore.SetIfVersion(ctx, "api.limit", "x", "ops", 0); !errors.Is(err, ErrSettingVersionConflict) {
		t.Fatalf("duplicate create: %v", err)
	}
	f.fauUpsert = func(_, _ any, _ any) (bool, error) { return false, nil }
	if _, err := srvStore.SetIfVersion(ctx, "api.limit", "x", "ops", 0); !errors.Is(err, ErrSettingVersionConflict) {
		t.Fatalf("missing create post-image: %v", err)
	}
	f.fauUpsert = func(_, _ any, _ any) (bool, error) { return false, errBoom }
	if _, err := srvStore.SetIfVersion(ctx, "api.limit", "x", "ops", 0); !errors.Is(err, errBoom) {
		t.Fatalf("create db err: %v", err)
	}

	// Update CAS (expectedVersion > 0) filters by (_id, version).
	rec, err = clkStore.SetIfVersion(ctx, "api.limit", "200", "ops-2", 1)
	if err != nil || rec.Version != 2 || len(gotUpdateFilter) != 2 || gotUpdateFilter[1].Key != "version" || gotUpdateFilter[1].Value != int64(1) {
		t.Fatalf("SetIfVersion update: rec=%+v filter=%+v err=%v", rec, gotUpdateFilter, err)
	}
	f.fau = func(_, _ any, _ bson.D, _ any) (bool, error) { return false, nil }
	if _, err := clkStore.SetIfVersion(ctx, "api.limit", "300", "ops-3", 1); !errors.Is(err, ErrSettingVersionConflict) {
		t.Fatalf("stale version conflict: %v", err)
	}
	f.fau = func(_, _ any, _ bson.D, _ any) (bool, error) { return false, errBoom }
	if _, err := clkStore.SetIfVersion(ctx, "api.limit", "300", "ops-3", 1); !errors.Is(err, errBoom) {
		t.Fatalf("update db err: %v", err)
	}
}

type runtimeSettingsMemFake struct {
	mu   sync.Mutex
	docs map[string]RuntimeSettingRecord
}

func (m *runtimeSettingsMemFake) insertOne(context.Context, any) error { return nil }
func (m *runtimeSettingsMemFake) findOneAndDelete(context.Context, any, any) (bool, error) {
	return false, nil
}
func (m *runtimeSettingsMemFake) deleteMany(context.Context, any) (int64, error) { return 0, nil }
func (m *runtimeSettingsMemFake) createIndexes(context.Context, []indexSpec) error {
	return nil
}

func (m *runtimeSettingsMemFake) updateOne(_ context.Context, filter, update any, _ bool) (int64, error) {
	key := filter.(bson.D)[0].Value.(string)
	fields := update.(bson.D)[0].Value.(bson.D)
	m.mu.Lock()
	rec := m.docs[key]
	rec.Key = key
	rec.Version++
	for _, elem := range fields {
		switch elem.Key {
		case "value":
			rec.Value = elem.Value.(string)
		case "updated_by":
			rec.UpdatedBy = elem.Value.(string)
		case "updated_at":
			rec.UpdatedAt = elem.Value.(time.Time)
		}
	}
	m.docs[key] = rec
	m.mu.Unlock()
	return 1, nil
}

func (m *runtimeSettingsMemFake) findOneAndUpsert(_ context.Context, filter, update any, out any) (bool, error) {
	key := filter.(bson.D)[0].Value.(string)
	stage := update.(bson.A)[0].(bson.D)[0].Value.(bson.D)
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.docs[key]; exists {
		return false, dupKeyErr()
	}
	rec := RuntimeSettingRecord{
		Key:       key,
		Value:     stage[0].Value.(bson.D)[0].Value.(string),
		UpdatedBy: stage[1].Value.(bson.D)[0].Value.(string),
		Version:   stage[2].Value.(int64),
		UpdatedAt: stage[3].Value.(time.Time),
	}
	m.docs[key] = rec
	*(out.(*RuntimeSettingRecord)) = rec
	return true, nil
}

func (m *runtimeSettingsMemFake) findOneAndUpdate(_ context.Context, filter, update any, _ bson.D, out any) (bool, error) {
	f := filter.(bson.D)
	key := f[0].Value.(string)
	wantVer := f[1].Value.(int64)
	fields := update.(bson.D)[0].Value.(bson.D)
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.docs[key]
	if !ok || rec.Version != wantVer {
		return false, nil
	}
	rec.Version++
	for _, elem := range fields {
		switch elem.Key {
		case "value":
			rec.Value = elem.Value.(string)
		case "updated_by":
			rec.UpdatedBy = elem.Value.(string)
		case "updated_at":
			rec.UpdatedAt = elem.Value.(time.Time)
		}
	}
	m.docs[key] = rec
	*(out.(*RuntimeSettingRecord)) = rec
	return true, nil
}

func (m *runtimeSettingsMemFake) deleteOne(_ context.Context, filter any) (int64, error) {
	key := filter.(bson.D)[0].Value.(string)
	m.mu.Lock()
	_, ok := m.docs[key]
	delete(m.docs, key)
	m.mu.Unlock()
	if !ok {
		return 0, nil
	}
	return 1, nil
}

func (m *runtimeSettingsMemFake) findOne(_ context.Context, filter any, _ bson.D, out any) (bool, error) {
	key := filter.(bson.D)[0].Value.(string)
	m.mu.Lock()
	rec, ok := m.docs[key]
	m.mu.Unlock()
	if !ok {
		return false, nil
	}
	*(out.(*RuntimeSettingRecord)) = rec
	return true, nil
}

func (m *runtimeSettingsMemFake) find(_ context.Context, _ any, _ bson.D, _ int64, out any) error {
	m.mu.Lock()
	keys := make([]string, 0, len(m.docs))
	for k := range m.docs {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	res := make([]RuntimeSettingRecord, 0, len(keys))
	for _, k := range keys {
		res = append(res, m.docs[k])
	}
	m.mu.Unlock()
	*(out.(*[]RuntimeSettingRecord)) = res
	return nil
}

func TestRuntimeSettingsStoreWithGoLibsEndToEndOffline(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	mem := &runtimeSettingsMemFake{docs: make(map[string]RuntimeSettingRecord)}
	src := newRuntimeSettingsStore(mem, WithRuntimeSettingsClock(func() time.Time { return now }))

	store, err := runtimesettings.New(src, runtimesettings.WithTTL(0))
	if err != nil {
		t.Fatalf("runtimesettings.New: %v", err)
	}
	ctx := context.Background()

	// Create-only CAS initializes version 1; concurrent duplicate create fails with ErrSettingVersionConflict.
	v1, err := src.SetIfVersion(ctx, "rate.limit", "250", "admin-1", 0)
	if err != nil || v1.Version != 1 {
		t.Fatalf("SetIfVersion create: rec=%+v err=%v", v1, err)
	}
	if _, err := src.SetIfVersion(ctx, "rate.limit", "999", "admin-2", 0); !errors.Is(err, ErrSettingVersionConflict) {
		t.Fatalf("duplicate create must fail with ErrSettingVersionConflict: %v", err)
	}
	v2, err := src.SetIfVersion(ctx, "rate.limit", "300", "admin-2", v1.Version)
	if err != nil || v2.Version != 2 {
		t.Fatalf("SetIfVersion update: rec=%+v err=%v", v2, err)
	}
	if _, err := src.SetIfVersion(ctx, "rate.limit", "400", "admin-1", v1.Version); !errors.Is(err, ErrSettingVersionConflict) {
		t.Fatalf("stale CAS update must fail with ErrSettingVersionConflict: %v", err)
	}

	if err := src.Set(ctx, "maintenance.mode", "true", "admin-1"); err != nil {
		t.Fatal(err)
	}
	if err := store.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if got := store.Int("rate.limit", 10, 1, 1000); got != 300 {
		t.Fatalf("Int(rate.limit) = %d, want 300", got)
	}
	if !store.Bool("maintenance.mode", false) {
		t.Fatal("Bool(maintenance.mode) must be true")
	}

	// Deleting a key falls back to the code default after refresh.
	if err := src.Delete(ctx, "rate.limit"); err != nil {
		t.Fatal(err)
	}
	if err := store.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if got := store.Int("rate.limit", 10, 1, 1000); got != 10 {
		t.Fatalf("Int(rate.limit) after delete = %d, want default 10", got)
	}
}
