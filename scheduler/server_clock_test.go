// SPDX-License-Identifier: MIT

package scheduler_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/scheduler"
)

type recordingStore struct {
	mu          sync.Mutex
	serverClock bool
	gotNow      []time.Time
}

func (r *recordingStore) TryAcquire(_ context.Context, _, _ string, now time.Time, _ time.Duration) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.gotNow = append(r.gotNow, now)
	return true, nil
}

func (r *recordingStore) Release(context.Context, string, string) error { return nil }

type serverClockStore struct{ recordingStore }

func (s *serverClockStore) UsesServerClock() bool { return s.serverClock }

func runOnceWith(t *testing.T, store scheduler.LeaseStore) {
	t.Helper()
	nodeClock := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC) // a node running far ahead
	s, err := scheduler.NewScheduler(store, "node-a", scheduler.WithClock(func() time.Time { return nodeClock }))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Register(scheduler.JobConfig{Name: "job", Interval: time.Hour, LeaseTTL: time.Minute, Fn: func(context.Context) error { return nil }}); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.RunOnce(context.Background(), "job"); err != nil || !ok {
		t.Fatalf("RunOnce = %v, %v", ok, err)
	}
}

func TestScheduler_ServerClockStoreGetsZeroNow(t *testing.T) {
	store := &serverClockStore{recordingStore{serverClock: true}}
	runOnceWith(t, store)
	if len(store.gotNow) != 1 || !store.gotNow[0].IsZero() {
		t.Fatalf("server-clock store must get a zero now so it uses its own clock, got %v", store.gotNow)
	}
}

func TestScheduler_NodeClockStoresStillGetNodeTime(t *testing.T) {
	for name, store := range map[string]interface {
		scheduler.LeaseStore
	}{
		"plain":                 &recordingStore{},
		"server-clock disabled": &serverClockStore{recordingStore{serverClock: false}},
	} {
		runOnceWith(t, store)
		var got []time.Time
		switch s := store.(type) {
		case *recordingStore:
			got = s.gotNow
		case *serverClockStore:
			got = s.gotNow
		}
		if len(got) != 1 || got[0].IsZero() {
			t.Fatalf("%s: expected the node's clock, got %v", name, got)
		}
	}
}
