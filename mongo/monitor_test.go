package mongo

import (
	"context"
	"sync"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/event"
)

func TestMetricsMonitorDefaultsAndOptions(t *testing.T) {
	b1 := DefaultDurationBuckets()
	b2 := DefaultDurationBuckets()
	if len(b1) == 0 || len(b1) != len(b2) {
		t.Fatalf("unexpected default buckets: %v", b1)
	}
	b1[0] = 999 * time.Hour
	if b2[0] == 999*time.Hour {
		t.Fatal("DefaultDurationBuckets must return a fresh slice copy")
	}

	// Nil receiver is safe and returns no-op monitors and empty snapshot.
	var nilMon *MetricsMonitor
	if cmNil := nilMon.CommandMonitor(); cmNil == nil || cmNil.Started != nil {
		t.Fatalf("nil CommandMonitor must return non-nil no-op monitor: %+v", cmNil)
	}
	if pmNil := nilMon.PoolMonitor(); pmNil == nil || pmNil.Event != nil {
		t.Fatalf("nil PoolMonitor must return non-nil no-op monitor: %+v", pmNil)
	}
	if snapNil := nilMon.Snapshot(); len(snapNil.Commands) != 0 || snapNil.Started != 0 || snapNil.Pool.PoolClearedTotal != 0 {
		t.Fatalf("nil Snapshot must return empty snapshot: %+v", snapNil)
	}

	// Non-positive custom bounds retain defaults; valid bounds are sorted and deduplicated.
	mDefault := NewMetricsMonitor(nil, WithDurationBuckets(0, -time.Millisecond), WithMaxTrackedCommands(0))
	if len(mDefault.bounds) != len(DefaultDurationBuckets()) || mDefault.maxTrackedCommands != DefaultMaxTrackedCommands {
		t.Fatalf("invalid option values must keep defaults: bounds=%d max=%d", len(mDefault.bounds), mDefault.maxTrackedCommands)
	}

	m := NewMetricsMonitor(
		WithDurationBuckets(50*time.Millisecond, 5*time.Millisecond, -time.Second, 5*time.Millisecond, 100*time.Millisecond),
		WithMaxTrackedCommands(2),
	)
	if len(m.bounds) != 3 || m.bounds[0] != 5*time.Millisecond || m.bounds[1] != 50*time.Millisecond || m.bounds[2] != 100*time.Millisecond {
		t.Fatalf("normalized bounds invalid: %v", m.bounds)
	}

	// Exceeding maxTrackedCommands routes extra commands into "_other" and reuses it.
	cm := m.CommandMonitor()
	ctx := context.Background()
	for _, name := range []string{"find", "insert", "update", "delete", "aggregate"} {
		cm.Started(ctx, &event.CommandStartedEvent{CommandName: name})
	}
	snap := m.Snapshot()
	if snap.Started != 5 {
		t.Fatalf("expected Started=5, got %d", snap.Started)
	}
	if len(snap.Commands) != 3 || snap.Commands["find"].Started != 1 || snap.Commands["insert"].Started != 1 || snap.Commands[otherCommandBucket].Started != 3 {
		t.Fatalf("cardinality cap overflow invalid: %+v", snap.Commands)
	}

	// Oversized or unsafe command names (label injection / control chars / whitespace) fold into "_other".
	longName := "cmd_" + string(make([]byte, maxCommandNameLen+5))
	for _, bad := range []string{"find\nlabel=\"x\"", "find{evil=1}", "bad cmd", longName} {
		cm.Started(ctx, &event.CommandStartedEvent{CommandName: bad})
	}
	// Exercise double-check path in ensureCommandEntryLocked deterministically.
	m.cmdMu.Lock()
	existing := m.ensureCommandEntryLocked("find")
	m.cmdMu.Unlock()
	if existing == nil {
		t.Fatal("expected existing commandEntry for find")
	}
	snapBad := m.Snapshot()
	if snapBad.Commands[otherCommandBucket].Started != 7 || snapBad.Started != 9 {
		t.Fatalf("unsafe/oversized command names must fold into _other: %+v", snapBad)
	}
}

func TestMetricsMonitorCommandsAndImmutability(t *testing.T) {
	m := NewMetricsMonitor(WithDurationBuckets(10*time.Millisecond, 50*time.Millisecond))
	cm := m.CommandMonitor()
	ctx := context.Background()

	// Nil events are safely ignored.
	cm.Started(ctx, nil)
	cm.Succeeded(ctx, nil)
	cm.Failed(ctx, nil)

	// Empty command name maps to "unknown".
	cm.Started(ctx, &event.CommandStartedEvent{CommandName: "   "})
	cm.Succeeded(ctx, &event.CommandSucceededEvent{
		CommandFinishedEvent: event.CommandFinishedEvent{CommandName: "", Duration: -5 * time.Millisecond},
	})

	// Multiple durations for "find": 5ms (<=10ms, <=50ms), 25ms (<=50ms), 120ms (>50ms tail), plus 1 failure at 10ms.
	cm.Started(ctx, &event.CommandStartedEvent{CommandName: "find"})
	cm.Succeeded(ctx, &event.CommandSucceededEvent{
		CommandFinishedEvent: event.CommandFinishedEvent{CommandName: "find", Duration: 25 * time.Millisecond},
	})
	cm.Started(ctx, &event.CommandStartedEvent{CommandName: "find"})
	cm.Succeeded(ctx, &event.CommandSucceededEvent{
		CommandFinishedEvent: event.CommandFinishedEvent{CommandName: "find", Duration: 5 * time.Millisecond},
	})
	cm.Started(ctx, &event.CommandStartedEvent{CommandName: "find"})
	cm.Succeeded(ctx, &event.CommandSucceededEvent{
		CommandFinishedEvent: event.CommandFinishedEvent{CommandName: "find", Duration: 120 * time.Millisecond},
	})
	cm.Started(ctx, &event.CommandStartedEvent{CommandName: "find"})
	cm.Failed(ctx, &event.CommandFailedEvent{
		CommandFinishedEvent: event.CommandFinishedEvent{CommandName: "find", Duration: 10 * time.Millisecond},
	})

	snap := m.Snapshot()
	if snap.Started != 5 || snap.Succeeded != 4 || snap.Failed != 1 {
		t.Fatalf("global counters: %+v", snap)
	}
	unk := snap.Commands[unknownCommandName]
	if unk.Started != 1 || unk.Succeeded != 1 || unk.TotalDurationNanos != 0 || unk.MinDurationNanos != 0 || unk.MaxDurationNanos != 0 {
		t.Fatalf("unknown command metrics: %+v", unk)
	}

	find := snap.Commands["find"]
	wantTotal := (25 + 5 + 120 + 10) * int64(time.Millisecond)
	if find.Started != 4 || find.Succeeded != 3 || find.Failed != 1 ||
		find.TotalDurationNanos != wantTotal ||
		find.MinDurationNanos != int64(5*time.Millisecond) ||
		find.MaxDurationNanos != int64(120*time.Millisecond) {
		t.Fatalf("find metrics: %+v", find)
	}
	// Cumulative buckets: <=10ms has 2 (5ms, 10ms); <=50ms has 3 (5ms, 10ms, 25ms); 120ms is in +Inf tail.
	if len(find.Buckets) != 2 || find.Buckets[0].Count != 2 || find.Buckets[1].Count != 3 {
		t.Fatalf("find buckets: %+v", find.Buckets)
	}

	// Mutating the snapshot must never leak back into MetricsMonitor.
	find.Buckets[0].Count = 999
	delete(snap.Commands, "find")
	snap2 := m.Snapshot()
	if snap2.Commands["find"].Buckets[0].Count != 2 {
		t.Fatalf("snapshot mutation leaked into monitor: %+v", snap2.Commands["find"].Buckets)
	}
}

func TestMetricsMonitorPoolLifecycle(t *testing.T) {
	m := NewMetricsMonitor()
	pm := m.PoolMonitor()

	// Nil event and non-gauge pool lifecycle events are ignored cleanly.
	pm.Event(nil)
	pm.Event(&event.PoolEvent{Type: event.ConnectionPoolCreated, Address: "127.0.0.1:27017"})
	pm.Event(&event.PoolEvent{Type: event.ConnectionPoolReady, Address: "127.0.0.1:27017"})

	// Connection 1: normal create -> ready -> duplicate ready (no-op) -> checkout -> checkin -> close.
	pm.Event(&event.PoolEvent{Type: event.ConnectionCreated, Address: "127.0.0.1:27017", ConnectionID: 1})
	pm.Event(&event.PoolEvent{Type: event.ConnectionReady, Address: "127.0.0.1:27017", ConnectionID: 1})
	pm.Event(&event.PoolEvent{Type: event.ConnectionReady, Address: "127.0.0.1:27017", ConnectionID: 1})
	pm.Event(&event.PoolEvent{Type: event.ConnectionCheckOutStarted, Address: "127.0.0.1:27017"})
	pm.Event(&event.PoolEvent{Type: event.ConnectionCheckedOut, Address: "127.0.0.1:27017", ConnectionID: 1, Duration: 3 * time.Millisecond})

	snap := m.Snapshot()
	if snap.Pool.Created != 1 || snap.Pool.InUse != 1 || snap.Pool.Available != 0 ||
		snap.Pool.WaitCount != 1 || snap.Pool.WaitDurationNanos != int64(3*time.Millisecond) {
		t.Fatalf("after checkout: %+v", snap.Pool)
	}

	pm.Event(&event.PoolEvent{Type: event.ConnectionCheckedIn, Address: "127.0.0.1:27017", ConnectionID: 1})
	pm.Event(&event.PoolEvent{Type: event.ConnectionClosed, Address: "127.0.0.1:27017", ConnectionID: 1})

	// Connection 2: fails handshake before ConnectionReady -> closing must not drive Available negative.
	pm.Event(&event.PoolEvent{Type: event.ConnectionCreated, Address: "127.0.0.1:27017", ConnectionID: 2})
	pm.Event(&event.PoolEvent{Type: event.ConnectionClosed, Address: "127.0.0.1:27017", ConnectionID: 2})

	// Connection 3: closed while in-use (interruption).
	pm.Event(&event.PoolEvent{Type: event.ConnectionCreated, Address: "127.0.0.1:27017", ConnectionID: 3})
	pm.Event(&event.PoolEvent{Type: event.ConnectionReady, Address: "127.0.0.1:27017", ConnectionID: 3})
	pm.Event(&event.PoolEvent{Type: event.ConnectionCheckedOut, Address: "127.0.0.1:27017", ConnectionID: 3, Duration: 2 * time.Millisecond})
	pm.Event(&event.PoolEvent{Type: event.ConnectionClosed, Address: "127.0.0.1:27017", ConnectionID: 3})

	// Checkout failure records CheckOutFailed + wait duration.
	pm.Event(&event.PoolEvent{Type: event.ConnectionCheckOutStarted, Address: "127.0.0.1:27017"})
	pm.Event(&event.PoolEvent{Type: event.ConnectionCheckOutFailed, Address: "127.0.0.1:27017", Duration: 7 * time.Millisecond})

	// ConnectionPoolCleared increments PoolClearedTotal without corrupting gauges.
	pm.Event(&event.PoolEvent{Type: event.ConnectionPoolCleared, Address: "127.0.0.1:27017"})
	pm.Event(&event.PoolEvent{Type: event.ConnectionPoolCleared, Address: "127.0.0.1:27017", Interruption: true})

	snap = m.Snapshot()
	if snap.Pool.Created != 3 || snap.Pool.Closed != 3 || snap.Pool.InUse != 0 || snap.Pool.Available != 0 ||
		snap.Pool.WaitCount != 2 || snap.Pool.CheckOutFailed != 1 || snap.Pool.PoolClearedTotal != 2 ||
		snap.Pool.WaitDurationNanos != int64(12*time.Millisecond) {
		t.Fatalf("after tracked pool lifecycle: %+v", snap.Pool)
	}

	// Anonymous events (ConnectionID == 0) update gauges and floor at 0.
	pm.Event(&event.PoolEvent{Type: event.ConnectionReady})
	pm.Event(&event.PoolEvent{Type: event.ConnectionCheckedOut})
	pm.Event(&event.PoolEvent{Type: event.ConnectionCheckedIn})
	pm.Event(&event.PoolEvent{Type: event.ConnectionClosed})
	pm.Event(&event.PoolEvent{Type: event.ConnectionClosed}) // floored at 0
	pm.Event(&event.PoolEvent{Type: event.ConnectionCheckedIn})
	pm.Event(&event.PoolEvent{Type: event.ConnectionClosed})

	snap = m.Snapshot()
	if snap.Pool.InUse != 0 || snap.Pool.Available != 0 {
		t.Fatalf("anonymous pool gauges must stay non-negative and balanced: %+v", snap.Pool)
	}

	// ConnectionPoolClosed clears all tracked connections for that address without touching peer pools.
	pm.Event(&event.PoolEvent{Type: event.ConnectionReady, Address: "node-a:27017", ConnectionID: 10})
	pm.Event(&event.PoolEvent{Type: event.ConnectionCheckedOut, Address: "node-a:27017", ConnectionID: 11})
	pm.Event(&event.PoolEvent{Type: event.ConnectionReady, Address: "node-b:27017", ConnectionID: 10})
	pm.Event(&event.PoolEvent{Type: event.ConnectionPoolClosed, Address: "node-a:27017"})
	snap = m.Snapshot()
	if snap.Pool.Available != 1 || snap.Pool.InUse != 0 {
		t.Fatalf("ConnectionPoolClosed must clear node-a only, leaving node-b available=1: %+v", snap.Pool)
	}
	pm.Event(&event.PoolEvent{Type: event.ConnectionPoolClosed, Address: "node-b:27017"})

	// Bounded poolConns cap prevents unbounded heap growth when close events are dropped.
	capped := NewMetricsMonitor()
	capped.maxTrackedPoolConns = 2
	cpm := capped.PoolMonitor()
	for id := int64(1); id <= 5; id++ {
		cpm.Event(&event.PoolEvent{Type: event.ConnectionReady, Address: "cap:27017", ConnectionID: id})
	}
	cappedSnap := capped.Snapshot()
	if cappedSnap.Pool.Available != 2 || len(capped.poolConns) != 2 {
		t.Fatalf("poolConns cap must bound live map entries to 2: snap=%+v len=%d", cappedSnap.Pool, len(capped.poolConns))
	}
}

func TestMetricsMonitorConcurrentRace(t *testing.T) {
	m := NewMetricsMonitor()
	cm := m.CommandMonitor()
	pm := m.PoolMonitor()
	ctx := context.Background()

	var wg sync.WaitGroup
	for g := range 16 {
		wg.Add(1)
		go func(id int64) {
			defer wg.Done()
			for i := range 25 {
				cm.Started(ctx, &event.CommandStartedEvent{CommandName: "find"})
				if i%5 == 0 {
					cm.Failed(ctx, &event.CommandFailedEvent{
						CommandFinishedEvent: event.CommandFinishedEvent{CommandName: "find", Duration: 2 * time.Millisecond},
					})
				} else {
					cm.Succeeded(ctx, &event.CommandSucceededEvent{
						CommandFinishedEvent: event.CommandFinishedEvent{CommandName: "find", Duration: time.Millisecond},
					})
				}
				connID := id*100 + int64(i) + 1
				pm.Event(&event.PoolEvent{Type: event.ConnectionCreated, Address: "a:27017", ConnectionID: connID})
				pm.Event(&event.PoolEvent{Type: event.ConnectionReady, Address: "a:27017", ConnectionID: connID})
				pm.Event(&event.PoolEvent{Type: event.ConnectionCheckOutStarted, Address: "a:27017"})
				pm.Event(&event.PoolEvent{Type: event.ConnectionCheckedOut, Address: "a:27017", ConnectionID: connID, Duration: time.Millisecond})
				pm.Event(&event.PoolEvent{Type: event.ConnectionCheckedIn, Address: "a:27017", ConnectionID: connID})
				pm.Event(&event.PoolEvent{Type: event.ConnectionClosed, Address: "a:27017", ConnectionID: connID})
				pm.Event(&event.PoolEvent{Type: event.ConnectionPoolCleared, Address: "a:27017"})
				_ = m.Snapshot()
			}
		}(int64(g))
	}
	wg.Wait()

	snap := m.Snapshot()
	if snap.Started != 400 || snap.Succeeded != 320 || snap.Failed != 80 {
		t.Fatalf("concurrent command totals: %+v", snap)
	}
	if snap.Pool.Created != 400 || snap.Pool.Closed != 400 || snap.Pool.InUse != 0 || snap.Pool.Available != 0 || snap.Pool.WaitCount != 400 || snap.Pool.PoolClearedTotal != 400 {
		t.Fatalf("concurrent pool totals: %+v", snap.Pool)
	}
}
