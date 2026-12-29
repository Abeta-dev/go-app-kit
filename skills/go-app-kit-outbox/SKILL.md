---
name: go-app-kit-outbox
description: "Implement reliable at-least-once event publishing using github.com/abeta-dev/go-app-kit/outbox (driver-agnostic RelayStore, Rescheduler, MemoryStore, DeferUntil, DedupeKey) and github.com/abeta-dev/go-app-kit/outbox/pgstore (PostgreSQL SELECT FOR UPDATE SKIP LOCKED, UUID lease-token fencing, and exponential jitter backoff). Use when solving dual-write problems, wiring outbox relays, deferring work without consuming retries, or applying PostgreSQL outbox DDL."
---

# `go-app-kit/outbox` — PostgreSQL Transactional Outbox Subskill

Use this skill when implementing transactional event publishing in Go microservices with PostgreSQL (`github.com/jackc/pgx/v5`).

## 1. Required PostgreSQL Schema (DDL)

Apply the DDL migrations in order before starting the PostgreSQL outbox store (`outbox/pgstore`) or relay:
- `outbox/ddl/001_outbox_events.sql` — Creates `outbox_events` with `lease_token UUID`, `locked_until TIMESTAMPTZ`, `retry_count`, and `status` (`PENDING`, `PROCESSING`, `PUBLISHED`, `DEAD_LETTER`).
- `outbox/ddl/002_outbox_concurrency_index.sql` — Creates composite partial index `idx_outbox_poll` for contention-free `SKIP LOCKED` polling and `idx_outbox_aggregate` for entity history lookups.
- `outbox/ddl/003_outbox_dedupe_key.sql` *(optional)* — Adds `dedupe_key TEXT` and partial unique index `idx_outbox_pending_dedupe_key` when enabling `pgstore.WithDedupeKeySupport(true)`.
- `outbox/ddl/004_outbox_published_prune_index.sql` — Creates partial index `idx_outbox_published_prune ON outbox_events (published_at) WHERE status = 'PUBLISHED'` so `PrunePublished` batches read the index instead of scanning every published row.

> **Driver-Agnostic Ports**: Core `outbox` is `pgx`-free and defines driver-agnostic `RelayStore`, `Enqueuer`, optional `Rescheduler`, and `NewMemoryStore()` so MongoDB, SQLite, or custom backends plug in cleanly. For PostgreSQL, use `github.com/abeta-dev/go-app-kit/outbox/pgstore.NewStore` (legacy `outbox.NewPGStore` / `DBOperator` / `Store` were removed in `v0.18.0`).

---

## 2. Transactional Producer Pattern (Dual-Write Prevention)

Always insert the outbox event inside the **same database transaction (`pgx.Tx`)** that mutates domain tables:

```go
import (
	"context"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/abeta-dev/go-app-kit/outbox"
	outboxpg "github.com/abeta-dev/go-app-kit/outbox/pgstore"
)

func CreateInvoiceTx(ctx context.Context, pool *pgxpool.Pool, store *outboxpg.Store, inv Invoice) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// 1. Mutate domain state using tx
	if _, err := tx.Exec(ctx, `INSERT INTO invoices (id, amount_paise) VALUES ($1, $2)`, inv.ID, inv.AmountPaise); err != nil {
		return err
	}

	// 2. Construct and insert outbox event using the SAME tx
	evt, err := outbox.NewEvent("Invoice", inv.ID, "InvoiceIssued", inv)
	if err != nil {
		return err
	}
	if err := store.Insert(ctx, tx, *evt); err != nil {
		return err
	}

	return tx.Commit(ctx)
}
```

---

## 3. Autonomous Background Relay Pattern

Run `outbox.Relay` across $N$ service replicas safely; `SELECT ... FOR UPDATE SKIP LOCKED` and UUID `lease_token` fencing prevent duplicate claims or stale worker clobbering:

```go
import (
	"github.com/abeta-dev/go-app-kit/outbox"
	outboxpg "github.com/abeta-dev/go-app-kit/outbox/pgstore"
)

store, err := outboxpg.NewStore(pool,
	outboxpg.WithLeaseDuration(30*time.Second),
	outboxpg.WithDedupeKeySupport(true), // optional: requires ddl/003_outbox_dedupe_key.sql
)
if err != nil {
	log.Fatal(err)
}

relay, err := outbox.NewRelay(outbox.RelayConfig{
	RelayStore:     store, // accepts any driver-agnostic outbox.RelayStore (outbox/pgstore.Store, outbox.MemoryStore, mongo.OutboxStore)
	Publisher:      myKafkaOrWebhookPublisher, // return outbox.DeferUntil(nextAt, "quiet_hours") to reschedule without incrementing retry_count
	PollInterval:   500 * time.Millisecond,
	PublishTimeout: 5 * time.Second,
	LeaseDuration:  30 * time.Second,
	// Optional BackoffFunc overrides BackoffWithJitter when non-nil (negative durations clamp to 0):
	// BackoffFunc: func(attempt int) time.Duration { ... },
	// Optional Now injects a custom or deterministic clock (pair with WithMemoryClock in tests):
	// Now: clockFn,
	BatchSize:      50,
	Concurrency:    2,
})
if err != nil {
	log.Fatal(err)
}

// Run until context is cancelled during graceful shutdown
go func() {
	if err := relay.Start(ctx); err != nil && !errors.Is(err, context.Canceled) {
		log.Printf("outbox relay stopped with error: %v", err)
	}
}()
```

---

### Retention (`PrunePublished`)

Published rows are kept until deleted. After applying `ddl/004_outbox_published_prune_index.sql`, call `store.PrunePublished(ctx, retention, limit)` from a scheduled job and repeat while it returns `limit` (`limit <= 0` means 10,000). A non-positive retention returns `pgstore.ErrInvalidRetention`.

```go
for {
	n, err := store.PrunePublished(ctx, 7*24*time.Hour, 10_000)
	if err != nil || n < 10_000 {
		break
	}
}
```

---

## 4. Anti-Patterns to Avoid

- **Never** pass the root `*pgxpool.Pool` to `store.Insert(ctx, db, evt)` when a domain transaction is active—pass the active `pgx.Tx` so domain state and outbox insertion commit or roll back atomically.
- **Never** omit `Idempotency-Key` / `event.ID` handling in downstream consumers; transactional outbox guarantees **at-least-once** delivery, so downstream subscribers must be idempotent.
