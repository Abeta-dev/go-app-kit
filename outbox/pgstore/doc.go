// Package pgstore provides the PostgreSQL (pgx/v5) Store adapter for
// github.com/abeta-dev/go-app-kit/outbox, implementing outbox.RelayStore,
// outbox.Rescheduler, and outbox.Enqueuer with SELECT FOR UPDATE SKIP LOCKED
// row-level leasing, UUID lease_token fencing, and optional DedupeKey coalescing.
package pgstore
