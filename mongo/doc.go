// Package mongo provides MongoDB (mongo-driver/v2) adapters for go-app-kit ports.
//
// It is a separate Go module (github.com/abeta-dev/go-app-kit/mongo) so the root
// go-app-kit module stays free of the MongoDB driver. The stores satisfy:
//
//   - scheduler.LeaseStore + scheduler.LeaseRenewer via LeaseStore
//   - outbox.RelayStore + outbox.Enqueuer + outbox.Rescheduler via OutboxStore
//   - audit.Store (plus AppendWithRetry and ListFiltered) via AuditStore
//   - notifications.PushDeviceStore (plus DPDP/GDPR DeleteUserDevices) via PushDeviceStore
//   - featureflag.Store (go-libs) via FeatureFlagStore
//   - idempotency.Store (go-libs) via IdempotencyStore
//   - revocation.Backend + revocation.SubjectRevocationStore (go-libs) via RevocationStore
//   - runtimesettings.Source (go-libs) plus writable CRUD via RuntimeSettingsStore
//   - single-use SHA-256-hashed TTL OAuth state persistence via OAuthStateStore
//   - atomic global and per-user cache-eviction epoch counters via CacheEpochStore
//
// In addition, Connect and Ping provide configurable MongoDB v2 client bootstrap and
// health checking, and MetricsMonitor provides generic event.CommandMonitor and
// event.PoolMonitor telemetry with immutable MetricsSnapshot views.
//
// Every store accepts a *mongo.Collection (so callers own connection pooling,
// credentials, and read/write concerns) and has an Ensure*Indexes helper that creates
// the indexes it relies on idempotently. Internally each store talks to a narrow
// collection seam (adapter pattern), which keeps the business logic unit-testable
// without a server and the driver surface isolated in one file.
package mongo
