// SPDX-License-Identifier: MIT

// Package privacy provides DPDP and GDPR data-subject portability export and
// legal-hold-aware, ordered idempotent erasure orchestration.
//
// Security and reliability invariants:
//   - Zero external dependencies and zero cross-sibling imports (pure Go
//     standard-library leaf package).
//   - Portability exports deep-audit every serialized JSON section against a
//     normalized secret-key deny-list and fail closed with ErrSecretLeakDetected
//     before writing any bytes to the output writer.
//   - Hard MaxBytes caps prevent unbounded memory and output growth across both
//     deterministic JSON bundles and deterministic ZIP archives (sanitized
//     sections/<name>.json entries with fixed timestamps).
//   - Erasure pipelines evaluate all registered LegalHoldChecker instances
//     fail-closed (both held=true and checker errors block execution) before any
//     mutating ErasureStep runs, and return partial ErasureReport progress on
//     step failure for safe idempotent retry.
package privacy
