// SPDX-License-Identifier: MIT

// Package privacy provides data-subject export (GDPR Article 20 portability; DPDP
// Act 2023 s.11 access summary) and legal-hold-aware, ordered idempotent erasure.
//
// Security and reliability invariants:
//   - Zero external dependencies and zero cross-sibling imports (pure Go
//     standard-library leaf package).
//   - Portability exports stream-encode sections through a hard MaxBytes bound
//     before deep-auditing every JSON token (delimited keys, common credential
//     names, Unicode format-char smuggling, and raw PEM private keys) and fail
//     closed with ErrSecretLeakDetected before writing any bytes to the output.
//   - Hard MaxBytes caps prevent unbounded memory and output growth across both
//     deterministic JSON bundles (embedding per-section digests) and deterministic
//     ZIP archives (non-executable 0644 sections/<name>.json entries with fixed
//     timestamps and ZipSlip guards).
//   - Erasure pipelines optionally enforce mandatory tenant binding and required
//     legal-hold checkers, serialize concurrent runs per (tenant_id, subject_id)
//     via context-cancelable locks, evaluate all LegalHoldChecker guards
//     fail-closed before any mutating ErasureStep runs, and persist deterministic
//     StepStatus/FailedStep/PendingSteps progress on failure for safe retry.
package privacy
