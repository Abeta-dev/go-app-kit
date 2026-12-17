// SPDX-License-Identifier: MIT

// Package dataport provides a lightweight, generic CSV data-migration and
// staged ingestion engine with dry-run validation, FSM-enforced lifecycle
// transitions, and reversible commit/rollback tracking.
//
// Built atop github.com/abeta-dev/go-libs/csvimport and
// github.com/abeta-dev/go-libs/fsm with zero database, web-framework, or
// domain-specific dependencies, dataport separates dry-run validation from
// live mutation through three explicit lifecycle states:
//
//	dry_run ──(commit)──▶ committed ──(rollback)──▶ rolled_back
//
// Callers supply a RowValidator[T], a JobStore (or the thread-safe in-memory
// MemoryJobStore), a CommitFunc[T], and a RollbackFunc. DryRun parses bounded
// CSV streams, collects per-row RowException reports with 1-based source line
// numbers, and persists a StatusDryRun job without mutating live state. Commit
// validates the FSM transition, enforces partial-failure policy (SkipInvalid),
// records CommittedIDs, and transitions to StatusCommitted. Rollback verifies
// the committed state, invokes RollbackFunc with the recorded CommittedIDs,
// and transitions to StatusRolledBack.
package dataport
