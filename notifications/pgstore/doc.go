// SPDX-License-Identifier: MIT

// Package pgstore provides the PostgreSQL (pgx/v5) PushDeviceStore adapter for
// github.com/abeta-dev/go-app-kit/notifications, decoupling database driver imports
// from the core notifications package while enforcing UNIQUE (tenant_id, device_id)
// atomic rebinding, consent_version persistence, RFC 8291 P-256 curve validation,
// and deterministic device_id ordering.
package pgstore
