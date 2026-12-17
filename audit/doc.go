// Package audit provides structured audit logging with automated JSON state diffing,
// actor context extraction, non-blocking asynchronous recording, and tamper-evident
// SHA-256 hash chaining (ComputeHash) with constant-time chain verification (VerifyChain).
//
// Audit logs are append-only for application roles; cryptographic hash chaining
// enables post-hoc tamper detection even against privileged database modifications.
package audit
