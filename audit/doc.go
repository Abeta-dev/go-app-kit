// Package audit provides structured audit logging with automated JSON state diffing,
// actor context extraction, non-blocking asynchronous recording, driver-agnostic Store
// persistence (NewRecorder, MemoryStore), and tamper-evident SHA-256 hash chaining
// (ComputeHash, ComputeHashV2, keyed HMAC-SHA256 ComputeHashV3) with constant-time chain
// verification (VerifyChain, VerifyChainV2, VerifyChainV3).
//
// NewRecorder requires WithHashKey (keyed HashVersionV3 chains) or an explicit
// WithHashVersion; with neither it fails closed with ErrHashKeyRequired.
//
// Audit logs are append-only for application roles; cryptographic hash chaining
// enables post-hoc tamper detection even against privileged database modifications.
package audit
