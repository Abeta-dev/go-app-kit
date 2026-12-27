---
name: go-app-kit-avscan
description: "Scan untrusted upload streams for malware over ClamAV TCP (zPING/zINSTREAM) or pluggable test adapters using github.com/abeta-dev/go-app-kit/avscan. Use when wiring upload quarantine scanning, fail-closed antivirus checks, bounded stream size enforcement, or ClamAV health probes with zero external dependencies."
---

# `go-app-kit/avscan` — Pluggable Malware & Antivirus Scanner Subskill

Use this zero-dependency leaf package to scan streaming uploads against ClamAV (`clamd`) via TCP (`host:port`) or Unix domain sockets (`unix:///path` or `/path`) using `zPING` / `zINSTREAM` behind a clean `Scanner` port, with bounded `NoopScanner` and `FuncScanner` adapters for deterministic testing.

## 1. Core API (`Scanner`, `ClamAVScanner`, `NoopScanner`, `FuncScanner`)

```go
import (
	"context"
	"errors"
	"time"

	"github.com/abeta-dev/go-app-kit/avscan"
)

scanner, err := avscan.NewClamAVScanner(
	"127.0.0.1:3310",
	avscan.WithDialTimeout(3*time.Second),
	avscan.WithIOTimeout(15*time.Second),
	avscan.WithChunkSize(32*1024),
	avscan.WithMaxBytes(10*1024*1024),
	avscan.WithFailOpen(false), // fail-closed default
)

// Readiness / liveness probe (always reports real daemon health)
if err := scanner.Ping(ctx); err != nil {
	// handle ErrScannerUnavailable or ErrInvalidResponse
}

// Stream bytes to clamd via 4-byte big-endian chunked zINSTREAM
res, err := scanner.Scan(ctx, reader)
if errors.Is(err, avscan.ErrInfected) {
	// quarantine or reject; res.Signature contains detected signature
}
```

## 2. Security, Concurrency & Resource Invariants

- **Fail-Closed Default (`WithFailOpen(false)`)**: Unreachable daemons or generic `clamd` `ERROR` replies fail closed with `ErrScannerUnavailable`. Even when `WithFailOpen(true)` is explicitly configured, detected malware (`ErrInfected` — including early `FOUND` replies after mid-stream write errors, read under a `min(2s, remaining)` deadline cap), oversized payloads (`ErrMaxSizeExceeded`, including unprefixed `clamd` `INSTREAM size limit exceeded. ERROR` replies), malformed replies (`ErrInvalidResponse`), and caller context cancellations (`ctx.Err()`) **never** fail open. Results admitted via `WithFailOpen(true)` set `Result.FailedOpen = true` so callers can log, quarantine, or rescan them instead of treating `Clean: true` as a verified scan.
- **Immediate Cancellation & Pooled Framing (`context.AfterFunc`, `sync.Pool`)**: Canceling `ctx` mid-stream immediately sets a past deadline and closes the underlying `net.Conn` without leaking sockets or goroutines; chunk buffers (`4 + chunkSize`) are pooled via `sync.Pool`, and `NoopScanner` enforces `DefaultMaxBytes` with per-chunk `ctx.Err()` checks.
- **Bounded Framing & Replies**: `WithChunkSize` clamps positive values safely into `[MinChunkSize, MaxChunkSize]` (`1 KiB..1 MiB`), `WithMaxBytes` aborts oversized streams before sending excess chunks, `MaxResponseBytes` (`4096`) caps daemon replies, and `zPING`/`zINSTREAM` responses strictly require `clamd`'s `\x00` NUL framing terminator before `io.EOF` (failing closed with `ErrScannerUnavailable` wrapping `io.ErrUnexpectedEOF` on premature EOF).
- **Sentinel Errors**: `ErrInfected`, `ErrScannerUnavailable`, `ErrMaxSizeExceeded`, `ErrInvalidResponse`, `ErrInvalidConfig`.
- **Isolation Invariant**: Pure Go standard library leaf package (zero external dependencies, zero sibling `go-app-kit` imports, zero `pgx`/`gin`/`go-fintech-india`, `100.0%` statement coverage).
