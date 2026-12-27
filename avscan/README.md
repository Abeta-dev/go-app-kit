# `avscan`

Zero-dependency pluggable malware and antivirus scanning port (`Scanner`) with a production ClamAV TCP / Unix domain socket (`zPING` / `zINSTREAM`) adapter (`ClamAVScanner`) plus deterministic `NoopScanner` and `FuncScanner` adapters.

---

## When to Use

- **Upload Malware Quarantine Pipelines**: Stream uploaded files through `clamd` (`zINSTREAM`) before promoting objects from quarantine to live storage.
- **Fail-Closed Security by Default**: Refuses uploads when the scanner is unreachable (`ErrScannerUnavailable`), oversized (`ErrMaxSizeExceeded`), or detects a signature (`ErrInfected`), requires `clamd`'s mandatory `\x00` NUL framing terminator before `io.EOF` on `zPING`/`zINSTREAM` replies (failing closed with `ErrScannerUnavailable` on truncated or premature-EOF streams so partial replies never falsely pass as clean or misclassify as `ErrInvalidResponse`), and recovers early `clamd` `FOUND` / size-limit replies on stream write errors so opt-in `WithFailOpen(true)` never bypasses detected malware or size caps. Results let through by `WithFailOpen(true)` carry `Result.FailedOpen = true` so they can be told apart from real clean scans.
- **Immediate Cancellation, Pooled Buffers & Zero Leaks**: Interrupts in-flight TCP/Unix scans immediately via `context.AfterFunc`, reuses `4 + chunkSize` frame buffers via `sync.Pool`, and bounds `NoopScanner` with `DefaultMaxBytes` and per-chunk cancellation checks.
- **Zero External Dependencies**: Uses exclusively the Go standard library (`net`, `io`, `encoding/binary`, `context`) — zero `pgx`, zero `gin`, zero `go-fintech-india`, and zero sibling `go-app-kit` imports.

---

## Usage Example

```go
package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/abeta-dev/go-app-kit/avscan"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	scanner, err := avscan.NewClamAVScanner(
		"127.0.0.1:3310",
		avscan.WithDialTimeout(3*time.Second),
		avscan.WithIOTimeout(15*time.Second),
		avscan.WithChunkSize(32*1024),
		avscan.WithMaxBytes(10*1024*1024),
	)
	if err != nil {
		panic(err)
	}

	if err := scanner.Ping(ctx); err != nil {
		fmt.Printf("clamd unavailable: %v\n", err)
		return
	}

	res, err := scanner.Scan(ctx, strings.NewReader("clean upload payload"))
	switch {
	case errors.Is(err, avscan.ErrInfected):
		fmt.Printf("blocked malware signature: %s\n", res.Signature)
	case err != nil:
		fmt.Printf("scan failed: %v\n", err)
	default:
		fmt.Printf("clean (%d bytes in %s)\n", res.BytesScanned, res.Duration)
	}
}
```
