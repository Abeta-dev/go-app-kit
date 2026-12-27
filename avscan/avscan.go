package avscan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	// DefaultDialTimeout is the default dial timeout for ClamAVScanner.
	DefaultDialTimeout = 5 * time.Second
	// DefaultIOTimeout is the default end-to-end I/O timeout for ClamAV commands.
	DefaultIOTimeout = 30 * time.Second
	// DefaultChunkSize is the default zINSTREAM frame payload size (32 KiB).
	DefaultChunkSize = 32 * 1024
	// MinChunkSize is the minimum safe zINSTREAM frame payload size (1 KiB).
	MinChunkSize = 1024
	// MaxChunkSize is the maximum safe zINSTREAM frame payload size (1 MiB).
	MaxChunkSize = 1024 * 1024
	// DefaultMaxBytes is the default maximum number of input bytes scanned (25 MiB).
	DefaultMaxBytes int64 = 25 * 1024 * 1024
	// MaxResponseBytes caps the daemon response read size to prevent memory exhaustion.
	MaxResponseBytes = 4096
)

var (
	// ErrInfected is returned when a scanner detects a malware signature.
	ErrInfected = errors.New("avscan: malware detected")
	// ErrScannerUnavailable is returned when the antivirus daemon cannot be reached or reports an internal error.
	ErrScannerUnavailable = errors.New("avscan: scanner unavailable")
	// ErrMaxSizeExceeded is returned when the input stream exceeds the configured maximum byte limit.
	ErrMaxSizeExceeded = errors.New("avscan: stream exceeds max size")
	// ErrInvalidResponse is returned when the scanner returns a malformed or unexpected protocol reply.
	ErrInvalidResponse = errors.New("avscan: invalid scanner response")
	// ErrInvalidConfig is returned when scanner options, address, or arguments are invalid.
	ErrInvalidConfig = errors.New("avscan: invalid configuration")
)

// Scanner is the pluggable malware/antivirus scanning port.
type Scanner interface {
	// Scan streams data from r to the scanning engine and returns the verdict.
	// When malware is detected, Result.Clean is false, Result.Signature contains
	// the detected signature, and the returned error wraps ErrInfected.
	Scan(ctx context.Context, r io.Reader) (Result, error)
	// Ping checks whether the backing antivirus engine is reachable and healthy.
	Ping(ctx context.Context) error
}

// Result captures the structured outcome of a malware scan operation.
type Result struct {
	Clean bool `json:"clean"`
	// FailedOpen is true when the content was NOT scanned (daemon unreachable or
	// returned an internal error) and WithFailOpen(true) let it through with
	// Clean set. Callers should log, quarantine or rescan these files rather
	// than treat them as verified.
	FailedOpen   bool          `json:"failed_open,omitempty"`
	Signature    string        `json:"signature,omitempty"`
	RawResponse  string        `json:"raw_response,omitempty"`
	BytesScanned int64         `json:"bytes_scanned"`
	Duration     time.Duration `json:"duration"`
}

// DialFunc establishes a network connection to the antivirus daemon.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Option configures a ClamAVScanner.
type Option func(*clamAVConfig)

type clamAVConfig struct {
	dialTimeout time.Duration
	ioTimeout   time.Duration
	chunkSize   int
	maxBytes    int64
	dialer      DialFunc
	failOpen    bool
}

func defaultClamAVConfig() clamAVConfig {
	return clamAVConfig{
		dialTimeout: DefaultDialTimeout,
		ioTimeout:   DefaultIOTimeout,
		chunkSize:   DefaultChunkSize,
		maxBytes:    DefaultMaxBytes,
		failOpen:    false,
	}
}

// WithDialTimeout sets the dial timeout for connecting to clamd.
func WithDialTimeout(d time.Duration) Option {
	return func(c *clamAVConfig) {
		c.dialTimeout = d
	}
}

// WithIOTimeout sets the read/write deadline for zPING and zINSTREAM operations.
func WithIOTimeout(d time.Duration) Option {
	return func(c *clamAVConfig) {
		c.ioTimeout = d
	}
}

// WithChunkSize sets the zINSTREAM chunk size. Positive values are clamped to
// [MinChunkSize, MaxChunkSize]; non-positive values fail validation with ErrInvalidConfig.
func WithChunkSize(size int) Option {
	return func(c *clamAVConfig) {
		if size > 0 {
			size = min(max(size, MinChunkSize), MaxChunkSize)
		}
		c.chunkSize = size
	}
}

// WithMaxBytes sets the maximum stream size accepted by Scan before failing closed
// with ErrMaxSizeExceeded.
func WithMaxBytes(n int64) Option {
	return func(c *clamAVConfig) {
		c.maxBytes = n
	}
}

// WithDialer injects a custom network dialer (useful for TLS wrappers, proxies,
// Unix sockets, or deterministic net.Pipe tests).
func WithDialer(fn DialFunc) Option {
	return func(c *clamAVConfig) {
		c.dialer = fn
	}
}

// WithFailOpen controls behavior when the ClamAV daemon is unreachable or returns
// an internal daemon error during Scan. Defaults to false (fail-closed).
// Detected malware (ErrInfected), oversized streams (ErrMaxSizeExceeded), and
// caller context cancellation never fail open. A result let through this way has
// Result.FailedOpen set, so it can be told apart from a real clean scan.
func WithFailOpen(enabled bool) Option {
	return func(c *clamAVConfig) {
		c.failOpen = enabled
	}
}

// NoopScanner is a deterministic development/testing Scanner adapter that drains
// up to DefaultMaxBytes from the input stream while honoring context cancellation
// and always reports a clean verdict.
type NoopScanner struct {
	maxBytes int64
}

// NewNoopScanner returns a NoopScanner ready for use.
func NewNoopScanner() *NoopScanner {
	return &NoopScanner{}
}

func (s *NoopScanner) limit() int64 {
	if s != nil && s.maxBytes > 0 {
		return s.maxBytes
	}
	return DefaultMaxBytes
}

// Ping returns ctx.Err() if the context is canceled, or nil otherwise.
func (*NoopScanner) Ping(ctx context.Context) error {
	return ctx.Err()
}

// Scan drains r up to DefaultMaxBytes while checking context cancellation per
// chunk and returns a clean Result with the exact byte count scanned.
func (s *NoopScanner) Scan(ctx context.Context, r io.Reader) (Result, error) {
	if r == nil {
		return Result{}, fmt.Errorf("%w: reader is nil", ErrInvalidConfig)
	}
	limit := s.limit()
	start := time.Now()
	var buf [4096]byte
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return Result{BytesScanned: total, Duration: time.Since(start)}, err
		}
		n, readErr := r.Read(buf[:])
		if n > 0 {
			if int64(n) > limit-total {
				return Result{BytesScanned: total, Duration: time.Since(start)}, fmt.Errorf("%w: limit %d bytes", ErrMaxSizeExceeded, limit)
			}
			total += int64(n)
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return Result{BytesScanned: total, Duration: time.Since(start)}, fmt.Errorf("avscan: read input: %w", readErr)
		}
	}
	return Result{
		Clean:        true,
		RawResponse:  "noop: OK",
		BytesScanned: total,
		Duration:     time.Since(start),
	}, nil
}

// FuncScanner adapts arbitrary Go functions to the Scanner interface for testing
// or custom scanning strategies.
type FuncScanner struct {
	ScanFunc func(ctx context.Context, r io.Reader) (Result, error)
	PingFunc func(ctx context.Context) error
}

// Scan delegates to ScanFunc, returning ErrInvalidConfig if unset.
func (f *FuncScanner) Scan(ctx context.Context, r io.Reader) (Result, error) {
	if f == nil || f.ScanFunc == nil {
		return Result{}, fmt.Errorf("%w: nil ScanFunc", ErrInvalidConfig)
	}
	return f.ScanFunc(ctx, r)
}

// Ping delegates to PingFunc if set, or returns ctx.Err() otherwise.
func (f *FuncScanner) Ping(ctx context.Context) error {
	if f == nil || f.PingFunc == nil {
		return ctx.Err()
	}
	return f.PingFunc(ctx)
}

var (
	_ Scanner = (*ClamAVScanner)(nil)
	_ Scanner = (*NoopScanner)(nil)
	_ Scanner = (*FuncScanner)(nil)
)
