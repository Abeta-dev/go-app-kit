package avscan

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

var (
	cmdPing     = []byte("zPING\x00")
	cmdInstream = []byte("zINSTREAM\x00")
	zeroChunk   = []byte{0, 0, 0, 0}
)

// ClamAVScanner implements Scanner against a ClamAV clamd daemon over TCP using
// null-terminated zPING and chunk-framed zINSTREAM commands.
type ClamAVScanner struct {
	addr string
	cfg  clamAVConfig
}

// NewClamAVScanner validates addr and options and returns a ready ClamAVScanner.
func NewClamAVScanner(addr string, opts ...Option) (*ClamAVScanner, error) {
	addr = strings.TrimSpace(addr)
	host, port, err := net.SplitHostPort(addr)
	if err != nil || strings.TrimSpace(host) == "" || strings.TrimSpace(port) == "" {
		return nil, fmt.Errorf("%w: addr must be valid host:port", ErrInvalidConfig)
	}

	cfg := defaultClamAVConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	if err := validateClamAVConfig(cfg); err != nil {
		return nil, err
	}
	if cfg.dialer == nil {
		d := &net.Dialer{Timeout: cfg.dialTimeout}
		cfg.dialer = d.DialContext
	}
	return &ClamAVScanner{addr: addr, cfg: cfg}, nil
}

func validateClamAVConfig(cfg clamAVConfig) error {
	switch {
	case cfg.dialTimeout <= 0:
		return fmt.Errorf("%w: dial timeout must be positive", ErrInvalidConfig)
	case cfg.ioTimeout <= 0:
		return fmt.Errorf("%w: io timeout must be positive", ErrInvalidConfig)
	case cfg.chunkSize <= 0:
		return fmt.Errorf("%w: chunk size must be positive", ErrInvalidConfig)
	case cfg.maxBytes <= 0:
		return fmt.Errorf("%w: max bytes must be positive", ErrInvalidConfig)
	default:
		return nil
	}
}

// Ping verifies clamd reachability using the zPING command and expects PONG.
// Ping always reports real daemon health regardless of WithFailOpen.
func (s *ClamAVScanner) Ping(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	conn, stop, err := s.openConn(ctx)
	if err != nil {
		return err
	}
	defer stop()
	defer func() { _ = conn.Close() }()

	if err := writeFull(conn, cmdPing); err != nil {
		return classifyTransportErr(ctx, err)
	}
	resp, err := readClamResponse(conn, MaxResponseBytes)
	if err != nil {
		return classifyResponseErr(ctx, err)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if resp != "PONG" {
		return fmt.Errorf("%w: unexpected ping reply %q", ErrInvalidResponse, resp)
	}
	return nil
}

// Scan streams bytes from r to clamd via zINSTREAM and parses the scan verdict.
func (s *ClamAVScanner) Scan(ctx context.Context, r io.Reader) (Result, error) {
	if r == nil {
		return Result{}, fmt.Errorf("%w: reader is nil", ErrInvalidConfig)
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}

	start := time.Now()
	conn, stop, err := s.openConn(ctx)
	if err != nil {
		return s.handleUnavailable(ctx, 0, time.Since(start), err)
	}
	defer stop()
	defer func() { _ = conn.Close() }()

	scanned, writeErr, readErr := s.streamInstream(conn, r)
	if readErr != nil {
		return Result{BytesScanned: scanned, Duration: time.Since(start)}, readErr
	}
	if writeErr != nil {
		return s.handleUnavailable(ctx, scanned, time.Since(start), classifyTransportErr(ctx, writeErr))
	}

	resp, err := readClamResponse(conn, MaxResponseBytes)
	if err != nil {
		classified := classifyResponseErr(ctx, err)
		if errors.Is(classified, ErrScannerUnavailable) {
			return s.handleUnavailable(ctx, scanned, time.Since(start), classified)
		}
		return Result{BytesScanned: scanned, Duration: time.Since(start)}, classified
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return Result{BytesScanned: scanned, Duration: time.Since(start)}, ctxErr
	}

	return s.parseInstreamResult(resp, scanned, time.Since(start))
}

func (s *ClamAVScanner) openConn(ctx context.Context) (net.Conn, func() bool, error) {
	dialCtx, cancel := context.WithTimeout(ctx, s.cfg.dialTimeout)
	defer cancel()

	conn, err := s.cfg.dialer(dialCtx, "tcp", s.addr)
	if err != nil {
		return nil, nil, classifyTransportErr(ctx, err)
	}

	deadline := computeDeadline(ctx, s.cfg.ioTimeout)
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return nil, nil, classifyTransportErr(ctx, err)
	}

	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
		_ = conn.Close()
	})
	return conn, stop, nil
}

func (s *ClamAVScanner) streamInstream(conn net.Conn, r io.Reader) (int64, error, error) {
	if err := writeFull(conn, cmdInstream); err != nil {
		return 0, err, nil
	}

	buf := make([]byte, 4+s.cfg.chunkSize)
	var total int64
	for {
		n, readErr := r.Read(buf[4:])
		if n > 0 {
			if total+int64(n) > s.cfg.maxBytes {
				return total, nil, fmt.Errorf("%w: limit %d bytes", ErrMaxSizeExceeded, s.cfg.maxBytes)
			}
			// n is bounded by [1, s.cfg.chunkSize] <= MaxChunkSize (1 MiB).
			binary.BigEndian.PutUint32(buf[:4], uint32(n)) //nolint:gosec // n <= MaxChunkSize (1 MiB)
			if err := writeFull(conn, buf[:4+n]); err != nil {
				return total, err, nil
			}
			total += int64(n)
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return total, nil, fmt.Errorf("avscan: read input: %w", readErr)
		}
	}

	if err := writeFull(conn, zeroChunk); err != nil {
		return total, err, nil
	}
	return total, nil, nil
}

func (s *ClamAVScanner) parseInstreamResult(raw string, scanned int64, dur time.Duration) (Result, error) {
	res := Result{
		RawResponse:  raw,
		BytesScanned: scanned,
		Duration:     dur,
	}

	const prefix = "stream: "
	if !strings.HasPrefix(raw, prefix) {
		return res, fmt.Errorf("%w: unexpected instream reply %q", ErrInvalidResponse, raw)
	}
	body := strings.TrimRight(strings.TrimPrefix(raw, prefix), " \t\r\n")

	if strings.TrimSpace(body) == "OK" {
		res.Clean = true
		return res, nil
	}

	if sig, ok := strings.CutSuffix(body, " FOUND"); ok {
		sig = strings.TrimSpace(sig)
		if sig == "" {
			return res, fmt.Errorf("%w: empty malware signature in %q", ErrInvalidResponse, raw)
		}
		res.Signature = sig
		return res, fmt.Errorf("%w: %s", ErrInfected, sig)
	}

	if msg, ok := strings.CutSuffix(body, " ERROR"); ok {
		err := fmt.Errorf("%w: clamd error: %s", ErrScannerUnavailable, strings.TrimSpace(msg))
		if s.cfg.failOpen {
			res.Clean = true
			return res, nil
		}
		return res, err
	}

	return res, fmt.Errorf("%w: unrecognized instream status %q", ErrInvalidResponse, raw)
}

func (s *ClamAVScanner) handleUnavailable(ctx context.Context, scanned int64, dur time.Duration, err error) (Result, error) {
	if ctx.Err() != nil {
		return Result{BytesScanned: scanned, Duration: dur}, ctx.Err()
	}
	if s.cfg.failOpen {
		return Result{
			Clean:        true,
			RawResponse:  "fail-open: scanner unavailable",
			BytesScanned: scanned,
			Duration:     dur,
		}, nil
	}
	return Result{BytesScanned: scanned, Duration: dur}, err
}

func computeDeadline(ctx context.Context, timeout time.Duration) time.Time {
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		return ctxDeadline
	}
	return deadline
}

func classifyTransportErr(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	return fmt.Errorf("%w: %w", ErrScannerUnavailable, err)
}

func classifyResponseErr(ctx context.Context, err error) error {
	if errors.Is(err, ErrInvalidResponse) {
		return err
	}
	return classifyTransportErr(ctx, err)
}

func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func readClamResponse(r io.Reader, limit int) (string, error) {
	buf := make([]byte, 0, 128)
	var tmp [128]byte
	for {
		n, err := r.Read(tmp[:])
		if n > 0 {
			chunk := tmp[:n]
			idx := bytes.IndexByte(chunk, 0)
			if idx >= 0 {
				chunk = chunk[:idx]
			}
			if len(buf)+len(chunk) > limit {
				return "", fmt.Errorf("%w: response exceeds %d bytes", ErrInvalidResponse, limit)
			}
			buf = append(buf, chunk...)
			if idx >= 0 {
				return strings.TrimSpace(string(buf)), nil
			}
		}
		if errors.Is(err, io.EOF) {
			return strings.TrimSpace(string(buf)), nil
		}
		if err != nil {
			return "", err
		}
	}
}
