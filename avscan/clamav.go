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
	"sync"
	"time"
)

const (
	earlyVerdictTimeout      = 2 * time.Second
	maxConsecutiveEmptyReads = 100
)

var (
	cmdPing     = []byte("zPING\x00")
	cmdInstream = []byte("zINSTREAM\x00")
	zeroChunk   = []byte{0, 0, 0, 0}
)

// ClamAVScanner implements Scanner against a ClamAV clamd daemon over TCP
// (host:port) or a Unix domain socket (unix:///path or /path) using
// null-terminated zPING and chunk-framed zINSTREAM commands.
type ClamAVScanner struct {
	network string
	addr    string
	cfg     clamAVConfig
	bufPool sync.Pool
}

// NewClamAVScanner validates addr (TCP host:port or Unix socket path) and
// options and returns a ready ClamAVScanner.
func NewClamAVScanner(addr string, opts ...Option) (*ClamAVScanner, error) {
	network, dialAddr, err := parseClamAddr(addr)
	if err != nil {
		return nil, err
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
	bufLen := 4 + cfg.chunkSize
	s := &ClamAVScanner{
		network: network,
		addr:    dialAddr,
		cfg:     cfg,
	}
	s.bufPool.New = func() any {
		buf := make([]byte, bufLen)
		return &buf
	}
	return s, nil
}

func parseClamAddr(raw string) (network, addr string, err error) {
	trimmed := strings.TrimSpace(raw)
	if sockPath, isUnix := strings.CutPrefix(trimmed, "unix://"); isUnix || strings.HasPrefix(trimmed, "/") {
		if !isUnix {
			sockPath = trimmed
		}
		sockPath = strings.TrimSpace(sockPath)
		if sockPath == "" || sockPath == "/" || strings.ContainsRune(sockPath, 0) {
			return "", "", fmt.Errorf("%w: unix socket path must be non-empty", ErrInvalidConfig)
		}
		return "unix", sockPath, nil
	}
	host, port, splitErr := net.SplitHostPort(trimmed)
	if splitErr != nil || strings.TrimSpace(host) == "" || strings.TrimSpace(port) == "" {
		return "", "", fmt.Errorf("%w: addr must be valid host:port or unix socket path", ErrInvalidConfig)
	}
	return "tcp", trimmed, nil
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

	conn, _, stop, err := s.openConn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	defer stop()

	if err := writeFull(conn, cmdPing); err != nil {
		return classifyTransportErr(ctx, err)
	}
	resp, err := readClamResponse(conn)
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
	conn, deadline, stop, err := s.openConn(ctx)
	if err != nil {
		return s.handleUnavailable(ctx, 0, time.Since(start), err)
	}
	defer func() { _ = conn.Close() }()
	defer stop()

	scanned, writeErr, readErr := s.streamInstream(ctx, conn, r)
	if readErr != nil {
		return Result{BytesScanned: scanned, Duration: time.Since(start)}, readErr
	}
	if writeErr != nil {
		if resp, ok := readEarlyVerdict(ctx, conn, deadline); ok {
			return s.parseInstreamResult(resp, scanned, time.Since(start))
		}
		return s.handleUnavailable(ctx, scanned, time.Since(start), classifyTransportErr(ctx, writeErr))
	}

	resp, err := readClamResponse(conn)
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

func (s *ClamAVScanner) openConn(ctx context.Context) (net.Conn, time.Time, func() bool, error) {
	dialCtx, cancel := context.WithTimeout(ctx, s.cfg.dialTimeout)
	defer cancel()

	conn, err := s.cfg.dialer(dialCtx, s.network, s.addr)
	if err != nil {
		return nil, time.Time{}, nil, classifyTransportErr(ctx, err)
	}

	deadline := computeDeadline(ctx, s.cfg.ioTimeout)
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return nil, time.Time{}, nil, classifyTransportErr(ctx, err)
	}

	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
		_ = conn.Close()
	})
	return conn, deadline, stop, nil
}

func (s *ClamAVScanner) streamInstream(ctx context.Context, conn net.Conn, r io.Reader) (int64, error, error) {
	if err := writeFull(conn, cmdInstream); err != nil {
		return 0, err, nil
	}

	bufPtr := s.bufPool.Get().(*[]byte)
	defer func() {
		clear(*bufPtr)
		s.bufPool.Put(bufPtr)
	}()
	buf := *bufPtr
	var total int64
	emptyReads := 0
	for {
		if err := ctx.Err(); err != nil {
			return total, nil, err
		}
		n, readErr := r.Read(buf[4:])
		if n > 0 {
			emptyReads = 0
			if int64(n) > s.cfg.maxBytes-total {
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
		if n == 0 {
			emptyReads++
			if emptyReads >= maxConsecutiveEmptyReads {
				return total, nil, fmt.Errorf("avscan: read input: %w", io.ErrNoProgress)
			}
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
	body, hasPrefix := strings.CutPrefix(raw, prefix)
	body = strings.TrimRight(body, " \t\r\n")

	if msg, ok := strings.CutSuffix(body, " ERROR"); ok {
		return s.parseInstreamError(res, msg)
	}

	if !hasPrefix {
		return res, fmt.Errorf("%w: unexpected instream reply %q", ErrInvalidResponse, raw)
	}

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

	return res, fmt.Errorf("%w: unrecognized instream status %q", ErrInvalidResponse, raw)
}

func (s *ClamAVScanner) parseInstreamError(res Result, msg string) (Result, error) {
	trimmed := strings.TrimSpace(msg)
	if strings.Contains(strings.ToLower(trimmed), "size limit exceeded") {
		return res, fmt.Errorf("%w: clamd: %s", ErrMaxSizeExceeded, trimmed)
	}
	if s.cfg.failOpen {
		res.Clean = true
		res.FailedOpen = true
		return res, nil
	}
	return res, fmt.Errorf("%w: clamd error: %s", ErrScannerUnavailable, trimmed)
}

func (s *ClamAVScanner) handleUnavailable(ctx context.Context, scanned int64, dur time.Duration, err error) (Result, error) {
	if ctx.Err() != nil {
		return Result{BytesScanned: scanned, Duration: dur}, ctx.Err()
	}
	if s.cfg.failOpen {
		return Result{
			Clean:        true,
			FailedOpen:   true,
			RawResponse:  "fail-open: scanner unavailable",
			BytesScanned: scanned,
			Duration:     dur,
		}, nil
	}
	return Result{BytesScanned: scanned, Duration: dur}, err
}

func readEarlyVerdict(ctx context.Context, conn net.Conn, opDeadline time.Time) (string, bool) {
	if ctx.Err() != nil {
		return "", false
	}
	earlyDeadline := time.Now().Add(earlyVerdictTimeout)
	if opDeadline.Before(earlyDeadline) {
		earlyDeadline = opDeadline
	}
	if err := conn.SetReadDeadline(earlyDeadline); err != nil {
		return "", false
	}
	resp, err := readClamResponse(conn)
	if err != nil || resp == "" || ctx.Err() != nil {
		return "", false
	}
	return resp, true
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
	if errors.Is(err, ErrScannerUnavailable) {
		return err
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
		if n <= 0 || n > len(data) {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

// readClamResponse reads a NUL-terminated response for z-prefixed clamd
// commands (zPING, zINSTREAM) up to MaxResponseBytes. Reaching io.EOF before
// observing the mandatory NUL terminator fails closed with
// ErrScannerUnavailable wrapping io.ErrUnexpectedEOF so truncated TCP drops
// cannot pass as clean or misclassify as ErrInvalidResponse. Any trailing
// bytes observed after the NUL terminator fail closed with ErrInvalidResponse.
func readClamResponse(r io.Reader) (string, error) {
	var stackBuf [128]byte
	buf := stackBuf[:0]
	var tmp [128]byte
	emptyReads := 0
	for {
		n, err := r.Read(tmp[:])
		if n > 0 {
			emptyReads = 0
			chunk := tmp[:n]
			idx := bytes.IndexByte(chunk, 0)
			if idx >= 0 {
				if idx+1 < n {
					return "", fmt.Errorf("%w: unexpected trailing bytes after clamd NUL terminator", ErrInvalidResponse)
				}
				chunk = chunk[:idx]
			}
			if len(buf)+len(chunk) > MaxResponseBytes {
				return "", fmt.Errorf("%w: response exceeds %d bytes", ErrInvalidResponse, MaxResponseBytes)
			}
			buf = append(buf, chunk...)
			if idx >= 0 {
				if err != nil && !errors.Is(err, io.EOF) {
					return "", err
				}
				return strings.TrimSpace(string(buf)), nil
			}
		}
		if errors.Is(err, io.EOF) {
			return "", fmt.Errorf("%w: %w before clamd NUL terminator", ErrScannerUnavailable, io.ErrUnexpectedEOF)
		}
		if err != nil {
			return "", err
		}
		if n == 0 {
			emptyReads++
			if emptyReads >= maxConsecutiveEmptyReads {
				return "", io.ErrNoProgress
			}
		}
	}
}
