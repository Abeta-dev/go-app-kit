package avscan

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

const testEICARSignature = "Eicar-Test-Signature"

// startMockClamd starts a real local TCP server implementing ClamAV zPING/zINSTREAM.
func startMockClamd(t *testing.T, handler func(conn net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() { _ = c.Close() }()
				handler(c)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

// readMockClamCommand reads a null-terminated command like "zPING" or "zINSTREAM".
func readMockClamCommand(r io.Reader) (string, error) {
	var buf bytes.Buffer
	var b [1]byte
	for {
		n, err := r.Read(b[:])
		if n > 0 {
			if b[0] == 0 {
				return buf.String(), nil
			}
			buf.WriteByte(b[0])
		}
		if err != nil {
			return buf.String(), err
		}
	}
}

// readMockInstreamPayload drains length-prefixed chunks until the 0x00000000 terminator.
func readMockInstreamPayload(r io.Reader) ([]byte, error) {
	var out bytes.Buffer
	var hdr [4]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return out.Bytes(), err
		}
		size := binary.BigEndian.Uint32(hdr[:])
		if size == 0 {
			return out.Bytes(), nil
		}
		if _, err := io.CopyN(&out, r, int64(size)); err != nil {
			return out.Bytes(), err
		}
	}
}

func standardMockClamd(conn net.Conn) {
	cmd, err := readMockClamCommand(conn)
	if err != nil {
		return
	}
	switch cmd {
	case "zPING":
		_, _ = conn.Write([]byte("PONG\x00"))
	case "zINSTREAM":
		payload, err := readMockInstreamPayload(conn)
		if err != nil {
			return
		}
		if bytes.Contains(payload, []byte("INFECTED_PAYLOAD")) {
			_, _ = conn.Write([]byte("stream: " + testEICARSignature + " FOUND\x00"))
			return
		}
		_, _ = conn.Write([]byte("stream: OK\x00"))
	}
}

func TestNewClamAVScannerValidation(t *testing.T) {
	tests := []struct {
		name    string
		addr    string
		opts    []Option
		wantErr bool
	}{
		{name: "empty addr", addr: "", wantErr: true},
		{name: "missing port", addr: "127.0.0.1", wantErr: true},
		{name: "empty host", addr: ":3310", wantErr: true},
		{name: "empty port", addr: "127.0.0.1:", wantErr: true},
		{name: "empty unix scheme", addr: "unix://", wantErr: true},
		{name: "root unix path", addr: "/", wantErr: true},
		{name: "nul byte unix path", addr: "unix:///tmp/clamd\x00.ctl", wantErr: true},
		{name: "non-positive dial timeout", addr: "127.0.0.1:3310", opts: []Option{WithDialTimeout(0)}, wantErr: true},
		{name: "non-positive io timeout", addr: "127.0.0.1:3310", opts: []Option{WithIOTimeout(-time.Second)}, wantErr: true},
		{name: "non-positive chunk size", addr: "127.0.0.1:3310", opts: []Option{WithChunkSize(0)}, wantErr: true},
		{name: "non-positive max bytes", addr: "127.0.0.1:3310", opts: []Option{WithMaxBytes(0)}, wantErr: true},
		{name: "valid with clamped small chunk", addr: "127.0.0.1:3310", opts: []Option{nil, WithChunkSize(16), WithMaxBytes(1024)}, wantErr: false},
		{name: "valid with clamped huge chunk", addr: "127.0.0.1:3310", opts: []Option{WithChunkSize(MaxChunkSize * 4)}, wantErr: false},
		{name: "valid unix scheme", addr: "unix:///var/run/clamav/clamd.ctl", wantErr: false},
		{name: "valid unix absolute path", addr: "/var/run/clamav/clamd.ctl", wantErr: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, err := NewClamAVScanner(tc.addr, tc.opts...)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidConfig) {
					t.Fatalf("expected ErrInvalidConfig, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if s.cfg.chunkSize < MinChunkSize || s.cfg.chunkSize > MaxChunkSize {
				t.Fatalf("chunk size %d out of bounds [%d, %d]", s.cfg.chunkSize, MinChunkSize, MaxChunkSize)
			}
		})
	}
}

func TestClamAVScannerPingAndScanTCP(t *testing.T) {
	addr := startMockClamd(t, standardMockClamd)
	s, err := NewClamAVScanner(addr,
		WithDialTimeout(2*time.Second),
		WithIOTimeout(2*time.Second),
		WithChunkSize(MinChunkSize),
		WithMaxBytes(1024*1024),
	)
	if err != nil {
		t.Fatalf("new scanner: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := s.Ping(ctx); err != nil {
		t.Fatalf("ping failed: %v", err)
	}

	// Clean multi-chunk stream (> MinChunkSize)
	cleanData := bytes.Repeat([]byte("a"), MinChunkSize*3+17)
	res, err := s.Scan(ctx, bytes.NewReader(cleanData))
	if err != nil {
		t.Fatalf("clean scan failed: %v", err)
	}
	if !res.Clean || res.Signature != "" || res.RawResponse != "stream: OK" || res.BytesScanned != int64(len(cleanData)) {
		t.Fatalf("unexpected clean result: %+v", res)
	}

	// Empty stream
	emptyRes, err := s.Scan(ctx, bytes.NewReader(nil))
	if err != nil || !emptyRes.Clean || emptyRes.BytesScanned != 0 {
		t.Fatalf("unexpected empty scan result: %+v, err=%v", emptyRes, err)
	}

	// Infected stream
	infectedData := []byte("prefix-INFECTED_PAYLOAD-suffix")
	infRes, err := s.Scan(ctx, bytes.NewReader(infectedData))
	if !errors.Is(err, ErrInfected) {
		t.Fatalf("expected ErrInfected, got %v", err)
	}
	if infRes.Clean || infRes.Signature != testEICARSignature || infRes.BytesScanned != int64(len(infectedData)) {
		t.Fatalf("unexpected infected result: %+v", infRes)
	}

	// Infected stream must NEVER fail open even with WithFailOpen(true)
	failOpenScanner, err := NewClamAVScanner(addr, WithFailOpen(true))
	if err != nil {
		t.Fatalf("new fail-open scanner: %v", err)
	}
	infRes2, err := failOpenScanner.Scan(ctx, bytes.NewReader(infectedData))
	if !errors.Is(err, ErrInfected) || infRes2.Clean {
		t.Fatalf("fail-open must never bypass infected payload: res=%+v err=%v", infRes2, err)
	}

	// MaxInt64 maxBytes check must not overflow
	maxIntScanner, err := NewClamAVScanner(addr, WithMaxBytes(math.MaxInt64))
	if err != nil {
		t.Fatalf("new maxint scanner: %v", err)
	}
	if maxRes, err := maxIntScanner.Scan(ctx, strings.NewReader("safe")); err != nil || !maxRes.Clean || maxRes.BytesScanned != 4 {
		t.Fatalf("unexpected maxint scan result: %+v err=%v", maxRes, err)
	}
}

func TestClamAVScannerUnixSocketDialer(t *testing.T) {
	for _, tc := range []struct {
		raw      string
		wantAddr string
	}{
		{raw: "unix:///var/run/clamav/clamd.ctl", wantAddr: "/var/run/clamav/clamd.ctl"},
		{raw: "/var/run/clamav/clamd.ctl", wantAddr: "/var/run/clamav/clamd.ctl"},
	} {
		var gotNet, gotAddr string
		s, err := NewClamAVScanner(tc.raw, WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
			gotNet = network
			gotAddr = addr
			client, server := net.Pipe()
			go func() {
				defer func() { _ = server.Close() }()
				standardMockClamd(server)
			}()
			return client, nil
		}))
		if err != nil {
			t.Fatalf("new unix scanner %q: %v", tc.raw, err)
		}
		if err := s.Ping(context.Background()); err != nil {
			t.Fatalf("unix ping %q: %v", tc.raw, err)
		}
		if gotNet != "unix" || gotAddr != tc.wantAddr {
			t.Fatalf("got dial (%q, %q), want (%q, %q)", gotNet, gotAddr, "unix", tc.wantAddr)
		}
		res, err := s.Scan(context.Background(), strings.NewReader("clean"))
		if err != nil || !res.Clean {
			t.Fatalf("unix scan %q: res=%+v err=%v", tc.raw, res, err)
		}
	}
}

func TestClamAVScannerPingEdgeCases(t *testing.T) {
	// Pre-canceled context
	s, _ := NewClamAVScanner("127.0.0.1:3310")
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(s.Ping(canceledCtx), context.Canceled) {
		t.Fatalf("expected context.Canceled")
	}

	// Unexpected PONG reply
	badPongAddr := startMockClamd(t, func(conn net.Conn) {
		_, _ = readMockClamCommand(conn)
		_, _ = conn.Write([]byte("NOPE\x00"))
	})
	badPongScanner, _ := NewClamAVScanner(badPongAddr)
	if err := badPongScanner.Ping(context.Background()); !errors.Is(err, ErrInvalidResponse) {
		t.Fatalf("expected ErrInvalidResponse, got %v", err)
	}

	// Oversized response on Ping
	hugeAddr := startMockClamd(t, func(conn net.Conn) {
		_, _ = readMockClamCommand(conn)
		_, _ = conn.Write(bytes.Repeat([]byte("X"), MaxResponseBytes+64))
	})
	hugeScanner, _ := NewClamAVScanner(hugeAddr)
	if err := hugeScanner.Ping(context.Background()); !errors.Is(err, ErrInvalidResponse) {
		t.Fatalf("expected ErrInvalidResponse for oversized reply, got %v", err)
	}

	// EOF-terminated PONG without NUL byte must fail closed with ErrScannerUnavailable
	eofAddr := startMockClamd(t, func(conn net.Conn) {
		_, _ = readMockClamCommand(conn)
		_, _ = conn.Write([]byte("PONG\n"))
	})
	eofScanner, _ := NewClamAVScanner(eofAddr)
	if err := eofScanner.Ping(context.Background()); !errors.Is(err, ErrScannerUnavailable) || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected ErrScannerUnavailable wrapping io.ErrUnexpectedEOF for unterminated PONG, got %v", err)
	}

	// Dial failure on Ping (even when WithFailOpen is true, Ping must fail!)
	dialErrScanner, _ := NewClamAVScanner("127.0.0.1:3310",
		WithFailOpen(true),
		WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, errors.New("connection refused")
		}),
	)
	if err := dialErrScanner.Ping(context.Background()); !errors.Is(err, ErrScannerUnavailable) {
		t.Fatalf("expected ErrScannerUnavailable on Ping, got %v", err)
	}

	// Write failure on Ping
	writeErrScanner, _ := NewClamAVScanner("127.0.0.1:3310",
		WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
			return &faultConn{writeErr: errors.New("broken pipe")}, nil
		}),
	)
	if err := writeErrScanner.Ping(context.Background()); !errors.Is(err, ErrScannerUnavailable) {
		t.Fatalf("expected ErrScannerUnavailable on Ping write error, got %v", err)
	}

	// Read failure on Ping
	readErrScanner, _ := NewClamAVScanner("127.0.0.1:3310",
		WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
			return &faultConn{readErr: errors.New("connection reset")}, nil
		}),
	)
	if err := readErrScanner.Ping(context.Background()); !errors.Is(err, ErrScannerUnavailable) {
		t.Fatalf("expected ErrScannerUnavailable on Ping read error, got %v", err)
	}

	// SetDeadline failure on openConn
	deadlineErrScanner, _ := NewClamAVScanner("127.0.0.1:3310",
		WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
			return &faultConn{deadlineErr: errors.New("deadline unsupported")}, nil
		}),
	)
	if err := deadlineErrScanner.Ping(context.Background()); !errors.Is(err, ErrScannerUnavailable) {
		t.Fatalf("expected ErrScannerUnavailable on deadline failure, got %v", err)
	}
}

func TestClamAVScannerErrorsAndFailOpen(t *testing.T) {
	// Nil reader
	s, _ := NewClamAVScanner("127.0.0.1:3310")
	if _, err := s.Scan(context.Background(), nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil reader, got %v", err)
	}

	// Pre-canceled context
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Scan(canceledCtx, strings.NewReader("abc")); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Dial failure: fail-closed vs fail-open
	failDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("dial refused")
	}
	closedScanner, _ := NewClamAVScanner("127.0.0.1:3310", WithDialer(failDial))
	if _, err := closedScanner.Scan(context.Background(), strings.NewReader("abc")); !errors.Is(err, ErrScannerUnavailable) {
		t.Fatalf("expected ErrScannerUnavailable, got %v", err)
	}
	openScanner, _ := NewClamAVScanner("127.0.0.1:3310", WithDialer(failDial), WithFailOpen(true))
	res, err := openScanner.Scan(context.Background(), strings.NewReader("abc"))
	if err != nil || !res.Clean || !res.FailedOpen {
		t.Fatalf("expected fail-open clean result with FailedOpen set, got res=%+v err=%v", res, err)
	}

	// Max bytes exceeded (must never fail open)
	addr := startMockClamd(t, standardMockClamd)
	maxScanner, _ := NewClamAVScanner(addr, WithMaxBytes(5), WithFailOpen(true))
	if _, err := maxScanner.Scan(context.Background(), strings.NewReader("123456")); !errors.Is(err, ErrMaxSizeExceeded) {
		t.Fatalf("expected ErrMaxSizeExceeded, got %v", err)
	}

	// Input reader error
	errReader := &failingReader{err: errors.New("disk read failed")}
	if _, err := maxScanner.Scan(context.Background(), errReader); err == nil || !strings.Contains(err.Error(), "disk read failed") {
		t.Fatalf("expected input reader error, got %v", err)
	}

	// Protocol responses: clamd size-limit ERROR, generic ERROR (fail-closed & fail-open), missing prefix, empty FOUND sig, unrecognized status
	replies := []struct {
		name     string
		reply    string
		failOpen bool
		wantErr  error
		wantOK   bool
	}{
		{name: "clamd unprefixed size limit error never fails open", reply: "INSTREAM size limit exceeded. ERROR\x00", failOpen: true, wantErr: ErrMaxSizeExceeded},
		{name: "clamd prefixed size limit error never fails open", reply: "stream: INSTREAM size limit exceeded. ERROR\x00", failOpen: true, wantErr: ErrMaxSizeExceeded},
		{name: "clamd unprefixed daemon error fail-closed", reply: "UNKNOWN COMMAND ERROR\x00", wantErr: ErrScannerUnavailable},
		{name: "clamd unprefixed daemon error fail-open", reply: "UNKNOWN COMMAND ERROR\x00", failOpen: true, wantOK: true},
		{name: "clamd error fail-closed", reply: "stream: daemon error ERROR\x00", wantErr: ErrScannerUnavailable},
		{name: "clamd error fail-open", reply: "stream: daemon error ERROR\x00", failOpen: true, wantOK: true},
		{name: "missing prefix", reply: "GARBAGE\x00", wantErr: ErrInvalidResponse},
		{name: "empty signature found", reply: "stream:  FOUND\x00", wantErr: ErrInvalidResponse},
		{name: "unrecognized status", reply: "stream: UNKNOWN_STATUS\x00", wantErr: ErrInvalidResponse},
	}
	for _, tc := range replies {
		t.Run(tc.name, func(t *testing.T) {
			mockAddr := startMockClamd(t, func(conn net.Conn) {
				_, _ = readMockClamCommand(conn)
				_, _ = readMockInstreamPayload(conn)
				_, _ = conn.Write([]byte(tc.reply))
			})
			sc, _ := NewClamAVScanner(mockAddr, WithFailOpen(tc.failOpen))
			got, err := sc.Scan(context.Background(), strings.NewReader("hello"))
			if tc.wantOK {
				if err != nil || !got.Clean || !got.FailedOpen {
					t.Fatalf("expected clean fail-open result with FailedOpen set, got res=%+v err=%v", got, err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected %v, got %v (res=%+v)", tc.wantErr, err, got)
			}
		})
	}
}

func TestClamAVScannerWriteAndReadTransportFaults(t *testing.T) {
	// Command write error
	sc1, _ := NewClamAVScanner("127.0.0.1:3310", WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return &faultConn{failWriteOnCall: 1, writeErr: errors.New("cmd write failed")}, nil
	}))
	if _, err := sc1.Scan(context.Background(), strings.NewReader("abc")); !errors.Is(err, ErrScannerUnavailable) {
		t.Fatalf("expected ErrScannerUnavailable on cmd write fault, got %v", err)
	}

	// Chunk write error
	sc2, _ := NewClamAVScanner("127.0.0.1:3310", WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return &faultConn{failWriteOnCall: 2, writeErr: errors.New("chunk write failed")}, nil
	}))
	if _, err := sc2.Scan(context.Background(), strings.NewReader("abc")); !errors.Is(err, ErrScannerUnavailable) {
		t.Fatalf("expected ErrScannerUnavailable on chunk write fault, got %v", err)
	}

	// Terminator write error
	sc3, _ := NewClamAVScanner("127.0.0.1:3310", WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return &faultConn{failWriteOnCall: 3, writeErr: errors.New("term write failed")}, nil
	}))
	if _, err := sc3.Scan(context.Background(), strings.NewReader("abc")); !errors.Is(err, ErrScannerUnavailable) {
		t.Fatalf("expected ErrScannerUnavailable on terminator write fault, got %v", err)
	}

	// Response read transport error (fail-closed and fail-open)
	sc4, _ := NewClamAVScanner("127.0.0.1:3310", WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return &faultConn{readErr: errors.New("reset by peer")}, nil
	}))
	if _, err := sc4.Scan(context.Background(), strings.NewReader("abc")); !errors.Is(err, ErrScannerUnavailable) {
		t.Fatalf("expected ErrScannerUnavailable on response read fault, got %v", err)
	}

	sc5, _ := NewClamAVScanner("127.0.0.1:3310", WithFailOpen(true), WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return &faultConn{readErr: errors.New("reset by peer")}, nil
	}))
	res, err := sc5.Scan(context.Background(), strings.NewReader("abc"))
	if err != nil || !res.Clean {
		t.Fatalf("expected fail-open clean result on read fault, got res=%+v err=%v", res, err)
	}

	// Oversized response on Scan (ErrInvalidResponse must NOT fail open)
	sc6, _ := NewClamAVScanner("127.0.0.1:3310", WithFailOpen(true), WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return &faultConn{readData: bytes.Repeat([]byte("A"), MaxResponseBytes+10)}, nil
	}))
	if _, err := sc6.Scan(context.Background(), strings.NewReader("abc")); !errors.Is(err, ErrInvalidResponse) {
		t.Fatalf("expected ErrInvalidResponse for oversized scan reply, got %v", err)
	}

	// Write error with context canceled skips early verdict read and returns ctx.Err()
	ctxCancelWrite, cancelWrite := context.WithCancel(context.Background())
	sc7, _ := NewClamAVScanner("127.0.0.1:3310", WithFailOpen(true), WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return &cancelOnWriteConn{cancel: cancelWrite, writeErr: errors.New("aborted write")}, nil
	}))
	if _, err := sc7.Scan(ctxCancelWrite, strings.NewReader("abc")); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on write cancel, got %v", err)
	}

	// Write error followed by read error falls back to ErrScannerUnavailable
	sc8, _ := NewClamAVScanner("127.0.0.1:3310", WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return &faultConn{failWriteOnCall: 2, writeErr: errors.New("broken pipe"), readErr: errors.New("reset")}, nil
	}))
	if _, err := sc8.Scan(context.Background(), strings.NewReader("abc")); !errors.Is(err, ErrScannerUnavailable) {
		t.Fatalf("expected ErrScannerUnavailable on write+read fault, got %v", err)
	}
}

func TestClamAVScannerEarlyVerdictOnWriteError(t *testing.T) {
	// Deterministic net.Pipe test: clamd reads chunk 1, immediately emits an early
	// FOUND verdict and closes while client is still writing chunk 2. Even with
	// WithFailOpen(true), Scan MUST return ErrInfected!
	serverDone := make(chan struct{})
	s, err := NewClamAVScanner("127.0.0.1:3310",
		WithFailOpen(true),
		WithChunkSize(MinChunkSize),
		WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
			client, server := net.Pipe()
			go func() {
				defer close(serverDone)
				defer func() { _ = server.Close() }()
				_, _ = readMockClamCommand(server)
				// Read first chunk header + body, then immediately send early FOUND verdict.
				var hdr [4]byte
				if _, err := io.ReadFull(server, hdr[:]); err != nil {
					return
				}
				size := binary.BigEndian.Uint32(hdr[:])
				_, _ = io.CopyN(io.Discard, server, int64(size))
				_, _ = server.Write([]byte("stream: " + testEICARSignature + " FOUND\x00"))
			}()
			return &earlyCloseWriteConn{Conn: client, failOnWrite: 3}, nil
		}),
	)
	if err != nil {
		t.Fatalf("new scanner: %v", err)
	}

	payload := bytes.Repeat([]byte("M"), MinChunkSize*2+10)
	res, scanErr := s.Scan(context.Background(), bytes.NewReader(payload))
	<-serverDone
	if !errors.Is(scanErr, ErrInfected) || res.Clean || res.Signature != testEICARSignature {
		t.Fatalf("early FOUND verdict must fail closed even with WithFailOpen(true): res=%+v err=%v", res, scanErr)
	}

	// Early unprefixed real clamd INSTREAM size-limit reply on write error must map
	// to ErrMaxSizeExceeded even with WithFailOpen(true), and readEarlyVerdict must
	// cap the socket read deadline to <= earlyVerdictTimeout (not full 30s ioTimeout).
	var recordedReadDeadline time.Time
	beforeScan := time.Now()
	s2, err := NewClamAVScanner("127.0.0.1:3310",
		WithFailOpen(true),
		WithIOTimeout(30*time.Second),
		WithChunkSize(MinChunkSize),
		WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
			return &faultConn{
				failWriteOnCall: 2,
				writeErr:        errors.New("broken pipe"),
				readData:        []byte("INSTREAM size limit exceeded. ERROR\x00"),
				onReadDeadline: func(t time.Time) {
					recordedReadDeadline = t
				},
			}, nil
		}),
	)
	if err != nil {
		t.Fatalf("new scanner 2: %v", err)
	}
	if _, err := s2.Scan(context.Background(), bytes.NewReader(payload)); !errors.Is(err, ErrMaxSizeExceeded) {
		t.Fatalf("expected ErrMaxSizeExceeded on early unprefixed size-limit reply, got %v", err)
	}
	if recordedReadDeadline.IsZero() || recordedReadDeadline.After(beforeScan.Add(earlyVerdictTimeout+time.Second)) {
		t.Fatalf("expected early verdict read deadline capped at %v, got %v (delta=%v)", earlyVerdictTimeout, recordedReadDeadline, recordedReadDeadline.Sub(beforeScan))
	}

	// Short ioTimeout (< earlyVerdictTimeout) preserves the shorter remaining op deadline
	var shortReadDeadline time.Time
	beforeShort := time.Now()
	s3, err := NewClamAVScanner("127.0.0.1:3310",
		WithIOTimeout(150*time.Millisecond),
		WithChunkSize(MinChunkSize),
		WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
			return &faultConn{
				failWriteOnCall: 2,
				writeErr:        errors.New("broken pipe"),
				readData:        []byte("INSTREAM size limit exceeded. ERROR\x00"),
				onReadDeadline: func(t time.Time) {
					shortReadDeadline = t
				},
			}, nil
		}),
	)
	if err != nil {
		t.Fatalf("new scanner 3: %v", err)
	}
	if _, err := s3.Scan(context.Background(), bytes.NewReader(payload)); !errors.Is(err, ErrMaxSizeExceeded) {
		t.Fatalf("expected ErrMaxSizeExceeded with short ioTimeout, got %v", err)
	}
	if shortReadDeadline.IsZero() || shortReadDeadline.After(beforeShort.Add(earlyVerdictTimeout)) {
		t.Fatalf("expected short op deadline preserved, got %v", shortReadDeadline.Sub(beforeShort))
	}

	// SetReadDeadline failure inside readEarlyVerdict falls back cleanly to ErrScannerUnavailable
	s4, err := NewClamAVScanner("127.0.0.1:3310",
		WithChunkSize(MinChunkSize),
		WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
			return &faultConn{
				failWriteOnCall: 2,
				writeErr:        errors.New("broken pipe"),
				readDeadlineErr: errors.New("read deadline unsupported"),
				readData:        []byte("INSTREAM size limit exceeded. ERROR\x00"),
			}, nil
		}),
	)
	if err != nil {
		t.Fatalf("new scanner 4: %v", err)
	}
	if _, err := s4.Scan(context.Background(), bytes.NewReader(payload)); !errors.Is(err, ErrScannerUnavailable) {
		t.Fatalf("expected ErrScannerUnavailable when SetReadDeadline fails, got %v", err)
	}

	// Mid-stream context cancellation caught at top of streamInstream read loop
	midCtx, midCancel := context.WithCancel(context.Background())
	s5, err := NewClamAVScanner("127.0.0.1:3310",
		WithFailOpen(true),
		WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
			return &faultConn{}, nil
		}),
	)
	if err != nil {
		t.Fatalf("new scanner 5: %v", err)
	}
	midRes, midErr := s5.Scan(midCtx, &cancelAfterFirstReadReader{cancel: midCancel})
	if !errors.Is(midErr, context.Canceled) || midRes.BytesScanned != 4 {
		t.Fatalf("expected streamInstream loop ctx.Err() with 4 bytes scanned, got res=%+v err=%v", midRes, midErr)
	}
}

type earlyCloseWriteConn struct {
	net.Conn
	writes      int
	failOnWrite int
}

func (c *earlyCloseWriteConn) Write(p []byte) (int, error) {
	c.writes++
	if c.writes >= c.failOnWrite {
		return 0, errors.New("write: broken pipe")
	}
	return c.Conn.Write(p)
}

type cancelOnWriteConn struct {
	faultConn
	cancel   context.CancelFunc
	writeErr error
}

func (c *cancelOnWriteConn) Write([]byte) (int, error) {
	c.cancel()
	return 0, c.writeErr
}

func TestClamAVScannerContextCancelMidStream(t *testing.T) {
	// 1. Mid-stream stall: server keeps pipe open; context.AfterFunc interrupts Read.
	ctx, cancel := context.WithCancel(context.Background())
	serverDone := make(chan struct{})
	s, err := NewClamAVScanner("127.0.0.1:3310",
		WithFailOpen(true), // Context cancellation must still return ctx.Err(), never fail open!
		WithIOTimeout(5*time.Second),
		WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
			client, server := net.Pipe()
			go func() {
				defer close(serverDone)
				defer func() { _ = server.Close() }()
				_, _ = readMockClamCommand(server)
				_, _ = readMockInstreamPayload(server)
				cancel()
				// Keep server open until client closes via context.AfterFunc.
				var b [1]byte
				_, _ = server.Read(b[:])
			}()
			return client, nil
		}),
	)
	if err != nil {
		t.Fatalf("new scanner: %v", err)
	}

	_, err = s.Scan(ctx, strings.NewReader("payload"))
	<-serverDone
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on mid-stream cancel, got %v", err)
	}

	// 2. Context cancels right as server finishes sending EOF on Scan & Ping.
	ctx2, cancel2 := context.WithCancel(context.Background())
	s2, _ := NewClamAVScanner("127.0.0.1:3310", WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return &cancelOnReadConn{cancel: cancel2, readData: []byte("PONG\x00")}, nil
	}))
	if err := s2.Ping(ctx2); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on Ping read race, got %v", err)
	}

	ctx3, cancel3 := context.WithCancel(context.Background())
	s3, _ := NewClamAVScanner("127.0.0.1:3310", WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return &cancelOnReadConn{cancel: cancel3, readData: []byte("stream: OK\x00")}, nil
	}))
	if _, err := s3.Scan(ctx3, strings.NewReader("abc")); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on Scan read race, got %v", err)
	}

	// 3. Context cancels mid-dial with fail-open enabled (must still return context.Canceled).
	ctx4, cancel4 := context.WithCancel(context.Background())
	s4, _ := NewClamAVScanner("127.0.0.1:3310",
		WithFailOpen(true),
		WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
			cancel4()
			return nil, errors.New("dial aborted")
		}),
	)
	if _, err := s4.Scan(ctx4, strings.NewReader("abc")); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on mid-dial cancel, got %v", err)
	}
}

type cancelOnReadConn struct {
	faultConn
	cancel   context.CancelFunc
	readData []byte
	done     bool
}

func (c *cancelOnReadConn) Read(p []byte) (int, error) {
	if c.done {
		return 0, io.EOF
	}
	c.done = true
	c.cancel()
	n := copy(p, c.readData)
	return n, nil
}

func TestClamAVScannerConcurrentRace(t *testing.T) {
	addr := startMockClamd(t, standardMockClamd)
	s, err := NewClamAVScanner(addr)
	if err != nil {
		t.Fatalf("new scanner: %v", err)
	}

	var wg sync.WaitGroup
	for i := range 12 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%3 == 0 {
				if err := s.Ping(context.Background()); err != nil {
					t.Errorf("concurrent ping failed: %v", err)
				}
				return
			}
			payload := "clean-data"
			wantInfected := idx%2 == 1
			if wantInfected {
				payload = "INFECTED_PAYLOAD"
			}
			res, err := s.Scan(context.Background(), strings.NewReader(payload))
			if wantInfected {
				if !errors.Is(err, ErrInfected) || res.Clean {
					t.Errorf("expected infected result, got res=%+v err=%v", res, err)
				}
				return
			}
			if err != nil || !res.Clean {
				t.Errorf("expected clean result, got res=%+v err=%v", res, err)
			}
		}(i)
	}
	wg.Wait()
}

func TestNoopAndFuncScanners(t *testing.T) {
	noop := NewNoopScanner()
	if err := noop.Ping(context.Background()); err != nil {
		t.Fatalf("noop ping: %v", err)
	}
	res, err := noop.Scan(context.Background(), strings.NewReader("hello world"))
	if err != nil || !res.Clean || res.BytesScanned != 11 {
		t.Fatalf("unexpected noop scan: res=%+v err=%v", res, err)
	}
	if _, err := noop.Scan(context.Background(), nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil reader, got %v", err)
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := noop.Scan(canceledCtx, strings.NewReader("x")); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if _, err := noop.Scan(context.Background(), &failingReader{err: errors.New("boom")}); err == nil {
		t.Fatalf("expected read error from noop scanner")
	}
	// Bounded maxBytes check on NoopScanner
	boundedNoop := &NoopScanner{maxBytes: 5}
	if res, err := boundedNoop.Scan(context.Background(), strings.NewReader("12345")); err != nil || !res.Clean || res.BytesScanned != 5 {
		t.Fatalf("expected exact-limit noop scan to pass, got res=%+v err=%v", res, err)
	}
	if _, err := boundedNoop.Scan(context.Background(), strings.NewReader("123456")); !errors.Is(err, ErrMaxSizeExceeded) {
		t.Fatalf("expected ErrMaxSizeExceeded from NoopScanner, got %v", err)
	}
	// Mid-stream context cancellation on NoopScanner
	midCtx, midCancel := context.WithCancel(context.Background())
	midReader := &cancelAfterFirstReadReader{cancel: midCancel}
	if res, err := noop.Scan(midCtx, midReader); !errors.Is(err, context.Canceled) || res.BytesScanned != 4 {
		t.Fatalf("expected mid-stream context.Canceled with 4 bytes scanned, got res=%+v err=%v", res, err)
	}

	// FuncScanner nil / unset paths
	var nilFn *FuncScanner
	if _, err := nilFn.Scan(context.Background(), strings.NewReader("a")); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil FuncScanner, got %v", err)
	}
	if err := nilFn.Ping(context.Background()); err != nil {
		t.Fatalf("expected nil Ping for nil FuncScanner with active ctx, got %v", err)
	}

	fn := &FuncScanner{
		ScanFunc: func(ctx context.Context, r io.Reader) (Result, error) {
			return Result{Clean: true, RawResponse: "custom"}, nil
		},
		PingFunc: func(ctx context.Context) error {
			return ErrScannerUnavailable
		},
	}
	got, err := fn.Scan(context.Background(), strings.NewReader("a"))
	if err != nil || !got.Clean || got.RawResponse != "custom" {
		t.Fatalf("unexpected FuncScanner scan: %+v err=%v", got, err)
	}
	if err := fn.Ping(context.Background()); !errors.Is(err, ErrScannerUnavailable) {
		t.Fatalf("expected ErrScannerUnavailable from FuncScanner.Ping, got %v", err)
	}
}

type cancelAfterFirstReadReader struct {
	cancel context.CancelFunc
	reads  int
}

func (r *cancelAfterFirstReadReader) Read(p []byte) (int, error) {
	r.reads++
	if r.reads == 1 {
		r.cancel()
		return copy(p, "abcd"), nil
	}
	return 0, io.EOF
}

type failingReader struct {
	err error
}

func (f *failingReader) Read([]byte) (int, error) {
	return 0, f.err
}

type faultConn struct {
	writeCalls      int
	failWriteOnCall int
	writeErr        error
	readErr         error
	readData        []byte
	readOffset      int
	deadlineErr     error
	readDeadlineErr error
	onReadDeadline  func(time.Time)
}

func (f *faultConn) Read(p []byte) (int, error) {
	if f.readErr != nil {
		return 0, f.readErr
	}
	if f.readOffset >= len(f.readData) {
		return 0, io.EOF
	}
	n := copy(p, f.readData[f.readOffset:])
	f.readOffset += n
	return n, nil
}

func (f *faultConn) Write(p []byte) (int, error) {
	f.writeCalls++
	if f.writeErr != nil && (f.failWriteOnCall == 0 || f.writeCalls == f.failWriteOnCall) {
		return 0, f.writeErr
	}
	return len(p), nil
}

func (f *faultConn) Close() error                { return nil }
func (f *faultConn) LocalAddr() net.Addr         { return &net.TCPAddr{} }
func (f *faultConn) RemoteAddr() net.Addr        { return &net.TCPAddr{} }
func (f *faultConn) SetDeadline(time.Time) error { return f.deadlineErr }
func (f *faultConn) SetReadDeadline(t time.Time) error {
	if f.onReadDeadline != nil {
		f.onReadDeadline(t)
	}
	if f.readDeadlineErr != nil {
		return f.readDeadlineErr
	}
	return f.deadlineErr
}
func (f *faultConn) SetWriteDeadline(time.Time) error { return f.deadlineErr }

func FuzzParseInstreamResult(f *testing.F) {
	seeds := []string{
		"stream: OK",
		"stream: Eicar-Test-Signature FOUND",
		"INSTREAM size limit exceeded. ERROR",
		"stream: INSTREAM size limit exceeded. ERROR",
		"UNKNOWN COMMAND ERROR",
		"stream: daemon error ERROR",
		"stream:  FOUND",
		"GARBAGE",
		"",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	closedScanner, _ := NewClamAVScanner("127.0.0.1:3310")
	openScanner, _ := NewClamAVScanner("127.0.0.1:3310", WithFailOpen(true))

	f.Fuzz(func(t *testing.T, raw string) {
		res1, err1 := closedScanner.parseInstreamResult(raw, 512, time.Millisecond)
		if res1.Clean && err1 != nil {
			t.Fatalf("clean result must not have error: res=%+v err=%v", res1, err1)
		}
		if errors.Is(err1, ErrInfected) && (res1.Clean || res1.Signature == "") {
			t.Fatalf("infected result must be unclean with non-empty signature: %+v", res1)
		}

		res2, err2 := openScanner.parseInstreamResult(raw, 512, time.Millisecond)
		if errors.Is(err1, ErrInfected) && !errors.Is(err2, ErrInfected) {
			t.Fatalf("fail-open must never suppress ErrInfected for %q", raw)
		}
		if errors.Is(err1, ErrMaxSizeExceeded) && !errors.Is(err2, ErrMaxSizeExceeded) {
			t.Fatalf("fail-open must never suppress ErrMaxSizeExceeded for %q", raw)
		}
		if res2.Clean && err2 != nil {
			t.Fatalf("fail-open clean result must not have error: res=%+v err=%v", res2, err2)
		}
	})
}

func BenchmarkParseInstreamResult(b *testing.B) {
	s, err := NewClamAVScanner("127.0.0.1:3310")
	if err != nil {
		b.Fatalf("new scanner: %v", err)
	}
	inputs := []string{
		"stream: OK",
		"stream: Eicar-Test-Signature FOUND",
		"INSTREAM size limit exceeded. ERROR",
	}
	b.ReportAllocs()
	var i int
	for b.Loop() {
		_, _ = s.parseInstreamResult(inputs[i%len(inputs)], 4096, time.Millisecond)
		i++
	}
}

type zeroProgressWriter struct{}

func (zeroProgressWriter) Write([]byte) (int, error) {
	return 0, nil
}

type overReportWriter struct{}

func (overReportWriter) Write(p []byte) (int, error) {
	return len(p) + 1, nil
}

type zeroProgressReader struct{}

func (zeroProgressReader) Read([]byte) (int, error) {
	return 0, nil
}

func TestClamAVScanner_BufferClearedAndWriteFullShortWrite(t *testing.T) {
	// 1. Pooled chunk buffer MUST be zeroed before returning to sync.Pool (prevents cross-request PII retention).
	addr := startMockClamd(t, standardMockClamd)
	s, err := NewClamAVScanner(addr, WithChunkSize(MinChunkSize))
	if err != nil {
		t.Fatalf("NewClamAVScanner: %v", err)
	}

	secret := []byte("CONFIDENTIAL-PAN-ABCDE1234F-DO-NOT-RETAIN")
	res, err := s.Scan(context.Background(), bytes.NewReader(secret))
	if err != nil || !res.Clean {
		t.Fatalf("Scan failed: res=%+v err=%v", res, err)
	}

	bufPtr := s.bufPool.Get().(*[]byte)
	defer s.bufPool.Put(bufPtr)
	for i, b := range *bufPtr {
		if b != 0 {
			t.Fatalf("pooled buffer byte %d was not cleared after Scan: got 0x%02x", i, b)
		}
	}

	// 2. writeFull MUST return io.ErrShortWrite instead of spinning forever or panicking on bad writer return values.
	if err := writeFull(zeroProgressWriter{}, []byte("hello")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("expected io.ErrShortWrite on zero-progress writer, got %v", err)
	}
	if err := writeFull(overReportWriter{}, []byte("hello")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("expected io.ErrShortWrite on over-reporting writer, got %v", err)
	}

	// 3. Zero-progress io.Reader MUST return io.ErrNoProgress in both streamInstream and readClamResponse.
	if _, err := s.Scan(context.Background(), zeroProgressReader{}); !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("expected io.ErrNoProgress from Scan on zero-progress reader, got %v", err)
	}
	if _, err := readClamResponse(zeroProgressReader{}); !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("expected io.ErrNoProgress from readClamResponse on zero-progress reader, got %v", err)
	}
}

func TestClamAVScannerRequiresNULTerminator(t *testing.T) {
	t.Run("truncated stream OK without NUL fails closed", func(t *testing.T) {
		mockAddr := startMockClamd(t, func(conn net.Conn) {
			_, _ = readMockClamCommand(conn)
			_, _ = readMockInstreamPayload(conn)
			_, _ = conn.Write([]byte("stream: OK"))
		})
		sc, err := NewClamAVScanner(mockAddr)
		if err != nil {
			t.Fatalf("new scanner: %v", err)
		}
		res, err := sc.Scan(context.Background(), strings.NewReader("payload"))
		if !errors.Is(err, ErrScannerUnavailable) || !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("expected ErrScannerUnavailable wrapping io.ErrUnexpectedEOF, got %v (res=%+v)", err, res)
		}
		if res.Clean {
			t.Fatalf("truncated OK without NUL terminator must never pass as clean: %+v", res)
		}
		if strings.Count(err.Error(), ErrScannerUnavailable.Error()) != 1 {
			t.Fatalf("expected single ErrScannerUnavailable prefix without double wrapping, got %q", err.Error())
		}
	})

	t.Run("truncated FOUND without NUL fails closed as unavailable", func(t *testing.T) {
		mockAddr := startMockClamd(t, func(conn net.Conn) {
			_, _ = readMockClamCommand(conn)
			_, _ = readMockInstreamPayload(conn)
			_, _ = conn.Write([]byte("stream: " + testEICARSignature + " FOUND"))
		})
		sc, _ := NewClamAVScanner(mockAddr)
		res, err := sc.Scan(context.Background(), strings.NewReader("payload"))
		if !errors.Is(err, ErrScannerUnavailable) || !errors.Is(err, io.ErrUnexpectedEOF) || res.Clean {
			t.Fatalf("expected ErrScannerUnavailable and unclean result, got res=%+v err=%v", res, err)
		}
	})

	t.Run("empty immediate EOF fails closed and triggers fail-open when enabled", func(t *testing.T) {
		mockAddr := startMockClamd(t, func(conn net.Conn) {
			_, _ = readMockClamCommand(conn)
			_, _ = readMockInstreamPayload(conn)
			// Close immediately without writing a response or NUL terminator.
		})
		closedScanner, _ := NewClamAVScanner(mockAddr)
		res, err := closedScanner.Scan(context.Background(), strings.NewReader("payload"))
		if !errors.Is(err, ErrScannerUnavailable) || !errors.Is(err, io.ErrUnexpectedEOF) || res.Clean {
			t.Fatalf("expected ErrScannerUnavailable (not ErrInvalidResponse) on empty EOF, got res=%+v err=%v", res, err)
		}
		if errors.Is(err, ErrInvalidResponse) {
			t.Fatalf("empty immediate EOF must not be misclassified as ErrInvalidResponse: %v", err)
		}

		openScanner, _ := NewClamAVScanner(mockAddr, WithFailOpen(true))
		openRes, openErr := openScanner.Scan(context.Background(), strings.NewReader("payload"))
		if openErr != nil || !openRes.Clean || openRes.RawResponse != "fail-open: scanner unavailable" {
			t.Fatalf("expected WithFailOpen(true) to fail open cleanly on immediate EOF, got res=%+v err=%v", openRes, openErr)
		}
	})

	t.Run("truncated stream OK with WithFailOpen triggers unavailable fail-open not clean reply", func(t *testing.T) {
		mockAddr := startMockClamd(t, func(conn net.Conn) {
			_, _ = readMockClamCommand(conn)
			_, _ = readMockInstreamPayload(conn)
			_, _ = conn.Write([]byte("stream: OK"))
		})
		openScanner, _ := NewClamAVScanner(mockAddr, WithFailOpen(true))
		res, err := openScanner.Scan(context.Background(), strings.NewReader("payload"))
		if err != nil || !res.Clean || res.RawResponse != "fail-open: scanner unavailable" {
			t.Fatalf("expected fail-open unavailable result, got res=%+v err=%v", res, err)
		}
	})

	t.Run("truncated PONG and empty EOF on Ping fail with ErrScannerUnavailable", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			reply []byte
		}{
			{name: "truncated PONG", reply: []byte("PONG")},
			{name: "empty immediate EOF", reply: nil},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mockAddr := startMockClamd(t, func(conn net.Conn) {
					_, _ = readMockClamCommand(conn)
					if len(tc.reply) > 0 {
						_, _ = conn.Write(tc.reply)
					}
				})
				sc, _ := NewClamAVScanner(mockAddr, WithFailOpen(true))
				err := sc.Ping(context.Background())
				if !errors.Is(err, ErrScannerUnavailable) || !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatalf("expected ErrScannerUnavailable wrapping io.ErrUnexpectedEOF, got %v", err)
				}
				if strings.Count(err.Error(), ErrScannerUnavailable.Error()) != 1 {
					t.Fatalf("expected single ErrScannerUnavailable prefix without double wrapping, got %q", err.Error())
				}
			})
		}
	})

	t.Run("NUL-terminated empty response remains ErrInvalidResponse and never fails open", func(t *testing.T) {
		mockAddr := startMockClamd(t, func(conn net.Conn) {
			_, _ = readMockClamCommand(conn)
			_, _ = readMockInstreamPayload(conn)
			_, _ = conn.Write([]byte{0})
		})
		sc, _ := NewClamAVScanner(mockAddr, WithFailOpen(true))
		res, err := sc.Scan(context.Background(), strings.NewReader("payload"))
		if !errors.Is(err, ErrInvalidResponse) || res.Clean {
			t.Fatalf("expected ErrInvalidResponse on empty NUL-terminated reply, got res=%+v err=%v", res, err)
		}
	})

	t.Run("valid NUL-terminated OK and FOUND replies including single read with EOF", func(t *testing.T) {
		okResp, err := readClamResponse(strings.NewReader("stream: OK\x00"))
		if err != nil || okResp != "stream: OK" {
			t.Fatalf("expected NUL-terminated OK with trailing EOF to succeed, got resp=%q err=%v", okResp, err)
		}
		foundResp, err := readClamResponse(strings.NewReader("stream: " + testEICARSignature + " FOUND\x00"))
		if err != nil || foundResp != "stream: "+testEICARSignature+" FOUND" {
			t.Fatalf("expected NUL-terminated FOUND with trailing EOF to succeed, got resp=%q err=%v", foundResp, err)
		}

		// Multi-chunk wire delivery where the NUL terminator arrives in a separate packet.
		splitAddr := startMockClamd(t, func(conn net.Conn) {
			_, _ = readMockClamCommand(conn)
			payload, err := readMockInstreamPayload(conn)
			if err != nil {
				return
			}
			if bytes.Contains(payload, []byte("INFECTED")) {
				_, _ = conn.Write([]byte("stream: " + testEICARSignature))
				_, _ = conn.Write([]byte(" FOUND\x00"))
				return
			}
			_, _ = conn.Write([]byte("stream: OK"))
			_, _ = conn.Write([]byte{0})
		})
		sc, _ := NewClamAVScanner(splitAddr)
		cleanRes, cleanErr := sc.Scan(context.Background(), strings.NewReader("clean"))
		if cleanErr != nil || !cleanRes.Clean || cleanRes.RawResponse != "stream: OK" {
			t.Fatalf("expected split NUL-terminated OK to pass, got res=%+v err=%v", cleanRes, cleanErr)
		}
		infRes, infErr := sc.Scan(context.Background(), strings.NewReader("INFECTED"))
		if !errors.Is(infErr, ErrInfected) || infRes.Clean || infRes.Signature != testEICARSignature {
			t.Fatalf("expected split NUL-terminated FOUND to return ErrInfected, got res=%+v err=%v", infRes, infErr)
		}
	})

	t.Run("truncated early OK without NUL after write error fails closed", func(t *testing.T) {
		sc, _ := NewClamAVScanner("127.0.0.1:3310",
			WithChunkSize(MinChunkSize),
			WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
				return &faultConn{
					failWriteOnCall: 2,
					writeErr:        errors.New("broken pipe"),
					readData:        []byte("stream: OK"),
				}, nil
			}),
		)
		res, err := sc.Scan(context.Background(), bytes.NewReader(bytes.Repeat([]byte("a"), MinChunkSize+10)))
		if !errors.Is(err, ErrScannerUnavailable) || res.Clean {
			t.Fatalf("truncated early OK without NUL must not pass as clean, got res=%+v err=%v", res, err)
		}
	})

	t.Run("canceled context on premature EOF returns ctx.Err even with WithFailOpen", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		sc, _ := NewClamAVScanner("127.0.0.1:3310",
			WithFailOpen(true),
			WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
				return &cancelOnReadConn{cancel: cancel, readData: []byte("stream: OK")}, nil
			}),
		)
		if _, err := sc.Scan(ctx, strings.NewReader("abc")); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled on canceled premature EOF, got %v", err)
		}
	})

	t.Run("embedded NUL or trailing bytes after NUL fail closed with ErrInvalidResponse even with WithFailOpen", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			reply []byte
		}{
			{name: "trailing garbage after OK", reply: []byte("stream: OK\x00EXTRA")},
			{name: "smuggled FOUND after OK", reply: []byte("stream: OK\x00stream: " + testEICARSignature + " FOUND\x00")},
			{name: "double NUL after OK", reply: []byte("stream: OK\x00\x00")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				sc, _ := NewClamAVScanner("127.0.0.1:3310",
					WithFailOpen(true),
					WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
						return &faultConn{readData: tc.reply}, nil
					}),
				)
				res, err := sc.Scan(context.Background(), strings.NewReader("payload"))
				if !errors.Is(err, ErrInvalidResponse) || res.Clean {
					t.Fatalf("expected ErrInvalidResponse and unclean result for %q, got res=%+v err=%v", tc.reply, res, err)
				}
			})
		}
	})

	t.Run("non-EOF read error returned alongside NUL-terminated bytes fails closed", func(t *testing.T) {
		_, err := readClamResponse(&dataAndErrReader{
			data: []byte("stream: OK\x00"),
			err:  errors.New("connection reset"),
		})
		if err == nil || !strings.Contains(err.Error(), "connection reset") {
			t.Fatalf("expected transport error alongside NUL bytes to fail closed, got %v", err)
		}
	})

	t.Run("exact MaxResponseBytes payload with NUL succeeds and Unix truncated reply fails closed", func(t *testing.T) {
		exact := append(bytes.Repeat([]byte("A"), MaxResponseBytes), 0)
		got, err := readClamResponse(bytes.NewReader(exact))
		if err != nil || len(got) != MaxResponseBytes {
			t.Fatalf("expected exact MaxResponseBytes reply to succeed, got len=%d err=%v", len(got), err)
		}

		unixScanner, err := NewClamAVScanner("unix:///var/run/clamav/clamd.ctl", WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
			client, server := net.Pipe()
			go func() {
				defer func() { _ = server.Close() }()
				_, _ = readMockClamCommand(server)
				_, _ = readMockInstreamPayload(server)
				_, _ = server.Write([]byte("stream: OK"))
			}()
			return client, nil
		}))
		if err != nil {
			t.Fatalf("new unix scanner: %v", err)
		}
		res, err := unixScanner.Scan(context.Background(), strings.NewReader("payload"))
		if !errors.Is(err, ErrScannerUnavailable) || !errors.Is(err, io.ErrUnexpectedEOF) || res.Clean {
			t.Fatalf("expected unix truncated reply without NUL to fail closed, got res=%+v err=%v", res, err)
		}
	})
}

type dataAndErrReader struct {
	data []byte
	err  error
}

func (r *dataAndErrReader) Read(p []byte) (int, error) {
	n := copy(p, r.data)
	return n, r.err
}

func TestRealCleanScanIsNotFailedOpen(t *testing.T) {
	addr := startMockClamd(t, standardMockClamd)
	sc, err := NewClamAVScanner(addr, WithFailOpen(true))
	if err != nil {
		t.Fatal(err)
	}
	res, err := sc.Scan(context.Background(), strings.NewReader("hello"))
	if err != nil || !res.Clean || res.FailedOpen {
		t.Fatalf("a real clean scan must not be marked FailedOpen: res=%+v err=%v", res, err)
	}
}
