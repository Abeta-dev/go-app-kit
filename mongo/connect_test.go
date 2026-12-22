package mongo

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/event"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
)

type fakePinger struct {
	fn func(ctx context.Context, rp *readpref.ReadPref) error
}

func (f fakePinger) Ping(ctx context.Context, rp *readpref.ReadPref) error {
	return f.fn(ctx, rp)
}

func TestPing(t *testing.T) {
	ctx := context.Background()

	if err := Ping(canceledCtx(), fakePinger{fn: func(context.Context, *readpref.ReadPref) error { return nil }}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx: %v", err)
	}
	if err := Ping(ctx, nil); !errors.Is(err, ErrNilClient) {
		t.Fatalf("nil pinger: %v", err)
	}

	var gotRP *readpref.ReadPref
	okPinger := fakePinger{fn: func(_ context.Context, rp *readpref.ReadPref) error {
		gotRP = rp
		return nil
	}}
	if err := Ping(ctx, okPinger); err != nil {
		t.Fatalf("ping success: %v", err)
	}
	if gotRP == nil || gotRP.Mode() != readpref.PrimaryMode {
		t.Fatalf("ping must request Primary read preference, got %v", gotRP)
	}

	failPinger := fakePinger{fn: func(context.Context, *readpref.ReadPref) error { return errBoom }}
	if err := Ping(ctx, failPinger); !errors.Is(err, errBoom) {
		t.Fatalf("ping failure must wrap underlying error: %v", err)
	}
}

func TestConnectValidationAndOptions(t *testing.T) {
	ctx := context.Background()

	if _, err := Connect(canceledCtx(), "mongodb://127.0.0.1:27017"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx: %v", err)
	}
	if _, err := Connect(ctx, "   "); !errors.Is(err, ErrEmptyURI) {
		t.Fatalf("blank uri: %v", err)
	}
	if _, err := Connect(ctx, "mongodb://127.0.0.1:27017", WithConnectTimeout(0)); !errors.Is(err, ErrInvalidConnectOption) {
		t.Fatalf("zero timeout: %v", err)
	}
	if _, err := Connect(ctx, "mongodb://127.0.0.1:27017", WithConnectTimeout(-time.Second)); !errors.Is(err, ErrInvalidConnectOption) {
		t.Fatalf("negative timeout: %v", err)
	}
	if _, err := Connect(ctx, "mongodb://127.0.0.1:27017", WithMaxPoolSize(5), WithMinPoolSize(10)); !errors.Is(err, ErrInvalidConnectOption) {
		t.Fatalf("min > max pool size: %v", err)
	}
	if _, err := Connect(ctx, "mongodb://127.0.0.1:27017/?maxPoolSize=4", WithMinPoolSize(8)); !errors.Is(err, ErrInvalidConnectOption) {
		t.Fatalf("min > uri maxPoolSize: %v", err)
	}
	if _, err := Connect(ctx, "://invalid-uri", WithSkipPing(true)); err == nil {
		t.Fatal("invalid URI must fail")
	}

	// Valid client construction with all options and WithSkipPing(true).
	mon := NewMetricsMonitor()
	client, err := Connect(ctx, "mongodb://127.0.0.1:27017",
		nil,
		WithAppName("  "),
		WithAppName("billing-svc"),
		WithMaxPoolSize(0),
		WithMaxPoolSize(32),
		WithMinPoolSize(4),
		WithConnectTimeout(3*time.Second),
		WithServerAPI(nil),
		WithServerAPI(options.ServerAPI(options.ServerAPIVersion1).SetStrict(true)),
		WithMonitor(nil),
		WithMonitor(mon.CommandMonitor()),
		WithPoolMonitor(nil),
		WithPoolMonitor(mon.PoolMonitor()),
		WithSkipPing(true),
		withConnectPing(nil),
	)
	if err != nil || client == nil {
		t.Fatalf("Connect with SkipPing: client=%v err=%v", client, err)
	}
	if err := client.Disconnect(ctx); err != nil {
		t.Fatalf("disconnect: %v", err)
	}

	// buildClientOptions preserves URI-specified timeout and pool size when options omit them.
	uriOpts, err := buildClientOptions("mongodb://127.0.0.1:27017/?maxPoolSize=25&connectTimeoutMS=4000", connectConfig{
		connectTimeout: DefaultConnectTimeout,
		maxPoolSize:    DefaultMaxPoolSize,
	})
	if err != nil {
		t.Fatalf("buildClientOptions: %v", err)
	}
	if uriOpts.MaxPoolSize == nil || *uriOpts.MaxPoolSize != 25 {
		t.Fatalf("URI maxPoolSize must not be overwritten by default: %v", uriOpts.MaxPoolSize)
	}
	if uriOpts.ConnectTimeout == nil || *uriOpts.ConnectTimeout != 4*time.Second {
		t.Fatalf("URI connectTimeoutMS must not be overwritten by default: %v", uriOpts.ConnectTimeout)
	}
	if uriOpts.Monitor != nil || uriOpts.PoolMonitor != nil {
		t.Fatal("monitors must remain nil when unset")
	}

	// Connect with ping enabled: success path.
	pinged := false
	client, err = Connect(ctx, "mongodb://127.0.0.1:27017",
		WithMonitor(&event.CommandMonitor{}),
		withConnectPing(func(_ context.Context, p Pinger) error {
			if p == nil {
				t.Error("expected non-nil client pinger")
			}
			pinged = true
			return nil
		}),
	)
	if err != nil || client == nil || !pinged {
		t.Fatalf("Connect with ping success: client=%v pinged=%v err=%v", client, pinged, err)
	}
	if err := client.Disconnect(ctx); err != nil {
		t.Fatalf("disconnect: %v", err)
	}

	// Connect with ping enabled: failure path disconnects cleanly and propagates error.
	if c, err := Connect(ctx, "mongodb://127.0.0.1:27017", withConnectPing(func(context.Context, Pinger) error {
		return errBoom
	})); c != nil || !errors.Is(err, errBoom) {
		t.Fatalf("Connect with ping failure: client=%v err=%v", c, err)
	}
}
