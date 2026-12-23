package mongo

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/event"
	mdb "go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
)

const (
	// DefaultConnectTimeout is the default connection dial timeout applied by Connect
	// when neither the URI nor WithConnectTimeout sets one.
	DefaultConnectTimeout = 10 * time.Second
	// DefaultMaxPoolSize is the default maximum connection pool size applied by Connect
	// when neither the URI nor WithMaxPoolSize sets one.
	DefaultMaxPoolSize uint64 = 100

	disconnectCleanupTimeout = 5 * time.Second
)

var (
	// ErrEmptyURI is returned by Connect when uri is empty or whitespace.
	ErrEmptyURI = errors.New("mongo: connection URI is required")
	// ErrNilClient is returned by Ping when pinger is nil.
	ErrNilClient = errors.New("mongo: client is required")
	// ErrInvalidConnectOption is returned by Connect when a ConnectOption carries an
	// invalid setting (such as a non-positive timeout or MinPoolSize > MaxPoolSize).
	ErrInvalidConnectOption = errors.New("mongo: invalid connect option")
)

// Pinger is the minimal health-check interface satisfied by *mongo.Client.
type Pinger interface {
	Ping(ctx context.Context, rp *readpref.ReadPref) error
}

var _ Pinger = (*mdb.Client)(nil)

type connectConfig struct {
	appName            string
	maxPoolSize        uint64
	minPoolSize        uint64
	hasMaxPoolSize     bool
	hasMinPoolSize     bool
	connectTimeout     time.Duration
	hasConnectTimeout  bool
	timeout            time.Duration
	hasTimeout         bool
	nilSliceAsEmpty    bool
	hasNilSliceAsEmpty bool
	serverAPI          *options.ServerAPIOptions
	monitor            *event.CommandMonitor
	poolMonitor        *event.PoolMonitor
	skipPing           bool
	pingFn             func(context.Context, Pinger) error
	initErr            error
}

// ConnectOption configures MongoDB client creation in Connect.
type ConnectOption func(*connectConfig)

// WithAppName sets the application name reported to MongoDB in server logs and profiler entries.
func WithAppName(name string) ConnectOption {
	return func(c *connectConfig) {
		if trimmed := strings.TrimSpace(name); trimmed != "" {
			c.appName = trimmed
		}
	}
}

// WithMaxPoolSize sets the maximum number of connections allowed in each server pool.
// Zero retains DefaultMaxPoolSize (or any URI maxPoolSize value).
func WithMaxPoolSize(size uint64) ConnectOption {
	return func(c *connectConfig) {
		if size > 0 {
			c.maxPoolSize = size
			c.hasMaxPoolSize = true
		}
	}
}

// WithMinPoolSize sets the minimum number of connections maintained in each server pool.
func WithMinPoolSize(size uint64) ConnectOption {
	return func(c *connectConfig) {
		c.minPoolSize = size
		c.hasMinPoolSize = true
	}
}

// WithConnectTimeout sets the timeout for establishing a network connection to MongoDB.
// A non-positive duration causes Connect to return ErrInvalidConnectOption.
func WithConnectTimeout(d time.Duration) ConnectOption {
	return func(c *connectConfig) {
		if d <= 0 {
			c.initErr = fmt.Errorf("%w: connect timeout must be positive", ErrInvalidConnectOption)
			return
		}
		c.connectTimeout = d
		c.hasConnectTimeout = true
	}
}

// WithTimeout sets the client-level operation timeout applied to commands executed
// through the MongoDB client (options.ClientOptions.SetTimeout). A non-positive
// duration causes Connect to return ErrInvalidConnectOption.
func WithTimeout(d time.Duration) ConnectOption {
	return func(c *connectConfig) {
		if d <= 0 {
			c.initErr = fmt.Errorf("%w: timeout must be positive", ErrInvalidConnectOption)
			return
		}
		c.timeout = d
		c.hasTimeout = true
	}
}

// WithNilSliceAsEmpty configures the MongoDB driver BSONOptions.NilSliceAsEmpty flag
// so nil Go slices marshal as empty BSON arrays ([]) instead of BSON null when enabled.
func WithNilSliceAsEmpty(enabled bool) ConnectOption {
	return func(c *connectConfig) {
		c.nilSliceAsEmpty = enabled
		c.hasNilSliceAsEmpty = true
	}
}

// WithServerAPI configures the MongoDB Stable API options (for example options.ServerAPI(options.ServerAPIVersion1)).
func WithServerAPI(api *options.ServerAPIOptions) ConnectOption {
	return func(c *connectConfig) {
		if api != nil {
			c.serverAPI = api
		}
	}
}

// WithMonitor attaches an event.CommandMonitor to the MongoDB client.
func WithMonitor(m *event.CommandMonitor) ConnectOption {
	return func(c *connectConfig) {
		if m != nil {
			c.monitor = m
		}
	}
}

// WithPoolMonitor attaches an event.PoolMonitor to the MongoDB client.
func WithPoolMonitor(m *event.PoolMonitor) ConnectOption {
	return func(c *connectConfig) {
		if m != nil {
			c.poolMonitor = m
		}
	}
}

// WithSkipPing controls whether Connect skips the initial primary Ping check after
// constructing the client (useful in unit tests or lazy-connect startup paths).
func WithSkipPing(skip bool) ConnectOption {
	return func(c *connectConfig) {
		c.skipPing = skip
	}
}

func withConnectPing(fn func(context.Context, Pinger) error) ConnectOption {
	return func(c *connectConfig) {
		if fn != nil {
			c.pingFn = fn
		}
	}
}

func isURIAuthTerminator(b byte) bool {
	switch b {
	case '/', '?', '#', ' ', '\t', '\r', '\n', '"', '\'', ')', ']':
		return true
	default:
		return false
	}
}

func redactURIUserinfo(msg string) string {
	var b strings.Builder
	i := 0
	for i < len(msg) {
		rel := strings.Index(msg[i:], "://")
		if rel < 0 {
			b.WriteString(msg[i:])
			break
		}
		schemeEnd := i + rel + 3
		b.WriteString(msg[i:schemeEnd])
		authEnd := schemeEnd
		for authEnd < len(msg) && !isURIAuthTerminator(msg[authEnd]) {
			authEnd++
		}
		auth := msg[schemeEnd:authEnd]
		if at := strings.LastIndexByte(auth, '@'); at >= 0 {
			b.WriteString("<redacted>")
			b.WriteString(auth[at:])
		} else {
			b.WriteString(auth)
		}
		i = authEnd
	}
	return b.String()
}

func extractURISecrets(uri string) []string {
	idx := strings.Index(uri, "://")
	if idx < 0 {
		return nil
	}
	rest := uri[idx+3:]
	if sep := strings.IndexAny(rest, "/?#"); sep >= 0 {
		rest = rest[:sep]
	}
	at := strings.LastIndexByte(rest, '@')
	if at <= 0 {
		return nil
	}
	userinfo := rest[:at]
	secrets := []string{userinfo}
	if colon := strings.IndexByte(userinfo, ':'); colon >= 0 {
		rawPass := userinfo[colon+1:]
		if rawPass != "" {
			secrets = append(secrets, rawPass)
			if decoded, err := url.PathUnescape(rawPass); err == nil && decoded != "" && decoded != rawPass {
				secrets = append(secrets, decoded)
			}
		}
	}
	return secrets
}

func redactErrorForURI(err error, uri string) error {
	orig := err.Error()
	sanitized := redactURIUserinfo(orig)
	for _, secret := range extractURISecrets(uri) {
		sanitized = strings.ReplaceAll(sanitized, secret, "<redacted>")
	}
	if sanitized == orig {
		return err
	}
	return errors.New(sanitized)
}

func applyPoolOptions(clientOpts *options.ClientOptions, cfg connectConfig) error {
	if cfg.hasMaxPoolSize || clientOpts.MaxPoolSize == nil {
		clientOpts.SetMaxPoolSize(cfg.maxPoolSize)
	}
	if cfg.hasMinPoolSize {
		clientOpts.SetMinPoolSize(cfg.minPoolSize)
	}
	if clientOpts.MinPoolSize != nil && clientOpts.MaxPoolSize != nil &&
		*clientOpts.MaxPoolSize > 0 && *clientOpts.MinPoolSize > *clientOpts.MaxPoolSize {
		return fmt.Errorf("%w: min pool size (%d) exceeds max pool size (%d)", ErrInvalidConnectOption, *clientOpts.MinPoolSize, *clientOpts.MaxPoolSize)
	}
	return nil
}

func buildClientOptions(uri string, cfg connectConfig) (*options.ClientOptions, error) {
	clientOpts := options.Client().ApplyURI(uri)
	if cfg.hasConnectTimeout || clientOpts.ConnectTimeout == nil {
		clientOpts.SetConnectTimeout(cfg.connectTimeout)
	}
	if cfg.hasTimeout {
		clientOpts.SetTimeout(cfg.timeout)
	}
	if cfg.hasNilSliceAsEmpty {
		clientOpts.SetBSONOptions(&options.BSONOptions{NilSliceAsEmpty: cfg.nilSliceAsEmpty})
	}
	if cfg.appName != "" {
		clientOpts.SetAppName(cfg.appName)
	}
	if err := applyPoolOptions(clientOpts, cfg); err != nil {
		return nil, err
	}
	if cfg.serverAPI != nil {
		clientOpts.SetServerAPIOptions(cfg.serverAPI)
	}
	if cfg.monitor != nil {
		clientOpts.SetMonitor(cfg.monitor)
	}
	if cfg.poolMonitor != nil {
		clientOpts.SetPoolMonitor(cfg.poolMonitor)
	}
	return clientOpts, nil
}

// Connect constructs a configured MongoDB v2 client for uri and, unless WithSkipPing(true)
// is set, verifies primary reachability via Ping (bounded by ConnectTimeout when ctx has no
// deadline). If the initial Ping fails, Connect disconnects the client cleanly under a
// bounded cleanup timeout before returning the credential-redacted error.
func Connect(ctx context.Context, uri string, opts ...ConnectOption) (*mdb.Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	trimmedURI := strings.TrimSpace(uri)
	if trimmedURI == "" {
		return nil, ErrEmptyURI
	}
	cfg := connectConfig{
		connectTimeout: DefaultConnectTimeout,
		maxPoolSize:    DefaultMaxPoolSize,
		pingFn:         Ping,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.initErr != nil {
		return nil, cfg.initErr
	}
	clientOpts, err := buildClientOptions(trimmedURI, cfg)
	if err != nil {
		return nil, err
	}
	client, err := mdb.Connect(clientOpts)
	if err != nil {
		return nil, fmt.Errorf("mongo: connect failed: %w", redactErrorForURI(err, trimmedURI))
	}
	if !cfg.skipPing {
		pingCtx := ctx
		if _, hasDeadline := ctx.Deadline(); !hasDeadline && clientOpts.ConnectTimeout != nil && *clientOpts.ConnectTimeout > 0 {
			var pingCancel context.CancelFunc
			pingCtx, pingCancel = context.WithTimeout(ctx, *clientOpts.ConnectTimeout)
			defer pingCancel()
		}
		if err := cfg.pingFn(pingCtx, client); err != nil {
			disconnectCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), disconnectCleanupTimeout)
			defer cancel()
			_ = client.Disconnect(disconnectCtx)
			return nil, redactErrorForURI(err, trimmedURI)
		}
	}
	return client, nil
}

// Ping verifies that the MongoDB deployment reachable through pinger responds to a
// primary read-preference ping command within ctx.
func Ping(ctx context.Context, pinger Pinger) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if pinger == nil {
		return ErrNilClient
	}
	if err := pinger.Ping(ctx, readpref.Primary()); err != nil {
		return fmt.Errorf("mongo: ping failed: %w", redactErrorForURI(err, ""))
	}
	return nil
}
