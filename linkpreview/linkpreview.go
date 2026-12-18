package linkpreview

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/abeta-dev/go-libs/urlguard"
)

const (
	// DefaultTimeout is the default HTTP request and dial timeout.
	DefaultTimeout = 5 * time.Second
	// DefaultMaxBodyBytes is the default maximum HTML response bytes read (256 KiB).
	DefaultMaxBodyBytes int64 = 256 * 1024
	// DefaultMaxTitleLength is the default maximum rune length for Preview.Title and SiteName.
	DefaultMaxTitleLength = 200
	// DefaultMaxDescriptionLength is the default maximum rune length for Preview.Description.
	DefaultMaxDescriptionLength = 500
	// DefaultMaxRedirects is the default maximum number of HTTP redirects followed.
	DefaultMaxRedirects = 5
	// DefaultUserAgent is the default User-Agent header sent by HTTPFetcher.
	DefaultUserAgent = "abeta-linkpreview/1.0 (+https://github.com/abeta-dev/go-app-kit)"
)

var (
	// ErrUnsafeURL is returned when the target or redirect URL fails SSRF or scheme validation.
	ErrUnsafeURL = errors.New("linkpreview: unsafe or disallowed url")
	// ErrUnsupportedContentType is returned when the response Content-Type is not in the allowlist.
	ErrUnsupportedContentType = errors.New("linkpreview: unsupported content type")
	// ErrHTTPStatus is returned when the remote server responds with a non-2xx HTTP status code.
	ErrHTTPStatus = errors.New("linkpreview: unexpected http status")
	// ErrInvalidConfig is returned when fetcher options are invalid.
	ErrInvalidConfig = errors.New("linkpreview: invalid configuration")
)

var defaultContentTypes = []string{"text/html", "application/xhtml+xml"}

// Fetcher retrieves sanitized OpenGraph and HTML preview metadata for a URL.
type Fetcher interface {
	Fetch(ctx context.Context, rawURL string) (Preview, error)
}

// Preview holds sanitized link preview metadata extracted from an HTML document.
type Preview struct {
	URL          string `json:"url"`
	CanonicalURL string `json:"canonical_url,omitempty"`
	Title        string `json:"title,omitempty"`
	Description  string `json:"description,omitempty"`
	ImageURL     string `json:"image_url,omitempty"`
	SiteName     string `json:"site_name,omitempty"`
	FaviconURL   string `json:"favicon_url,omitempty"`
	ContentType  string `json:"content_type,omitempty"`
}

// Option configures an HTTPFetcher.
type Option func(*fetcherConfig)

type fetcherConfig struct {
	httpClient          *http.Client
	urlGuardOpts        []urlguard.Option
	timeout             time.Duration
	timeoutSet          bool
	maxBodyBytes        int64
	maxTitleLen         int
	maxDescLen          int
	userAgent           string
	allowedContentTypes []string
	maxRedirects        int
}

func defaultFetcherConfig() fetcherConfig {
	return fetcherConfig{
		timeout:             DefaultTimeout,
		maxBodyBytes:        DefaultMaxBodyBytes,
		maxTitleLen:         DefaultMaxTitleLength,
		maxDescLen:          DefaultMaxDescriptionLength,
		userAgent:           DefaultUserAgent,
		allowedContentTypes: defaultContentTypes,
		maxRedirects:        DefaultMaxRedirects,
	}
}

// WithHTTPClient injects a custom *http.Client (shallow-cloned so CheckRedirect
// continues enforcing SSRF and redirect-limit invariants). Its Transport must be
// nil or *http.Transport (other RoundTripper implementations fail closed with
// ErrInvalidConfig); *http.Transport is cloned and hardened with Proxy/Dial/
// DialTLS/DialTLSContext cleared, DialContext pinned to urlguard.SafeDialContext,
// DisableCompression enabled, and TLS/response header timeouts bounded.
func WithHTTPClient(client *http.Client) Option {
	return func(c *fetcherConfig) {
		c.httpClient = client
	}
}

// WithURLGuardOptions appends additional go-libs/urlguard options (for example,
// urlguard.WithAllowedSchemes("https") or urlguard.WithAllowPrivateIPs() in local tests).
func WithURLGuardOptions(opts ...urlguard.Option) Option {
	return func(c *fetcherConfig) {
		c.urlGuardOpts = append(c.urlGuardOpts, opts...)
	}
}

// WithTimeout sets the request, dial, TLS handshake, and response header timeout.
// When combined with WithHTTPClient, an explicit WithTimeout overrides the client's
// existing Timeout as well as transport TLS/response-header timeouts.
func WithTimeout(d time.Duration) Option {
	return func(c *fetcherConfig) {
		c.timeout = d
		c.timeoutSet = true
	}
}

// WithMaxBodyBytes caps the maximum number of response body bytes read per Fetch.
func WithMaxBodyBytes(n int64) Option {
	return func(c *fetcherConfig) {
		c.maxBodyBytes = n
	}
}

// WithMaxTitleLength caps the rune length of Preview.Title and Preview.SiteName.
func WithMaxTitleLength(n int) Option {
	return func(c *fetcherConfig) {
		c.maxTitleLen = n
	}
}

// WithMaxDescriptionLength caps the rune length of Preview.Description.
func WithMaxDescriptionLength(n int) Option {
	return func(c *fetcherConfig) {
		c.maxDescLen = n
	}
}

// WithUserAgent sets the outbound HTTP User-Agent header.
func WithUserAgent(ua string) Option {
	return func(c *fetcherConfig) {
		c.userAgent = ua
	}
}

// WithAllowedContentTypes replaces the allowed response MIME media types
// (defaults to text/html and application/xhtml+xml).
func WithAllowedContentTypes(types ...string) Option {
	return func(c *fetcherConfig) {
		c.allowedContentTypes = types
	}
}

// WithMaxRedirects sets the maximum number of redirects followed (0 disables redirects).
func WithMaxRedirects(n int) Option {
	return func(c *fetcherConfig) {
		c.maxRedirects = n
	}
}

// HTTPFetcher implements Fetcher using go-libs/urlguard SSRF guards and a
// pure-stdlib bounded HTML metadata parser.
type HTTPFetcher struct {
	client          *http.Client
	method          string
	guardOpts       []urlguard.Option
	redirectCheck   func(req *http.Request, via []*http.Request) error
	allowPrivateIPs bool
	maxBodyBytes    int64
	maxTitleLen     int
	maxDescLen      int
	userAgent       string
	allowedTypes    map[string]struct{}
	maxRedirects    int
}

// NewFetcher validates options and constructs an SSRF-hardened HTTPFetcher.
func NewFetcher(opts ...Option) (*HTTPFetcher, error) {
	cfg := defaultFetcherConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	allowedTypes, err := validateFetcherConfig(cfg)
	if err != nil {
		return nil, err
	}

	guardOpts := make([]urlguard.Option, 0, 1+len(cfg.urlGuardOpts))
	guardOpts = append(guardOpts, urlguard.WithAllowedSchemes("http", "https"))
	guardOpts = append(guardOpts, cfg.urlGuardOpts...)

	probeOpts := make([]urlguard.Option, 0, len(guardOpts)+2)
	probeOpts = append(probeOpts, guardOpts...)
	probeOpts = append(probeOpts, urlguard.WithAllowedSchemes("https"), urlguard.WithMaxLength(urlguard.DefaultMaxLength))
	_, probeErr := urlguard.Validate("https://127.0.0.1/", probeOpts...)
	allowPrivateIPs := probeErr == nil

	guardMaxRedirects := math.MaxInt
	if cfg.maxRedirects < math.MaxInt {
		guardMaxRedirects = cfg.maxRedirects + 1
	}
	redirectOpts := make([]urlguard.Option, 0, len(guardOpts)+1)
	redirectOpts = append(redirectOpts, guardOpts...)
	redirectOpts = append(redirectOpts, urlguard.WithMaxRedirects(guardMaxRedirects))

	f := &HTTPFetcher{
		method:          http.MethodGet,
		guardOpts:       guardOpts,
		redirectCheck:   urlguard.SafeCheckRedirect(redirectOpts...),
		allowPrivateIPs: allowPrivateIPs,
		maxBodyBytes:    cfg.maxBodyBytes,
		maxTitleLen:     cfg.maxTitleLen,
		maxDescLen:      cfg.maxDescLen,
		userAgent:       strings.TrimSpace(cfg.userAgent),
		allowedTypes:    allowedTypes,
		maxRedirects:    cfg.maxRedirects,
	}
	client, err := f.buildHTTPClient(cfg)
	if err != nil {
		return nil, err
	}
	f.client = client
	return f, nil
}

func validateFetcherConfig(cfg fetcherConfig) (map[string]struct{}, error) {
	if err := validateNumericConfig(cfg); err != nil {
		return nil, err
	}
	ua := strings.TrimSpace(cfg.userAgent)
	if ua == "" || strings.ContainsAny(ua, "\r\n") {
		return nil, fmt.Errorf("%w: user agent must be non-empty without CR/LF", ErrInvalidConfig)
	}
	if len(cfg.allowedContentTypes) == 0 {
		return nil, fmt.Errorf("%w: at least one allowed content type is required", ErrInvalidConfig)
	}

	allowed := make(map[string]struct{}, len(cfg.allowedContentTypes))
	for _, raw := range cfg.allowedContentTypes {
		mediaType, _, err := mime.ParseMediaType(strings.TrimSpace(raw))
		if err != nil || mediaType == "" {
			return nil, fmt.Errorf("%w: invalid content type %q", ErrInvalidConfig, raw)
		}
		allowed[strings.ToLower(mediaType)] = struct{}{}
	}
	return allowed, nil
}

func validateNumericConfig(cfg fetcherConfig) error {
	switch {
	case cfg.timeout <= 0:
		return fmt.Errorf("%w: timeout must be positive", ErrInvalidConfig)
	case cfg.maxBodyBytes <= 0:
		return fmt.Errorf("%w: max body bytes must be positive", ErrInvalidConfig)
	case cfg.maxTitleLen <= 0:
		return fmt.Errorf("%w: max title length must be positive", ErrInvalidConfig)
	case cfg.maxDescLen <= 0:
		return fmt.Errorf("%w: max description length must be positive", ErrInvalidConfig)
	case cfg.maxRedirects < 0:
		return fmt.Errorf("%w: max redirects must be non-negative", ErrInvalidConfig)
	default:
		return nil
	}
}

func (f *HTTPFetcher) buildHTTPClient(cfg fetcherConfig) (*http.Client, error) {
	clientTimeout := cfg.timeout
	if cfg.httpClient != nil && !cfg.timeoutSet && cfg.httpClient.Timeout > 0 {
		clientTimeout = cfg.httpClient.Timeout
	}

	safeDial := urlguard.SafeDialContext(&net.Dialer{Timeout: clientTimeout}, f.guardOpts...)
	newDefaultTransport := func() *http.Transport {
		return &http.Transport{
			Proxy:                 nil,
			DialContext:           safeDial,
			DisableCompression:    true,
			TLSHandshakeTimeout:   clientTimeout,
			ResponseHeaderTimeout: clientTimeout,
			MaxIdleConns:          32,
			MaxIdleConnsPerHost:   4,
			IdleConnTimeout:       30 * time.Second,
		}
	}

	if cfg.httpClient != nil {
		cloned := *cfg.httpClient
		cloned.Timeout = clientTimeout
		switch tr := cloned.Transport.(type) {
		case nil:
			cloned.Transport = newDefaultTransport()
		case *http.Transport:
			tr2 := tr.Clone()
			tr2.Proxy = nil
			tr2.DialContext = safeDial
			tr2.Dial = nil //nolint:staticcheck // SA1019: explicitly clear deprecated Dial to prevent SSRF bypass
			tr2.DialTLSContext = nil
			tr2.DialTLS = nil //nolint:staticcheck // SA1019: explicitly clear deprecated DialTLS to prevent TLS SSRF bypass
			tr2.DisableCompression = true
			tr2.TLSHandshakeTimeout = enforceTransportTimeout(tr2.TLSHandshakeTimeout, clientTimeout, cfg.timeoutSet)
			tr2.ResponseHeaderTimeout = enforceTransportTimeout(tr2.ResponseHeaderTimeout, clientTimeout, cfg.timeoutSet)
			cloned.Transport = tr2
		default:
			return nil, fmt.Errorf("%w: custom http.Client transport %T must be nil or *http.Transport", ErrInvalidConfig, tr)
		}
		cloned.CheckRedirect = f.checkRedirect
		return &cloned, nil
	}

	return &http.Client{
		Timeout:       clientTimeout,
		Transport:     newDefaultTransport(),
		CheckRedirect: f.checkRedirect,
	}, nil
}

func enforceTransportTimeout(current, limit time.Duration, force bool) time.Duration {
	if force || current <= 0 || current > limit {
		return limit
	}
	return current
}

func openBoundedBody(body io.Reader, contentEncoding string, maxBytes int64) (io.Reader, func(), error) {
	wire := io.LimitReader(body, maxBytes)
	enc := strings.ToLower(strings.TrimSpace(contentEncoding))
	switch enc {
	case "", "identity":
		return wire, func() {}, nil
	case "gzip":
		gz, err := gzip.NewReader(wire)
		if err != nil {
			return nil, nil, err
		}
		gz.Multistream(false)
		return gz, func() { _ = gz.Close() }, nil
	default:
		return nil, nil, fmt.Errorf("linkpreview: unsupported content encoding %q", enc)
	}
}

// Fetch retrieves, validates, and parses link preview metadata for rawURL.
func (f *HTTPFetcher) Fetch(ctx context.Context, rawURL string) (Preview, error) {
	if err := ctx.Err(); err != nil {
		return Preview{}, err
	}

	targetURL, err := f.validateTargetURL(rawURL)
	if err != nil {
		return Preview{}, err
	}

	req, err := http.NewRequestWithContext(ctx, f.method, targetURL.String(), http.NoBody)
	if err != nil {
		return Preview{}, fmt.Errorf("linkpreview: create request: %w", err)
	}
	req.Header.Set("User-Agent", f.userAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1")
	req.Header.Set("Accept-Encoding", "gzip")

	resp, err := f.client.Do(req) //nolint:gosec // target URL and dialer are strictly SSRF-guarded via urlguard
	if err != nil {
		return Preview{}, classifyFetchErr(ctx, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return Preview{}, fmt.Errorf("%w: status %d", ErrHTTPStatus, resp.StatusCode)
	}

	mediaType, err := f.validateContentType(resp.Header.Get("Content-Type"))
	if err != nil {
		return Preview{}, err
	}

	bodyReader, closeBody, err := openBoundedBody(resp.Body, resp.Header.Get("Content-Encoding"), f.maxBodyBytes)
	if err != nil {
		return Preview{}, classifyFetchErr(ctx, err)
	}
	defer closeBody()

	body, err := readHeadBounded(bodyReader, f.maxBodyBytes)
	if err != nil {
		return Preview{}, classifyFetchErr(ctx, err)
	}

	finalURL := targetURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL
	}
	return f.buildPreview(finalURL, mediaType, extractHTMLMetadata(body)), nil
}

func (f *HTTPFetcher) validateTargetURL(rawURL string) (*url.URL, error) {
	parsed, err := urlguard.Validate(rawURL, f.guardOpts...)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnsafeURL, err)
	}
	if err := f.validateParsedURL(parsed); err != nil {
		return nil, err
	}
	return parsed, nil
}

func (f *HTTPFetcher) validateParsedURL(parsed *url.URL) error {
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("%w: unsupported scheme %q", ErrUnsafeURL, parsed.Scheme)
	}
	if !f.allowPrivateIPs {
		host := strings.TrimSuffix(parsed.Hostname(), ".")
		if _, ipErr := netip.ParseAddr(host); ipErr != nil && !strings.Contains(host, ".") {
			return fmt.Errorf("%w: single-label hostname %q is not allowed", ErrUnsafeURL, host)
		}
	}
	return nil
}

func (f *HTTPFetcher) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > f.maxRedirects {
		return fmt.Errorf("%w: %w", ErrUnsafeURL, urlguard.ErrTooManyRedirects)
	}
	if err := f.redirectCheck(req, via); err != nil {
		return fmt.Errorf("%w: %w", ErrUnsafeURL, err)
	}
	if err := f.validateParsedURL(req.URL); err != nil {
		return err
	}
	req.Header.Del("Authorization")
	req.Header.Del("Cookie")
	req.Header.Del("Proxy-Authorization")
	return nil
}

func (f *HTTPFetcher) validateContentType(headerVal string) (string, error) {
	mediaType, _, err := mime.ParseMediaType(strings.TrimSpace(headerVal))
	if err != nil || mediaType == "" {
		return "", fmt.Errorf("%w: %q", ErrUnsupportedContentType, headerVal)
	}
	normalized := strings.ToLower(mediaType)
	if _, ok := f.allowedTypes[normalized]; !ok {
		return "", fmt.Errorf("%w: %q", ErrUnsupportedContentType, normalized)
	}
	return normalized, nil
}

func (f *HTTPFetcher) buildPreview(base *url.URL, contentType string, meta rawMetadata) Preview {
	title := normalizeText(firstNonEmpty(meta.ogTitle, meta.twitterTitle, meta.htmlTitle), f.maxTitleLen)
	desc := normalizeText(firstNonEmpty(meta.ogDesc, meta.twitterDesc, meta.metaDesc), f.maxDescLen)
	siteName := normalizeText(firstNonEmpty(meta.ogSiteName, meta.appName), f.maxTitleLen)

	canonical := f.firstSafeURL(base, meta.canonicalLink, meta.ogURL)
	imageCandidates := make([]string, 0, len(meta.ogImages)+len(meta.twitterImages))
	imageCandidates = append(imageCandidates, meta.ogImages...)
	imageCandidates = append(imageCandidates, meta.twitterImages...)
	imageURL := f.firstSafeURL(base, imageCandidates...)

	iconCandidates := make([]string, 0, len(meta.icons)+len(meta.appleIcons))
	iconCandidates = append(iconCandidates, meta.icons...)
	iconCandidates = append(iconCandidates, meta.appleIcons...)
	faviconURL := f.firstSafeURL(base, iconCandidates...)

	return Preview{
		URL:          base.String(),
		CanonicalURL: canonical,
		Title:        title,
		Description:  desc,
		ImageURL:     imageURL,
		SiteName:     siteName,
		FaviconURL:   faviconURL,
		ContentType:  contentType,
	}
}

func (f *HTTPFetcher) firstSafeURL(base *url.URL, candidates ...string) string {
	for _, raw := range candidates {
		trimmed := strings.TrimSpace(html.UnescapeString(raw))
		if trimmed == "" {
			continue
		}
		ref, err := url.Parse(trimmed)
		if err != nil {
			continue
		}
		resolved := base.ResolveReference(ref)
		validated, err := f.validateTargetURL(resolved.String())
		if err != nil {
			continue
		}
		return validated.String()
	}
	return ""
}

func classifyFetchErr(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if errors.Is(err, ErrUnsafeURL) {
		return err
	}
	if isURLGuardErr(err) {
		return fmt.Errorf("%w: %w", ErrUnsafeURL, err)
	}
	return fmt.Errorf("linkpreview: fetch failed: %w", err)
}

func isURLGuardErr(err error) bool {
	return errors.Is(err, urlguard.ErrBlockedIP) ||
		errors.Is(err, urlguard.ErrHostNotAllowed) ||
		errors.Is(err, urlguard.ErrSchemeNotAllowed) ||
		errors.Is(err, urlguard.ErrTooManyRedirects) ||
		errors.Is(err, urlguard.ErrInvalidURL) ||
		errors.Is(err, urlguard.ErrUserInfoNotAllowed) ||
		errors.Is(err, urlguard.ErrURLTooLong) ||
		errors.Is(err, urlguard.ErrEmptyURL)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

var _ Fetcher = (*HTTPFetcher)(nil)
