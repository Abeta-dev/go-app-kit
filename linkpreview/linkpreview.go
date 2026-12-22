package linkpreview

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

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
	// ErrEmptyURL is returned (wrapped with ErrUnsafeURL) when the target or redirect URL is empty.
	ErrEmptyURL = errors.New("linkpreview: empty url")
	// ErrURLTooLong is returned (wrapped with ErrUnsafeURL) when a URL exceeds the configured maximum length.
	ErrURLTooLong = errors.New("linkpreview: url exceeds maximum length")
	// ErrInvalidURL is returned (wrapped with ErrUnsafeURL) when URL syntax, port, or host is malformed.
	ErrInvalidURL = errors.New("linkpreview: invalid url")
	// ErrSchemeNotAllowed is returned (wrapped with ErrUnsafeURL) when the URL scheme is disallowed.
	ErrSchemeNotAllowed = errors.New("linkpreview: url scheme not allowed")
	// ErrUserInfoNotAllowed is returned (wrapped with ErrUnsafeURL) when the URL embeds userinfo credentials.
	ErrUserInfoNotAllowed = errors.New("linkpreview: url userinfo not allowed")
	// ErrHostNotAllowed is returned (wrapped with ErrUnsafeURL) when the hostname is reserved, single-label, or disallowed.
	ErrHostNotAllowed = errors.New("linkpreview: host is not allowed")
	// ErrBlockedIP is returned (wrapped with ErrUnsafeURL) when the literal or resolved IP address is blocked.
	ErrBlockedIP = errors.New("linkpreview: target ip address is blocked")
	// ErrResolutionFailed is returned (wrapped with ErrUnsafeURL) when DNS resolution fails or yields no addresses.
	// Callers that distinguish transient DNS outages from policy rejections should check errors.Is(err, ErrResolutionFailed) before ErrUnsafeURL.
	ErrResolutionFailed = errors.New("linkpreview: dns resolution failed")
	// ErrTooManyRedirects is returned (wrapped with ErrUnsafeURL) when redirects exceed WithMaxRedirects.
	ErrTooManyRedirects = errors.New("linkpreview: too many redirects")
	// ErrUnsupportedContentType is returned when the response Content-Type is not in the allowlist.
	ErrUnsupportedContentType = errors.New("linkpreview: unsupported content type")
	// ErrUnsupportedContentEncoding is returned when the response Content-Encoding is unsupported.
	ErrUnsupportedContentEncoding = errors.New("linkpreview: unsupported content encoding")
	// ErrHTTPStatus is returned when the remote server responds with a non-2xx HTTP status code.
	ErrHTTPStatus = errors.New("linkpreview: unexpected http status")
	// ErrInvalidConfig is returned when fetcher options are invalid.
	ErrInvalidConfig = errors.New("linkpreview: invalid configuration")
)

type unsafeURLError struct {
	sentinel error
	cause    error
}

// Error intentionally formats only the package sentinels and omits raw underlying
// causes (such as internal cluster DNS resolver IPs or raw redirect target URLs).
// Callers needing server-side diagnostics can still inspect the cause via errors.Is/errors.As.
func (e *unsafeURLError) Error() string {
	return fmt.Sprintf("%s: %s", ErrUnsafeURL, e.sentinel)
}

func (e *unsafeURLError) Unwrap() []error {
	return []error{ErrUnsafeURL, e.sentinel, e.cause}
}

var urlGuardErrMap = []struct {
	src    error
	target error
}{
	{urlguard.ErrBlockedIP, ErrBlockedIP},
	{urlguard.ErrHostNotAllowed, ErrHostNotAllowed},
	{urlguard.ErrSchemeNotAllowed, ErrSchemeNotAllowed},
	{urlguard.ErrTooManyRedirects, ErrTooManyRedirects},
	{urlguard.ErrResolutionFailed, ErrResolutionFailed},
	{urlguard.ErrInvalidURL, ErrInvalidURL},
	{urlguard.ErrUserInfoNotAllowed, ErrUserInfoNotAllowed},
	{urlguard.ErrURLTooLong, ErrURLTooLong},
	{urlguard.ErrEmptyURL, ErrEmptyURL},
}

func mapURLGuardErr(err error) error {
	for _, entry := range urlGuardErrMap {
		if errors.Is(err, entry.src) {
			return &unsafeURLError{sentinel: entry.target, cause: err}
		}
	}
	return nil
}

func wrapUnsafeURLError(err error) error {
	if mapped := mapURLGuardErr(err); mapped != nil {
		return mapped
	}
	return fmt.Errorf("%w: %w", ErrUnsafeURL, err)
}

var (
	defaultContentTypes      = []string{"text/html", "application/xhtml+xml"}
	defaultSanitizeGuardOpts = []urlguard.Option{urlguard.WithAllowedSchemes("http", "https")}
)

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
	dialFunc            func(ctx context.Context, network, addr string) (net.Conn, error)
	urlGuardOpts        []urlguard.Option
	skipHosts           []string
	hostPolicy          func(host string) (skip bool, fallback Preview)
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

// WithDialFunc injects a custom low-level network dialer wrapped with
// urlguard.SafeDialFunc so host validation, DNS resolution, and SSRF IP
// blocking still run before dialing. This enables deterministic offline
// SSRF-plus-HTTP testing without disabling private-IP checks. Passing nil
// restores the default net.Dialer.
func WithDialFunc(fn func(ctx context.Context, network, addr string) (net.Conn, error)) Option {
	return func(c *fetcherConfig) {
		c.dialFunc = fn
	}
}

// WithSkipHosts appends hostnames or domain suffixes that Fetch skips without
// issuing an outbound HTTP request, returning a domain-only fallback
// Preview{URL: canonicalURL, SiteName: host} after validating the target URL.
// Matching is case-insensitive on exact host or dot-delimited subdomain suffix
// (for example, "example.com" matches "example.com" and "www.example.com", but
// never "notexample.com"). Blank entries are ignored; malformed host patterns
// fail closed with ErrInvalidConfig.
func WithSkipHosts(hosts ...string) Option {
	return func(c *fetcherConfig) {
		c.skipHosts = append(c.skipHosts, hosts...)
	}
}

// WithHostPolicy installs a per-host skip policy evaluated after URL validation
// and before any outbound network request. When fn returns skip=true, Fetch
// returns the sanitized fallback Preview (defaulting empty URL to the validated
// target URL and empty SiteName to the canonical host) without dialing.
func WithHostPolicy(fn func(host string) (skip bool, fallback Preview)) Option {
	return func(c *fetcherConfig) {
		c.hostPolicy = fn
	}
}

// SanitizePreview sanitizes a persisted or client-supplied Preview by trimming
// and collapsing whitespace, stripping control and Unicode BiDi override/isolate
// runes, clamping Title/SiteName to DefaultMaxTitleLength and Description to
// DefaultMaxDescriptionLength, normalizing ContentType, and validating URL,
// CanonicalURL, ImageURL, and FaviconURL as safe http/https URLs (clearing
// unsafe javascript:/data:/file: schemes and blocked private/internal hosts).
func SanitizePreview(p Preview) Preview {
	return sanitizePreviewWith(p, DefaultMaxTitleLength, DefaultMaxDescriptionLength, sanitizeDefaultURL)
}

func sanitizePreviewWith(p Preview, maxTitleLen, maxDescLen int, cleanURL func(string) string) Preview {
	return Preview{
		URL:          cleanURL(p.URL),
		CanonicalURL: cleanURL(p.CanonicalURL),
		Title:        sanitizeText(p.Title, maxTitleLen),
		Description:  sanitizeText(p.Description, maxDescLen),
		ImageURL:     cleanURL(p.ImageURL),
		SiteName:     sanitizeText(p.SiteName, maxTitleLen),
		FaviconURL:   cleanURL(p.FaviconURL),
		ContentType:  sanitizeContentType(p.ContentType),
	}
}

func sanitizeDefaultURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || containsUnsafeTextRune(trimmed) {
		return ""
	}
	return urlguard.Clean(trimmed, defaultSanitizeGuardOpts...)
}

func sanitizeContentType(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || containsUnsafeTextRune(trimmed) {
		return ""
	}
	mediaType, _, err := mime.ParseMediaType(trimmed)
	if err != nil || mediaType == "" {
		return ""
	}
	return strings.ToLower(mediaType)
}

// HTTPFetcher implements Fetcher using go-libs/urlguard SSRF guards and a
// pure-stdlib bounded HTML metadata parser.
type HTTPFetcher struct {
	client        *http.Client
	method        string
	guardOpts     []urlguard.Option
	redirectCheck func(req *http.Request, via []*http.Request) error
	skipHosts     []string
	hostPolicy    func(host string) (skip bool, fallback Preview)
	maxBodyBytes  int64
	maxTitleLen   int
	maxDescLen    int
	userAgent     string
	allowedTypes  map[string]struct{}
}

// NewFetcher validates options and constructs an SSRF-hardened HTTPFetcher.
func NewFetcher(opts ...Option) (*HTTPFetcher, error) {
	cfg := defaultFetcherConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	allowedTypes, skipHosts, err := validateFetcherConfig(cfg)
	if err != nil {
		return nil, err
	}

	guardOpts := make([]urlguard.Option, 0, 1+len(cfg.urlGuardOpts))
	guardOpts = append(guardOpts, urlguard.WithAllowedSchemes("http", "https"))
	guardOpts = append(guardOpts, cfg.urlGuardOpts...)

	redirectOpts := make([]urlguard.Option, 0, len(guardOpts)+1)
	redirectOpts = append(redirectOpts, guardOpts...)
	redirectOpts = append(redirectOpts, urlguard.WithMaxRedirects(cfg.maxRedirects))

	f := &HTTPFetcher{
		method:        http.MethodGet,
		guardOpts:     guardOpts,
		redirectCheck: urlguard.SafeCheckRedirect(redirectOpts...),
		skipHosts:     skipHosts,
		hostPolicy:    cfg.hostPolicy,
		maxBodyBytes:  cfg.maxBodyBytes,
		maxTitleLen:   cfg.maxTitleLen,
		maxDescLen:    cfg.maxDescLen,
		userAgent:     strings.TrimSpace(cfg.userAgent),
		allowedTypes:  allowedTypes,
	}
	client, err := f.buildHTTPClient(cfg)
	if err != nil {
		return nil, err
	}
	f.client = client
	return f, nil
}

func validateFetcherConfig(cfg fetcherConfig) (allowedTypes map[string]struct{}, skipHosts []string, err error) {
	if err := validateNumericConfig(cfg); err != nil {
		return nil, nil, err
	}
	ua := strings.TrimSpace(cfg.userAgent)
	if ua == "" || strings.ContainsAny(ua, "\r\n") {
		return nil, nil, fmt.Errorf("%w: user agent must be non-empty without CR/LF", ErrInvalidConfig)
	}
	if len(cfg.allowedContentTypes) == 0 {
		return nil, nil, fmt.Errorf("%w: at least one allowed content type is required", ErrInvalidConfig)
	}

	allowedTypes = make(map[string]struct{}, len(cfg.allowedContentTypes))
	for _, raw := range cfg.allowedContentTypes {
		mediaType, _, parseErr := mime.ParseMediaType(strings.TrimSpace(raw))
		if parseErr != nil || mediaType == "" {
			return nil, nil, fmt.Errorf("%w: invalid content type %q", ErrInvalidConfig, raw)
		}
		allowedTypes[strings.ToLower(mediaType)] = struct{}{}
	}
	skipHosts, err = normalizeSkipHosts(cfg.skipHosts)
	if err != nil {
		return nil, nil, err
	}
	return allowedTypes, skipHosts, nil
}

func normalizeSkipHosts(rawHosts []string) ([]string, error) {
	if len(rawHosts) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(rawHosts))
	out := make([]string, 0, len(rawHosts))
	for _, raw := range rawHosts {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		host := strings.ToLower(trimmed)
		host = strings.TrimPrefix(host, ".")
		host = strings.TrimSuffix(host, ".")
		if !isValidSkipHost(host) {
			return nil, fmt.Errorf("%w: invalid skip host %q", ErrInvalidConfig, raw)
		}
		if _, dup := seen[host]; dup {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, host)
	}
	return out, nil
}

func isValidSkipHost(host string) bool {
	if host == "" || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	for _, r := range host {
		if unicode.IsControl(r) || unicode.IsSpace(r) || strings.ContainsRune("/:@\\*?", r) {
			return false
		}
	}
	return true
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

	baseDial := cfg.dialFunc
	if baseDial == nil {
		baseDial = (&net.Dialer{Timeout: clientTimeout}).DialContext
	}
	safeDial := urlguard.SafeDialFunc(baseDial, f.guardOpts...)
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
		return nil, nil, fmt.Errorf("%w: %q", ErrUnsupportedContentEncoding, enc)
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
	if fallback, skipped := f.evaluateHostPolicy(targetURL); skipped {
		return fallback, nil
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

func (f *HTTPFetcher) evaluateHostPolicy(targetURL *url.URL) (Preview, bool) {
	host := strings.ToLower(strings.TrimSuffix(targetURL.Hostname(), "."))
	if f.hostPolicy != nil {
		if skip, fallback := f.hostPolicy(host); skip {
			return f.sanitizeFallbackPreview(fallback, targetURL, host), true
		}
	}
	if f.matchesSkipHost(host) {
		return Preview{
			URL:      targetURL.String(),
			SiteName: sanitizeText(host, f.maxTitleLen),
		}, true
	}
	return Preview{}, false
}

func (f *HTTPFetcher) sanitizeFallbackPreview(fallback Preview, targetURL *url.URL, host string) Preview {
	sanitized := sanitizePreviewWith(fallback, f.maxTitleLen, f.maxDescLen, f.validateURLString)
	if sanitized.URL == "" {
		sanitized.URL = targetURL.String()
	}
	if sanitized.SiteName == "" {
		sanitized.SiteName = sanitizeText(host, f.maxTitleLen)
	}
	return sanitized
}

func (f *HTTPFetcher) validateURLString(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || containsUnsafeTextRune(trimmed) {
		return ""
	}
	validated, err := f.validateTargetURL(trimmed)
	if err != nil {
		return ""
	}
	return validated.String()
}

func (f *HTTPFetcher) matchesSkipHost(host string) bool {
	for _, pattern := range f.skipHosts {
		if host == pattern {
			return true
		}
		if len(host) > len(pattern) &&
			host[len(host)-len(pattern)-1] == '.' &&
			strings.HasSuffix(host, pattern) {
			return true
		}
	}
	return false
}

func (f *HTTPFetcher) validateTargetURL(rawURL string) (*url.URL, error) {
	parsed, err := urlguard.Validate(rawURL, f.guardOpts...)
	if err != nil {
		return nil, wrapUnsafeURLError(err)
	}
	if err := f.validateParsedURL(parsed); err != nil {
		return nil, err
	}
	return parsed, nil
}

func (f *HTTPFetcher) validateParsedURL(parsed *url.URL) error {
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return &unsafeURLError{
			sentinel: ErrSchemeNotAllowed,
			cause:    fmt.Errorf("%w: unsupported scheme %q", urlguard.ErrSchemeNotAllowed, parsed.Scheme),
		}
	}
	return nil
}

func (f *HTTPFetcher) checkRedirect(req *http.Request, via []*http.Request) error {
	if err := f.redirectCheck(req, via); err != nil {
		return wrapUnsafeURLError(err)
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
	if mapped := mapURLGuardErr(err); mapped != nil {
		return mapped
	}
	return fmt.Errorf("linkpreview: fetch failed: %w", err)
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
