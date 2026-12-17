package linkpreview

import (
	"context"
	"errors"
	"fmt"
	"html"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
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
// continues enforcing SSRF and redirect-limit invariants).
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
func WithTimeout(d time.Duration) Option {
	return func(c *fetcherConfig) {
		c.timeout = d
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
	guardOpts = append(guardOpts, urlguard.WithAllowHTTP())
	guardOpts = append(guardOpts, cfg.urlGuardOpts...)

	probeOpts := append(slices.Clone(guardOpts), urlguard.WithAllowedSchemes("https"))
	_, probeErr := urlguard.Validate("https://127.0.0.1/", probeOpts...)
	allowPrivateIPs := probeErr == nil

	redirectOpts := make([]urlguard.Option, 0, len(guardOpts)+1)
	redirectOpts = append(redirectOpts, guardOpts...)
	redirectOpts = append(redirectOpts, urlguard.WithMaxRedirects(cfg.maxRedirects+1))

	f := &HTTPFetcher{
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
	f.client = f.buildHTTPClient(cfg)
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

func (f *HTTPFetcher) buildHTTPClient(cfg fetcherConfig) *http.Client {
	if cfg.httpClient != nil {
		cloned := *cfg.httpClient
		if cloned.Timeout == 0 {
			cloned.Timeout = cfg.timeout
		}
		cloned.CheckRedirect = f.checkRedirect
		return &cloned
	}

	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           urlguard.SafeDialContext(&net.Dialer{Timeout: cfg.timeout}, f.guardOpts...),
		TLSHandshakeTimeout:   cfg.timeout,
		ResponseHeaderTimeout: cfg.timeout,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       30 * time.Second,
	}
	return &http.Client{
		Timeout:       cfg.timeout,
		Transport:     tr,
		CheckRedirect: f.checkRedirect,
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

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, targetURL.String(), http.NoBody)
	req.Header.Set("User-Agent", f.userAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1")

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

	body, err := readHeadBounded(resp.Body, f.maxBodyBytes)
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
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: unsupported scheme %q", ErrUnsafeURL, parsed.Scheme)
	}
	if !f.allowPrivateIPs {
		host := strings.TrimSuffix(parsed.Hostname(), ".")
		if _, ipErr := netip.ParseAddr(host); ipErr != nil && !strings.Contains(host, ".") {
			return nil, fmt.Errorf("%w: single-label hostname %q is not allowed", ErrUnsafeURL, host)
		}
	}
	return parsed, nil
}

func (f *HTTPFetcher) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > f.maxRedirects {
		return fmt.Errorf("%w: %w", ErrUnsafeURL, urlguard.ErrTooManyRedirects)
	}
	if err := f.redirectCheck(req, via); err != nil {
		return fmt.Errorf("%w: %w", ErrUnsafeURL, err)
	}
	if _, err := f.validateTargetURL(req.URL.String()); err != nil {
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
