package linkpreview

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"github.com/abeta-dev/go-libs/urlguard"
)

func TestFetcherWithDialFuncActiveSSRF(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<!doctype html><html><head>
			<title>Offline SSRF Test</title>
			<meta property="og:image" content="http://127.0.0.1/internal.png">
			<meta property="og:image:secure_url" content="/hero.png">
		</head><body></body></html>`)
	}))
	defer srv.Close()

	var (
		mu          sync.Mutex
		dialTargets []string
	)
	dialToServer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		dialTargets = append(dialTargets, addr)
		mu.Unlock()
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}

	publicResolver := stubResolver{addrs: []netip.Addr{netip.MustParseAddr("93.184.216.34")}}

	// Notice: urlguard.WithAllowPrivateIPs() is intentionally NOT enabled.
	f, err := NewFetcher(
		WithURLGuardOptions(urlguard.WithResolver(publicResolver)),
		WithDialFunc(dialToServer),
	)
	if err != nil {
		t.Fatalf("NewFetcher with dialFunc: %v", err)
	}

	preview, err := f.Fetch(context.Background(), "http://public.example.com/article")
	if err != nil {
		t.Fatalf("Fetch via WithDialFunc: %v", err)
	}
	if preview.Title != "Offline SSRF Test" {
		t.Fatalf("expected title %q, got %q", "Offline SSRF Test", preview.Title)
	}
	if preview.ImageURL != "http://public.example.com/hero.png" {
		t.Fatalf("expected safe relative image URL after stripping 127.0.0.1 image, got %q", preview.ImageURL)
	}
	mu.Lock()
	gotTargets := append([]string(nil), dialTargets...)
	mu.Unlock()
	if len(gotTargets) != 1 || gotTargets[0] != "93.184.216.34:80" {
		t.Fatalf("expected SafeDialFunc to dial validated public IP literal 93.184.216.34:80, got %v", gotTargets)
	}

	// Private IP targets must still be rejected BEFORE custom dialFunc is invoked.
	for _, blocked := range []string{
		"http://127.0.0.1/secret",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.1/internal",
	} {
		if _, err := f.Fetch(context.Background(), blocked); !errors.Is(err, ErrUnsafeURL) || !errors.Is(err, ErrBlockedIP) {
			t.Fatalf("expected ErrUnsafeURL+ErrBlockedIP for %q, got %v", blocked, err)
		}
	}
	mu.Lock()
	afterBlockedCount := len(dialTargets)
	mu.Unlock()
	if afterBlockedCount != 1 {
		t.Fatalf("custom dialFunc must not be called for blocked IPs, got %d total calls", afterBlockedCount)
	}

	// DNS rebinding to loopback must be blocked BEFORE custom dialFunc is invoked.
	var rebindDialCalls atomic.Int32
	rebindFetcher, err := NewFetcher(
		WithURLGuardOptions(urlguard.WithResolver(stubResolver{addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}})),
		WithDialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
			rebindDialCalls.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		}),
	)
	if err != nil {
		t.Fatalf("NewFetcher rebind: %v", err)
	}
	if _, err := rebindFetcher.Fetch(context.Background(), "http://rebind.example.com/"); !errors.Is(err, ErrUnsafeURL) || !errors.Is(err, ErrBlockedIP) {
		t.Fatalf("expected ErrUnsafeURL+ErrBlockedIP on DNS rebinding, got %v", err)
	}
	if rebindDialCalls.Load() != 0 {
		t.Fatalf("expected 0 dialFunc calls on DNS rebinding, got %d", rebindDialCalls.Load())
	}

	// WithDialFunc works seamlessly with WithHTTPClient(*http.Transport) and WithDialFunc(nil) resets to default.
	clientFetcher, err := NewFetcher(
		WithHTTPClient(&http.Client{Transport: &http.Transport{}}),
		WithURLGuardOptions(urlguard.WithResolver(publicResolver)),
		WithDialFunc(dialToServer),
	)
	if err != nil {
		t.Fatalf("NewFetcher WithHTTPClient+WithDialFunc: %v", err)
	}
	if p2, err := clientFetcher.Fetch(context.Background(), "http://public.example.com/via-client"); err != nil || p2.Title != "Offline SSRF Test" {
		t.Fatalf("expected success with custom http.Client + WithDialFunc, got preview=%+v err=%v", p2, err)
	}
	if _, err := NewFetcher(WithDialFunc(dialToServer), WithDialFunc(nil)); err != nil {
		t.Fatalf("WithDialFunc(nil) should restore default dialer, got %v", err)
	}
}

func TestFetcherSkipHostsValidation(t *testing.T) {
	invalid := []string{
		".",
		"..",
		"..example.com",
		"example..com",
		"https://example.com",
		"example.com/path",
		"example.com:443",
		"[2001:4860:4860::8888]:443",
		"fe80::1%eth0",
		"*.example.com",
		"bad host.com",
		"bad\x00host.com",
		"bad\u202ehost.com",
		"bad\xffhost.com",
		"bad\u00a0host.com",
		"example.com?q=1",
		"example.com#frag",
		"example.com%20",
		"example.com[1]",
		"-bad.example.com",
		"bad-.example.com",
		"216.34",
		"184.216.34",
		strings.Repeat("a", 64) + ".com",
		`example.com\foo`,
	}
	for _, host := range invalid {
		t.Run(host, func(t *testing.T) {
			if _, err := NewFetcher(WithSkipHosts(host)); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("expected ErrInvalidConfig for skip host %q, got %v", host, err)
			}
		})
	}

	// Blank entries are ignored; duplicates/case/dots/IPv6/IPv4-mapped IPv6 normalize cleanly.
	f, err := NewFetcher(WithSkipHosts("", "   ", "Example.COM.", ".example.com", "Sub.Org", "münchen.de", "[::ffff:93.184.216.34]", "[2001:4860:4860::8888]"))
	if err != nil {
		t.Fatalf("expected valid normalized skip hosts, got %v", err)
	}
	want := []string{"example.com", "sub.org", "münchen.de", "93.184.216.34", "2001:4860:4860::8888"}
	if len(f.skipHosts) != len(want) {
		t.Fatalf("unexpected normalized skipHosts: got %v want %v", f.skipHosts, want)
	}
	for i := range want {
		if f.skipHosts[i] != want[i] {
			t.Fatalf("skipHosts[%d] = %q, want %q", i, f.skipHosts[i], want[i])
		}
	}
}

func TestFetcherWithSkipHostsAndHostPolicy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<head><title>Scraped From Server</title></head>`)
	}))
	defer srv.Close()

	var dialCalls atomic.Int32
	publicResolver := stubResolver{addrs: []netip.Addr{netip.MustParseAddr("93.184.216.34")}}
	countingDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialCalls.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}

	f, err := NewFetcher(
		WithURLGuardOptions(urlguard.WithResolver(publicResolver)),
		WithDialFunc(countingDial),
		WithSkipHosts("example.com", "walled.org"),
	)
	if err != nil {
		t.Fatalf("NewFetcher: %v", err)
	}

	// Exact host, uppercase, FQDN trailing dot, and nested subdomains must skip with 0 network calls.
	skipCases := []struct {
		rawURL   string
		wantURL  string
		wantSite string
	}{
		{
			rawURL:   "https://example.com/post/1",
			wantURL:  "https://example.com/post/1",
			wantSite: "example.com",
		},
		{
			rawURL:   "HTTPS://WWW.EXAMPLE.COM/profile",
			wantURL:  "https://www.example.com/profile",
			wantSite: "www.example.com",
		},
		{
			rawURL:   "https://a.b.walled.org./item?id=9",
			wantURL:  "https://a.b.walled.org/item?id=9",
			wantSite: "a.b.walled.org",
		},
	}
	for _, tc := range skipCases {
		p, err := f.Fetch(context.Background(), tc.rawURL)
		if err != nil {
			t.Fatalf("Fetch(%q): %v", tc.rawURL, err)
		}
		if p.URL != tc.wantURL || p.SiteName != tc.wantSite || p.Title != "" || p.ImageURL != "" {
			t.Fatalf("Fetch(%q) = %+v, want URL=%q SiteName=%q", tc.rawURL, p, tc.wantURL, tc.wantSite)
		}
	}
	if dialCalls.Load() != 0 {
		t.Fatalf("expected 0 outbound dial calls for skipped hosts, got %d", dialCalls.Load())
	}

	// Suffix boundary: notexample.com MUST NOT match example.com and must perform normal HTTP fetch.
	pNotSkipped, err := f.Fetch(context.Background(), "http://notexample.com/page")
	if err != nil {
		t.Fatalf("Fetch(notexample.com): %v", err)
	}
	if pNotSkipped.Title != "Scraped From Server" || dialCalls.Load() != 1 {
		t.Fatalf("expected notexample.com to be fetched normally, got preview=%+v dialCalls=%d", pNotSkipped, dialCalls.Load())
	}

	// SSRF validation MUST run before skip-hosts (skip-hosts cannot bypass SSRF or userinfo checks).
	if _, err := f.Fetch(context.Background(), "https://user:pass@example.com/secret"); !errors.Is(err, ErrUnsafeURL) || !errors.Is(err, ErrUserInfoNotAllowed) {
		t.Fatalf("expected ErrUnsafeURL+ErrUserInfoNotAllowed before skip-hosts, got %v", err)
	}
	localhostSkipper, err := NewFetcher(WithSkipHosts("localhost"))
	if err != nil {
		t.Fatalf("NewFetcher localhost skipper: %v", err)
	}
	if _, err := localhostSkipper.Fetch(context.Background(), "http://localhost/admin"); !errors.Is(err, ErrUnsafeURL) || !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("expected SSRF host rejection before skip-hosts, got %v", err)
	}

	// WithHostPolicy: custom fallback sanitization, defaults for empty URL/SiteName, and fallthrough to skip-hosts/HTTP.
	dialCalls.Store(0)
	policyFetcher, err := NewFetcher(
		WithURLGuardOptions(urlguard.WithResolver(publicResolver)),
		WithDialFunc(countingDial),
		WithSkipHosts("fallback-skip.example.org"),
		WithHostPolicy(func(host string) (bool, Preview) {
			switch host {
			case "walled.example.net":
				return true, Preview{
					URL:          "javascript:alert(1)",
					Title:        "  Login\u202e   Required\x00  ",
					Description:  "Sign in to view",
					ImageURL:     "data:text/html,<svg/>",
					CanonicalURL: "https://walled.example.net/canonical",
					FaviconURL:   "https://walled.example.net/\u202efav.ico",
					ContentType:  "TEXT/HTML; charset=utf-8",
				}
			case "custom.example.net":
				return true, Preview{
					URL:      "https://custom.example.net/override",
					SiteName: "Custom Portal",
				}
			default:
				return false, Preview{}
			}
		}),
	)
	if err != nil {
		t.Fatalf("NewFetcher WithHostPolicy: %v", err)
	}

	pPolicy, err := policyFetcher.Fetch(context.Background(), "https://walled.example.net/post/7")
	if err != nil {
		t.Fatalf("Fetch policy walled: %v", err)
	}
	if pPolicy.URL != "https://walled.example.net/post/7" ||
		pPolicy.SiteName != "walled.example.net" ||
		pPolicy.Title != "Login Required" ||
		pPolicy.Description != "Sign in to view" ||
		pPolicy.ImageURL != "" ||
		pPolicy.FaviconURL != "" ||
		pPolicy.CanonicalURL != "https://walled.example.net/canonical" ||
		pPolicy.ContentType != "text/html" {
		t.Fatalf("unexpected sanitized policy fallback: %+v", pPolicy)
	}

	pCustom, err := policyFetcher.Fetch(context.Background(), "https://custom.example.net/raw")
	if err != nil {
		t.Fatalf("Fetch policy custom: %v", err)
	}
	if pCustom.URL != "https://custom.example.net/override" || pCustom.SiteName != "Custom Portal" {
		t.Fatalf("unexpected custom policy preview: %+v", pCustom)
	}

	// Policy returns skip=false -> falls through to WithSkipHosts.
	pFallthroughSkip, err := policyFetcher.Fetch(context.Background(), "https://www.fallback-skip.example.org/x")
	if err != nil {
		t.Fatalf("Fetch fallthrough skip: %v", err)
	}
	if pFallthroughSkip.SiteName != "www.fallback-skip.example.org" || dialCalls.Load() != 0 {
		t.Fatalf("expected fallthrough to skip-hosts with 0 dials, got %+v calls=%d", pFallthroughSkip, dialCalls.Load())
	}

	// Policy returns skip=false and host not in skip-hosts -> normal HTTP fetch.
	pNormal, err := policyFetcher.Fetch(context.Background(), "http://open.example.net/article")
	if err != nil {
		t.Fatalf("Fetch open host: %v", err)
	}
	if pNormal.Title != "Scraped From Server" || dialCalls.Load() != 1 {
		t.Fatalf("expected normal HTTP fetch, got %+v calls=%d", pNormal, dialCalls.Load())
	}

	// IPv4 dot-suffix spoofing must NEVER match IP targets; IPv4-mapped IPv6 matches canonical IPv4;
	// domain ending in IP pattern must NEVER suffix-match an IP pattern.
	ipSkipFetcher, err := NewFetcher(
		WithURLGuardOptions(urlguard.WithResolver(publicResolver)),
		WithDialFunc(countingDial),
		WithSkipHosts("93.184.216.34"),
	)
	if err != nil {
		t.Fatalf("NewFetcher ip skip: %v", err)
	}
	if ipSkipFetcher.matchesSkipHost("93.184.216.99") {
		t.Fatalf("IPv4 target must never match a different IP pattern")
	}
	if ipSkipFetcher.matchesSkipHost("sub.93.184.216.34") {
		t.Fatalf("domain must never suffix-match an IP literal pattern")
	}
	dialCalls.Store(0)
	pIP, err := ipSkipFetcher.Fetch(context.Background(), "http://[::ffff:93.184.216.34]:8443/doc")
	if err != nil {
		t.Fatalf("Fetch IPv4-mapped IPv6 skip: %v", err)
	}
	if pIP.SiteName != "93.184.216.34" || dialCalls.Load() != 0 {
		t.Fatalf("expected IPv4-mapped IPv6 to match canonical IPv4 skip with 0 dials, got %+v calls=%d", pIP, dialCalls.Load())
	}

	// Redirect bypass defense: HTTP redirect to a skipped host MUST stop before dialing the skipped target!
	redirTargets := map[string]string{
		"/to-domain": "http://WALLED.ORG./secret",
		"/to-port":   "http://walled.org:8443/secret",
		"/to-ipv6":   "http://[2001:4860:4860::8888]/secret",
	}
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if loc, ok := redirTargets[r.URL.Path]; ok {
			http.Redirect(w, r, loc, http.StatusFound)
			return
		}
		t.Errorf("unexpected outbound request to skipped redirect target: %s%s", r.Host, r.URL.Path)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer redirSrv.Close()

	var (
		redirDials atomic.Int32
		redirMu    sync.Mutex
		redirAddrs []string
	)
	redirFetcher, err := NewFetcher(
		WithURLGuardOptions(urlguard.WithResolver(publicResolver)),
		WithDialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
			redirDials.Add(1)
			redirMu.Lock()
			redirAddrs = append(redirAddrs, addr)
			redirMu.Unlock()
			return (&net.Dialer{}).DialContext(ctx, network, redirSrv.Listener.Addr().String())
		}),
		WithSkipHosts("walled.org", "2001:4860:4860::8888"),
	)
	if err != nil {
		t.Fatalf("NewFetcher redirect skip: %v", err)
	}
	for _, tc := range []struct {
		path     string
		wantURL  string
		wantSite string
	}{
		{path: "/to-domain", wantURL: "http://walled.org/secret", wantSite: "walled.org"},
		{path: "/to-port", wantURL: "http://walled.org:8443/secret", wantSite: "walled.org"},
		{path: "/to-ipv6", wantURL: "http://[2001:4860:4860::8888]/secret", wantSite: "2001:4860:4860::8888"},
	} {
		got, err := redirFetcher.Fetch(context.Background(), "http://short.example.com"+tc.path)
		if err != nil {
			t.Fatalf("redirect skip %s: %v", tc.path, err)
		}
		if got.URL != tc.wantURL || got.SiteName != tc.wantSite {
			t.Fatalf("redirect skip %s: got %+v, want URL=%q Site=%q", tc.path, got, tc.wantURL, tc.wantSite)
		}
	}
	redirMu.Lock()
	gotRedirAddrs := append([]string(nil), redirAddrs...)
	redirMu.Unlock()
	if redirDials.Load() == 0 {
		t.Fatalf("expected initial shortener request to dial once")
	}
	for _, a := range gotRedirAddrs {
		if a != "93.184.216.34:80" {
			t.Fatalf("redirect skip dialed unexpected skipped target %q (all=%v)", a, gotRedirAddrs)
		}
	}
	if (&skipHostRedirectError{}).Error() == "" {
		t.Fatalf("skipHostRedirectError.Error() must be non-empty")
	}
}

func TestSanitizePreview(t *testing.T) {
	longTitle := strings.Repeat("a", DefaultMaxTitleLength+50)
	longDesc := strings.Repeat("b", DefaultMaxDescriptionLength+100)
	longSite := strings.Repeat("s", DefaultMaxTitleLength+25)

	dirty := Preview{
		URL:          "  HTTPS://Example.COM/path?q=1  ",
		CanonicalURL: "javascript:alert(1)",
		Title:        "\x00  Hello\u202e \x1bWorld &amp; \u2066Friends\t\n  " + longTitle,
		Description:  "Line1\r\n\u200e\u200f\u061c  Line2 " + longDesc,
		ImageURL:     "data:image/svg+xml,<svg onload=alert(1)>",
		SiteName:     "  Site\u202eName  " + longSite,
		FaviconURL:   "http://127.0.0.1/favicon.ico",
		ContentType:  "TEXT/HTML; charset=utf-8",
	}

	got := SanitizePreview(dirty)
	if got.URL != "https://example.com/path?q=1" {
		t.Fatalf("unexpected URL: %q", got.URL)
	}
	if got.CanonicalURL != "" {
		t.Fatalf("expected javascript: CanonicalURL cleared, got %q", got.CanonicalURL)
	}
	if got.ImageURL != "" {
		t.Fatalf("expected data: ImageURL cleared, got %q", got.ImageURL)
	}
	if got.FaviconURL != "" {
		t.Fatalf("expected loopback FaviconURL cleared, got %q", got.FaviconURL)
	}
	if got.ContentType != "text/html" {
		t.Fatalf("expected normalized ContentType text/html, got %q", got.ContentType)
	}
	if !strings.HasPrefix(got.Title, "Hello World &amp; Friends ") {
		t.Fatalf("expected literal &amp; preserved and BiDi/control stripped, got %q", got.Title)
	}
	if utf8.RuneCountInString(got.Title) != DefaultMaxTitleLength {
		t.Fatalf("expected Title clamped to %d runes, got %d", DefaultMaxTitleLength, utf8.RuneCountInString(got.Title))
	}
	if utf8.RuneCountInString(got.Description) != DefaultMaxDescriptionLength {
		t.Fatalf("expected Description clamped to %d runes, got %d", DefaultMaxDescriptionLength, utf8.RuneCountInString(got.Description))
	}
	if utf8.RuneCountInString(got.SiteName) != DefaultMaxTitleLength {
		t.Fatalf("expected SiteName clamped to %d runes, got %d", DefaultMaxTitleLength, utf8.RuneCountInString(got.SiteName))
	}

	// Idempotency check.
	if second := SanitizePreview(got); second != got {
		t.Fatalf("SanitizePreview must be idempotent:\nfirst:  %+v\nsecond: %+v", got, second)
	}

	// Additional unsafe URL / ContentType edge cases.
	edge := SanitizePreview(Preview{
		URL:         "file:///etc/passwd",
		ImageURL:    "https://cdn.example.com/\u202espoof.png",
		FaviconURL:  "http://169.254.169.254/latest/meta-data/",
		ContentType: "bad/mime/type;",
	})
	if edge != (Preview{}) {
		t.Fatalf("expected all unsafe fields cleared to zero Preview, got %+v", edge)
	}

	// Valid http and https URLs preserved across all URL fields.
	valid := SanitizePreview(Preview{
		URL:          "http://example.com/a",
		CanonicalURL: "https://example.com/a",
		ImageURL:     "https://cdn.example.com/hero.jpg",
		FaviconURL:   "https://cdn.example.com/icon.png",
		Title:        "Clean Title",
		Description:  "Clean Description",
		SiteName:     "Example",
		ContentType:  "application/xhtml+xml",
	})
	if valid.URL != "http://example.com/a" ||
		valid.CanonicalURL != "https://example.com/a" ||
		valid.ImageURL != "https://cdn.example.com/hero.jpg" ||
		valid.FaviconURL != "https://cdn.example.com/icon.png" ||
		valid.ContentType != "application/xhtml+xml" {
		t.Fatalf("valid preview fields were unexpectedly altered: %+v", valid)
	}

	// ContentType containing BiDi/control characters or invalid UTF-8 is cleared; invalid UTF-8 URLs & vbscript/scheme-relative cleared.
	if ct := SanitizePreview(Preview{ContentType: "text/html\r\nX-Injected: 1"}).ContentType; ct != "" {
		t.Fatalf("expected CRLF ContentType cleared, got %q", ct)
	}
	unsafeExtra := SanitizePreview(Preview{
		URL:          "https://example.com/\xffbad",
		CanonicalURL: "//evil.example.com/scheme-relative",
		ImageURL:     "vbscript:msgbox(1)",
		FaviconURL:   "https://example.com/ok\xff.ico",
		Title:        strings.Repeat("🚀", DefaultMaxTitleLength+10),
		ContentType:  "text/html\xff",
	})
	if unsafeExtra.URL != "" || unsafeExtra.CanonicalURL != "" || unsafeExtra.ImageURL != "" || unsafeExtra.FaviconURL != "" || unsafeExtra.ContentType != "" {
		t.Fatalf("expected invalid UTF-8 / vbscript / scheme-relative fields cleared, got %+v", unsafeExtra)
	}
	if !utf8.ValidString(unsafeExtra.Title) || utf8.RuneCountInString(unsafeExtra.Title) != DefaultMaxTitleLength {
		t.Fatalf("expected rune-safe UTF-8 truncation, got valid=%v len=%d", utf8.ValidString(unsafeExtra.Title), utf8.RuneCountInString(unsafeExtra.Title))
	}
}
