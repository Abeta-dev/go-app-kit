package linkpreview

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abeta-dev/go-libs/urlguard"
)

func TestNewFetcherValidation(t *testing.T) {
	tests := []struct {
		name    string
		opts    []Option
		wantErr bool
	}{
		{name: "defaults", wantErr: false},
		{name: "nil option ignored", opts: []Option{nil, WithTimeout(2 * time.Second)}, wantErr: false},
		{name: "non-positive timeout", opts: []Option{WithTimeout(0)}, wantErr: true},
		{name: "non-positive max body bytes", opts: []Option{WithMaxBodyBytes(0)}, wantErr: true},
		{name: "non-positive max title len", opts: []Option{WithMaxTitleLength(0)}, wantErr: true},
		{name: "non-positive max desc len", opts: []Option{WithMaxDescriptionLength(0)}, wantErr: true},
		{name: "negative max redirects", opts: []Option{WithMaxRedirects(-1)}, wantErr: true},
		{name: "empty user agent", opts: []Option{WithUserAgent("   ")}, wantErr: true},
		{name: "crlf in user agent", opts: []Option{WithUserAgent("bot\r\nX-Injected: 1")}, wantErr: true},
		{name: "empty content types", opts: []Option{WithAllowedContentTypes()}, wantErr: true},
		{name: "invalid content type", opts: []Option{WithAllowedContentTypes("not/a/valid/mime;")}, wantErr: true},
		{name: "custom client with zero timeout", opts: []Option{WithHTTPClient(&http.Client{}), WithMaxRedirects(0)}, wantErr: false},
		{name: "custom allowed content types", opts: []Option{WithAllowedContentTypes("text/html; charset=utf-8", "application/xhtml+xml")}, wantErr: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, err := NewFetcher(tc.opts...)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidConfig) {
					t.Fatalf("expected ErrInvalidConfig, got %v", err)
				}
				return
			}
			if err != nil || f == nil {
				t.Fatalf("unexpected error=%v fetcher=%v", err, f)
			}
		})
	}
}

func TestFetcherSSRFRejectionDefaults(t *testing.T) {
	f, err := NewFetcher()
	if err != nil {
		t.Fatalf("new fetcher: %v", err)
	}

	blockedURLs := []string{
		"",
		"javascript:alert(1)",
		"data:text/html,<title>xss</title>",
		"file:///etc/passwd",
		"http://127.0.0.1/secret",
		"http://localhost:8080/admin",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.1/internal",
		"http://[::1]/",
		"https://redis:6379/",
		"https://metadata./",
	}

	for _, raw := range blockedURLs {
		t.Run(raw, func(t *testing.T) {
			_, err := f.Fetch(context.Background(), raw)
			if !errors.Is(err, ErrUnsafeURL) {
				t.Fatalf("expected ErrUnsafeURL for %q, got %v", raw, err)
			}
		})
	}

	// Non-http(s) scheme rejected even if custom urlguard options permit ftp
	ftpFetcher, err := NewFetcher(WithURLGuardOptions(urlguard.WithAllowedSchemes("ftp")))
	if err != nil {
		t.Fatalf("new ftp fetcher: %v", err)
	}
	if _, err := ftpFetcher.Fetch(context.Background(), "ftp://example.com/file.html"); !errors.Is(err, ErrUnsafeURL) {
		t.Fatalf("expected ErrUnsafeURL for ftp scheme, got %v", err)
	}

	// DNS rebinding defense via SafeDialContext with custom resolver returning loopback IP
	rebindingResolver := stubResolver{addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
	rebindFetcher, err := NewFetcher(WithURLGuardOptions(urlguard.WithResolver(rebindingResolver)))
	if err != nil {
		t.Fatalf("new rebind fetcher: %v", err)
	}
	if _, err := rebindFetcher.Fetch(context.Background(), "https://public.example.com/page"); !errors.Is(err, ErrUnsafeURL) {
		t.Fatalf("expected ErrUnsafeURL on DNS rebinding to loopback, got %v", err)
	}
}

func TestFetcherOpenGraphTwitterAndFallbacks(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/og", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "custom-preview/2.0" {
			t.Errorf("unexpected user-agent: %q", r.Header.Get("User-Agent"))
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<!doctype html>
<html>
<head>
  <!-- <meta property="og:title" content="Commented Out Title"> -->
  <script>var s = "<title>Fake Script Title</title><meta property=\"og:title\" content=\"Fake\">";</script>
  <style>.x::after { content: "<title>Fake Style Title</title>"; }</style>
  <title>HTML   Title &amp; Fallback</title>
  <meta property="og:title" content="  OG Title &amp; &quot;Quotes&quot;  ">
  <meta property="og:description" content="OG   Description
    with   newlines">
  <meta property="og:image" content="javascript:alert(1)">
  <meta property="og:image:secure_url" content="/assets/hero.png?w=800&amp;h=600">
  <meta property="og:site_name" content="Example&#39;s Hub">
  <meta property="og:url" content="/og-canonical">
  <link rel="canonical" href="/canonical?a=1&amp;b=2">
  <link rel="shortcut icon" href="data:image/svg+xml,<svg/>">
  <link rel="apple-touch-icon" href="/apple-icon.png">
  <meta verylongcustomattributenameexceeding32bytes="ignored" emptyattr name=ignored content="" />
  <meta =bad />
  <>
</head>
<body><title>Body Title Must Be Ignored</title></body>
</html>`)
	})

	mux.HandleFunc("/twitter", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xhtml+xml")
		_, _ = io.WriteString(w, `<html><head>
  <meta name='twitter:title' content='Twitter Title'>
  <meta name='twitter:description' content='Twitter Description'>
  <meta name='twitter:image' content='http://[::1]:badport/broken'>
  <meta name='twitter:image:src' content='/tw-img.jpg'>
  <meta name='application-name' content='AppName'>
  <link rel='icon' href='/favicon.ico'>
  <link rel='canonical' href=''>
  <meta property='og:url' content='/from-og-url'>
</head><body></body></html>`)
	})

	mux.HandleFunc("/html-fallback", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<html><head>
  <title>First Title</title>
  <title>Second Title Ignored</title>
  <meta name=description content=UnquotedDesc>
  <meta name="og:image" content="   ">
<body><p>Body without closing head tag</p></body></html>`)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	f, err := NewFetcher(
		WithURLGuardOptions(urlguard.WithAllowPrivateIPs()),
		WithUserAgent("custom-preview/2.0"),
		WithTimeout(3*time.Second),
	)
	if err != nil {
		t.Fatalf("new fetcher: %v", err)
	}

	// 1. OpenGraph + XSS javascript:/data: URL stripping + relative URL resolution
	p1, err := f.Fetch(context.Background(), srv.URL+"/og")
	if err != nil {
		t.Fatalf("fetch /og: %v", err)
	}
	if p1.Title != `OG Title & "Quotes"` {
		t.Fatalf("unexpected title: %q", p1.Title)
	}
	if p1.Description != "OG Description with newlines" {
		t.Fatalf("unexpected description: %q", p1.Description)
	}
	if p1.ImageURL != srv.URL+"/assets/hero.png?w=800&h=600" {
		t.Fatalf("unexpected image url: %q", p1.ImageURL)
	}
	if p1.CanonicalURL != srv.URL+"/canonical?a=1&b=2" {
		t.Fatalf("unexpected canonical url: %q", p1.CanonicalURL)
	}
	if p1.FaviconURL != srv.URL+"/apple-icon.png" {
		t.Fatalf("unexpected favicon url: %q", p1.FaviconURL)
	}
	if p1.SiteName != "Example's Hub" || p1.ContentType != "text/html" || p1.URL != srv.URL+"/og" {
		t.Fatalf("unexpected preview metadata: %+v", p1)
	}

	// 2. Twitter Card + application-name + og:url fallback + bad URL skipped
	p2, err := f.Fetch(context.Background(), srv.URL+"/twitter")
	if err != nil {
		t.Fatalf("fetch /twitter: %v", err)
	}
	if p2.Title != "Twitter Title" || p2.Description != "Twitter Description" ||
		p2.ImageURL != srv.URL+"/tw-img.jpg" || p2.SiteName != "AppName" ||
		p2.FaviconURL != srv.URL+"/favicon.ico" || p2.CanonicalURL != srv.URL+"/from-og-url" ||
		p2.ContentType != "application/xhtml+xml" {
		t.Fatalf("unexpected twitter preview: %+v", p2)
	}

	// 3. HTML <title> + <meta name=description> + missing </head> stopping at <body>
	p3, err := f.Fetch(context.Background(), srv.URL+"/html-fallback")
	if err != nil {
		t.Fatalf("fetch /html-fallback: %v", err)
	}
	if p3.Title != "First Title" || p3.Description != "UnquotedDesc" || p3.ImageURL != "" {
		t.Fatalf("unexpected fallback preview: %+v", p3)
	}
}

func TestFetcherRedirectsAndSecurityStripping(t *testing.T) {
	var seenRedirectHeaders http.Header
	mux := http.NewServeMux()
	mux.HandleFunc("/hop1", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/hop2", http.StatusFound)
	})
	mux.HandleFunc("/hop2", func(w http.ResponseWriter, r *http.Request) {
		seenRedirectHeaders = r.Header.Clone()
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<head><title>Final Page</title></head>")
	})
	mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/loop", http.StatusFound)
	})
	mux.HandleFunc("/bad-scheme", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "javascript:alert(1)")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/single-label", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://redis:6379/secret")
		w.WriteHeader(http.StatusFound)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Follow valid redirect with custom transport injecting Authorization/Cookie on initial hop
	f, err := NewFetcher(
		WithURLGuardOptions(urlguard.WithAllowPrivateIPs()),
		WithMaxRedirects(2),
		WithHTTPClient(&http.Client{
			Transport: headerInjectTransport{base: http.DefaultTransport},
		}),
	)
	if err != nil {
		t.Fatalf("new fetcher: %v", err)
	}

	p, err := f.Fetch(context.Background(), srv.URL+"/hop1")
	if err != nil {
		t.Fatalf("redirect fetch failed: %v", err)
	}
	if p.Title != "Final Page" || p.URL != srv.URL+"/hop2" {
		t.Fatalf("unexpected redirected preview: %+v", p)
	}
	if seenRedirectHeaders.Get("Authorization") != "" || seenRedirectHeaders.Get("Cookie") != "" {
		t.Fatalf("sensitive headers leaked across redirect: %+v", seenRedirectHeaders)
	}

	// Exceed redirect limit
	if _, err := f.Fetch(context.Background(), srv.URL+"/loop"); !errors.Is(err, ErrUnsafeURL) {
		t.Fatalf("expected ErrUnsafeURL on redirect loop, got %v", err)
	}

	// Unsafe redirect scheme blocked by urlguard.SafeCheckRedirect
	if _, err := f.Fetch(context.Background(), srv.URL+"/bad-scheme"); !errors.Is(err, ErrUnsafeURL) {
		t.Fatalf("expected ErrUnsafeURL on javascript redirect, got %v", err)
	}

	// Single-label redirect blocked when private IPs are not allowed (via custom client transport)
	strictFetcher, err := NewFetcher(
		WithHTTPClient(&http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				resp := &http.Response{
					StatusCode: http.StatusFound,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    req,
				}
				resp.Header.Set("Location", "https://redis:6379/secret")
				return resp, nil
			}),
		}),
	)
	if err != nil {
		t.Fatalf("new strict fetcher: %v", err)
	}
	if _, err := strictFetcher.Fetch(context.Background(), "https://example.com/start"); !errors.Is(err, ErrUnsafeURL) {
		t.Fatalf("expected ErrUnsafeURL on single-label redirect, got %v", err)
	}
}

func TestFetcherStatusContentTypeBoundedBodyAndErrors(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/status404", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	mux.HandleFunc("/json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	mux.HandleFunc("/bad-ct", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "")
		_, _ = io.WriteString(w, "<html></html>")
	})
	mux.HandleFunc("/huge", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<head><title>Bounded Title</title></head>"+strings.Repeat("x", 64*1024))
	})
	mux.HandleFunc("/no-close-head", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<head><title>Word1 Word2 Word3</title>"+strings.Repeat(" ", 512))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	f, err := NewFetcher(
		WithURLGuardOptions(urlguard.WithAllowPrivateIPs()),
		WithMaxBodyBytes(128),
		WithMaxTitleLength(8),
		WithMaxDescriptionLength(5),
	)
	if err != nil {
		t.Fatalf("new fetcher: %v", err)
	}

	// Pre-canceled context
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.Fetch(canceledCtx, srv.URL+"/huge"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Non-2xx status
	if _, err := f.Fetch(context.Background(), srv.URL+"/status404"); !errors.Is(err, ErrHTTPStatus) {
		t.Fatalf("expected ErrHTTPStatus, got %v", err)
	}

	// Disallowed Content-Type
	if _, err := f.Fetch(context.Background(), srv.URL+"/json"); !errors.Is(err, ErrUnsupportedContentType) {
		t.Fatalf("expected ErrUnsupportedContentType for json, got %v", err)
	}

	// Missing Content-Type
	if _, err := f.Fetch(context.Background(), srv.URL+"/bad-ct"); !errors.Is(err, ErrUnsupportedContentType) {
		t.Fatalf("expected ErrUnsupportedContentType for empty ct, got %v", err)
	}

	// Stops at </head> and truncates title cleanly
	pHuge, err := f.Fetch(context.Background(), srv.URL+"/huge")
	if err != nil {
		t.Fatalf("fetch /huge: %v", err)
	}
	if pHuge.Title != "Bounded" {
		t.Fatalf("expected truncated title %q, got %q", "Bounded", pHuge.Title)
	}

	// Hits maxBodyBytes cap when </head> is absent and truncates mid-word
	pCap, err := f.Fetch(context.Background(), srv.URL+"/no-close-head")
	if err != nil {
		t.Fatalf("fetch /no-close-head: %v", err)
	}
	if pCap.Title != "Word1 Wo" {
		t.Fatalf("expected mid-word truncated title %q, got %q", "Word1 Wo", pCap.Title)
	}

	// Transport failure
	errFetcher, _ := NewFetcher(
		WithURLGuardOptions(urlguard.WithAllowPrivateIPs()),
		WithHTTPClient(&http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return nil, errors.New("network unreachable")
			}),
		}),
	)
	if _, err := errFetcher.Fetch(context.Background(), srv.URL+"/huge"); err == nil || !strings.Contains(err.Error(), "network unreachable") {
		t.Fatalf("expected transport error, got %v", err)
	}

	// Body read failure + context cancellation during read
	bodyErrFetcher, _ := NewFetcher(
		WithURLGuardOptions(urlguard.WithAllowPrivateIPs()),
		WithHTTPClient(&http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"text/html"}},
					Body:       io.NopCloser(errReader{err: errors.New("body stream reset")}),
					Request:    req,
				}, nil
			}),
		}),
	)
	if _, err := bodyErrFetcher.Fetch(context.Background(), srv.URL+"/huge"); err == nil || !strings.Contains(err.Error(), "body stream reset") {
		t.Fatalf("expected body read error, got %v", err)
	}

	// Context canceled during Do
	ctx2, cancel2 := context.WithCancel(context.Background())
	cancelFetcher, _ := NewFetcher(
		WithURLGuardOptions(urlguard.WithAllowPrivateIPs()),
		WithHTTPClient(&http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				cancel2()
				return nil, errors.New("aborted")
			}),
		}),
	)
	if _, err := cancelFetcher.Fetch(ctx2, srv.URL+"/huge"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestParserEdgeCasesAndMalformedHTML(t *testing.T) {
	// Unclosed comment, unclosed tag, unclosed script, unclosed title, trailing attr = without value,
	// quoted '>' inside attribute, empty text normalization, truncation right before space.
	samples := []string{
		`<!-- unclosed comment`,
		`<meta property="og:title" content="unclosed`,
		`<script>unclosed script`,
		`<title>unclosed title`,
		`<meta property="og:title" content="a > b" trailing=>`,
		`<meta property="og:title" content="ok"   >`,
		`<meta a=b" content="unterminated>`,
		`plain text without tags`,
	}
	for _, s := range samples {
		_ = extractHTMLMetadata([]byte(s))
	}

	// Verify quoted '>' in attribute value
	m := extractHTMLMetadata([]byte(`<meta property="og:title" content="1 > 0"><link rel="icon" href="/a.ico">`))
	if m.ogTitle != "1 > 0" || len(m.icons) != 1 {
		t.Fatalf("unexpected quoted gt parse: %+v", m)
	}

	// Verify normalizeText exact boundary (truncating when space would exceed maxRunes)
	if got := normalizeText("abc def", 3); got != "abc" {
		t.Fatalf("expected %q, got %q", "abc", got)
	}
	if got := normalizeText("", 10); got != "" {
		t.Fatalf("expected empty string, got %q", got)
	}
	// Verify invalid UTF-8 bytes stripped cleanly
	if got := normalizeText("ok\xff\xfe!", 10); got != "ok!" {
		t.Fatalf("expected %q, got %q", "ok!", got)
	}
	// Verify indexASCIIFold when haystack shorter than needle
	if idx := indexASCIIFold([]byte("hi"), "</head>"); idx != -1 {
		t.Fatalf("expected -1, got %d", idx)
	}
}

func TestFetcherConcurrentRace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<html><head><title>Page %s</title><meta property="og:image" content="/img.png"></head></html>`, r.URL.Path)
	}))
	defer srv.Close()

	f, err := NewFetcher(WithURLGuardOptions(urlguard.WithAllowPrivateIPs()))
	if err != nil {
		t.Fatalf("new fetcher: %v", err)
	}

	var wg sync.WaitGroup
	for i := range 12 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			p, err := f.Fetch(context.Background(), fmt.Sprintf("%s/item-%d", srv.URL, idx))
			if err != nil {
				t.Errorf("concurrent fetch %d failed: %v", idx, err)
				return
			}
			want := fmt.Sprintf("Page /item-%d", idx)
			if p.Title != want {
				t.Errorf("got title %q, want %q", p.Title, want)
			}
		}(i)
	}
	wg.Wait()
}

type stubResolver struct {
	addrs []netip.Addr
}

func (s stubResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return s.addrs, nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

type headerInjectTransport struct {
	base http.RoundTripper
}

func (h headerInjectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path == "/hop1" {
		req.Header.Set("Authorization", "Bearer secret-token")
		req.Header.Set("Cookie", "sid=secret-cookie")
	}
	return h.base.RoundTrip(req)
}

type errReader struct {
	err error
}

func (e errReader) Read([]byte) (int, error) {
	return 0, e.err
}
