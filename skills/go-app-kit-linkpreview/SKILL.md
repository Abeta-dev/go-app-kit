---
name: go-app-kit-linkpreview
description: "Fetch SSRF-hardened OpenGraph, Twitter Card, and HTML link metadata using github.com/abeta-dev/go-app-kit/linkpreview atop go-libs/urlguard. Use when generating rich link preview cards safely from user-submitted URLs with bounded HTML head scanning, redirect header stripping, and sanitized image/canonical/favicon URLs."
---

# `go-app-kit/linkpreview` — SSRF-Hardened OpenGraph & Link Metadata Fetcher Subskill

Use this lightweight leaf package (built atop `github.com/abeta-dev/go-libs/urlguard` and the Go standard library) to extract sanitized `Preview` metadata from untrusted user URLs without exposing internal services to SSRF or XSS URLs.

## 1. Core API (`Fetcher`, `HTTPFetcher`, `CachedFetcher`, `SanitizePreview`, `ExtractFirstURL`)

```go
import (
	"context"
	"errors"
	"time"

	"github.com/abeta-dev/go-app-kit/linkpreview"
)

rawURL := linkpreview.ExtractFirstURL(userText) // preserves balanced parens, strips sentence punct

base, err := linkpreview.NewFetcher(
	linkpreview.WithTimeout(5*time.Second),
	linkpreview.WithMaxBodyBytes(256*1024),
	linkpreview.WithMaxTitleLength(200),
	linkpreview.WithMaxDescriptionLength(500),
	linkpreview.WithMaxRedirects(5),
	linkpreview.WithSkipHosts("login-walled.example.com"),
)
fetcher := linkpreview.NewCachedFetcher(
	base,
	linkpreview.WithCacheMaxEntries(1024),
	linkpreview.WithPositiveTTL(24*time.Hour),
	linkpreview.WithNegativeTTL(15*time.Minute),
)

preview, err := fetcher.Fetch(ctx, rawURL)
switch {
case errors.Is(err, linkpreview.ErrResolutionFailed):
	// Transient DNS outage (check BEFORE ErrUnsafeURL if you want 502/503/retry instead of 400 SSRF rejection)
case errors.Is(err, linkpreview.ErrUnsafeURL):
	// SSRF, blocked scheme, private/metadata IP, single-label host, or redirect limit
case errors.Is(err, linkpreview.ErrUnsupportedContentType), errors.Is(err, linkpreview.ErrUnsupportedContentEncoding):
	// non-HTML Content-Type or unsupported Content-Encoding
case errors.Is(err, linkpreview.ErrHTTPStatus):
	// non-2xx upstream status
case err != nil:
	// transport or context error
}
clean := linkpreview.SanitizePreview(preview)
```

## 2. Security, Parsing & Resource Invariants

- **Defense-in-Depth SSRF Guard & Offline Dial Hook**: Combines `urlguard.Validate` (default `http`/`https`, overridable to HTTPS-only via `urlguard.WithAllowedSchemes("https")`), `urlguard.SafeDialFunc` (DNS-rebinding resistant with ambient HTTP proxies, `Dial`/`DialTLS`, and auto-compression disabled; `WithDialFunc` wraps custom test dialers inside `urlguard.SafeDialFunc` so SSRF IP validation stays active without `WithAllowPrivateIPs`; `WithHTTPClient` rejects non-`*http.Transport` transports fail-closed with `ErrInvalidConfig` and applies explicit `WithTimeout` precedence), `urlguard.SafeCheckRedirect`, and single-label hostname rejection (blocking internal service names like `https://redis:6379/`). Strips `Authorization`, `Cookie`, and `Proxy-Authorization` headers across redirects.
- **Skip Hosts & Host Policies**: `WithSkipHosts` (exact host or dot-delimited subdomain suffix for domains, exact canonical unmapped IP matching for IP literals, case-insensitive, never matching partial suffixes like `notexample.com` or IPv4 fragments) and `WithHostPolicy` run after `validateTargetURL` and before dialing on BOTH initial requests and every HTTP redirect hop, returning sanitized domain-only fallback previews without issuing outbound network requests.
- **Bounded LRU Cache & Singleflight**: `NewCachedFetcher` provides bounded LRU eviction (`WithCacheMaxEntries`, default `1024`), canonical cache keys (normalizing scheme/host case, trailing dots, default ports, and `#fragment`), key-size OOM caps (`4096` bytes), independent `WithPositiveTTL` (`24h`) and `WithNegativeTTL` (`15m`), deterministic `WithCacheClock`, and context-cancelable singleflight coalescing (never negatively caching caller context cancellations and allowing healthy waiters to recover if a leader cancels).
- **Sanitized Extracted URLs, Persisted Previews & Prose Extraction**: `CanonicalURL`, `ImageURL`, and `FaviconURL` (each capped at 16 parsed candidates) are HTML-unescaped, resolved relative to the final URL, and re-validated via `urlguard` (`http`/`https` only); unsafe values (`javascript:`, `data:`, `file:`, private/metadata IPs) are cleanly stripped without failing valid metadata fields, and control chars plus Unicode BiDi override/isolate runes are stripped from text fields. Use `SanitizePreview` to idempotently sanitize persisted or client-supplied `Preview` values, and `ExtractFirstURL` to extract the first `http`/`https` URL from free-form prose.
- **Incremental `O(n)` Head Scanning & Bounded Single-Stream Gzip**: Bounds raw wire bytes and single-stream `gzip` (`DisableCompression: true`, `io.LimitReader`, `gz.Multistream(false)`) to `WithMaxBodyBytes` (default `256 KiB`) and stops at real `</head>` / `<body>` tags while skipping HTML5 comments (`<!-->`, `--->`, `--!>`), `<script>`, `<style>`, `<title>`, and inert `<template>` subtrees, with attribute-aware unquoted apostrophe safety. Normalizes UTF-8 and whitespace, and truncates safely on rune boundaries.
- **Sentinel Errors**: `ErrUnsafeURL` (wrapped alongside specific taxonomy sentinels `ErrEmptyURL`, `ErrURLTooLong`, `ErrInvalidURL`, `ErrSchemeNotAllowed`, `ErrUserInfoNotAllowed`, `ErrHostNotAllowed`, `ErrBlockedIP`, `ErrResolutionFailed`, `ErrTooManyRedirects` and underlying `urlguard.Err*` via `Unwrap() []error`; `.Error()` strips internal DNS resolver IPs and raw redirect URLs; check `ErrResolutionFailed` before `ErrUnsafeURL` when distinguishing transient DNS failures from SSRF rejections), `ErrUnsupportedContentType`, `ErrUnsupportedContentEncoding`, `ErrHTTPStatus`, `ErrInvalidConfig`.
- **Isolation Invariant**: Lightweight leaf package (`go-libs/urlguard` + Go stdlib only; zero sibling `go-app-kit` imports, zero `pgx`/`gin`/`go-fintech-india`, `100.0%` statement coverage).
