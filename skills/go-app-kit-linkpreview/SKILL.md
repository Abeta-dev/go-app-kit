---
name: go-app-kit-linkpreview
description: "Fetch SSRF-hardened OpenGraph, Twitter Card, and HTML link metadata using github.com/abeta-dev/go-app-kit/linkpreview atop go-libs/urlguard. Use when generating rich link preview cards safely from user-submitted URLs with bounded HTML head scanning, redirect header stripping, and sanitized image/canonical/favicon URLs."
---

# `go-app-kit/linkpreview` — SSRF-Hardened OpenGraph & Link Metadata Fetcher Subskill

Use this lightweight leaf package (built atop `github.com/abeta-dev/go-libs/urlguard` and the Go standard library) to extract sanitized `Preview` metadata from untrusted user URLs without exposing internal services to SSRF or XSS URLs.

## 1. Core API (`Fetcher`, `HTTPFetcher`, `NewFetcher`, `Preview`)

```go
import (
	"context"
	"errors"
	"time"

	"github.com/abeta-dev/go-app-kit/linkpreview"
)

fetcher, err := linkpreview.NewFetcher(
	linkpreview.WithTimeout(5*time.Second),
	linkpreview.WithMaxBodyBytes(256*1024),
	linkpreview.WithMaxTitleLength(200),
	linkpreview.WithMaxDescriptionLength(500),
	linkpreview.WithMaxRedirects(5),
)

preview, err := fetcher.Fetch(ctx, userSubmittedURL)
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
```

## 2. Security, Parsing & Resource Invariants

- **Defense-in-Depth SSRF Guard**: Combines `urlguard.Validate` (default `http`/`https`, overridable to HTTPS-only via `urlguard.WithAllowedSchemes("https")`), `urlguard.SafeDialContext` (DNS-rebinding resistant with ambient HTTP proxies, `Dial`/`DialTLS`, and auto-compression disabled; `WithHTTPClient` rejects non-`*http.Transport` transports fail-closed with `ErrInvalidConfig` and applies explicit `WithTimeout` precedence), `urlguard.SafeCheckRedirect`, and single-label hostname rejection (blocking internal service names like `https://redis:6379/`). Strips `Authorization`, `Cookie`, and `Proxy-Authorization` headers across redirects.
- **Sanitized Extracted URLs & Text**: `CanonicalURL`, `ImageURL`, and `FaviconURL` (each capped at 16 parsed candidates) are HTML-unescaped, resolved relative to the final URL, and re-validated via `urlguard` (`http`/`https` only); unsafe values (`javascript:`, `data:`, `file:`, private/metadata IPs) are cleanly stripped without failing valid metadata fields, and control chars plus Unicode BiDi override/isolate runes are stripped from text fields.
- **Incremental `O(n)` Head Scanning & Bounded Single-Stream Gzip**: Bounds raw wire bytes and single-stream `gzip` (`DisableCompression: true`, `io.LimitReader`, `gz.Multistream(false)`) to `WithMaxBodyBytes` (default `256 KiB`) and stops at real `</head>` / `<body>` tags while skipping HTML5 comments (`<!-->`, `--->`, `--!>`), `<script>`, `<style>`, `<title>`, and inert `<template>` subtrees, with attribute-aware unquoted apostrophe safety. Normalizes UTF-8 and whitespace, and truncates safely on rune boundaries.
- **Sentinel Errors**: `ErrUnsafeURL` (wrapped alongside specific taxonomy sentinels `ErrEmptyURL`, `ErrURLTooLong`, `ErrInvalidURL`, `ErrSchemeNotAllowed`, `ErrUserInfoNotAllowed`, `ErrHostNotAllowed`, `ErrBlockedIP`, `ErrResolutionFailed`, `ErrTooManyRedirects` and underlying `urlguard.Err*` via `Unwrap() []error`; `.Error()` strips internal DNS resolver IPs and raw redirect URLs; check `ErrResolutionFailed` before `ErrUnsafeURL` when distinguishing transient DNS failures from SSRF rejections), `ErrUnsupportedContentType`, `ErrUnsupportedContentEncoding`, `ErrHTTPStatus`, `ErrInvalidConfig`.
- **Isolation Invariant**: Lightweight leaf package (`go-libs/urlguard` + Go stdlib only; zero sibling `go-app-kit` imports, zero `pgx`/`gin`/`go-fintech-india`, `100.0%` statement coverage).
