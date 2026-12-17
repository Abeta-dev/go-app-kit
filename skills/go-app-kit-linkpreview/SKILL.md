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
case errors.Is(err, linkpreview.ErrUnsafeURL):
	// SSRF, blocked scheme, private/metadata IP, single-label host, or redirect limit
case errors.Is(err, linkpreview.ErrUnsupportedContentType):
	// non-HTML Content-Type
case errors.Is(err, linkpreview.ErrHTTPStatus):
	// non-2xx upstream status
case err != nil:
	// transport or context error
}
```

## 2. Security, Parsing & Resource Invariants

- **Defense-in-Depth SSRF Guard**: Combines `urlguard.Validate`, `urlguard.SafeDialContext` (DNS-rebinding resistant, ambient HTTP proxies disabled), `urlguard.SafeCheckRedirect`, and single-label hostname rejection (blocking internal service names like `https://redis:6379/`). Strips `Authorization`, `Cookie`, and `Proxy-Authorization` headers across redirects.
- **Sanitized Extracted URLs**: `CanonicalURL`, `ImageURL`, and `FaviconURL` are HTML-unescaped, resolved relative to the final URL, and re-validated via `urlguard` (`http`/`https` only); unsafe values (`javascript:`, `data:`, `file:`, private/metadata IPs) are cleanly stripped without failing valid metadata fields.
- **Bounded `O(n)` Head Scanning**: Reads at most `WithMaxBodyBytes` (default `256 KiB`) and stops immediately on `</head>`. Skips HTML comments, `<script>`, and `<style>` blocks, normalizes UTF-8 and whitespace, and truncates safely on rune boundaries.
- **Sentinel Errors**: `ErrUnsafeURL`, `ErrUnsupportedContentType`, `ErrHTTPStatus`, `ErrInvalidConfig`.
- **Isolation Invariant**: Lightweight leaf package (`go-libs/urlguard` + Go stdlib only; zero sibling `go-app-kit` imports, zero `pgx`/`gin`/`go-fintech-india`, `100.0%` statement coverage).
