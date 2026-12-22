# `linkpreview`

SSRF-hardened OpenGraph, Twitter Card, and HTML link metadata fetcher (`Fetcher`, `HTTPFetcher`, `CachedFetcher`), persisted preview sanitizer (`SanitizePreview`), and prose URL extractor (`ExtractFirstURL`) built atop `github.com/abeta-dev/go-libs/urlguard` and the Go standard library.

---

## When to Use

- **Chat, Feed & Rich Link Cards**: Extract the first `http`/`https` URL from free-form prose with `ExtractFirstURL` (stripping trailing sentence punctuation and unmatched closing brackets while preserving balanced parentheses such as Wikipedia URLs), fetch metadata via `HTTPFetcher` or `CachedFetcher`, and re-sanitize client-supplied or persisted structs via `SanitizePreview`.
- **Defense-in-Depth URL Hygiene & Deterministic Offline Testing**: Validates the target URL (supporting HTTPS-only via `WithURLGuardOptions(urlguard.WithAllowedSchemes("https"))`), every redirect hop (stripping `Authorization`, `Cookie`, and `Proxy-Authorization` headers), DNS-resolved dial targets (`urlguard.SafeDialFunc`, failing closed on non-`*http.Transport` custom transports and clearing `Proxy`, `Dial`, `DialTLS`, and `DialTLSContext` on cloned `*http.Transport` instances), and extracted relative/absolute `CanonicalURL`, `ImageURL`, and `FaviconURL` values (blocking `javascript:`, `data:`, `file:`, private/loopback/metadata IPs, and single-label internal hostnames). Supply `WithDialFunc` to route SSRF-validated connections in offline tests without disabling private-IP checks.
- **Host Skip Lists & Custom Host Policies**: Bypass scraping login-walled or opted-out domains with `WithSkipHosts` (case-insensitive exact host or dot-delimited subdomain suffix matching) or `WithHostPolicy` after URL validation, returning a sanitized domain-only fallback `Preview` without issuing an outbound network call.
- **Bounded LRU Caching & Singleflight Coalescing**: Wrap any `Fetcher` in `NewCachedFetcher` with `WithCacheMaxEntries` (default `1024`), separate `WithPositiveTTL` (default `24h`) and `WithNegativeTTL` (default `15m`) expirations, `WithCacheClock`, and context-cancelable singleflight deduplication so concurrent fetches for the same URL perform at most one outbound fetch.
- **Bounded Memory, Incremental `O(N)` Head Scanning & Sanitized Text**: Caps raw wire and single-stream `gzip` response reads at `WithMaxBodyBytes` (default `256 KiB`), stops at real `</head>` / `<body>` boundaries outside HTML5 comments (`<!-->`, `--->`, `--!>`), `<script>`, `<style>`, `<title>`, and inert `<template>` blocks (safely handling unquoted attribute apostrophes), caps extracted URL candidate slices at 16 entries, and strips control characters and Unicode BiDi override/isolate runes from extracted text.
- **Lightweight Leaf Footprint**: Depends only on `github.com/abeta-dev/go-libs/urlguard` and the Go standard library — zero `pgx`, zero `gin`, zero `go-fintech-india`, and zero sibling `go-app-kit` imports.

---

## Usage Example

```go
package main

import (
	"context"
	"fmt"
	"time"

	"github.com/abeta-dev/go-app-kit/linkpreview"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rawURL := linkpreview.ExtractFirstURL("Read https://en.wikipedia.org/wiki/Go_(programming_language) today.")
	if rawURL == "" {
		return
	}

	base, err := linkpreview.NewFetcher(
		linkpreview.WithTimeout(4*time.Second),
		linkpreview.WithMaxBodyBytes(256*1024),
		linkpreview.WithMaxRedirects(5),
		linkpreview.WithSkipHosts("login-walled.example.com"),
	)
	if err != nil {
		panic(err)
	}

	fetcher := linkpreview.NewCachedFetcher(
		base,
		linkpreview.WithCacheMaxEntries(1024),
		linkpreview.WithPositiveTTL(24*time.Hour),
		linkpreview.WithNegativeTTL(15*time.Minute),
	)

	preview, err := fetcher.Fetch(ctx, rawURL)
	if err != nil {
		fmt.Printf("preview unavailable: %v\n", err)
		return
	}
	clean := linkpreview.SanitizePreview(preview)
	fmt.Printf("%s — %s (%s)\n", clean.Title, clean.Description, clean.ImageURL)
}
```
