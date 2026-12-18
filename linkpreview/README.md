# `linkpreview`

SSRF-hardened OpenGraph, Twitter Card, and HTML link metadata fetcher (`Fetcher`, `HTTPFetcher`) built atop `github.com/abeta-dev/go-libs/urlguard` and the Go standard library.

---

## When to Use

- **Chat, Feed & Rich Link Cards**: Safely extract `Title`, `Description`, `ImageURL`, `SiteName`, `CanonicalURL`, and `FaviconURL` from user-submitted URLs without exposing internal infrastructure to SSRF.
- **Defense-in-Depth URL Hygiene**: Validates the target URL (supporting HTTPS-only via `WithURLGuardOptions(urlguard.WithAllowedSchemes("https"))`), every redirect hop (stripping `Authorization`, `Cookie`, and `Proxy-Authorization` headers), DNS-resolved dial targets (`urlguard.SafeDialContext`, failing closed on non-`*http.Transport` custom transports and clearing `Proxy`, `Dial`, `DialTLS`, and `DialTLSContext` on cloned `*http.Transport` instances), and extracted relative/absolute `CanonicalURL`, `ImageURL`, and `FaviconURL` values (blocking `javascript:`, `data:`, `file:`, private/loopback/metadata IPs, and single-label internal hostnames).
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

	fetcher, err := linkpreview.NewFetcher(
		linkpreview.WithTimeout(4*time.Second),
		linkpreview.WithMaxBodyBytes(256*1024),
		linkpreview.WithMaxRedirects(5),
	)
	if err != nil {
		panic(err)
	}

	preview, err := fetcher.Fetch(ctx, "https://example.com")
	if err != nil {
		fmt.Printf("preview unavailable: %v\n", err)
		return
	}
	fmt.Printf("%s — %s (%s)\n", preview.Title, preview.Description, preview.ImageURL)
}
```
