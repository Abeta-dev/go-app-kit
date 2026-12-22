// Package linkpreview provides an SSRF-hardened OpenGraph, Twitter Card, and
// HTML metadata fetcher (Fetcher / HTTPFetcher / CachedFetcher), persisted
// preview sanitization (SanitizePreview), and prose URL extraction
// (ExtractFirstURL) built atop github.com/abeta-dev/go-libs/urlguard and the
// Go standard library.
//
// Security and resource invariants:
//   - Initial URLs, every redirect hop, TCP dial IP resolution (DNS rebinding
//     defense via urlguard.SafeDialFunc, including custom dialers supplied via
//     WithDialFunc), and extracted CanonicalURL, ImageURL, and FaviconURL
//     fields are strictly validated against SSRF and non-HTTP(S) schemes
//     (blocking javascript:, data:, file:, private/loopback/metadata IPs, and
//     single-label internal hostnames).
//   - Login-walled or opted-out domains can be bypassed after URL validation
//     via WithSkipHosts or WithHostPolicy, returning sanitized domain-only
//     fallback previews without making an outbound network call.
//   - CachedFetcher wraps any Fetcher with bounded LRU positive/negative TTL
//     caching and context-aware singleflight request coalescing.
//   - Sensitive headers (Authorization, Cookie, Proxy-Authorization) are
//     stripped across redirects, and ambient HTTP proxy environment variables
//     are disabled on the default transport.
//   - Response bodies are strictly bounded by WithMaxBodyBytes (default 256 KiB)
//     and stop reading immediately upon encountering </head>.
package linkpreview
