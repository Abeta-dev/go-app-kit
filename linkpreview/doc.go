// Package linkpreview provides an SSRF-hardened OpenGraph, Twitter Card, and
// HTML metadata fetcher (Fetcher / HTTPFetcher) built atop
// github.com/abeta-dev/go-libs/urlguard and the Go standard library.
//
// Security and resource invariants:
//   - Initial URLs, every redirect hop, TCP dial IP resolution (DNS rebinding
//     defense via urlguard.SafeDialContext), and extracted CanonicalURL,
//     ImageURL, and FaviconURL fields are strictly validated against SSRF and
//     non-HTTP(S) schemes (blocking javascript:, data:, file:, private/loopback/
//     metadata IPs, and single-label internal hostnames).
//   - Sensitive headers (Authorization, Cookie, Proxy-Authorization) are
//     stripped across redirects, and ambient HTTP proxy environment variables
//     are disabled on the default transport.
//   - Response bodies are strictly bounded by WithMaxBodyBytes (default 256 KiB)
//     and stop reading immediately upon encountering </head>.
package linkpreview
