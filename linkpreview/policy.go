package linkpreview

import (
	"fmt"
	"mime"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/abeta-dev/go-libs/urlguard"
)

type skipHostRedirectError struct {
	fallback Preview
}

func (e *skipHostRedirectError) Error() string {
	return "linkpreview: redirect target skipped by host policy"
}

// SanitizePreview sanitizes a persisted or client-supplied Preview by trimming
// and collapsing whitespace, stripping control and Unicode BiDi override/isolate
// runes, clamping Title/SiteName to DefaultMaxTitleLength and Description to
// DefaultMaxDescriptionLength, normalizing ContentType, and validating URL,
// CanonicalURL, ImageURL, and FaviconURL as safe http/https URLs (clearing
// unsafe javascript:/data:/vbscript:/file: schemes, invalid UTF-8, and blocked
// private/internal hosts).
func SanitizePreview(p Preview) Preview {
	return sanitizePreviewWith(p, DefaultMaxTitleLength, DefaultMaxDescriptionLength, sanitizeDefaultURL)
}

func sanitizePreviewWith(p Preview, maxTitleLen, maxDescLen int, cleanURL func(string) string) Preview {
	return Preview{
		URL:          cleanURL(p.URL),
		CanonicalURL: cleanURL(p.CanonicalURL),
		Title:        sanitizeText(p.Title, maxTitleLen),
		Description:  sanitizeText(p.Description, maxDescLen),
		ImageURL:     cleanURL(p.ImageURL),
		SiteName:     sanitizeText(p.SiteName, maxTitleLen),
		FaviconURL:   cleanURL(p.FaviconURL),
		ContentType:  sanitizeContentType(p.ContentType),
	}
}

func sanitizeDefaultURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !utf8.ValidString(trimmed) || containsUnsafeTextRune(trimmed) {
		return ""
	}
	return urlguard.Clean(trimmed, defaultSanitizeGuardOpts...)
}

func sanitizeContentType(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !utf8.ValidString(trimmed) || containsUnsafeTextRune(trimmed) {
		return ""
	}
	mediaType, _, err := mime.ParseMediaType(trimmed)
	if err != nil || mediaType == "" {
		return ""
	}
	return strings.ToLower(mediaType)
}

func normalizeSkipHosts(rawHosts []string) ([]string, error) {
	if len(rawHosts) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(rawHosts))
	out := make([]string, 0, len(rawHosts))
	for _, raw := range rawHosts {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		host, ok := normalizeSkipHostEntry(trimmed)
		if !ok {
			return nil, fmt.Errorf("%w: invalid skip host %q", ErrInvalidConfig, raw)
		}
		if _, dup := seen[host]; dup {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, host)
	}
	return out, nil
}

func normalizeSkipHostEntry(trimmed string) (string, bool) {
	if !utf8.ValidString(trimmed) || containsUnsafeTextRune(trimmed) {
		return "", false
	}
	lower := strings.ToLower(trimmed)
	ipCand := lower
	if strings.HasPrefix(ipCand, "[") && strings.HasSuffix(ipCand, "]") {
		ipCand = ipCand[1 : len(ipCand)-1]
	}
	if ip, err := netip.ParseAddr(ipCand); err == nil {
		if ip.Zone() != "" {
			return "", false
		}
		return ip.Unmap().String(), true
	}

	host := strings.TrimPrefix(lower, ".")
	host = strings.TrimSuffix(host, ".")
	if !isValidSkipDomain(host) {
		return "", false
	}
	return host, true
}

func isValidSkipDomain(host string) bool {
	if host == "" || len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	var lastLabel string
	for label := range strings.SplitSeq(host, ".") {
		if !isValidSkipDomainLabel(label) {
			return false
		}
		lastLabel = label
	}
	return !isAllASCIIDigits(lastLabel)
}

func isAllASCIIDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isValidSkipDomainLabel(label string) bool {
	if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, r := range label {
		if r < 0x80 {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
			continue
		}
		if unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func formatCanonicalHostPort(host, port string) string {
	switch {
	case port != "":
		return net.JoinHostPort(host, port)
	case strings.Contains(host, ":"):
		return "[" + host + "]"
	default:
		return host
	}
}

func canonicalURLCopy(u *url.URL) *url.URL {
	cp := *u
	cp.Scheme = strings.ToLower(cp.Scheme)
	host := strings.ToLower(strings.TrimSuffix(cp.Hostname(), "."))
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
	}
	cp.Host = formatCanonicalHostPort(host, cp.Port())
	return &cp
}

func (f *HTTPFetcher) evaluateHostPolicy(targetURL *url.URL) (Preview, bool) {
	host := strings.ToLower(strings.TrimSuffix(targetURL.Hostname(), "."))
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
	}
	if f.hostPolicy != nil {
		if skip, fallback := f.hostPolicy(host); skip {
			return f.sanitizeFallbackPreview(fallback, targetURL, host), true
		}
	}
	if f.matchesSkipHost(host) {
		return Preview{
			URL:      targetURL.String(),
			SiteName: sanitizeText(host, f.maxTitleLen),
		}, true
	}
	return Preview{}, false
}

func (f *HTTPFetcher) sanitizeFallbackPreview(fallback Preview, targetURL *url.URL, host string) Preview {
	sanitized := sanitizePreviewWith(fallback, f.maxTitleLen, f.maxDescLen, f.validateURLString)
	if sanitized.URL == "" {
		sanitized.URL = targetURL.String()
	}
	if sanitized.SiteName == "" {
		sanitized.SiteName = sanitizeText(host, f.maxTitleLen)
	}
	return sanitized
}

func (f *HTTPFetcher) validateURLString(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !utf8.ValidString(trimmed) || containsUnsafeTextRune(trimmed) {
		return ""
	}
	validated, err := f.validateTargetURL(trimmed)
	if err != nil {
		return ""
	}
	return validated.String()
}

func (f *HTTPFetcher) matchesSkipHost(host string) bool {
	_, hostIsIP := netip.ParseAddr(host)
	for _, pattern := range f.skipHosts {
		if host == pattern {
			return true
		}
		if hostIsIP == nil {
			continue
		}
		if _, patIsIP := netip.ParseAddr(pattern); patIsIP == nil {
			continue
		}
		if len(host) > len(pattern) &&
			host[len(host)-len(pattern)-1] == '.' &&
			strings.HasSuffix(host, pattern) {
			return true
		}
	}
	return false
}
