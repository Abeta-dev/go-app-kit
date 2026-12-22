// SPDX-License-Identifier: MIT

package s3

import (
	"net/url"
	"path"
	"strings"
	"unicode"

	"github.com/abeta-dev/go-app-kit/storage"
	"github.com/abeta-dev/go-libs/httputil"
)

const maxCacheControlBytes = 1024

// forbiddenMetadataHeaders blocks standard HTTP and S3 control headers that minio-go
// promotes out of UserMetadata into top-level HTTP request headers.
var forbiddenMetadataHeaders = map[string]struct{}{
	"authorization":       {},
	"cache-control":       {},
	"connection":          {},
	"content-disposition": {},
	"content-encoding":    {},
	"content-language":    {},
	"content-length":      {},
	"content-md5":         {},
	"content-type":        {},
	"cookie":              {},
	"date":                {},
	"expect":              {},
	"expires":             {},
	"host":                {},
	"proxy-authorization": {},
	"set-cookie":          {},
	"transfer-encoding":   {},
}

func isUnsafeHeaderRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
}

func hasUnsafeHeaderRune(s string) bool {
	return strings.IndexFunc(s, isUnsafeHeaderRune) >= 0
}

func validateContentType(raw string) (string, error) {
	if hasUnsafeHeaderRune(raw) {
		return "", storage.ErrEmptyContentType
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", storage.ErrEmptyContentType
	}
	return trimmed, nil
}

func validateCacheControl(raw string) (string, error) {
	if len(raw) > maxCacheControlBytes {
		return "", ErrInvalidCacheControl
	}
	for i := range len(raw) {
		if raw[i] < 0x20 || raw[i] > 0x7e {
			return "", ErrInvalidCacheControl
		}
	}
	return strings.TrimSpace(raw), nil
}

// isHTTPToken reports whether s is a non-empty RFC 7230 HTTP token (tchar+).
func isHTTPToken(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		b := s[i]
		isAlpha := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
		isDigit := b >= '0' && b <= '9'
		if isAlpha || isDigit {
			continue
		}
		switch b {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}

func isSafeUserMetadataKey(lk string) bool {
	if !isHTTPToken(lk) || lk == sha256MetaKey ||
		strings.HasPrefix(lk, "x-amz-") ||
		strings.HasPrefix(lk, "x-minio-") {
		return false
	}
	_, blocked := forbiddenMetadataHeaders[lk]
	return !blocked
}

// sanitizeUserMetadata validates and normalizes caller metadata before S3 PutObject.
// It rejects control/BiDi runes, invalid RFC 7230 token keys, standard HTTP headers,
// x-amz-* / x-minio-* headers (preventing minio-go ACL/header promotion), reserved
// sha256 keys (preventing digest poisoning), and case-insensitive duplicate keys.
func sanitizeUserMetadata(in map[string]string) (map[string]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		if hasUnsafeHeaderRune(v) {
			return nil, ErrInvalidMetadata
		}
		lk := strings.ToLower(k)
		if !isSafeUserMetadataKey(lk) {
			return nil, ErrInvalidMetadata
		}
		if _, dup := out[lk]; dup {
			return nil, ErrInvalidMetadata
		}
		out[lk] = v
	}
	return out, nil
}

func cleanHeaderValue(raw string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if isUnsafeHeaderRune(r) {
			return -1
		}
		return r
	}, raw))
}

func validateBucketName(raw string) (string, error) {
	if hasUnsafeHeaderRune(raw) {
		return "", ErrEmptyBucket
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" ||
		strings.ContainsAny(trimmed, "/\\?#") ||
		strings.Contains(trimmed, "..") ||
		strings.IndexFunc(trimmed, unicode.IsSpace) >= 0 {
		return "", ErrEmptyBucket
	}
	return trimmed, nil
}

func cleanDispositionFilename(raw string) string {
	cleaned := strings.TrimSpace(strings.Map(func(r rune) rune {
		switch {
		case isUnsafeHeaderRune(r) || r == '"' || r == '\'' || r == ';':
			return -1
		case r == '\\':
			return '/'
		default:
			return r
		}
	}, raw))
	if cleaned == "" {
		return ""
	}
	base := strings.TrimSpace(path.Base(cleaned))
	for strings.Contains(base, "..") {
		base = strings.ReplaceAll(base, "..", "")
	}
	base = strings.Trim(base, " .")
	if base == "" || base == "/" {
		return ""
	}
	return base
}

func formatContentDisposition(filename string, attachment bool) string {
	clean := cleanDispositionFilename(filename)
	if clean == "" {
		if attachment {
			return "attachment"
		}
		return ""
	}
	dispType := "inline"
	if attachment {
		dispType = "attachment"
	}
	return httputil.FormatContentDisposition(dispType, clean, "")
}

func escapePathSegments(p string) string {
	segments := strings.Split(p, "/")
	for i, seg := range segments {
		segments[i] = url.PathEscape(seg)
	}
	return strings.Join(segments, "/")
}
