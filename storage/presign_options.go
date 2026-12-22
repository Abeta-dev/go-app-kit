// SPDX-License-Identifier: MIT

package storage

import (
	"context"
	"path"
	"strings"
	"time"
	"unicode"

	"github.com/abeta-dev/go-libs/httputil"
)

// PresignOptions configures optional signed HTTP response header overrides on presigned GET URLs.
type PresignOptions struct {
	Filename    string
	Attachment  bool
	ContentType string
}

// OptionPresignGetter is an optional capability interface implemented by Store backends
// that support generating presigned GET URLs with response header overrides.
type OptionPresignGetter interface {
	PresignGetWithOptions(ctx context.Context, key string, ttl time.Duration, opts PresignOptions) (PresignedURL, error)
}

// PresignedRequest describes a presigned HTTP request together with the exact HTTP
// headers that the client must send for signature verification.
type PresignedRequest struct {
	URL       string
	Method    string
	ExpiresAt time.Time
	Signature string
	Headers   map[string]string
}

// LengthPresignPutter is an optional capability interface implemented by Store backends
// that support generating Content-Length-bound presigned PUT requests.
type LengthPresignPutter interface {
	PresignPutWithLength(ctx context.Context, key, contentType string, contentLength int64, ttl time.Duration) (PresignedRequest, error)
}

type rawLengthPresignPutter interface {
	PresignPutLengthRequest(ctx context.Context, key, contentType string, contentLength int64, ttl time.Duration) (PresignedURL, map[string]string, error)
}

// PresignPutOptions configures presigned PUT URL generation with optional exact
// Content-Length signing, browser fetch()-safe Content-Length header omission,
// and optional signed Cache-Control binding.
type PresignPutOptions struct {
	ContentType             string
	ContentLength           int64
	CacheControl            string
	OmitContentLengthHeader bool
}

// OptionPresignPutter is an optional capability interface implemented by Store backends
// that support generating presigned PUT requests with PresignPutOptions.
type OptionPresignPutter interface {
	PresignPutWithOptions(ctx context.Context, key string, ttl time.Duration, opts PresignPutOptions) (PresignedRequest, error)
}

type rawOptionPresignPutter interface {
	PresignPutOptionRequest(ctx context.Context, key, contentType string, contentLength int64, cacheControl string, omitContentLengthHeader bool, ttl time.Duration) (PresignedURL, map[string]string, error)
}

// PresignedPost describes a policy-constrained HTTP POST upload form (such as an S3 POST policy).
type PresignedPost struct {
	URL       string
	FormData  map[string]string
	ExpiresAt time.Time
}

// PostPresigner is an optional capability interface implemented by Store backends
// that support generating policy-constrained HTTP POST upload forms.
type PostPresigner interface {
	PresignPost(ctx context.Context, key, contentType string, minBytes, maxBytes int64, ttl time.Duration) (PresignedPost, error)
}

type rawPostPresigner interface {
	PresignPostForm(ctx context.Context, key, contentType string, minBytes, maxBytes int64, ttl time.Duration) (string, map[string]string, time.Time, error)
}

// PresignGetWithOptions generates an HMAC-SHA256 signed presigned GET URL with optional
// RFC 5987 Content-Disposition ("attachment; filename=\"...\"" + UTF-8 filename* for non-ASCII)
// and response-content-type query parameters cryptographically bound inside the canonical signature.
//
// URLs returned by PresignGetWithOptions are verifiable via VerifyPresignedURL as well as
// (*MemoryStore).VerifyPresignedURL and (*LocalStore).VerifyPresignedURL.
func PresignGetWithOptions(baseURL, key string, expiry time.Duration, secret []byte, opts PresignOptions) (string, error) {
	validatedBaseURL, err := validateBaseURL(baseURL)
	if err != nil {
		return "", err
	}
	res, err := presignGetWithOptions(context.Background(), validatedBaseURL, secret, time.Now, key, expiry, opts)
	if err != nil {
		return "", err
	}
	return res.URL, nil
}

func buildContentDisposition(filename string, attachment bool) string {
	cleanName := sanitizeDispositionFilename(filename)
	if cleanName == "" {
		if attachment {
			return "attachment"
		}
		return ""
	}
	dispType := "inline"
	if attachment {
		dispType = "attachment"
	}
	return httputil.FormatContentDisposition(dispType, cleanName, "")
}

func isUnsafeHeaderRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
}

func sanitizeDispositionFilename(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if isUnsafeHeaderRune(r) || r == '"' || r == '\'' || r == ';' {
			continue
		}
		if r == '\\' {
			b.WriteByte('/')
			continue
		}
		b.WriteRune(r)
	}
	cleaned := strings.TrimSpace(b.String())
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

func sanitizeHeaderValue(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if isUnsafeHeaderRune(r) {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
