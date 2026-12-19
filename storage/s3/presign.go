package s3

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/abeta-dev/go-app-kit/storage"
	"github.com/minio/minio-go/v7"
)

const (
	minPresignTTL = time.Second
	maxPresignTTL = 7 * 24 * time.Hour
)

// PresignedRequest describes a SigV4 presigned HTTP request together with the
// exact headers that the uploading client must include for signature verification.
type PresignedRequest struct {
	URL       string
	Method    string
	ExpiresAt time.Time
	Signature string
	Headers   map[string]string
}

// PresignedPost describes a SigV4 policy-constrained S3 POST upload form.
type PresignedPost struct {
	URL       string
	FormData  map[string]string
	ExpiresAt time.Time
}

func validateTTL(ttl time.Duration) error {
	if ttl < minPresignTTL || ttl > maxPresignTTL {
		return storage.ErrInvalidExpiry
	}
	return nil
}

func extractSigV4Signature(u *url.URL) string {
	return u.Query().Get("X-Amz-Signature")
}

// PresignGet generates a SigV4 presigned GET URL bounded by ttl (1s..7d).
func (s *Store) PresignGet(ctx context.Context, key string, ttl time.Duration) (storage.PresignedURL, error) {
	return s.PresignGetWithOptions(ctx, key, ttl, storage.PresignOptions{})
}

// PresignGetWithOptions generates a SigV4 presigned GET URL with optional sanitized
// response-content-disposition and response-content-type query overrides.
func (s *Store) PresignGetWithOptions(ctx context.Context, key string, ttl time.Duration, opts storage.PresignOptions) (storage.PresignedURL, error) {
	if err := ctx.Err(); err != nil {
		return storage.PresignedURL{}, err
	}
	if err := storage.ValidateKey(key); err != nil {
		return storage.PresignedURL{}, err
	}
	if err := validateTTL(ttl); err != nil {
		return storage.PresignedURL{}, err
	}

	reqParams := make(url.Values)
	if disp := buildContentDisposition(opts.Filename, opts.Attachment); disp != "" {
		reqParams.Set("response-content-disposition", disp)
	}
	if ct := sanitizeHeaderValue(opts.ContentType); ct != "" {
		reqParams.Set("response-content-type", ct)
	}

	expiresAt := s.now().UTC().Add(ttl)
	u, err := s.api.PresignedGetObject(ctx, s.bucket, s.fullKey(key), ttl, reqParams)
	if err != nil {
		return storage.PresignedURL{}, mapS3Error(err)
	}

	return storage.PresignedURL{
		URL:       u.String(),
		Method:    http.MethodGet,
		ExpiresAt: expiresAt,
		Signature: extractSigV4Signature(u),
	}, nil
}

// PresignPut generates a SigV4 presigned PUT URL bound to key and Content-Type.
// Use PresignPutWithLength to also bind an exact Content-Length header in the signature.
func (s *Store) PresignPut(ctx context.Context, key, contentType string, ttl time.Duration) (storage.PresignedURL, error) {
	req, err := s.presignPut(ctx, key, contentType, -1, ttl)
	if err != nil {
		return storage.PresignedURL{}, err
	}
	return storage.PresignedURL{
		URL:       req.URL,
		Method:    req.Method,
		ExpiresAt: req.ExpiresAt,
		Signature: req.Signature,
	}, nil
}

// PresignPutWithLength generates a SigV4 presigned PUT URL whose canonical signature
// binds both Content-Type and an exact Content-Length (0 <= contentLength <= maxObjectBytes).
// Uploading clients must transmit the returned Headers verbatim.
func (s *Store) PresignPutWithLength(ctx context.Context, key, contentType string, contentLength int64, ttl time.Duration) (PresignedRequest, error) {
	if contentLength < 0 {
		return PresignedRequest{}, ErrInvalidContentLength
	}
	if contentLength > s.maxObjectBytes {
		return PresignedRequest{}, storage.ErrObjectTooLarge
	}
	return s.presignPut(ctx, key, contentType, contentLength, ttl)
}

func (s *Store) presignPut(ctx context.Context, key, contentType string, contentLength int64, ttl time.Duration) (PresignedRequest, error) {
	if err := ctx.Err(); err != nil {
		return PresignedRequest{}, err
	}
	if err := storage.ValidateKey(key); err != nil {
		return PresignedRequest{}, err
	}
	if hasControlChar(contentType) {
		return PresignedRequest{}, storage.ErrEmptyContentType
	}
	trimmedCT := strings.TrimSpace(contentType)
	if trimmedCT == "" {
		return PresignedRequest{}, storage.ErrEmptyContentType
	}
	if err := validateTTL(ttl); err != nil {
		return PresignedRequest{}, err
	}

	headers := make(http.Header)
	headers.Set("Content-Type", trimmedCT)
	clientHeaders := map[string]string{
		"Content-Type": trimmedCT,
	}
	if contentLength >= 0 {
		lenStr := strconv.FormatInt(contentLength, 10)
		headers.Set("Content-Length", lenStr)
		clientHeaders["Content-Length"] = lenStr
	}

	expiresAt := s.now().UTC().Add(ttl)
	u, err := s.api.PresignHeader(ctx, http.MethodPut, s.bucket, s.fullKey(key), ttl, nil, headers)
	if err != nil {
		return PresignedRequest{}, mapS3Error(err)
	}

	return PresignedRequest{
		URL:       u.String(),
		Method:    http.MethodPut,
		ExpiresAt: expiresAt,
		Signature: extractSigV4Signature(u),
		Headers:   clientHeaders,
	}, nil
}

// PresignPost generates a SigV4 POST policy constrained to the exact key, exact
// Content-Type, expiration TTL (1s..7d), and byte range [minBytes, maxBytes]
// (bounded by maxObjectBytes).
func (s *Store) PresignPost(ctx context.Context, key, contentType string, minBytes, maxBytes int64, ttl time.Duration) (PresignedPost, error) {
	if err := ctx.Err(); err != nil {
		return PresignedPost{}, err
	}
	if err := storage.ValidateKey(key); err != nil {
		return PresignedPost{}, err
	}
	if hasControlChar(contentType) {
		return PresignedPost{}, storage.ErrEmptyContentType
	}
	trimmedCT := strings.TrimSpace(contentType)
	if trimmedCT == "" {
		return PresignedPost{}, storage.ErrEmptyContentType
	}
	if minBytes < 0 || maxBytes <= 0 || minBytes > maxBytes {
		return PresignedPost{}, ErrInvalidContentLength
	}
	if maxBytes > s.maxObjectBytes {
		return PresignedPost{}, storage.ErrObjectTooLarge
	}
	if err := validateTTL(ttl); err != nil {
		return PresignedPost{}, err
	}

	expiresAt := s.now().UTC().Add(ttl)
	policy := minio.NewPostPolicy()
	// minio.PostPolicy setters only error on empty/malformed values already guarded above.
	_ = policy.SetBucket(s.bucket)
	_ = policy.SetKey(s.fullKey(key))
	_ = policy.SetContentType(trimmedCT)
	_ = policy.SetContentLengthRange(minBytes, maxBytes)
	_ = policy.SetExpires(expiresAt)

	u, formData, err := s.api.PresignedPostPolicy(ctx, policy)
	if err != nil {
		return PresignedPost{}, mapS3Error(err)
	}

	return PresignedPost{
		URL:       u.String(),
		FormData:  maps.Clone(formData),
		ExpiresAt: expiresAt,
	}, nil
}

func buildContentDisposition(filename string, attachment bool) string {
	cleanName := sanitizeDispositionFilename(filename)
	if attachment {
		if cleanName != "" {
			return fmt.Sprintf("attachment; filename=%q", cleanName)
		}
		return "attachment"
	}
	if cleanName != "" {
		return fmt.Sprintf("inline; filename=%q", cleanName)
	}
	return ""
}

func isUnsafeHeaderRune(r rune) bool {
	return unicode.IsControl(r) ||
		(r >= 0x202a && r <= 0x202e) ||
		(r >= 0x2066 && r <= 0x2069)
}

func sanitizeDispositionFilename(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if isUnsafeHeaderRune(r) || r == '"' || r == ';' {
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
	if base == "" || base == "." || base == ".." || base == "/" {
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
