// SPDX-License-Identifier: MIT

package s3

import (
	"context"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/abeta-dev/go-app-kit/storage"
	"github.com/minio/minio-go/v7"
)

const (
	minPresignTTL = time.Second
	maxPresignTTL = 7 * 24 * time.Hour
)

// PresignedRequest is a type alias for storage.PresignedRequest describing a SigV4
// presigned HTTP request together with the exact headers the uploading client must send.
type PresignedRequest = storage.PresignedRequest

// PresignPutOptions is a type alias for storage.PresignPutOptions configuring SigV4
// presigned PUT URL generation via PresignPutWithOptions.
//
// ContentType is required and always bound into X-Amz-SignedHeaders. When ContentLength > 0,
// exact Content-Length (<= maxObjectBytes) is also bound into X-Amz-SignedHeaders.
// Set OmitContentLengthHeader to true for browser fetch() / XHR uploads where "Content-Length"
// is a Fetch-forbidden header set automatically by the browser: SigV4 still binds the exact
// Content-Length while PresignedRequest.Headers omits "Content-Length". Optional CacheControl,
// when non-empty, is validated, signed into X-Amz-SignedHeaders, and included in Headers.
type PresignPutOptions = storage.PresignPutOptions

// PresignedPost is a type alias for storage.PresignedPost describing a SigV4
// policy-constrained S3 POST upload form.
type PresignedPost = storage.PresignedPost

func validateTTL(ttl time.Duration) error {
	if ttl < minPresignTTL || ttl > maxPresignTTL {
		return storage.ErrInvalidExpiry
	}
	return nil
}

func extractSigV4Signature(u *url.URL) string {
	return u.Query().Get("X-Amz-Signature")
}

func (s *Store) formatPresignedURL(u *url.URL) (string, error) {
	if s.presignURLRewriter != nil {
		cloned := *u
		if rewritten := strings.TrimSpace(s.presignURLRewriter(&cloned)); rewritten != "" {
			if hasUnsafeHeaderRune(rewritten) {
				return "", storage.ErrInvalidBaseURL
			}
			parsed, err := url.Parse(rewritten)
			if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil {
				return "", storage.ErrInvalidBaseURL
			}
			return rewritten, nil
		}
	}
	return u.String(), nil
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
	if disp := formatContentDisposition(opts.Filename, opts.Attachment); disp != "" {
		reqParams.Set("response-content-disposition", disp)
	}
	if ct := cleanHeaderValue(opts.ContentType); ct != "" {
		reqParams.Set("response-content-type", ct)
	}

	expiresAt := s.now().UTC().Add(ttl)
	u, err := s.api.PresignedGetObject(ctx, s.bucket, s.fullKey(key), ttl, reqParams)
	if err != nil {
		return storage.PresignedURL{}, mapS3Error(err)
	}

	formattedURL, err := s.formatPresignedURL(u)
	if err != nil {
		return storage.PresignedURL{}, err
	}

	return storage.PresignedURL{
		URL:       formattedURL,
		Method:    http.MethodGet,
		ExpiresAt: expiresAt,
		Signature: extractSigV4Signature(u),
	}, nil
}

// PresignPut generates a SigV4 presigned PUT URL bound to key and Content-Type.
// Because Content-Type is included in X-Amz-SignedHeaders, uploading clients MUST send
// the exact same Content-Type HTTP header or S3 will reject the request with SignatureDoesNotMatch.
// Use PresignPutWithLength or PresignPutWithOptions to also bind an exact Content-Length header
// and receive the required headers map explicitly.
func (s *Store) PresignPut(ctx context.Context, key, contentType string, ttl time.Duration) (storage.PresignedURL, error) {
	req, err := s.presignPut(ctx, key, contentType, -1, "", false, ttl)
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
// Uploading clients must transmit the returned Headers verbatim. Works across AWS S3,
// Cloudflare R2, and MinIO. For browser fetch() callers that cannot set the forbidden
// "Content-Length" header manually, use PresignPutWithOptions with OmitContentLengthHeader: true.
func (s *Store) PresignPutWithLength(ctx context.Context, key, contentType string, contentLength int64, ttl time.Duration) (PresignedRequest, error) {
	if err := ctx.Err(); err != nil {
		return PresignedRequest{}, err
	}
	if contentLength < 0 {
		return PresignedRequest{}, ErrInvalidContentLength
	}
	if contentLength > s.maxObjectBytes {
		return PresignedRequest{}, storage.ErrObjectTooLarge
	}
	return s.presignPut(ctx, key, contentType, contentLength, "", false, ttl)
}

// PresignPutWithOptions generates a SigV4 presigned PUT URL with optional exact Content-Length
// binding, browser fetch()-safe Content-Length header omission (OmitContentLengthHeader), and
// optional signed Cache-Control header binding.
func (s *Store) PresignPutWithOptions(ctx context.Context, key string, ttl time.Duration, opts PresignPutOptions) (PresignedRequest, error) {
	if err := ctx.Err(); err != nil {
		return PresignedRequest{}, err
	}
	if opts.ContentLength < 0 {
		return PresignedRequest{}, ErrInvalidContentLength
	}
	if opts.ContentLength > s.maxObjectBytes {
		return PresignedRequest{}, storage.ErrObjectTooLarge
	}
	cl := int64(-1)
	if opts.ContentLength > 0 {
		cl = opts.ContentLength
	}
	return s.presignPut(ctx, key, opts.ContentType, cl, opts.CacheControl, opts.OmitContentLengthHeader, ttl)
}

func (s *Store) presignPut(
	ctx context.Context,
	key, contentType string,
	contentLength int64,
	cacheControl string,
	omitContentLengthHeader bool,
	ttl time.Duration,
) (PresignedRequest, error) {
	if err := ctx.Err(); err != nil {
		return PresignedRequest{}, err
	}
	if err := storage.ValidateKey(key); err != nil {
		return PresignedRequest{}, err
	}
	trimmedCT, err := validateContentType(contentType)
	if err != nil {
		return PresignedRequest{}, err
	}
	trimmedCC, err := validateCacheControl(cacheControl)
	if err != nil {
		return PresignedRequest{}, err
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
		if !omitContentLengthHeader {
			clientHeaders["Content-Length"] = lenStr
		}
	}
	if trimmedCC != "" {
		headers.Set("Cache-Control", trimmedCC)
		clientHeaders["Cache-Control"] = trimmedCC
	}

	expiresAt := s.now().UTC().Add(ttl)
	u, err := s.api.PresignHeader(ctx, http.MethodPut, s.bucket, s.fullKey(key), ttl, nil, headers)
	if err != nil {
		return PresignedRequest{}, mapS3Error(err)
	}

	formattedURL, err := s.formatPresignedURL(u)
	if err != nil {
		return PresignedRequest{}, err
	}

	return PresignedRequest{
		URL:       formattedURL,
		Method:    http.MethodPut,
		ExpiresAt: expiresAt,
		Signature: extractSigV4Signature(u),
		Headers:   clientHeaders,
	}, nil
}

func buildPostPolicy(bucket, key, contentType string, minBytes, maxBytes int64, expiresAt time.Time) (*minio.PostPolicy, error) {
	policy := minio.NewPostPolicy()
	for _, err := range []error{
		policy.SetBucket(bucket),
		policy.SetKey(key),
		policy.SetContentType(contentType),
		policy.SetContentLengthRange(minBytes, maxBytes),
		policy.SetExpires(expiresAt),
	} {
		if err != nil {
			return nil, err
		}
	}
	return policy, nil
}

// PresignPost generates a SigV4 POST policy constrained to the exact key, exact
// Content-Type, expiration TTL (1s..7d), and byte range [minBytes, maxBytes]
// (bounded by maxObjectBytes).
//
// Cloudflare R2 compatibility: Cloudflare R2 does NOT support S3 Presigned POST
// (PresignedPostPolicy). Calling PresignPost on an R2 endpoint (or nil/uninitialized
// Store where SupportsPresignPost() == false) fails closed with
// storage.ErrUnsupportedOperation; use PresignPutWithOptions or PresignPutWithLength instead.
//
// Clock parity: minio-go always stamps SigV4 x-amz-date using wall-clock time.Now().UTC().
// Leave WithClock unset in production so policy expiration and ExpiresAt match the SigV4
// signing timestamp; WithClock is intended for deterministic unit tests.
func (s *Store) PresignPost(ctx context.Context, key, contentType string, minBytes, maxBytes int64, ttl time.Duration) (PresignedPost, error) {
	if err := ctx.Err(); err != nil {
		return PresignedPost{}, err
	}
	if !s.SupportsPresignPost() {
		return PresignedPost{}, storage.ErrUnsupportedOperation
	}
	if err := storage.ValidateKey(key); err != nil {
		return PresignedPost{}, err
	}
	trimmedCT, err := validateContentType(contentType)
	if err != nil {
		return PresignedPost{}, err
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
	policy, err := buildPostPolicy(s.bucket, s.fullKey(key), trimmedCT, minBytes, maxBytes, expiresAt)
	if err != nil {
		return PresignedPost{}, err
	}

	u, formData, err := s.api.PresignedPostPolicy(ctx, policy)
	if err != nil {
		return PresignedPost{}, mapS3Error(err)
	}

	formattedURL, err := s.formatPresignedURL(u)
	if err != nil {
		return PresignedPost{}, err
	}

	return PresignedPost{
		URL:       formattedURL,
		FormData:  maps.Clone(formData),
		ExpiresAt: expiresAt,
	}, nil
}

// PresignPutLengthRequest is retained as a backwards-compatible structural presign bridge
// for callers compiled against earlier root releases. Direct *Store callers should prefer
// PresignPutWithLength, which now satisfies storage.LengthPresignPutter directly.
func (s *Store) PresignPutLengthRequest(ctx context.Context, key, contentType string, contentLength int64, ttl time.Duration) (storage.PresignedURL, map[string]string, error) {
	req, err := s.PresignPutWithLength(ctx, key, contentType, contentLength, ttl)
	if err != nil {
		return storage.PresignedURL{}, nil, err
	}
	return storage.PresignedURL{
		URL:       req.URL,
		Method:    req.Method,
		ExpiresAt: req.ExpiresAt,
		Signature: req.Signature,
	}, req.Headers, nil
}

// PresignPutOptionRequest is retained as a backwards-compatible structural presign bridge
// for callers compiled against earlier root releases. Direct *Store callers should prefer
// PresignPutWithOptions, which now satisfies storage.OptionPresignPutter directly.
func (s *Store) PresignPutOptionRequest(
	ctx context.Context,
	key, contentType string,
	contentLength int64,
	cacheControl string,
	omitContentLengthHeader bool,
	ttl time.Duration,
) (storage.PresignedURL, map[string]string, error) {
	req, err := s.PresignPutWithOptions(ctx, key, ttl, PresignPutOptions{
		ContentType:             contentType,
		ContentLength:           contentLength,
		CacheControl:            cacheControl,
		OmitContentLengthHeader: omitContentLengthHeader,
	})
	if err != nil {
		return storage.PresignedURL{}, nil, err
	}
	return storage.PresignedURL{
		URL:       req.URL,
		Method:    req.Method,
		ExpiresAt: req.ExpiresAt,
		Signature: req.Signature,
	}, req.Headers, nil
}

// PresignPostForm is retained as a backwards-compatible structural presign bridge for
// callers compiled against earlier root releases. Direct *Store callers should prefer
// PresignPost, which now satisfies storage.PostPresigner directly.
func (s *Store) PresignPostForm(ctx context.Context, key, contentType string, minBytes, maxBytes int64, ttl time.Duration) (postURL string, formData map[string]string, expiresAt time.Time, err error) {
	post, err := s.PresignPost(ctx, key, contentType, minBytes, maxBytes, ttl)
	if err != nil {
		return "", nil, time.Time{}, err
	}
	return post.URL, post.FormData, post.ExpiresAt, nil
}
