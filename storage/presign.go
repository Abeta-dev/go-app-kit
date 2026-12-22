package storage

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// VerifyPresignedURL validates a presigned URL against baseURL and secret,
// checking origin prefix, key hygiene, expiration timestamp, optional signed
// response-content-disposition / response-content-type overrides, and constant-time
// HMAC-SHA256 signature authenticity.
func VerifyPresignedURL(baseURL string, secret []byte, rawURL, method string, now time.Time) error {
	validatedBaseURL, err := validateBaseURL(baseURL)
	if err != nil {
		return err
	}
	return verifyPresignedURL(validatedBaseURL, secret, rawURL, method, now)
}

func presignGet(ctx context.Context, baseURL string, secret []byte, nowFn func() time.Time, key string, ttl time.Duration) (PresignedURL, error) {
	return presignGetWithOptions(ctx, baseURL, secret, nowFn, key, ttl, PresignOptions{})
}

func presignGetWithOptions(
	ctx context.Context,
	baseURL string,
	secret []byte,
	nowFn func() time.Time,
	key string,
	ttl time.Duration,
	opts PresignOptions,
) (PresignedURL, error) {
	if err := ctx.Err(); err != nil {
		return PresignedURL{}, err
	}
	if err := ValidateKey(key); err != nil {
		return PresignedURL{}, err
	}
	if ttl <= 0 {
		return PresignedURL{}, ErrInvalidExpiry
	}
	if len(secret) == 0 {
		return PresignedURL{}, ErrEmptySigningSecret
	}

	disposition := buildContentDisposition(opts.Filename, opts.Attachment)
	responseCT := sanitizeHeaderValue(opts.ContentType)

	expiresAt := nowFn().UTC().Add(ttl)
	expiresUnix := strconv.FormatInt(expiresAt.Unix(), 10)
	sig := computeHMACSignatureWithResponseOpts(secret, hmacSignInput{
		method:              http.MethodGet,
		key:                 key,
		expiresUnix:         expiresUnix,
		responseDisposition: disposition,
		responseContentType: responseCT,
	})

	q := url.Values{}
	q.Set("expires", expiresUnix)
	if disposition != "" {
		q.Set("response-content-disposition", disposition)
	}
	if responseCT != "" {
		q.Set("response-content-type", responseCT)
	}
	q.Set("sig", sig)

	return PresignedURL{
		URL:       fmt.Sprintf("%s/%s?%s", baseURL, escapeKeyPath(key), q.Encode()),
		Method:    http.MethodGet,
		ExpiresAt: expiresAt,
		Signature: sig,
	}, nil
}

func presignPut(ctx context.Context, baseURL string, secret []byte, nowFn func() time.Time, key, contentType string, ttl time.Duration) (PresignedURL, error) {
	if err := ctx.Err(); err != nil {
		return PresignedURL{}, err
	}
	if err := ValidateKey(key); err != nil {
		return PresignedURL{}, err
	}
	if strings.IndexFunc(contentType, isUnsafeHeaderRune) >= 0 {
		return PresignedURL{}, ErrEmptyContentType
	}
	trimmedCT := strings.TrimSpace(contentType)
	if trimmedCT == "" {
		return PresignedURL{}, ErrEmptyContentType
	}
	if ttl <= 0 {
		return PresignedURL{}, ErrInvalidExpiry
	}
	if len(secret) == 0 {
		return PresignedURL{}, ErrEmptySigningSecret
	}

	expiresAt := nowFn().UTC().Add(ttl)
	expiresUnix := strconv.FormatInt(expiresAt.Unix(), 10)
	sig := computeHMACSignature(secret, http.MethodPut, key, trimmedCT, expiresUnix)

	q := url.Values{}
	q.Set("content_type", trimmedCT)
	q.Set("expires", expiresUnix)
	q.Set("sig", sig)

	return PresignedURL{
		URL:       fmt.Sprintf("%s/%s?%s", baseURL, escapeKeyPath(key), q.Encode()),
		Method:    http.MethodPut,
		ExpiresAt: expiresAt,
		Signature: sig,
	}, nil
}

func parsePresignedRequest(baseURL, rawURL string) (string, url.Values, error) {
	prefix := baseURL + "/"
	if !strings.HasPrefix(rawURL, prefix) {
		return "", nil, ErrInvalidBaseURL
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "", nil, ErrInvalidBaseURL
	}

	rest := strings.TrimPrefix(rawURL, prefix)
	keyRaw, _, _ := strings.Cut(rest, "?")
	keyPart, err := unescapeKeyPath(keyRaw)
	if err != nil {
		return "", nil, err
	}
	if err := ValidateKey(keyPart); err != nil {
		return "", nil, err
	}

	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil || hasDuplicateSignedParams(query) {
		return "", nil, ErrInvalidSignature
	}
	return keyPart, query, nil
}

func unescapeKeyPath(raw string) (string, error) {
	segments := strings.Split(raw, "/")
	for i, seg := range segments {
		unescaped, err := url.PathUnescape(seg)
		if err != nil || strings.Contains(unescaped, "/") {
			return "", ErrInvalidKey
		}
		segments[i] = unescaped
	}
	return strings.Join(segments, "/"), nil
}

func verifyPresignedURL(baseURL string, secret []byte, rawURL, method string, now time.Time) error {
	if len(secret) == 0 {
		return ErrEmptySigningSecret
	}
	keyPart, query, err := parsePresignedRequest(baseURL, rawURL)
	if err != nil {
		return err
	}

	expiresStr := query.Get("expires")
	sig := query.Get("sig")
	if expiresStr == "" || sig == "" {
		return ErrInvalidExpiry
	}

	expiresUnix, err := strconv.ParseInt(expiresStr, 10, 64)
	if err != nil || now.UTC().Unix() > expiresUnix {
		return ErrInvalidExpiry
	}

	contentType := query.Get("content_type")
	if method == http.MethodPut && strings.TrimSpace(contentType) == "" {
		return ErrEmptyContentType
	}

	responseDisposition := query.Get("response-content-disposition")
	responseContentType := query.Get("response-content-type")
	if hasUnsafeQueryValue(method, contentType, responseDisposition, responseContentType) {
		return ErrInvalidSignature
	}

	expectedSig := computeHMACSignatureWithResponseOpts(secret, hmacSignInput{
		method:              method,
		key:                 keyPart,
		contentType:         contentType,
		expiresUnix:         expiresStr,
		responseDisposition: responseDisposition,
		responseContentType: responseContentType,
	})
	if !hmac.Equal([]byte(sig), []byte(expectedSig)) {
		return ErrInvalidSignature
	}
	return nil
}

func hasDuplicateSignedParams(query url.Values) bool {
	for _, name := range []string{
		"expires",
		"sig",
		"content_type",
		"response-content-disposition",
		"response-content-type",
	} {
		if len(query[name]) > 1 {
			return true
		}
	}
	return false
}

func hasUnsafeQueryValue(vals ...string) bool {
	for _, v := range vals {
		if strings.IndexFunc(v, isUnsafeHeaderRune) >= 0 {
			return true
		}
	}
	return false
}

type hmacSignInput struct {
	method              string
	key                 string
	contentType         string
	expiresUnix         string
	responseDisposition string
	responseContentType string
}

func computeHMACSignature(secret []byte, method, key, contentType, expiresUnix string) string {
	return computeHMACSignatureWithResponseOpts(secret, hmacSignInput{
		method:      method,
		key:         key,
		contentType: contentType,
		expiresUnix: expiresUnix,
	})
}

func computeHMACSignatureWithResponseOpts(secret []byte, in hmacSignInput) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = io.WriteString(mac, in.method+"\n"+in.key+"\n"+in.contentType+"\n"+in.expiresUnix)
	if in.responseDisposition != "" || in.responseContentType != "" {
		_, _ = io.WriteString(mac, "\n"+in.responseDisposition+"\n"+in.responseContentType)
	}
	return hex.EncodeToString(mac.Sum(nil))
}

func validateBaseURL(baseURL string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if hasControlChar(trimmed) {
		return "", ErrInvalidBaseURL
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", ErrInvalidBaseURL
	}
	return trimmed, nil
}
