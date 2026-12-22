// SPDX-License-Identifier: MIT

package s3

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// ClientConfig configures a minio-go/v7 client targeting AWS S3, Cloudflare R2, or MinIO.
//
// TLS (HTTPS) is enabled by default (fail-closed). Set InsecureHTTP to true only for
// local development or loopback mock endpoints.
//
// Region should be set explicitly (for example "auto" for Cloudflare R2 or "us-east-1"
// for AWS S3 and MinIO) to avoid hidden GetBucketLocation RPCs, which fail under
// least-privilege IAM policies, Cloudflare R2, and offline presigning.
type ClientConfig struct {
	Endpoint        string
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Region          string
	InsecureHTTP    bool
	BucketLookup    minio.BucketLookupType
	Transport       http.RoundTripper
}

const r2EndpointSuffix = ".r2.cloudflarestorage.com"

func isValidPort(portStr string) bool {
	if portStr == "" {
		return true
	}
	port, err := strconv.Atoi(portStr)
	return err == nil && port >= 1 && port <= 65535
}

func isValidR2Prefix(prefix string) bool {
	return prefix != "" &&
		!strings.HasPrefix(prefix, ".") &&
		!strings.HasSuffix(prefix, ".") &&
		!strings.Contains(prefix, "..")
}

// IsR2Endpoint reports whether endpoint targets Cloudflare R2's S3-compatible API
// (*.r2.cloudflarestorage.com, including jurisdictional endpoints such as
// <account>.eu.r2.cloudflarestorage.com). Accepts either a bare host[:port] or a
// full http/https URL.
func IsR2Endpoint(endpoint string) bool {
	if hasUnsafeHeaderRune(endpoint) {
		return false
	}
	trimmed := strings.TrimSpace(endpoint)
	if trimmed == "" || strings.IndexFunc(trimmed, unicode.IsSpace) >= 0 {
		return false
	}
	rawURL := trimmed
	if !strings.Contains(rawURL, "://") {
		rawURL = "https://" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Host == "" || !isValidPort(u.Port()) {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "r2.cloudflarestorage.com" {
		return true
	}
	prefix, ok := strings.CutSuffix(host, r2EndpointSuffix)
	return ok && isValidR2Prefix(prefix)
}

func validateEndpoint(raw string) (string, error) {
	if hasUnsafeHeaderRune(raw) {
		return "", ErrInvalidEndpoint
	}
	endpoint := strings.TrimSpace(raw)
	if endpoint == "" ||
		strings.Contains(endpoint, "://") ||
		strings.ContainsAny(endpoint, "/?#@\\") ||
		strings.IndexFunc(endpoint, unicode.IsSpace) >= 0 {
		return "", ErrInvalidEndpoint
	}
	u, err := url.Parse("https://" + endpoint)
	if err != nil || u.Host != endpoint || u.Hostname() == "" || u.User != nil || !isValidPort(u.Port()) {
		return "", ErrInvalidEndpoint
	}
	return endpoint, nil
}

// NewClient constructs a SigV4-authenticated *minio.Client compatible with AWS S3,
// Cloudflare R2, and MinIO. TLS is enabled by default unless InsecureHTTP is true.
// Callers using IAM roles, IRSA, or ambient credential chains should build *minio.Client
// directly and pass it to NewStore.
func NewClient(cfg ClientConfig) (*minio.Client, error) {
	endpoint, err := validateEndpoint(cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	accessKey := strings.TrimSpace(cfg.AccessKeyID)
	secretKey := strings.TrimSpace(cfg.SecretAccessKey)
	if accessKey == "" || secretKey == "" {
		return nil, ErrEmptyCredentials
	}

	return minio.New(endpoint, &minio.Options{
		Creds:        credentials.NewStaticV4(accessKey, secretKey, strings.TrimSpace(cfg.SessionToken)),
		Secure:       !cfg.InsecureHTTP,
		Region:       strings.TrimSpace(cfg.Region),
		BucketLookup: cfg.BucketLookup,
		Transport:    cfg.Transport,
	})
}

// objectAPI is the narrow unexported seam isolating minio-go/v7 calls so Store
// behavior and error mapping can be deterministically unit-tested without network I/O.
type objectAPI interface {
	PutObject(ctx context.Context, bucketName, objectName string, reader io.Reader, size int64, opts minio.PutObjectOptions) (minio.UploadInfo, error)
	GetObject(ctx context.Context, bucketName, objectName string, opts minio.GetObjectOptions) (objectReader, error)
	StatObject(ctx context.Context, bucketName, objectName string, opts minio.StatObjectOptions) (minio.ObjectInfo, error)
	RemoveObject(ctx context.Context, bucketName, objectName string, opts minio.RemoveObjectOptions) error
	CopyObject(ctx context.Context, dst minio.CopyDestOptions, src minio.CopySrcOptions) (minio.UploadInfo, error)
	PresignHeader(ctx context.Context, method, bucketName, objectName string, expires time.Duration, reqParams url.Values, extraHeaders http.Header) (*url.URL, error)
	PresignedGetObject(ctx context.Context, bucketName, objectName string, expires time.Duration, reqParams url.Values) (*url.URL, error)
	PresignedPostPolicy(ctx context.Context, p *minio.PostPolicy) (*url.URL, map[string]string, error)
	BucketExists(ctx context.Context, bucketName string) (bool, error)
	MakeBucket(ctx context.Context, bucketName string, opts minio.MakeBucketOptions) error
	EndpointURL() *url.URL
}

type objectReader interface {
	io.ReadCloser
	Stat() (minio.ObjectInfo, error)
}

type minioAPI struct {
	client *minio.Client
}

func (m minioAPI) PutObject(ctx context.Context, bucketName, objectName string, reader io.Reader, size int64, opts minio.PutObjectOptions) (minio.UploadInfo, error) {
	return m.client.PutObject(ctx, bucketName, objectName, reader, size, opts)
}

func (m minioAPI) GetObject(ctx context.Context, bucketName, objectName string, opts minio.GetObjectOptions) (objectReader, error) {
	return m.client.GetObject(ctx, bucketName, objectName, opts)
}

func (m minioAPI) StatObject(ctx context.Context, bucketName, objectName string, opts minio.StatObjectOptions) (minio.ObjectInfo, error) {
	return m.client.StatObject(ctx, bucketName, objectName, opts)
}

func (m minioAPI) RemoveObject(ctx context.Context, bucketName, objectName string, opts minio.RemoveObjectOptions) error {
	return m.client.RemoveObject(ctx, bucketName, objectName, opts)
}

func (m minioAPI) CopyObject(ctx context.Context, dst minio.CopyDestOptions, src minio.CopySrcOptions) (minio.UploadInfo, error) {
	return m.client.CopyObject(ctx, dst, src)
}

func (m minioAPI) PresignHeader(ctx context.Context, method, bucketName, objectName string, expires time.Duration, reqParams url.Values, extraHeaders http.Header) (*url.URL, error) {
	return m.client.PresignHeader(ctx, method, bucketName, objectName, expires, reqParams, extraHeaders)
}

func (m minioAPI) PresignedGetObject(ctx context.Context, bucketName, objectName string, expires time.Duration, reqParams url.Values) (*url.URL, error) {
	return m.client.PresignedGetObject(ctx, bucketName, objectName, expires, reqParams)
}

func (m minioAPI) PresignedPostPolicy(ctx context.Context, p *minio.PostPolicy) (*url.URL, map[string]string, error) {
	return m.client.PresignedPostPolicy(ctx, p)
}

func (m minioAPI) BucketExists(ctx context.Context, bucketName string) (bool, error) {
	return m.client.BucketExists(ctx, bucketName)
}

func (m minioAPI) MakeBucket(ctx context.Context, bucketName string, opts minio.MakeBucketOptions) error {
	return m.client.MakeBucket(ctx, bucketName, opts)
}

func (m minioAPI) EndpointURL() *url.URL {
	return m.client.EndpointURL()
}
