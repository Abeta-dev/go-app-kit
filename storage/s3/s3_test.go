package s3

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/storage"
	"github.com/abeta-dev/go-app-kit/storage/s3/contracttest"
	"github.com/minio/minio-go/v7"
)

func newTestClient(t *testing.T, srv *mockS3Server) *minio.Client {
	t.Helper()
	client, err := NewClient(ClientConfig{
		Endpoint:        srv.endpoint(),
		AccessKeyID:     "test-access-key",
		SecretAccessKey: "test-secret-key",
		Region:          "us-east-1",
		UseSSL:          false,
		BucketLookup:    minio.BucketLookupPath,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

func TestNewClient_And_NewStore_Validation(t *testing.T) {
	t.Parallel()

	if _, err := NewClient(ClientConfig{}); !errors.Is(err, ErrInvalidEndpoint) {
		t.Fatalf("expected ErrInvalidEndpoint, got %v", err)
	}
	if _, err := NewClient(ClientConfig{Endpoint: "localhost:9000"}); !errors.Is(err, ErrEmptyCredentials) {
		t.Fatalf("expected ErrEmptyCredentials, got %v", err)
	}
	if _, err := NewStore(nil, "bucket"); !errors.Is(err, ErrNilClient) {
		t.Fatalf("expected ErrNilClient, got %v", err)
	}

	srv := newMockS3Server()
	defer srv.close()
	client := newTestClient(t, srv)

	if _, err := NewStore(client, "  "); !errors.Is(err, ErrEmptyBucket) {
		t.Fatalf("expected ErrEmptyBucket, got %v", err)
	}
	if _, err := NewStore(client, "bucket", WithMaxObjectBytes(0)); !errors.Is(err, storage.ErrObjectTooLarge) {
		t.Fatalf("expected ErrObjectTooLarge, got %v", err)
	}
	if _, err := NewStore(client, "bucket", WithKeyPrefix("../bad")); !errors.Is(err, ErrInvalidKeyPrefix) {
		t.Fatalf("expected ErrInvalidKeyPrefix, got %v", err)
	}
	if _, err := NewScopedStore(nil, ScopedConfig{}); !errors.Is(err, ErrNilClient) {
		t.Fatalf("expected ErrNilClient for NewScopedStore, got %v", err)
	}

	fixedNow := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	st, err := NewStore(client, "bucket",
		nil,
		WithMaxObjectBytes(1024),
		WithKeyPrefix("tenants/acme/"),
		WithClock(nil),
		WithClock(func() time.Time { return fixedNow }),
	)
	if err != nil || st == nil {
		t.Fatalf("expected valid Store, got err=%v", err)
	}
}

func TestContractSuite_AgainstMockS3(t *testing.T) {
	t.Parallel()
	srv := newMockS3Server()
	defer srv.close()
	client := newTestClient(t, srv)

	contracttest.RunStoreSuite(t, func(t *testing.T) storage.Store {
		t.Helper()
		st, err := NewStore(client, "contracts-bucket")
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		return st
	})
}

func TestStore_Presign_And_TenantPrefix(t *testing.T) {
	t.Parallel()
	srv := newMockS3Server()
	defer srv.close()
	client := newTestClient(t, srv)
	fixedNow := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	st, err := NewStore(client, "uploads",
		WithMaxObjectBytes(1024),
		WithKeyPrefix("tenants/t1"),
		WithClock(func() time.Time { return fixedNow }),
	)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	ctx := context.Background()

	// Put nil body + metadata and verify tenant prefixing in backing bucket
	meta, err := st.Put(ctx, storage.PutInput{
		Key:         "empty.txt",
		ContentType: "text/plain",
		Metadata:    map[string]string{"kind": "marker"},
	})
	if err != nil || meta.SizeBytes != 0 || meta.Key != "empty.txt" {
		t.Fatalf("unexpected nil-body Put: meta=%+v err=%v", meta, err)
	}
	if _, err := st.Head(ctx, "empty.txt"); err != nil {
		t.Fatalf("Head prefixed object: %v", err)
	}

	// Put with oversized payload fails before hitting S3
	if _, err := st.Put(ctx, storage.PutInput{
		Key:         "big.bin",
		ContentType: "application/octet-stream",
		Body:        bytes.NewReader(make([]byte, 1025)),
	}); !errors.Is(err, storage.ErrObjectTooLarge) {
		t.Fatalf("expected ErrObjectTooLarge, got %v", err)
	}

	// PresignPutWithLength binds Content-Length and Content-Type in SigV4 X-Amz-SignedHeaders
	req, err := st.PresignPutWithLength(ctx, "assets/logo.png", "image/png", 512, 10*time.Minute)
	if err != nil {
		t.Fatalf("PresignPutWithLength: %v", err)
	}
	parsedPut, err := url.Parse(req.URL)
	if err != nil {
		t.Fatalf("parse presigned PUT url: %v", err)
	}
	signedHeaders := parsedPut.Query().Get("X-Amz-SignedHeaders")
	if !strings.Contains(signedHeaders, "content-length") || !strings.Contains(signedHeaders, "content-type") {
		t.Fatalf("expected content-length and content-type in X-Amz-SignedHeaders, got %q", signedHeaders)
	}
	if req.Headers["Content-Length"] != "512" || req.Headers["Content-Type"] != "image/png" || req.Signature == "" || !req.ExpiresAt.Equal(fixedNow.Add(10*time.Minute)) {
		t.Fatalf("unexpected PresignedRequest: %+v", req)
	}
	if !strings.Contains(parsedPut.Path, "/uploads/tenants/t1/assets/logo.png") {
		t.Fatalf("expected tenant prefix in presigned path, got %q", parsedPut.Path)
	}

	// PresignPost enforces content-length-range, key, and content-type in base64 policy JSON
	post, err := st.PresignPost(ctx, "forms/doc.pdf", "application/pdf", 1, 1024, 5*time.Minute)
	if err != nil {
		t.Fatalf("PresignPost: %v", err)
	}
	policyJSON, err := base64.StdEncoding.DecodeString(post.FormData["policy"])
	if err != nil {
		t.Fatalf("decode policy: %v", err)
	}
	var policyDoc struct {
		Conditions []any `json:"conditions"`
	}
	if err := json.Unmarshal(policyJSON, &policyDoc); err != nil {
		t.Fatalf("unmarshal policy: %v", err)
	}
	compactPolicy := strings.ReplaceAll(string(policyJSON), " ", "")
	if !strings.Contains(compactPolicy, `["content-length-range",1,1024]`) ||
		!strings.Contains(compactPolicy, `"tenants/t1/forms/doc.pdf"`) ||
		!strings.Contains(compactPolicy, `"application/pdf"`) {
		t.Fatalf("unexpected POST policy conditions: %s", string(policyJSON))
	}

	// PresignGetWithOptions sets sanitized response-content-disposition and response-content-type
	dl, err := st.PresignGetWithOptions(ctx, "forms/doc.pdf", 15*time.Minute, storage.PresignOptions{
		Filename:    `../../evil";name` + "\r\n\u202e.pdf",
		Attachment:  true,
		ContentType: "application/pdf\r\n",
	})
	if err != nil {
		t.Fatalf("PresignGetWithOptions: %v", err)
	}
	parsedDL, err := url.Parse(dl.URL)
	if err != nil {
		t.Fatalf("parse download URL: %v", err)
	}
	q := parsedDL.Query()
	if got := q.Get("response-content-disposition"); got != `attachment; filename="evilname.pdf"` {
		t.Fatalf("unexpected disposition: %q", got)
	}
	if got := q.Get("response-content-type"); got != "application/pdf" {
		t.Fatalf("unexpected response-content-type: %q", got)
	}

	// Exercise inline & attachment-no-filename & unsafe disposition sanitization
	if got := buildContentDisposition("", true); got != "attachment" {
		t.Fatalf("expected bare attachment, got %q", got)
	}
	if got := buildContentDisposition("a/b/report.csv", false); got != `inline; filename="report.csv"` {
		t.Fatalf("expected inline filename, got %q", got)
	}
	if got := buildContentDisposition("..", false); got != "" {
		t.Fatalf("expected empty disposition for dot-dot, got %q", got)
	}
	if got := sanitizeDispositionFilename(`dir\file.pdf`); got != "file.pdf" {
		t.Fatalf("expected backslash normalization, got %q", got)
	}
	if got := sanitizeDispositionFilename("   "); got != "" {
		t.Fatalf("expected empty for blank filename, got %q", got)
	}
}

func TestScopedStore_SharedAndDualBucket(t *testing.T) {
	t.Parallel()
	srv := newMockS3Server()
	defer srv.close()
	client := newTestClient(t, srv)
	ctx := context.Background()

	// 1. Shared bucket -> zero-RAM Copier Promote
	shared, err := NewScopedStore(client, ScopedConfig{
		PublicBucket:   "shared-bkt",
		PrivateBucket:  "shared-bkt",
		PublicBaseURL:  "https://cdn.example.com",
		TenantPrefix:   "org-42",
		MaxObjectBytes: 4096,
		Clock:          time.Now,
	})
	if err != nil {
		t.Fatalf("NewScopedStore shared: %v", err)
	}
	payload := []byte("shared-bucket-pdf")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	if _, err := shared.Put(ctx, storage.PutInput{
		Key:         "private/staging/a.pdf",
		ContentType: "application/pdf",
		Body:        bytes.NewReader(payload),
	}); err != nil {
		t.Fatalf("shared.Put: %v", err)
	}
	info, err := shared.Promote(ctx, "private/staging/a.pdf", "public/live/a.pdf", hexSum)
	if err != nil || info.Key != "public/live/a.pdf" || info.SHA256Hex != hexSum {
		t.Fatalf("shared.Promote: info=%+v err=%v", info, err)
	}
	pubURL, err := shared.PublicURL("public/live/a.pdf")
	if err != nil || pubURL != "https://cdn.example.com/public/live/a.pdf" {
		t.Fatalf("unexpected PublicURL: %q err=%v", pubURL, err)
	}

	// 2. Dual buckets with custom prefixes
	dual, err := NewScopedStore(client, ScopedConfig{
		PublicBucket:  "pub-bkt",
		PrivateBucket: "priv-bkt",
		PublicPrefix:  "assets/",
		PrivatePrefix: "vault/",
	})
	if err != nil {
		t.Fatalf("NewScopedStore dual: %v", err)
	}
	if _, err := dual.Put(ctx, storage.PutInput{
		Key:         "vault/secret.pdf",
		ContentType: "application/pdf",
		Body:        bytes.NewReader(payload),
	}); err != nil {
		t.Fatalf("dual.Put: %v", err)
	}
	if _, err := dual.Promote(ctx, "vault/secret.pdf", "assets/public.pdf", hexSum); err != nil {
		t.Fatalf("dual.Promote: %v", err)
	}

	// Validation errors in NewScopedStore
	if _, err := NewScopedStore(client, ScopedConfig{PrivateBucket: "priv"}); !errors.Is(err, ErrEmptyBucket) {
		t.Fatalf("expected ErrEmptyBucket for public bucket, got %v", err)
	}
	if _, err := NewScopedStore(client, ScopedConfig{PublicBucket: "pub"}); !errors.Is(err, ErrEmptyBucket) {
		t.Fatalf("expected ErrEmptyBucket for private bucket, got %v", err)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) {
	return 0, errors.New("read failed")
}

type fakeObjectReader struct {
	io.Reader
	statInfo minio.ObjectInfo
	statErr  error
}

func (f fakeObjectReader) Close() error                    { return nil }
func (f fakeObjectReader) Stat() (minio.ObjectInfo, error) { return f.statInfo, f.statErr }

type fakeObjectAPI struct {
	putErr     error
	getObj     objectReader
	getErr     error
	statInfo   minio.ObjectInfo
	statErr    error
	removeErr  error
	copyErr    error
	presignErr error
	postErr    error
}

func (f fakeObjectAPI) PutObject(context.Context, string, string, io.Reader, int64, minio.PutObjectOptions) (minio.UploadInfo, error) {
	return minio.UploadInfo{}, f.putErr
}
func (f fakeObjectAPI) GetObject(context.Context, string, string, minio.GetObjectOptions) (objectReader, error) {
	return f.getObj, f.getErr
}
func (f fakeObjectAPI) StatObject(context.Context, string, string, minio.StatObjectOptions) (minio.ObjectInfo, error) {
	return f.statInfo, f.statErr
}
func (f fakeObjectAPI) RemoveObject(context.Context, string, string, minio.RemoveObjectOptions) error {
	return f.removeErr
}
func (f fakeObjectAPI) CopyObject(context.Context, minio.CopyDestOptions, minio.CopySrcOptions) (minio.UploadInfo, error) {
	return minio.UploadInfo{}, f.copyErr
}
func (f fakeObjectAPI) PresignHeader(context.Context, string, string, string, time.Duration, url.Values, http.Header) (*url.URL, error) {
	return &url.URL{}, f.presignErr
}
func (f fakeObjectAPI) PresignedGetObject(context.Context, string, string, time.Duration, url.Values) (*url.URL, error) {
	return &url.URL{}, f.presignErr
}
func (f fakeObjectAPI) PresignedPostPolicy(context.Context, *minio.PostPolicy) (*url.URL, map[string]string, error) {
	return &url.URL{}, nil, f.postErr
}

func TestStore_ErrorAndValidationBranches(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	boom := errors.New("backend failure")

	if mapS3Error(nil) != nil {
		t.Fatalf("expected nil for nil error")
	}
	if _, sha := extractMetadata(nil); sha != "" {
		t.Fatalf("expected empty sha for nil metadata")
	}
	if meta, sha := extractMetadata(map[string]string{"x-amz-meta-sha256": "ABC"}); meta != nil || sha != "abc" {
		t.Fatalf("expected only sha extracted, got meta=%v sha=%q", meta, sha)
	}

	st, _ := newStoreWithAPI(fakeObjectAPI{
		putErr:     boom,
		getErr:     boom,
		statErr:    boom,
		removeErr:  boom,
		copyErr:    boom,
		presignErr: boom,
		postErr:    boom,
	}, "bkt", WithMaxObjectBytes(100))

	// Canceled context paths
	if _, err := st.Put(canceled, storage.PutInput{Key: "a", ContentType: "text/plain"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Put canceled: %v", err)
	}
	if _, _, err := st.Get(canceled, "a"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Get canceled: %v", err)
	}
	if _, err := st.Head(canceled, "a"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Head canceled: %v", err)
	}
	if err := st.Delete(canceled, "a"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Delete canceled: %v", err)
	}
	if err := st.Copy(canceled, "a", "b"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Copy canceled: %v", err)
	}
	if _, err := st.PresignGet(canceled, "a", time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatalf("PresignGet canceled: %v", err)
	}
	if _, err := st.PresignPut(canceled, "a", "text/plain", time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatalf("PresignPut canceled: %v", err)
	}
	if _, err := st.PresignPost(canceled, "a", "text/plain", 0, 10, time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatalf("PresignPost canceled: %v", err)
	}

	// Invalid key / content type / TTL / length branches
	if _, err := st.Put(ctx, storage.PutInput{Key: "a", ContentType: "text/plain\n"}); !errors.Is(err, storage.ErrEmptyContentType) {
		t.Fatalf("Put control CT: %v", err)
	}
	if _, err := st.Put(ctx, storage.PutInput{Key: "a", ContentType: "text/plain", Body: failingReader{}}); err == nil {
		t.Fatalf("expected body read error")
	}
	if _, err := st.Put(ctx, storage.PutInput{Key: "a", ContentType: "text/plain", Body: strings.NewReader("ok")}); !errors.Is(err, boom) {
		t.Fatalf("Put backend err: %v", err)
	}
	if _, _, err := st.Get(ctx, "../bad"); !errors.Is(err, storage.ErrInvalidKey) {
		t.Fatalf("Get bad key: %v", err)
	}
	if _, _, err := st.Get(ctx, "a"); !errors.Is(err, boom) {
		t.Fatalf("Get backend err: %v", err)
	}
	stStatFail, _ := newStoreWithAPI(fakeObjectAPI{getObj: fakeObjectReader{statErr: boom}}, "bkt")
	if _, _, err := stStatFail.Get(ctx, "a"); !errors.Is(err, boom) {
		t.Fatalf("Get Stat err: %v", err)
	}
	if _, err := st.Head(ctx, "../bad"); !errors.Is(err, storage.ErrInvalidKey) {
		t.Fatalf("Head bad key: %v", err)
	}
	if err := st.Delete(ctx, "../bad"); !errors.Is(err, storage.ErrInvalidKey) {
		t.Fatalf("Delete bad key: %v", err)
	}
	if err := st.Copy(ctx, "../bad", "b"); !errors.Is(err, storage.ErrInvalidKey) {
		t.Fatalf("Copy bad src: %v", err)
	}
	if err := st.Copy(ctx, "a", "../bad"); !errors.Is(err, storage.ErrInvalidKey) {
		t.Fatalf("Copy bad dst: %v", err)
	}
	if _, err := st.PresignGet(ctx, "../bad", time.Minute); !errors.Is(err, storage.ErrInvalidKey) {
		t.Fatalf("PresignGet bad key: %v", err)
	}
	if _, err := st.PresignGet(ctx, "a", 500*time.Millisecond); !errors.Is(err, storage.ErrInvalidExpiry) {
		t.Fatalf("PresignGet short TTL: %v", err)
	}
	if _, err := st.PresignGet(ctx, "a", 8*24*time.Hour); !errors.Is(err, storage.ErrInvalidExpiry) {
		t.Fatalf("PresignGet long TTL: %v", err)
	}
	if _, err := st.PresignGet(ctx, "a", time.Minute); !errors.Is(err, boom) {
		t.Fatalf("PresignGet backend err: %v", err)
	}
	if _, err := st.PresignPut(ctx, "../bad", "text/plain", time.Minute); !errors.Is(err, storage.ErrInvalidKey) {
		t.Fatalf("PresignPut bad key: %v", err)
	}
	if _, err := st.PresignPut(ctx, "a", "text/plain\n", time.Minute); !errors.Is(err, storage.ErrEmptyContentType) {
		t.Fatalf("PresignPut control CT: %v", err)
	}
	if _, err := st.PresignPut(ctx, "a", "", time.Minute); !errors.Is(err, storage.ErrEmptyContentType) {
		t.Fatalf("PresignPut empty CT: %v", err)
	}
	if _, err := st.PresignPut(ctx, "a", "text/plain", 0); !errors.Is(err, storage.ErrInvalidExpiry) {
		t.Fatalf("PresignPut bad TTL: %v", err)
	}
	if _, err := st.PresignPut(ctx, "a", "text/plain", time.Minute); !errors.Is(err, boom) {
		t.Fatalf("PresignPut backend err: %v", err)
	}
	if _, err := st.PresignPutWithLength(ctx, "a", "text/plain", -1, time.Minute); !errors.Is(err, ErrInvalidContentLength) {
		t.Fatalf("PresignPutWithLength negative: %v", err)
	}
	if _, err := st.PresignPutWithLength(ctx, "a", "text/plain", 101, time.Minute); !errors.Is(err, storage.ErrObjectTooLarge) {
		t.Fatalf("PresignPutWithLength oversized: %v", err)
	}
	if _, err := st.PresignPost(ctx, "../bad", "text/plain", 0, 10, time.Minute); !errors.Is(err, storage.ErrInvalidKey) {
		t.Fatalf("PresignPost bad key: %v", err)
	}
	if _, err := st.PresignPost(ctx, "a", "text/plain\n", 0, 10, time.Minute); !errors.Is(err, storage.ErrEmptyContentType) {
		t.Fatalf("PresignPost control CT: %v", err)
	}
	if _, err := st.PresignPost(ctx, "a", "", 0, 10, time.Minute); !errors.Is(err, storage.ErrEmptyContentType) {
		t.Fatalf("PresignPost empty CT: %v", err)
	}
	if _, err := st.PresignPost(ctx, "a", "text/plain", 20, 10, time.Minute); !errors.Is(err, ErrInvalidContentLength) {
		t.Fatalf("PresignPost min>max: %v", err)
	}
	if _, err := st.PresignPost(ctx, "a", "text/plain", 0, 101, time.Minute); !errors.Is(err, storage.ErrObjectTooLarge) {
		t.Fatalf("PresignPost oversized: %v", err)
	}
	if _, err := st.PresignPost(ctx, "a", "text/plain", 0, 10, 0); !errors.Is(err, storage.ErrInvalidExpiry) {
		t.Fatalf("PresignPost bad TTL: %v", err)
	}
	if _, err := st.PresignPost(ctx, "a", "text/plain", 0, 10, time.Minute); !errors.Is(err, boom) {
		t.Fatalf("PresignPost backend err: %v", err)
	}
}
