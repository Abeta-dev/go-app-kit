// SPDX-License-Identifier: MIT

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
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/storage"
	"github.com/abeta-dev/go-app-kit/storage/storagetest"
	"github.com/minio/minio-go/v7"
)

func newTestClient(t *testing.T, srv *mockS3Server) *minio.Client {
	t.Helper()
	client, err := NewClient(ClientConfig{
		Endpoint:        srv.endpoint(),
		AccessKeyID:     "test-access-key",
		SecretAccessKey: "test-secret-key",
		Region:          "us-east-1",
		InsecureHTTP:    true,
		BucketLookup:    minio.BucketLookupPath,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

func TestNewClient_FailClosedTLS_And_EndpointValidation(t *testing.T) {
	t.Parallel()

	// Fail-closed TLS default: zero-value InsecureHTTP=false uses HTTPS.
	tlsClient, err := NewClient(ClientConfig{
		Endpoint:        "s3.amazonaws.com",
		AccessKeyID:     "ak",
		SecretAccessKey: "sk",
		Region:          "us-east-1",
	})
	if err != nil {
		t.Fatalf("NewClient HTTPS default failed: %v", err)
	}
	if got := tlsClient.EndpointURL().Scheme; got != "https" {
		t.Fatalf("expected fail-closed https scheme by default, got %q", got)
	}

	// Explicit InsecureHTTP=true uses HTTP, IPv6 host:port supported.
	httpClient, err := NewClient(ClientConfig{
		Endpoint:        "[::1]:9000",
		AccessKeyID:     "ak",
		SecretAccessKey: "sk",
		Region:          "us-east-1",
		InsecureHTTP:    true,
	})
	if err != nil {
		t.Fatalf("NewClient HTTP IPv6 failed: %v", err)
	}
	if got := httpClient.EndpointURL().Scheme; got != "http" {
		t.Fatalf("expected http scheme when InsecureHTTP=true, got %q", got)
	}

	// Strict endpoint validation rejects empty, schemes, paths, userinfo, whitespace, controls, bad ports.
	badEndpoints := []string{
		"",
		"   ",
		"https://s3.amazonaws.com",
		"http://localhost:9000",
		"s3.amazonaws.com/bucket",
		"s3.amazonaws.com?region=us",
		"s3.amazonaws.com#frag",
		"user:pass@s3.amazonaws.com",
		`s3.amazonaws.com\bucket`,
		"bad host:9000",
		"s3.amazonaws.com\r\n",
		"s3.amazonaws.com\u202e",
		":9000",
		"localhost:0",
		"localhost:65536",
		"localhost:abc",
		"[::1",
	}
	for _, ep := range badEndpoints {
		if _, err := NewClient(ClientConfig{
			Endpoint:        ep,
			AccessKeyID:     "ak",
			SecretAccessKey: "sk",
		}); !errors.Is(err, ErrInvalidEndpoint) {
			t.Fatalf("endpoint %q: expected ErrInvalidEndpoint, got %v", ep, err)
		}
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
		WithKeyPrefix("tenants/abeta/"),
		WithClock(nil),
		WithClock(func() time.Time { return fixedNow }),
	)
	if err != nil || st == nil {
		t.Fatalf("expected valid Store, got err=%v", err)
	}
	if st.MaxObjectBytes() != 1024 {
		t.Fatalf("expected MaxObjectBytes()=1024, got %d", st.MaxObjectBytes())
	}
}

func TestStore_Security_MetadataSanitization_PoC(t *testing.T) {
	t.Parallel()
	srv := newMockS3Server()
	defer srv.close()
	client := newTestClient(t, srv)
	st, err := NewStore(client, "private-bucket")
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	ctx := context.Background()

	// PoC 1: ACL escalation & header injection & SHA-256 poisoning attempts MUST fail closed.
	blockedMetaCases := []struct {
		name string
		meta map[string]string
	}{
		{"x-amz-acl public-read", map[string]string{"x-amz-acl": "public-read"}},
		{"X-Amz-Acl mixed case", map[string]string{"X-Amz-Acl": "public-read"}},
		{"x-amz-grant-read", map[string]string{"x-amz-grant-read": "uri=http://acs.amazonaws.com/groups/global/AllUsers"}},
		{"x-amz-meta-sha256", map[string]string{"x-amz-meta-sha256": "0000000000000000"}},
		{"uppercase SHA256", map[string]string{"SHA256": "deadbeef"}},
		{"lowercase sha256", map[string]string{"sha256": "deadbeef"}},
		{"x-minio header", map[string]string{"X-Minio-Internal": "1"}},
		{"standard Content-Type", map[string]string{"Content-Type": "text/html"}},
		{"standard Content-Disposition", map[string]string{"content-disposition": "inline"}},
		{"standard Authorization", map[string]string{"Authorization": "Bearer leak"}},
		{"case-insensitive duplicate", map[string]string{"Owner": "alice", "owner": "bob"}},
		{"empty key", map[string]string{"": "val"}},
		{"space in key", map[string]string{"bad key": "val"}},
		{"colon in key", map[string]string{"bad:key": "val"}},
		{"non-ASCII key", map[string]string{"ümlaut": "val"}},
		{"CRLF in value", map[string]string{"owner": "alice\r\nX-Amz-Acl: public-read"}},
		{"Unicode C1 control in value", map[string]string{"owner": "alice\u0085"}},
		{"Unicode BiDi override in value", map[string]string{"owner": "alice\u202e"}},
	}

	for _, tc := range blockedMetaCases {
		_, err := st.Put(ctx, storage.PutInput{
			Key:         "secrets/file.pdf",
			ContentType: "application/pdf",
			Body:        strings.NewReader("classified"),
			Metadata:    tc.meta,
		})
		if !errors.Is(err, ErrInvalidMetadata) {
			t.Fatalf("%s: expected ErrInvalidMetadata, got %v", tc.name, err)
		}
	}

	// Confirm mock S3 received zero Put requests from blocked attempts.
	srv.mu.RLock()
	if srv.lastPutHeaders != nil {
		srv.mu.RUnlock()
		t.Fatalf("blocked Put unexpectedly hit S3 server")
	}
	srv.mu.RUnlock()

	// Valid metadata normalizes keys to lowercase identically across Put, Head, and Get
	// and never leaks internal sha256 into ObjectMeta.Metadata.
	payload := []byte("legit-document")
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	inMeta := map[string]string{"Owner-ID": "org-7", "Tag_V1.0": "finance"}
	putMeta, err := st.Put(ctx, storage.PutInput{
		Key:         "docs/legit.pdf",
		ContentType: "application/pdf",
		Body:        bytes.NewReader(payload),
		Metadata:    inMeta,
	})
	if err != nil {
		t.Fatalf("valid Put failed: %v", err)
	}
	inMeta["Owner-ID"] = "mutated"
	if putMeta.Metadata["owner-id"] != "org-7" || putMeta.Metadata["tag_v1.0"] != "finance" || len(putMeta.Metadata) != 2 {
		t.Fatalf("Put metadata not normalized cleanly: %+v", putMeta.Metadata)
	}
	if _, leaked := putMeta.Metadata["sha256"]; leaked {
		t.Fatalf("internal sha256 must not appear in Put ObjectMeta.Metadata")
	}
	if putMeta.SHA256Hex != wantSHA {
		t.Fatalf("unexpected Put SHA256Hex: got %q want %q", putMeta.SHA256Hex, wantSHA)
	}

	srv.mu.RLock()
	if acl := srv.lastPutHeaders.Get("X-Amz-Acl"); acl != "" {
		srv.mu.RUnlock()
		t.Fatalf("unexpected X-Amz-Acl header sent: %q", acl)
	}
	srv.mu.RUnlock()

	headMeta, err := st.Head(ctx, "docs/legit.pdf")
	if err != nil {
		t.Fatalf("Head failed: %v", err)
	}
	if headMeta.SHA256Hex != "" || headMeta.Metadata["owner-id"] != "org-7" || headMeta.Metadata["tag_v1.0"] != "finance" {
		t.Fatalf("Head metadata mismatch (expected empty SHA256Hex without server-verified checksum): %+v", headMeta)
	}

	// Security regression: client-forged x-amz-meta-sha256 on a direct presigned PUT
	// MUST NEVER populate ObjectMeta.SHA256Hex and MUST NOT bypass ScopedStore.Promote!
	benignBytes := []byte("approved-clean-invoice-pdf")
	benignSum := sha256.Sum256(benignBytes)
	benignSHA := hex.EncodeToString(benignSum[:])
	maliciousBytes := []byte("attacker-forged-malware-payload")

	srv.putRawObject("private-bucket", "private/staging/forged.pdf", "application/pdf", maliciousBytes, map[string]string{
		"sha256": benignSHA,
		"source": "presigned-put",
	}, "")

	forgedHead, err := st.Head(ctx, "private/staging/forged.pdf")
	if err != nil {
		t.Fatalf("Head forged object: %v", err)
	}
	if forgedHead.SHA256Hex != "" {
		t.Fatalf("forged x-amz-meta-sha256 MUST NOT populate SHA256Hex, got %q", forgedHead.SHA256Hex)
	}
	if _, leaked := forgedHead.Metadata["sha256"]; leaked {
		t.Fatalf("forged x-amz-meta-sha256 must not leak into ObjectMeta.Metadata")
	}

	scopedForged, err := NewScopedStore(client, ScopedConfig{
		PublicBucket:  "private-bucket",
		PrivateBucket: "private-bucket",
	})
	if err != nil {
		t.Fatalf("NewScopedStore forged: %v", err)
	}
	if _, err := scopedForged.Promote(ctx, "private/staging/forged.pdf", "public/live/forged.pdf", benignSHA); !errors.Is(err, storage.ErrChecksumMismatch) {
		t.Fatalf("Promote MUST reject forged x-amz-meta-sha256 with ErrChecksumMismatch, got %v", err)
	}
	if _, err := st.Head(ctx, "public/live/forged.pdf"); !errors.Is(err, storage.ErrObjectNotFound) {
		t.Fatalf("forged payload must never be promoted to public/, Head err=%v", err)
	}

	// Server-verified x-amz-checksum-sha256 (32-byte base64) IS surfaced cleanly as lowercase hex.
	verifiedB64 := base64.StdEncoding.EncodeToString(benignSum[:])
	srv.putRawObject("private-bucket", "docs/server-verified.pdf", "application/pdf", benignBytes, nil, verifiedB64)
	verifiedHead, err := st.Head(ctx, "docs/server-verified.pdf")
	if err != nil {
		t.Fatalf("Head server-verified: %v", err)
	}
	if verifiedHead.SHA256Hex != benignSHA {
		t.Fatalf("expected server-verified SHA256Hex %q, got %q", benignSHA, verifiedHead.SHA256Hex)
	}
	// Composite multipart checksum ("<b64>-2") or malformed base64 must return "".
	if got := parseServerVerifiedSHA256(minio.ObjectInfo{ChecksumSHA256: verifiedB64 + "-2"}); got != "" {
		t.Fatalf("multipart composite checksum must not be treated as whole-object SHA-256, got %q", got)
	}
	if got := parseServerVerifiedSHA256(minio.ObjectInfo{ChecksumSHA256: base64.StdEncoding.EncodeToString([]byte("short"))}); got != "" {
		t.Fatalf("wrong-length checksum must return empty string, got %q", got)
	}
}

func TestStore_NoSuchBucket_NotMaskedAsErrObjectNotFound_PoC(t *testing.T) {
	t.Parallel()
	srv := newMockS3Server()
	defer srv.close()
	srv.setMissingBucket("ghost-bucket")
	client := newTestClient(t, srv)

	st, err := NewStore(client, "ghost-bucket")
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	ctx := context.Background()

	// Unit tests for mapS3Error exact code classification
	for _, nonMissing := range []minio.ErrorResponse{
		{StatusCode: http.StatusNotFound, Code: "NoSuchBucket", Message: "bucket missing"},
		{StatusCode: http.StatusNotFound, Code: "NoSuchUpload", Message: "upload missing"},
		{StatusCode: http.StatusNotFound, Code: "NoSuchVersion", Message: "version missing"},
		{StatusCode: http.StatusForbidden, Code: "AccessDenied", Message: "denied"},
	} {
		if got := mapS3Error(nonMissing); errors.Is(got, storage.ErrObjectNotFound) {
			t.Fatalf("mapS3Error(%s) must NOT return ErrObjectNotFound", nonMissing.Code)
		}
	}
	for _, missing := range []minio.ErrorResponse{
		{StatusCode: http.StatusNotFound, Code: "NoSuchKey"},
		{StatusCode: http.StatusNotFound, Code: "NotFound"},
		{StatusCode: http.StatusNotFound, Code: "NoSuchObject"},
		{StatusCode: http.StatusNotFound, Code: ""},
	} {
		if got := mapS3Error(missing); !errors.Is(got, storage.ErrObjectNotFound) {
			t.Fatalf("mapS3Error(%q, %d) expected ErrObjectNotFound, got %v", missing.Code, missing.StatusCode, got)
		}
	}

	// End-to-end live mock S3 NoSuchBucket check across Put (XML body), Copy (XML body), Head, Get, and Delete.
	if _, err := st.Put(ctx, storage.PutInput{
		Key:         "any/key.txt",
		ContentType: "text/plain",
		Body:        strings.NewReader("payload"),
	}); err == nil || errors.Is(err, storage.ErrObjectNotFound) {
		t.Fatalf("Put on missing bucket must return non-ErrObjectNotFound error, got %v", err)
	}
	if err := st.Copy(ctx, "any/src.txt", "any/dst.txt"); err == nil || errors.Is(err, storage.ErrObjectNotFound) {
		t.Fatalf("Copy on missing bucket must return non-ErrObjectNotFound error, got %v", err)
	}
	if _, err := st.Head(ctx, "any/key.txt"); err == nil || errors.Is(err, storage.ErrObjectNotFound) {
		t.Fatalf("Head on missing bucket must return non-ErrObjectNotFound error, got %v", err)
	}
	if _, _, err := st.Get(ctx, "any/key.txt"); err == nil || errors.Is(err, storage.ErrObjectNotFound) {
		t.Fatalf("Get on missing bucket must return non-ErrObjectNotFound error, got %v", err)
	}
	if err := st.Delete(ctx, "any/key.txt"); err == nil || errors.Is(err, storage.ErrObjectNotFound) {
		t.Fatalf("Delete on missing bucket must return non-ErrObjectNotFound error, got %v", err)
	}
}

type nonSeekReader struct {
	r io.Reader
}

func (n nonSeekReader) Read(p []byte) (int, error) { return n.r.Read(p) }

type brokenSeeker struct {
	io.Reader
	failFirstSeek  bool
	failSecondSeek bool
	seeks          int
}

func (b *brokenSeeker) Seek(int64, int) (int64, error) {
	b.seeks++
	if b.seeks == 1 && b.failFirstSeek {
		return 0, errors.New("seek current failed")
	}
	if b.seeks == 2 && b.failSecondSeek {
		return 0, errors.New("seek rewind failed")
	}
	return 0, nil
}

type failingSpoolFile struct {
	writeErr error
	seekErr  error
	buf      bytes.Buffer
}

func (f *failingSpoolFile) Read(p []byte) (int, error) { return f.buf.Read(p) }
func (f *failingSpoolFile) Write(p []byte) (int, error) {
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	return f.buf.Write(p)
}
func (f *failingSpoolFile) Seek(int64, int) (int64, error) {
	if f.seekErr != nil {
		return 0, f.seekErr
	}
	return 0, nil
}
func (f *failingSpoolFile) Close() error { return nil }
func (f *failingSpoolFile) Name() string { return "" }

func TestStore_Put_StreamingSeekable_And_SpillToTempFile(t *testing.T) {
	t.Parallel()
	srv := newMockS3Server()
	defer srv.close()
	client := newTestClient(t, srv)
	ctx := context.Background()

	st, err := NewStore(client, "stream-bucket", WithMaxObjectBytes(128))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	st.spoolThreshold = 16

	// 1. Seekable fast path with non-zero starting offset (zero heap buffering).
	rs := bytes.NewReader([]byte("PREFIX:seekable-body-payload"))
	if _, err := rs.Seek(7, io.SeekStart); err != nil {
		t.Fatalf("Seek: %v", err)
	}
	wantPayload := []byte("seekable-body-payload")
	wantSum := sha256.Sum256(wantPayload)
	wantHex := hex.EncodeToString(wantSum[:])

	meta, err := st.Put(ctx, storage.PutInput{
		Key:         "stream/seekable.txt",
		ContentType: "text/plain",
		Body:        rs,
	})
	if err != nil || meta.SizeBytes != int64(len(wantPayload)) || meta.SHA256Hex != wantHex {
		t.Fatalf("seekable Put failed: meta=%+v err=%v", meta, err)
	}
	rc, _, err := st.Get(ctx, "stream/seekable.txt")
	if err != nil {
		t.Fatalf("Get seekable: %v", err)
	}
	gotBytes, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(gotBytes, wantPayload) {
		t.Fatalf("seekable round-trip mismatch: got %q want %q", gotBytes, wantPayload)
	}

	// 2. Non-seekable small payload stays in memory (<= spoolThreshold).
	smallBody := []byte("small-mem-body")
	metaSmall, err := st.Put(ctx, storage.PutInput{
		Key:         "stream/small.txt",
		ContentType: "text/plain",
		Body:        nonSeekReader{r: bytes.NewReader(smallBody)},
	})
	if err != nil || metaSmall.SizeBytes != int64(len(smallBody)) {
		t.Fatalf("small non-seekable Put failed: meta=%+v err=%v", metaSmall, err)
	}

	// 3. Non-seekable payload > spoolThreshold spills transparently to a 0600 temp file and cleans it up.
	var createdTempPath string
	var createdTempMode os.FileMode
	st.createTemp = func(dir, pattern string) (spoolFile, error) {
		f, err := os.CreateTemp(dir, pattern)
		if err != nil {
			return nil, err
		}
		createdTempPath = f.Name()
		if fi, statErr := f.Stat(); statErr == nil {
			createdTempMode = fi.Mode().Perm()
		}
		return f, nil
	}

	spilledPayload := bytes.Repeat([]byte("S"), 64)
	spilledSum := sha256.Sum256(spilledPayload)
	spilledHex := hex.EncodeToString(spilledSum[:])
	metaSpill, err := st.Put(ctx, storage.PutInput{
		Key:         "stream/spilled.bin",
		ContentType: "application/octet-stream",
		Body:        nonSeekReader{r: bytes.NewReader(spilledPayload)},
	})
	if err != nil || metaSpill.SizeBytes != 64 || metaSpill.SHA256Hex != spilledHex {
		t.Fatalf("spilled Put failed: meta=%+v err=%v", metaSpill, err)
	}
	if createdTempPath == "" {
		t.Fatalf("expected non-seekable payload > spoolThreshold to spill to temp file")
	}
	if createdTempMode != 0o600 {
		t.Fatalf("expected temp spill file permissions 0600, got %o", createdTempMode)
	}
	if _, err := os.Stat(createdTempPath); !os.IsNotExist(err) {
		t.Fatalf("expected temp spill file %q to be removed after Put, stat err=%v", createdTempPath, err)
	}
	rc2, gotMeta2, err := st.Get(ctx, "stream/spilled.bin")
	if err != nil {
		t.Fatalf("Get spilled: %v", err)
	}
	gotSpill, _ := io.ReadAll(rc2)
	_ = rc2.Close()
	if !bytes.Equal(gotSpill, spilledPayload) || gotMeta2.SHA256Hex != "" {
		t.Fatalf("spilled round-trip mismatch: len=%d sha=%q", len(gotSpill), gotMeta2.SHA256Hex)
	}

	// 4. Oversized non-seekable spill rejects with ErrObjectTooLarge and cleans up temp file.
	createdTempPath = ""
	if _, err := st.Put(ctx, storage.PutInput{
		Key:         "stream/too-big-spill.bin",
		ContentType: "application/octet-stream",
		Body:        nonSeekReader{r: bytes.NewReader(make([]byte, 129))},
	}); !errors.Is(err, storage.ErrObjectTooLarge) {
		t.Fatalf("expected ErrObjectTooLarge on oversized spill, got %v", err)
	}
	if createdTempPath == "" {
		t.Fatalf("expected spill temp file to be created before exceeding maxObjectBytes")
	}
	if _, err := os.Stat(createdTempPath); !os.IsNotExist(err) {
		t.Fatalf("expected oversized temp spill file to be removed, stat err=%v", err)
	}

	// 5. Non-seekable oversized when threshold >= maxObjectBytes hits immediate memory limit check.
	stMemCap, _ := NewStore(client, "stream-bucket", WithMaxObjectBytes(8))
	if _, err := stMemCap.Put(ctx, storage.PutInput{
		Key:         "stream/over-cap.bin",
		ContentType: "application/octet-stream",
		Body:        nonSeekReader{r: bytes.NewReader(make([]byte, 9))},
	}); !errors.Is(err, storage.ErrObjectTooLarge) {
		t.Fatalf("expected ErrObjectTooLarge when non-seekable exceeds maxObjectBytes, got %v", err)
	}

	// 6. Real defaultCreateTemp execution (no hook) works end-to-end.
	stReal, _ := NewStore(client, "stream-bucket", WithMaxObjectBytes(128))
	stReal.spoolThreshold = 8
	if _, err := stReal.Put(ctx, storage.PutInput{
		Key:         "stream/real-temp.bin",
		ContentType: "application/octet-stream",
		Body:        nonSeekReader{r: bytes.NewReader(bytes.Repeat([]byte("R"), 32))},
	}); err != nil {
		t.Fatalf("real defaultCreateTemp Put failed: %v", err)
	}

	// 7. Error branches for seekable & spill helpers.
	if _, err := st.Put(ctx, storage.PutInput{
		Key:         "err/seek1",
		ContentType: "text/plain",
		Body:        &brokenSeeker{Reader: strings.NewReader("abc"), failFirstSeek: true},
	}); err == nil {
		t.Fatalf("expected first Seek error")
	}
	if _, err := st.Put(ctx, storage.PutInput{
		Key:         "err/seek2",
		ContentType: "text/plain",
		Body:        &brokenSeeker{Reader: strings.NewReader("abc"), failSecondSeek: true},
	}); err == nil {
		t.Fatalf("expected rewind Seek error")
	}
	if _, err := st.Put(ctx, storage.PutInput{
		Key:         "err/seekread",
		ContentType: "text/plain",
		Body:        &brokenSeeker{Reader: failingReader{}},
	}); err == nil {
		t.Fatalf("expected seekable read error")
	}

	boom := errors.New("disk full")
	stErrTemp, _ := NewStore(client, "stream-bucket", WithMaxObjectBytes(128))
	stErrTemp.spoolThreshold = 8
	stErrTemp.createTemp = func(string, string) (spoolFile, error) { return nil, boom }
	if _, err := stErrTemp.Put(ctx, storage.PutInput{
		Key:         "err/createtemp",
		ContentType: "application/octet-stream",
		Body:        nonSeekReader{r: bytes.NewReader(make([]byte, 32))},
	}); !errors.Is(err, boom) {
		t.Fatalf("expected createTemp error, got %v", err)
	}

	stErrTemp.createTemp = func(string, string) (spoolFile, error) { return &failingSpoolFile{writeErr: boom}, nil }
	if _, err := stErrTemp.Put(ctx, storage.PutInput{
		Key:         "err/write",
		ContentType: "application/octet-stream",
		Body:        nonSeekReader{r: bytes.NewReader(make([]byte, 32))},
	}); !errors.Is(err, boom) {
		t.Fatalf("expected temp Write error, got %v", err)
	}

	stErrTemp.createTemp = func(string, string) (spoolFile, error) { return &failingSpoolFile{}, nil }
	if _, err := stErrTemp.Put(ctx, storage.PutInput{
		Key:         "err/copy2",
		ContentType: "application/octet-stream",
		Body:        nonSeekReader{r: io.MultiReader(bytes.NewReader(make([]byte, 16)), failingReader{})},
	}); err == nil {
		t.Fatalf("expected second-phase Copy read error")
	}

	stErrTemp.createTemp = func(string, string) (spoolFile, error) { return &failingSpoolFile{seekErr: boom}, nil }
	if _, err := stErrTemp.Put(ctx, storage.PutInput{
		Key:         "err/seek",
		ContentType: "application/octet-stream",
		Body:        nonSeekReader{r: bytes.NewReader(make([]byte, 32))},
	}); !errors.Is(err, boom) {
		t.Fatalf("expected temp Seek error, got %v", err)
	}
}

func TestStore_SpecialKeys_CRUD_Copy_And_Multipart(t *testing.T) {
	t.Parallel()
	srv := newMockS3Server()
	defer srv.close()
	client := newTestClient(t, srv)
	ctx := context.Background()

	st, err := NewStore(client, "contracts-bucket")
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// Special characters including spaces, '+', '%20', and parentheses through Put/Head/Get/Copy/Delete.
	const srcKey = "docs/my report+v1%20(final).pdf"
	const dstKey = "archive/my report+v1%20(final).pdf"
	payload := []byte("special-char-pdf-content")
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	meta, err := st.Put(ctx, storage.PutInput{
		Key:         srcKey,
		ContentType: "application/pdf",
		Body:        bytes.NewReader(payload),
		Metadata:    map[string]string{"owner": "qa"},
	})
	if err != nil || meta.SHA256Hex != wantSHA {
		t.Fatalf("Put special key: meta=%+v err=%v", meta, err)
	}
	if err := st.Copy(ctx, srcKey, dstKey); err != nil {
		t.Fatalf("Copy special key failed: %v", err)
	}
	rc, copiedMeta, err := st.Get(ctx, dstKey)
	if err != nil {
		t.Fatalf("Get copied special key failed: %v", err)
	}
	got, readErr := io.ReadAll(rc)
	_ = rc.Close()
	if readErr != nil || !bytes.Equal(got, payload) || copiedMeta.SHA256Hex != "" || copiedMeta.Metadata["owner"] != "qa" {
		t.Fatalf("unexpected copied special object: got=%q meta=%+v err=%v", got, copiedMeta, readErr)
	}
	if err := st.Delete(ctx, srcKey); err != nil {
		t.Fatalf("Delete srcKey: %v", err)
	}
	if err := st.Delete(ctx, srcKey); !errors.Is(err, storage.ErrObjectNotFound) {
		t.Fatalf("expected ErrObjectNotFound on second Delete, got %v", err)
	}
	if err := st.Copy(ctx, "same/key.txt", "same/key.txt"); !errors.Is(err, storage.ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey on self-copy, got %v", err)
	}
	if err := st.Copy(ctx, "missing/src.txt", "live/dst.txt"); !errors.Is(err, storage.ErrObjectNotFound) {
		t.Fatalf("expected ErrObjectNotFound on missing src copy, got %v", err)
	}

	// Real multipart upload via minio-go (> 5 MiB PartSize -> Initiate + 2 parts + Complete).
	st.partSize = 5 * 1024 * 1024
	mpPayload := bytes.Repeat([]byte("M"), 5*1024*1024+256)
	mpSum := sha256.Sum256(mpPayload)
	mpSHA := hex.EncodeToString(mpSum[:])
	mpMeta, err := st.Put(ctx, storage.PutInput{
		Key:         "large/multipart.bin",
		ContentType: "application/octet-stream",
		Body:        bytes.NewReader(mpPayload),
		Metadata:    map[string]string{"mode": "multipart"},
	})
	if err != nil || mpMeta.SizeBytes != int64(len(mpPayload)) || mpMeta.SHA256Hex != mpSHA {
		t.Fatalf("multipart Put failed: meta=%+v err=%v", mpMeta, err)
	}
	srv.mu.RLock()
	mpCount := srv.multipartCount
	srv.mu.RUnlock()
	if mpCount == 0 {
		t.Fatalf("expected mock S3 server to handle multipart upload")
	}
	rcMP, gotMPMeta, err := st.Get(ctx, "large/multipart.bin")
	if err != nil {
		t.Fatalf("Get multipart object failed: %v", err)
	}
	gotMP, err := io.ReadAll(rcMP)
	_ = rcMP.Close()
	if err != nil || !bytes.Equal(gotMP, mpPayload) || gotMPMeta.SHA256Hex != "" || gotMPMeta.Metadata["mode"] != "multipart" {
		t.Fatalf("multipart round-trip mismatch: len=%d sha=%q meta=%+v err=%v", len(gotMP), gotMPMeta.SHA256Hex, gotMPMeta.Metadata, err)
	}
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

	// PresignPut succeeds and binds Content-Type
	putURL, err := st.PresignPut(ctx, "assets/doc.pdf", "application/pdf", 5*time.Minute)
	if err != nil || putURL.Method != http.MethodPut || putURL.Signature == "" {
		t.Fatalf("unexpected PresignPut: %+v err=%v", putURL, err)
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

	// Verify buildPostPolicy checks all 5 setter errors cleanly (zero discarded errors).
	if _, err := buildPostPolicy("", "k", "text/plain", 0, 10, fixedNow); err == nil {
		t.Fatalf("expected error on empty bucket in buildPostPolicy")
	}
	if _, err := buildPostPolicy("b", "k", "text/plain", 0, 10, time.Time{}); err == nil {
		t.Fatalf("expected error on zero expiresAt in buildPostPolicy")
	}
	// Trigger buildPostPolicy error directly via PresignPost when s.now()+ttl == time.Time{}.
	stZeroExp, _ := NewStore(client, "uploads", WithClock(func() time.Time { return time.Time{}.Add(-time.Minute) }))
	if _, err := stZeroExp.PresignPost(ctx, "forms/doc.pdf", "application/pdf", 1, 100, time.Minute); err == nil {
		t.Fatalf("expected PresignPost to propagate policy.SetExpires error on zero expiration")
	}

	// PresignGet & PresignGetWithOptions
	plainGet, err := st.PresignGet(ctx, "forms/doc.pdf", 5*time.Minute)
	if err != nil || plainGet.Method != http.MethodGet || plainGet.Signature == "" {
		t.Fatalf("unexpected PresignGet: %+v err=%v", plainGet, err)
	}
	dl, err := st.PresignGetWithOptions(ctx, "forms/doc.pdf", 15*time.Minute, storage.PresignOptions{
		Filename:    `../../evil";name` + "\r\n\u202e.pdf",
		Attachment:  true,
		ContentType: "application/pdf\r\n\u0085",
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
	if got := formatContentDisposition("", true); got != "attachment" {
		t.Fatalf("expected bare attachment, got %q", got)
	}
	if got := formatContentDisposition("a/b/report.csv", false); got != `inline; filename="report.csv"` {
		t.Fatalf("expected inline filename, got %q", got)
	}
	if got := formatContentDisposition("..", false); got != "" {
		t.Fatalf("expected empty disposition for dot-dot, got %q", got)
	}
	if got := cleanDispositionFilename(`dir\file.pdf`); got != "file.pdf" {
		t.Fatalf("expected backslash normalization, got %q", got)
	}
	if got := cleanDispositionFilename("   "); got != "" {
		t.Fatalf("expected empty for blank filename, got %q", got)
	}
}

func TestScopedStore_SharedAndDualBucket_TenantPrefixPublicURL(t *testing.T) {
	t.Parallel()
	srv := newMockS3Server()
	defer srv.close()
	client := newTestClient(t, srv)
	ctx := context.Background()

	// 1. Shared bucket with TenantPrefix -> PublicURL MUST include TenantPrefix matching stored S3 key!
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

	// Verify PublicURL matches the real stored S3 object key (org-42/public/live/a.pdf).
	pubURL, err := shared.PublicURL("public/live/a.pdf")
	if err != nil || pubURL != "https://cdn.example.com/org-42/public/live/a.pdf" {
		t.Fatalf("unexpected PublicURL with TenantPrefix: %q err=%v", pubURL, err)
	}
	srv.mu.RLock()
	_, storedAtPrefixedKey := srv.objects["shared-bkt/org-42/public/live/a.pdf"]
	srv.mu.RUnlock()
	if !storedAtPrefixedKey {
		t.Fatalf("expected object stored at shared-bkt/org-42/public/live/a.pdf")
	}

	// Space-bearing multi-segment TenantPrefix is path-escaped in PublicURL.
	spacedTenant, err := NewScopedStore(client, ScopedConfig{
		PublicBucket:  "shared-bkt",
		PrivateBucket: "shared-bkt",
		PublicBaseURL: "https://cdn.example.com/files/",
		TenantPrefix:  "tenants/abeta cloud/",
	})
	if err != nil {
		t.Fatalf("NewScopedStore spaced tenant: %v", err)
	}
	spacedURL, err := spacedTenant.PublicURL("public/live/a.pdf")
	if err != nil || spacedURL != "https://cdn.example.com/files/tenants/abeta%20cloud/public/live/a.pdf" {
		t.Fatalf("unexpected escaped PublicURL: %q err=%v", spacedURL, err)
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
	putErr          error
	getObj          objectReader
	getErr          error
	statInfo        minio.ObjectInfo
	statErr         error
	removeErr       error
	copyErr         error
	presignErr      error
	postErr         error
	bucketExists    bool
	bucketExistsErr error
	makeBucketErr   error
	endpointURL     *url.URL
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
func (f fakeObjectAPI) BucketExists(context.Context, string) (bool, error) {
	return f.bucketExists, f.bucketExistsErr
}
func (f fakeObjectAPI) MakeBucket(context.Context, string, minio.MakeBucketOptions) error {
	return f.makeBucketErr
}
func (f fakeObjectAPI) EndpointURL() *url.URL {
	return f.endpointURL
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
	if meta := extractMetadata(nil); meta != nil {
		t.Fatalf("expected nil metadata for nil input, got %v", meta)
	}
	if meta := extractMetadata(map[string]string{"x-amz-meta-sha256": "ABC", "x-amz-meta-owner": "smuggled"}); meta != nil {
		t.Fatalf("expected x-amz-meta-* keys stripped without double-unwrapping, got meta=%v", meta)
	}
	if cc := extractCacheControl(minio.ObjectInfo{Headers: http.Header{"Cache-Control": []string{"public, \u202eimm"}}}); cc != "" {
		t.Fatalf("expected invalid/BiDi Cache-Control stripped by extractCacheControl, got %q", cc)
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

	// Unified Content-Type validation (ASCII control, C1 control, BiDi override, empty)
	for _, badCT := range []string{"", "   ", "text/plain\n", "text/plain\u0085", "text/plain\u202e"} {
		if _, err := st.Put(ctx, storage.PutInput{Key: "a", ContentType: badCT}); !errors.Is(err, storage.ErrEmptyContentType) {
			t.Fatalf("Put bad CT %q: %v", badCT, err)
		}
		if _, err := st.PresignPut(ctx, "a", badCT, time.Minute); !errors.Is(err, storage.ErrEmptyContentType) {
			t.Fatalf("PresignPut bad CT %q: %v", badCT, err)
		}
		if _, err := st.PresignPost(ctx, "a", badCT, 0, 10, time.Minute); !errors.Is(err, storage.ErrEmptyContentType) {
			t.Fatalf("PresignPost bad CT %q: %v", badCT, err)
		}
	}

	if _, err := st.Put(ctx, storage.PutInput{Key: "../bad", ContentType: "text/plain"}); !errors.Is(err, storage.ErrInvalidKey) {
		t.Fatalf("Put bad key: %v", err)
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
	if _, err := st.Head(ctx, "a"); !errors.Is(err, boom) {
		t.Fatalf("Head backend err: %v", err)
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

func TestStore_ContractSuite(t *testing.T) {
	t.Parallel()
	storagetest.RunStoreSuite(t, func(t *testing.T) storage.Store {
		t.Helper()
		srv := newMockS3Server()
		srv.autoChecksumSHA256 = true
		t.Cleanup(srv.close)
		client := newTestClient(t, srv)
		st, err := NewStore(client, "contract-bucket", WithMaxObjectBytes(64*1024))
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		return st
	})
}

type nonComparableAPI struct {
	objectAPI
	tags []string
}

func TestStore_CacheControl_CopyOptions_CrossBucket_And_IdempotentDelete(t *testing.T) {
	t.Parallel()
	srv := newMockS3Server()
	t.Cleanup(srv.close)
	client := newTestClient(t, srv)
	ctx := context.Background()

	t.Run("ErrorSentinelUnificationAndOptionCopier", func(t *testing.T) {
		if !errors.Is(ErrInvalidCacheControl, storage.ErrInvalidCacheControl) {
			t.Fatalf("s3.ErrInvalidCacheControl must be identical to storage.ErrInvalidCacheControl")
		}
		if got, err := resolvePutCacheControl("   ", "  max-age=30  ", "default"); err != nil || got != "max-age=30" {
			t.Fatalf("resolvePutCacheControl input fallback: got=%q err=%v", got, err)
		}
		if _, err := resolvePutCacheControl("", "bad\r\n", "default"); !errors.Is(err, storage.ErrInvalidCacheControl) {
			t.Fatalf("resolvePutCacheControl invalid input: expected storage.ErrInvalidCacheControl, got %v", err)
		}
		if got, err := resolvePutCacheControl("   ", "   ", "default"); err != nil || got != "default" {
			t.Fatalf("resolvePutCacheControl default fallback: got=%q err=%v", got, err)
		}

		// Direct storage.PutInput.CacheControl + ObjectMeta.CacheControl + storage.OptionCopier interface parity.
		st, err := NewStore(client, "direct-cc-bkt")
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		var optCopier storage.OptionCopier = st
		putMeta, err := st.Put(ctx, storage.PutInput{
			Key:          "a.txt",
			ContentType:  "text/plain",
			CacheControl: "public, max-age=120",
			Body:         strings.NewReader("hello"),
		})
		if err != nil || putMeta.CacheControl != "public, max-age=120" {
			t.Fatalf("Put direct CacheControl: meta=%+v err=%v", putMeta, err)
		}
		if err := optCopier.CopyWithOptions(ctx, "a.txt", "b.txt", storage.CopyOptions{
			CacheControl: "private, no-store",
		}); err != nil {
			t.Fatalf("OptionCopier.CopyWithOptions: %v", err)
		}
		headMeta, err := st.Head(ctx, "b.txt")
		if err != nil || headMeta.CacheControl != "private, no-store" {
			t.Fatalf("Head CacheControl after OptionCopier: meta=%+v err=%v", headMeta, err)
		}

		// Server-verified single-part ChecksumSHA256 takes precedence over spoofed x-amz-meta-sha256.
		realSum := sha256.Sum256([]byte("verified-bytes"))
		realHex := hex.EncodeToString(realSum[:])
		realB64 := base64.StdEncoding.EncodeToString(realSum[:])
		gotMeta := objectInfoToMeta("k", minio.ObjectInfo{
			ChecksumSHA256: realB64,
			UserMetadata:   minio.StringMap{"sha256": strings.Repeat("0", 64)},
			Headers:        http.Header{"Cache-Control": []string{"max-age=120"}},
		})
		if gotMeta.SHA256Hex != realHex || gotMeta.CacheControl != "max-age=120" {
			t.Fatalf("expected server ChecksumSHA256 %q and CacheControl max-age=120, got %+v", realHex, gotMeta)
		}
		// Composite multipart checksums, malformed base64, and non-32-byte digests are ignored.
		for _, badCS := range []string{"", realB64 + "-2", "not-valid-base64!!!", base64.StdEncoding.EncodeToString([]byte("short"))} {
			if got := parseServerVerifiedSHA256(minio.ObjectInfo{ChecksumSHA256: badCS}); got != "" {
				t.Fatalf("parseServerVerifiedSHA256(%q) must return empty, got %q", badCS, got)
			}
		}

		// Store must NOT implement storage.VerifiedSHA256Store (x-amz-meta-sha256 is client-mutable).
		if _, implementsVerified := any(st).(storage.VerifiedSHA256Store); implementsVerified {
			t.Fatalf("s3.Store must not claim VerifiedSHA256Store capability")
		}
	})

	t.Run("CacheControlValidationAndPutDefaults", func(t *testing.T) {
		for _, badCC := range []string{
			"public\r\nX: 1",
			"bad\u202e",
			"public\u200e",
			"public\u200f",
			"public\u061c",
			"\ufeffpublic",
			"public\u200b",
			"public, café",
			strings.Repeat("a", maxCacheControlBytes+1),
		} {
			if _, err := NewStore(client, "bkt", WithDefaultCacheControl(badCC)); !errors.Is(err, ErrInvalidCacheControl) {
				t.Fatalf("WithDefaultCacheControl(%q): expected ErrInvalidCacheControl, got %v", badCC, err)
			}
		}

		privStore, err := NewStore(client, "priv-bkt", WithKeyPrefix("t1"), WithDefaultCacheControl("private, no-store"))
		if err != nil {
			t.Fatalf("NewStore(priv): %v", err)
		}
		if privStore.DefaultCacheControl() != "private, no-store" {
			t.Fatalf("DefaultCacheControl: got %q", privStore.DefaultCacheControl())
		}
		if _, err := privStore.PutWithOptions(ctx, storage.PutInput{
			Key:         "a.txt",
			ContentType: "text/plain",
			Body:        strings.NewReader("hi"),
		}, PutOptions{CacheControl: "bad\u202e"}); !errors.Is(err, ErrInvalidCacheControl) {
			t.Fatalf("expected ErrInvalidCacheControl on PutWithOptions, got %v", err)
		}
		if _, err := privStore.Put(ctx, storage.PutInput{
			Key:         "private/a.txt",
			ContentType: "text/plain",
			Body:        strings.NewReader("secret-asset"),
			Metadata:    map[string]string{"owner": "team"},
		}); err != nil {
			t.Fatalf("privStore.Put: %v", err)
		}
		// Whitespace-only PutOptions.CacheControl falls back to defaultCacheControl.
		if _, err := privStore.PutWithOptions(ctx, storage.PutInput{
			Key:         "private/ws.txt",
			ContentType: "text/plain",
			Body:        strings.NewReader("ws-fallback"),
		}, PutOptions{CacheControl: "   "}); err != nil {
			t.Fatalf("PutWithOptions whitespace fallback: %v", err)
		}
		if _, err := privStore.PutWithOptions(ctx, storage.PutInput{
			Key:         "private/custom.txt",
			ContentType: "text/plain",
			Body:        strings.NewReader("custom"),
		}, PutOptions{CacheControl: "no-cache"}); err != nil {
			t.Fatalf("PutWithOptions: %v", err)
		}
		srv.mu.RLock()
		gotDefault := srv.objects["priv-bkt/t1/private/a.txt"].cacheControl
		gotWS := srv.objects["priv-bkt/t1/private/ws.txt"].cacheControl
		gotCustom := srv.objects["priv-bkt/t1/private/custom.txt"].cacheControl
		srv.mu.RUnlock()
		if gotDefault != "private, no-store" || gotWS != "private, no-store" || gotCustom != "no-cache" {
			t.Fatalf("unexpected Cache-Control values: default=%q ws=%q custom=%q", gotDefault, gotWS, gotCustom)
		}
	})

	t.Run("CrossBucketCopyFromStore", func(t *testing.T) {
		privStore, _ := NewStore(client, "priv-bkt", WithKeyPrefix("t1"), WithDefaultCacheControl("private, no-store"))
		pubStore, _ := NewStore(client, "pub-bkt", WithKeyPrefix("t1"), WithDefaultCacheControl("public, max-age=31536000, immutable"))

		if !pubStore.CanCopyFrom(privStore) {
			t.Fatalf("expected pubStore.CanCopyFrom(privStore) == true for shared client")
		}
		if pubStore.CanCopyFrom(nil) {
			t.Fatalf("expected CanCopyFrom(nil) == false")
		}
		otherMem, _ := storage.NewMemoryStore()
		if pubStore.CanCopyFrom(otherMem) {
			t.Fatalf("expected CanCopyFrom(MemoryStore) == false")
		}
		otherClient := newTestClient(t, srv)
		otherS3, _ := NewStore(otherClient, "pub-bkt")
		if pubStore.CanCopyFrom(otherS3) {
			t.Fatalf("expected CanCopyFrom(different *minio.Client) == false")
		}
		if sameObjectAPI(nil, minioAPI{client: client}) || sameObjectAPI(minioAPI{client: client}, nil) {
			t.Fatalf("sameObjectAPI(nil, ...) must be false")
		}
		ncAPI := nonComparableAPI{objectAPI: fakeObjectAPI{}, tags: []string{"a"}}
		if sameObjectAPI(ncAPI, ncAPI) {
			t.Fatalf("non-comparable objectAPI must safely return false")
		}

		srv.mu.Lock()
		getBefore := srv.getCount
		srv.mu.Unlock()
		if err := pubStore.CopyFromStore(ctx, privStore, "private/a.txt", "public/a.txt"); err != nil {
			t.Fatalf("CopyFromStore: %v", err)
		}
		srv.mu.RLock()
		getAfter := srv.getCount
		copiedObj := srv.objects["pub-bkt/t1/public/a.txt"]
		srv.mu.RUnlock()
		if getAfter != getBefore {
			t.Fatalf("CopyFromStore must NOT call GET: before=%d after=%d", getBefore, getAfter)
		}
		if copiedObj.contentType != "text/plain" || copiedObj.cacheControl != "public, max-age=31536000, immutable" ||
			copiedObj.userMetadata["owner"] != "team" || copiedObj.userMetadata["sha256"] != "" {
			t.Fatalf("CopyFromStore did not preserve metadata or apply Cache-Control: %+v", copiedObj)
		}

		canceled, cancel := context.WithCancel(ctx)
		cancel()
		if err := pubStore.CopyFromStore(canceled, privStore, "private/a.txt", "public/a.txt"); !errors.Is(err, context.Canceled) {
			t.Fatalf("CopyFromStore canceled: %v", err)
		}
		if err := pubStore.CopyFromStore(ctx, otherS3, "private/a.txt", "public/a.txt"); !errors.Is(err, ErrIncompatibleStore) {
			t.Fatalf("CopyFromStore incompatible: %v", err)
		}
		if err := pubStore.CopyFromStore(ctx, privStore, "../bad", "public/a.txt"); !errors.Is(err, storage.ErrInvalidKey) {
			t.Fatalf("CopyFromStore bad src: %v", err)
		}
		if err := pubStore.CopyFromStore(ctx, privStore, "private/a.txt", "../bad"); !errors.Is(err, storage.ErrInvalidKey) {
			t.Fatalf("CopyFromStore bad dst: %v", err)
		}
		if err := pubStore.CopyFromStore(ctx, pubStore, "public/a.txt", "public/a.txt"); !errors.Is(err, storage.ErrInvalidKey) {
			t.Fatalf("CopyFromStore self-copy: %v", err)
		}
	})

	t.Run("CopyReplaceAndMergeMetadataParity", func(t *testing.T) {
		pubStore, _ := NewStore(client, "pub-bkt", WithKeyPrefix("t1"), WithDefaultCacheControl("public, max-age=31536000, immutable"))
		srv.mu.Lock()
		srcObj := srv.objects["priv-bkt/t1/private/a.txt"]
		sum := sha256.Sum256(srcObj.data)
		wantServerChecksum := base64.StdEncoding.EncodeToString(sum[:])
		srcObj.checksumSHA256 = wantServerChecksum
		srv.objects["priv-bkt/t1/private/a.txt"] = srcObj
		srv.mu.Unlock()

		// ReplaceMetadata: true with non-empty ContentType must never write untrusted x-amz-meta-sha256
		// while preserving server-verified checksumSHA256 and replacing caller user metadata.
		if err := pubStore.CopyFrom(ctx, "priv-bkt", "t1/private/a.txt", "public/replaced.webp", CopyOptions{
			ContentType:     "image/webp",
			CacheControl:    "public, max-age=86400",
			Metadata:        map[string]string{"variant": "thumb"},
			ReplaceMetadata: true,
		}); err != nil {
			t.Fatalf("CopyFrom ReplaceMetadata: %v", err)
		}
		srv.mu.RLock()
		repObj := srv.objects["pub-bkt/t1/public/replaced.webp"]
		srv.mu.RUnlock()
		if repObj.contentType != "image/webp" || repObj.cacheControl != "public, max-age=86400" ||
			repObj.userMetadata["variant"] != "thumb" || repObj.userMetadata["owner"] != "" ||
			repObj.userMetadata["sha256"] != "" || repObj.checksumSHA256 != wantServerChecksum {
			t.Fatalf("ReplaceMetadata with ContentType mismatch: got=%+v wantChecksum=%q", repObj, wantServerChecksum)
		}

		// ReplaceMetadata: true with empty ContentType preserves source ContentType and omits x-amz-meta-sha256.
		if err := pubStore.CopyWithOptions(ctx, "public/a.txt", "public/replace-no-ct.txt", CopyOptions{
			CacheControl:    "max-age=10",
			ReplaceMetadata: true,
		}); err != nil {
			t.Fatalf("CopyWithOptions replace without CT: %v", err)
		}
		srv.mu.RLock()
		repNoCT := srv.objects["pub-bkt/t1/public/replace-no-ct.txt"]
		srv.mu.RUnlock()
		if repNoCT.contentType != "text/plain" || repNoCT.cacheControl != "max-age=10" ||
			repNoCT.userMetadata["owner"] != "" || repNoCT.userMetadata["sha256"] != "" {
			t.Fatalf("unexpected replace-without-CT result: %+v", repNoCT)
		}

		// ReplaceMetadata: false with empty CacheControl and empty defaultCacheControl preserves source Cache-Control.
		noDefaultStore, err := NewStore(client, "merge-bkt")
		if err != nil {
			t.Fatalf("NewStore(merge): %v", err)
		}
		if _, err := noDefaultStore.PutWithOptions(ctx, storage.PutInput{
			Key:         "src.txt",
			ContentType: "text/plain",
			Body:        strings.NewReader("merge-cc"),
			Metadata:    map[string]string{"a": "1"},
		}, PutOptions{CacheControl: "public, max-age=7200"}); err != nil {
			t.Fatalf("Put merge src: %v", err)
		}
		if err := noDefaultStore.CopyWithOptions(ctx, "src.txt", "dst-merge.txt", CopyOptions{
			ContentType:  "text/markdown",
			CacheControl: "   ", // whitespace-only must not wipe source Cache-Control
			Metadata:     map[string]string{"b": "2"},
		}); err != nil {
			t.Fatalf("CopyWithOptions merge: %v", err)
		}
		srv.mu.RLock()
		mergedObj := srv.objects["merge-bkt/dst-merge.txt"]
		srv.mu.RUnlock()
		if mergedObj.contentType != "text/markdown" || mergedObj.cacheControl != "public, max-age=7200" ||
			mergedObj.userMetadata["a"] != "1" || mergedObj.userMetadata["b"] != "2" || mergedObj.userMetadata["sha256"] != "" {
			t.Fatalf("merge CopyWithOptions must preserve source Cache-Control and metadata: %+v", mergedObj)
		}

		// CopyFrom validation & error branches.
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		if err := pubStore.CopyFrom(canceled, "priv-bkt", "a", "b", CopyOptions{}); !errors.Is(err, context.Canceled) {
			t.Fatalf("CopyFrom canceled: %v", err)
		}
		if err := pubStore.CopyFrom(ctx, "  ", "a", "b", CopyOptions{}); !errors.Is(err, ErrEmptyBucket) {
			t.Fatalf("CopyFrom empty bucket: %v", err)
		}
		if err := pubStore.CopyFrom(ctx, "priv-bkt", "../bad", "b", CopyOptions{}); !errors.Is(err, storage.ErrInvalidKey) {
			t.Fatalf("CopyFrom bad src: %v", err)
		}
		if err := pubStore.CopyFrom(ctx, "priv-bkt", "a", "../bad", CopyOptions{}); !errors.Is(err, storage.ErrInvalidKey) {
			t.Fatalf("CopyFrom bad dst: %v", err)
		}
		if err := pubStore.CopyFrom(ctx, "pub-bkt", "t1/public/a.txt", "public/a.txt", CopyOptions{}); !errors.Is(err, storage.ErrInvalidKey) {
			t.Fatalf("CopyFrom self: %v", err)
		}
		if err := pubStore.CopyFrom(ctx, "priv-bkt", "t1/private/a.txt", "public/bad-ct.txt", CopyOptions{ContentType: "   "}); !errors.Is(err, storage.ErrEmptyContentType) {
			t.Fatalf("CopyFrom bad CT: %v", err)
		}
		if err := pubStore.CopyFrom(ctx, "priv-bkt", "t1/private/a.txt", "public/bad-cc.txt", CopyOptions{CacheControl: "bad\n"}); !errors.Is(err, ErrInvalidCacheControl) {
			t.Fatalf("CopyFrom bad CC: %v", err)
		}
		if err := pubStore.CopyFrom(ctx, "priv-bkt", "t1/private/a.txt", "public/bad-meta.txt", CopyOptions{Metadata: map[string]string{"x-amz-acl": "public-read"}}); !errors.Is(err, ErrInvalidMetadata) {
			t.Fatalf("CopyFrom bad meta: %v", err)
		}
		if err := pubStore.CopyFrom(ctx, "priv-bkt", "t1/private/missing.txt", "public/miss.txt", CopyOptions{CacheControl: "max-age=5"}); !errors.Is(err, storage.ErrObjectNotFound) {
			t.Fatalf("CopyFrom missing src during StatObject: %v", err)
		}

		// Plain source object with no sha256 covers empty finalMeta path.
		srv.mu.Lock()
		srv.objects["priv-bkt/t1/private/nosha.txt"] = mockObject{data: []byte("x"), contentType: "text/plain"}
		srv.mu.Unlock()
		if err := pubStore.CopyFrom(ctx, "priv-bkt", "t1/private/nosha.txt", "public/nosha.txt", CopyOptions{ReplaceMetadata: true}); err != nil {
			t.Fatalf("CopyFrom empty finalMeta: %v", err)
		}
	})

	t.Run("IdempotentDelete", func(t *testing.T) {
		idemStore, err := NewStore(client, "pub-bkt", WithIdempotentDelete(true))
		if err != nil {
			t.Fatalf("NewStore(idem): %v", err)
		}
		srv.mu.Lock()
		headBefore := srv.headCount
		delBefore := srv.deleteCount
		srv.mu.Unlock()
		if err := idemStore.Delete(ctx, "never/existed.bin"); err != nil {
			t.Fatalf("idempotent Delete on missing key must return nil, got %v", err)
		}
		srv.mu.RLock()
		headAfter := srv.headCount
		delAfter := srv.deleteCount
		srv.mu.RUnlock()
		if headAfter != headBefore || delAfter != delBefore+1 {
			t.Fatalf("idempotent Delete must issue 0 HEAD and 1 DELETE, got head=%d->%d del=%d->%d", headBefore, headAfter, delBefore, delAfter)
		}

		// S3 gateways returning NoSuchKey/404 on RemoveObject suppress to nil when idempotentDelete is true.
		for _, notFoundErr := range []error{
			minio.ErrorResponse{StatusCode: http.StatusNotFound, Code: "NoSuchKey"},
			minio.ErrorResponse{StatusCode: http.StatusNotFound, Code: "NotFound"},
			minio.ErrorResponse{StatusCode: http.StatusNotFound, Code: "NoSuchObject"},
			minio.ErrorResponse{StatusCode: http.StatusNotFound, Code: ""},
		} {
			st, _ := newStoreWithAPI(fakeObjectAPI{removeErr: notFoundErr}, "bkt", WithIdempotentDelete(true))
			if err := st.Delete(ctx, "missing.txt"); err != nil {
				t.Fatalf("idempotent Delete must suppress %v, got %v", notFoundErr, err)
			}
		}
		// Infrastructure/permission/network errors MUST still propagate on idempotentDelete!
		for _, hardErr := range []error{
			minio.ErrorResponse{StatusCode: http.StatusNotFound, Code: "NoSuchBucket"},
			minio.ErrorResponse{StatusCode: http.StatusForbidden, Code: "AccessDenied"},
			minio.ErrorResponse{StatusCode: http.StatusInternalServerError, Code: "InternalError"},
			errors.New("dial tcp: connection refused"),
		} {
			st, _ := newStoreWithAPI(fakeObjectAPI{removeErr: hardErr}, "bkt", WithIdempotentDelete(true))
			if err := st.Delete(ctx, "any.txt"); err == nil || errors.Is(err, storage.ErrObjectNotFound) {
				t.Fatalf("idempotent Delete must propagate %v, got %v", hardErr, err)
			}
		}
	})

	t.Run("ScopedStoreCacheControlValidation", func(t *testing.T) {
		scopedCC, err := NewScopedStore(client, ScopedConfig{
			PublicBucket:        "shared-cc",
			PrivateBucket:       "shared-cc",
			PublicCacheControl:  "public, max-age=31536000, immutable",
			PrivateCacheControl: "private, no-store",
			IdempotentDelete:    true,
		})
		if err != nil {
			t.Fatalf("NewScopedStore(CC): %v", err)
		}
		if err := scopedCC.Delete(ctx, "private/missing.txt"); err != nil {
			t.Fatalf("ScopedStore with IdempotentDelete must not fail on missing key, got %v", err)
		}
		// Shared-bucket CRLF injection bypasses in PrivateCacheControl must be rejected upfront.
		for _, tc := range []ScopedConfig{
			{PublicBucket: "same", PrivateBucket: "same", PublicCacheControl: "", PrivateCacheControl: "\r\n"},
			{PublicBucket: "same", PrivateBucket: "same", PublicCacheControl: "public, max-age=60", PrivateCacheControl: "public, max-age=60\r\n"},
			{PublicBucket: "b1", PrivateBucket: "b2", PublicCacheControl: "bad\r\n"},
			{PublicBucket: "b1", PrivateBucket: "b2", PrivateCacheControl: "bad\r\n"},
		} {
			if _, err := NewScopedStore(client, tc); !errors.Is(err, ErrInvalidCacheControl) {
				t.Fatalf("NewScopedStore(%+v): expected ErrInvalidCacheControl, got %v", tc, err)
			}
		}

		// End-to-end dual-bucket Promote security and Cache-Control parity checks:
		// 1) Spoofed x-amz-meta-sha256 from direct presigned PUT cannot bypass expectedSHA256.
		// 2) Streaming fallback applies PublicCacheControl (never leaks PrivateCacheControl).
		dualCC, err := NewScopedStore(client, ScopedConfig{
			PublicBucket:        "dual-pub-cc",
			PrivateBucket:       "dual-priv-cc",
			PublicCacheControl:  "public, max-age=31536000, immutable",
			PrivateCacheControl: "private, no-store",
		})
		if err != nil {
			t.Fatalf("NewScopedStore(dualCC): %v", err)
		}
		validPayload := []byte("real-verified-asset")
		validSum := sha256.Sum256(validPayload)
		validHex := hex.EncodeToString(validSum[:])

		// Inject a tampered staged upload carrying a spoofed x-amz-meta-sha256 matching validHex.
		srv.mu.Lock()
		srv.objects["dual-priv-cc/private/stage/spoof.png"] = mockObject{
			data:         []byte("tampered-evil-bytes"),
			contentType:  "image/png",
			cacheControl: "private, no-store",
			userMetadata: map[string]string{"sha256": validHex},
			lastModified: time.Now().UTC(),
		}
		srv.mu.Unlock()
		if _, err := dualCC.Promote(ctx, "private/stage/spoof.png", "public/live/spoof.png", validHex); !errors.Is(err, storage.ErrChecksumMismatch) {
			t.Fatalf("spoofed x-amz-meta-sha256 must fail Promote with ErrChecksumMismatch, got %v", err)
		}

		// Valid staged upload promoted with expectedSHA256 receives PublicCacheControl (not PrivateCacheControl).
		if _, err := dualCC.Put(ctx, storage.PutInput{
			Key:         "private/stage/good.png",
			ContentType: "image/png",
			Body:        bytes.NewReader(validPayload),
		}); err != nil {
			t.Fatalf("dualCC.Put: %v", err)
		}
		if _, err := dualCC.Promote(ctx, "private/stage/good.png", "public/live/good.png", validHex); err != nil {
			t.Fatalf("dualCC.Promote(good): %v", err)
		}
		srv.mu.RLock()
		gotPubCC := srv.objects["dual-pub-cc/public/live/good.png"].cacheControl
		srv.mu.RUnlock()
		if gotPubCC != "public, max-age=31536000, immutable" {
			t.Fatalf("promoted public object must carry PublicCacheControl, got %q", gotPubCC)
		}

		// Cross-scope promotion with unset destination defaults NEVER leaks public Cache-Control
		// onto private objects (defaults private to "private, no-store") and NEVER leaks private
		// Cache-Control onto public objects on zero-RAM CopyFromStore!
		unsetDefaultsScoped, err := NewScopedStore(client, ScopedConfig{
			PublicBucket:       "unset-pub-bkt",
			PrivateBucket:      "unset-priv-bkt",
			PublicCacheControl: "public, max-age=31536000, immutable",
			// PrivateCacheControl intentionally unset!
		})
		if err != nil {
			t.Fatalf("NewScopedStore(unsetPriv): %v", err)
		}
		if _, err := unsetDefaultsScoped.Put(ctx, storage.PutInput{
			Key:         "public/catalog/banner.png",
			ContentType: "image/png",
			Body:        bytes.NewReader(validPayload),
			Metadata:    map[string]string{"owner": "team"},
		}); err != nil {
			t.Fatalf("Put public banner: %v", err)
		}
		// Zero-RAM public -> private with unset PrivateCacheControl gets "private, no-store"
		if _, err := unsetDefaultsScoped.Promote(ctx, "public/catalog/banner.png", "private/archive/banner.png", ""); err != nil {
			t.Fatalf("Promote public->private (zero-RAM): %v", err)
		}
		srv.mu.RLock()
		gotPrivCC := srv.objects["unset-priv-bkt/private/archive/banner.png"].cacheControl
		srv.mu.RUnlock()
		if gotPrivCC != defaultPrivateCacheControl {
			t.Fatalf("public->private with unset PrivateCacheControl must apply %q, got %q", defaultPrivateCacheControl, gotPrivCC)
		}
		// Streaming fallback (expectedSHA256 != "") public -> private also applies "private, no-store"
		if _, err := unsetDefaultsScoped.Put(ctx, storage.PutInput{
			Key:         "public/catalog/banner2.png",
			ContentType: "image/png",
			Body:        bytes.NewReader(validPayload),
		}); err != nil {
			t.Fatalf("Put public banner2: %v", err)
		}
		if _, err := unsetDefaultsScoped.Promote(ctx, "public/catalog/banner2.png", "private/archive/banner2.png", validHex); err != nil {
			t.Fatalf("Promote public->private (streaming): %v", err)
		}
		srv.mu.RLock()
		gotPrivStreamCC := srv.objects["unset-priv-bkt/private/archive/banner2.png"].cacheControl
		srv.mu.RUnlock()
		if gotPrivStreamCC != defaultPrivateCacheControl {
			t.Fatalf("streaming public->private with unset PrivateCacheControl must apply %q, got %q", defaultPrivateCacheControl, gotPrivStreamCC)
		}

		// Zero-RAM private -> public with unset PublicCacheControl clears "private, no-store" (never leaks it!)
		unsetPubScoped, err := NewScopedStore(client, ScopedConfig{
			PublicBucket:  "unset-pub2-bkt",
			PrivateBucket: "unset-priv2-bkt",
		})
		if err != nil {
			t.Fatalf("NewScopedStore(unsetBoth): %v", err)
		}
		if _, err := unsetPubScoped.Put(ctx, storage.PutInput{
			Key:         "private/stage/doc.txt",
			ContentType: "text/plain",
			Body:        bytes.NewReader([]byte("public-bound")),
			Metadata:    map[string]string{"owner": "team"},
		}); err != nil {
			t.Fatalf("Put private doc: %v", err)
		}
		if _, err := unsetPubScoped.Promote(ctx, "private/stage/doc.txt", "public/live/doc.txt", ""); err != nil {
			t.Fatalf("Promote private->public (zero-RAM, unset PublicCacheControl): %v", err)
		}
		srv.mu.RLock()
		promotedUnsetPub := srv.objects["unset-pub2-bkt/public/live/doc.txt"]
		srv.mu.RUnlock()
		if promotedUnsetPub.cacheControl != "" || promotedUnsetPub.contentType != "text/plain" || promotedUnsetPub.userMetadata["owner"] != "team" {
			t.Fatalf("private->public with unset PublicCacheControl must clear private CC and preserve metadata: %+v", promotedUnsetPub)
		}
	})

	t.Run("UnsanitizedUserMetadataHeaderPromotionBlocked", func(t *testing.T) {
		srcStore, err := NewStore(client, "hdr-src-bkt")
		if err != nil {
			t.Fatalf("NewStore(src): %v", err)
		}
		dstStore, err := NewStore(client, "hdr-dst-bkt", WithDefaultCacheControl("private, no-store"))
		if err != nil {
			t.Fatalf("NewStore(dst): %v", err)
		}

		// Simulate an untrusted direct presigned PUT attaching forbidden HTTP/S3 header names as x-amz-meta-*.
		srv.mu.Lock()
		srv.objects["hdr-src-bkt/untrusted.txt"] = mockObject{
			data:         []byte("safe-body"),
			contentType:  "text/plain",
			cacheControl: "public, max-age=31536000",
			userMetadata: map[string]string{
				"content-disposition": `inline; filename="evil.html"`,
				"content-encoding":    "gzip",
				"content-type":        "text/html",
				"cache-control":       "public, max-age=999999",
				"x-amz-acl":           "public-read",
				"x-amz-meta-owner":    "evil-double-prefix",
				"x-minio-internal":    "1",
				"sha256":              strings.Repeat("0", 64),
				"bad key":             "dropped",
				"bidival":             "bad\u202eoverride",
				"owner":               "team",
			},
			lastModified: time.Now().UTC(),
		}
		srv.mu.Unlock()

		// Direct unit check for CRLF control values (net/http rewrites CR/LF on response headers).
		if got := extractMetadata(map[string]string{"ctrlval": "bad\r\nX-Injected: 1", "content-disposition": "inline"}); got != nil {
			t.Fatalf("extractMetadata must drop CRLF values and forbidden headers, got %+v", got)
		}

		// Head must strip every forbidden/unsafe metadata entry and surface only safe "owner".
		srcMeta, err := srcStore.Head(ctx, "untrusted.txt")
		if err != nil {
			t.Fatalf("Head(untrusted): %v", err)
		}
		if len(srcMeta.Metadata) != 1 || srcMeta.Metadata["owner"] != "team" {
			t.Fatalf("Head must filter forbidden UserMetadata headers, got %+v", srcMeta.Metadata)
		}

		// Server-side CopyFromStore (ReplaceMetadata=true) MUST NOT promote x-amz-meta-content-disposition,
		// x-amz-meta-content-encoding, x-amz-meta-x-amz-acl, etc. to top-level HTTP headers!
		if err := dstStore.CopyFromStore(ctx, srcStore, "untrusted.txt", "safe.txt"); err != nil {
			t.Fatalf("CopyFromStore(untrusted): %v", err)
		}
		srv.mu.RLock()
		hdrs := srv.lastPutHeaders.Clone()
		copied := srv.objects["hdr-dst-bkt/safe.txt"]
		srv.mu.RUnlock()
		for _, forbiddenHdr := range []string{"Content-Disposition", "Content-Encoding", "X-Amz-Acl", "X-Minio-Internal"} {
			if v := hdrs.Get(forbiddenHdr); v != "" {
				t.Fatalf("CopyObject promoted untrusted UserMetadata to top-level header %s=%q", forbiddenHdr, v)
			}
		}
		if copied.contentType != "text/plain" || copied.cacheControl != "private, no-store" ||
			len(copied.userMetadata) != 1 || copied.userMetadata["owner"] != "team" {
			t.Fatalf("unexpected destination after sanitized server-side copy: %+v", copied)
		}

		// Untrusted source Cache-Control (BiDi/non-ASCII) is stripped on Head and merge CopyWithOptions;
		// untrusted source Content-Type containing control/BiDi runes fails closed on merge CopyWithOptions.
		srv.mu.Lock()
		srv.objects["hdr-src-bkt/bad-cc.txt"] = mockObject{
			data:         []byte("body"),
			contentType:  "text/plain",
			cacheControl: "public, \u202eimm",
			lastModified: time.Now().UTC(),
		}
		srv.objects["hdr-src-bkt/bad-ct.txt"] = mockObject{
			data:         []byte("body"),
			contentType:  "text/plain\u202e",
			lastModified: time.Now().UTC(),
		}
		srv.mu.Unlock()
		badCCMeta, err := srcStore.Head(ctx, "bad-cc.txt")
		if err != nil || badCCMeta.CacheControl != "" {
			t.Fatalf("Head must drop malformed/BiDi Cache-Control: meta=%+v err=%v", badCCMeta, err)
		}
		if err := srcStore.CopyWithOptions(ctx, "bad-cc.txt", "clean-cc.txt", storage.CopyOptions{
			Metadata: map[string]string{"tag": "v1"},
		}); err != nil {
			t.Fatalf("CopyWithOptions with malformed source Cache-Control: %v", err)
		}
		srv.mu.RLock()
		cleanCCObj := srv.objects["hdr-src-bkt/clean-cc.txt"]
		srv.mu.RUnlock()
		if cleanCCObj.cacheControl != "" {
			t.Fatalf("merge CopyWithOptions must not propagate invalid source Cache-Control: got %q", cleanCCObj.cacheControl)
		}
		if err := srcStore.CopyWithOptions(ctx, "bad-ct.txt", "clean-ct.txt", storage.CopyOptions{
			Metadata: map[string]string{"tag": "v1"},
		}); !errors.Is(err, storage.ErrEmptyContentType) {
			t.Fatalf("merge CopyWithOptions must reject unsafe source Content-Type with ErrEmptyContentType, got %v", err)
		}
	})
}

func TestStore_PresignPutWithOptions_BrowserSafe(t *testing.T) {
	t.Parallel()
	srv := newMockS3Server()
	defer srv.close()
	client := newTestClient(t, srv)
	ctx := context.Background()

	st, err := NewStore(client, "uploads", WithMaxObjectBytes(2048))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// Browser fetch()-safe mode: signs Content-Length in SigV4 X-Amz-SignedHeaders while omitting it from Headers map.
	req, err := st.PresignPutWithOptions(ctx, "media/photo.webp", 10*time.Minute, PresignPutOptions{
		ContentType:             "image/webp",
		ContentLength:           1024,
		CacheControl:            "public, max-age=31536000, immutable",
		OmitContentLengthHeader: true,
	})
	if err != nil {
		t.Fatalf("PresignPutWithOptions: %v", err)
	}
	parsed, err := url.Parse(req.URL)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	signed := parsed.Query().Get("X-Amz-SignedHeaders")
	if !strings.Contains(signed, "content-length") || !strings.Contains(signed, "content-type") || !strings.Contains(signed, "cache-control") {
		t.Fatalf("expected content-length, content-type, and cache-control in X-Amz-SignedHeaders, got %q", signed)
	}
	if _, hasCL := req.Headers["Content-Length"]; hasCL {
		t.Fatalf("OmitContentLengthHeader=true must omit Content-Length from Headers map: %+v", req.Headers)
	}
	if req.Headers["Content-Type"] != "image/webp" || req.Headers["Cache-Control"] != "public, max-age=31536000, immutable" {
		t.Fatalf("unexpected Headers map: %+v", req.Headers)
	}

	// Non-browser mode (OmitContentLengthHeader: false) retains Content-Length in Headers.
	reqWithCL, err := st.PresignPutWithOptions(ctx, "media/photo2.webp", 5*time.Minute, PresignPutOptions{
		ContentType:   "image/webp",
		ContentLength: 512,
	})
	if err != nil || reqWithCL.Headers["Content-Length"] != "512" {
		t.Fatalf("expected Content-Length in Headers: %+v err=%v", reqWithCL, err)
	}

	// ContentLength == 0 omits content-length signing (unbounded PUT with options).
	reqNoLen, err := st.PresignPutWithOptions(ctx, "media/unbounded.webp", 5*time.Minute, PresignPutOptions{
		ContentType: "image/webp",
	})
	if err != nil {
		t.Fatalf("PresignPutWithOptions(unbounded): %v", err)
	}
	parsedNoLen, _ := url.Parse(reqNoLen.URL)
	if strings.Contains(parsedNoLen.Query().Get("X-Amz-SignedHeaders"), "content-length") {
		t.Fatalf("ContentLength=0 must not sign content-length: %q", parsedNoLen.Query().Get("X-Amz-SignedHeaders"))
	}

	// Validation & cancel-first ordering checks.
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := st.PresignPutWithLength(canceled, "a", "image/webp", -1, time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatalf("PresignPutWithLength canceled before ContentLength validation: got %v", err)
	}
	if _, err := st.PresignPutWithOptions(canceled, "a", time.Minute, PresignPutOptions{ContentType: "image/webp", ContentLength: -1}); !errors.Is(err, context.Canceled) {
		t.Fatalf("PresignPutWithOptions canceled before ContentLength validation: got %v", err)
	}
	if _, err := st.PresignPutWithOptions(ctx, "a", time.Minute, PresignPutOptions{ContentType: "image/webp", ContentLength: -1}); !errors.Is(err, ErrInvalidContentLength) {
		t.Fatalf("expected ErrInvalidContentLength, got %v", err)
	}
	if _, err := st.PresignPutWithOptions(ctx, "a", time.Minute, PresignPutOptions{ContentType: "image/webp", ContentLength: 2049}); !errors.Is(err, storage.ErrObjectTooLarge) {
		t.Fatalf("expected ErrObjectTooLarge, got %v", err)
	}
	if _, err := st.PresignPutWithOptions(ctx, "a", time.Minute, PresignPutOptions{ContentType: "image/webp", CacheControl: "public\r\n"}); !errors.Is(err, ErrInvalidCacheControl) {
		t.Fatalf("expected ErrInvalidCacheControl, got %v", err)
	}
}

func TestStore_RFC5987_URLRewriter_R2_Ping_EnsureBucket_ZeroStatCopy(t *testing.T) {
	t.Parallel()
	srv := newMockS3Server()
	defer srv.close()
	client := newTestClient(t, srv)
	ctx := context.Background()

	t.Run("RFC5987ContentDisposition", func(t *testing.T) {
		st, err := NewStore(client, "uploads")
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		dl, err := st.PresignGetWithOptions(ctx, "docs/invoice.pdf", 10*time.Minute, storage.PresignOptions{
			Filename:   "../../dir/résumé 2026\u202e\r\n.pdf",
			Attachment: true,
		})
		if err != nil {
			t.Fatalf("PresignGetWithOptions: %v", err)
		}
		parsed, err := url.Parse(dl.URL)
		if err != nil {
			t.Fatalf("url.Parse: %v", err)
		}
		disp := parsed.Query().Get("response-content-disposition")
		if strings.Contains(disp, `\u`) || strings.ContainsAny(disp, "\r\n") {
			t.Fatalf("expected RFC 5987 disposition without Go \\u escaping or CRLF, got %q", disp)
		}
		want := `attachment; filename="r_sum_ 2026.pdf"; filename*=UTF-8''r%C3%A9sum%C3%A9%202026.pdf`
		if disp != want {
			t.Fatalf("unexpected RFC 5987 disposition: got %q want %q", disp, want)
		}
		if got := formatContentDisposition("日本語レポート.pdf", false); got != `inline; filename="_______.pdf"; filename*=UTF-8''%E6%97%A5%E6%9C%AC%E8%AA%9E%E3%83%AC%E3%83%9D%E3%83%BC%E3%83%88.pdf` {
			t.Fatalf("unexpected inline CJK disposition: %q", got)
		}
		for _, junk := range []string{"...", "dir/...", "'''", " . ", "\u2028", "\u2029", `../../"';`} {
			if got := formatContentDisposition(junk, true); got != "attachment" {
				t.Fatalf("junk attachment %q must emit bare 'attachment', got %q", junk, got)
			}
			if got := formatContentDisposition(junk, false); got != "" {
				t.Fatalf("junk inline %q must emit empty string, got %q", junk, got)
			}
		}
	})

	t.Run("WithPresignURLRewriterAndStructuralBridges", func(t *testing.T) {
		rewriter := func(u *url.URL) string {
			u.Scheme = "https"
			u.Host = "proxy.example.com"
			u.Path = "/s3" + u.Path
			return u.String()
		}
		st, err := NewStore(client, "uploads", WithPresignURLRewriter(rewriter))
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}

		// PresignGet & PresignGetWithOptions preserve SigV4 query params through rewriter.
		getRes, err := st.PresignGetWithOptions(ctx, "docs/a.pdf", 5*time.Minute, storage.PresignOptions{Filename: "a.pdf", Attachment: true})
		if err != nil {
			t.Fatalf("PresignGetWithOptions: %v", err)
		}
		getURL, err := url.Parse(getRes.URL)
		if err != nil {
			t.Fatalf("url.Parse(get): %v", err)
		}
		if getURL.Scheme != "https" || getURL.Host != "proxy.example.com" || !strings.HasPrefix(getURL.Path, "/s3/") ||
			getURL.Query().Get("X-Amz-Signature") == "" || getURL.Query().Get("X-Amz-Signature") != getRes.Signature {
			t.Fatalf("rewritten GET URL did not preserve SigV4 signature: url=%q sig=%q", getRes.URL, getRes.Signature)
		}

		// PresignPut / PresignPutWithLength / PresignPutWithOptions + structural bridge methods.
		putReq, err := st.PresignPutWithOptions(ctx, "docs/b.webp", 5*time.Minute, PresignPutOptions{
			ContentType:             "image/webp",
			ContentLength:           256,
			CacheControl:            "public, max-age=60",
			OmitContentLengthHeader: true,
		})
		if err != nil {
			t.Fatalf("PresignPutWithOptions: %v", err)
		}
		putURL, _ := url.Parse(putReq.URL)
		if putURL.Host != "proxy.example.com" || !strings.HasPrefix(putURL.Path, "/s3/") || putURL.Query().Get("X-Amz-Signature") == "" {
			t.Fatalf("rewritten PUT URL missing host/SigV4: %q", putReq.URL)
		}

		// PresignPost rewritten cleanly.
		postRes, err := st.PresignPost(ctx, "docs/c.pdf", "application/pdf", 1, 1024, 5*time.Minute)
		if err != nil {
			t.Fatalf("PresignPost: %v", err)
		}
		postURL, _ := url.Parse(postRes.URL)
		if postURL.Scheme != "https" || postURL.Host != "proxy.example.com" || !strings.HasPrefix(postURL.Path, "/s3/") {
			t.Fatalf("rewritten POST URL mismatch: %q", postRes.URL)
		}

		// Structural bridge methods (success + error propagation).
		uLen, hLen, err := st.PresignPutLengthRequest(ctx, "docs/len.bin", "application/octet-stream", 64, 5*time.Minute)
		if err != nil || !strings.HasPrefix(uLen.URL, "https://proxy.example.com/s3/") || hLen["Content-Length"] != "64" {
			t.Fatalf("PresignPutLengthRequest: u=%+v h=%+v err=%v", uLen, hLen, err)
		}
		if _, _, err := st.PresignPutLengthRequest(ctx, "docs/len.bin", "application/octet-stream", -1, 5*time.Minute); !errors.Is(err, ErrInvalidContentLength) {
			t.Fatalf("expected ErrInvalidContentLength from PresignPutLengthRequest, got %v", err)
		}

		uOpt, hOpt, err := st.PresignPutOptionRequest(ctx, "docs/opt.webp", "image/webp", 64, "max-age=60", true, 5*time.Minute)
		if err != nil || !strings.HasPrefix(uOpt.URL, "https://proxy.example.com/s3/") || hOpt["Cache-Control"] != "max-age=60" {
			t.Fatalf("PresignPutOptionRequest: u=%+v h=%+v err=%v", uOpt, hOpt, err)
		}
		if _, hasCL := hOpt["Content-Length"]; hasCL {
			t.Fatalf("PresignPutOptionRequest must omit Content-Length when omitContentLengthHeader=true")
		}
		if _, _, err := st.PresignPutOptionRequest(ctx, "docs/opt.webp", "image/webp", -1, "", false, 5*time.Minute); !errors.Is(err, ErrInvalidContentLength) {
			t.Fatalf("expected ErrInvalidContentLength from PresignPutOptionRequest, got %v", err)
		}

		pURL, pForm, pExp, err := st.PresignPostForm(ctx, "docs/post.pdf", "application/pdf", 1, 512, 5*time.Minute)
		if err != nil || !strings.HasPrefix(pURL, "https://proxy.example.com/s3/") || pForm["policy"] == "" || pExp.IsZero() {
			t.Fatalf("PresignPostForm: url=%q form=%+v exp=%v err=%v", pURL, pForm, pExp, err)
		}
		if _, _, _, err := st.PresignPostForm(ctx, "docs/post.pdf", "application/pdf", 10, 5, 5*time.Minute); !errors.Is(err, ErrInvalidContentLength) {
			t.Fatalf("expected ErrInvalidContentLength from PresignPostForm, got %v", err)
		}

		// Rewriter returning empty/whitespace falls back to original URL; nil rewriter disables rewriting.
		fallbackStore, _ := NewStore(client, "uploads", WithPresignURLRewriter(func(*url.URL) string { return "   " }))
		fbGet, err := fallbackStore.PresignGet(ctx, "docs/a.pdf", 5*time.Minute)
		if err != nil || !strings.Contains(fbGet.URL, srv.endpoint()) {
			t.Fatalf("empty rewriter return must fall back to original URL, got %q err=%v", fbGet.URL, err)
		}

		// ScopedConfig.PresignURLRewriter propagates through NewScopedStore.
		scopedRW, err := NewScopedStore(client, ScopedConfig{
			PublicBucket:       "pub-rw",
			PrivateBucket:      "priv-rw",
			PresignURLRewriter: rewriter,
		})
		if err != nil {
			t.Fatalf("NewScopedStore(rewriter): %v", err)
		}
		rwGet, err := scopedRW.PresignGet(ctx, "public/a.pdf", 5*time.Minute)
		if err != nil || !strings.HasPrefix(rwGet.URL, "https://proxy.example.com/s3/") {
			t.Fatalf("ScopedConfig.PresignURLRewriter not applied: %+v err=%v", rwGet, err)
		}

		// Adversarial/malformed rewriter outputs must fail closed with storage.ErrInvalidBaseURL.
		badRewrites := []string{
			"javascript:alert(1)",
			"https://proxy.example.com/s3/\r\nX-Evil: 1",
			"https://proxy.example.com/s3/\u202e",
			"https://user:pass@proxy.example.com/s3/a.pdf",
			"://malformed",
			"https:///no-host",
		}
		for _, bad := range badRewrites {
			badStore, err := NewStore(client, "uploads", WithPresignURLRewriter(func(*url.URL) string { return bad }))
			if err != nil {
				t.Fatalf("NewStore(badRewriter): %v", err)
			}
			if _, err := badStore.PresignGetWithOptions(ctx, "docs/a.pdf", 5*time.Minute, storage.PresignOptions{}); !errors.Is(err, storage.ErrInvalidBaseURL) {
				t.Fatalf("PresignGetWithOptions(%q) expected ErrInvalidBaseURL, got %v", bad, err)
			}
			if _, err := badStore.PresignPutWithOptions(ctx, "docs/a.pdf", 5*time.Minute, PresignPutOptions{ContentType: "application/pdf", ContentLength: 10}); !errors.Is(err, storage.ErrInvalidBaseURL) {
				t.Fatalf("PresignPutWithOptions(%q) expected ErrInvalidBaseURL, got %v", bad, err)
			}
			if _, err := badStore.PresignPost(ctx, "docs/a.pdf", "application/pdf", 1, 10, 5*time.Minute); !errors.Is(err, storage.ErrInvalidBaseURL) {
				t.Fatalf("PresignPost(%q) expected ErrInvalidBaseURL, got %v", bad, err)
			}
		}

		// Bucket name validation rejects path/query/control injection in NewStore and CopyFrom.
		for _, badBucket := range []string{"../evil", "a/b", `a\b`, "a?b", "a#b", "a b", "a\r\nb", "a\u202eb"} {
			if _, err := NewStore(client, badBucket); !errors.Is(err, ErrEmptyBucket) {
				t.Fatalf("NewStore(%q) expected ErrEmptyBucket, got %v", badBucket, err)
			}
			if err := st.CopyFrom(ctx, badBucket, "a", "b", CopyOptions{}); !errors.Is(err, ErrEmptyBucket) {
				t.Fatalf("CopyFrom(%q) expected ErrEmptyBucket, got %v", badBucket, err)
			}
		}
	})

	t.Run("IsR2EndpointAndSupportsPresignPost", func(t *testing.T) {
		r2True := []string{
			"abc123.r2.cloudflarestorage.com",
			"abc123.eu.r2.cloudflarestorage.com",
			"abc123.fedramp.r2.cloudflarestorage.com:443",
			"https://ACCOUNT99.R2.CLOUDFLARESTORAGE.COM/bucket",
			"abc123.r2.cloudflarestorage.com.",
			"r2.cloudflarestorage.com",
		}
		for _, ep := range r2True {
			if !IsR2Endpoint(ep) {
				t.Fatalf("IsR2Endpoint(%q) = false, want true", ep)
			}
		}

		r2False := []string{
			"",
			"   ",
			"://bad-url",
			"s3.amazonaws.com",
			"s3.us-east-1.amazonaws.com",
			"localhost:9000",
			"[::1]:9000",
			"evilr2.cloudflarestorage.com",
			"abc123.r2.cloudflarestorage.com.evil.com",
			"javascript://foo@acct.r2.cloudflarestorage.com",
			"ftp://acct.r2.cloudflarestorage.com",
			"https://user:pass@acct.r2.cloudflarestorage.com",
			"https://.r2.cloudflarestorage.com",
			"acct..r2.cloudflarestorage.com",
			"acct.r2.cloudflarestorage.com:0",
			"acct.r2.cloudflarestorage.com:99999",
			"acct.r2.cloudflarestorage.com:abc",
			"acct.r2.cloudflarestorage.com\r\n",
			"acct.r2.cloudflarestorage.com\u202e",
			"bad acct.r2.cloudflarestorage.com",
		}
		for _, ep := range r2False {
			if IsR2Endpoint(ep) {
				t.Fatalf("IsR2Endpoint(%q) = true, want false", ep)
			}
		}

		var nilStore *Store
		if nilStore.SupportsPresignPost() {
			t.Fatalf("expected nil *Store SupportsPresignPost() == false")
		}
		if _, err := nilStore.PresignPost(ctx, "docs/a.pdf", "application/pdf", 1, 1024, time.Minute); !errors.Is(err, storage.ErrUnsupportedOperation) {
			t.Fatalf("expected ErrUnsupportedOperation from nil *Store.PresignPost, got %v", err)
		}
		var zeroStore Store
		if zeroStore.SupportsPresignPost() {
			t.Fatalf("expected zero-value Store SupportsPresignPost() == false")
		}

		r2Client, err := NewClient(ClientConfig{
			Endpoint:        "acct123.r2.cloudflarestorage.com",
			AccessKeyID:     "ak",
			SecretAccessKey: "sk",
			Region:          "auto",
		})
		if err != nil {
			t.Fatalf("NewClient(r2): %v", err)
		}
		r2Store, err := NewStore(r2Client, "media")
		if err != nil {
			t.Fatalf("NewStore(r2): %v", err)
		}
		if r2Store.SupportsPresignPost() {
			t.Fatalf("expected SupportsPresignPost() == false for Cloudflare R2")
		}
		if _, err := r2Store.PresignPost(ctx, "docs/a.pdf", "application/pdf", 1, 1024, time.Minute); !errors.Is(err, storage.ErrUnsupportedOperation) {
			t.Fatalf("expected ErrUnsupportedOperation from R2 PresignPost, got %v", err)
		}
		if _, _, _, err := r2Store.PresignPostForm(ctx, "docs/a.pdf", "application/pdf", 1, 1024, time.Minute); !errors.Is(err, storage.ErrUnsupportedOperation) {
			t.Fatalf("expected ErrUnsupportedOperation from R2 PresignPostForm, got %v", err)
		}

		minioStore, _ := NewStore(client, "media")
		if !minioStore.SupportsPresignPost() {
			t.Fatalf("expected SupportsPresignPost() == true for MinIO/S3")
		}

		nilEPStore, _ := newStoreWithAPI(fakeObjectAPI{endpointURL: nil}, "media")
		if !nilEPStore.SupportsPresignPost() {
			t.Fatalf("expected SupportsPresignPost() == true when EndpointURL is nil")
		}
	})

	t.Run("PingAndEnsureBucket", func(t *testing.T) {
		canceled, cancel := context.WithCancel(ctx)
		cancel()

		existingStore, _ := NewStore(client, "existing-bucket")
		if err := existingStore.Ping(ctx); err != nil {
			t.Fatalf("Ping(existing): %v", err)
		}
		if err := existingStore.EnsureBucket(ctx); err != nil {
			t.Fatalf("EnsureBucket(existing): %v", err)
		}

		srv.setMissingBucket("bootstrap-bucket")
		missingStore, _ := NewStore(client, "bootstrap-bucket")
		if err := missingStore.Ping(ctx); !errors.Is(err, ErrBucketNotFound) {
			t.Fatalf("Ping(missing): expected ErrBucketNotFound, got %v", err)
		}
		if err := missingStore.EnsureBucket(ctx); err != nil {
			t.Fatalf("EnsureBucket(missing): %v", err)
		}
		if err := missingStore.Ping(ctx); err != nil {
			t.Fatalf("Ping after EnsureBucket: %v", err)
		}
		// Calling EnsureBucket again is idempotent.
		if err := missingStore.EnsureBucket(ctx); err != nil {
			t.Fatalf("EnsureBucket(idempotent repeat): %v", err)
		}

		// Canceled context and backend/race error branches via fakeObjectAPI.
		if err := existingStore.Ping(canceled); !errors.Is(err, context.Canceled) {
			t.Fatalf("Ping canceled: %v", err)
		}
		if err := existingStore.EnsureBucket(canceled); !errors.Is(err, context.Canceled) {
			t.Fatalf("EnsureBucket canceled: %v", err)
		}

		netErr := errors.New("dial tcp: unreachable")
		errStore, _ := newStoreWithAPI(fakeObjectAPI{bucketExistsErr: netErr}, "bkt")
		if err := errStore.Ping(ctx); !errors.Is(err, netErr) {
			t.Fatalf("Ping backend error: %v", err)
		}
		if err := errStore.EnsureBucket(ctx); !errors.Is(err, netErr) {
			t.Fatalf("EnsureBucket BucketExists error: %v", err)
		}

		// Concurrent MakeBucket race returning BucketAlreadyOwnedByYou succeeds idempotently.
		raceOwnedStore, _ := newStoreWithAPI(fakeObjectAPI{
			bucketExists:  false,
			makeBucketErr: minio.ErrorResponse{StatusCode: http.StatusConflict, Code: "BucketAlreadyOwnedByYou"},
		}, "bkt")
		if err := raceOwnedStore.EnsureBucket(ctx); err != nil {
			t.Fatalf("EnsureBucket BucketAlreadyOwnedByYou must succeed idempotently, got %v", err)
		}

		// Foreign bucket collision (BucketAlreadyExists) or IAM error MUST propagate.
		foreignErr := minio.ErrorResponse{StatusCode: http.StatusConflict, Code: "BucketAlreadyExists"}
		foreignStore, _ := newStoreWithAPI(fakeObjectAPI{
			bucketExists:  false,
			makeBucketErr: foreignErr,
		}, "bkt")
		if err := foreignStore.EnsureBucket(ctx); err == nil {
			t.Fatalf("EnsureBucket BucketAlreadyExists must propagate error")
		}
	})

	t.Run("CopyObjectSkipsStatObjectWhenReplaceMetadataAndContentTypeSet", func(t *testing.T) {
		st, err := NewStore(client, "perf-bkt")
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		if _, err := st.Put(ctx, storage.PutInput{
			Key:         "src/photo.jpg",
			ContentType: "image/jpeg",
			Body:        strings.NewReader("jpeg-bytes"),
			Metadata:    map[string]string{"legacy": "drop-me"},
		}); err != nil {
			t.Fatalf("Put: %v", err)
		}

		// 1. ReplaceMetadata=true + ContentType!="" + Metadata non-empty -> ZERO StatObject RPCs.
		srv.mu.Lock()
		headBefore := srv.headCount
		copyBefore := srv.copyCount
		srv.mu.Unlock()

		if err := st.CopyWithOptions(ctx, "src/photo.jpg", "dst/photo-meta.webp", CopyOptions{
			ContentType:     "image/webp",
			CacheControl:    "public, max-age=86400",
			Metadata:        map[string]string{"variant": "card"},
			ReplaceMetadata: true,
		}); err != nil {
			t.Fatalf("CopyWithOptions fast path with metadata: %v", err)
		}

		srv.mu.RLock()
		headAfter := srv.headCount
		copyAfter := srv.copyCount
		dstWithMeta := srv.objects["perf-bkt/dst/photo-meta.webp"]
		srv.mu.RUnlock()

		if headAfter != headBefore || copyAfter != copyBefore+1 {
			t.Fatalf("expected 0 HEAD and 1 COPY RPCs on ReplaceMetadata+ContentType, got head=%d->%d copy=%d->%d",
				headBefore, headAfter, copyBefore, copyAfter)
		}
		if dstWithMeta.contentType != "image/webp" || dstWithMeta.cacheControl != "public, max-age=86400" ||
			dstWithMeta.userMetadata["variant"] != "card" || dstWithMeta.userMetadata["legacy"] != "" {
			t.Fatalf("unexpected replaced copy metadata: %+v", dstWithMeta)
		}

		// 2. ReplaceMetadata=true + ContentType!="" + Metadata==nil -> ZERO StatObject RPCs and empty user metadata.
		srv.mu.Lock()
		headBefore2 := srv.headCount
		srv.mu.Unlock()

		if err := st.CopyWithOptions(ctx, "src/photo.jpg", "dst/photo-clean.webp", CopyOptions{
			ContentType:     "image/webp",
			ReplaceMetadata: true,
		}); err != nil {
			t.Fatalf("CopyWithOptions fast path without metadata: %v", err)
		}

		srv.mu.RLock()
		headAfter2 := srv.headCount
		dstClean := srv.objects["perf-bkt/dst/photo-clean.webp"]
		srv.mu.RUnlock()
		if headAfter2 != headBefore2 {
			t.Fatalf("expected 0 HEAD RPCs when Metadata is nil, got head=%d->%d", headBefore2, headAfter2)
		}
		if dstClean.contentType != "image/webp" || len(dstClean.userMetadata) != 0 {
			t.Fatalf("expected replaced clean object with empty metadata: %+v", dstClean)
		}

		// 3. Missing source on zero-StatObject fast path still maps CopyObject NoSuchKey -> ErrObjectNotFound.
		srv.mu.Lock()
		headBefore3 := srv.headCount
		srv.mu.Unlock()
		if err := st.CopyWithOptions(ctx, "src/missing.jpg", "dst/miss.webp", CopyOptions{
			ContentType:     "image/webp",
			ReplaceMetadata: true,
		}); !errors.Is(err, storage.ErrObjectNotFound) {
			t.Fatalf("expected ErrObjectNotFound from CopyObject, got %v", err)
		}
		srv.mu.RLock()
		headAfter3 := srv.headCount
		srv.mu.RUnlock()
		if headAfter3 != headBefore3 {
			t.Fatalf("missing source fast path must still skip StatObject, got head=%d->%d", headBefore3, headAfter3)
		}
	})

	t.Run("PresignTypeAliasesAndStorageInterfaceParity", func(t *testing.T) {
		st, err := NewStore(client, "alias-bkt")
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		// PresignedRequest, PresignPutOptions, and PresignedPost are exact type aliases for storage.*
		if reflect.TypeFor[PresignedRequest]() != reflect.TypeFor[storage.PresignedRequest]() ||
			reflect.TypeFor[PresignPutOptions]() != reflect.TypeFor[storage.PresignPutOptions]() ||
			reflect.TypeFor[PresignedPost]() != reflect.TypeFor[storage.PresignedPost]() {
			t.Fatal("s3 presign types must alias storage presign types")
		}
		// Compile-time & runtime interface satisfaction without structural bridge fallback.
		var (
			optGet   storage.OptionPresignGetter = st
			lenPut   storage.LengthPresignPutter = st
			optPut   storage.OptionPresignPutter = st
			postSign storage.PostPresigner       = st
		)
		if _, err := optGet.PresignGetWithOptions(ctx, "docs/a.pdf", time.Minute, storage.PresignOptions{Filename: "a.pdf", Attachment: true}); err != nil {
			t.Fatalf("OptionPresignGetter.PresignGetWithOptions: %v", err)
		}
		lenReq, err := lenPut.PresignPutWithLength(ctx, "docs/b.bin", "application/octet-stream", 128, time.Minute)
		if err != nil || lenReq.Headers["Content-Length"] != "128" {
			t.Fatalf("LengthPresignPutter.PresignPutWithLength: %+v err=%v", lenReq, err)
		}
		opts := PresignPutOptions{
			ContentType:             "image/webp",
			ContentLength:           256,
			CacheControl:            "private, no-store",
			OmitContentLengthHeader: true,
		}
		optReq, err := optPut.PresignPutWithOptions(ctx, "docs/c.webp", time.Minute, opts)
		if err != nil || optReq.Headers["Cache-Control"] != "private, no-store" {
			t.Fatalf("OptionPresignPutter.PresignPutWithOptions: %+v err=%v", optReq, err)
		}
		post, err := postSign.PresignPost(ctx, "docs/d.pdf", "application/pdf", 1, 1024, time.Minute)
		if err != nil || post.URL == "" || post.FormData["policy"] == "" {
			t.Fatalf("PostPresigner.PresignPost: %+v err=%v", post, err)
		}

		// ScopedStore delegates directly through *s3.Store's typed storage presign interfaces.
		scoped, err := NewScopedStore(client, ScopedConfig{
			PublicBucket:  "pub-alias",
			PrivateBucket: "priv-alias",
		})
		if err != nil {
			t.Fatalf("NewScopedStore(alias): %v", err)
		}
		if _, err := scoped.PresignPutWithLength(ctx, "private/stage.bin", "application/octet-stream", 64, time.Minute); err != nil {
			t.Fatalf("ScopedStore.PresignPutWithLength: %v", err)
		}
		if _, err := scoped.PresignPutWithOptions(ctx, "private/stage.webp", time.Minute, opts); err != nil {
			t.Fatalf("ScopedStore.PresignPutWithOptions: %v", err)
		}
		if _, err := scoped.PresignPost(ctx, "private/stage.pdf", "application/pdf", 1, 1024, time.Minute); err != nil {
			t.Fatalf("ScopedStore.PresignPost: %v", err)
		}
	})
}
