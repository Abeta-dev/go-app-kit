// SPDX-License-Identifier: MIT

package storage_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/storage"
)

type stubStore struct {
	storage.Store
	getErr    error
	getReader io.ReadCloser
	putErr    error
	deleteErr error
}

func (s *stubStore) Get(ctx context.Context, key string) (io.ReadCloser, storage.ObjectMeta, error) {
	if s.getErr != nil {
		return nil, storage.ObjectMeta{}, s.getErr
	}
	if s.getReader != nil {
		return s.getReader, storage.ObjectMeta{Key: key, ContentType: "application/octet-stream"}, nil
	}
	return s.Store.Get(ctx, key)
}

func (s *stubStore) Put(ctx context.Context, in storage.PutInput) (storage.ObjectMeta, error) {
	if s.putErr != nil {
		return storage.ObjectMeta{}, s.putErr
	}
	return s.Store.Put(ctx, in)
}

func (s *stubStore) Delete(ctx context.Context, key string) error {
	if s.deleteErr != nil {
		return s.deleteErr
	}
	return s.Store.Delete(ctx, key)
}

type errReadCloser struct {
	err error
}

func (e errReadCloser) Read([]byte) (int, error) { return 0, e.err }
func (e errReadCloser) Close() error             { return nil }

func TestNewScopedStore_ValidationAndOptions(t *testing.T) {
	t.Parallel()

	pub, err := storage.NewMemoryStore(storage.WithBaseURL("https://cdn.example.com"))
	if err != nil {
		t.Fatalf("NewMemoryStore(pub) failed: %v", err)
	}
	priv, err := storage.NewMemoryStore(storage.WithBaseURL("https://private.example.com"))
	if err != nil {
		t.Fatalf("NewMemoryStore(priv) failed: %v", err)
	}

	if _, err := storage.NewScopedStore(nil, priv); !errors.Is(err, storage.ErrNilStore) {
		t.Fatalf("expected ErrNilStore for nil public store, got %v", err)
	}
	if _, err := storage.NewScopedStore(pub, nil); !errors.Is(err, storage.ErrNilStore) {
		t.Fatalf("expected ErrNilStore for nil private store, got %v", err)
	}
	if _, err := storage.NewScopedStore(pub, priv, storage.WithPublicPrefix("")); !errors.Is(err, storage.ErrInvalidScopePrefix) {
		t.Fatalf("expected ErrInvalidScopePrefix for empty public prefix, got %v", err)
	}
	if _, err := storage.NewScopedStore(pub, priv, storage.WithPrivatePrefix("../private")); !errors.Is(err, storage.ErrInvalidScopePrefix) {
		t.Fatalf("expected ErrInvalidScopePrefix for traversal private prefix, got %v", err)
	}
	if _, err := storage.NewScopedStore(pub, priv, storage.WithPublicBaseURL("ftp://invalid")); !errors.Is(err, storage.ErrInvalidBaseURL) {
		t.Fatalf("expected ErrInvalidBaseURL for bad public base URL, got %v", err)
	}
	if _, err := storage.NewScopedStore(
		pub,
		priv,
		storage.WithPublicPrefix("files"),
		storage.WithPrivatePrefix("files/private"),
	); !errors.Is(err, storage.ErrOverlappingScopePrefix) {
		t.Fatalf("expected ErrOverlappingScopePrefix for nested prefixes, got %v", err)
	}

	// Infer base URL from LocalStore too
	localPub, err := storage.NewLocalStore(t.TempDir(), storage.WithLocalBaseURL("https://local-cdn.example.com"))
	if err != nil {
		t.Fatalf("NewLocalStore failed: %v", err)
	}
	scopedLocal, err := storage.NewScopedStore(localPub, priv, nil)
	if err != nil {
		t.Fatalf("NewScopedStore(localPub) failed: %v", err)
	}
	u, err := scopedLocal.PublicURL("public/assets/logo.png")
	if err != nil || u != "https://local-cdn.example.com/public/assets/logo.png" {
		t.Fatalf("unexpected LocalStore-inferred PublicURL: url=%q err=%v", u, err)
	}

	// Custom Store with no base URL returns ErrInvalidBaseURL from PublicURL
	customScoped, err := storage.NewScopedStore(&stubStore{Store: pub}, priv)
	if err != nil {
		t.Fatalf("NewScopedStore(stub) failed: %v", err)
	}
	if _, err := customScoped.PublicURL("public/assets/logo.png"); !errors.Is(err, storage.ErrInvalidBaseURL) {
		t.Fatalf("expected ErrInvalidBaseURL when custom store has no base URL, got %v", err)
	}
}

func TestScopedStore_RoutingAndIsolation(t *testing.T) {
	t.Parallel()

	pub, err := storage.NewMemoryStore(
		storage.WithBaseURL("https://public.example.com"),
		storage.WithSigningSecret([]byte("public-signing-secret")),
	)
	if err != nil {
		t.Fatalf("NewMemoryStore(pub) failed: %v", err)
	}
	priv, err := storage.NewMemoryStore(
		storage.WithBaseURL("https://private.example.com"),
		storage.WithSigningSecret([]byte("private-signing-secret")),
	)
	if err != nil {
		t.Fatalf("NewMemoryStore(priv) failed: %v", err)
	}

	scoped, err := storage.NewScopedStore(
		pub,
		priv,
		storage.WithPublicPrefix("public/"),
		storage.WithPrivatePrefix("private/"),
		storage.WithPublicBaseURL("https://cdn.example.com/"),
	)
	if err != nil {
		t.Fatalf("NewScopedStore failed: %v", err)
	}

	ctx := context.Background()

	// Public object routes exclusively to pub store
	pubKey := "public/docs/guide.pdf"
	pubMeta, err := scoped.Put(ctx, storage.PutInput{
		Key:         pubKey,
		ContentType: "application/pdf",
		Body:        strings.NewReader("public-pdf-bytes"),
	})
	if err != nil {
		t.Fatalf("Put(public) failed: %v", err)
	}
	if pubMeta.Key != pubKey {
		t.Fatalf("unexpected public meta key: %q", pubMeta.Key)
	}
	if _, err := pub.Head(ctx, pubKey); err != nil {
		t.Fatalf("expected public key in pub store, got %v", err)
	}
	if _, err := priv.Head(ctx, pubKey); !errors.Is(err, storage.ErrObjectNotFound) {
		t.Fatalf("public key must not exist in private store, got %v", err)
	}

	// Private object routes exclusively to priv store
	privKey := "private/exports/ledger.csv"
	if _, err := scoped.Put(ctx, storage.PutInput{
		Key:         privKey,
		ContentType: "text/csv",
		Body:        strings.NewReader("id,amount\n1,100\n"),
	}); err != nil {
		t.Fatalf("Put(private) failed: %v", err)
	}
	if _, err := priv.Head(ctx, privKey); err != nil {
		t.Fatalf("expected private key in priv store, got %v", err)
	}
	if _, err := pub.Head(ctx, privKey); !errors.Is(err, storage.ErrObjectNotFound) {
		t.Fatalf("private key must NEVER exist in public store, got %v", err)
	}

	// Get, Head, PresignGet, PresignPut, Delete on valid keys
	rc, gotMeta, err := scoped.Get(ctx, privKey)
	if err != nil {
		t.Fatalf("Get(private) failed: %v", err)
	}
	body, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(body) != "id,amount\n1,100\n" || gotMeta.ContentType != "text/csv" {
		t.Fatalf("unexpected Get result: body=%q meta=%+v", string(body), gotMeta)
	}

	if _, err := scoped.Head(ctx, pubKey); err != nil {
		t.Fatalf("Head(public) failed: %v", err)
	}

	presignedGet, err := scoped.PresignGet(ctx, privKey, 5*time.Minute)
	if err != nil || !strings.HasPrefix(presignedGet.URL, "https://private.example.com/") {
		t.Fatalf("unexpected PresignGet(private): %+v err=%v", presignedGet, err)
	}
	presignedPut, err := scoped.PresignPut(ctx, pubKey, "application/pdf", 5*time.Minute)
	if err != nil || !strings.HasPrefix(presignedPut.URL, "https://public.example.com/") {
		t.Fatalf("unexpected PresignPut(public): %+v err=%v", presignedPut, err)
	}

	// PublicURL succeeds for public keys (escaping spaces) and refuses private/unscoped/invalid keys
	pubURL, err := scoped.PublicURL("public/assets/annual report.pdf")
	if err != nil || pubURL != "https://cdn.example.com/public/assets/annual%20report.pdf" {
		t.Fatalf("unexpected PublicURL: %q err=%v", pubURL, err)
	}
	if _, err := scoped.PublicURL(privKey); !errors.Is(err, storage.ErrScopeViolation) {
		t.Fatalf("PublicURL MUST reject private keys with ErrScopeViolation, got %v", err)
	}
	if _, err := scoped.PublicURL("unscoped/file.txt"); !errors.Is(err, storage.ErrScopeViolation) {
		t.Fatalf("PublicURL MUST reject unscoped keys with ErrScopeViolation, got %v", err)
	}
	if _, err := scoped.PublicURL("../public/escape.txt"); !errors.Is(err, storage.ErrInvalidKey) {
		t.Fatalf("PublicURL MUST reject traversal keys with ErrInvalidKey, got %v", err)
	}

	// Unscoped keys rejected across every Store method
	const badScopeKey = "unscoped/object.bin"
	if _, err := scoped.Put(ctx, storage.PutInput{Key: badScopeKey, ContentType: "application/octet-stream"}); !errors.Is(err, storage.ErrScopeViolation) {
		t.Fatalf("expected ErrScopeViolation on Put, got %v", err)
	}
	if _, _, err := scoped.Get(ctx, badScopeKey); !errors.Is(err, storage.ErrScopeViolation) {
		t.Fatalf("expected ErrScopeViolation on Get, got %v", err)
	}
	if _, err := scoped.Head(ctx, badScopeKey); !errors.Is(err, storage.ErrScopeViolation) {
		t.Fatalf("expected ErrScopeViolation on Head, got %v", err)
	}
	if err := scoped.Delete(ctx, badScopeKey); !errors.Is(err, storage.ErrScopeViolation) {
		t.Fatalf("expected ErrScopeViolation on Delete, got %v", err)
	}
	if _, err := scoped.PresignGet(ctx, badScopeKey, time.Minute); !errors.Is(err, storage.ErrScopeViolation) {
		t.Fatalf("expected ErrScopeViolation on PresignGet, got %v", err)
	}
	if _, err := scoped.PresignPut(ctx, badScopeKey, "text/plain", time.Minute); !errors.Is(err, storage.ErrScopeViolation) {
		t.Fatalf("expected ErrScopeViolation on PresignPut, got %v", err)
	}

	// Delete valid key
	if err := scoped.Delete(ctx, pubKey); err != nil {
		t.Fatalf("Delete(public) failed: %v", err)
	}
	if _, err := scoped.Head(ctx, pubKey); !errors.Is(err, storage.ErrObjectNotFound) {
		t.Fatalf("expected ErrObjectNotFound after Delete, got %v", err)
	}
}

func TestScopedStore_Promote(t *testing.T) {
	t.Parallel()

	pub, _ := storage.NewMemoryStore()
	priv, _ := storage.NewMemoryStore()
	scoped, err := storage.NewScopedStore(pub, priv)
	if err != nil {
		t.Fatalf("NewScopedStore failed: %v", err)
	}

	ctx := context.Background()
	payload := []byte("verified-pdf-artifact-content")
	sum := sha256.Sum256(payload)
	expectedHex := hex.EncodeToString(sum[:])

	// Stage object in private store
	srcKey := "private/staging/upload-1.pdf"
	dstKey := "public/published/doc-1.pdf"
	_, err = scoped.Put(ctx, storage.PutInput{
		Key:         srcKey,
		ContentType: "application/pdf",
		Body:        bytes.NewReader(payload),
		Metadata:    map[string]string{"doc_id": "DOC-1"},
	})
	if err != nil {
		t.Fatalf("Put staged failed: %v", err)
	}

	// Checksum mismatch (including whitespace-only string) aborts promotion and leaves source intact
	if _, err := scoped.Promote(ctx, srcKey, dstKey, strings.Repeat("0", 64)); !errors.Is(err, storage.ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch, got %v", err)
	}
	if _, err := scoped.Promote(ctx, srcKey, dstKey, "   "); !errors.Is(err, storage.ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch for whitespace-only checksum, got %v", err)
	}
	if _, err := scoped.Head(ctx, dstKey); !errors.Is(err, storage.ErrObjectNotFound) {
		t.Fatalf("destination must not exist after failed checksum verification, got %v", err)
	}

	// Bounded memory read: destination store maxObjectBytes prevents OOM and leaves source intact
	smallLocalPub, err := storage.NewLocalStore(t.TempDir(), storage.WithLocalMaxObjectBytes(8))
	if err != nil {
		t.Fatalf("NewLocalStore(small) failed: %v", err)
	}
	boundedScoped, err := storage.NewScopedStore(smallLocalPub, priv)
	if err != nil {
		t.Fatalf("NewScopedStore(bounded) failed: %v", err)
	}
	if _, err := boundedScoped.Promote(ctx, srcKey, dstKey, ""); !errors.Is(err, storage.ErrObjectTooLarge) {
		t.Fatalf("expected ErrObjectTooLarge when source exceeds destination maxObjectBytes, got %v", err)
	}
	if _, err := priv.Head(ctx, srcKey); err != nil {
		t.Fatalf("source key must remain intact after ErrObjectTooLarge, got %v", err)
	}

	// Successful cross-scope promotion with uppercase expected SHA-256
	info, err := scoped.Promote(ctx, srcKey, dstKey, strings.ToUpper(expectedHex))
	if err != nil {
		t.Fatalf("Promote failed: %v", err)
	}
	if info.Key != dstKey || info.SHA256Hex != expectedHex || info.Metadata["doc_id"] != "DOC-1" {
		t.Fatalf("unexpected promoted ObjectInfo: %+v", info)
	}
	// Staging key must be deleted
	if _, err := scoped.Head(ctx, srcKey); !errors.Is(err, storage.ErrObjectNotFound) {
		t.Fatalf("staging source key must be removed after promotion, got %v", err)
	}
	// Promoted bytes exist in public store
	rc, _, err := pub.Get(ctx, dstKey)
	if err != nil {
		t.Fatalf("expected promoted object in public store, got %v", err)
	}
	promotedBytes, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(promotedBytes, payload) {
		t.Fatalf("promoted bytes mismatch: got %q", promotedBytes)
	}

	// Promote without expectedSHA256 (empty checksum skips verification)
	if _, err := scoped.Promote(ctx, dstKey, "private/archive/doc-1.pdf", ""); err != nil {
		t.Fatalf("Promote without expectedSHA256 failed: %v", err)
	}

	// Error paths on Promote
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := scoped.Promote(canceledCtx, "private/a.bin", "private/b.bin", ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if _, err := scoped.Promote(ctx, "../bad", "private/b.bin", ""); !errors.Is(err, storage.ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for bad srcKey, got %v", err)
	}
	if _, err := scoped.Promote(ctx, "private/a.bin", "unscoped/b.bin", ""); !errors.Is(err, storage.ErrScopeViolation) {
		t.Fatalf("expected ErrScopeViolation for unscoped dstKey, got %v", err)
	}
	if _, err := scoped.Promote(ctx, "private/same.bin", "private/same.bin", ""); !errors.Is(err, storage.ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey when srcKey == dstKey, got %v", err)
	}
	if _, err := scoped.Promote(ctx, "private/missing.bin", "private/dst.bin", ""); !errors.Is(err, storage.ErrObjectNotFound) {
		t.Fatalf("expected ErrObjectNotFound for missing srcKey, got %v", err)
	}

	// Read error, Put error, and Delete error during Promote
	simReadErr := errors.New("read failed")
	simPutErr := errors.New("put failed")
	simDelErr := errors.New("delete failed")

	readFailScoped, _ := storage.NewScopedStore(pub, &stubStore{Store: priv, getReader: errReadCloser{err: simReadErr}})
	if _, err := readFailScoped.Promote(ctx, "private/x.bin", "public/y.bin", ""); !errors.Is(err, simReadErr) {
		t.Fatalf("expected simReadErr, got %v", err)
	}

	_, _ = priv.Put(ctx, storage.PutInput{Key: "private/stage2.bin", ContentType: "text/plain", Body: strings.NewReader("abc")})
	putFailScoped, _ := storage.NewScopedStore(&stubStore{Store: pub, putErr: simPutErr}, priv)
	if _, err := putFailScoped.Promote(ctx, "private/stage2.bin", "public/fail.bin", ""); !errors.Is(err, simPutErr) {
		t.Fatalf("expected simPutErr, got %v", err)
	}

	delFailScoped, _ := storage.NewScopedStore(pub, &stubStore{Store: priv, deleteErr: simDelErr})
	gotInfo, err := delFailScoped.Promote(ctx, "private/stage2.bin", "public/ok-but-del-fail.bin", "")
	if !errors.Is(err, simDelErr) || gotInfo.Key != "public/ok-but-del-fail.bin" {
		t.Fatalf("expected simDelErr with dstMeta returned, got info=%+v err=%v", gotInfo, err)
	}
}

func TestPresignGetWithOptions_AndVerifyPresignedURL(t *testing.T) {
	t.Parallel()

	baseURL := "https://files.example.com"
	secret := []byte("super-strong-hmac-signing-secret")
	key := "private/invoices/INV-2026-001.pdf"

	// Validation errors
	if _, err := storage.PresignGetWithOptions("ftp://bad", key, time.Minute, secret, storage.PresignOptions{}); !errors.Is(err, storage.ErrInvalidBaseURL) {
		t.Fatalf("expected ErrInvalidBaseURL, got %v", err)
	}
	if _, err := storage.PresignGetWithOptions(baseURL, "../evil", time.Minute, secret, storage.PresignOptions{}); !errors.Is(err, storage.ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey, got %v", err)
	}
	if _, err := storage.PresignGetWithOptions(baseURL, key, 0, secret, storage.PresignOptions{}); !errors.Is(err, storage.ErrInvalidExpiry) {
		t.Fatalf("expected ErrInvalidExpiry, got %v", err)
	}
	if _, err := storage.PresignGetWithOptions(baseURL, key, time.Minute, nil, storage.PresignOptions{}); !errors.Is(err, storage.ErrEmptySigningSecret) {
		t.Fatalf("expected ErrEmptySigningSecret, got %v", err)
	}

	// VerifyPresignedURL standalone validation errors
	if err := storage.VerifyPresignedURL("ftp://bad", secret, "https://files.example.com/a", http.MethodGet, time.Now()); !errors.Is(err, storage.ErrInvalidBaseURL) {
		t.Fatalf("expected ErrInvalidBaseURL, got %v", err)
	}
	if err := storage.VerifyPresignedURL(baseURL, nil, "https://files.example.com/a", http.MethodGet, time.Now()); !errors.Is(err, storage.ErrEmptySigningSecret) {
		t.Fatalf("expected ErrEmptySigningSecret, got %v", err)
	}

	// Attachment with malicious filename (CRLF, quotes, semicolons, Unicode bidi override, path traversal, Windows backslashes) + response content type
	signedURL, err := storage.PresignGetWithOptions(baseURL, key, 15*time.Minute, secret, storage.PresignOptions{
		Filename:    "..\\..\\dir/\"report\";\u202e\r\nX-Evil: 1.pdf",
		Attachment:  true,
		ContentType: "application/pdf\u0085\r\nX-Injected: bad",
	})
	if err != nil {
		t.Fatalf("PresignGetWithOptions failed: %v", err)
	}

	parsed, err := url.Parse(signedURL)
	if err != nil {
		t.Fatalf("url.Parse failed: %v", err)
	}
	disp := parsed.Query().Get("response-content-disposition")
	if disp != `attachment; filename="reportX-Evil: 1.pdf"` {
		t.Fatalf("unexpected sanitized disposition: %q", disp)
	}
	if strings.ContainsAny(disp, "\r\n") {
		t.Fatalf("disposition must never contain CRLF: %q", disp)
	}
	respCT := parsed.Query().Get("response-content-type")
	if respCT != "application/pdfX-Injected: bad" {
		t.Fatalf("unexpected sanitized response-content-type: %q", respCT)
	}

	// Verifiable by package-level VerifyPresignedURL AND MemoryStore/LocalStore VerifyPresignedURL
	now := time.Now().UTC()
	if err := storage.VerifyPresignedURL(baseURL, secret, signedURL, http.MethodGet, now); err != nil {
		t.Fatalf("storage.VerifyPresignedURL failed: %v", err)
	}
	memStore, _ := storage.NewMemoryStore(storage.WithBaseURL(baseURL), storage.WithSigningSecret(secret))
	if err := memStore.VerifyPresignedURL(signedURL, http.MethodGet, now); err != nil {
		t.Fatalf("MemoryStore.VerifyPresignedURL failed: %v", err)
	}
	localStore, err := storage.NewLocalStore(t.TempDir(), storage.WithLocalBaseURL(baseURL), storage.WithLocalSigningSecret(secret))
	if err != nil {
		t.Fatalf("NewLocalStore failed: %v", err)
	}
	if err := localStore.VerifyPresignedURL(signedURL, http.MethodGet, now); err != nil {
		t.Fatalf("LocalStore.VerifyPresignedURL failed: %v", err)
	}

	// Keys containing spaces are properly percent-encoded and verified end-to-end
	spacedKey := "public/assets/annual report 2026.pdf"
	spacedURL, err := storage.PresignGetWithOptions(baseURL, spacedKey, 15*time.Minute, secret, storage.PresignOptions{
		Filename:   "annual report 2026.pdf",
		Attachment: true,
	})
	if err != nil {
		t.Fatalf("PresignGetWithOptions(spacedKey) failed: %v", err)
	}
	if !strings.Contains(spacedURL, "/public/assets/annual%20report%202026.pdf?") {
		t.Fatalf("expected percent-encoded key path in presigned URL, got %q", spacedURL)
	}
	if err := storage.VerifyPresignedURL(baseURL, secret, spacedURL, http.MethodGet, now); err != nil {
		t.Fatalf("VerifyPresignedURL(spacedKey) failed: %v", err)
	}

	// Tampering with response-content-disposition MUST fail verification
	tamperedInline := strings.Replace(signedURL, "attachment", "inline", 1)
	if err := storage.VerifyPresignedURL(baseURL, secret, tamperedInline, http.MethodGet, now); !errors.Is(err, storage.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on disposition tamper, got %v", err)
	}

	// Stripping response-content-disposition MUST fail verification
	strippedQ := parsed.Query()
	strippedQ.Del("response-content-disposition")
	strippedURL := baseURL + "/" + key + "?" + strippedQ.Encode()
	if err := storage.VerifyPresignedURL(baseURL, secret, strippedURL, http.MethodGet, now); !errors.Is(err, storage.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature when disposition stripped, got %v", err)
	}

	// Duplicate query parameter (HTTP parameter pollution) MUST fail verification
	hppURL := signedURL + "&response-content-disposition=inline"
	if err := storage.VerifyPresignedURL(baseURL, secret, hppURL, http.MethodGet, now); !errors.Is(err, storage.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on duplicate signed query param, got %v", err)
	}

	// Raw CRLF injected into response-content-disposition query param MUST fail verification
	crlfQ := parsed.Query()
	crlfQ.Set("response-content-disposition", "attachment\r\nX-Injected: 1")
	crlfURL := baseURL + "/" + key + "?" + crlfQ.Encode()
	if err := storage.VerifyPresignedURL(baseURL, secret, crlfURL, http.MethodGet, now); !errors.Is(err, storage.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on CRLF query value, got %v", err)
	}

	// Attachment: true with empty/traversal-only filename -> plain "attachment"
	attOnlyURL, err := storage.PresignGetWithOptions(baseURL, key, 10*time.Minute, secret, storage.PresignOptions{
		Filename:   "../../",
		Attachment: true,
	})
	if err != nil {
		t.Fatalf("PresignGetWithOptions(attachment only) failed: %v", err)
	}
	attParsed, _ := url.Parse(attOnlyURL)
	if got := attParsed.Query().Get("response-content-disposition"); got != "attachment" {
		t.Fatalf("expected 'attachment', got %q", got)
	}
	if err := storage.VerifyPresignedURL(baseURL, secret, attOnlyURL, http.MethodGet, now); err != nil {
		t.Fatalf("VerifyPresignedURL(attachment only) failed: %v", err)
	}

	// Inline filename (Attachment: false, Filename non-empty)
	inlineURL, err := storage.PresignGetWithOptions(baseURL, key, 10*time.Minute, secret, storage.PresignOptions{
		Filename:   "preview.pdf",
		Attachment: false,
	})
	if err != nil {
		t.Fatalf("PresignGetWithOptions(inline) failed: %v", err)
	}
	inlineParsed, _ := url.Parse(inlineURL)
	if got := inlineParsed.Query().Get("response-content-disposition"); got != `inline; filename="preview.pdf"` {
		t.Fatalf("expected inline filename disposition, got %q", got)
	}
	if err := storage.VerifyPresignedURL(baseURL, secret, inlineURL, http.MethodGet, now); err != nil {
		t.Fatalf("VerifyPresignedURL(inline) failed: %v", err)
	}

	// Empty options -> no response-content-disposition or response-content-type params, still verifies!
	plainURL, err := storage.PresignGetWithOptions(baseURL, key, 10*time.Minute, secret, storage.PresignOptions{})
	if err != nil {
		t.Fatalf("PresignGetWithOptions(empty opts) failed: %v", err)
	}
	plainParsed, _ := url.Parse(plainURL)
	if plainParsed.Query().Has("response-content-disposition") || plainParsed.Query().Has("response-content-type") {
		t.Fatalf("expected no response override params for empty PresignOptions: %s", plainURL)
	}
	if err := storage.VerifyPresignedURL(baseURL, secret, plainURL, http.MethodGet, now); err != nil {
		t.Fatalf("VerifyPresignedURL(empty opts) failed: %v", err)
	}
}

func TestScopedStore_ConcurrentAccess(t *testing.T) {
	t.Parallel()

	pub, err := storage.NewMemoryStore(storage.WithBaseURL("https://cdn.example.com"))
	if err != nil {
		t.Fatalf("NewMemoryStore(pub) failed: %v", err)
	}
	priv, err := storage.NewMemoryStore(storage.WithBaseURL("https://private.example.com"))
	if err != nil {
		t.Fatalf("NewMemoryStore(priv) failed: %v", err)
	}
	scoped, err := storage.NewScopedStore(pub, priv)
	if err != nil {
		t.Fatalf("NewScopedStore failed: %v", err)
	}

	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = scoped.Put(ctx, storage.PutInput{
				Key:         "public/concurrent/doc.pdf",
				ContentType: "application/pdf",
				Body:        strings.NewReader("%PDF-1.4"),
			})
			_, _ = scoped.Head(ctx, "public/concurrent/doc.pdf")
			_, _ = scoped.PublicURL("public/concurrent/doc.pdf")
			if rc, _, err := scoped.Get(ctx, "public/concurrent/doc.pdf"); err == nil {
				_, _ = io.ReadAll(rc)
				_ = rc.Close()
			}
		}()
	}
	wg.Wait()
}

type customLimitedStore struct {
	storage.Store
	limit int64
}

func (c *customLimitedStore) MaxObjectBytes() int64 {
	return c.limit
}

type customLimitedCopierStore struct {
	*storage.MemoryStore
	limit int64
}

func (c *customLimitedCopierStore) MaxObjectBytes() int64 {
	return c.limit
}

func TestScopedStore_Promote_CustomMaxObjectBytesProvider(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Verify MemoryStore and LocalStore expose MaxObjectBytes().
	mem, err := storage.NewMemoryStore(storage.WithMaxObjectBytes(256))
	if err != nil {
		t.Fatalf("NewMemoryStore: %v", err)
	}
	if mem.MaxObjectBytes() != 256 {
		t.Fatalf("expected MemoryStore.MaxObjectBytes()=256, got %d", mem.MaxObjectBytes())
	}
	loc, err := storage.NewLocalStore(t.TempDir(), storage.WithLocalMaxObjectBytes(512))
	if err != nil {
		t.Fatalf("NewLocalStore: %v", err)
	}
	if loc.MaxObjectBytes() != 512 {
		t.Fatalf("expected LocalStore.MaxObjectBytes()=512, got %d", loc.MaxObjectBytes())
	}

	// 1. Custom non-MemoryStore/non-LocalStore destination implementing MaxObjectBytes()
	// enforces its limit on streaming Promote (instead of falling back to 64 MiB).
	srcMem, _ := storage.NewMemoryStore(storage.WithMaxObjectBytes(1024))
	dstMem, _ := storage.NewMemoryStore(storage.WithMaxObjectBytes(1024))
	limitedDst := &customLimitedStore{Store: dstMem, limit: 8}
	scopedStream, err := storage.NewScopedStore(limitedDst, srcMem)
	if err != nil {
		t.Fatalf("NewScopedStore(stream): %v", err)
	}
	if _, err := srcMem.Put(ctx, storage.PutInput{
		Key:         "private/big.txt",
		ContentType: "text/plain",
		Body:        strings.NewReader("0123456789"),
	}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if _, err := scopedStream.Promote(ctx, "private/big.txt", "public/big.txt", ""); !errors.Is(err, storage.ErrObjectTooLarge) {
		t.Fatalf("expected ErrObjectTooLarge on streaming Promote via MaxObjectBytes(), got %v", err)
	}

	// 2. Custom Copier store implementing MaxObjectBytes() enforces its limit on Copier fast path.
	backing, _ := storage.NewMemoryStore(storage.WithMaxObjectBytes(1024))
	limitedCopier := &customLimitedCopierStore{MemoryStore: backing, limit: 8}
	scopedCopier, err := storage.NewScopedStore(limitedCopier, limitedCopier)
	if err != nil {
		t.Fatalf("NewScopedStore(copier): %v", err)
	}
	if _, err := backing.Put(ctx, storage.PutInput{
		Key:         "private/big-copy.txt",
		ContentType: "text/plain",
		Body:        strings.NewReader("0123456789"),
	}); err != nil {
		t.Fatalf("Put(copier): %v", err)
	}
	if _, err := scopedCopier.Promote(ctx, "private/big-copy.txt", "public/big-copy.txt", ""); !errors.Is(err, storage.ErrObjectTooLarge) {
		t.Fatalf("expected ErrObjectTooLarge on Copier Promote via MaxObjectBytes(), got %v", err)
	}

	// 3. Custom store returning <= 0 or math.MaxInt64 falls back safely to defaultMaxObjectBytes.
	for _, limit := range []int64{0, math.MaxInt64} {
		limitDst := &customLimitedStore{Store: dstMem, limit: limit}
		scopedFallback, err := storage.NewScopedStore(limitDst, srcMem)
		if err != nil {
			t.Fatalf("NewScopedStore(fallback limit=%d): %v", limit, err)
		}
		if _, err := srcMem.Put(ctx, storage.PutInput{
			Key:         "private/big.txt",
			ContentType: "text/plain",
			Body:        strings.NewReader("0123456789"),
		}); err != nil {
			t.Fatalf("Put(fallback): %v", err)
		}
		if _, err := scopedFallback.Promote(ctx, "private/big.txt", "public/fallback.txt", ""); err != nil {
			t.Fatalf("expected fallback limit=%d to allow small object, got %v", limit, err)
		}
	}
}

func TestPresignGetWithOptions_RFC5987NonASCII(t *testing.T) {
	t.Parallel()

	baseURL := "https://files.example.com"
	secret := []byte("rfc5987-test-signing-secret")
	key := "private/invoices/2026.pdf"
	now := time.Now().UTC()

	cases := []struct {
		name           string
		opts           storage.PresignOptions
		wantASCIIPart  string
		wantRFC5987Sub string
	}{
		{
			name:           "accented latin attachment",
			opts:           storage.PresignOptions{Filename: "résumé 2026.pdf", Attachment: true},
			wantASCIIPart:  `attachment; filename="r_sum_ 2026.pdf"`,
			wantRFC5987Sub: `filename*=UTF-8''r%C3%A9sum%C3%A9%202026.pdf`,
		},
		{
			name:           "cjk attachment with path traversal and bidi stripped",
			opts:           storage.PresignOptions{Filename: "../../dir/日本語レポート\u202e\r\n.pdf", Attachment: true},
			wantASCIIPart:  `attachment; filename="_______.pdf"`,
			wantRFC5987Sub: `filename*=UTF-8''%E6%97%A5%E6%9C%AC%E8%AA%9E%E3%83%AC%E3%83%9D%E3%83%BC%E3%83%88.pdf`,
		},
		{
			name:           "pure non-ascii without extension falls back to download",
			opts:           storage.PresignOptions{Filename: "請求書", Attachment: true},
			wantASCIIPart:  `attachment; filename="download"`,
			wantRFC5987Sub: `filename*=UTF-8''%E8%AB%8B%E6%B1%82%E6%9B%B8`,
		},
		{
			name:           "cyrillic inline filename",
			opts:           storage.PresignOptions{Filename: "folder/фактура.pdf", Attachment: false},
			wantASCIIPart:  `inline; filename="_______.pdf"`,
			wantRFC5987Sub: `filename*=UTF-8''%D1%84%D0%B0%D0%BA%D1%82%D1%83%D1%80%D0%B0.pdf`,
		},
	}

	memStore, err := storage.NewMemoryStore(
		storage.WithBaseURL(baseURL),
		storage.WithSigningSecret(secret),
		storage.WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("NewMemoryStore: %v", err)
	}
	localStore, err := storage.NewLocalStore(
		t.TempDir(),
		storage.WithLocalBaseURL(baseURL),
		storage.WithLocalSigningSecret(secret),
		storage.WithLocalClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("NewLocalStore: %v", err)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signedURL, err := storage.PresignGetWithOptions(baseURL, key, 10*time.Minute, secret, tc.opts)
			if err != nil {
				t.Fatalf("PresignGetWithOptions: %v", err)
			}
			parsed, err := url.Parse(signedURL)
			if err != nil {
				t.Fatalf("url.Parse: %v", err)
			}
			disp := parsed.Query().Get("response-content-disposition")
			if strings.Contains(disp, `\u`) || strings.ContainsAny(disp, "\r\n") {
				t.Fatalf("disposition must emit RFC 5987 (never Go \\u escaping or CRLF): %q", disp)
			}
			if !strings.Contains(disp, tc.wantASCIIPart) || !strings.Contains(disp, tc.wantRFC5987Sub) {
				t.Fatalf("unexpected RFC 5987 disposition: got %q want parts (%q, %q)", disp, tc.wantASCIIPart, tc.wantRFC5987Sub)
			}
			if err := storage.VerifyPresignedURL(baseURL, secret, signedURL, http.MethodGet, now); err != nil {
				t.Fatalf("VerifyPresignedURL failed on RFC 5987 URL: %v", err)
			}

			memRes, err := memStore.PresignGetWithOptions(context.Background(), key, 10*time.Minute, tc.opts)
			if err != nil || memRes.Method != http.MethodGet || memRes.Signature == "" {
				t.Fatalf("MemoryStore.PresignGetWithOptions failed: %+v err=%v", memRes, err)
			}
			if err := memStore.VerifyPresignedURL(memRes.URL, http.MethodGet, now); err != nil {
				t.Fatalf("MemoryStore.VerifyPresignedURL failed: %v", err)
			}

			locRes, err := localStore.PresignGetWithOptions(context.Background(), key, 10*time.Minute, tc.opts)
			if err != nil || locRes.Method != http.MethodGet || locRes.Signature == "" {
				t.Fatalf("LocalStore.PresignGetWithOptions failed: %+v err=%v", locRes, err)
			}
			if err := localStore.VerifyPresignedURL(locRes.URL, http.MethodGet, now); err != nil {
				t.Fatalf("LocalStore.VerifyPresignedURL failed: %v", err)
			}
		})
	}

	// Degenerate/traversal/separator-only filenames must NEVER fabricate filename="download".
	for _, junk := range []string{"...", "dir/...", "'''", " . ", "\u2028", "\u2029", `../../"';`} {
		attURL, err := storage.PresignGetWithOptions(baseURL, key, 10*time.Minute, secret, storage.PresignOptions{
			Filename:   junk,
			Attachment: true,
		})
		if err != nil {
			t.Fatalf("PresignGetWithOptions(attachment junk %q): %v", junk, err)
		}
		attParsed, _ := url.Parse(attURL)
		if got := attParsed.Query().Get("response-content-disposition"); got != "attachment" {
			t.Fatalf("junk attachment %q must emit bare 'attachment', got %q", junk, got)
		}
		if err := storage.VerifyPresignedURL(baseURL, secret, attURL, http.MethodGet, now); err != nil {
			t.Fatalf("VerifyPresignedURL(junk attachment %q): %v", junk, err)
		}

		inlineURL, err := storage.PresignGetWithOptions(baseURL, key, 10*time.Minute, secret, storage.PresignOptions{
			Filename:   junk,
			Attachment: false,
		})
		if err != nil {
			t.Fatalf("PresignGetWithOptions(inline junk %q): %v", junk, err)
		}
		inlineParsed, _ := url.Parse(inlineURL)
		if got := inlineParsed.Query().Get("response-content-disposition"); got != "" {
			t.Fatalf("junk inline %q must omit disposition, got %q", junk, got)
		}
		if err := storage.VerifyPresignedURL(baseURL, secret, inlineURL, http.MethodGet, now); err != nil {
			t.Fatalf("VerifyPresignedURL(junk inline %q): %v", junk, err)
		}
	}

	// VerifyPresignedURL rejects BiDi and Unicode line/paragraph separators in response override query params.
	for _, badOverride := range []string{"text/plain\u202e", "text/plain\u2028", "text/plain\u2029"} {
		badURL := fmt.Sprintf("%s/%s?expires=%d&sig=%s&response-content-type=%s",
			baseURL, key, now.Add(time.Minute).Unix(), strings.Repeat("a", 64), url.QueryEscape(badOverride))
		if err := storage.VerifyPresignedURL(baseURL, secret, badURL, http.MethodGet, now); !errors.Is(err, storage.ErrInvalidSignature) {
			t.Fatalf("VerifyPresignedURL must reject unsafe override %q with ErrInvalidSignature, got %v", badOverride, err)
		}
	}
}

type minimalStoreOnly struct {
	base storage.Store
}

func (m minimalStoreOnly) Put(ctx context.Context, in storage.PutInput) (storage.ObjectMeta, error) {
	return m.base.Put(ctx, in)
}
func (m minimalStoreOnly) Get(ctx context.Context, key string) (io.ReadCloser, storage.ObjectMeta, error) {
	return m.base.Get(ctx, key)
}
func (m minimalStoreOnly) Head(ctx context.Context, key string) (storage.ObjectMeta, error) {
	return m.base.Head(ctx, key)
}
func (m minimalStoreOnly) Delete(ctx context.Context, key string) error {
	return m.base.Delete(ctx, key)
}
func (m minimalStoreOnly) PresignGet(ctx context.Context, key string, ttl time.Duration) (storage.PresignedURL, error) {
	return m.base.PresignGet(ctx, key, ttl)
}
func (m minimalStoreOnly) PresignPut(ctx context.Context, key, contentType string, ttl time.Duration) (storage.PresignedURL, error) {
	return m.base.PresignPut(ctx, key, contentType, ttl)
}

type richPresignStore struct {
	storage.Store
	tag           string
	lastGetOpts   storage.PresignOptions
	lastPutOpts   storage.PresignPutOptions
	lastPutLen    int64
	lastPostRange [2]int64
}

func (r *richPresignStore) PresignGetWithOptions(_ context.Context, key string, ttl time.Duration, opts storage.PresignOptions) (storage.PresignedURL, error) {
	r.lastGetOpts = opts
	return storage.PresignedURL{
		URL:       "https://" + r.tag + ".example.com/" + key + "?get=1",
		Method:    http.MethodGet,
		ExpiresAt: time.Now().UTC().Add(ttl),
		Signature: "sig-get-" + r.tag,
	}, nil
}

func (r *richPresignStore) PresignPutWithLength(_ context.Context, key, contentType string, contentLength int64, ttl time.Duration) (storage.PresignedRequest, error) {
	r.lastPutLen = contentLength
	return storage.PresignedRequest{
		URL:       "https://" + r.tag + ".example.com/" + key + "?putlen=1",
		Method:    http.MethodPut,
		ExpiresAt: time.Now().UTC().Add(ttl),
		Signature: "sig-putlen-" + r.tag,
		Headers:   map[string]string{"Content-Type": contentType},
	}, nil
}

func (r *richPresignStore) PresignPutWithOptions(_ context.Context, key string, ttl time.Duration, opts storage.PresignPutOptions) (storage.PresignedRequest, error) {
	r.lastPutOpts = opts
	return storage.PresignedRequest{
		URL:       "https://" + r.tag + ".example.com/" + key + "?putopts=1",
		Method:    http.MethodPut,
		ExpiresAt: time.Now().UTC().Add(ttl),
		Signature: "sig-putopts-" + r.tag,
		Headers:   map[string]string{"Content-Type": opts.ContentType, "Cache-Control": opts.CacheControl},
	}, nil
}

func (r *richPresignStore) PresignPost(_ context.Context, key, contentType string, minBytes, maxBytes int64, ttl time.Duration) (storage.PresignedPost, error) {
	r.lastPostRange = [2]int64{minBytes, maxBytes}
	return storage.PresignedPost{
		URL:       "https://" + r.tag + ".example.com/post",
		FormData:  map[string]string{"key": key, "Content-Type": contentType},
		ExpiresAt: time.Now().UTC().Add(ttl),
	}, nil
}

type bridgePresignStore struct {
	storage.Store
	tag     string
	headers map[string]string
	form    map[string]string
	err     error
}

func (b *bridgePresignStore) PresignPutLengthRequest(_ context.Context, key, _ string, _ int64, ttl time.Duration) (storage.PresignedURL, map[string]string, error) {
	if b.err != nil {
		return storage.PresignedURL{}, nil, b.err
	}
	return storage.PresignedURL{
		URL:       "https://" + b.tag + ".bridge.example.com/" + key,
		Method:    http.MethodPut,
		ExpiresAt: time.Now().UTC().Add(ttl),
		Signature: "bridge-len",
	}, b.headers, nil
}

func (b *bridgePresignStore) PresignPutOptionRequest(_ context.Context, key, _ string, _ int64, _ string, _ bool, ttl time.Duration) (storage.PresignedURL, map[string]string, error) {
	if b.err != nil {
		return storage.PresignedURL{}, nil, b.err
	}
	return storage.PresignedURL{
		URL:       "https://" + b.tag + ".bridge.example.com/" + key + "?opts=1",
		Method:    http.MethodPut,
		ExpiresAt: time.Now().UTC().Add(ttl),
		Signature: "bridge-opts",
	}, b.headers, nil
}

func (b *bridgePresignStore) PresignPostForm(_ context.Context, _ string, _ string, _, _ int64, ttl time.Duration) (string, map[string]string, time.Time, error) {
	if b.err != nil {
		return "", nil, time.Time{}, b.err
	}
	return "https://" + b.tag + ".bridge.example.com/post", b.form, time.Now().UTC().Add(ttl), nil
}

func TestScopedStore_PresignForwardingAndUnsupported(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	canceled, cancel := context.WithCancel(ctx)
	cancel()

	memPub, _ := storage.NewMemoryStore(storage.WithBaseURL("https://pub.local"), storage.WithSigningSecret([]byte("sec-pub")))
	memPriv, _ := storage.NewMemoryStore(storage.WithBaseURL("https://priv.local"), storage.WithSigningSecret([]byte("sec-priv")))

	// 1. Minimal Store without optional presign capabilities returns ErrUnsupportedOperation.
	unsupported, err := storage.NewScopedStore(minimalStoreOnly{base: memPub}, minimalStoreOnly{base: memPriv})
	if err != nil {
		t.Fatalf("NewScopedStore(minimal): %v", err)
	}
	if _, err := unsupported.PresignGetWithOptions(ctx, "public/a.pdf", time.Minute, storage.PresignOptions{}); !errors.Is(err, storage.ErrUnsupportedOperation) {
		t.Fatalf("expected ErrUnsupportedOperation for PresignGetWithOptions, got %v", err)
	}
	if _, err := unsupported.PresignPutWithLength(ctx, "private/a.pdf", "application/pdf", 128, time.Minute); !errors.Is(err, storage.ErrUnsupportedOperation) {
		t.Fatalf("expected ErrUnsupportedOperation for PresignPutWithLength, got %v", err)
	}
	if _, err := unsupported.PresignPutWithOptions(ctx, "private/a.pdf", time.Minute, storage.PresignPutOptions{ContentType: "application/pdf"}); !errors.Is(err, storage.ErrUnsupportedOperation) {
		t.Fatalf("expected ErrUnsupportedOperation for PresignPutWithOptions, got %v", err)
	}
	if _, err := unsupported.PresignPost(ctx, "private/a.pdf", "application/pdf", 1, 128, time.Minute); !errors.Is(err, storage.ErrUnsupportedOperation) {
		t.Fatalf("expected ErrUnsupportedOperation for PresignPost, got %v", err)
	}

	// Canceled context and scope violation checks across all 4 forwarding methods.
	if _, err := unsupported.PresignGetWithOptions(canceled, "public/a.pdf", time.Minute, storage.PresignOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("PresignGetWithOptions canceled: %v", err)
	}
	if _, err := unsupported.PresignGetWithOptions(ctx, "unscoped/a.pdf", time.Minute, storage.PresignOptions{}); !errors.Is(err, storage.ErrScopeViolation) {
		t.Fatalf("PresignGetWithOptions scope: %v", err)
	}
	if _, err := unsupported.PresignPutWithLength(canceled, "public/a.pdf", "text/plain", 10, time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatalf("PresignPutWithLength canceled: %v", err)
	}
	if _, err := unsupported.PresignPutWithLength(ctx, "unscoped/a.pdf", "text/plain", 10, time.Minute); !errors.Is(err, storage.ErrScopeViolation) {
		t.Fatalf("PresignPutWithLength scope: %v", err)
	}
	if _, err := unsupported.PresignPutWithOptions(canceled, "public/a.pdf", time.Minute, storage.PresignPutOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("PresignPutWithOptions canceled: %v", err)
	}
	if _, err := unsupported.PresignPutWithOptions(ctx, "unscoped/a.pdf", time.Minute, storage.PresignPutOptions{}); !errors.Is(err, storage.ErrScopeViolation) {
		t.Fatalf("PresignPutWithOptions scope: %v", err)
	}
	if _, err := unsupported.PresignPost(canceled, "public/a.pdf", "text/plain", 1, 10, time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatalf("PresignPost canceled: %v", err)
	}
	if _, err := unsupported.PresignPost(ctx, "unscoped/a.pdf", "text/plain", 1, 10, time.Minute); !errors.Is(err, storage.ErrScopeViolation) {
		t.Fatalf("PresignPost scope: %v", err)
	}
	// Boundary TTL <= 0 and invalid CacheControl fail closed before delegation.
	if _, err := unsupported.PresignGetWithOptions(ctx, "public/a.pdf", 0, storage.PresignOptions{}); !errors.Is(err, storage.ErrInvalidExpiry) {
		t.Fatalf("PresignGetWithOptions ttl<=0: %v", err)
	}
	if _, err := unsupported.PresignPutWithLength(ctx, "public/a.pdf", "text/plain", 10, 0); !errors.Is(err, storage.ErrInvalidExpiry) {
		t.Fatalf("PresignPutWithLength ttl<=0: %v", err)
	}
	if _, err := unsupported.PresignPutWithOptions(ctx, "public/a.pdf", 0, storage.PresignPutOptions{ContentType: "text/plain"}); !errors.Is(err, storage.ErrInvalidExpiry) {
		t.Fatalf("PresignPutWithOptions ttl<=0: %v", err)
	}
	if _, err := unsupported.PresignPutWithOptions(ctx, "public/a.pdf", time.Minute, storage.PresignPutOptions{ContentType: "text/plain", CacheControl: "bad\r\nheader"}); !errors.Is(err, storage.ErrInvalidCacheControl) {
		t.Fatalf("PresignPutWithOptions invalid CacheControl: %v", err)
	}
	if _, err := unsupported.PresignPost(ctx, "public/a.pdf", "text/plain", 1, 10, -time.Second); !errors.Is(err, storage.ErrInvalidExpiry) {
		t.Fatalf("PresignPost ttl<=0: %v", err)
	}

	// 2. Typed capability interfaces delegate to matching scope store (public vs private).
	pubRich := &richPresignStore{Store: memPub, tag: "pub"}
	privRich := &richPresignStore{Store: memPriv, tag: "priv"}
	scopedRich, err := storage.NewScopedStore(pubRich, privRich)
	if err != nil {
		t.Fatalf("NewScopedStore(rich): %v", err)
	}

	getURL, err := scopedRich.PresignGetWithOptions(ctx, "public/doc.pdf", 5*time.Minute, storage.PresignOptions{Filename: "résumé.pdf", Attachment: true})
	if err != nil || !strings.HasPrefix(getURL.URL, "https://pub.example.com/") || pubRich.lastGetOpts.Filename != "résumé.pdf" {
		t.Fatalf("unexpected PresignGetWithOptions delegation: %+v err=%v", getURL, err)
	}
	putLenReq, err := scopedRich.PresignPutWithLength(ctx, "private/u.bin", "application/octet-stream", 4096, 5*time.Minute)
	if err != nil || !strings.HasPrefix(putLenReq.URL, "https://priv.example.com/") || privRich.lastPutLen != 4096 {
		t.Fatalf("unexpected PresignPutWithLength delegation: %+v err=%v", putLenReq, err)
	}
	putOptReq, err := scopedRich.PresignPutWithOptions(ctx, "public/img.webp", 5*time.Minute, storage.PresignPutOptions{
		ContentType:             "image/webp",
		ContentLength:           2048,
		CacheControl:            "public, max-age=3600",
		OmitContentLengthHeader: true,
	})
	if err != nil || !strings.HasPrefix(putOptReq.URL, "https://pub.example.com/") || !pubRich.lastPutOpts.OmitContentLengthHeader {
		t.Fatalf("unexpected PresignPutWithOptions delegation: %+v err=%v", putOptReq, err)
	}
	postForm, err := scopedRich.PresignPost(ctx, "private/upload.pdf", "application/pdf", 1, 8192, 5*time.Minute)
	if err != nil || postForm.URL != "https://priv.example.com/post" || privRich.lastPostRange != [2]int64{1, 8192} {
		t.Fatalf("unexpected PresignPost delegation: %+v err=%v", postForm, err)
	}

	// 3. Structural bridge delegation (for optional submodules compiled against earlier root releases).
	bridgeHeaders := map[string]string{"Content-Type": "image/webp"}
	bridgeForm := map[string]string{"key": "private/upload.webp"}
	pubBridge := &bridgePresignStore{Store: memPub, tag: "pub", headers: bridgeHeaders, form: bridgeForm}
	privBridge := &bridgePresignStore{Store: memPriv, tag: "priv", headers: bridgeHeaders, form: bridgeForm}
	scopedBridge, err := storage.NewScopedStore(pubBridge, privBridge)
	if err != nil {
		t.Fatalf("NewScopedStore(bridge): %v", err)
	}
	bLen, err := scopedBridge.PresignPutWithLength(ctx, "public/a.webp", "image/webp", 512, time.Minute)
	if err != nil || bLen.Signature != "bridge-len" || bLen.Headers["Content-Type"] != "image/webp" {
		t.Fatalf("bridge PresignPutWithLength: %+v err=%v", bLen, err)
	}
	bLen.Headers["Content-Type"] = "mutated"
	if bridgeHeaders["Content-Type"] != "image/webp" {
		t.Fatalf("bridge headers were not defensively cloned")
	}

	bOpts, err := scopedBridge.PresignPutWithOptions(ctx, "private/a.webp", time.Minute, storage.PresignPutOptions{
		ContentType:             "image/webp",
		ContentLength:           512,
		OmitContentLengthHeader: true,
	})
	if err != nil || bOpts.Signature != "bridge-opts" {
		t.Fatalf("bridge PresignPutWithOptions: %+v err=%v", bOpts, err)
	}

	bPost, err := scopedBridge.PresignPost(ctx, "private/a.webp", "image/webp", 1, 512, time.Minute)
	if err != nil || bPost.URL != "https://priv.bridge.example.com/post" || bPost.FormData["key"] != "private/upload.webp" {
		t.Fatalf("bridge PresignPost: %+v err=%v", bPost, err)
	}
	bPost.FormData["key"] = "mutated"
	if bridgeForm["key"] != "private/upload.webp" {
		t.Fatalf("bridge formData was not defensively cloned")
	}

	// Bridge error propagation.
	bridgeErr := errors.New("bridge backend failed")
	privBridge.err = bridgeErr
	if _, err := scopedBridge.PresignPutWithLength(ctx, "private/a.webp", "image/webp", 10, time.Minute); !errors.Is(err, bridgeErr) {
		t.Fatalf("expected bridgeErr on PresignPutWithLength, got %v", err)
	}
	if _, err := scopedBridge.PresignPutWithOptions(ctx, "private/a.webp", time.Minute, storage.PresignPutOptions{ContentType: "image/webp"}); !errors.Is(err, bridgeErr) {
		t.Fatalf("expected bridgeErr on PresignPutWithOptions, got %v", err)
	}
	if _, err := scopedBridge.PresignPost(ctx, "private/a.webp", "image/webp", 1, 10, time.Minute); !errors.Is(err, bridgeErr) {
		t.Fatalf("expected bridgeErr on PresignPost, got %v", err)
	}
}

type postSupportProbeStore struct {
	storage.Store
	supported bool
}

func (p *postSupportProbeStore) SupportsPresignPost() bool { return p.supported }

type postSupportCapableStore struct {
	*richPresignStore
	supported bool
}

func (p *postSupportCapableStore) SupportsPresignPost() bool { return p.supported }

func TestScopedStore_SupportsPresignPost(t *testing.T) {
	t.Parallel()

	// Nil receiver and zero-value ScopedStore fail closed.
	var nilScoped *storage.ScopedStore
	if nilScoped.SupportsPresignPost() {
		t.Fatal("nil *ScopedStore must report SupportsPresignPost() == false")
	}
	zeroScoped := &storage.ScopedStore{}
	if zeroScoped.SupportsPresignPost() {
		t.Fatal("zero-value ScopedStore must report SupportsPresignPost() == false")
	}

	memPub, _ := storage.NewMemoryStore()
	memPriv, _ := storage.NewMemoryStore()

	// Plain MemoryStore / LocalStore backends do not support PresignPost.
	memScoped, err := storage.NewScopedStore(memPub, memPriv)
	if err != nil {
		t.Fatalf("NewScopedStore(mem): %v", err)
	}
	if memScoped.SupportsPresignPost() {
		t.Fatal("MemoryStore-backed ScopedStore must report SupportsPresignPost() == false")
	}

	// Backing stores implementing PostPresigner without SupportsPresignPost() report true.
	richPub := &richPresignStore{Store: memPub, tag: "pub"}
	richPriv := &richPresignStore{Store: memPriv, tag: "priv"}
	richScoped, err := storage.NewScopedStore(richPub, richPriv)
	if err != nil {
		t.Fatalf("NewScopedStore(rich): %v", err)
	}
	if !richScoped.SupportsPresignPost() {
		t.Fatal("PostPresigner-backed ScopedStore must report SupportsPresignPost() == true")
	}

	// Backing stores implementing structural rawPostPresigner bridge also report true.
	bridgePub := &bridgePresignStore{Store: memPub, tag: "pub"}
	bridgePriv := &bridgePresignStore{Store: memPriv, tag: "priv"}
	bridgeScoped, err := storage.NewScopedStore(bridgePub, bridgePriv)
	if err != nil {
		t.Fatalf("NewScopedStore(bridge): %v", err)
	}
	if !bridgeScoped.SupportsPresignPost() {
		t.Fatal("bridge PostPresigner ScopedStore must report SupportsPresignPost() == true")
	}

	// Explicit SupportsPresignPost() == true paired with PostPresigner reports true (e.g. AWS S3 / MinIO).
	s3Scoped, err := storage.NewScopedStore(
		&postSupportCapableStore{richPresignStore: richPub, supported: true},
		&postSupportCapableStore{richPresignStore: richPriv, supported: true},
	)
	if err != nil {
		t.Fatalf("NewScopedStore(s3): %v", err)
	}
	if !s3Scoped.SupportsPresignPost() {
		t.Fatal("S3-capable ScopedStore must report SupportsPresignPost() == true")
	}

	// Explicit SupportsPresignPost() == false overrides PostPresigner (e.g. Cloudflare R2)
	// on both capability probing and PresignPost execution (fail closed with ErrUnsupportedOperation).
	r2Scoped, err := storage.NewScopedStore(
		&postSupportCapableStore{richPresignStore: richPub, supported: false},
		&postSupportCapableStore{richPresignStore: richPriv, supported: false},
	)
	if err != nil {
		t.Fatalf("NewScopedStore(r2): %v", err)
	}
	if r2Scoped.SupportsPresignPost() {
		t.Fatal("R2-backed ScopedStore must report SupportsPresignPost() == false")
	}
	if _, err := r2Scoped.PresignPost(context.Background(), "private/doc.pdf", "application/pdf", 1, 1024, time.Minute); !errors.Is(err, storage.ErrUnsupportedOperation) {
		t.Fatalf("R2-backed ScopedStore.PresignPost must return ErrUnsupportedOperation, got %v", err)
	}
	if _, err := r2Scoped.PresignPost(context.Background(), "public/doc.pdf", "application/pdf", 1, 1024, time.Minute); !errors.Is(err, storage.ErrUnsupportedOperation) {
		t.Fatalf("R2-backed public ScopedStore.PresignPost must return ErrUnsupportedOperation, got %v", err)
	}

	// Probe reporting true without PostPresigner/rawPostPresigner still fails closed.
	probeOnlyScoped, err := storage.NewScopedStore(
		&postSupportProbeStore{Store: memPub, supported: true},
		&postSupportProbeStore{Store: memPriv, supported: true},
	)
	if err != nil {
		t.Fatalf("NewScopedStore(probeOnly): %v", err)
	}
	if probeOnlyScoped.SupportsPresignPost() {
		t.Fatal("store lacking PostPresigner must report SupportsPresignPost() == false even if probe returns true")
	}

	// Mixed scopes (one capable, one incapable) fail closed so neither scope advertises unsupported POST.
	mixedPubOnly, err := storage.NewScopedStore(richPub, memPriv)
	if err != nil {
		t.Fatalf("NewScopedStore(mixedPubOnly): %v", err)
	}
	if mixedPubOnly.SupportsPresignPost() {
		t.Fatal("mixed ScopedStore (public only) must report SupportsPresignPost() == false")
	}
	mixedPrivOnly, err := storage.NewScopedStore(memPub, richPriv)
	if err != nil {
		t.Fatalf("NewScopedStore(mixedPrivOnly): %v", err)
	}
	if mixedPrivOnly.SupportsPresignPost() {
		t.Fatal("mixed ScopedStore (private only) must report SupportsPresignPost() == false")
	}
}

func TestScopedStore_NilAndUninitializedFailClosed(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	cases := []struct {
		name  string
		store *storage.ScopedStore
	}{
		{name: "nil receiver", store: nil},
		{name: "zero-value struct", store: &storage.ScopedStore{}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := tc.store

			if s.SupportsPresignPost() {
				t.Fatal("SupportsPresignPost() must return false")
			}
			if _, err := s.ScopeForKey("public/doc.pdf"); !errors.Is(err, storage.ErrNilStore) {
				t.Fatalf("ScopeForKey: expected ErrNilStore, got %v", err)
			}
			if _, err := s.Put(ctx, storage.PutInput{
				Key:         "public/doc.pdf",
				ContentType: "application/pdf",
				Body:        strings.NewReader("payload"),
			}); !errors.Is(err, storage.ErrNilStore) {
				t.Fatalf("Put: expected ErrNilStore, got %v", err)
			}
			if _, _, err := s.Get(ctx, "public/doc.pdf"); !errors.Is(err, storage.ErrNilStore) {
				t.Fatalf("Get: expected ErrNilStore, got %v", err)
			}
			if _, err := s.Head(ctx, "public/doc.pdf"); !errors.Is(err, storage.ErrNilStore) {
				t.Fatalf("Head: expected ErrNilStore, got %v", err)
			}
			if err := s.Delete(ctx, "public/doc.pdf"); !errors.Is(err, storage.ErrNilStore) {
				t.Fatalf("Delete: expected ErrNilStore, got %v", err)
			}
			if _, err := s.PresignGet(ctx, "public/doc.pdf", time.Minute); !errors.Is(err, storage.ErrNilStore) {
				t.Fatalf("PresignGet: expected ErrNilStore, got %v", err)
			}
			if _, err := s.PresignPut(ctx, "public/doc.pdf", "application/pdf", time.Minute); !errors.Is(err, storage.ErrNilStore) {
				t.Fatalf("PresignPut: expected ErrNilStore, got %v", err)
			}
			if _, err := s.PresignGetWithOptions(ctx, "public/doc.pdf", time.Minute, storage.PresignOptions{Attachment: true}); !errors.Is(err, storage.ErrNilStore) {
				t.Fatalf("PresignGetWithOptions: expected ErrNilStore, got %v", err)
			}
			if _, err := s.PresignPutWithLength(ctx, "private/doc.pdf", "application/pdf", 128, time.Minute); !errors.Is(err, storage.ErrNilStore) {
				t.Fatalf("PresignPutWithLength: expected ErrNilStore, got %v", err)
			}
			if _, err := s.PresignPutWithOptions(ctx, "private/doc.pdf", time.Minute, storage.PresignPutOptions{ContentType: "application/pdf"}); !errors.Is(err, storage.ErrNilStore) {
				t.Fatalf("PresignPutWithOptions: expected ErrNilStore, got %v", err)
			}
			if _, err := s.PresignPost(ctx, "private/doc.pdf", "application/pdf", 1, 1024, time.Minute); !errors.Is(err, storage.ErrNilStore) {
				t.Fatalf("PresignPost: expected ErrNilStore, got %v", err)
			}
			if _, err := s.PublicURL("public/doc.pdf"); !errors.Is(err, storage.ErrNilStore) {
				t.Fatalf("PublicURL: expected ErrNilStore, got %v", err)
			}
			if _, err := s.Promote(ctx, "private/stage.pdf", "public/final.pdf", ""); !errors.Is(err, storage.ErrNilStore) {
				t.Fatalf("Promote: expected ErrNilStore, got %v", err)
			}
		})
	}
}
