// SPDX-License-Identifier: MIT

// Package storagetest provides a zero-dependency reusable contract test suite
// verifying any storage.Store (and optional storage.Copier) implementation
// against core go-app-kit/storage invariants.
package storagetest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/storage"
)

const maxAutomatedSizeCheckBytes int64 = 1 << 20 // 1 MiB cap for automated ErrObjectTooLarge probes

type reporter interface {
	Helper()
	Fatalf(format string, args ...any)
	Skip(args ...any)
}

type maxObjectBytesProvider interface {
	MaxObjectBytes() int64
}

// RunStoreSuite runs the core behavioral, isolation, and security contract checks
// against the store returned by newStore. If the returned store also implements
// storage.Copier, server-side Copy behavior is verified automatically. If the store
// reports a positive MaxObjectBytes() <= 1 MiB, ErrObjectTooLarge enforcement is
// also verified automatically.
func RunStoreSuite(t *testing.T, newStore func(t *testing.T) storage.Store) {
	t.Helper()

	t.Run("PutGetHeadDelete", func(t *testing.T) {
		checkPutGetHeadDelete(t, newStore(t))
	})
	t.Run("SpecialCharacterKey", func(t *testing.T) {
		checkSpecialCharacterKey(t, newStore(t))
	})
	t.Run("ValidationAndMissing", func(t *testing.T) {
		checkValidationAndMissing(t, newStore(t))
	})
	t.Run("MaxObjectBytesIfConfigured", func(t *testing.T) {
		checkMaxObjectBytes(t, newStore(t))
	})
	t.Run("PresignGetAndPut", func(t *testing.T) {
		checkPresignGetAndPut(t, newStore(t))
	})
	t.Run("CopierIfSupported", func(t *testing.T) {
		checkCopierIfSupported(t, newStore(t))
	})
}

func checkPutGetHeadDelete(r reporter, s storage.Store) {
	r.Helper()
	ctx := context.Background()
	payload := []byte("hello-contract-suite")
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	inputMeta := map[string]string{"owner": "qa"}
	meta, err := s.Put(ctx, storage.PutInput{
		Key:         "contracts/2026/sample.txt",
		ContentType: "text/plain",
		Body:        bytes.NewReader(payload),
		Metadata:    inputMeta,
	})
	if err != nil {
		r.Fatalf("Put failed: %v", err)
		return
	}
	if meta.Key != "contracts/2026/sample.txt" || meta.SizeBytes != int64(len(payload)) || meta.SHA256Hex != wantSHA {
		r.Fatalf("unexpected Put metadata: %+v", meta)
		return
	}

	// Mutate caller maps to enforce defensive metadata isolation.
	inputMeta["owner"] = "mutated-input"
	if meta.Metadata != nil {
		meta.Metadata["owner"] = "mutated-output"
	}

	if !verifyHeadAndGet(ctx, r, s, "contracts/2026/sample.txt", payload, wantSHA) {
		return
	}

	if err := s.Delete(ctx, "contracts/2026/sample.txt"); err != nil {
		r.Fatalf("Delete failed: %v", err)
		return
	}
	checkDeleted(ctx, r, s, "contracts/2026/sample.txt")
}

func verifyHeadAndGet(ctx context.Context, r reporter, s storage.Store, key string, payload []byte, wantSHA string) bool {
	r.Helper()
	head, err := s.Head(ctx, key)
	if err != nil {
		r.Fatalf("Head failed: %v", err)
		return false
	}
	if head.ContentType != "text/plain" || head.SHA256Hex != wantSHA || head.Metadata["owner"] != "qa" {
		r.Fatalf("unexpected Head metadata: %+v", head)
		return false
	}

	rc, gotMeta, err := s.Get(ctx, key)
	if err != nil {
		r.Fatalf("Get failed: %v", err)
		return false
	}
	got, readErr := io.ReadAll(rc)
	_ = rc.Close()
	if readErr != nil || !bytes.Equal(got, payload) || gotMeta.SHA256Hex != wantSHA || gotMeta.Metadata["owner"] != "qa" {
		r.Fatalf("unexpected Get result: got=%q meta=%+v err=%v", got, gotMeta, readErr)
		return false
	}
	return true
}

func checkSpecialCharacterKey(r reporter, s storage.Store) {
	r.Helper()
	ctx := context.Background()
	const key = "docs/my report+v1%20(final).pdf"
	payload := []byte("special-key-payload")

	if _, err := s.Put(ctx, storage.PutInput{
		Key:         key,
		ContentType: "application/pdf",
		Body:        bytes.NewReader(payload),
	}); err != nil {
		r.Fatalf("Put special key failed: %v", err)
		return
	}
	rc, meta, err := s.Get(ctx, key)
	if err != nil {
		r.Fatalf("Get special key failed: %v", err)
		return
	}
	got, readErr := io.ReadAll(rc)
	_ = rc.Close()
	if readErr != nil || !bytes.Equal(got, payload) || meta.Key != key {
		r.Fatalf("unexpected Get special key result: got=%q meta=%+v err=%v", got, meta, readErr)
		return
	}
	if err := s.Delete(ctx, key); err != nil {
		r.Fatalf("Delete special key failed: %v", err)
	}
}

func checkDeleted(ctx context.Context, r reporter, s storage.Store, key string) {
	r.Helper()
	if _, err := s.Head(ctx, key); !errors.Is(err, storage.ErrObjectNotFound) {
		r.Fatalf("expected ErrObjectNotFound after Delete, got %v", err)
		return
	}
	if err := s.Delete(ctx, key); !errors.Is(err, storage.ErrObjectNotFound) {
		r.Fatalf("expected ErrObjectNotFound on second Delete, got %v", err)
	}
}

func checkValidationAndMissing(r reporter, s storage.Store) {
	r.Helper()
	ctx := context.Background()

	if _, err := s.Put(ctx, storage.PutInput{Key: "../escape", ContentType: "text/plain"}); !errors.Is(err, storage.ErrInvalidKey) {
		r.Fatalf("expected ErrInvalidKey, got %v", err)
	}
	if _, err := s.Put(ctx, storage.PutInput{Key: "a/b.txt", ContentType: ""}); !errors.Is(err, storage.ErrEmptyContentType) {
		r.Fatalf("expected ErrEmptyContentType, got %v", err)
	}
	if _, _, err := s.Get(ctx, "missing/key.txt"); !errors.Is(err, storage.ErrObjectNotFound) {
		r.Fatalf("expected ErrObjectNotFound on Get, got %v", err)
	}
	if _, err := s.Head(ctx, "missing/key.txt"); !errors.Is(err, storage.ErrObjectNotFound) {
		r.Fatalf("expected ErrObjectNotFound on Head, got %v", err)
	}
}

func checkMaxObjectBytes(r reporter, s storage.Store) {
	r.Helper()
	provider, ok := s.(maxObjectBytesProvider)
	if !ok {
		r.Skip("store does not report MaxObjectBytes()")
		return
	}
	limit := provider.MaxObjectBytes()
	if limit <= 0 || limit > maxAutomatedSizeCheckBytes {
		r.Skip("store MaxObjectBytes exceeds automated 1 MiB probe cap")
		return
	}
	_, err := s.Put(context.Background(), storage.PutInput{
		Key:         "contracts/oversized.bin",
		ContentType: "application/octet-stream",
		Body:        bytes.NewReader(make([]byte, limit+1)),
	})
	if !errors.Is(err, storage.ErrObjectTooLarge) {
		r.Fatalf("expected ErrObjectTooLarge for %d bytes (limit %d), got %v", limit+1, limit, err)
	}
}

func checkPresignGetAndPut(r reporter, s storage.Store) {
	r.Helper()
	ctx := context.Background()

	getURL, err := s.PresignGet(ctx, "docs/invoice.pdf", 5*time.Minute)
	if err != nil {
		r.Fatalf("PresignGet failed: %v", err)
		return
	}
	parsedGet, parseErr := url.Parse(getURL.URL)
	if parseErr != nil || getURL.Method != http.MethodGet || !strings.Contains(parsedGet.Path, "docs/invoice.pdf") {
		r.Fatalf("unexpected PresignGet result: %+v err=%v", getURL, parseErr)
		return
	}

	putURL, err := s.PresignPut(ctx, "uploads/file.bin", "application/octet-stream", 5*time.Minute)
	if err != nil {
		r.Fatalf("PresignPut failed: %v", err)
		return
	}
	parsedPut, parseErr := url.Parse(putURL.URL)
	if parseErr != nil || putURL.Method != http.MethodPut || !strings.Contains(parsedPut.Path, "uploads/file.bin") {
		r.Fatalf("unexpected PresignPut result: %+v err=%v", putURL, parseErr)
	}
}

func checkCopierIfSupported(r reporter, s storage.Store) {
	r.Helper()
	ctx := context.Background()
	copier, ok := s.(storage.Copier)
	if !ok {
		r.Skip("store does not implement storage.Copier")
		return
	}

	const srcKey = "staging/my report+v1%20(final).txt"
	const dstKey = "live/my report+v1%20(final).txt"
	_, err := s.Put(ctx, storage.PutInput{
		Key:         srcKey,
		ContentType: "text/plain",
		Body:        strings.NewReader("copy-contract"),
		Metadata:    map[string]string{"stage": "1"},
	})
	if err != nil {
		r.Fatalf("Put failed: %v", err)
		return
	}
	if err := copier.Copy(ctx, srcKey, dstKey); err != nil {
		r.Fatalf("Copy failed: %v", err)
		return
	}
	rc, meta, err := s.Get(ctx, dstKey)
	if err != nil {
		r.Fatalf("Get copied failed: %v", err)
		return
	}
	data, readErr := io.ReadAll(rc)
	_ = rc.Close()
	if readErr != nil || string(data) != "copy-contract" || meta.Key != dstKey || meta.Metadata["stage"] != "1" {
		r.Fatalf("unexpected copied object: data=%q meta=%+v err=%v", data, meta, readErr)
		return
	}
	if err := copier.Copy(ctx, "same/key.txt", "same/key.txt"); !errors.Is(err, storage.ErrInvalidKey) {
		r.Fatalf("expected ErrInvalidKey on self-copy, got %v", err)
		return
	}
	if err := copier.Copy(ctx, "missing/src.txt", "live/dst.txt"); !errors.Is(err, storage.ErrObjectNotFound) {
		r.Fatalf("expected ErrObjectNotFound on missing src copy, got %v", err)
	}
}
