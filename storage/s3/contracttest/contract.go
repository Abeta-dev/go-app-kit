// Package contracttest provides a reusable contract test suite verifying any
// storage.Store (and optional storage.Copier) implementation against core
// go-app-kit/storage invariants.
package contracttest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/storage"
)

type reporter interface {
	Helper()
	Fatalf(format string, args ...any)
	Skip(args ...any)
}

// RunStoreSuite runs the core behavioral and security contract checks against
// the store returned by newStore. If the returned store also implements
// storage.Copier, server-side Copy behavior is verified automatically.
func RunStoreSuite(t *testing.T, newStore func(t *testing.T) storage.Store) {
	t.Helper()

	t.Run("PutGetHeadDelete", func(t *testing.T) {
		checkPutGetHeadDelete(t, newStore(t))
	})
	t.Run("ValidationAndMissing", func(t *testing.T) {
		checkValidationAndMissing(t, newStore(t))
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

	meta, err := s.Put(ctx, storage.PutInput{
		Key:         "contracts/2026/sample.txt",
		ContentType: "text/plain",
		Body:        bytes.NewReader(payload),
		Metadata:    map[string]string{"owner": "qa"},
	})
	if err != nil {
		r.Fatalf("Put failed: %v", err)
		return
	}
	if meta.Key != "contracts/2026/sample.txt" || meta.SizeBytes != int64(len(payload)) || meta.SHA256Hex != wantSHA {
		r.Fatalf("unexpected Put metadata: %+v", meta)
		return
	}

	head, err := s.Head(ctx, "contracts/2026/sample.txt")
	if err != nil {
		r.Fatalf("Head failed: %v", err)
		return
	}
	if head.ContentType != "text/plain" || head.SHA256Hex != wantSHA || head.Metadata["owner"] != "qa" {
		r.Fatalf("unexpected Head metadata: %+v", head)
		return
	}

	rc, gotMeta, err := s.Get(ctx, "contracts/2026/sample.txt")
	if err != nil {
		r.Fatalf("Get failed: %v", err)
		return
	}
	got, readErr := io.ReadAll(rc)
	_ = rc.Close()
	if readErr != nil || !bytes.Equal(got, payload) || gotMeta.SHA256Hex != wantSHA {
		r.Fatalf("unexpected Get result: got=%q meta=%+v err=%v", got, gotMeta, readErr)
		return
	}

	if err := s.Delete(ctx, "contracts/2026/sample.txt"); err != nil {
		r.Fatalf("Delete failed: %v", err)
		return
	}
	checkDeleted(ctx, r, s, "contracts/2026/sample.txt")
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

func checkPresignGetAndPut(r reporter, s storage.Store) {
	r.Helper()
	ctx := context.Background()

	getURL, err := s.PresignGet(ctx, "docs/invoice.pdf", 5*time.Minute)
	if err != nil {
		r.Fatalf("PresignGet failed: %v", err)
		return
	}
	if getURL.Method != http.MethodGet || !strings.Contains(getURL.URL, "docs/invoice.pdf") {
		r.Fatalf("unexpected PresignGet result: %+v", getURL)
		return
	}

	putURL, err := s.PresignPut(ctx, "uploads/file.bin", "application/octet-stream", 5*time.Minute)
	if err != nil {
		r.Fatalf("PresignPut failed: %v", err)
		return
	}
	if putURL.Method != http.MethodPut || !strings.Contains(putURL.URL, "uploads/file.bin") {
		r.Fatalf("unexpected PresignPut result: %+v", putURL)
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

	_, err := s.Put(ctx, storage.PutInput{
		Key:         "staging/item.txt",
		ContentType: "text/plain",
		Body:        strings.NewReader("copy-contract"),
		Metadata:    map[string]string{"stage": "1"},
	})
	if err != nil {
		r.Fatalf("Put failed: %v", err)
		return
	}
	if err := copier.Copy(ctx, "staging/item.txt", "live/item.txt"); err != nil {
		r.Fatalf("Copy failed: %v", err)
		return
	}
	rc, meta, err := s.Get(ctx, "live/item.txt")
	if err != nil {
		r.Fatalf("Get copied failed: %v", err)
		return
	}
	data, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(data) != "copy-contract" || meta.Key != "live/item.txt" || meta.Metadata["stage"] != "1" {
		r.Fatalf("unexpected copied object: data=%q meta=%+v", data, meta)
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
