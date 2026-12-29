package audit_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/audit"
	"github.com/google/uuid"
)

var (
	keyA = audit.HashKey{ID: "audit-2026-12", Secret: bytes.Repeat([]byte{0xA5}, 32)}
	keyB = audit.HashKey{ID: "audit-2027-01", Secret: bytes.Repeat([]byte{0x5A}, 48)}
)

func keyedEvent(i int, tenant string) audit.Event {
	return audit.Event{
		ID:         uuid.MustParse("01940000-0000-7000-8000-" + strings.Repeat("0", 11) + string(rune('a'+i))),
		TenantID:   tenant,
		Actor:      audit.Actor{ID: "u1", Email: "ops@example.com", Role: "admin"},
		Action:     "UPDATE",
		EntityType: "invoice",
		EntityID:   "inv-1",
		AfterState: map[string]any{"amount": 100 + i},
		Metadata:   map[string]string{"source": "api"},
		CreatedAt:  time.Date(2026, 12, 28, 10, 0, i, 0, time.UTC),
	}
}

func recordAll(t *testing.T, rec audit.Recorder, events ...audit.Event) {
	t.Helper()
	for _, ev := range events {
		if err := rec.Record(context.Background(), ev); err != nil {
			t.Fatalf("Record: %v", err)
		}
	}
}

func newKeyedRecorder(t *testing.T, store audit.Store, opts ...audit.RecorderOption) audit.Recorder {
	t.Helper()
	rec, err := audit.NewRecorder(store, opts...)
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	t.Cleanup(rec.Close)
	return rec
}

func TestHashKey_Validate(t *testing.T) {
	cases := []struct {
		name string
		key  audit.HashKey
		ok   bool
	}{
		{"valid", keyA, true},
		{"empty id", audit.HashKey{Secret: keyA.Secret}, false},
		{"long id", audit.HashKey{ID: strings.Repeat("k", 65), Secret: keyA.Secret}, false},
		{"space in id", audit.HashKey{ID: "key one", Secret: keyA.Secret}, false},
		{"control char in id", audit.HashKey{ID: "key\x01", Secret: keyA.Secret}, false},
		{"non-ascii id", audit.HashKey{ID: "clé", Secret: keyA.Secret}, false},
		{"short secret", audit.HashKey{ID: "k", Secret: make([]byte, audit.MinHashKeySize-1)}, false},
		{"all-zero secret", audit.HashKey{ID: "k", Secret: make([]byte, audit.MinHashKeySize)}, false},
		{"all-zero long secret", audit.HashKey{ID: "k", Secret: make([]byte, 64)}, false},
		{"single non-zero byte at end", audit.HashKey{ID: "k", Secret: append(make([]byte, audit.MinHashKeySize-1), 0x01)}, true},
		{"max id", audit.HashKey{ID: strings.Repeat("k", 64), Secret: keyA.Secret}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.key.Validate()
			if tc.ok != (err == nil) {
				t.Fatalf("Validate() = %v, want ok=%v", err, tc.ok)
			}
			if err != nil && !errors.Is(err, audit.ErrInvalidHashKey) {
				t.Fatalf("expected ErrInvalidHashKey, got %v", err)
			}
		})
	}
}

func TestHashKey_Redaction(t *testing.T) {
	secret := []byte("super-secret-hmac-key-material-32")
	key := audit.HashKey{ID: "audit-2027-redacted", Secret: secret}

	rawStr := string(secret)
	hexStr := hex.EncodeToString(secret)
	b64Str := base64.StdEncoding.EncodeToString(secret)
	bytesFmt := fmt.Sprintf("%v", secret)

	var slogText, slogJSON bytes.Buffer
	slog.New(slog.NewTextHandler(&slogText, nil)).Info("key loaded", "key", key, "key_ptr", &key)
	slog.New(slog.NewJSONHandler(&slogJSON, nil)).Info("key loaded", "key", key, "key_ptr", &key)

	jsonBytes, err := json.Marshal(key)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if string(jsonBytes) != `{"id":"audit-2027-redacted"}` {
		t.Fatalf("unexpected json output: %s", jsonBytes)
	}

	outputs := map[string]string{
		"String()":  key.String(),
		"%v":        fmt.Sprintf("%v", key),
		"%+v":       fmt.Sprintf("%+v", key),
		"%#v":       fmt.Sprintf("%#v", key),
		"ptr %+v":   fmt.Sprintf("%+v", &key),
		"ptr %#v":   fmt.Sprintf("%#v", &key),
		"slog text": slogText.String(),
		"slog json": slogJSON.String(),
		"json":      string(jsonBytes),
	}

	for name, out := range outputs {
		for _, needle := range []string{rawStr, hexStr, b64Str, bytesFmt} {
			if strings.Contains(out, needle) {
				t.Fatalf("%s leaked secret material: %s", name, out)
			}
		}
		if name != "json" && !strings.Contains(out, "[REDACTED]") {
			t.Fatalf("%s missing [REDACTED] marker: %s", name, out)
		}
		if !strings.Contains(out, key.ID) {
			t.Fatalf("%s missing key ID: %s", name, out)
		}
	}
}

func TestComputeHashV3(t *testing.T) {
	ev := keyedEvent(0, "t1")

	a1, err := audit.ComputeHashV3(keyA, "", ev)
	if err != nil {
		t.Fatalf("ComputeHashV3: %v", err)
	}
	a2, _ := audit.ComputeHashV3(keyA, "", ev)
	if a1 != a2 || len(a1) != 64 {
		t.Fatalf("expected deterministic 64-hex digest, got %q and %q", a1, a2)
	}

	v2, _ := audit.ComputeHashV2("", ev)
	if a1 == v2 {
		t.Fatal("v3 digest must differ from the unkeyed v2 digest")
	}
	if b, _ := audit.ComputeHashV3(keyB, "", ev); b == a1 {
		t.Fatal("different secrets must give different digests")
	}
	renamed := audit.HashKey{ID: "other-id", Secret: keyA.Secret}
	if r, _ := audit.ComputeHashV3(renamed, "", ev); r == a1 {
		t.Fatal("the key ID must be bound into the digest")
	}

	withKeyID := ev
	withKeyID.Metadata = map[string]string{"source": "api", audit.MetadataHashKeyIDKey: "anything"}
	if got, _ := audit.ComputeHashV3(keyA, "", withKeyID); got != a1 {
		t.Fatal("metadata hash_key_id must not change the v3 digest")
	}
	changed := ev
	changed.Metadata = map[string]string{"source": "batch"}
	if got, _ := audit.ComputeHashV3(keyA, "", changed); got == a1 {
		t.Fatal("other metadata must still be covered")
	}

	if _, err := audit.ComputeHashV3(audit.HashKey{ID: "k"}, "", ev); !errors.Is(err, audit.ErrInvalidHashKey) {
		t.Fatalf("expected ErrInvalidHashKey, got %v", err)
	}
	for _, bad := range []audit.Event{
		{BeforeState: map[string]any{"c": make(chan int)}},
		{AfterState: map[string]any{"c": make(chan int)}},
		{Diff: map[string]audit.FieldDiff{"c": {Old: make(chan int)}}},
	} {
		if _, err := audit.ComputeHashV3(keyA, "", bad); err == nil {
			t.Fatal("expected a marshal error")
		}
		if _, err := audit.ComputeHashV2("", bad); err == nil {
			t.Fatal("expected a marshal error from v2 too")
		}
	}

	if _, err := audit.ComputeHashForVersion(audit.HashVersionV3, "", ev); !errors.Is(err, audit.ErrMissingHashKey) {
		t.Fatalf("ComputeHashForVersion(v3) should need a key, got %v", err)
	}
	for _, tag := range []string{"v3", "3"} {
		v, err := audit.ResolveHashVersion(audit.Event{Metadata: map[string]string{audit.MetadataHashVersionKey: tag}})
		if err != nil || v != audit.HashVersionV3 {
			t.Fatalf("ResolveHashVersion(%q) = %v, %v", tag, v, err)
		}
	}
}

func TestNewRecorder_RequiresHashKeyOrExplicitVersion(t *testing.T) {
	store := audit.NewMemoryStore()

	// No WithHashKey and no WithHashVersion: fail closed instead of silently using an unkeyed chain.
	rec, err := audit.NewRecorder(store)
	if !errors.Is(err, audit.ErrHashKeyRequired) || !errors.Is(err, audit.ErrMissingHashKey) || rec != nil {
		t.Fatalf("default NewRecorder: got rec=%v err=%v, want ErrHashKeyRequired wrapping ErrMissingHashKey", rec, err)
	}
	for _, want := range []string{"WithHashKey", "WithHashVersion(HashVersionV2)"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("ErrHashKeyRequired message %q must mention %s", err, want)
		}
	}
	// Unrelated options do not count as choosing a hash version.
	if _, err := audit.NewRecorder(store, nil, audit.WithWorkers(1)); !errors.Is(err, audit.ErrHashKeyRequired) {
		t.Fatalf("options without a key or version: got %v", err)
	}

	// WithHashKey alone defaults to keyed v3.
	keyed := newKeyedRecorder(t, store, audit.WithHashKey(keyA))
	recordAll(t, keyed, keyedEvent(0, "t-default"))
	stored := store.EventsByTenant("t-default")
	if len(stored) != 1 || stored[0].Metadata[audit.MetadataHashVersionKey] != "v3" || stored[0].Metadata[audit.MetadataHashKeyIDKey] != keyA.ID {
		t.Fatalf("WithHashKey must record keyed v3 events, got %+v", stored)
	}

	// Explicit unkeyed versions keep working.
	for _, v := range []audit.HashVersion{audit.HashVersionV1, audit.HashVersionV2} {
		r, err := audit.NewRecorder(store, audit.WithHashVersion(v))
		if err != nil {
			t.Fatalf("explicit WithHashVersion(%d): %v", v, err)
		}
		r.Close()
	}
	// An explicit zero version is not a supported version.
	if _, err := audit.NewRecorder(store, audit.WithHashVersion(0)); !errors.Is(err, audit.ErrUnsupportedHashVersion) {
		t.Fatalf("explicit WithHashVersion(0): got %v", err)
	}
}

func TestNewRecorder_HashKeyOptions(t *testing.T) {
	store := audit.NewMemoryStore()
	if _, err := audit.NewRecorder(store, audit.WithHashVersion(audit.HashVersionV3)); !errors.Is(err, audit.ErrMissingHashKey) {
		t.Fatalf("v3 without a key: got %v", err)
	}
	if _, err := audit.NewRecorder(store, audit.WithHashKey(keyA), audit.WithHashVersion(audit.HashVersionV2)); !errors.Is(err, audit.ErrUnsupportedHashVersion) {
		t.Fatalf("key with v2: got %v", err)
	}
	if _, err := audit.NewRecorder(store, audit.WithHashKey(audit.HashKey{ID: "k", Secret: []byte("short")})); !errors.Is(err, audit.ErrInvalidHashKey) {
		t.Fatalf("weak key: got %v", err)
	}
	rec, err := audit.NewRecorder(store, audit.WithHashVersion(audit.HashVersionV3), audit.WithHashKey(keyA))
	if err != nil {
		t.Fatalf("explicit v3 with key: %v", err)
	}
	rec.Close()

	t.Run("WithHashKey clones secret eagerly before NewRecorder and across option reuse", func(t *testing.T) {
		secret := bytes.Clone(keyA.Secret)
		opt := audit.WithHashKey(audit.HashKey{ID: keyA.ID, Secret: secret})
		clear(secret) // clear caller buffer BEFORE NewRecorder runs the option closure

		store1 := audit.NewMemoryStore()
		rec1 := newKeyedRecorder(t, store1, opt)
		recordAll(t, rec1, keyedEvent(0, "t1"))

		store2 := audit.NewMemoryStore()
		rec2 := newKeyedRecorder(t, store2, opt)
		recordAll(t, rec2, keyedEvent(0, "t1"))

		ev1 := store1.EventsByTenant("t1")
		ev2 := store2.EventsByTenant("t1")
		if res := audit.VerifyChainV3(ev1, "", keyA); !res.Valid {
			t.Fatalf("store1 verification failed after pre-NewRecorder clear: %+v", res)
		}
		if res := audit.VerifyChainV3(ev2, "", keyA); !res.Valid {
			t.Fatalf("store2 verification failed on option reuse: %+v", res)
		}
		if ev1[0].Hash != ev2[0].Hash {
			t.Fatalf("expected deterministic identical digests across option reuse: %q vs %q", ev1[0].Hash, ev2[0].Hash)
		}
	})
}

func TestRecorder_KeyedChain(t *testing.T) {
	t.Run("records and verifies v3 events", func(t *testing.T) {
		store := audit.NewMemoryStore()
		secret := bytes.Clone(keyA.Secret)
		rec := newKeyedRecorder(t, store, audit.WithHashKey(audit.HashKey{ID: keyA.ID, Secret: secret}))
		secret[0] ^= 0xFF // the option must have copied the secret
		recordAll(t, rec, keyedEvent(0, "t1"), keyedEvent(1, "t1"), keyedEvent(2, "t1"))

		events := store.EventsByTenant("t1")
		for _, ev := range events {
			if ev.Metadata[audit.MetadataHashVersionKey] != "v3" || ev.Metadata[audit.MetadataHashKeyIDKey] != keyA.ID {
				t.Fatalf("expected v3 metadata with key id, got %v", ev.Metadata)
			}
		}
		if res := audit.VerifyChainV3(events, "", keyA); !res.Valid || res.FinalVersion != audit.HashVersionV3 || res.Checked != 3 {
			t.Fatalf("VerifyChainV3: %+v", res)
		}
		if res := audit.VerifyChainAcrossEpochs(events, ""); res.Valid || !errors.Is(res.Err, audit.ErrMissingHashKey) {
			t.Fatalf("unkeyed verifier must fail closed: %+v", res)
		}
		if res := audit.VerifyChainV3(events, ""); res.Valid || res.FailedIndex != -1 || !errors.Is(res.Err, audit.ErrMissingHashKey) {
			t.Fatalf("no keys must fail closed upfront: %+v", res)
		}
		if res := audit.VerifyChainV3(events, "", keyB); !errors.Is(res.Err, audit.ErrUnknownHashKey) {
			t.Fatalf("wrong key id: %+v", res)
		}
		wrongSecret := audit.HashKey{ID: keyA.ID, Secret: keyB.Secret}
		if res := audit.VerifyChainV3(events, "", wrongSecret); !errors.Is(res.Err, audit.ErrHashMismatch) || res.FailedIndex != 0 || res.ExpectedHash != "" {
			t.Fatalf("wrong secret must fail with empty ExpectedHash (no HMAC oracle): %+v", res)
		}
	})

	t.Run("v3 hash mismatch omits ExpectedHash while prev_hash mismatch keeps link anchor", func(t *testing.T) {
		store := audit.NewMemoryStore()
		rec := newKeyedRecorder(t, store, audit.WithHashKey(keyA))
		recordAll(t, rec, keyedEvent(0, "t1"), keyedEvent(1, "t1"))
		events := store.EventsByTenant("t1")

		tampered := append([]audit.Event(nil), events...)
		tampered[1].Comment = "chosen-message-probe"
		res := audit.VerifyChainV3(tampered, "", keyA)
		if res.Valid || !errors.Is(res.Err, audit.ErrHashMismatch) || res.FailedIndex != 1 {
			t.Fatalf("expected v3 ErrHashMismatch at index 1, got %+v", res)
		}
		if res.ExpectedHash != "" {
			t.Fatalf("v3 ErrHashMismatch must omit ExpectedHash to prevent HMAC oracle, got %q", res.ExpectedHash)
		}
		if res.ActualHash != tampered[1].Hash {
			t.Fatalf("expected ActualHash=%q, got %q", tampered[1].Hash, res.ActualHash)
		}

		brokenLink := append([]audit.Event(nil), events...)
		brokenLink[1].PrevHash = "bad-prev"
		brokenLink[1].Metadata = map[string]string{
			"source":                     "api",
			"prev_hash":                  "bad-prev",
			"hash":                       brokenLink[1].Hash,
			audit.MetadataHashVersionKey: "v3",
			audit.MetadataHashKeyIDKey:   keyA.ID,
		}
		linkRes := audit.VerifyChainV3(brokenLink, "", keyA)
		if linkRes.Valid || !errors.Is(linkRes.Err, audit.ErrPrevHashMismatch) || linkRes.FailedIndex != 1 {
			t.Fatalf("expected ErrPrevHashMismatch at index 1, got %+v", linkRes)
		}
		if linkRes.ExpectedHash != events[0].Hash {
			t.Fatalf("ErrPrevHashMismatch must preserve expectedPrev=%q, got %q", events[0].Hash, linkRes.ExpectedHash)
		}
	})

	t.Run("zero-key v3 verifiers fail closed upfront even on empty slices", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			res  audit.ChainVerification
		}{
			{"VerifyChainV3 empty", audit.VerifyChainV3(nil, "anchor")},
			{"VerifyChainAcrossEpochsWithKeys v3 floor empty", audit.VerifyChainAcrossEpochsWithKeys(nil, "anchor", audit.HashVersionV3)},
			{"VerifyChainAcrossEpochsFrom v3 floor empty", audit.VerifyChainAcrossEpochsFrom(nil, "anchor", audit.HashVersionV3)},
		} {
			if tc.res.Valid || tc.res.FailedIndex != -1 || !errors.Is(tc.res.Err, audit.ErrMissingHashKey) {
				t.Fatalf("%s must fail closed with FailedIndex=-1 and ErrMissingHashKey, got %+v", tc.name, tc.res)
			}
		}

		store := audit.NewMemoryStore()
		recordAll(t, newKeyedRecorder(t, store, audit.WithHashKey(keyA)), keyedEvent(0, "t1"))
		v3Events := store.EventsByTenant("t1")

		if res := audit.VerifyChainAcrossEpochsWithKeys(v3Events, "", 0); res.Valid || res.FailedIndex != 0 || !errors.Is(res.Err, audit.ErrMissingHashKey) {
			t.Fatalf("version-0 keyed verifier with no keys must fail on v3 event: %+v", res)
		}
		if res := audit.VerifyChainAcrossEpochsFrom(v3Events, "", audit.HashVersionV3); res.Valid || res.FailedIndex != -1 || !errors.Is(res.Err, audit.ErrMissingHashKey) {
			t.Fatalf("unkeyed VerifyChainAcrossEpochsFrom with v3 floor must fail closed upfront: %+v", res)
		}
	})

	t.Run("a database writer without the key cannot rewrite history", func(t *testing.T) {
		store := audit.NewMemoryStore()
		rec := newKeyedRecorder(t, store, audit.WithHashKey(keyA))
		recordAll(t, rec, keyedEvent(0, "t1"), keyedEvent(1, "t1"), keyedEvent(2, "t1"))
		events := store.EventsByTenant("t1")

		// Edit event 1 and recompute the rest of the chain with a guessed key.
		forged := append([]audit.Event(nil), events...)
		guess := audit.HashKey{ID: keyA.ID, Secret: bytes.Repeat([]byte{0x11}, 32)}
		prev := forged[0].Hash
		for i := 1; i < len(forged); i++ {
			forged[i].AfterState = map[string]any{"amount": 1}
			forged[i].PrevHash = prev
			h, err := audit.ComputeHashV3(guess, prev, forged[i])
			if err != nil {
				t.Fatal(err)
			}
			forged[i].Hash = h
			forged[i].Metadata = map[string]string{"source": "api", "prev_hash": prev, "hash": h, audit.MetadataHashVersionKey: "v3", audit.MetadataHashKeyIDKey: keyA.ID}
			prev = h
		}
		if res := audit.VerifyChainV3(forged, "", keyA); res.Valid || !errors.Is(res.Err, audit.ErrHashMismatch) || res.FailedIndex != 1 || res.ExpectedHash != "" {
			t.Fatalf("forged v3 chain must fail at index 1 with empty ExpectedHash: %+v", res)
		}

		// Or fall back to unkeyed v2 digests for the rewritten events.
		downgraded := append([]audit.Event(nil), events...)
		prev = downgraded[0].Hash
		for i := 1; i < len(downgraded); i++ {
			downgraded[i].AfterState = map[string]any{"amount": 1}
			downgraded[i].PrevHash = prev
			downgraded[i].Metadata = map[string]string{"source": "api"}
			h, _ := audit.ComputeHashV2(prev, downgraded[i])
			downgraded[i].Hash = h
			downgraded[i].Metadata = map[string]string{"source": "api", "prev_hash": prev, "hash": h, audit.MetadataHashVersionKey: "v2"}
			prev = h
		}
		if res := audit.VerifyChainAcrossEpochsWithKeys(downgraded, "", 0, keyA); !errors.Is(res.Err, audit.ErrHashVersionDowngrade) || res.FailedIndex != 1 {
			t.Fatalf("v2 after v3 must be a downgrade: %+v", res)
		}
		if res := audit.VerifyChainV3(downgraded[1:], downgraded[0].Hash, keyA); !errors.Is(res.Err, audit.ErrHashVersionDowngrade) {
			t.Fatalf("v3-only segment must reject v2: %+v", res)
		}
	})

	t.Run("v2 history then v3 with key rotation", func(t *testing.T) {
		store := audit.NewMemoryStore()
		recordAll(t, newKeyedRecorder(t, store, audit.WithHashVersion(audit.HashVersionV2)), keyedEvent(0, "t1"), keyedEvent(1, "t1"))
		recordAll(t, newKeyedRecorder(t, store, audit.WithHashKey(keyA)), keyedEvent(2, "t1"))
		recordAll(t, newKeyedRecorder(t, store, audit.WithHashKey(keyB)), keyedEvent(3, "t1"))
		events := store.EventsByTenant("t1")

		res := audit.VerifyChainAcrossEpochsWithKeys(events, "", 0, keyA, keyB)
		if !res.Valid || res.Checked != 4 || res.FinalVersion != audit.HashVersionV3 || res.LastHash != events[3].Hash {
			t.Fatalf("mixed chain: %+v", res)
		}
		if res := audit.VerifyChainAcrossEpochsWithKeys(events, "", 0, keyB); !errors.Is(res.Err, audit.ErrUnknownHashKey) || res.FailedIndex != 2 {
			t.Fatalf("retired key missing: %+v", res)
		}
		if res := audit.VerifyChainAcrossEpochsWithKeys(events, "", audit.HashVersionV3, keyA, keyB); !errors.Is(res.Err, audit.ErrHashVersionDowngrade) || res.FailedIndex != 0 {
			t.Fatalf("v3 floor must reject the v2 prefix: %+v", res)
		}
		if res := audit.VerifyChainAcrossEpochsWithKeys(events[2:], events[1].Hash, audit.HashVersionV3, keyA, keyB); !res.Valid || res.FinalVersion != audit.HashVersionV3 {
			t.Fatalf("v3 page with v3 floor: %+v", res)
		}

		// Demonstrate mixed-epoch suffix-downgrade protection: rewriting all v3 rows back to v2
		// yields FinalVersion == HashVersionV2, caught by asserting FinalVersion == HashVersionV3.
		allV2 := make([]audit.Event, len(events))
		prev := ""
		for i, ev := range events {
			ev.PrevHash = prev
			ev.Metadata = map[string]string{"source": "api"}
			h, err := audit.ComputeHashV2(prev, ev)
			if err != nil {
				t.Fatal(err)
			}
			ev.Hash = h
			ev.Metadata = map[string]string{"source": "api", "prev_hash": prev, "hash": h, audit.MetadataHashVersionKey: "v2"}
			allV2[i] = ev
			prev = h
		}
		downgradedRes := audit.VerifyChainAcrossEpochsWithKeys(allV2, "", 0, keyA, keyB)
		if !downgradedRes.Valid || downgradedRes.FinalVersion == audit.HashVersionV3 {
			t.Fatalf("expected all-v2 rewrite to surface FinalVersion=v2 (not v3): %+v", downgradedRes)
		}
	})

	t.Run("spoofed hash_key_id and hash_version metadata are overwritten on v3 record", func(t *testing.T) {
		store := audit.NewMemoryStore()
		rec := newKeyedRecorder(t, store, audit.WithHashKey(keyA))

		ev := keyedEvent(0, "t-spoof")
		ev.Metadata = map[string]string{
			"source":                     "api",
			audit.MetadataHashKeyIDKey:   "spoofed-key-id",
			audit.MetadataHashVersionKey: "v1",
		}
		if err := rec.Record(context.Background(), ev); err != nil {
			t.Fatalf("Record: %v", err)
		}

		// Caller map must not be mutated in place.
		if ev.Metadata[audit.MetadataHashKeyIDKey] != "spoofed-key-id" || ev.Metadata[audit.MetadataHashVersionKey] != "v1" {
			t.Fatalf("caller metadata mutated: %v", ev.Metadata)
		}

		stored := store.EventsByTenant("t-spoof")
		if len(stored) != 1 {
			t.Fatalf("expected 1 stored event, got %d", len(stored))
		}
		if stored[0].Metadata[audit.MetadataHashVersionKey] != "v3" || stored[0].Metadata[audit.MetadataHashKeyIDKey] != keyA.ID {
			t.Fatalf("recorder did not overwrite spoofed metadata: %v", stored[0].Metadata)
		}
		if res := audit.VerifyChainV3(stored, "", keyA); !res.Valid {
			t.Fatalf("VerifyChainV3 failed after spoofed caller metadata: %+v", res)
		}
		if res := audit.VerifyChainV3(stored, "", audit.HashKey{ID: "spoofed-key-id", Secret: keyB.Secret}); !errors.Is(res.Err, audit.ErrUnknownHashKey) {
			t.Fatalf("spoofed key id must not be accepted: %+v", res)
		}
	})

	t.Run("v3 event with missing or empty hash_key_id fails with ErrUnknownHashKey", func(t *testing.T) {
		store := audit.NewMemoryStore()
		recordAll(t, newKeyedRecorder(t, store, audit.WithHashKey(keyA)), keyedEvent(0, "t-missing-kid"))
		base := store.EventsByTenant("t-missing-kid")

		missing := append([]audit.Event(nil), base...)
		missing[0].Metadata = map[string]string{
			"source":                     "api",
			"prev_hash":                  missing[0].PrevHash,
			"hash":                       missing[0].Hash,
			audit.MetadataHashVersionKey: "v3",
		}
		if res := audit.VerifyChainV3(missing, "", keyA); res.Valid || res.FailedIndex != 0 || !errors.Is(res.Err, audit.ErrUnknownHashKey) {
			t.Fatalf("missing hash_key_id must fail with ErrUnknownHashKey: %+v", res)
		}

		empty := append([]audit.Event(nil), base...)
		empty[0].Metadata = map[string]string{
			"source":                     "api",
			"prev_hash":                  empty[0].PrevHash,
			"hash":                       empty[0].Hash,
			audit.MetadataHashVersionKey: "v3",
			audit.MetadataHashKeyIDKey:   "",
		}
		if res := audit.VerifyChainV3(empty, "", keyA); res.Valid || res.FailedIndex != 0 || !errors.Is(res.Err, audit.ErrUnknownHashKey) {
			t.Fatalf("empty hash_key_id must fail with ErrUnknownHashKey: %+v", res)
		}
	})

	t.Run("concurrent multi-tenant Record and RecordAsync with WithHashKey", func(t *testing.T) {
		store := audit.NewMemoryStore()
		rec, err := audit.NewRecorder(store, audit.WithHashKey(keyA), audit.WithWorkers(4), audit.WithQueueSize(64))
		if err != nil {
			t.Fatalf("NewRecorder: %v", err)
		}

		const tenants = 4
		const perTenant = 10
		var wg sync.WaitGroup
		errCh := make(chan error, tenants*perTenant)

		for tenantIdx := 0; tenantIdx < tenants; tenantIdx++ {
			tenantID := fmt.Sprintf("tenant-%d", tenantIdx)
			wg.Add(1)
			go func(tid string, offset int) {
				defer wg.Done()
				for i := 0; i < perTenant; i++ {
					ev := audit.Event{
						TenantID:   tid,
						Actor:      audit.Actor{ID: "u1", Email: "ops@example.com", Role: "admin"},
						Action:     "UPDATE",
						EntityType: "invoice",
						EntityID:   fmt.Sprintf("inv-%d-%d", offset, i),
						AfterState: map[string]any{"seq": i},
						Metadata:   map[string]string{"source": "race-test"},
					}
					var recErr error
					if i%2 == 0 {
						recErr = rec.Record(context.Background(), ev)
					} else {
						recErr = rec.RecordAsync(ev)
					}
					if recErr != nil {
						errCh <- recErr
					}
				}
			}(tenantID, tenantIdx)
		}
		wg.Wait()
		rec.Close()
		close(errCh)

		for recErr := range errCh {
			t.Fatalf("concurrent record failed: %v", recErr)
		}

		for tenantIdx := 0; tenantIdx < tenants; tenantIdx++ {
			tenantID := fmt.Sprintf("tenant-%d", tenantIdx)
			events := store.EventsByTenant(tenantID)
			if len(events) != perTenant {
				t.Fatalf("%s: expected %d events, got %d", tenantID, perTenant, len(events))
			}
			res := audit.VerifyChainV3(events, "", keyA)
			if !res.Valid || res.Checked != perTenant || res.FinalVersion != audit.HashVersionV3 {
				t.Fatalf("%s: VerifyChainV3 failed: %+v", tenantID, res)
			}
		}
	})

	t.Run("keyring and version errors", func(t *testing.T) {
		if res := audit.VerifyChainAcrossEpochsWithKeys(nil, "", 0, keyA, keyA); res.Valid || !errors.Is(res.Err, audit.ErrInvalidHashKey) {
			t.Fatalf("duplicate key: %+v", res)
		}
		if res := audit.VerifyChainAcrossEpochsWithKeys(nil, "", 0, audit.HashKey{ID: "x"}); !errors.Is(res.Err, audit.ErrInvalidHashKey) {
			t.Fatalf("invalid key: %+v", res)
		}
		if res := audit.VerifyChainAcrossEpochsWithKeys(nil, "", 9, keyA); !errors.Is(res.Err, audit.ErrUnsupportedHashVersion) {
			t.Fatalf("bad initial version: %+v", res)
		}
		bad := []audit.Event{{Hash: "h", Metadata: map[string]string{audit.MetadataHashVersionKey: "v9"}}}
		if res := audit.VerifyChainAcrossEpochsWithKeys(bad, "", 0, keyA); !errors.Is(res.Err, audit.ErrUnsupportedHashVersion) {
			t.Fatalf("bad event version: %+v", res)
		}
		if res := audit.VerifyChainV3(nil, "anchor", keyA); !res.Valid || res.LastHash != "anchor" {
			t.Fatalf("empty segment: %+v", res)
		}
	})

	t.Run("user hash_key_id metadata on a v2 event is kept and covered", func(t *testing.T) {
		store := audit.NewMemoryStore()
		ev := keyedEvent(0, "t2")
		ev.Metadata = map[string]string{audit.MetadataHashKeyIDKey: "caller-value"}
		recordAll(t, newKeyedRecorder(t, store, audit.WithHashVersion(audit.HashVersionV2)), ev)
		got := store.EventsByTenant("t2")
		if got[0].Metadata[audit.MetadataHashKeyIDKey] != "caller-value" {
			t.Fatalf("v2 recorder must not drop caller metadata: %v", got[0].Metadata)
		}
		if res := audit.VerifyChainAcrossEpochs(got, ""); !res.Valid {
			t.Fatalf("v2 chain with caller hash_key_id: %+v", res)
		}
	})
}

func ExampleWithHashKey() {
	// Load the secret from a secret manager, never from the audit database.
	key := audit.HashKey{ID: "audit-2027-01", Secret: bytes.Repeat([]byte{0x42}, 32)}

	store := audit.NewMemoryStore()
	rec, err := audit.NewRecorder(store, audit.WithHashKey(key))
	if err != nil {
		panic(err)
	}
	defer rec.Close()

	_ = rec.Record(context.Background(), audit.Event{TenantID: "acme", Action: "INVOICE_ISSUED", EntityType: "Invoice", EntityID: "INV-1"})
	_ = rec.Record(context.Background(), audit.Event{TenantID: "acme", Action: "INVOICE_PAID", EntityType: "Invoice", EntityID: "INV-1"})

	events := store.EventsByTenant("acme")
	fmt.Println(events[0].Metadata[audit.MetadataHashVersionKey], events[0].Metadata[audit.MetadataHashKeyIDKey])
	fmt.Println(audit.VerifyChainV3(events, "", key).Valid)

	events[0].EntityID = "INV-2" // edited in the database
	fmt.Println(audit.VerifyChainV3(events, "", key).Err)
	// Output:
	// v3 audit-2027-01
	// true
	// audit: event hash does not match computed digest
}
