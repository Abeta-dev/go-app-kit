package audit_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/audit"
	"github.com/google/uuid"
)

func buildChainedEvents(t *testing.T, count int, initialPrevHash string, storeInMetadataOnly bool) []audit.Event {
	t.Helper()
	baseTime := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	events := make([]audit.Event, 0, count)
	prev := initialPrevHash

	for i := 0; i < count; i++ {
		ev := audit.Event{
			ID: uuid.New(),
			Actor: audit.Actor{
				ID:    fmt.Sprintf("actor-%d", i+1),
				Email: fmt.Sprintf("actor%d@example.com", i+1),
				Role:  "OPERATOR",
			},
			Action:     fmt.Sprintf("RECORD_ACTION_%d", i+1),
			EntityType: "LedgerEntry",
			EntityID:   fmt.Sprintf("ENT-%03d", i+1),
			Comment:    fmt.Sprintf("step %d", i+1),
			CreatedAt:  baseTime.Add(time.Duration(i) * time.Minute),
		}
		h := audit.ComputeHash(prev, ev)
		if storeInMetadataOnly {
			ev.Metadata = map[string]string{
				"prev_hash": prev,
				"hash":      h,
				"source":    "rehydrated",
			}
		} else {
			ev.PrevHash = prev
			ev.Hash = h
		}
		events = append(events, ev)
		prev = h
	}
	return events
}

func TestResolveEventHashes(t *testing.T) {
	tests := []struct {
		name         string
		event        audit.Event
		wantPrevHash string
		wantHash     string
	}{
		{
			name: "direct struct fields preferred over metadata",
			event: audit.Event{
				PrevHash: "direct-prev",
				Hash:     "direct-hash",
				Metadata: map[string]string{
					"prev_hash": "meta-prev",
					"hash":      "meta-hash",
				},
			},
			wantPrevHash: "direct-prev",
			wantHash:     "direct-hash",
		},
		{
			name: "falls back to metadata when struct fields empty",
			event: audit.Event{
				Metadata: map[string]string{
					"prev_hash": "meta-prev",
					"hash":      "meta-hash",
				},
			},
			wantPrevHash: "meta-prev",
			wantHash:     "meta-hash",
		},
		{
			name: "mixed direct prev and metadata hash",
			event: audit.Event{
				PrevHash: "direct-prev",
				Metadata: map[string]string{
					"hash": "meta-hash",
				},
			},
			wantPrevHash: "direct-prev",
			wantHash:     "meta-hash",
		},
		{
			name: "mixed metadata prev and direct hash",
			event: audit.Event{
				Hash: "direct-hash",
				Metadata: map[string]string{
					"prev_hash": "meta-prev",
				},
			},
			wantPrevHash: "meta-prev",
			wantHash:     "direct-hash",
		},
		{
			name:         "nil metadata returns empty strings",
			event:        audit.Event{},
			wantPrevHash: "",
			wantHash:     "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotPrev, gotHash := audit.ResolveEventHashes(tc.event)
			if gotPrev != tc.wantPrevHash || gotHash != tc.wantHash {
				t.Fatalf("ResolveEventHashes() = (%q, %q), want (%q, %q)",
					gotPrev, gotHash, tc.wantPrevHash, tc.wantHash)
			}
		})
	}
}

func TestVerifyChain(t *testing.T) {
	t.Run("empty and nil chains are valid", func(t *testing.T) {
		for _, input := range [][]audit.Event{nil, {}} {
			res := audit.VerifyChain(input, "")
			if !res.Valid || res.Checked != 0 || res.FailedIndex != -1 || res.Err != nil {
				t.Fatalf("unexpected verification result for empty slice: %+v", res)
			}
		}
	})

	t.Run("valid genesis chain using direct struct fields", func(t *testing.T) {
		events := buildChainedEvents(t, 5, "", false)
		res := audit.VerifyChain(events, "")
		if !res.Valid || res.Checked != 5 || res.FailedIndex != -1 || res.Err != nil {
			t.Fatalf("expected valid chain, got %+v", res)
		}
		raw, err := json.Marshal(res)
		if err != nil {
			t.Fatalf("json.Marshal(valid): %v", err)
		}
		var payload map[string]any
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatalf("json.Unmarshal(valid): %v", err)
		}
		if _, exists := payload["failed_event_id"]; exists {
			t.Fatalf("expected failed_event_id omitted for valid chain, got %s", string(raw))
		}
	})

	t.Run("valid paginated continuation with custom initialPrevHash", func(t *testing.T) {
		full := buildChainedEvents(t, 6, "", false)
		tailOfPage1 := full[2].Hash
		page2 := full[3:]

		res := audit.VerifyChain(page2, tailOfPage1)
		if !res.Valid || res.Checked != 3 || res.FailedIndex != -1 || res.Err != nil {
			t.Fatalf("expected valid paginated chain, got %+v", res)
		}
	})

	t.Run("valid chain rehydrated strictly from JSONB metadata", func(t *testing.T) {
		events := buildChainedEvents(t, 4, "", true)
		res := audit.VerifyChain(events, "")
		if !res.Valid || res.Checked != 4 || res.FailedIndex != -1 || res.Err != nil {
			t.Fatalf("expected valid metadata-rehydrated chain, got %+v", res)
		}
	})

	t.Run("valid chain when CreatedAt is rehydrated in non-UTC timezone", func(t *testing.T) {
		events := buildChainedEvents(t, 3, "", true)
		fixedZone := time.FixedZone("UTC+05:30", 5*3600+30*60)
		for i := range events {
			events[i].CreatedAt = events[i].CreatedAt.In(fixedZone)
		}
		res := audit.VerifyChain(events, "")
		if !res.Valid || res.Checked != 3 || res.FailedIndex != -1 || res.Err != nil {
			t.Fatalf("expected timezone-equivalent timestamps to verify cleanly, got %+v", res)
		}
	})

	t.Run("failure cases table", func(t *testing.T) {
		tests := []struct {
			name        string
			mutate      func(events []audit.Event) (initialPrev string, expectIdx int)
			wantErr     error
			checkHashes bool
		}{
			{
				name: "missing hash on genesis event",
				mutate: func(events []audit.Event) (string, int) {
					events[0].Hash = ""
					return "", 0
				},
				wantErr: audit.ErrEmptyHash,
			},
			{
				name: "missing hash in middle of chain",
				mutate: func(events []audit.Event) (string, int) {
					events[2].Hash = ""
					return "", 2
				},
				wantErr: audit.ErrEmptyHash,
			},
			{
				name: "broken initialPrevHash on first event",
				mutate: func(events []audit.Event) (string, int) {
					return "unexpected-seed-hash", 0
				},
				wantErr:     audit.ErrPrevHashMismatch,
				checkHashes: true,
			},
			{
				name: "broken prev_hash link in middle of chain",
				mutate: func(events []audit.Event) (string, int) {
					events[2].PrevHash = "0000000000000000000000000000000000000000000000000000000000000000"
					return "", 2
				},
				wantErr:     audit.ErrPrevHashMismatch,
				checkHashes: true,
			},
			{
				name: "tampered Action payload detected",
				mutate: func(events []audit.Event) (string, int) {
					events[1].Action = "TAMPERED_ACTION"
					return "", 1
				},
				wantErr:     audit.ErrHashMismatch,
				checkHashes: true,
			},
			{
				name: "tampered Comment payload detected",
				mutate: func(events []audit.Event) (string, int) {
					events[3].Comment = "altered justification"
					return "", 3
				},
				wantErr:     audit.ErrHashMismatch,
				checkHashes: true,
			},
			{
				name: "tampered CreatedAt timestamp detected",
				mutate: func(events []audit.Event) (string, int) {
					events[2].CreatedAt = events[2].CreatedAt.Add(time.Nanosecond)
					return "", 2
				},
				wantErr:     audit.ErrHashMismatch,
				checkHashes: true,
			},
			{
				name: "tampered Actor ID detected",
				mutate: func(events []audit.Event) (string, int) {
					events[0].Actor.ID = "spoofed-actor"
					return "", 0
				},
				wantErr:     audit.ErrHashMismatch,
				checkHashes: true,
			},
			{
				name: "tampered EntityID detected",
				mutate: func(events []audit.Event) (string, int) {
					events[1].EntityID = "ENT-999"
					return "", 1
				},
				wantErr:     audit.ErrHashMismatch,
				checkHashes: true,
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				events := buildChainedEvents(t, 4, "", false)
				initialPrev, expectIdx := tc.mutate(events)

				res := audit.VerifyChain(events, initialPrev)
				if res.Valid {
					t.Fatalf("expected invalid chain, got %+v", res)
				}
				if !errors.Is(res.Err, tc.wantErr) {
					t.Fatalf("expected error %v, got %v", tc.wantErr, res.Err)
				}
				if res.FailedIndex != expectIdx {
					t.Fatalf("expected FailedIndex=%d, got %d", expectIdx, res.FailedIndex)
				}
				if res.Checked != expectIdx {
					t.Fatalf("expected Checked=%d, got %d", expectIdx, res.Checked)
				}
				if res.FailedEventID != events[expectIdx].ID {
					t.Fatalf("expected FailedEventID=%s, got %s", events[expectIdx].ID, res.FailedEventID)
				}
				if tc.checkHashes {
					if res.ExpectedHash == res.ActualHash {
						t.Fatalf("expected distinct ExpectedHash (%q) and ActualHash (%q)", res.ExpectedHash, res.ActualHash)
					}
					if errors.Is(tc.wantErr, audit.ErrHashMismatch) {
						expectedPrev := initialPrev
						if expectIdx > 0 {
							expectedPrev = events[expectIdx-1].Hash
						}
						wantComputed := audit.ComputeHash(expectedPrev, events[expectIdx])
						if res.ExpectedHash != wantComputed {
							t.Fatalf("ExpectedHash=%q, want computed %q", res.ExpectedHash, wantComputed)
						}
						if res.ActualHash != events[expectIdx].Hash {
							t.Fatalf("ActualHash=%q, want stored %q", res.ActualHash, events[expectIdx].Hash)
						}
					}
				}
			})
		}
	})
}

func TestVerifyChain_MemoryRecorderRoundtrip(t *testing.T) {
	store := audit.NewMemoryStore()
	recorder, err := audit.NewRecorder(store, audit.WithHashVersion(audit.HashVersionV1))
	if err != nil {
		t.Fatalf("NewRecorder failed: %v", err)
	}
	defer recorder.Close()

	ctx := audit.ContextWithActor(context.Background(), audit.Actor{
		ID:        "auditor-1",
		Email:     "auditor@example.com",
		Role:      "COMPLIANCE_ADMIN",
		IPAddress: "203.0.113.42",
		UserAgent: "audit-cli/1.0",
	})

	for i := 0; i < 4; i++ {
		stepCtx := audit.WithComment(ctx, fmt.Sprintf("reconciliation batch #%d", i+1))
		ev := audit.NewEvent(
			stepCtx,
			fmt.Sprintf("BATCH_ACTION_%d", i+1),
			"Settlement",
			fmt.Sprintf("SET-%04d", i+1),
			map[string]any{"status": "PENDING"},
			map[string]any{"status": "POSTED"},
		)
		if err := recorder.Record(stepCtx, ev); err != nil {
			t.Fatalf("Record(%d) failed: %v", i, err)
		}
	}

	rehydrated := store.Events()
	res := audit.VerifyChain(rehydrated, "")
	if !res.Valid || res.Checked != 4 || res.FailedIndex != -1 || res.Err != nil {
		t.Fatalf("expected valid Recorder roundtrip chain, got %+v", res)
	}

	gapped := []audit.Event{rehydrated[0], rehydrated[2], rehydrated[3]}
	gapRes := audit.VerifyChain(gapped, "")
	if gapRes.Valid || !errors.Is(gapRes.Err, audit.ErrPrevHashMismatch) || gapRes.FailedIndex != 1 {
		t.Fatalf("expected ErrPrevHashMismatch at index 1 for missing middle row, got %+v", gapRes)
	}

	tampered := make([]audit.Event, len(rehydrated))
	copy(tampered, rehydrated)
	tampered[2].Comment = "forged post-hoc note"
	tamperRes := audit.VerifyChain(tampered, "")
	if tamperRes.Valid || !errors.Is(tamperRes.Err, audit.ErrHashMismatch) || tamperRes.FailedIndex != 2 {
		t.Fatalf("expected ErrHashMismatch at index 2 for tampered row, got %+v", tamperRes)
	}
}

func TestVerifyChainAcrossEpochs_PersistedV1Fixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/v1_chain.json")
	if err != nil {
		t.Fatalf("read persisted v1 fixture: %v", err)
	}
	var legacy []audit.Event
	if err := json.Unmarshal(raw, &legacy); err != nil {
		t.Fatalf("unmarshal v1 fixture: %v", err)
	}
	if len(legacy) != 3 {
		t.Fatalf("expected 3 legacy v1 events, got %d", len(legacy))
	}

	// Legacy fixture still verifies with VerifyChain.
	if res := audit.VerifyChain(legacy, ""); !res.Valid || res.Checked != 3 {
		t.Fatalf("VerifyChain on v1 fixture failed: %+v", res)
	}

	// Seed a MemoryStore with persisted v1 records, then start a V2 Recorder on top of it.
	store := audit.NewMemoryStore()
	ctx := context.Background()
	for _, ev := range legacy {
		if err := store.Append(ctx, ev); err != nil {
			t.Fatalf("seed Append: %v", err)
		}
	}
	v2Rec, err := audit.NewRecorder(store, audit.WithHashVersion(audit.HashVersionV2))
	if err != nil {
		t.Fatalf("NewRecorder v2: %v", err)
	}
	defer v2Rec.Close()

	migrationEvt := audit.NewEvent(ctx, "MIGRATION_OP_1", "Invoice", "INV-V2-001", nil, map[string]any{"status": "ISSUED"})
	migrationEvt.TenantID = "tenant-mig"
	migrationEvt.Metadata[audit.MetadataHashEpochKey] = audit.HashEpochV1ToV2
	if err := v2Rec.Record(ctx, migrationEvt); err != nil {
		t.Fatalf("Record migration event: %v", err)
	}
	followUp := audit.NewEvent(ctx, "POST_MIGRATION_OP_2", "Invoice", "INV-V2-002", nil, map[string]any{"status": "PAID"})
	followUp.TenantID = "tenant-mig"
	if err := v2Rec.Record(ctx, followUp); err != nil {
		t.Fatalf("Record follow-up event: %v", err)
	}

	all := store.EventsByTenant("tenant-mig")
	if len(all) != 5 {
		t.Fatalf("expected 5 total events across epoch, got %d", len(all))
	}
	if all[3].Metadata[audit.MetadataHashEpochKey] != audit.HashEpochV1ToV2 {
		t.Fatalf("expected epoch marker %q on transition event", audit.HashEpochV1ToV2)
	}
	if res := audit.VerifyChainAcrossEpochs(all, ""); !res.Valid || res.Checked != 5 || res.FailedIndex != -1 {
		t.Fatalf("VerifyChainAcrossEpochs failed on valid v1->v2 chain: %+v", res)
	}

	// Explicit "v1" / "1", "2", and invalid metadata tags resolve correctly, and ComputeHashForVersion dispatches cleanly.
	if v, err := audit.ResolveHashVersion(audit.Event{Metadata: map[string]string{"hash_version": "1"}}); err != nil || v != audit.HashVersionV1 {
		t.Fatalf("expected v1, got %v err=%v", v, err)
	}
	if v, err := audit.ResolveHashVersion(audit.Event{Metadata: map[string]string{"hash_version": "2"}}); err != nil || v != audit.HashVersionV2 {
		t.Fatalf("expected v2, got %v err=%v", v, err)
	}
	if _, err := audit.ResolveHashVersion(audit.Event{Metadata: map[string]string{"hash_version": "v99"}}); !errors.Is(err, audit.ErrUnsupportedHashVersion) {
		t.Fatalf("expected ErrUnsupportedHashVersion for v99, got %v", err)
	}
	if h, err := audit.ComputeHashForVersion(audit.HashVersionV1, "", legacy[0]); err != nil || h != audit.ComputeHash("", legacy[0]) {
		t.Fatalf("ComputeHashForVersion(V1) mismatch: h=%q err=%v", h, err)
	}
	if h, err := audit.ComputeHashForVersion(audit.HashVersionV2, all[3].PrevHash, all[3]); err != nil || h != all[3].Hash {
		t.Fatalf("ComputeHashForVersion(V2) mismatch: h=%q err=%v", h, err)
	}
	if _, err := audit.ComputeHashForVersion(audit.HashVersion(99), "", audit.Event{}); !errors.Is(err, audit.ErrUnsupportedHashVersion) {
		t.Fatalf("expected ErrUnsupportedHashVersion, got %v", err)
	}

	// Failure cases across epoch verification.
	t.Run("missing hash", func(t *testing.T) {
		bad := append([]audit.Event(nil), all...)
		bad[1].Metadata = map[string]string{"prev_hash": bad[1].Metadata["prev_hash"]}
		if res := audit.VerifyChainAcrossEpochs(bad, ""); res.Valid || !errors.Is(res.Err, audit.ErrEmptyHash) || res.FailedIndex != 1 {
			t.Fatalf("expected ErrEmptyHash at index 1, got %+v", res)
		}
	})
	t.Run("unsupported hash version", func(t *testing.T) {
		bad := append([]audit.Event(nil), all...)
		bad[3].Metadata = map[string]string{"hash_version": "v9", "prev_hash": all[3].PrevHash, "hash": all[3].Hash}
		if res := audit.VerifyChainAcrossEpochs(bad, ""); res.Valid || !errors.Is(res.Err, audit.ErrUnsupportedHashVersion) || res.FailedIndex != 3 {
			t.Fatalf("expected ErrUnsupportedHashVersion at index 3, got %+v", res)
		}
	})
	t.Run("forbidden downgrade v2 to v1", func(t *testing.T) {
		downgrade := audit.Event{
			ID:        uuid.New(),
			TenantID:  "tenant-mig",
			Action:    "DOWNGRADE",
			CreatedAt: time.Now().UTC(),
		}
		downgrade.PrevHash = all[4].Hash
		downgrade.Hash = audit.ComputeHash(downgrade.PrevHash, downgrade)
		chain := append(append([]audit.Event(nil), all...), downgrade)
		if res := audit.VerifyChainAcrossEpochs(chain, ""); res.Valid || !errors.Is(res.Err, audit.ErrHashVersionDowngrade) || res.FailedIndex != 5 {
			t.Fatalf("expected ErrHashVersionDowngrade at index 5, got %+v", res)
		}
	})
	t.Run("broken cross-epoch link", func(t *testing.T) {
		bad := append([]audit.Event(nil), all...)
		bad[3].PrevHash = "broken-link"
		if res := audit.VerifyChainAcrossEpochs(bad, ""); res.Valid || !errors.Is(res.Err, audit.ErrPrevHashMismatch) || res.FailedIndex != 3 {
			t.Fatalf("expected ErrPrevHashMismatch at index 3, got %+v", res)
		}
	})
	t.Run("unmarshalable v2 state", func(t *testing.T) {
		bad := append([]audit.Event(nil), all...)
		bad[4].AfterState = map[string]any{"bad": make(chan int)}
		if res := audit.VerifyChainAcrossEpochs(bad, ""); res.Valid || res.Err == nil || res.FailedIndex != 4 {
			t.Fatalf("expected marshal error at index 4, got %+v", res)
		}
	})
	t.Run("tampered v2 payload", func(t *testing.T) {
		bad := append([]audit.Event(nil), all...)
		bad[4].AfterState = map[string]any{"status": "TAMPERED"}
		if res := audit.VerifyChainAcrossEpochs(bad, ""); res.Valid || !errors.Is(res.Err, audit.ErrHashMismatch) || res.FailedIndex != 4 {
			t.Fatalf("expected ErrHashMismatch at index 4, got %+v", res)
		}
	})
	t.Run("PoC paginated VerifyChainAcrossEpochsFrom rejects v2-to-v1 downgrade across pages", func(t *testing.T) {
		// Page 1: v1 events + transition v2 event -> succeeds with FinalVersion=HashVersionV2
		p1 := audit.VerifyChainAcrossEpochsFrom(all[:4], "", 0)
		if !p1.Valid || p1.Checked != 4 || p1.FinalVersion != audit.HashVersionV2 || p1.LastHash != all[3].Hash {
			t.Fatalf("page 1 verification failed: %+v", p1)
		}
		// Empty intermediate page must preserve continuation anchor (LastHash & FinalVersion)
		emptyPage := audit.VerifyChainAcrossEpochsFrom(nil, p1.LastHash, p1.FinalVersion)
		if !emptyPage.Valid || emptyPage.Checked != 0 || emptyPage.FinalVersion != audit.HashVersionV2 || emptyPage.LastHash != p1.LastHash {
			t.Fatalf("empty page lost continuation anchor: %+v", emptyPage)
		}
		// Valid Page 2 continuing on v2 -> succeeds
		p2OK := audit.VerifyChainAcrossEpochsFrom(all[4:], p1.LastHash, p1.FinalVersion)
		if !p2OK.Valid || p2OK.Checked != 1 || p2OK.FinalVersion != audit.HashVersionV2 || p2OK.LastHash != all[4].Hash {
			t.Fatalf("valid page 2 failed: %+v", p2OK)
		}
		// Adversarial Page 2 downgrading to v1 after page 1's v2 tail -> MUST FAIL with ErrHashVersionDowngrade
		downgrade := audit.Event{
			ID:        uuid.Must(uuid.NewV7()),
			TenantID:  "tenant-mig",
			Action:    "PAGINATED_DOWNGRADE",
			CreatedAt: time.Now().UTC().Truncate(time.Microsecond),
		}
		downgrade.PrevHash = p1.LastHash
		downgrade.Hash = audit.ComputeHash(downgrade.PrevHash, downgrade)
		p2Bad := audit.VerifyChainAcrossEpochsFrom([]audit.Event{downgrade}, p1.LastHash, p1.FinalVersion)
		if p2Bad.Valid || !errors.Is(p2Bad.Err, audit.ErrHashVersionDowngrade) || p2Bad.FailedIndex != 0 {
			t.Fatalf("paginated v2->v1 downgrade must fail with ErrHashVersionDowngrade, got %+v", p2Bad)
		}
		// Invalid non-zero initialVersion fails closed even on empty slice
		badInit := audit.VerifyChainAcrossEpochsFrom(nil, "", audit.HashVersion(99))
		if badInit.Valid || !errors.Is(badInit.Err, audit.ErrUnsupportedHashVersion) || badInit.FailedIndex != -1 {
			t.Fatalf("invalid initialVersion must fail with ErrUnsupportedHashVersion, got %+v", badInit)
		}
	})
	t.Run("PoC forging or deleting MetadataHashEpochKey fails verification", func(t *testing.T) {
		_, prevV1Tail := audit.ResolveEventHashes(all[2])

		forged := append([]audit.Event(nil), all...)
		forgedMeta := make(map[string]string, len(all[3].Metadata))
		for k, v := range all[3].Metadata {
			forgedMeta[k] = v
		}
		forgedMeta[audit.MetadataHashEpochKey] = "forged-epoch"
		forged[3].Metadata = forgedMeta
		if res := audit.VerifyChainAcrossEpochs(forged, ""); res.Valid || !errors.Is(res.Err, audit.ErrHashMismatch) || res.FailedIndex != 3 {
			t.Fatalf("forging MetadataHashEpochKey must fail VerifyChainAcrossEpochs with ErrHashMismatch, got %+v", res)
		}
		if res := audit.VerifyChainV2(forged[3:], prevV1Tail); res.Valid || !errors.Is(res.Err, audit.ErrHashMismatch) || res.FailedIndex != 0 {
			t.Fatalf("forging MetadataHashEpochKey must fail VerifyChainV2 with ErrHashMismatch, got %+v", res)
		}

		deleted := append([]audit.Event(nil), all...)
		deletedMeta := make(map[string]string, len(all[3].Metadata))
		for k, v := range all[3].Metadata {
			if k != audit.MetadataHashEpochKey {
				deletedMeta[k] = v
			}
		}
		deleted[3].Metadata = deletedMeta
		if res := audit.VerifyChainAcrossEpochs(deleted, ""); res.Valid || !errors.Is(res.Err, audit.ErrHashMismatch) || res.FailedIndex != 3 {
			t.Fatalf("deleting MetadataHashEpochKey must fail VerifyChainAcrossEpochs with ErrHashMismatch, got %+v", res)
		}
		if res := audit.VerifyChainV2(deleted[3:], prevV1Tail); res.Valid || !errors.Is(res.Err, audit.ErrHashMismatch) || res.FailedIndex != 0 {
			t.Fatalf("deleting MetadataHashEpochKey must fail VerifyChainV2 with ErrHashMismatch, got %+v", res)
		}
	})
	t.Run("PoC struct vs metadata hash conflict fails closed", func(t *testing.T) {
		badPrev := append([]audit.Event(nil), all...)
		badPrev[3].Metadata = map[string]string{
			"prev_hash":                  "conflicting-meta-prev",
			"hash":                       all[3].Hash,
			audit.MetadataHashVersionKey: "v2",
			audit.MetadataHashEpochKey:   audit.HashEpochV1ToV2,
		}
		if res := audit.VerifyChainAcrossEpochs(badPrev, ""); res.Valid || !errors.Is(res.Err, audit.ErrPrevHashMismatch) || res.FailedIndex != 3 {
			t.Fatalf("conflicting struct vs metadata prev_hash must fail with ErrPrevHashMismatch, got %+v", res)
		}

		badHash := append([]audit.Event(nil), all...)
		badHash[3].Metadata = map[string]string{
			"prev_hash":                  all[3].PrevHash,
			"hash":                       "conflicting-meta-hash",
			audit.MetadataHashVersionKey: "v2",
			audit.MetadataHashEpochKey:   audit.HashEpochV1ToV2,
		}
		if res := audit.VerifyChainAcrossEpochs(badHash, ""); res.Valid || !errors.Is(res.Err, audit.ErrHashMismatch) || res.FailedIndex != 3 {
			t.Fatalf("conflicting struct vs metadata hash must fail with ErrHashMismatch, got %+v", res)
		}
	})
}

func TestComputeHashV2_CanonicalJSONRoundTripPoC(t *testing.T) {
	type nestedPayload struct {
		Z string `json:"z"`
		A int64  `json:"a"`
	}
	const precisionInt int64 = 9007199254740993 // 2^53 + 1

	store := audit.NewMemoryStore()
	rec, err := audit.NewRecorder(store, audit.WithHashVersion(audit.HashVersionV2))
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	defer rec.Close()

	ctx := audit.ContextWithActor(context.Background(), audit.Actor{ID: "aud-1", Role: "ADMIN"})

	// 1. No-op update via NewEvent (previously produced non-nil empty Diff {} that omitempty stripped!)
	noopEv := audit.NewEvent(ctx, "NOOP_UPDATE", "Account", "ACC-1",
		map[string]any{"status": "ACTIVE"},
		map[string]any{"status": "ACTIVE"},
	)
	if noopEv.Diff != nil {
		t.Fatalf("expected NewEvent to leave Diff nil on no-op update, got %#v", noopEv.Diff)
	}
	if noopEv.ID.Version() != 7 {
		t.Fatalf("expected NewEvent to generate UUIDv7, got version %d", noopEv.ID.Version())
	}
	noopEv.TenantID = "roundtrip-tenant"
	if err := rec.Record(ctx, noopEv); err != nil {
		t.Fatalf("Record noopEv: %v", err)
	}

	// 2. Non-nil empty BeforeState/AfterState + int64 > 2^53 + nested Go struct {Z, A}
	complexEv := audit.NewEvent(ctx, "COMPLEX_UPDATE", "Ledger", "LED-1",
		map[string]any{},
		map[string]any{
			"snowflake_id": precisionInt,
			"nested":       nestedPayload{Z: "zeta", A: precisionInt},
		},
	)
	complexEv.TenantID = "roundtrip-tenant"
	if err := rec.Record(ctx, complexEv); err != nil {
		t.Fatalf("Record complexEv: %v", err)
	}

	// 3. Explicit empty non-nil AfterState & Diff
	emptyEv := audit.Event{
		TenantID:    "roundtrip-tenant",
		Action:      "EMPTY_MAPS",
		EntityType:  "Doc",
		EntityID:    "D-0",
		BeforeState: map[string]any{},
		AfterState:  map[string]any{},
		Diff:        map[string]audit.FieldDiff{},
	}
	if err := rec.Record(ctx, emptyEv); err != nil {
		t.Fatalf("Record emptyEv: %v", err)
	}

	inMem := store.EventsByTenant("roundtrip-tenant")
	if res := audit.VerifyChainV2(inMem, ""); !res.Valid || res.Checked != 3 {
		t.Fatalf("in-memory VerifyChainV2 failed: %+v", res)
	}
	if res := audit.VerifyChainAcrossEpochs(inMem, ""); !res.Valid || res.Checked != 3 {
		t.Fatalf("in-memory VerifyChainAcrossEpochs failed: %+v", res)
	}

	// Full JSON round-trip using json.NewDecoder + UseNumber() (simulating DB / wire persistence)
	raw, err := json.Marshal(inMem)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var roundTripped []audit.Event
	if err := dec.Decode(&roundTripped); err != nil {
		t.Fatalf("json.Decode: %v", err)
	}
	if res := audit.VerifyChainV2(roundTripped, ""); !res.Valid || res.Checked != 3 {
		t.Fatalf("post-JSON round-trip VerifyChainV2 failed: %+v", res)
	}
	if res := audit.VerifyChainAcrossEpochs(roundTripped, ""); !res.Valid || res.Checked != 3 {
		t.Fatalf("post-JSON round-trip VerifyChainAcrossEpochs failed: %+v", res)
	}
}

func TestComputeHashV2_PostgreSQLJSONBNumericCanonicalization(t *testing.T) {
	baseTime := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	ev := audit.Event{
		ID:         uuid.Must(uuid.NewV7()),
		TenantID:   "jsonb-tenant",
		Actor:      audit.Actor{ID: "u-1"},
		Action:     "PRICE_UPDATE",
		EntityType: "Rate",
		EntityID:   "R-1",
		BeforeState: map[string]any{
			"tiny":  1e-7,
			"whole": float64(1.0),
			"large": float64(1e6),
			"zero":  float64(0),
			"list":  []any{1e-7, float64(2.5), int64(9007199254740993)},
		},
		AfterState: map[string]any{
			"tiny":  0.0000001,
			"whole": 1,
			"large": 1000000,
			"zero":  json.Number("-0.0"),
			"list":  []any{json.Number("0.000000100"), json.Number("2.50"), json.Number("9007199254740993")},
		},
		Diff: map[string]audit.FieldDiff{
			"tiny": {Old: 1e-7, New: 2.5e-7},
		},
		CreatedAt: baseTime,
	}

	hash, err := audit.ComputeHashV2("", ev)
	if err != nil {
		t.Fatalf("ComputeHashV2: %v", err)
	}

	// Simulate PostgreSQL JSONB rewriting scientific notation ("1e-7" -> "0.0000001", "2.5e-7" -> "0.00000025", "1e6" -> "1000000").
	pgBeforeRaw := `{"large":1000000,"list":[0.0000001,2.50,9007199254740993],"tiny":0.0000001,"whole":1,"zero":0}`
	pgAfterRaw := `{"large":1e6,"list":[1e-7,2.5,9007199254740993],"tiny":1e-7,"whole":1.00,"zero":0.0}`
	pgDiffRaw := `{"tiny":{"old":0.0000001,"new":0.00000025}}`

	decodeMap := func(raw string) map[string]any {
		dec := json.NewDecoder(strings.NewReader(raw))
		dec.UseNumber()
		var out map[string]any
		if err := dec.Decode(&out); err != nil {
			t.Fatalf("decode %s: %v", raw, err)
		}
		return out
	}
	decodeDiff := func(raw string) map[string]audit.FieldDiff {
		dec := json.NewDecoder(strings.NewReader(raw))
		dec.UseNumber()
		var out map[string]audit.FieldDiff
		if err := dec.Decode(&out); err != nil {
			t.Fatalf("decode diff %s: %v", raw, err)
		}
		return out
	}

	rehydrated := ev
	rehydrated.BeforeState = decodeMap(pgBeforeRaw)
	rehydrated.AfterState = decodeMap(pgAfterRaw)
	rehydrated.Diff = decodeDiff(pgDiffRaw)
	rehydrated.Hash = hash
	rehydrated.Metadata = map[string]string{
		"prev_hash":                  "",
		"hash":                       hash,
		audit.MetadataHashVersionKey: "v2",
	}

	if res := audit.VerifyChainV2([]audit.Event{rehydrated}, ""); !res.Valid || res.Checked != 1 {
		t.Fatalf("PostgreSQL JSONB numeric round-trip failed VerifyChainV2: %+v", res)
	}
}
