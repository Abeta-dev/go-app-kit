package audit_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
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

	// Explicit "v1" / "1" and "2" metadata tags resolve correctly.
	if v, err := audit.ResolveHashVersion(audit.Event{Metadata: map[string]string{"hash_version": "1"}}); err != nil || v != audit.HashVersionV1 {
		t.Fatalf("expected v1, got %v err=%v", v, err)
	}
	if v, err := audit.ResolveHashVersion(audit.Event{Metadata: map[string]string{"hash_version": "2"}}); err != nil || v != audit.HashVersionV2 {
		t.Fatalf("expected v2, got %v err=%v", v, err)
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
}
