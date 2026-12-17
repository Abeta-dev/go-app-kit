package audit

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/google/uuid"
)

const hashV2DomainSeparator = "audit-chain-v2\x00"

// HashVersion selects the cryptographic hash-chaining format used by a Recorder.
type HashVersion int

const (
	// HashVersionV1 uses legacy pipe-delimited ComputeHash for backward compatibility.
	HashVersionV1 HashVersion = 1
	// HashVersionV2 uses length-prefixed canonical ComputeHashV2 covering the full event envelope.
	HashVersionV2 HashVersion = 2
)

var (
	// ErrEmptyHash is returned by VerifyChain and VerifyChainV2 when an event lacks a recorded hash digest.
	ErrEmptyHash = errors.New("audit: event missing hash")
	// ErrPrevHashMismatch is returned by VerifyChain and VerifyChainV2 when an event's previous hash does not link to the prior event.
	ErrPrevHashMismatch = errors.New("audit: previous hash link broken")
	// ErrHashMismatch is returned by VerifyChain and VerifyChainV2 when an event's recorded hash does not match the computed digest.
	ErrHashMismatch = errors.New("audit: event hash does not match computed digest")
)

// ChainVerification summarizes the result of verifying a chronological sequence
// of hash-chained audit events via VerifyChain or VerifyChainV2.
type ChainVerification struct {
	Valid         bool      `json:"valid"`
	Checked       int       `json:"checked"`
	FailedIndex   int       `json:"failed_index"`
	FailedEventID uuid.UUID `json:"failed_event_id,omitzero"`
	ExpectedHash  string    `json:"expected_hash,omitempty"`
	ActualHash    string    `json:"actual_hash,omitempty"`
	Err           error     `json:"-"`
}

func writeFramedField(w io.Writer, label string, data []byte) {
	_, _ = fmt.Fprintf(w, "%s:%d:", label, len(data))
	_, _ = w.Write(data)
	_, _ = w.Write([]byte{'\n'})
}

func canonicalMetadataJSON(metadata map[string]string, tenantID string) []byte {
	if len(metadata) == 0 {
		return []byte("{}")
	}
	filtered := make(map[string]string, len(metadata))
	for k, v := range metadata {
		if k == "prev_hash" || k == "hash" || k == "hash_version" {
			continue
		}
		if k == "tenant_id" && tenantID != "" {
			continue
		}
		filtered[k] = v
	}
	if len(filtered) == 0 {
		return []byte("{}")
	}
	raw, _ := json.Marshal(filtered)
	return raw
}

// ComputeHashV2 calculates a deterministic SHA-256 tamper-evident hash using
// domain-separated, length-prefixed framing over the full event integrity envelope:
// PrevHash, ID, TenantID, Action, EntityType, EntityID, Actor (ID/Email/Role/IPAddress/UserAgent),
// Comment, CreatedAt (UTC UnixNano truncated to microsecond precision for PostgreSQL TIMESTAMPTZ parity),
// BeforeState, AfterState, Diff, and user Metadata
// (excluding chain-envelope metadata keys "prev_hash", "hash", "hash_version", and "tenant_id" when TenantID is set).
//
// Because every field is framed with its exact byte length and JSON maps are canonically
// key-sorted by encoding/json, delimiter collisions ("|") and post-hoc tampering with
// Actor attributes, state snapshots, diffs, or custom metadata are cryptographically impossible.
func ComputeHashV2(prevHash string, event Event) (string, error) {
	beforeJSON, err := json.Marshal(event.BeforeState)
	if err != nil {
		return "", fmt.Errorf("audit: failed to marshal before_state for hash v2: %w", err)
	}
	afterJSON, err := json.Marshal(event.AfterState)
	if err != nil {
		return "", fmt.Errorf("audit: failed to marshal after_state for hash v2: %w", err)
	}
	diffJSON, err := json.Marshal(event.Diff)
	if err != nil {
		return "", fmt.Errorf("audit: failed to marshal diff for hash v2: %w", err)
	}

	h := sha256.New()
	_, _ = h.Write([]byte(hashV2DomainSeparator))
	writeFramedField(h, "prev_hash", []byte(prevHash))
	writeFramedField(h, "id", []byte(event.ID.String()))
	writeFramedField(h, "tenant_id", []byte(event.TenantID))
	writeFramedField(h, "action", []byte(event.Action))
	writeFramedField(h, "entity_type", []byte(event.EntityType))
	writeFramedField(h, "entity_id", []byte(event.EntityID))
	writeFramedField(h, "actor_id", []byte(event.Actor.ID))
	writeFramedField(h, "actor_email", []byte(event.Actor.Email))
	writeFramedField(h, "actor_role", []byte(event.Actor.Role))
	writeFramedField(h, "actor_ip", []byte(event.Actor.IPAddress))
	writeFramedField(h, "actor_ua", []byte(event.Actor.UserAgent))
	writeFramedField(h, "comment", []byte(event.Comment))
	writeFramedField(h, "created_at", []byte(strconv.FormatInt(event.CreatedAt.UTC().Truncate(time.Microsecond).UnixNano(), 10)))
	writeFramedField(h, "before_state", beforeJSON)
	writeFramedField(h, "after_state", afterJSON)
	writeFramedField(h, "diff", diffJSON)
	writeFramedField(h, "metadata", canonicalMetadataJSON(event.Metadata, event.TenantID))

	return hex.EncodeToString(h.Sum(nil)), nil
}

// ResolveEventHashes returns an event's previous and current chain hashes,
// preferring direct struct fields (Event.PrevHash, Event.Hash) and falling
// back to Event.Metadata["prev_hash"] and Event.Metadata["hash"] so callers
// can verify both in-memory structs and rows rehydrated from audit_logs.metadata JSONB.
func ResolveEventHashes(event Event) (prevHash, hash string) {
	prevHash = event.PrevHash
	if prevHash == "" {
		prevHash = event.Metadata["prev_hash"]
	}
	hash = event.Hash
	if hash == "" {
		hash = event.Metadata["hash"]
	}
	return prevHash, hash
}

func verifyChainWith(events []Event, initialPrevHash string, hashFn func(string, Event) (string, error)) ChainVerification {
	expectedPrev := initialPrevHash
	checked := 0

	for i := range events {
		ev := &events[i]
		prevHash, hash := ResolveEventHashes(*ev)
		if hash == "" {
			return ChainVerification{
				Valid:         false,
				Checked:       checked,
				FailedIndex:   i,
				FailedEventID: ev.ID,
				Err:           ErrEmptyHash,
			}
		}

		if subtle.ConstantTimeCompare([]byte(prevHash), []byte(expectedPrev)) != 1 {
			return ChainVerification{
				Valid:         false,
				Checked:       checked,
				FailedIndex:   i,
				FailedEventID: ev.ID,
				ExpectedHash:  expectedPrev,
				ActualHash:    prevHash,
				Err:           ErrPrevHashMismatch,
			}
		}

		computed, err := hashFn(expectedPrev, *ev)
		if err != nil {
			return ChainVerification{
				Valid:         false,
				Checked:       checked,
				FailedIndex:   i,
				FailedEventID: ev.ID,
				ActualHash:    hash,
				Err:           err,
			}
		}
		if subtle.ConstantTimeCompare([]byte(hash), []byte(computed)) != 1 {
			return ChainVerification{
				Valid:         false,
				Checked:       checked,
				FailedIndex:   i,
				FailedEventID: ev.ID,
				ExpectedHash:  computed,
				ActualHash:    hash,
				Err:           ErrHashMismatch,
			}
		}

		expectedPrev = hash
		checked++
	}

	return ChainVerification{
		Valid:       true,
		Checked:     checked,
		FailedIndex: -1,
	}
}

// VerifyChain validates a chronological sequence of legacy v1 hash-chained audit events
// starting from initialPrevHash (pass "" for a genesis chain or the prior
// page's tail hash when verifying paginated segments).
//
// Each event's link and SHA-256 digest are verified using constant-time byte
// comparisons against ComputeHash. An empty slice is treated as valid and
// returns ChainVerification{Valid: true, Checked: 0, FailedIndex: -1}.
func VerifyChain(events []Event, initialPrevHash string) ChainVerification {
	return verifyChainWith(events, initialPrevHash, func(prev string, ev Event) (string, error) {
		return ComputeHash(prev, ev), nil
	})
}

// VerifyChainV2 validates a chronological sequence of v2 hash-chained audit events
// starting from initialPrevHash using ComputeHashV2 and constant-time comparisons.
func VerifyChainV2(events []Event, initialPrevHash string) ChainVerification {
	return verifyChainWith(events, initialPrevHash, ComputeHashV2)
}
