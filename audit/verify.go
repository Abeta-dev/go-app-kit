package audit

import (
	"crypto/subtle"
	"errors"

	"github.com/google/uuid"
)

var (
	// ErrEmptyHash is returned by VerifyChain when an event lacks a recorded hash digest.
	ErrEmptyHash = errors.New("audit: event missing hash")
	// ErrPrevHashMismatch is returned by VerifyChain when an event's previous hash does not link to the prior event.
	ErrPrevHashMismatch = errors.New("audit: previous hash link broken")
	// ErrHashMismatch is returned by VerifyChain when an event's recorded hash does not match ComputeHash.
	ErrHashMismatch = errors.New("audit: event hash does not match computed digest")
)

// ChainVerification summarizes the result of verifying a chronological sequence
// of hash-chained audit events via VerifyChain.
type ChainVerification struct {
	Valid         bool      `json:"valid"`
	Checked       int       `json:"checked"`
	FailedIndex   int       `json:"failed_index"`
	FailedEventID uuid.UUID `json:"failed_event_id,omitzero"`
	ExpectedHash  string    `json:"expected_hash,omitempty"`
	ActualHash    string    `json:"actual_hash,omitempty"`
	Err           error     `json:"-"`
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

// VerifyChain validates a chronological sequence of hash-chained audit events
// starting from initialPrevHash (pass "" for a genesis chain or the prior
// page's tail hash when verifying paginated segments).
//
// Each event's link and SHA-256 digest are verified using constant-time byte
// comparisons against ComputeHash. An empty slice is treated as valid and
// returns ChainVerification{Valid: true, Checked: 0, FailedIndex: -1}.
func VerifyChain(events []Event, initialPrevHash string) ChainVerification {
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

		computed := ComputeHash(expectedPrev, *ev)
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
