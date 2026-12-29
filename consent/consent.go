// SPDX-License-Identifier: MIT

// Package consent provides privacy-preserving broadcast acknowledgement and
// digital consent receipt primitives along with audience response summaries.
package consent

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Decision represents the recorded response on an acknowledgement or consent request.
type Decision string

// Supported consent and acknowledgement decisions.
const (
	DecisionAcknowledged Decision = "ACKNOWLEDGED"
	DecisionConsented    Decision = "CONSENTED"
	DecisionDeclined     Decision = "DECLINED"
)

var (
	// ErrInvalidDecision is returned when a decision is not one of the supported values.
	ErrInvalidDecision = errors.New("consent: invalid decision")
	// ErrMissingField is returned when a required identifier on a Receipt is empty.
	ErrMissingField = errors.New("consent: missing required field")
)

// Receipt captures an immutable acknowledgement or consent action taken by an actor
// on behalf of a subject for a target resource within a tenant.
type Receipt struct {
	ID         string    `json:"id"`
	TenantID   string    `json:"tenant_id"`
	SubjectID  string    `json:"subject_id"`
	ActorID    string    `json:"actor_id"`
	ResourceID string    `json:"resource_id"`
	Decision   Decision  `json:"decision"`
	Remarks    string    `json:"remarks,omitempty"`
	IPHash     string    `json:"ip_hash,omitempty"`
	RecordedAt time.Time `json:"recorded_at"`
}

// Option configures optional fields when constructing a Receipt via NewReceipt.
type Option func(*Receipt)

// WithID overrides the generated UUID for a Receipt.
func WithID(id string) Option {
	return func(r *Receipt) {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			r.ID = trimmed
		}
	}
}

// WithRemarks attaches optional free-text remarks to a Receipt.
func WithRemarks(remarks string) Option {
	return func(r *Receipt) {
		r.Remarks = strings.TrimSpace(remarks)
	}
}

// WithIPHash attaches a precomputed IP address hash to a Receipt.
func WithIPHash(ipHash string) Option {
	return func(r *Receipt) {
		r.IPHash = strings.TrimSpace(ipHash)
	}
}

// WithRecordedAt sets an explicit UTC timestamp on a Receipt.
func WithRecordedAt(t time.Time) Option {
	return func(r *Receipt) {
		if !t.IsZero() {
			r.RecordedAt = t.UTC()
		}
	}
}

// ValidateDecision verifies that raw matches one of the supported Decision values
// (case-insensitive after trimming whitespace).
func ValidateDecision(raw string) error {
	switch normalizeDecision(raw) {
	case DecisionAcknowledged, DecisionConsented, DecisionDeclined:
		return nil
	default:
		return fmt.Errorf("%w: %q", ErrInvalidDecision, raw)
	}
}

func normalizeDecision(raw string) Decision {
	return Decision(strings.ToUpper(strings.TrimSpace(raw)))
}

// NewReceipt validates inputs and builds a canonical Receipt.
// An ID (UUIDv4) and UTC RecordedAt timestamp are populated automatically unless overridden.
func NewReceipt(tenantID, subjectID, actorID, resourceID string, decision Decision, opts ...Option) (Receipt, error) {
	tenantID = strings.TrimSpace(tenantID)
	subjectID = strings.TrimSpace(subjectID)
	actorID = strings.TrimSpace(actorID)
	resourceID = strings.TrimSpace(resourceID)

	switch {
	case tenantID == "":
		return Receipt{}, fmt.Errorf("%w: tenant_id", ErrMissingField)
	case subjectID == "":
		return Receipt{}, fmt.Errorf("%w: subject_id", ErrMissingField)
	case actorID == "":
		return Receipt{}, fmt.Errorf("%w: actor_id", ErrMissingField)
	case resourceID == "":
		return Receipt{}, fmt.Errorf("%w: resource_id", ErrMissingField)
	}

	if err := ValidateDecision(string(decision)); err != nil {
		return Receipt{}, err
	}

	receipt := Receipt{
		ID:         uuid.NewString(),
		TenantID:   tenantID,
		SubjectID:  subjectID,
		ActorID:    actorID,
		ResourceID: resourceID,
		Decision:   normalizeDecision(string(decision)),
		RecordedAt: time.Now().UTC(),
	}

	for _, opt := range opts {
		if opt != nil {
			opt(&receipt)
		}
	}

	return receipt, nil
}

// HashIP returns a deterministic SHA-256 hex digest of ip combined with salt.
// Returns an empty string when ip is empty or whitespace.
//
// Deprecated: Since v0.27.0 (remove in >= v0.29.0). Use HMACIP instead.
func HashIP(ip, salt string) string {
	trimmed := strings.TrimSpace(ip)
	if trimmed == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(salt + ":" + trimmed))
	return hex.EncodeToString(sum[:])
}

// MinHMACIPKeyBytes is the shortest key HMACIP accepts.
const MinHMACIPKeyBytes = 32

// HMACIP returns the lowercase hex HMAC-SHA256 of the trimmed ip under key for
// consent receipts. Unlike HashIP's salted SHA-256, which anyone holding the salt
// can reverse by trying all ~4 billion IPv4 addresses, the digest stays private
// as long as key does: keep it secret and outside the database. Returns "" when
// ip is blank, key is shorter than MinHMACIPKeyBytes (32 random bytes), since a
// short key can be brute-forced together with the IPv4 space, or key is all
// zero bytes (an uninitialised buffer), which is a publicly known key.
func HMACIP(ip string, key []byte) string {
	trimmed := strings.TrimSpace(ip)
	if trimmed == "" || len(key) < MinHMACIPKeyBytes {
		return ""
	}
	// Same constant-time all-zero check as audit.HashKey.Validate: OR every
	// byte so the time taken does not depend on where a non-zero byte is.
	var nonZero byte
	for _, b := range key {
		nonZero |= b
	}
	if nonZero == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(trimmed))
	return hex.EncodeToString(mac.Sum(nil))
}

// Summary aggregates decision counts and response rate across a set of receipts.
type Summary struct {
	TotalAudience     int     `json:"total_audience"`
	TotalResponses    int     `json:"total_responses"`
	AcknowledgedCount int     `json:"acknowledged_count"`
	ConsentedCount    int     `json:"consented_count"`
	DeclinedCount     int     `json:"declined_count"`
	ResponseRatePct   float64 `json:"response_rate_pct"`
}

// Summarize computes per-decision counts and ResponseRatePct in [0, 100]
// against totalAudience. A non-positive totalAudience yields ResponseRatePct of 0.
func Summarize(receipts []Receipt, totalAudience int) Summary {
	summary := Summary{}
	if totalAudience > 0 {
		summary.TotalAudience = totalAudience
	}

	for _, r := range receipts {
		switch normalizeDecision(string(r.Decision)) {
		case DecisionAcknowledged:
			summary.AcknowledgedCount++
			summary.TotalResponses++
		case DecisionConsented:
			summary.ConsentedCount++
			summary.TotalResponses++
		case DecisionDeclined:
			summary.DeclinedCount++
			summary.TotalResponses++
		}
	}

	if summary.TotalAudience > 0 && summary.TotalResponses > 0 {
		pct := (float64(summary.TotalResponses) / float64(summary.TotalAudience)) * 100.0
		if pct > 100.0 {
			pct = 100.0
		}
		summary.ResponseRatePct = math.Round(pct*100) / 100
	}

	return summary
}

// LedgerDecision represents an immutable state transition in an append-only
// purpose-scoped consent ledger.
type LedgerDecision string

// Supported append-only consent ledger decisions.
const (
	LedgerGranted   LedgerDecision = "GRANTED"
	LedgerWithdrawn LedgerDecision = "WITHDRAWN"
	LedgerRefused   LedgerDecision = "REFUSED"
)

// LedgerEntry records a single append-only consent decision for a purpose.
type LedgerEntry struct {
	PurposeCode   string         `json:"purpose_code"`
	NoticeVersion string         `json:"notice_version,omitempty"`
	Decision      LedgerDecision `json:"decision"`
	DecidedAt     time.Time      `json:"decided_at"`
	CreatedAt     time.Time      `json:"created_at"`
	Active        bool           `json:"active"`
}

// PurposePolicy defines a processing purpose and whether explicit consent is required.
type PurposePolicy struct {
	Code            string `json:"code"`
	RequiresConsent bool   `json:"requires_consent"`
}

// EffectivePurpose captures the folded authorization state for a single purpose.
type EffectivePurpose struct {
	Code          string    `json:"code"`
	Allowed       bool      `json:"allowed"`
	Decision      string    `json:"decision"`
	NoticeVersion string    `json:"notice_version,omitempty"`
	StaleNotice   bool      `json:"stale_notice"`
	DecidedAt     time.Time `json:"decided_at,omitempty"`
}

func normalizeLedgerDecision(raw LedgerDecision) (LedgerDecision, bool) {
	switch LedgerDecision(strings.ToUpper(strings.TrimSpace(string(raw)))) {
	case LedgerGranted:
		return LedgerGranted, true
	case LedgerWithdrawn:
		return LedgerWithdrawn, true
	case LedgerRefused:
		return LedgerRefused, true
	default:
		return "", false
	}
}

func entryEffectiveTime(e LedgerEntry) time.Time {
	if !e.DecidedAt.IsZero() {
		return e.DecidedAt.UTC()
	}
	if !e.CreatedAt.IsZero() {
		return e.CreatedAt.UTC()
	}
	return time.Time{}
}

func isNewerEntry(candidate, current LedgerEntry) bool {
	candTime := entryEffectiveTime(candidate)
	currTime := entryEffectiveTime(current)
	if !candTime.Equal(currTime) {
		return candTime.After(currTime)
	}
	if !candidate.CreatedAt.IsZero() && !current.CreatedAt.IsZero() {
		candCreated := candidate.CreatedAt.UTC()
		currCreated := current.CreatedAt.UTC()
		if !candCreated.Equal(currCreated) {
			return candCreated.After(currCreated)
		}
	}
	return true
}

// FoldLedger folds append-only LedgerEntry records across policies to compute the
// effective authorization state for each purpose. Inactive entries and entries with
// empty purpose codes or unrecognized decisions are ignored. Policies with empty
// purpose codes fail closed (Allowed=false, Decision="INVALID"). When multiple active
// entries exist for a purpose, the latest entry by DecidedAt (falling back to CreatedAt
// when both entries carry non-zero CreatedAt, and append order otherwise) takes
// precedence. StaleNotice is true when a consent-requiring purpose is granted under a
// notice version different from a non-empty currentNoticeVersion.
func FoldLedger(policies []PurposePolicy, entries []LedgerEntry, currentNoticeVersion string) []EffectivePurpose {
	latestByCode := make(map[string]LedgerEntry)
	for _, entry := range entries {
		if !entry.Active {
			continue
		}
		codeKey := strings.ToLower(strings.TrimSpace(entry.PurposeCode))
		if codeKey == "" {
			continue
		}
		decision, ok := normalizeLedgerDecision(entry.Decision)
		if !ok {
			continue
		}
		entry.Decision = decision
		entry.NoticeVersion = strings.TrimSpace(entry.NoticeVersion)
		if existing, exists := latestByCode[codeKey]; !exists || isNewerEntry(entry, existing) {
			latestByCode[codeKey] = entry
		}
	}

	currentNotice := strings.TrimSpace(currentNoticeVersion)
	result := make([]EffectivePurpose, 0, len(policies))
	for _, policy := range policies {
		trimmedCode := strings.TrimSpace(policy.Code)
		if trimmedCode == "" {
			result = append(result, EffectivePurpose{
				Allowed:  false,
				Decision: "INVALID",
			})
			continue
		}
		codeKey := strings.ToLower(trimmedCode)
		latest, hasEntry := latestByCode[codeKey]

		eff := EffectivePurpose{
			Code: trimmedCode,
		}
		if hasEntry {
			eff.Decision = string(latest.Decision)
			eff.NoticeVersion = latest.NoticeVersion
			eff.DecidedAt = entryEffectiveTime(latest)
		}

		if !policy.RequiresConsent {
			eff.Allowed = true
			if !hasEntry {
				eff.Decision = "NOT_REQUIRED"
			}
			result = append(result, eff)
			continue
		}

		if !hasEntry {
			eff.Decision = "PENDING"
			result = append(result, eff)
			continue
		}

		eff.Allowed = latest.Decision == LedgerGranted
		eff.StaleNotice = eff.Allowed && currentNotice != "" && latest.NoticeVersion != currentNotice
		result = append(result, eff)
	}

	return result
}

// IsPurposeAllowed reports whether processing is permitted for policy given
// entries. It ignores notice versions, so consent given under an older notice
// still counts; use IsPurposeAllowedUnderNotice when the notice has changed.
func IsPurposeAllowed(policy PurposePolicy, entries []LedgerEntry) bool {
	return FoldLedger([]PurposePolicy{policy}, entries, "")[0].Allowed
}

// IsPurposeAllowedUnderNotice reports whether processing is permitted for
// policy given entries and the notice version now shown to users. Consent that
// was granted under a different notice version does not count: ask again under
// the current notice. A blank currentNoticeVersion behaves like IsPurposeAllowed.
func IsPurposeAllowedUnderNotice(policy PurposePolicy, entries []LedgerEntry, currentNoticeVersion string) bool {
	eff := FoldLedger([]PurposePolicy{policy}, entries, currentNoticeVersion)[0]
	return eff.Allowed && !eff.StaleNotice
}
