// SPDX-License-Identifier: MIT

package consent

import (
	"errors"
	"testing"
	"time"
)

func TestValidateDecision(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{name: "acknowledged", input: "ACKNOWLEDGED", wantErr: false},
		{name: "consented lowercase with spaces", input: " consented ", wantErr: false},
		{name: "declined", input: "DECLINED", wantErr: false},
		{name: "empty", input: "", wantErr: true},
		{name: "unknown", input: "PENDING", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateDecision(tc.input)
			if tc.wantErr && !errors.Is(err, ErrInvalidDecision) {
				t.Fatalf("expected ErrInvalidDecision, got %v", err)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestNewReceipt(t *testing.T) {
	t.Run("creates receipt with defaults", func(t *testing.T) {
		r, err := NewReceipt("org-1", "subj-1", "actor-1", "ann-1", Decision("consented"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if r.ID == "" {
			t.Fatal("expected generated UUID")
		}
		if r.Decision != DecisionConsented {
			t.Fatalf("expected DecisionConsented, got %q", r.Decision)
		}
		if r.RecordedAt.IsZero() {
			t.Fatal("expected non-zero RecordedAt")
		}
	})

	t.Run("applies functional options", func(t *testing.T) {
		ts := time.Date(2026, 7, 1, 9, 30, 0, 0, time.FixedZone("IST", 5*3600+30*60))
		ipHash := HashIP("203.0.113.42", "tenant-salt")

		r, err := NewReceipt(
			"org-1", "subj-1", "actor-1", "ann-1",
			DecisionAcknowledged,
			nil,
			WithID("rcpt-custom-1"),
			WithRemarks("  confirmed policy update  "),
			WithIPHash(ipHash),
			WithRecordedAt(ts),
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if r.ID != "rcpt-custom-1" {
			t.Fatalf("expected custom ID, got %q", r.ID)
		}
		if r.Remarks != "confirmed policy update" {
			t.Fatalf("expected trimmed remarks, got %q", r.Remarks)
		}
		if r.IPHash != ipHash {
			t.Fatalf("expected IPHash %q, got %q", ipHash, r.IPHash)
		}
		if !r.RecordedAt.Equal(ts.UTC()) || r.RecordedAt.Location() != time.UTC {
			t.Fatalf("expected UTC RecordedAt %v, got %v", ts.UTC(), r.RecordedAt)
		}
	})

	t.Run("rejects missing required fields and invalid decision", func(t *testing.T) {
		errCases := []struct {
			name                             string
			tenant, subject, actor, resource string
			decision                         Decision
			wantErr                          error
		}{
			{name: "missing tenant", subject: "s", actor: "a", resource: "r", decision: DecisionConsented, wantErr: ErrMissingField},
			{name: "missing subject", tenant: "t", actor: "a", resource: "r", decision: DecisionConsented, wantErr: ErrMissingField},
			{name: "missing actor", tenant: "t", subject: "s", resource: "r", decision: DecisionConsented, wantErr: ErrMissingField},
			{name: "missing resource", tenant: "t", subject: "s", actor: "a", decision: DecisionConsented, wantErr: ErrMissingField},
			{name: "invalid decision", tenant: "t", subject: "s", actor: "a", resource: "r", decision: Decision("UNKNOWN"), wantErr: ErrInvalidDecision},
		}

		for _, tc := range errCases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := NewReceipt(tc.tenant, tc.subject, tc.actor, tc.resource, tc.decision)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("expected %v, got %v", tc.wantErr, err)
				}
			})
		}
	})
}

func TestHashIP(t *testing.T) {
	if got := HashIP("   ", "salt"); got != "" {
		t.Fatalf("expected empty hash for blank IP, got %q", got)
	}
	h1 := HashIP("198.51.100.7", "salt-a")
	h2 := HashIP(" 198.51.100.7 ", "salt-a")
	h3 := HashIP("198.51.100.7", "salt-b")

	if len(h1) != 64 {
		t.Fatalf("expected 64-char SHA-256 hex digest, got %d chars", len(h1))
	}
	if h1 != h2 {
		t.Fatalf("expected whitespace-trimmed IP to hash identically: %q != %q", h1, h2)
	}
	if h1 == h3 {
		t.Fatal("expected distinct salts to produce distinct hashes")
	}
}

func TestSummarize(t *testing.T) {
	receipts := []Receipt{
		{Decision: DecisionAcknowledged},
		{Decision: DecisionConsented},
		{Decision: DecisionConsented},
		{Decision: DecisionDeclined},
		{Decision: Decision("INVALID")},
	}

	s := Summarize(receipts, 8)
	if s.TotalAudience != 8 {
		t.Fatalf("expected TotalAudience=8, got %d", s.TotalAudience)
	}
	if s.AcknowledgedCount != 1 || s.ConsentedCount != 2 || s.DeclinedCount != 1 {
		t.Fatalf("unexpected counts: %+v", s)
	}
	if s.TotalResponses != 4 || s.ResponseRatePct != 50.0 {
		t.Fatalf("expected 4 responses and 50.0%%, got %+v", s)
	}

	capped := Summarize(receipts, 2)
	if capped.ResponseRatePct != 100.0 {
		t.Fatalf("expected capped ResponseRatePct=100.0, got %v", capped.ResponseRatePct)
	}

	zeroAudience := Summarize(receipts, 0)
	if zeroAudience.TotalAudience != 0 || zeroAudience.ResponseRatePct != 0 {
		t.Fatalf("expected 0 audience and 0%% response rate, got %+v", zeroAudience)
	}
}

func TestFoldLedgerAndIsPurposeAllowed(t *testing.T) {
	t1 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 6, 2, 10, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 6, 3, 10, 0, 0, 0, time.UTC)

	policies := []PurposePolicy{
		{Code: "CORE_DELIVERY", RequiresConsent: false},
		{Code: "STATUTORY_AUDIT", RequiresConsent: false},
		{Code: "ANALYTICS", RequiresConsent: true},
		{Code: "MARKETING", RequiresConsent: true},
		{Code: "THIRD_PARTY", RequiresConsent: true},
		{Code: "BIOMETRICS", RequiresConsent: true},
	}

	entries := []LedgerEntry{
		// Ignored entries: inactive, blank purpose, invalid decision
		{PurposeCode: "ANALYTICS", NoticeVersion: "v2", Decision: LedgerWithdrawn, DecidedAt: t3, Active: false},
		{PurposeCode: "   ", NoticeVersion: "v2", Decision: LedgerGranted, DecidedAt: t3, Active: true},
		{PurposeCode: "ANALYTICS", NoticeVersion: "v2", Decision: LedgerDecision("UNKNOWN"), DecidedAt: t3, Active: true},

		// STATUTORY_AUDIT (RequiresConsent=false) even with refused entry stays allowed
		{PurposeCode: "statutory_audit", NoticeVersion: "v1", Decision: LedgerRefused, DecidedAt: t1, Active: true},

		// ANALYTICS: out-of-order entries; newer GRANTED on v1 beats older WITHDRAWN -> Allowed + StaleNotice against v2
		{PurposeCode: "ANALYTICS", NoticeVersion: " v1 ", Decision: LedgerDecision(" granted "), DecidedAt: t2, CreatedAt: t2, Active: true},
		{PurposeCode: "ANALYTICS", NoticeVersion: "v1", Decision: LedgerWithdrawn, DecidedAt: t1, CreatedAt: t1, Active: true},

		// MARKETING: same DecidedAt tie broken by CreatedAt (t2 beats t1 -> WITHDRAWN wins)
		{PurposeCode: "MARKETING", NoticeVersion: "v2", Decision: LedgerGranted, DecidedAt: t1, CreatedAt: t1, Active: true},
		{PurposeCode: "MARKETING", NoticeVersion: "v2", Decision: LedgerWithdrawn, DecidedAt: t1, CreatedAt: t2, Active: true},

		// THIRD_PARTY: zero DecidedAt falls back to CreatedAt, equal timestamps broken by append order (GRANTED wins)
		{PurposeCode: "THIRD_PARTY", NoticeVersion: "v2", Decision: LedgerRefused, CreatedAt: t1, Active: true},
		{PurposeCode: "THIRD_PARTY", NoticeVersion: "v2", Decision: LedgerGranted, CreatedAt: t1, Active: true},

		// Entry with both timestamps zero (covers zero-time branch cleanly)
		{PurposeCode: "UNUSED_ZERO_TIME", Decision: LedgerGranted, Active: true},
	}

	folded := FoldLedger(policies, entries, "v2")
	if len(folded) != len(policies) {
		t.Fatalf("expected %d effective purposes, got %d", len(policies), len(folded))
	}

	// 0: CORE_DELIVERY (not required, no entry)
	if !folded[0].Allowed || folded[0].Decision != "NOT_REQUIRED" || folded[0].StaleNotice {
		t.Fatalf("unexpected CORE_DELIVERY: %+v", folded[0])
	}
	// 1: STATUTORY_AUDIT (not required, has REFUSED entry -> still Allowed)
	if !folded[1].Allowed || folded[1].Decision != string(LedgerRefused) || folded[1].StaleNotice {
		t.Fatalf("unexpected STATUTORY_AUDIT: %+v", folded[1])
	}
	// 2: ANALYTICS (granted on v1, current notice v2 -> Allowed + StaleNotice=true)
	if !folded[2].Allowed || folded[2].Decision != string(LedgerGranted) || folded[2].NoticeVersion != "v1" || !folded[2].StaleNotice || !folded[2].DecidedAt.Equal(t2) {
		t.Fatalf("unexpected ANALYTICS: %+v", folded[2])
	}
	// 3: MARKETING (withdrawn via CreatedAt tie-break -> Allowed=false, StaleNotice=false)
	if folded[3].Allowed || folded[3].Decision != string(LedgerWithdrawn) || folded[3].StaleNotice {
		t.Fatalf("unexpected MARKETING: %+v", folded[3])
	}
	// 4: THIRD_PARTY (granted on v2 via append-order tie-break -> Allowed=true, StaleNotice=false)
	if !folded[4].Allowed || folded[4].Decision != string(LedgerGranted) || folded[4].StaleNotice || !folded[4].DecidedAt.Equal(t1) {
		t.Fatalf("unexpected THIRD_PARTY: %+v", folded[4])
	}
	// 5: BIOMETRICS (requires consent, no entry -> Allowed=false, Decision=PENDING)
	if folded[5].Allowed || folded[5].Decision != "PENDING" || folded[5].StaleNotice {
		t.Fatalf("unexpected BIOMETRICS: %+v", folded[5])
	}

	// Verify zero-time entry folding directly
	zeroFolded := FoldLedger([]PurposePolicy{{Code: "UNUSED_ZERO_TIME", RequiresConsent: true}}, entries, "")
	if !zeroFolded[0].Allowed || !zeroFolded[0].DecidedAt.IsZero() {
		t.Fatalf("unexpected zero-time folded result: %+v", zeroFolded[0])
	}

	// Verify IsPurposeAllowed helper
	if !IsPurposeAllowed(PurposePolicy{Code: "CORE_DELIVERY", RequiresConsent: false}, entries) {
		t.Fatal("expected CORE_DELIVERY to be allowed")
	}
	if !IsPurposeAllowed(PurposePolicy{Code: "ANALYTICS", RequiresConsent: true}, entries) {
		t.Fatal("expected ANALYTICS to be allowed")
	}
	if IsPurposeAllowed(PurposePolicy{Code: "MARKETING", RequiresConsent: true}, entries) {
		t.Fatal("expected MARKETING to be disallowed")
	}
	if IsPurposeAllowed(PurposePolicy{Code: "BIOMETRICS", RequiresConsent: true}, entries) {
		t.Fatal("expected BIOMETRICS to be disallowed")
	}
}

func TestFoldLedger_AdversarialEdgeCasesAndConcurrency(t *testing.T) {
	t1 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	ist := time.FixedZone("IST", 5*3600+30*60)
	t1IST := t1.In(ist)
	t2 := t1.Add(time.Hour)

	// 1. Empty / whitespace policy codes fail closed even when RequiresConsent is false
	blankPolicies := []PurposePolicy{
		{Code: "", RequiresConsent: false},
		{Code: "   ", RequiresConsent: true},
	}
	foldedBlank := FoldLedger(blankPolicies, nil, "v1")
	if len(foldedBlank) != 2 {
		t.Fatalf("expected 2 results, got %d", len(foldedBlank))
	}
	for i, ep := range foldedBlank {
		if ep.Allowed || ep.Decision != "INVALID" || ep.Code != "" {
			t.Fatalf("blank policy[%d] must fail closed, got %+v", i, ep)
		}
	}
	if IsPurposeAllowed(PurposePolicy{}, nil) {
		t.Fatal("zero-value PurposePolicy must fail closed")
	}

	// 2. Asymmetric zero CreatedAt at equal DecidedAt preserves append order; non-UTC timestamps compare by instant
	entries := []LedgerEntry{
		{PurposeCode: "ALERTS", NoticeVersion: "v1", Decision: LedgerGranted, DecidedAt: t1, CreatedAt: t2, Active: true},
		{PurposeCode: "ALERTS", NoticeVersion: "v1", Decision: LedgerWithdrawn, DecidedAt: t1IST, Active: true},
	}
	policies := []PurposePolicy{{Code: "ALERTS", RequiresConsent: true}}
	folded := FoldLedger(policies, entries, "v1")
	if folded[0].Allowed || folded[0].Decision != string(LedgerWithdrawn) {
		t.Fatalf("expected later appended WITHDRAWN at equal instant to win, got %+v", folded[0])
	}
	// Verify caller entries were not mutated
	if entries[0].NoticeVersion != "v1" || entries[1].DecidedAt.Location() != ist {
		t.Fatal("FoldLedger mutated caller entries")
	}

	// 3. Concurrent -race safety
	done := make(chan struct{}, 8)
	for range 8 {
		go func() {
			defer func() { done <- struct{}{} }()
			for range 50 {
				res := FoldLedger(policies, entries, "v1")
				if len(res) != 1 || res[0].Allowed {
					t.Errorf("unexpected concurrent fold result: %+v", res)
				}
				if IsPurposeAllowed(policies[0], entries) {
					t.Errorf("expected IsPurposeAllowed=false")
				}
			}
		}()
	}
	for range 8 {
		<-done
	}
}

func TestHMACIP(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	a := HMACIP(" 198.51.100.7 ", key)
	if len(a) != 64 || a != HMACIP("198.51.100.7", key) {
		t.Fatalf("digest not stable or not trimmed: %q", a)
	}
	if a == HMACIP("198.51.100.7", []byte("a-different-secret-key-32-bytes!")) {
		t.Fatal("different keys must give different digests")
	}
	if a == HashIP("198.51.100.7", string(key)) {
		t.Fatal("HMAC digest must differ from the salted hash")
	}
	if HMACIP("   ", key) != "" || HMACIP("198.51.100.7", nil) != "" {
		t.Fatal("blank ip or empty key must return empty string")
	}
}

func TestHMACIP_RejectsShortKeys(t *testing.T) {
	if HMACIP("198.51.100.7", []byte("k")) != "" {
		t.Fatal("a 1-byte key must be refused")
	}
	if HMACIP("198.51.100.7", make([]byte, MinHMACIPKeyBytes-1)) != "" {
		t.Fatal("a key one byte short must be refused")
	}
	key := make([]byte, MinHMACIPKeyBytes)
	for i := range key {
		key[i] = byte(i + 1)
	}
	if HMACIP("198.51.100.7", key) == "" {
		t.Fatal("a non-zero key of MinHMACIPKeyBytes must be accepted")
	}
}

func TestHMACIP_RejectsAllZeroKey(t *testing.T) {
	if HMACIP("198.51.100.7", make([]byte, MinHMACIPKeyBytes)) != "" {
		t.Fatal("an all-zero key of MinHMACIPKeyBytes must be refused")
	}
	if HMACIP("198.51.100.7", make([]byte, 2*MinHMACIPKeyBytes)) != "" {
		t.Fatal("a longer all-zero key must be refused")
	}
	key := make([]byte, MinHMACIPKeyBytes)
	key[len(key)-1] = 1
	if HMACIP("198.51.100.7", key) == "" {
		t.Fatal("a key with only its last byte set is not all zero and must be accepted")
	}
}

func TestIsPurposeAllowedUnderNotice(t *testing.T) {
	t1 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	policy := PurposePolicy{Code: "ANALYTICS", RequiresConsent: true}
	entries := []LedgerEntry{
		{PurposeCode: "ANALYTICS", NoticeVersion: "v1", Decision: LedgerGranted, DecidedAt: t1, Active: true},
	}
	if !IsPurposeAllowedUnderNotice(policy, entries, "v1") {
		t.Fatal("consent under the current notice must be allowed")
	}
	if IsPurposeAllowedUnderNotice(policy, entries, "v2") {
		t.Fatal("consent under an older notice must not be allowed")
	}
	if !IsPurposeAllowedUnderNotice(policy, entries, "  ") {
		t.Fatal("a blank current notice must behave like IsPurposeAllowed")
	}
	unversioned := []LedgerEntry{
		{PurposeCode: "ANALYTICS", NoticeVersion: "", Decision: LedgerGranted, DecidedAt: t1, Active: true},
	}
	if IsPurposeAllowedUnderNotice(policy, unversioned, "v1") {
		t.Fatal("consent recorded with an empty notice version is stale once a notice version is shown")
	}
	if !IsPurposeAllowedUnderNotice(policy, unversioned, "") {
		t.Fatal("with no current notice, consent with an empty notice version still counts")
	}
	if !IsPurposeAllowed(policy, entries) {
		t.Fatal("IsPurposeAllowed still ignores the notice version")
	}
	if !IsPurposeAllowedUnderNotice(PurposePolicy{Code: "CORE", RequiresConsent: false}, nil, "v2") {
		t.Fatal("a purpose that needs no consent stays allowed")
	}
}
