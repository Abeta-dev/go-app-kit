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
