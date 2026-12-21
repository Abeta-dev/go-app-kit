package audit

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestCanonicalizeJSONValue_InvalidJSON(t *testing.T) {
	if _, err := canonicalizeJSONValue([]byte("{invalid")); err == nil {
		t.Fatalf("expected error on invalid JSON input")
	}
}

func TestCanonicalizeJSONNumber_EdgeCases(t *testing.T) {
	cases := []struct {
		in   json.Number
		want json.Number
	}{
		{"1e-7", "0.0000001"},
		{"0.0000001", "0.0000001"},
		{"0.0000001000", "0.0000001"},
		{"1.0", "1"},
		{"1.000", "1"},
		{"1e0", "1"},
		{"1e6", "1000000"},
		{"-0.0", "0"},
		{"0e-7", "0"},
		{"-1.500e-2", "-0.015"},
		{"0.25", "0.25"},
		{"12.340", "12.34"},
		{"-12.340", "-12.34"},
		{"1e+2", "100"},
		{"9007199254740993", "9007199254740993"},
		{"0e999999999999999999999999", "0"},
		// Extreme exponent / padding DoS caps return safely without OOM or O(D^2) CPU stall
		{"1e999999999", "1e999999999"},
		{"1e-999999999", "1e-999999999"},
		{"1e999999999999999999999999", "1e999999999999999999999999"},
		{json.Number("0." + strings.Repeat("0", 400) + "1"), json.Number("0." + strings.Repeat("0", 400) + "1")},
		{json.Number("1" + strings.Repeat("0", 400)), json.Number("1" + strings.Repeat("0", 400))},
		// Non-numeric / non-RFC-8259 tokens fall back unchanged (including fractions like 1/3)
		{"", ""},
		{"-", "-"},
		{"1.", "1."},
		{".5", ".5"},
		{"1/3", "1/3"},
		{"1e", "1e"},
		{"1e+-2", "1e+-2"},
		{"not-a-number", "not-a-number"},
		{"invalid", "invalid"},
	}
	for _, tc := range cases {
		if got := canonicalizeJSONNumber(tc.in); got != tc.want {
			t.Fatalf("canonicalizeJSONNumber(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// Regression: 50,000 fractional digits without exponent must execute in O(N) (no big.Rat O(D^2) CPU DoS).
	hugeFrac := json.Number("0." + strings.Repeat("0", 50000) + "1")
	start := time.Now()
	if got := canonicalizeJSONNumber(hugeFrac); got != hugeFrac {
		t.Fatalf("huge fractional decimal unexpectedly mutated")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("canonicalizeJSONNumber took %v on 50k-digit decimal (possible O(D^2) DoS)", elapsed)
	}
}
