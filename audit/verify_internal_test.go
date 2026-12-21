package audit

import (
	"encoding/json"
	"testing"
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
		{"9007199254740993", "9007199254740993"},
		// Extreme exponent DoS cap returns safely without OOM
		{"1e999999999", "1e999999999"},
		{"1e-999999999", "1e-999999999"},
		// Non-numeric malformed tokens fall back unchanged (both bad exponent and bad SetString)
		{"not-a-number", "not-a-number"},
		{"invalid", "invalid"},
	}
	for _, tc := range cases {
		if got := canonicalizeJSONNumber(tc.in); got != tc.want {
			t.Fatalf("canonicalizeJSONNumber(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
