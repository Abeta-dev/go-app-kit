package audit

import "testing"

func TestCanonicalizeJSONValue_InvalidJSON(t *testing.T) {
	if _, err := canonicalizeJSONValue([]byte("{invalid")); err == nil {
		t.Fatalf("expected error on invalid JSON input")
	}
}
