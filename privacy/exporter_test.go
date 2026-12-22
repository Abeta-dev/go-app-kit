// SPDX-License-Identifier: MIT

package privacy

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strings"
	"sync"
	"testing"
	"time"
)

type failingWriter struct {
	err error
}

func (f failingWriter) Write([]byte) (int, error) {
	return 0, f.err
}

func fixedClock(t time.Time) func() time.Time {
	return func() time.Time { return t }
}

func TestSubjectAndEnumsValidation(t *testing.T) {
	if !FormatJSON.Valid() || !FormatZIP.Valid() || ExportFormat("xml").Valid() {
		t.Fatalf("unexpected ExportFormat.Valid() result")
	}
	if !ModeHardDelete.Valid() || !ModePseudonymize.Valid() || ErasureMode("soft").Valid() {
		t.Fatalf("unexpected ErasureMode.Valid() result")
	}
	if !StepStatusSucceeded.Valid() || !StepStatusFailed.Valid() || StepStatus("unknown").Valid() {
		t.Fatalf("unexpected StepStatus.Valid() result")
	}

	cases := []struct {
		name    string
		subject Subject
		wantErr bool
	}{
		{name: "valid minimal", subject: Subject{ID: " user-1 "}},
		{name: "valid full", subject: Subject{ID: "u1", TenantID: "t1", Kind: "user", RequestedBy: "u1", RequestID: "req-1"}},
		{name: "empty id", subject: Subject{ID: "   "}, wantErr: true},
		{name: "whitespace-only tenant_id", subject: Subject{ID: "u1", TenantID: "   "}, wantErr: true},
		{name: "line separator in id", subject: Subject{ID: "u\u20281"}, wantErr: true},
		{name: "paragraph separator in tenant", subject: Subject{ID: "u1", TenantID: "t\u20291"}, wantErr: true},
		{name: "control char in id", subject: Subject{ID: "user\n1"}, wantErr: true},
		{name: "del char in tenant", subject: Subject{ID: "u1", TenantID: "t\x7f1"}, wantErr: true},
		{name: "bidi override in kind", subject: Subject{ID: "u1", Kind: "user\u202e"}, wantErr: true},
		{name: "invalid utf8 in request_id", subject: Subject{ID: "u1", RequestID: string([]byte{0xff, 0xfe})}, wantErr: true},
		{name: "oversized requested_by", subject: Subject{ID: "u1", RequestedBy: strings.Repeat("a", 257)}, wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.subject.Validate()
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidSubject) {
					t.Fatalf("expected ErrInvalidSubject, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestDefaultForbiddenKeysDefensiveCopy(t *testing.T) {
	keys := DefaultForbiddenKeys()
	if len(keys) < 10 {
		t.Fatalf("expected at least 10 default forbidden keys, got %d", len(keys))
	}
	keys[0] = "mutated"
	fresh := DefaultForbiddenKeys()
	if fresh[0] == "mutated" {
		t.Fatalf("DefaultForbiddenKeys returned aliased backing slice")
	}
}

func TestNewExporterAndRegisterValidation(t *testing.T) {
	if _, err := NewExporter(WithMaxBytes(0)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for zero maxBytes, got %v", err)
	}
	if _, err := NewExporter(WithMaxBytes(math.MaxInt64)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for math.MaxInt64 maxBytes, got %v", err)
	}
	if _, err := NewExporter(WithClock(nil)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil clock, got %v", err)
	}
	if _, err := NewExporter(WithFormat(ExportFormat("csv"))); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for invalid format, got %v", err)
	}

	// WithRequireTenant rejects blank TenantID fail-closed.
	tenantExp, err := NewExporter(WithRequireTenant())
	if err != nil {
		t.Fatalf("NewExporter(WithRequireTenant): %v", err)
	}
	_ = tenantExp.Register(NewSectionFunc("profile", func(context.Context, Subject) (any, error) { return 1, nil }))
	if _, err := tenantExp.Export(context.Background(), Subject{ID: "u1"}, &bytes.Buffer{}); !errors.Is(err, ErrInvalidSubject) {
		t.Fatalf("expected ErrInvalidSubject for blank TenantID when WithRequireTenant is set, got %v", err)
	}
	if _, err := tenantExp.Export(context.Background(), Subject{ID: "u1", TenantID: "t1"}, &bytes.Buffer{}); err != nil {
		t.Fatalf("expected tenant-scoped export to succeed, got %v", err)
	}

	var nilExp *Exporter
	if err := nilExp.Register(NewSectionFunc("profile", func(context.Context, Subject) (any, error) { return nil, nil })); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil exporter, got %v", err)
	}
	if _, err := nilExp.Export(context.Background(), Subject{ID: "u1"}, &bytes.Buffer{}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil exporter Export, got %v", err)
	}

	exp, err := NewExporter(nil, WithForbiddenKeys("", "   ", "token_enc"))
	if err != nil {
		t.Fatalf("NewExporter failed: %v", err)
	}
	if err := exp.Register(nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil collector, got %v", err)
	}

	badNames := []string{"", strings.Repeat("a", 65), "_leading", "-leading", "../escape", "a/b", "a.b", "has space"}
	for _, name := range badNames {
		if err := exp.Register(NewSectionFunc(name, func(context.Context, Subject) (any, error) { return nil, nil })); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig for section %q, got %v", name, err)
		}
	}

	if err := exp.Register(NewSectionFunc("Profile", func(context.Context, Subject) (any, error) { return map[string]any{"ok": true}, nil })); err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	if err := exp.Register(NewSectionFunc("profile", func(context.Context, Subject) (any, error) { return nil, nil })); !errors.Is(err, ErrDuplicateSection) {
		t.Fatalf("expected ErrDuplicateSection for case-colliding name, got %v", err)
	}

	// Default clock sanity check via actual Export.
	var buf bytes.Buffer
	manifest, err := exp.Export(context.Background(), Subject{ID: "u1"}, &buf)
	if err != nil {
		t.Fatalf("Export with default clock failed: %v", err)
	}
	if manifest.ExportedAt.IsZero() {
		t.Fatalf("expected non-zero ExportedAt")
	}
}

func TestExporterJSONDeterminismAndOrder(t *testing.T) {
	now := time.Date(2026, 6, 15, 10, 30, 0, 0, time.UTC)
	exp, err := NewExporter(WithClock(fixedClock(now)), WithFormat(FormatJSON))
	if err != nil {
		t.Fatalf("NewExporter failed: %v", err)
	}

	var callOrder []string
	mustRegister := func(name string, payload any) {
		t.Helper()
		err := exp.Register(NewSectionFunc(name, func(_ context.Context, s Subject) (any, error) {
			callOrder = append(callOrder, name+":"+s.ID)
			return payload, nil
		}))
		if err != nil {
			t.Fatalf("Register(%s) failed: %v", name, err)
		}
	}

	mustRegister("zeta_account", map[string]any{"email": "user@example.com", "active": true})
	mustRegister("alpha_profile", map[string]any{"bio": "hello", "meta": map[string]any{}, "tags": []string{"go", "privacy"}})
	mustRegister("empty_section", nil)

	subj := Subject{ID: " subj-42 ", TenantID: " tenant-1 ", Kind: "user", RequestedBy: "subj-42", RequestID: "req-9"}
	var buf1, buf2 bytes.Buffer

	m1, err := exp.Export(context.Background(), subj, &buf1)
	if err != nil {
		t.Fatalf("Export #1 failed: %v", err)
	}
	m2, err := exp.Export(context.Background(), subj, &buf2)
	if err != nil {
		t.Fatalf("Export #2 failed: %v", err)
	}

	if !bytes.Equal(buf1.Bytes(), buf2.Bytes()) {
		t.Fatalf("expected byte-for-byte deterministic JSON output")
	}
	if m1.SHA256 != m2.SHA256 || m1.Bytes != int64(buf1.Len()) {
		t.Fatalf("manifest mismatch: m1=%+v m2=%+v len=%d", m1, m2, buf1.Len())
	}
	sum := sha256.Sum256(buf1.Bytes())
	if m1.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("outer SHA256 mismatch")
	}
	if m1.Format != FormatJSON || m1.Subject.ID != "subj-42" || m1.Subject.TenantID != "tenant-1" {
		t.Fatalf("unexpected manifest subject/format: %+v", m1)
	}
	if len(m1.Sections) != 3 || m1.Sections[0] != "zeta_account" || m1.Sections[1] != "alpha_profile" || m1.Sections[2] != "empty_section" {
		t.Fatalf("unexpected section order: %v", m1.Sections)
	}
	if len(callOrder) != 6 || callOrder[0] != "zeta_account:subj-42" || callOrder[1] != "alpha_profile:subj-42" {
		t.Fatalf("unexpected execution order: %v", callOrder)
	}

	raw := buf1.String()
	if strings.Index(raw, `"zeta_account"`) > strings.Index(raw, `"alpha_profile"`) {
		t.Fatalf("expected registration order preserved in serialized JSON: %s", raw)
	}
	var parsed map[string]any
	if err := json.Unmarshal(buf1.Bytes(), &parsed); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	if _, hasDigests := parsed["digests"]; !hasDigests {
		t.Fatalf("expected FormatJSON bundle to embed per-section digests")
	}
}

func TestExporterZIPDeterminismAndStructure(t *testing.T) {
	now := time.Date(2026, 6, 15, 10, 30, 0, 0, time.UTC)
	exp, err := NewExporter(WithClock(fixedClock(now)), WithFormat(FormatZIP))
	if err != nil {
		t.Fatalf("NewExporter failed: %v", err)
	}

	_ = exp.Register(NewSectionFunc("account", func(context.Context, Subject) (any, error) {
		return map[string]any{"email": "user@example.com"}, nil
	}))
	_ = exp.Register(NewSectionFunc("orders", func(context.Context, Subject) (any, error) {
		return []map[string]any{{"id": "ord-1", "total": 42}}, nil
	}))

	var buf1, buf2 bytes.Buffer
	m1, err := exp.Export(context.Background(), Subject{ID: "u-99"}, &buf1)
	if err != nil {
		t.Fatalf("ZIP Export #1 failed: %v", err)
	}
	m2, err := exp.Export(context.Background(), Subject{ID: "u-99"}, &buf2)
	if err != nil {
		t.Fatalf("ZIP Export #2 failed: %v", err)
	}
	if !bytes.Equal(buf1.Bytes(), buf2.Bytes()) {
		t.Fatalf("expected byte-for-byte deterministic ZIP output")
	}
	if m1.Format != FormatZIP || m1.SHA256 != m2.SHA256 || m1.Bytes != int64(buf1.Len()) {
		t.Fatalf("unexpected ZIP manifest: %+v", m1)
	}

	zr, err := zip.NewReader(bytes.NewReader(buf1.Bytes()), int64(buf1.Len()))
	if err != nil {
		t.Fatalf("invalid ZIP archive: %v", err)
	}
	wantFiles := []string{"manifest.json", "sections/account.json", "sections/orders.json"}
	if len(zr.File) != len(wantFiles) {
		t.Fatalf("expected %d ZIP entries, got %d", len(wantFiles), len(zr.File))
	}
	for i, f := range zr.File {
		if f.Name != wantFiles[i] {
			t.Fatalf("entry %d = %q, want %q", i, f.Name, wantFiles[i])
		}
		if !f.Modified.Equal(now) {
			t.Fatalf("entry %q modified = %v, want %v", f.Name, f.Modified, now)
		}
		if f.Mode() != 0o644 {
			t.Fatalf("entry %q mode = %v, want 0644", f.Name, f.Mode())
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %q: %v", f.Name, err)
		}
		data, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("read %q: %v", f.Name, err)
		}
		if i > 0 {
			d := m1.Digests[i-1]
			sum := sha256.Sum256(data)
			if d.SHA256 != hex.EncodeToString(sum[:]) || d.Bytes != int64(len(data)) {
				t.Fatalf("section %q digest mismatch", d.Name)
			}
		}
	}
}

func TestExporterSecretLeakAuditGuard(t *testing.T) {
	secretVal := "SUPER_SENSITIVE_VALUE_NEVER_ECHO"

	cases := []struct {
		name    string
		extra   []string
		payload any
	}{
		{name: "top-level password", payload: map[string]any{"password": secretVal}},
		{name: "camelCase passwordHash", payload: map[string]any{"passwordHash": secretVal}},
		{name: "kebab client-secret", payload: map[string]any{"Client-Secret": secretVal}},
		{name: "nested map access_token", payload: map[string]any{"oauth": map[string]any{"access_token": secretVal}}},
		{name: "nested slice of maps refreshToken", payload: map[string]any{"sessions": []any{map[string]any{"id": "1"}, map[string]any{"refreshToken": secretVal}}}},
		{name: "nested array of arrays apiKey", payload: map[string]any{"matrix": [][]map[string]any{{{"API_KEY": secretVal}}}}},
		{name: "empty parent object key", payload: map[string]any{"": map[string]any{"private_key": secretVal}}},
		{name: "after sibling empty object and array", payload: map[string]any{"a": map[string]any{}, "b": []int{1, 2}, "csrfSecret": secretVal}},
		{name: "duplicate json key via RawMessage", payload: json.RawMessage(`{"ok":1,"ok":2,"token_hash":"` + secretVal + `"}`)},
		{name: "zero-width smuggled password", payload: map[string]any{"pass\u200bword": secretVal}},
		{name: "delimited dot key auth.password", payload: map[string]any{"auth.password": secretVal}},
		{name: "delimited colon key oauth:client_secret", payload: map[string]any{"oauth:client_secret": secretVal}},
		{name: "delimited slash key vault/api_key", payload: map[string]any{"vault/api_key": secretVal}},
		{name: "expanded credential key totp_secret", payload: map[string]any{"totp_secret": secretVal}},
		{name: "expanded credential key hashed_password", payload: map[string]any{"hashed_password": secretVal}},
		{name: "expanded credential key recovery_codes", payload: map[string]any{"recovery_codes": []string{secretVal}}},
		{name: "PEM private key in benign field", payload: map[string]any{"cert": "-----BEGIN PRIVATE KEY-----\n" + secretVal + "\n-----END PRIVATE KEY-----"}},
		{name: "top-level PEM private key string", payload: "-----BEGIN RSA PRIVATE KEY-----\n" + secretVal + "\n-----END RSA PRIVATE KEY-----"},
		{name: "custom forbidden key", extra: []string{"token_enc"}, payload: map[string]any{"nested": map[string]any{"tokenEnc": secretVal}}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			exp, err := NewExporter(WithForbiddenKeys(tc.extra...))
			if err != nil {
				t.Fatalf("NewExporter: %v", err)
			}
			_ = exp.Register(NewSectionFunc("safe", func(context.Context, Subject) (any, error) {
				return map[string]any{"ok": true}, nil
			}))
			_ = exp.Register(NewSectionFunc("leaky", func(context.Context, Subject) (any, error) {
				return tc.payload, nil
			}))

			var out bytes.Buffer
			_, err = exp.Export(context.Background(), Subject{ID: "u1"}, &out)
			if !errors.Is(err, ErrSecretLeakDetected) {
				t.Fatalf("expected ErrSecretLeakDetected, got %v", err)
			}
			if out.Len() != 0 {
				t.Fatalf("expected 0 bytes written on secret leak, got %d", out.Len())
			}
			if strings.Contains(err.Error(), secretVal) {
				t.Fatalf("error message leaked secret value: %v", err)
			}
		})
	}

	// Internal auditJSONBytes edge cases: malformed JSON, nesting depth, non-string key, PEM non-begin, long/control paths.
	if err := auditJSONBytes("bad", []byte(`{"unterminated`), buildForbiddenKeySet(nil)); !errors.Is(err, ErrSecretLeakDetected) {
		t.Fatalf("expected ErrSecretLeakDetected on malformed JSON, got %v", err)
	}
	deep := strings.Repeat("[", maxAuditJSONDepth+1) + strings.Repeat("]", maxAuditJSONDepth+1)
	if err := auditJSONBytes("deep", []byte(deep), buildForbiddenKeySet(nil)); !errors.Is(err, ErrSecretLeakDetected) {
		t.Fatalf("expected ErrSecretLeakDetected on excessive nesting depth, got %v", err)
	}
	if _, err := stepAuditToken("sec", []auditFrame{{kind: containerObject, expectKey: true}}, 123, buildForbiddenKeySet(nil)); !errors.Is(err, ErrSecretLeakDetected) {
		t.Fatalf("expected ErrSecretLeakDetected for non-string key token, got %v", err)
	}
	if containsPEMPrivateKey("-----not a begin header-----") {
		t.Fatal("expected non-BEGIN dashed text not to trigger PEM detection")
	}
	if got := sanitizeAuditText("\x00\u202e", "fallback", 16); got != "fallback" {
		t.Fatalf("expected fallback sanitized text, got %q", got)
	}
	if got := sanitizeAuditText(strings.Repeat("a", 100), "fallback", 16); len(got) != 16 {
		t.Fatalf("expected capped sanitized text length 16, got %d", len(got))
	}
	longStack := make([]auditFrame, 10)
	for i := range longStack {
		longStack[i] = auditFrame{kind: containerObject, key: strings.Repeat("k", 40)}
	}
	if p := formatAuditPath(longStack); len(p) > maxAuditPathTotalBytes+maxAuditSegmentBytes {
		t.Fatalf("expected bounded audit path, got len=%d", len(p))
	}
	if err := writeZIPEntry(zip.NewWriter(&bytes.Buffer{}), "../escape.json", []byte("{}"), time.Now()); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for ZipSlip entry path, got %v", err)
	}
	if err := validateZIPEntryPath("/abs.json"); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for absolute path, got %v", err)
	}
	if err := validateZIPEntryPath("bad\nname.json"); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for control char path, got %v", err)
	}
}

func TestExporterMaxBytesEnforcement(t *testing.T) {
	now := time.Date(2026, 6, 15, 10, 30, 0, 0, time.UTC)

	// 1. Exceeds cap during section collection.
	exp1, _ := NewExporter(WithMaxBytes(16), WithClock(fixedClock(now)))
	_ = exp1.Register(NewSectionFunc("big", func(context.Context, Subject) (any, error) {
		return map[string]any{"data": strings.Repeat("x", 64)}, nil
	}))
	var out bytes.Buffer
	if _, err := exp1.Export(context.Background(), Subject{ID: "u1"}, &out); !errors.Is(err, ErrExportTooLarge) || out.Len() != 0 {
		t.Fatalf("expected ErrExportTooLarge with 0 written bytes, got err=%v len=%d", err, out.Len())
	}

	// 2. Sweep JSON envelope boundaries to cover header, comma, section, and closing braces limits.
	baseExp, _ := NewExporter(WithMaxBytes(4096), WithClock(fixedClock(now)), WithFormat(FormatJSON))
	_ = baseExp.Register(NewSectionFunc("s1", func(context.Context, Subject) (any, error) { return map[string]any{"k": 1}, nil }))
	_ = baseExp.Register(NewSectionFunc("s2", func(context.Context, Subject) (any, error) { return map[string]any{"k": 2}, nil }))
	var fullJSON bytes.Buffer
	fullManifest, err := baseExp.Export(context.Background(), Subject{ID: "u1"}, &fullJSON)
	if err != nil {
		t.Fatalf("baseline JSON export failed: %v", err)
	}
	for limit := int64(20); limit < fullManifest.Bytes; limit++ {
		limitedExp, _ := NewExporter(WithMaxBytes(limit), WithClock(fixedClock(now)), WithFormat(FormatJSON))
		_ = limitedExp.Register(NewSectionFunc("s1", func(context.Context, Subject) (any, error) { return map[string]any{"k": 1}, nil }))
		_ = limitedExp.Register(NewSectionFunc("s2", func(context.Context, Subject) (any, error) { return map[string]any{"k": 2}, nil }))
		var buf bytes.Buffer
		if _, err := limitedExp.Export(context.Background(), Subject{ID: "u1"}, &buf); !errors.Is(err, ErrExportTooLarge) || buf.Len() != 0 {
			t.Fatalf("limit=%d expected ErrExportTooLarge with 0 bytes, got err=%v len=%d", limit, err, buf.Len())
		}
	}

	// 3. Sweep ZIP archive boundaries (manifest header, manifest write, section entry, central directory close).
	baseZIP, _ := NewExporter(WithMaxBytes(8192), WithClock(fixedClock(now)), WithFormat(FormatZIP))
	_ = baseZIP.Register(NewSectionFunc("s1", func(context.Context, Subject) (any, error) { return map[string]any{"k": 1}, nil }))
	_ = baseZIP.Register(NewSectionFunc("s2", func(context.Context, Subject) (any, error) { return map[string]any{"k": 2}, nil }))
	var fullZIP bytes.Buffer
	zipManifest, err := baseZIP.Export(context.Background(), Subject{ID: "u1"}, &fullZIP)
	if err != nil {
		t.Fatalf("baseline ZIP export failed: %v", err)
	}
	for limit := int64(25); limit < zipManifest.Bytes; limit += 17 {
		limitedZIP, _ := NewExporter(WithMaxBytes(limit), WithClock(fixedClock(now)), WithFormat(FormatZIP))
		_ = limitedZIP.Register(NewSectionFunc("s1", func(context.Context, Subject) (any, error) { return map[string]any{"k": 1}, nil }))
		_ = limitedZIP.Register(NewSectionFunc("s2", func(context.Context, Subject) (any, error) { return map[string]any{"k": 2}, nil }))
		var buf bytes.Buffer
		if _, err := limitedZIP.Export(context.Background(), Subject{ID: "u1"}, &buf); !errors.Is(err, ErrExportTooLarge) || buf.Len() != 0 {
			t.Fatalf("zip limit=%d expected ErrExportTooLarge with 0 bytes, got err=%v len=%d", limit, err, buf.Len())
		}
	}
	// Ensure writeZIPEntry propagates both Write (past flate 64 KiB block) and CreateHeader errors.
	incompressible := make([]byte, 128*1024)
	state := uint64(0x9e3779b97f4a7c15)
	for i := range incompressible {
		state ^= state << 13
		state ^= state >> 7
		state ^= state << 17
		incompressible[i] = byte(state)
	}
	zw := zip.NewWriter(&limitedBuffer{max: 1024})
	if err := writeZIPEntry(zw, "sections/huge.json", incompressible, now); !errors.Is(err, ErrExportTooLarge) {
		t.Fatalf("expected ErrExportTooLarge during writeZIPEntry Write, got %v", err)
	}
	if err := writeZIPEntry(zw, "sections/next.json", []byte(`{}`), now); !errors.Is(err, ErrExportTooLarge) {
		t.Fatalf("expected ErrExportTooLarge during writeZIPEntry CreateHeader, got %v", err)
	}
	// Exercise encodeZIPBundle entry-write error end-to-end when ZIP headers exceed bufio + maxBytes.
	manyZIPExp, _ := NewExporter(WithMaxBytes(5000), WithClock(fixedClock(now)), WithFormat(FormatZIP))
	for i := range 120 {
		secName := "sec_" + string([]byte{'a' + byte(i/26), 'a' + byte(i%26)})
		_ = manyZIPExp.Register(NewSectionFunc(secName, func(context.Context, Subject) (any, error) { return 1, nil }))
	}
	var bigZIPOut bytes.Buffer
	if _, err := manyZIPExp.Export(context.Background(), Subject{ID: "u1"}, &bigZIPOut); !errors.Is(err, ErrExportTooLarge) || bigZIPOut.Len() != 0 {
		t.Fatalf("expected ErrExportTooLarge on multi-entry ZIP flush, got err=%v len=%d", err, bigZIPOut.Len())
	}
}

func TestExporterErrorPaths(t *testing.T) {
	exp, _ := NewExporter()
	if _, err := exp.Export(nil, Subject{ID: "u1"}, &bytes.Buffer{}); !errors.Is(err, ErrInvalidConfig) { //nolint:staticcheck // deliberate nil ctx check
		t.Fatalf("expected ErrInvalidConfig for nil ctx, got %v", err)
	}
	if _, err := exp.Export(context.Background(), Subject{ID: "u1"}, nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil writer, got %v", err)
	}
	if _, err := exp.Export(context.Background(), Subject{}, &bytes.Buffer{}); !errors.Is(err, ErrInvalidSubject) {
		t.Fatalf("expected ErrInvalidSubject, got %v", err)
	}
	if _, err := exp.Export(context.Background(), Subject{ID: "u1"}, &bytes.Buffer{}); !errors.Is(err, ErrEmptyPipeline) {
		t.Fatalf("expected ErrEmptyPipeline, got %v", err)
	}

	// Nil SectionFunc.Fn
	nilFnExp, _ := NewExporter()
	_ = nilFnExp.Register(SectionFunc{SectionName: "broken"})
	if _, err := nilFnExp.Export(context.Background(), Subject{ID: "u1"}, &bytes.Buffer{}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil SectionFunc.Fn, got %v", err)
	}

	// Canceled context
	cancelExp, _ := NewExporter()
	_ = cancelExp.Register(NewSectionFunc("ok", func(context.Context, Subject) (any, error) { return 1, nil }))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := cancelExp.Export(ctx, Subject{ID: "u1"}, &bytes.Buffer{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Collector error
	boom := errors.New("db down")
	errExp, _ := NewExporter()
	_ = errExp.Register(NewSectionFunc("failing", func(context.Context, Subject) (any, error) { return nil, boom }))
	if _, err := errExp.Export(context.Background(), Subject{ID: "u1"}, &bytes.Buffer{}); !errors.Is(err, boom) {
		t.Fatalf("expected wrapped boom error, got %v", err)
	}

	// Unmarshalable payload
	badMarshalExp, _ := NewExporter()
	_ = badMarshalExp.Register(NewSectionFunc("chan", func(context.Context, Subject) (any, error) { return make(chan int), nil }))
	if _, err := badMarshalExp.Export(context.Background(), Subject{ID: "u1"}, &bytes.Buffer{}); err == nil {
		t.Fatalf("expected marshal error")
	}

	// Invalid RFC 3339 clock year for JSON and ZIP
	badTime := time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, format := range []ExportFormat{FormatJSON, FormatZIP} {
		badClkExp, _ := NewExporter(WithClock(fixedClock(badTime)), WithFormat(format))
		_ = badClkExp.Register(NewSectionFunc("ok", func(context.Context, Subject) (any, error) { return 1, nil }))
		if _, err := badClkExp.Export(context.Background(), Subject{ID: "u1"}, &bytes.Buffer{}); err == nil {
			t.Fatalf("expected marshal error for year 10000 in format %s", format)
		}
	}

	// Writer error
	writeErr := errors.New("disk full")
	okExp, _ := NewExporter()
	_ = okExp.Register(NewSectionFunc("ok", func(context.Context, Subject) (any, error) { return map[string]any{"v": 1}, nil }))
	if _, err := okExp.Export(context.Background(), Subject{ID: "u1"}, failingWriter{err: writeErr}); !errors.Is(err, writeErr) {
		t.Fatalf("expected writeErr, got %v", err)
	}
}

func TestExporterConcurrentRaceSafety(t *testing.T) {
	exp, err := NewExporter(WithFormat(FormatZIP))
	if err != nil {
		t.Fatalf("NewExporter: %v", err)
	}
	_ = exp.Register(NewSectionFunc("base", func(_ context.Context, s Subject) (any, error) {
		return map[string]any{"id": s.ID}, nil
	}))

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			var buf bytes.Buffer
			if _, err := exp.Export(context.Background(), Subject{ID: "user-concurrent"}, &buf); err != nil {
				t.Errorf("worker %d export failed: %v", idx, err)
			}
		}(i)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = exp.Register(NewSectionFunc("extra", func(context.Context, Subject) (any, error) {
			return map[string]any{"extra": true}, nil
		}))
	}()
	wg.Wait()
}
