// SPDX-License-Identifier: MIT

package privacy

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func TestRedactSecretStringValues(t *testing.T) {
	// Build synthetic tokens dynamically so repository secret scanners never flag test fixtures.
	googleKey := "AIza" + strings.Repeat("A", 34) + "-"
	awsKey := "AKIA" + strings.Repeat("9", 16)
	ghToken := "ghp_" + strings.Repeat("a", 36)
	glToken := "glpat-" + strings.Repeat("b", 22) + "-"
	slackTok := "xoxb-1234567890-1234567890-" + strings.Repeat("c", 24)
	slackUserTok := "xoxp-1234567890-1234567890-1234567890-" + strings.Repeat("c", 24)
	slackHook := "https://hooks.slack.com/services/T12345678/B12345678/" + strings.Repeat("d", 24)
	stripeKey := "sk_live_" + strings.Repeat("e", 24)
	whsecKey := "whsec_" + strings.Repeat("w", 28)
	rzpKey := "rzp_live_" + strings.Repeat("f", 14)
	openaiKey := "sk-proj-" + strings.Repeat("g", 42)
	anthKey := "sk-ant-api03-" + strings.Repeat("h", 42)
	sgKey := "SG." + strings.Repeat("i", 22) + "." + strings.Repeat("j", 43)
	brevoKey := "xkeysib-" + strings.Repeat("a", 64) + "-" + strings.Repeat("k", 16)
	resendKey := "re_" + strings.Repeat("m", 24)
	jwtTok := "eyJ" + strings.Repeat("a", 12) + ".eyJ" + strings.Repeat("b", 12) + "." + strings.Repeat("c", 12)
	bearerTok := "Bearer " + strings.Repeat("z", 24) + "=="
	pemFull := "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END " + "RSA PRIVATE KEY-----"
	pemTrunc := "-----BEGIN " + "PRIVATE KEY-----truncated-body"
	pemTruncMultiline := "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecretline1\nABCD1234+/==\nhello world"
	pemTruncCRLF := "-----BEGIN " + "EC PRIVATE KEY----- \r\nMHcCAQEEIsecretline2\r\nnext sentence"
	pemTruncEncrypted := "-----BEGIN " + "RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF\n\nMIIEowIBAAKCAQEAencbody\nhello world"
	pemTruncInline := "-----BEGIN " + "PRIVATE KEY----- MIIEowIBAAKCAQEAinline== end"
	pemTruncEscaped := "-----BEGIN " + "PRIVATE KEY-----\\nMIIEowIBAAKCAQEAenvkey\\nABCD==\\nhello world"
	pemMalformedMultiline := "-----BEGIN RSA\nPRIVATE KEY-----"
	pemCert := "-----BEGIN " + "CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEF\n-----END " + "CERTIFICATE-----"
	pemCertInline := "-----BEGIN " + "CERTIFICATE----- MIIBIjANBgkqhkiG9w0BAQEF -----END " + "CERTIFICATE-----"

	cases := []struct {
		name     string
		input    string
		want     string
		mustHide string
	}{
		{name: "short string fast path", input: "hello", want: "hello"},
		{name: "normal prose untouched", input: "Meeting at 10am near MG Road, Bengaluru with order #12345", want: "Meeting at 10am near MG Road, Bengaluru with order #12345"},
		{name: "public certificate untouched", input: pemCert, want: pemCert},
		{name: "google maps key in query string", input: "https://maps.googleapis.com/maps/api/js?key=" + googleKey + "&v=3", want: "https://maps.googleapis.com/maps/api/js?key=[REDACTED]&v=3", mustHide: googleKey},
		{name: "aws access key", input: "creds=" + awsKey, want: "creds=[REDACTED]", mustHide: awsKey},
		{name: "github pat", input: "token " + ghToken + " end", want: "token [REDACTED] end", mustHide: ghToken},
		{name: "gitlab pat", input: "gl=" + glToken + "&x=1", want: "gl=[REDACTED]&x=1", mustHide: glToken},
		{name: "slack token", input: slackTok, want: "[REDACTED]", mustHide: slackTok},
		{name: "slack 3-segment user token", input: "tok=" + slackUserTok, want: "tok=[REDACTED]", mustHide: slackUserTok},
		{name: "slack webhook", input: "hook " + slackHook, want: "hook [REDACTED]", mustHide: slackHook},
		{name: "stripe live key", input: stripeKey, want: "[REDACTED]", mustHide: stripeKey},
		{name: "webhook signing secret", input: "secret=" + whsecKey, want: "secret=[REDACTED]", mustHide: whsecKey},
		{name: "razorpay live key", input: rzpKey, want: "[REDACTED]", mustHide: rzpKey},
		{name: "openai key", input: openaiKey, want: "[REDACTED]", mustHide: openaiKey},
		{name: "anthropic key", input: anthKey, want: "[REDACTED]", mustHide: anthKey},
		{name: "sendgrid key", input: sgKey, want: "[REDACTED]", mustHide: sgKey},
		{name: "brevo key", input: brevoKey, want: "[REDACTED]", mustHide: brevoKey},
		{name: "resend key", input: resendKey, want: "[REDACTED]", mustHide: resendKey},
		{name: "compact jwt", input: "jwt=" + jwtTok, want: "jwt=[REDACTED]", mustHide: jwtTok},
		{name: "bearer header", input: "Authorization: " + bearerTok, want: "Authorization: [REDACTED]", mustHide: strings.Repeat("z", 24)},
		{name: "full PEM private key block", input: "note: " + pemFull + " done", want: "note: [REDACTED] done", mustHide: "MIIEowIBAAKCAQEAtest"},
		{name: "truncated PEM header with non-base64 text", input: "pasted " + pemTrunc, want: "pasted [REDACTED]truncated-body", mustHide: "PRIVATE KEY"},
		{name: "truncated multiline PEM scrubs base64 body", input: "key:\n" + pemTruncMultiline, want: "key:\n[REDACTED]\nhello world", mustHide: "MIIEowIBAAKCAQEAsecretline1"},
		{name: "truncated CRLF PEM scrubs base64 body", input: "key:\r\n" + pemTruncCRLF, want: "key:\r\n[REDACTED]\r\nnext sentence", mustHide: "MHcCAQEEIsecretline2"},
		{name: "truncated encrypted PEM scrubs RFC1421 headers and body", input: "key:\n" + pemTruncEncrypted, want: "key:\n[REDACTED]\nhello world", mustHide: "0123456789ABCDEF"},
		{name: "truncated inline PEM scrubs base64 token", input: "pasted " + pemTruncInline, want: "pasted [REDACTED] end", mustHide: "MIIEowIBAAKCAQEAinline"},
		{name: "truncated env literal-newline PEM scrubs base64 body", input: "env=" + pemTruncEscaped, want: "env=[REDACTED]\\nhello world", mustHide: "MIIEowIBAAKCAQEAenvkey"},
		{name: "cert followed by truncated PEM preserves cert", input: pemCert + "\n" + pemTruncMultiline, want: pemCert + "\n[REDACTED]\nhello world", mustHide: "MIIEowIBAAKCAQEAsecretline1"},
		{name: "inline cert followed by full PEM preserves cert", input: pemCertInline + " " + pemFull, want: pemCertInline + " [REDACTED]", mustHide: "MIIEowIBAAKCAQEAtest"},
		{name: "malformed multiline PEM header fallback", input: "weird " + pemMalformedMultiline + " tail", want: "weird [REDACTED] tail", mustHide: "PRIVATE KEY"},
		{name: "truncated PEM at EOF with short non-base64 line", input: "-----BEGIN " + "PRIVATE KEY-----\nMIIEowIBAA\nok", want: "[REDACTED]\nok", mustHide: "MIIEowIBAA"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RedactSecretStringValues(tc.input)
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			if tc.mustHide != "" && strings.Contains(got, tc.mustHide) {
				t.Fatalf("output still contains secret substring %q: %q", tc.mustHide, got)
			}
			if containsPEMPrivateKey(got) {
				t.Fatalf("containsPEMPrivateKey still true after redaction: %q", got)
			}
		})
	}
}

func TestExporterWithValueRedactor(t *testing.T) {
	if _, err := NewExporter(WithValueRedactor(nil)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil value redactor, got %v", err)
	}

	googleKey := "AIza" + strings.Repeat("Z", 35)
	pemBlock := "-----BEGIN " + "PRIVATE KEY-----\nSECRET_PEM_BODY\n-----END " + "PRIVATE KEY-----"
	pemTruncated := "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtruncatedsecret\nABCD1234=="
	now := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)

	// 1. User-authored notes with embedded Google Maps API key, full & truncated PEM blocks redact cleanly,
	// preserving all JSON scalar types (int64 > 2^53, bools, null, empty objects/arrays, nested arrays).
	callCount := 0
	exp, err := NewExporter(
		WithClock(fixedClock(now)),
		WithValueRedactor(func(s string) string {
			callCount++
			return RedactSecretStringValues(s)
		}),
	)
	if err != nil {
		t.Fatalf("NewExporter: %v", err)
	}
	_ = exp.Register(NewSectionFunc("messages", func(context.Context, Subject) (any, error) {
		return map[string]any{
			"notes":      []any{"See map key=" + googleKey, pemBlock, pemTruncated, map[string]any{"inner": "clean"}, []string{"a", "b"}},
			"big_id":     int64(9007199254740993),
			"flag_true":  true,
			"flag_false": false,
			"empty_val":  nil,
			"empty_obj":  map[string]any{},
			"empty_arr":  []any{},
		}, nil
	}))
	_ = exp.Register(NewSectionFunc("clean_section", func(context.Context, Subject) (any, error) {
		// Copy-on-write fast path: no string values modified.
		return map[string]any{"name": "Alice", "city": "Bengaluru"}, nil
	}))
	_ = exp.Register(NewSectionFunc("top_string", func(context.Context, Subject) (any, error) {
		return "pasted " + googleKey, nil
	}))

	var out bytes.Buffer
	manifest, err := exp.Export(context.Background(), Subject{ID: "u-1"}, &out)
	if err != nil {
		t.Fatalf("Export with value redactor failed: %v", err)
	}
	if manifest.Truncated {
		t.Fatalf("expected Truncated=false")
	}
	raw := out.String()
	if strings.Contains(raw, googleKey) || strings.Contains(raw, "SECRET_PEM_BODY") || strings.Contains(raw, "MIIEowIBAAKCAQEAtruncatedsecret") {
		t.Fatalf("redacted secret leaked into export: %s", raw)
	}
	if !strings.Contains(raw, "9007199254740993") {
		t.Fatalf("int64 precision lost during JSON rewrite: %s", raw)
	}
	if !strings.Contains(raw, `"flag_true":true`) || !strings.Contains(raw, `"flag_false":false`) || !strings.Contains(raw, `"empty_val":null`) {
		t.Fatalf("scalar values altered during rewrite: %s", raw)
	}
	if !strings.Contains(raw, `"top_string":"pasted [REDACTED]"`) {
		t.Fatalf("top-level string value not redacted: %s", raw)
	}
	// Verify fn was called exactly once per string value (never on object keys).
	// messages: 6 string values ("See map...", pemBlock, pemTruncated, "clean", "a", "b")
	// clean_section: 2 string values ("Alice", "Bengaluru")
	// top_string: 1 string value ("pasted ...")
	if callCount != 9 {
		t.Fatalf("expected value redactor invoked exactly 9 times (values only, once each), got %d", callCount)
	}

	// 2. Forbidden server-side secret KEYS MUST STILL fail closed even when WithValueRedactor is set
	// (including custom forbidden keys like tokenEnc / refreshTokenEnc and built-in passwordHash).
	forbiddenCases := []struct {
		name    string
		extra   []string
		payload map[string]any
	}{
		{name: "passwordHash key", payload: map[string]any{"passwordHash": "safe-value"}},
		{name: "tokenEnc key", extra: []string{"token_enc"}, payload: map[string]any{"oauth": map[string]any{"tokenEnc": "safe-value"}}},
		{name: "refreshTokenEnc key", extra: []string{"refresh_token_enc"}, payload: map[string]any{"refreshTokenEnc": "safe-value"}},
	}
	for _, tc := range forbiddenCases {
		t.Run(tc.name, func(t *testing.T) {
			keyExp, err := NewExporter(
				WithForbiddenKeys(tc.extra...),
				WithValueRedactor(func(string) string { return "harmless" }),
			)
			if err != nil {
				t.Fatalf("NewExporter: %v", err)
			}
			_ = keyExp.Register(NewSectionFunc("auth", func(context.Context, Subject) (any, error) {
				return tc.payload, nil
			}))
			var buf bytes.Buffer
			_, err = keyExp.Export(context.Background(), Subject{ID: "u-1"}, &buf)
			if !errors.Is(err, ErrSecretLeakDetected) {
				t.Fatalf("expected ErrSecretLeakDetected for forbidden key %s, got %v", tc.name, err)
			}
			if buf.Len() != 0 {
				t.Fatalf("expected 0 bytes written on secret key leak, got %d", buf.Len())
			}
		})
	}

	// 3. Expanding redactor still enforces MaxBytes fail-closed.
	expandExp, err := NewExporter(
		WithMaxBytes(120),
		WithValueRedactor(func(string) string { return strings.Repeat("X", 200) }),
	)
	if err != nil {
		t.Fatalf("NewExporter: %v", err)
	}
	_ = expandExp.Register(NewSectionFunc("bio", func(context.Context, Subject) (any, error) {
		return map[string]any{"a": "x", "b": "y"}, nil
	}))
	if _, err := expandExp.Export(context.Background(), Subject{ID: "u-1"}, &bytes.Buffer{}); !errors.Is(err, ErrExportTooLarge) {
		t.Fatalf("expected ErrExportTooLarge when redaction expands past MaxBytes, got %v", err)
	}

	// 4. Internal edge cases for redactJSONStringValues: malformed JSON, excessive depth, tight buffer overflow mid-object.
	if _, err := redactJSONStringValues("bad", []byte(`{"unterminated`), RedactSecretStringValues, 1024, 1024); !errors.Is(err, ErrSecretLeakDetected) {
		t.Fatalf("expected ErrSecretLeakDetected on malformed JSON, got %v", err)
	}
	deep := strings.Repeat("[", maxAuditJSONDepth+1) + strings.Repeat("]", maxAuditJSONDepth+1)
	if _, err := redactJSONStringValues("deep", []byte(deep), RedactSecretStringValues, 1024, 1024); !errors.Is(err, ErrSecretLeakDetected) {
		t.Fatalf("expected ErrSecretLeakDetected on deep JSON, got %v", err)
	}
	// Trigger stickyWriter overflow right on prefix write before subsequent writes in the same token step.
	if _, err := redactJSONStringValues("tight", []byte(`{"k":"v"}`), func(string) string { return "longer-value" }, 4, 4); !errors.Is(err, ErrExportTooLarge) {
		t.Fatalf("expected ErrExportTooLarge on tight rewrite buffer, got %v", err)
	}
}

func TestExporterWithBudgetTruncation(t *testing.T) {
	if _, err := NewExporter(WithBudgetTruncation(nil)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil budget truncator, got %v", err)
	}

	now := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)

	// 1. Fits within budget -> truncator is NOT invoked and Truncated == false.
	called := 0
	fitExp, err := NewExporter(
		WithClock(fixedClock(now)),
		WithMaxBytes(4096),
		WithBudgetTruncation(func(_ context.Context, _ Subject, s map[string]any, _ int64) (map[string]any, bool, error) {
			called++
			return s, true, nil
		}),
	)
	if err != nil {
		t.Fatalf("NewExporter: %v", err)
	}
	_ = fitExp.Register(NewSectionFunc("profile", func(context.Context, Subject) (any, error) {
		return map[string]any{"name": "Alice"}, nil
	}))
	var fitBuf bytes.Buffer
	fitManifest, err := fitExp.Export(context.Background(), Subject{ID: "u-1"}, &fitBuf)
	if err != nil {
		t.Fatalf("fit Export failed: %v", err)
	}
	if called != 0 || fitManifest.Truncated || strings.Contains(fitBuf.String(), `"truncated"`) {
		t.Fatalf("unexpected truncation on fitting export: called=%d manifest=%+v json=%s", called, fitManifest, fitBuf.String())
	}

	// 2. Multi-pass deterministic slice shedding + ValueRedactor composition in BOTH JSON and ZIP formats.
	googleKey := "AIza" + strings.Repeat("Q", 35)
	for _, format := range []ExportFormat{FormatJSON, FormatZIP} {
		t.Run("format_"+string(format), func(t *testing.T) {
			attempts := 0
			exp, err := NewExporter(
				WithClock(fixedClock(now)),
				WithFormat(format),
				WithMaxBytes(1024),
				WithValueRedactor(RedactSecretStringValues),
				WithBudgetTruncation(func(_ context.Context, _ Subject, sections map[string]any, _ int64) (map[string]any, bool, error) {
					attempts++
					items, ok := sections["messages"].([]string)
					if !ok || len(items) == 0 {
						return sections, false, nil
					}
					sections["messages"] = items[:len(items)/2]
					// Unregistered keys injected by truncator must be ignored.
					sections["../evil"] = "ignored"
					return sections, true, nil
				}),
			)
			if err != nil {
				t.Fatalf("NewExporter: %v", err)
			}
			_ = exp.Register(NewSectionFunc("profile", func(context.Context, Subject) (any, error) {
				return map[string]any{"name": "Alice", "note": "key=" + googleKey}, nil
			}))
			_ = exp.Register(NewSectionFunc("messages", func(context.Context, Subject) (any, error) {
				msgs := make([]string, 32)
				for i := range msgs {
					msgs[i] = strings.Repeat("msg-", 12) + googleKey
				}
				return msgs, nil
			}))

			var buf bytes.Buffer
			m, err := exp.Export(context.Background(), Subject{ID: "u-1"}, &buf)
			if err != nil {
				t.Fatalf("truncated Export (%s) failed: %v", format, err)
			}
			if !m.Truncated || attempts == 0 || m.Bytes > 1024 {
				t.Fatalf("unexpected truncated manifest (%s): attempts=%d manifest=%+v", format, attempts, m)
			}
			if strings.Contains(buf.String(), googleKey) {
				t.Fatalf("secret leaked after truncation in %s export", format)
			}
			if format == FormatJSON {
				var parsed map[string]any
				if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
					t.Fatalf("invalid truncated JSON: %v", err)
				}
				if parsed["truncated"] != true {
					t.Fatalf("expected truncated:true in JSON bundle, got %+v", parsed["truncated"])
				}
				sectionsMap := parsed["sections"].(map[string]any)
				if _, leaked := sectionsMap["../evil"]; leaked {
					t.Fatal("unregistered section injected by truncator")
				}
			} else {
				zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
				if err != nil {
					t.Fatalf("invalid truncated ZIP: %v", err)
				}
				rc, err := zr.File[0].Open()
				if err != nil {
					t.Fatalf("open manifest.json: %v", err)
				}
				rawManifest, _ := io.ReadAll(rc)
				_ = rc.Close()
				if !strings.Contains(string(rawManifest), `"truncated":true`) {
					t.Fatalf("ZIP manifest.json missing truncated:true: %s", rawManifest)
				}
			}
		})
	}
}

func TestExporterWithBudgetTruncationFailures(t *testing.T) {
	bigPayload := func(context.Context, Subject) (any, error) {
		return strings.Repeat("x", 512), nil
	}

	// 1. Collector error propagates cleanly.
	collectBoom := errors.New("db down")
	exp1, _ := NewExporter(WithMaxBytes(128), WithBudgetTruncation(func(_ context.Context, _ Subject, s map[string]any, _ int64) (map[string]any, bool, error) {
		return s, false, nil
	}))
	_ = exp1.Register(NewSectionFunc("s1", func(context.Context, Subject) (any, error) { return nil, collectBoom }))
	if _, err := exp1.Export(context.Background(), Subject{ID: "u-1"}, &bytes.Buffer{}); !errors.Is(err, collectBoom) {
		t.Fatalf("expected collectBoom, got %v", err)
	}

	// 2. Canceled context during collection fails with context.Canceled.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := exp1.Export(cctx, Subject{ID: "u-1"}, &bytes.Buffer{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled during collect, got %v", err)
	}

	// 3. Canceled context right before buildBundleFromPayloads fails with context.Canceled.
	ctx3, cancel3 := context.WithCancel(context.Background())
	exp3, _ := NewExporter(WithMaxBytes(512), WithBudgetTruncation(func(_ context.Context, _ Subject, s map[string]any, _ int64) (map[string]any, bool, error) {
		return s, false, nil
	}))
	_ = exp3.Register(NewSectionFunc("s1", func(context.Context, Subject) (any, error) {
		cancel3()
		return "ok", nil
	}))
	if _, err := exp3.Export(ctx3, Subject{ID: "u-1"}, &bytes.Buffer{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled in buildBundleFromPayloads, got %v", err)
	}

	// 4. Truncator returns error.
	truncBoom := errors.New("truncator failed")
	exp4, _ := NewExporter(WithMaxBytes(128), WithBudgetTruncation(func(_ context.Context, _ Subject, _ map[string]any, _ int64) (map[string]any, bool, error) {
		return nil, false, truncBoom
	}))
	_ = exp4.Register(NewSectionFunc("big", bigPayload))
	if _, err := exp4.Export(context.Background(), Subject{ID: "u-1"}, &bytes.Buffer{}); !errors.Is(err, truncBoom) {
		t.Fatalf("expected truncBoom, got %v", err)
	}

	// 5. Truncator declines (changed=false) -> ErrExportTooLarge.
	exp5, _ := NewExporter(WithMaxBytes(128), WithBudgetTruncation(func(_ context.Context, _ Subject, s map[string]any, _ int64) (map[string]any, bool, error) {
		return s, false, nil
	}))
	_ = exp5.Register(NewSectionFunc("big", bigPayload))
	if _, err := exp5.Export(context.Background(), Subject{ID: "u-1"}, &bytes.Buffer{}); !errors.Is(err, ErrExportTooLarge) {
		t.Fatalf("expected ErrExportTooLarge on unchanged, got %v", err)
	}

	// 6. Truncator keeps returning oversized payloads across all maxBudgetTruncationAttempts -> ErrExportTooLarge.
	loops := 0
	exp6, _ := NewExporter(WithMaxBytes(128), WithBudgetTruncation(func(_ context.Context, _ Subject, s map[string]any, _ int64) (map[string]any, bool, error) {
		loops++
		return s, true, nil
	}))
	_ = exp6.Register(NewSectionFunc("big", bigPayload))
	if _, err := exp6.Export(context.Background(), Subject{ID: "u-1"}, &bytes.Buffer{}); !errors.Is(err, ErrExportTooLarge) {
		t.Fatalf("expected ErrExportTooLarge after max attempts, got %v", err)
	}
	if loops != maxBudgetTruncationAttempts {
		t.Fatalf("expected %d attempts, got %d", maxBudgetTruncationAttempts, loops)
	}

	// 7. Canceled context between truncation attempts.
	ctx7, cancel7 := context.WithCancel(context.Background())
	exp7, _ := NewExporter(WithMaxBytes(128), WithBudgetTruncation(func(_ context.Context, _ Subject, s map[string]any, _ int64) (map[string]any, bool, error) {
		cancel7()
		return s, true, nil
	}))
	_ = exp7.Register(NewSectionFunc("big", bigPayload))
	if _, err := exp7.Export(ctx7, Subject{ID: "u-1"}, &bytes.Buffer{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled between attempts, got %v", err)
	}

	// 8. Truncator introduces or reveals a forbidden secret key -> ErrSecretLeakDetected (never retried or written).
	exp8, _ := NewExporter(WithMaxBytes(512), WithBudgetTruncation(func(_ context.Context, _ Subject, _ map[string]any, _ int64) (map[string]any, bool, error) {
		return map[string]any{"big": map[string]any{"passwordHash": "leaked"}}, true, nil
	}))
	_ = exp8.Register(NewSectionFunc("big", func(context.Context, Subject) (any, error) {
		return strings.Repeat("x", 1024), nil
	}))
	var out8 bytes.Buffer
	if _, err := exp8.Export(context.Background(), Subject{ID: "u-1"}, &out8); !errors.Is(err, ErrSecretLeakDetected) {
		t.Fatalf("expected ErrSecretLeakDetected after truncation, got %v", err)
	}
	if out8.Len() != 0 {
		t.Fatalf("expected 0 bytes written on post-truncation secret leak, got %d", out8.Len())
	}

	// 9. Context canceled right before truncation loop starts (after initial buildBundleFromPayloads hits ErrExportTooLarge).
	ctx9, cancel9 := context.WithCancel(context.Background())
	exp9, _ := NewExporter(
		WithMaxBytes(128),
		WithValueRedactor(func(s string) string {
			cancel9()
			return strings.Repeat("y", 256)
		}),
		WithBudgetTruncation(func(_ context.Context, _ Subject, s map[string]any, _ int64) (map[string]any, bool, error) {
			return s, true, nil
		}),
	)
	_ = exp9.Register(NewSectionFunc("s", func(context.Context, Subject) (any, error) { return "short", nil }))
	if _, err := exp9.Export(ctx9, Subject{ID: "u-1"}, &bytes.Buffer{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled before truncation loop, got %v", err)
	}

	// 10. Raw section JSON fits under MaxBytes, but final bundle envelope exceeds MaxBytes ->
	// triggers encodeBundle ErrExportTooLarge fallback and succeeds after truncation.
	now := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	exp10, _ := NewExporter(
		WithClock(fixedClock(now)),
		WithMaxBytes(260),
		WithBudgetTruncation(func(_ context.Context, _ Subject, s map[string]any, _ int64) (map[string]any, bool, error) {
			s["notes"] = []string{"a"}
			return s, true, nil
		}),
	)
	_ = exp10.Register(NewSectionFunc("notes", func(context.Context, Subject) (any, error) {
		// Raw JSON is ~100 bytes (< 260), but JSON envelope + digests + section exceeds 260 bytes.
		return []string{strings.Repeat("n", 90)}, nil
	}))
	var out10 bytes.Buffer
	m10, err := exp10.Export(context.Background(), Subject{ID: "u-1"}, &out10)
	if err != nil {
		t.Fatalf("expected envelope-overflow truncation to succeed, got %v", err)
	}
	if !m10.Truncated || m10.Bytes > 260 {
		t.Fatalf("unexpected envelope-overflow manifest: %+v", m10)
	}
}
