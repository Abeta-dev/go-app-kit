// SPDX-License-Identifier: MIT

package privacy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// RedactedPlaceholder is the replacement marker substituted by RedactSecretStringValues.
const RedactedPlaceholder = "[REDACTED]"

const minSecretValueLen = 16

var (
	// PEM private-key blocks (full block first, then any standalone/truncated header).
	rePEMPrivateKeyBlock  = regexp.MustCompile(`(?is)-{5}BEGIN [^\r\n]*?PRIVATE KEY-{5}[\s\S]*?-{5}END [^\r\n]*?PRIVATE KEY-{5}`)
	rePEMPrivateKeyHeader = regexp.MustCompile(`(?is)-{5}BEGIN [\s\S]*?PRIVATE KEY-{5}`)

	// High-confidence cloud, VCS, messaging, payment, SaaS, JWT, and Bearer token patterns.
	// Trailing \b is omitted on patterns whose alphabet includes '-' so hyphen-terminated
	// tokens inside URL query strings or punctuation boundaries still redact cleanly.
	// RE2 guarantees O(N) linear-time matching with zero backtracking ReDoS risk.
	reSecretValueTokens = regexp.MustCompile(strings.Join([]string{
		`\bAIza[0-9A-Za-z\-_]{35}`,
		`\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b`,
		`\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{82})\b`,
		`\bglpat-[A-Za-z0-9\-_]{20,}`,
		`\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24,34}\b`,
		`https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{24,}`,
		`\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{24,}\b`,
		`\brzp_(?:live|test)_[A-Za-z0-9]{14,}\b`,
		`\bsk-proj-[A-Za-z0-9\-_]{40,}`,
		`\bsk-ant-api03-[A-Za-z0-9\-_]{40,}`,
		`\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}`,
		`\bxkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16}\b`,
		`\bre_[A-Za-z0-9_]{24,}\b`,
		`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`,
		`(?i)\bBearer\s+[A-Za-z0-9\-._~+/]{20,}=*`,
	}, "|"))
)

// RedactSecretStringValues redacts common embedded secret tokens (Google Maps/API
// keys, AWS access key IDs, GitHub/GitLab/Slack/Stripe/Razorpay/OpenAI/Anthropic/
// SendGrid/Brevo/Resend tokens, compact JWTs, Bearer headers) and PEM private-key
// blocks inside free-form string values to RedactedPlaceholder ("[REDACTED]").
//
// Intended for use with WithValueRedactor so user-authored content containing
// accidentally pasted keys or PEM blocks redacts cleanly before auditJSONBytes
// runs, while forbidden server-side secret field keys still fail closed.
func RedactSecretStringValues(s string) string {
	if len(s) < minSecretValueLen {
		return s
	}
	out := s
	if strings.Contains(out, "-----") {
		out = rePEMPrivateKeyBlock.ReplaceAllString(out, RedactedPlaceholder)
		out = rePEMPrivateKeyHeader.ReplaceAllString(out, RedactedPlaceholder)
	}
	return reSecretValueTokens.ReplaceAllString(out, RedactedPlaceholder)
}

type stringReplacement struct {
	index int
	value string
}

// redactJSONStringValues applies fn copy-on-write to every JSON string value in raw
// while leaving JSON object keys and non-string tokens untouched. When fn leaves all
// string values unchanged, raw is returned verbatim without allocating a rewrite buffer.
func redactJSONStringValues(section string, raw []byte, fn func(string) string, remaining, maxTotal int64) ([]byte, error) {
	replacements, err := collectRedactedValues(section, raw, fn)
	if err != nil {
		return nil, err
	}
	if len(replacements) == 0 {
		return raw, nil
	}
	return rewriteRedactedJSON(section, raw, replacements, remaining, maxTotal)
}

func collectRedactedValues(section string, raw []byte, fn func(string) string) ([]stringReplacement, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	stack := make([]auditFrame, 0, 16)
	var replacements []stringReplacement
	strIdx := 0

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return replacements, nil
		}
		if err != nil {
			return nil, fmt.Errorf("%w: section %q malformed JSON payload", ErrSecretLeakDetected, section)
		}
		if delim, ok := tok.(json.Delim); ok {
			stack, err = stepAuditDelim(section, stack, delim)
			if err != nil {
				return nil, err
			}
			continue
		}
		if advanceAuditValueSlot(stack) {
			continue
		}
		if s, ok := tok.(string); ok {
			if redacted := fn(s); redacted != s {
				replacements = append(replacements, stringReplacement{index: strIdx, value: redacted})
			}
			strIdx++
		}
	}
}

// advanceAuditValueSlot updates the top object frame when consuming a non-delimiter token
// and reports whether the current token is an object key (which must never be redacted).
func advanceAuditValueSlot(stack []auditFrame) bool {
	if len(stack) == 0 || stack[len(stack)-1].kind != containerObject {
		return false
	}
	top := &stack[len(stack)-1]
	if top.expectKey {
		top.expectKey = false
		return true
	}
	top.expectKey = true
	return false
}

type rewriteFrame struct {
	kind      auditContainerKind
	expectKey bool
	hasItems  bool
}

var (
	jsonLBrace   = []byte{'{'}
	jsonRBrace   = []byte{'}'}
	jsonLBracket = []byte{'['}
	jsonRBracket = []byte{']'}
	jsonComma    = []byte{','}
	jsonColon    = []byte{':'}
	jsonTrue     = []byte("true")
	jsonFalse    = []byte("false")
	jsonNull     = []byte("null")
)

type stickyWriter struct {
	w   io.Writer
	err error
}

func (sw *stickyWriter) write(p []byte) {
	if sw.err != nil {
		return
	}
	_, sw.err = sw.w.Write(p)
}

func rewriteRedactedJSON(section string, raw []byte, replacements []stringReplacement, remaining, maxTotal int64) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	lb := limitedBuffer{max: remaining}
	sw := stickyWriter{w: &lb}
	stack := make([]rewriteFrame, 0, 16)
	strIdx := 0
	repPos := 0

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return lb.buf.Bytes(), nil
		}
		if delim, ok := tok.(json.Delim); ok {
			stack = writeRewriteDelim(&sw, stack, delim)
		} else {
			writeRewriteScalar(&sw, stack, tok, replacements, &strIdx, &repPos)
		}
		if sw.err != nil {
			return nil, fmt.Errorf("%w: section %q exceeds limit %d bytes", ErrExportTooLarge, section, maxTotal)
		}
	}
}

func writeRewritePrefix(sw *stickyWriter, stack []rewriteFrame) bool {
	if len(stack) == 0 {
		return false
	}
	top := &stack[len(stack)-1]
	if top.kind == containerObject {
		if top.expectKey {
			if top.hasItems {
				sw.write(jsonComma)
			}
			top.hasItems = true
			top.expectKey = false
			return true
		}
		sw.write(jsonColon)
		return false
	}
	if top.hasItems {
		sw.write(jsonComma)
	}
	top.hasItems = true
	return false
}

func writeRewriteDelim(sw *stickyWriter, stack []rewriteFrame, delim json.Delim) []rewriteFrame {
	switch delim {
	case '{':
		writeRewritePrefix(sw, stack)
		sw.write(jsonLBrace)
		return append(stack, rewriteFrame{kind: containerObject, expectKey: true})
	case '[':
		writeRewritePrefix(sw, stack)
		sw.write(jsonLBracket)
		return append(stack, rewriteFrame{kind: containerArray})
	case '}':
		sw.write(jsonRBrace)
	default:
		sw.write(jsonRBracket)
	}
	stack = stack[:len(stack)-1]
	if len(stack) > 0 && stack[len(stack)-1].kind == containerObject {
		stack[len(stack)-1].expectKey = true
	}
	return stack
}

func writeRewriteScalar(
	sw *stickyWriter,
	stack []rewriteFrame,
	tok json.Token,
	replacements []stringReplacement,
	strIdx *int,
	repPos *int,
) {
	isKey := writeRewritePrefix(sw, stack)
	if !isKey && len(stack) > 0 && stack[len(stack)-1].kind == containerObject {
		stack[len(stack)-1].expectKey = true
	}
	switch v := tok.(type) {
	case string:
		if !isKey {
			if *repPos < len(replacements) && replacements[*repPos].index == *strIdx {
				v = replacements[*repPos].value
				*repPos++
			}
			*strIdx++
		}
		encoded, _ := json.Marshal(v)
		sw.write(encoded)
	case json.Number:
		sw.write([]byte(v.String()))
	case bool:
		if v {
			sw.write(jsonTrue)
		} else {
			sw.write(jsonFalse)
		}
	default:
		sw.write(jsonNull)
	}
}
