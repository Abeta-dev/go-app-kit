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
	// Full PEM private-key blocks (label cannot span newlines or dashes so a preceding
	// public CERTIFICATE/PUBLIC KEY block on the same line is never consumed).
	rePEMPrivateKeyBlock = regexp.MustCompile(`(?is)-{5}BEGIN [^\r\n-]*?PRIVATE KEY-{5}[\s\S]*?-{5}END [^\r\n-]*?PRIVATE KEY-{5}`)
	// Single-line BEGIN ... PRIVATE KEY header (used to locate truncated/unterminated keys).
	rePEMPrivateKeyLineHeader = regexp.MustCompile(`(?i)-{5}BEGIN [^\r\n-]*?PRIVATE KEY-{5}`)
	// Fallback matching audit_guard.go's containsPEMPrivateKey invariant across multi-line
	// or malformed headers so RedactSecretStringValues always clears containsPEMPrivateKey.
	rePEMPrivateKeyFallback = regexp.MustCompile(`(?is)-{5}BEGIN [\s\S]*?PRIVATE KEY-{5}`)

	// High-confidence cloud, VCS, messaging, payment, SaaS, webhook, JWT, and Bearer token patterns.
	// Trailing \b is omitted on patterns whose alphabet includes '-' so hyphen-terminated
	// tokens inside URL query strings or punctuation boundaries still redact cleanly.
	// RE2 guarantees O(N) linear-time matching with zero backtracking ReDoS risk.
	reSecretValueTokens = regexp.MustCompile(strings.Join([]string{
		`\bAIza[0-9A-Za-z\-_]{35}`,
		`\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b`,
		`\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{82})\b`,
		`\bglpat-[A-Za-z0-9\-_]{20,}`,
		`\bxox[baprs]-(?:[0-9]{10,13}-){2,3}[A-Za-z0-9]{24,34}\b`,
		`https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{24,}`,
		`\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{24,}\b`,
		`\bwhsec_[A-Za-z0-9+/=_-]{24,}`,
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
// keys, AWS access key IDs, GitHub/GitLab/Slack/Stripe/Webhook/Razorpay/OpenAI/
// Anthropic/SendGrid/Brevo/Resend tokens, compact JWTs, Bearer headers) and full or
// truncated PEM private-key blocks inside free-form string values to
// RedactedPlaceholder ("[REDACTED]").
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
		out = redactPEMPrivateKeys(out)
	}
	return reSecretValueTokens.ReplaceAllString(out, RedactedPlaceholder)
}

func redactPEMPrivateKeys(s string) string {
	out := rePEMPrivateKeyBlock.ReplaceAllString(s, RedactedPlaceholder)
	out = redactTruncatedPEMKeys(out)
	if containsPEMPrivateKey(out) {
		out = rePEMPrivateKeyFallback.ReplaceAllString(out, RedactedPlaceholder)
	}
	return out
}

func redactTruncatedPEMKeys(s string) string {
	matches := rePEMPrivateKeyLineHeader.FindAllStringIndex(s, -1)
	if len(matches) == 0 {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s))
	cursor := 0
	for _, m := range matches {
		sb.WriteString(s[cursor:m[0]])
		sb.WriteString(RedactedPlaceholder)
		cursor = scanTruncatedPEMEnd(s, m[1])
	}
	sb.WriteString(s[cursor:])
	return sb.String()
}

func scanTruncatedPEMEnd(s string, pos int) int {
	pos = consumeInlinePEMBase64(s, pos)
	allowBlank := false
	for {
		next := skipHorizontalSpace(s, pos)
		sepLen := pemLineBreakLen(s, next)
		if sepLen == 0 {
			return pos
		}
		lineStart := next + sepLen
		lineEnd := nextPEMLineBreak(s, lineStart)
		trimmed := strings.Trim(s[lineStart:lineEnd], " \t")
		if isPEMHeaderLine(trimmed) {
			pos = lineEnd
			allowBlank = true
			continue
		}
		if trimmed == "" && allowBlank {
			pos = lineEnd
			allowBlank = false
			continue
		}
		if isBase64Token(trimmed, 4) {
			pos = lineEnd
			allowBlank = false
			continue
		}
		return pos
	}
}

func skipHorizontalSpace(s string, pos int) int {
	for pos < len(s) && (s[pos] == ' ' || s[pos] == '\t') {
		pos++
	}
	return pos
}

func consumeInlinePEMBase64(s string, pos int) int {
	start := skipHorizontalSpace(s, pos)
	end := start
	for end < len(s) && s[end] != ' ' && s[end] != '\t' && pemLineBreakLen(s, end) == 0 {
		end++
	}
	if isBase64Token(s[start:end], 8) {
		return end
	}
	return pos
}

func pemLineBreakLen(s string, pos int) int {
	if pos >= len(s) {
		return 0
	}
	if s[pos] == '\n' {
		return 1
	}
	if s[pos] == '\r' && pos+1 < len(s) && s[pos+1] == '\n' {
		return 2
	}
	if s[pos] == '\\' && pos+1 < len(s) && s[pos+1] == 'n' {
		return 2
	}
	return 0
}

func nextPEMLineBreak(s string, start int) int {
	for i := start; i < len(s); i++ {
		if pemLineBreakLen(s, i) > 0 {
			return i
		}
	}
	return len(s)
}

func isPEMHeaderLine(trimmed string) bool {
	return (len(trimmed) >= 10 && strings.EqualFold(trimmed[:10], "proc-type:")) ||
		(len(trimmed) >= 9 && strings.EqualFold(trimmed[:9], "dek-info:"))
}

func isBase64Token(s string, minLen int) bool {
	if len(s) < minLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' {
			continue
		}
		return false
	}
	return true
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

type jsonRewriter struct {
	w      io.Writer
	strBuf bytes.Buffer
	strEnc *json.Encoder
	err    error
}

func newJSONRewriter(w io.Writer) *jsonRewriter {
	rw := &jsonRewriter{w: w}
	rw.strEnc = json.NewEncoder(&rw.strBuf)
	return rw
}

func (rw *jsonRewriter) write(p []byte) {
	if rw.err != nil {
		return
	}
	_, rw.err = rw.w.Write(p)
}

func (rw *jsonRewriter) writeJSONString(s string) {
	rw.strBuf.Reset()
	_ = rw.strEnc.Encode(s)
	b := rw.strBuf.Bytes()
	rw.write(b[:len(b)-1])
}

func (rw *jsonRewriter) writeRawString(s string) {
	rw.strBuf.Reset()
	rw.strBuf.WriteString(s)
	rw.write(rw.strBuf.Bytes())
}

func rewriteRedactedJSON(section string, raw []byte, replacements []stringReplacement, remaining, maxTotal int64) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	lb := limitedBuffer{max: remaining}
	lb.buf.Grow(int(min(int64(len(raw)), remaining)))
	rw := newJSONRewriter(&lb)
	stack := make([]rewriteFrame, 0, 16)
	strIdx := 0
	repPos := 0

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return lb.buf.Bytes(), nil
		}
		if delim, ok := tok.(json.Delim); ok {
			stack = writeRewriteDelim(rw, stack, delim)
		} else {
			writeRewriteScalar(rw, stack, tok, replacements, &strIdx, &repPos)
		}
		if rw.err != nil {
			return nil, fmt.Errorf("%w: section %q exceeds limit %d bytes", ErrExportTooLarge, section, maxTotal)
		}
	}
}

func writeRewritePrefix(rw *jsonRewriter, stack []rewriteFrame) bool {
	if len(stack) == 0 {
		return false
	}
	top := &stack[len(stack)-1]
	if top.kind == containerObject {
		if top.expectKey {
			if top.hasItems {
				rw.write(jsonComma)
			}
			top.hasItems = true
			top.expectKey = false
			return true
		}
		rw.write(jsonColon)
		return false
	}
	if top.hasItems {
		rw.write(jsonComma)
	}
	top.hasItems = true
	return false
}

func writeRewriteDelim(rw *jsonRewriter, stack []rewriteFrame, delim json.Delim) []rewriteFrame {
	switch delim {
	case '{':
		writeRewritePrefix(rw, stack)
		rw.write(jsonLBrace)
		return append(stack, rewriteFrame{kind: containerObject, expectKey: true})
	case '[':
		writeRewritePrefix(rw, stack)
		rw.write(jsonLBracket)
		return append(stack, rewriteFrame{kind: containerArray})
	case '}':
		rw.write(jsonRBrace)
	default:
		rw.write(jsonRBracket)
	}
	stack = stack[:len(stack)-1]
	if len(stack) > 0 && stack[len(stack)-1].kind == containerObject {
		stack[len(stack)-1].expectKey = true
	}
	return stack
}

func writeRewriteScalar(
	rw *jsonRewriter,
	stack []rewriteFrame,
	tok json.Token,
	replacements []stringReplacement,
	strIdx *int,
	repPos *int,
) {
	isKey := writeRewritePrefix(rw, stack)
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
		rw.writeJSONString(v)
	case json.Number:
		rw.writeRawString(v.String())
	case bool:
		if v {
			rw.write(jsonTrue)
		} else {
			rw.write(jsonFalse)
		}
	default:
		rw.write(jsonNull)
	}
}
