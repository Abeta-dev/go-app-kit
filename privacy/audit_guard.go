// SPDX-License-Identifier: MIT

package privacy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
)

const (
	maxAuditJSONDepth      = 256
	maxAuditSegmentBytes   = 64
	maxAuditPathTotalBytes = 256
)

var defaultForbiddenKeys = [...]string{
	"password",
	"passwd",
	"password_hash",
	"hashed_password",
	"password_digest",
	"password_salt",
	"secret",
	"secret_key",
	"client_secret",
	"webhook_secret",
	"totp_secret",
	"mfa_secret",
	"otp_secret",
	"signing_secret",
	"csrf_secret",
	"jwt_secret",
	"access_token",
	"refresh_token",
	"id_token",
	"session_token",
	"auth_token",
	"bearer_token",
	"reset_token",
	"verification_token",
	"token_hash",
	"private_key",
	"signing_key",
	"encryption_key",
	"api_key",
	"api_secret",
	"recovery_codes",
	"backup_codes",
}

// DefaultForbiddenKeys returns a copy of the built-in secret field names blocked
// by Exporter's secret-leak audit guard.
func DefaultForbiddenKeys() []string {
	out := make([]string, len(defaultForbiddenKeys))
	copy(out, defaultForbiddenKeys[:])
	return out
}

func normalizeKey(key string) string {
	var sb strings.Builder
	sb.Grow(len(key))
	for _, r := range key {
		if r == '_' || r == '-' || r == '.' || r == ':' || r == '/' || unicode.IsSpace(r) || unicode.In(r, unicode.Cf) {
			continue
		}
		sb.WriteRune(unicode.ToLower(r))
	}
	return sb.String()
}

func isForbiddenKey(key string, forbidden map[string]struct{}) bool {
	if _, blocked := forbidden[normalizeKey(key)]; blocked {
		return true
	}
	if idx := strings.LastIndexAny(key, ".:/"); idx >= 0 {
		if _, blocked := forbidden[normalizeKey(key[idx+1:])]; blocked {
			return true
		}
	}
	return false
}

func containsPEMPrivateKey(val string) bool {
	if !strings.Contains(val, "-----") {
		return false
	}
	upper := strings.ToUpper(val)
	beginIdx := strings.Index(upper, "-----BEGIN ")
	if beginIdx < 0 {
		return false
	}
	return strings.Contains(upper[beginIdx+len("-----BEGIN "):], "PRIVATE KEY-----")
}

func buildForbiddenKeySet(extra []string) map[string]struct{} {
	set := make(map[string]struct{}, len(defaultForbiddenKeys)+len(extra))
	for _, k := range &defaultForbiddenKeys {
		set[normalizeKey(k)] = struct{}{}
	}
	for _, k := range extra {
		if norm := normalizeKey(k); norm != "" {
			set[norm] = struct{}{}
		}
	}
	return set
}

type auditContainerKind uint8

const (
	containerObject auditContainerKind = iota + 1
	containerArray
)

type auditFrame struct {
	kind      auditContainerKind
	key       string
	expectKey bool
}

// auditJSONBytes performs an iterative streaming token walk over raw JSON bytes,
// checking every object key (including duplicate keys, delimited keys, and nested
// objects inside slices) and string values for PEM private keys without ever
// exposing secret values in errors.
func auditJSONBytes(section string, raw []byte, forbidden map[string]struct{}) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	stack := make([]auditFrame, 0, 16)

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w: section %q malformed JSON payload", ErrSecretLeakDetected, section)
		}

		stack, err = stepAuditToken(section, stack, tok, forbidden)
		if err != nil {
			return err
		}
	}
}

func stepAuditToken(section string, stack []auditFrame, tok json.Token, forbidden map[string]struct{}) ([]auditFrame, error) {
	if delim, ok := tok.(json.Delim); ok {
		return stepAuditDelim(section, stack, delim)
	}
	if len(stack) > 0 && stack[len(stack)-1].kind == containerObject {
		top := &stack[len(stack)-1]
		if top.expectKey {
			key, ok := tok.(string)
			if !ok {
				return nil, fmt.Errorf("%w: section %q non-string object key", ErrSecretLeakDetected, section)
			}
			top.key = key
			top.expectKey = false
			if isForbiddenKey(key, forbidden) {
				return nil, fmt.Errorf("%w: section %q field %q", ErrSecretLeakDetected, section, formatAuditPath(stack))
			}
			return stack, nil
		}
		top.expectKey = true
	}
	if s, ok := tok.(string); ok && containsPEMPrivateKey(s) {
		return nil, fmt.Errorf("%w: section %q field %q contains private key material", ErrSecretLeakDetected, section, formatAuditPath(stack))
	}
	return stack, nil
}

func stepAuditDelim(section string, stack []auditFrame, delim json.Delim) ([]auditFrame, error) {
	if delim == '{' || delim == '[' {
		if len(stack) >= maxAuditJSONDepth {
			return nil, fmt.Errorf("%w: section %q exceeds max nesting depth %d", ErrSecretLeakDetected, section, maxAuditJSONDepth)
		}
		if delim == '{' {
			return append(stack, auditFrame{kind: containerObject, expectKey: true}), nil
		}
		return append(stack, auditFrame{kind: containerArray}), nil
	}
	stack = stack[:len(stack)-1]
	if len(stack) > 0 && stack[len(stack)-1].kind == containerObject {
		stack[len(stack)-1].expectKey = true
	}
	return stack, nil
}

func formatAuditPath(stack []auditFrame) string {
	var sb strings.Builder
	for _, f := range stack {
		if sb.Len() >= maxAuditPathTotalBytes {
			break
		}
		if f.kind == containerArray {
			sb.WriteString("[]")
			continue
		}
		if f.key == "" {
			continue
		}
		if sb.Len() > 0 {
			sb.WriteByte('.')
		}
		sb.WriteString(sanitizeAuditText(f.key, "_", maxAuditSegmentBytes))
	}
	if sb.Len() == 0 {
		return "$"
	}
	return sb.String()
}
