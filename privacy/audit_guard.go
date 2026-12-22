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

const maxAuditJSONDepth = 256

var defaultForbiddenKeys = [...]string{
	"password",
	"password_hash",
	"secret",
	"client_secret",
	"access_token",
	"refresh_token",
	"private_key",
	"api_key",
	"token_hash",
	"csrf_secret",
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
		if r == '_' || r == '-' || unicode.IsSpace(r) || unicode.In(r, unicode.Cf) {
			continue
		}
		sb.WriteRune(unicode.ToLower(r))
	}
	return sb.String()
}

func buildForbiddenKeySet(extra []string) map[string]struct{} {
	set := make(map[string]struct{}, len(defaultForbiddenKeys)+len(extra))
	for _, k := range defaultForbiddenKeys {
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
// checking every object key (including duplicate keys and nested objects inside
// slices) against forbidden without ever exposing secret values in errors.
func auditJSONBytes(section string, raw []byte, forbidden map[string]struct{}) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	stack := make([]auditFrame, 0, 16)

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w: section %q malformed JSON payload: %w", ErrSecretLeakDetected, section, err)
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
			key := tok.(string)
			top.key = key
			top.expectKey = false
			if _, blocked := forbidden[normalizeKey(key)]; blocked {
				return nil, fmt.Errorf("%w: section %q field %q", ErrSecretLeakDetected, section, formatAuditPath(stack))
			}
			return stack, nil
		}
		top.expectKey = true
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
		sb.WriteString(f.key)
	}
	return sb.String()
}
