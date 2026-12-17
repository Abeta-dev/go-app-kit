// SPDX-License-Identifier: MIT

package notifications

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Standard Webhooks and Svix HTTP header names.
const (
	HeaderStandardWebhookID        = "webhook-id"
	HeaderStandardWebhookTimestamp = "webhook-timestamp"
	HeaderStandardWebhookSignature = "webhook-signature"

	HeaderSvixID        = "svix-id"
	HeaderSvixTimestamp = "svix-timestamp"
	HeaderSvixSignature = "svix-signature"

	standardWebhookSecretPrefix  = "whsec_"
	maxStandardWebhookSignatures = 16
)

var (
	// ErrInvalidWebhookSecret is returned when a Standard Webhooks / Svix secret is empty or not valid base64.
	ErrInvalidWebhookSecret = errors.New("notifications: invalid standard webhook secret")
	// ErrMissingWebhookID is returned when the webhook-id / svix-id header is missing or empty.
	ErrMissingWebhookID = errors.New("notifications: missing webhook id")
)

// StandardWebhookOption configures a StandardWebhookVerifier.
type StandardWebhookOption func(*StandardWebhookVerifier)

// WithStandardWebhookTolerance sets the maximum allowed absolute clock skew / replay window (default: 5m).
func WithStandardWebhookTolerance(tolerance time.Duration) StandardWebhookOption {
	return func(v *StandardWebhookVerifier) {
		if tolerance > 0 {
			v.tolerance = tolerance
		}
	}
}

// WithStandardWebhookClock injects a deterministic clock for timestamp freshness verification.
func WithStandardWebhookClock(nowFn func() time.Time) StandardWebhookOption {
	return func(v *StandardWebhookVerifier) {
		if nowFn != nil {
			v.now = nowFn
		}
	}
}

// StandardWebhookVerifier verifies inbound Standard Webhooks and Svix-signed HTTP webhooks
// supporting whsec_<base64> secrets, both webhook-* and svix-* headers, space-delimited
// v1,<base64> signature lists for seamless key rotation, constant-time HMAC-SHA256
// verification, and configurable replay-window tolerance.
type StandardWebhookVerifier struct {
	key       []byte
	tolerance time.Duration
	now       func() time.Time
}

func decodeStandardWebhookSecret(secret string) ([]byte, error) {
	trimmed := strings.TrimSpace(secret)
	trimmed = strings.TrimPrefix(trimmed, standardWebhookSecretPrefix)
	if trimmed == "" {
		return nil, ErrInvalidWebhookSecret
	}
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(trimmed)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidWebhookSecret, err)
		}
	}
	return decoded, nil
}

func computeStandardWebhookMAC(key []byte, msgID, timestamp string, payload []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(msgID))
	_, _ = mac.Write([]byte{'.'})
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte{'.'})
	_, _ = mac.Write(payload)
	return mac.Sum(nil)
}

// NewStandardWebhookVerifier decodes secret (accepting whsec_<base64> or raw base64)
// and constructs a StandardWebhookVerifier.
func NewStandardWebhookVerifier(secret string, opts ...StandardWebhookOption) (*StandardWebhookVerifier, error) {
	key, err := decodeStandardWebhookSecret(secret)
	if err != nil {
		return nil, err
	}
	v := &StandardWebhookVerifier{
		key:       key,
		tolerance: DefaultWebhookTolerance,
		now:       time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(v)
		}
	}
	return v, nil
}

// SignStandardWebhook produces a Standard Webhooks v1 signature ("v1,<base64>") for msgID, timestamp, and payload.
func SignStandardWebhook(secret, msgID, timestamp string, payload []byte) (string, error) {
	key, err := decodeStandardWebhookSecret(secret)
	if err != nil {
		return "", err
	}
	mac := computeStandardWebhookMAC(key, strings.TrimSpace(msgID), strings.TrimSpace(timestamp), payload)
	return "v1," + base64.StdEncoding.EncodeToString(mac), nil
}

// Verify validates msgID, Unix-second timestamp freshness, and at least one matching
// v1,<base64> HMAC-SHA256 signature from the space-delimited signature header.
func (v *StandardWebhookVerifier) Verify(msgID, timestamp, signature string, payload []byte) error {
	cleanID := strings.TrimSpace(msgID)
	if cleanID == "" {
		return ErrMissingWebhookID
	}

	cleanTS := strings.TrimSpace(timestamp)
	if cleanTS == "" {
		return ErrMissingTimestamp
	}
	sec, err := strconv.ParseInt(cleanTS, 10, 64)
	if err != nil {
		return fmt.Errorf("%w: %q", ErrInvalidTimestamp, timestamp)
	}

	cleanSig := strings.TrimSpace(signature)
	if cleanSig == "" {
		return ErrEmptySignature
	}

	ts := time.Unix(sec, 0).UTC()
	now := v.now().UTC()
	if ts.Before(now.Add(-v.tolerance)) || ts.After(now.Add(v.tolerance)) {
		return fmt.Errorf("%w: timestamp %d outside tolerance %v", ErrTimestampExpired, sec, v.tolerance)
	}

	expectedMAC := computeStandardWebhookMAC(v.key, cleanID, cleanTS, payload)
	entries := strings.Fields(cleanSig)
	if len(entries) > maxStandardWebhookSignatures {
		entries = entries[:maxStandardWebhookSignatures]
	}
	for _, entry := range entries {
		version, b64Sig, hasComma := strings.Cut(entry, ",")
		if !hasComma || version != "v1" || b64Sig == "" {
			continue
		}
		candidate, decErr := base64.StdEncoding.DecodeString(b64Sig)
		if decErr != nil {
			candidate, decErr = base64.RawStdEncoding.DecodeString(b64Sig)
			if decErr != nil {
				continue
			}
		}
		if hmac.Equal(candidate, expectedMAC) {
			return nil
		}
	}

	return ErrInvalidSignature
}

// VerifyHeaders extracts Standard Webhooks (webhook-id, webhook-timestamp, webhook-signature)
// or Svix (svix-id, svix-timestamp, svix-signature) headers from headers and verifies payload.
// Multiple signature header lines within the selected header family are joined with spaces.
// To prevent cross-family header mixing, if any webhook-* header is present, webhook-* headers
// are used exclusively; otherwise svix-* headers are used.
func (v *StandardWebhookVerifier) VerifyHeaders(headers http.Header, payload []byte) error {
	var id, ts, sig string
	stdSig := strings.Join(headers.Values(HeaderStandardWebhookSignature), " ")
	if headers.Get(HeaderStandardWebhookID) != "" ||
		headers.Get(HeaderStandardWebhookTimestamp) != "" ||
		strings.TrimSpace(stdSig) != "" {
		id = headers.Get(HeaderStandardWebhookID)
		ts = headers.Get(HeaderStandardWebhookTimestamp)
		sig = stdSig
	} else {
		id = headers.Get(HeaderSvixID)
		ts = headers.Get(HeaderSvixTimestamp)
		sig = strings.Join(headers.Values(HeaderSvixSignature), " ")
	}
	return v.Verify(id, ts, sig, payload)
}

// VerifyStandardWebhook verifies a Standard Webhooks / Svix HTTP request in a single call.
func VerifyStandardWebhook(secret string, headers http.Header, payload []byte, opts ...StandardWebhookOption) error {
	verifier, err := NewStandardWebhookVerifier(secret, opts...)
	if err != nil {
		return err
	}
	return verifier.VerifyHeaders(headers, payload)
}
