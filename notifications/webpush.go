// SPDX-License-Identifier: MIT

package notifications

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/abeta-dev/go-libs/urlguard"
)

const (
	defaultWebPushTTL     = 24 * time.Hour
	defaultWebPushTimeout = 15 * time.Second
	defaultVAPIDJWTExpiry = 12 * time.Hour
	webPushRecordSize     = 4096
	webPushSaltLen        = 16
	webPushAuthLen        = 16
	webPushPubKeyLen      = 65
	webPushPrivKeyLen     = 32
	maxWebPushTopicLen    = 32
)

// WebPushConfig configures the pure-stdlib RFC 8291/8292 W3C Web Push sender.
type WebPushConfig struct {
	// Subject identifies the application server per RFC 8292 ("mailto:..." or "https://...").
	Subject string
	// PublicKey is the unpadded Base64URL-encoded 65-byte uncompressed P-256 VAPID public key.
	PublicKey string
	// PrivateKey is the unpadded Base64URL-encoded 32-byte P-256 VAPID private scalar.
	PrivateKey string
	// DefaultTTL controls the Web Push TTL header when unset (defaults to 24h).
	DefaultTTL time.Duration
	// AllowedHosts overrides DefaultWebPushAllowedHosts for endpoint SSRF allowlisting.
	AllowedHosts []string
	// URLGuardOptions passes optional overrides to go-libs/urlguard (e.g. for local httptest).
	URLGuardOptions []urlguard.Option
	// HTTPClient optionally overrides the SSRF-guarded default HTTP client.
	HTTPClient HTTPClient
	// Timeout controls the default HTTP client timeout when HTTPClient is nil (default 15s).
	Timeout time.Duration
	// Now optionally overrides wall-clock time for deterministic VAPID JWT tests.
	Now func() time.Time
}

// WebPushSender delivers RFC 8291 (aes128gcm) encrypted notifications signed with
// RFC 8292 ES256 VAPID JWTs using exclusively the Go standard library and go-libs/urlguard.
type WebPushSender struct {
	cfg     WebPushConfig
	privKey *ecdsa.PrivateKey
}

var _ Sender = (*WebPushSender)(nil)

var pushRandReader io.Reader = rand.Reader

// GenerateVAPIDKeys generates a new P-256 VAPID keypair returned as unpadded Base64URL
// strings (65-byte uncompressed public key and 32-byte raw private scalar).
func GenerateVAPIDKeys() (publicKey, privateKey string, err error) {
	priv, _ := ecdh.P256().GenerateKey(rand.Reader)
	return base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
		base64.RawURLEncoding.EncodeToString(priv.Bytes()),
		nil
}

// NewWebPushSender validates cfg and constructs an SSRF-safe RFC 8291/8292 Web Push sender.
func NewWebPushSender(cfg WebPushConfig) (*WebPushSender, error) {
	if !isValidVAPIDSubject(cfg.Subject) {
		return nil, fmt.Errorf("%w: subject must start with 'mailto:' or 'https://'", ErrInvalidVAPIDConfig)
	}
	cfg.Subject = strings.TrimSpace(cfg.Subject)
	privKey, err := parseVAPIDKeyPair(cfg.PublicKey, cfg.PrivateKey)
	if err != nil {
		return nil, err
	}
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = defaultWebPushTTL
	}
	if len(cfg.AllowedHosts) == 0 {
		cfg.AllowedHosts = DefaultWebPushAllowedHosts()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.HTTPClient == nil {
		timeout := cfg.Timeout
		if timeout <= 0 {
			timeout = defaultWebPushTimeout
		}
		cfg.HTTPClient = newSSRFGuardedHTTPClient(timeout, cfg.URLGuardOptions...)
	}
	return &WebPushSender{cfg: cfg, privKey: privKey}, nil
}

// Channel identifies this sender as ChannelPush inside notifications.Broker.
func (s *WebPushSender) Channel() Channel {
	return ChannelPush
}

// Send dispatches msg via notifications.Broker. Each entry in msg.Recipients must be a
// JSON-serialized WebPushSubscription; optional clickPath/category/tag are read from msg.Metadata.
func (s *WebPushSender) Send(ctx context.Context, msg Message) error {
	return dispatchPushMessage(ctx, msg, func(ctx context.Context, rawRecipient string, payload PushPayload) error {
		var sub WebPushSubscription
		if err := json.Unmarshal([]byte(rawRecipient), &sub); err != nil {
			return fmt.Errorf("%w: invalid subscription JSON: %w", ErrInvalidPushSubscription, err)
		}
		return s.SendToSubscription(ctx, sub, payload, 0)
	})
}

// SendToSubscription encrypts payload per RFC 8291 (aes128gcm), signs a VAPID ES256 header
// per RFC 8292, validates sub.Endpoint against SSRF rules, and delivers the HTTP POST request.
// Returns ErrDeviceUnregistered when the push relay responds with HTTP 404 or 410.
func (s *WebPushSender) SendToSubscription(ctx context.Context, sub WebPushSubscription, payload PushPayload, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	parsedEndpoint, err := ValidateWebPushEndpoint(sub.Endpoint, s.cfg.AllowedHosts, s.cfg.URLGuardOptions...)
	if err != nil {
		return err
	}
	plaintext, err := payload.MarshalBounded()
	if err != nil {
		return err
	}
	ciphertext, err := EncryptWebPushPayload(plaintext, sub)
	if err != nil {
		return err
	}
	origin := parsedEndpoint.Scheme + "://" + parsedEndpoint.Host
	authHeader := signVAPIDHeaderWithKey(origin, s.cfg.Subject, s.cfg.PublicKey, s.privKey, s.cfg.Now().UTC(), defaultVAPIDJWTExpiry)

	effectiveTTL := ttl
	if effectiveTTL <= 0 {
		effectiveTTL = s.cfg.DefaultTTL
	}

	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, parsedEndpoint.String(), bytes.NewReader(ciphertext))
	req.Header.Set("Authorization", authHeader)
	req.Header.Set("Content-Encoding", "aes128gcm")
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("TTL", strconv.Itoa(int(effectiveTTL.Seconds())))
	req.Header.Set("Urgency", pushUrgencyHeader(payload.Priority))
	if topic := sanitizeWebPushTopic(payload.Tag); topic != "" {
		req.Header.Set("Topic", topic)
	}

	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("notifications: web push request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorResponseBytes))
		return fmt.Errorf("%w: push relay returned HTTP %d", ErrDeviceUnregistered, resp.StatusCode)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		snippet := readBoundedErrorBody(resp.Body, s.cfg.PrivateKey, sub.Keys.Auth)
		return fmt.Errorf("notifications: web push relay returned HTTP %d: %s", resp.StatusCode, snippet)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorResponseBytes))
	return nil
}

type parsedWebPushKeys struct {
	uaPub      *ecdh.PublicKey
	uaPubBytes []byte
	authSecret []byte
}

// ValidateWebPushSubscription verifies that sub carries a syntactically valid non-empty
// HTTP/HTTPS endpoint URL (with non-empty hostname, optional valid TCP port 1..65535,
// no embedded userinfo, no fragment, and no ASCII control characters), a 16-byte
// base64url-encoded RFC 8291 auth secret, and a 65-byte uncompressed SEC1 P-256 public key
// validated mathematically on the NIST P-256 curve via crypto/ecdh (rejecting 65-zero-byte
// and off-curve points fail-closed with ErrInvalidPushSubscription).
//
// SSRF IP blocking, HTTPS port 443 enforcement, and push relay host allowlisting are
// enforced separately via ValidateWebPushEndpoint.
func ValidateWebPushSubscription(sub WebPushSubscription) error {
	if hasASCIIControl(sub.Endpoint) {
		return fmt.Errorf("%w: webPush endpoint contains control characters", ErrInvalidPushSubscription)
	}
	endpoint := strings.TrimSpace(sub.Endpoint)
	if endpoint == "" {
		return fmt.Errorf("%w: webPush endpoint is required", ErrInvalidPushSubscription)
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") ||
		parsed.Hostname() == "" || parsed.User != nil || strings.Contains(endpoint, "#") {
		return fmt.Errorf("%w: webPush endpoint must be a valid http(s) URL", ErrInvalidPushSubscription)
	}
	if portStr := parsed.Port(); portStr != "" {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("%w: webPush endpoint has invalid port %q", ErrInvalidPushSubscription, portStr)
		}
	}
	if _, err := parseWebPushSubscriptionKeys(sub.Keys); err != nil {
		return err
	}
	return nil
}

func parseWebPushSubscriptionKeys(keys WebPushKeys) (parsedWebPushKeys, error) {
	uaPubBytes, err := decodeBase64URL(keys.P256DH)
	if err != nil || len(uaPubBytes) != webPushPubKeyLen {
		return parsedWebPushKeys{}, fmt.Errorf("%w: invalid p256dh key", ErrInvalidPushSubscription)
	}
	authSecret, err := decodeBase64URL(keys.Auth)
	if err != nil || len(authSecret) != webPushAuthLen {
		return parsedWebPushKeys{}, fmt.Errorf("%w: invalid auth secret", ErrInvalidPushSubscription)
	}
	uaPub, err := ecdh.P256().NewPublicKey(uaPubBytes)
	if err != nil {
		return parsedWebPushKeys{}, fmt.Errorf("%w: malformed p256dh point: %w", ErrInvalidPushSubscription, err)
	}
	return parsedWebPushKeys{
		uaPub:      uaPub,
		uaPubBytes: uaPubBytes,
		authSecret: authSecret,
	}, nil
}

// EncryptWebPushPayload encrypts plaintext for sub using RFC 8291 (aes128gcm) content encoding.
func EncryptWebPushPayload(plaintext []byte, sub WebPushSubscription) ([]byte, error) {
	return encryptWebPushPayloadWithRand(plaintext, sub, pushRandReader)
}

func encryptWebPushPayloadWithRand(plaintext []byte, sub WebPushSubscription, rng io.Reader) ([]byte, error) {
	parsedKeys, err := parseWebPushSubscriptionKeys(sub.Keys)
	if err != nil {
		return nil, err
	}
	uaPub, uaPubBytes, authSecret := parsedKeys.uaPub, parsedKeys.uaPubBytes, parsedKeys.authSecret
	asPriv, _ := ecdh.P256().GenerateKey(rand.Reader)
	salt := make([]byte, webPushSaltLen)
	if _, err := io.ReadFull(rng, salt); err != nil {
		return nil, err
	}

	// Both keys are validated P-256 curve points; fixed SHA-256 HKDF & 16-byte AES-GCM
	// lengths are guaranteed valid by RFC 8291/8188 invariants.
	sharedSecret, _ := asPriv.ECDH(uaPub)
	asPubBytes := asPriv.PublicKey().Bytes()

	keyInfo := make([]byte, 0, len("WebPush: info\x00")+len(uaPubBytes)+len(asPubBytes))
	keyInfo = append(keyInfo, "WebPush: info\x00"...)
	keyInfo = append(keyInfo, uaPubBytes...)
	keyInfo = append(keyInfo, asPubBytes...)

	prkKey, _ := hkdf.Extract(sha256.New, sharedSecret, authSecret)
	ikm, _ := hkdf.Expand(sha256.New, prkKey, string(keyInfo), 32)
	prk, _ := hkdf.Extract(sha256.New, ikm, salt)
	cek, _ := hkdf.Expand(sha256.New, prk, "Content-Encoding: aes128gcm\x00", 16)
	nonce, _ := hkdf.Expand(sha256.New, prk, "Content-Encoding: nonce\x00", 12)

	block, _ := aes.NewCipher(cek)
	gcm, _ := cipher.NewGCM(block)

	// RFC 8188 final record delimiter byte 0x02
	padded := make([]byte, len(plaintext)+1)
	copy(padded, plaintext)
	padded[len(plaintext)] = 0x02
	ciphertext := gcm.Seal(nil, nonce, padded, nil)

	// Header: salt (16) || rs (4) || idlen (1) || asPub (65) || ciphertext
	out := make([]byte, 0, webPushSaltLen+4+1+len(asPubBytes)+len(ciphertext))
	out = append(out, salt...)
	out = binary.BigEndian.AppendUint32(out, webPushRecordSize)
	out = append(out, byte(webPushPubKeyLen))
	out = append(out, asPubBytes...)
	out = append(out, ciphertext...)
	return out, nil
}

// SignVAPIDHeader builds an RFC 8292 Authorization header ("vapid t=<jwt>, k=<pub>") for audience.
func SignVAPIDHeader(audience, subject, publicKeyB64, privateKeyB64 string, now time.Time, expiry time.Duration) (string, error) {
	if !isValidVAPIDSubject(subject) {
		return "", fmt.Errorf("%w: subject must start with 'mailto:' or 'https://'", ErrInvalidVAPIDConfig)
	}
	priv, err := parseVAPIDKeyPair(publicKeyB64, privateKeyB64)
	if err != nil {
		return "", err
	}
	return signVAPIDHeaderWithKey(audience, strings.TrimSpace(subject), strings.TrimSpace(publicKeyB64), priv, now, expiry), nil
}

func signVAPIDHeaderWithKey(audience, subject, publicKeyB64 string, priv *ecdsa.PrivateKey, now time.Time, expiry time.Duration) string {
	headerJSON := `{"typ":"JWT","alg":"ES256"}`
	claims, _ := json.Marshal(struct {
		Aud string `json:"aud"`
		Exp int64  `json:"exp"`
		Sub string `json:"sub"`
	}{
		Aud: audience,
		Exp: now.Add(expiry).Unix(),
		Sub: subject,
	})
	signingInput := base64.RawURLEncoding.EncodeToString([]byte(headerJSON)) + "." +
		base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signingInput))

	r, sVal, _ := ecdsa.Sign(rand.Reader, priv, digest[:])
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	sVal.FillBytes(sig[32:])

	token := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	return fmt.Sprintf("vapid t=%s, k=%s", token, strings.TrimSpace(publicKeyB64))
}

func isValidVAPIDSubject(subject string) bool {
	if hasASCIIControl(subject) {
		return false
	}
	clean := strings.TrimSpace(subject)
	return strings.HasPrefix(clean, "mailto:") || strings.HasPrefix(clean, "https://")
}

func parseVAPIDKeyPair(publicKeyB64, privateKeyB64 string) (*ecdsa.PrivateKey, error) {
	pubBytes, err := decodeBase64URL(publicKeyB64)
	if err != nil || len(pubBytes) != webPushPubKeyLen {
		return nil, fmt.Errorf("%w: public key must be 65-byte uncompressed P-256 base64url", ErrInvalidVAPIDConfig)
	}
	privBytes, err := decodeBase64URL(privateKeyB64)
	if err != nil || len(privBytes) != webPushPrivKeyLen {
		return nil, fmt.Errorf("%w: private key must be 32-byte P-256 scalar base64url", ErrInvalidVAPIDConfig)
	}
	ecdhPriv, err := ecdh.P256().NewPrivateKey(privBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid P-256 private scalar: %w", ErrInvalidVAPIDConfig, err)
	}
	if !bytes.Equal(ecdhPriv.PublicKey().Bytes(), pubBytes) {
		return nil, fmt.Errorf("%w: public key does not match private key", ErrInvalidVAPIDConfig)
	}
	privKey, _ := ecdsa.ParseRawPrivateKey(elliptic.P256(), privBytes)
	return privKey, nil
}

func decodeBase64URL(raw string) ([]byte, error) {
	if hasASCIIControl(raw) {
		return nil, fmt.Errorf("%w: base64url value contains control characters", ErrInvalidPushSubscription)
	}
	clean := strings.TrimSpace(raw)
	if strings.Contains(clean, "=") {
		return base64.URLEncoding.DecodeString(clean)
	}
	return base64.RawURLEncoding.DecodeString(clean)
}

func sanitizeWebPushTopic(tag string) string {
	var b strings.Builder
	for _, r := range tag {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
			if b.Len() == maxWebPushTopicLen {
				break
			}
		}
	}
	return b.String()
}
