// SPDX-License-Identifier: MIT

package notifications

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// APNSProductionBaseURL is the Apple Push Notification service HTTP/2 production endpoint.
	APNSProductionBaseURL = "https://api.push.apple.com"
	// APNSSandboxBaseURL is the Apple Push Notification service HTTP/2 development/sandbox endpoint.
	APNSSandboxBaseURL = "https://api.sandbox.push.apple.com"

	defaultAPNSTimeout     = 15 * time.Second
	apnsJWTRefreshWindow   = 45 * time.Minute
	minAPNSTokenHexLen     = 32
	maxAPNSTokenHexLen     = 256
	maxAPNSCollapseIDBytes = 64
)

// APNSConfig configures the pure-stdlib Apple Push Notification service (APNs HTTP/2 .p8) sender.
type APNSConfig struct {
	// TeamID is the 10-character Apple Developer Team identifier ("iss" claim).
	TeamID string
	// KeyID is the 10-character APNs Auth Key identifier ("kid" header).
	KeyID string
	// PrivateKeyPEM is the PKCS#8 ECDSA P-256 (.p8) private key PEM block.
	PrivateKeyPEM string
	// BundleID is the iOS/iPadOS/macOS/watchOS app bundle identifier sent as "apns-topic".
	BundleID string
	// Sandbox targets api.sandbox.push.apple.com when true and BaseURL is empty.
	Sandbox bool
	// BaseURL optionally overrides the Apple APNs base URL (useful for deterministic testing).
	BaseURL string
	// HTTPClient optionally overrides the no-redirect default HTTP/2-capable client.
	HTTPClient HTTPClient
	// Timeout controls the default HTTP client timeout when HTTPClient is nil (default 15s).
	Timeout time.Duration
	// Now optionally overrides wall-clock time for deterministic JWT caching and expiration tests.
	Now func() time.Time
}

// APNSSender delivers direct push notifications to Apple devices via APNs HTTP/2 using
// stateless ES256 (.p8) provider authentication tokens refreshed automatically every 45 minutes.
type APNSSender struct {
	cfg         APNSConfig
	key         *ecdsa.PrivateKey
	mu          sync.Mutex
	cachedJWT   string
	jwtIssuedAt time.Time
}

var _ Sender = (*APNSSender)(nil)

// NewAPNSSender validates cfg, parses the PKCS#8 ECDSA P-256 .p8 private key, and returns
// a thread-safe APNs HTTP/2 sender.
func NewAPNSSender(cfg APNSConfig) (*APNSSender, error) {
	cfg.TeamID = strings.TrimSpace(cfg.TeamID)
	cfg.KeyID = strings.TrimSpace(cfg.KeyID)
	cfg.BundleID = strings.TrimSpace(cfg.BundleID)
	if cfg.TeamID == "" || hasASCIIControl(cfg.TeamID) {
		return nil, fmt.Errorf("%w: team ID is required", ErrInvalidAPNSConfig)
	}
	if cfg.KeyID == "" || hasASCIIControl(cfg.KeyID) {
		return nil, fmt.Errorf("%w: key ID is required", ErrInvalidAPNSConfig)
	}
	if cfg.BundleID == "" || hasASCIIControl(cfg.BundleID) {
		return nil, fmt.Errorf("%w: bundle ID (apns-topic) is required", ErrInvalidAPNSConfig)
	}

	privKey, err := parseAPNSPrivateKeyPEM(cfg.PrivateKeyPEM)
	if err != nil {
		return nil, err
	}

	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		if cfg.Sandbox {
			baseURL = APNSSandboxBaseURL
		} else {
			baseURL = APNSProductionBaseURL
		}
	}
	if err := validateHTTPURL(baseURL, false); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidAPNSConfig, err)
	}
	cfg.BaseURL = baseURL

	if cfg.HTTPClient == nil {
		timeout := cfg.Timeout
		if timeout <= 0 {
			timeout = defaultAPNSTimeout
		}
		cfg.HTTPClient = newNoRedirectHTTPClient(timeout)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	return &APNSSender{
		cfg: cfg,
		key: privKey,
	}, nil
}

// Channel identifies this sender as ChannelPush inside notifications.Broker.
func (s *APNSSender) Channel() Channel {
	return ChannelPush
}

// Send dispatches msg via notifications.Broker where each entry in msg.Recipients is a hex APNs device token.
func (s *APNSSender) Send(ctx context.Context, msg Message) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(msg.Recipients) == 0 {
		return ErrEmptyRecipients
	}
	payload := PushPayload{
		Version:        1,
		NotificationID: msg.ID,
		Category:       msg.Metadata["category"],
		Title:          msg.Title,
		Body:           msg.Body,
		ClickPath:      msg.Metadata["click_path"],
		Tag:            msg.Metadata["tag"],
		IconURL:        msg.Metadata["icon_url"],
		ImageURL:       msg.Metadata["image_url"],
		Priority:       msg.Priority,
		ReceiptToken:   msg.Metadata["receipt_token"],
	}
	for _, token := range msg.Recipients {
		if err := s.SendToToken(ctx, token, payload, 0); err != nil {
			return err
		}
	}
	return nil
}

// SendToToken delivers payload directly to a single Apple hex device token via APNs HTTP/2.
// Returns ErrDeviceUnregistered when APNs responds with HTTP 410 or BadDeviceToken/DeviceTokenNotForTopic,
// and ErrPushPayloadTooLarge when the APNs envelope exceeds 4,096 bytes or APNs returns HTTP 413.
func (s *APNSSender) SendToToken(ctx context.Context, deviceToken string, payload PushPayload, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cleanToken, err := validateAPNSDeviceToken(deviceToken)
	if err != nil {
		return err
	}
	if _, err := payload.MarshalBounded(); err != nil {
		return err
	}

	bodyBytes := buildAPNSRequestBody(payload)
	if len(bodyBytes) > MaxPushPayloadBytes {
		return fmt.Errorf("%w: apns envelope got %d bytes", ErrPushPayloadTooLarge, len(bodyBytes))
	}

	jwtToken := s.providerJWT()
	endpoint := fmt.Sprintf("%s/3/device/%s", s.cfg.BaseURL, cleanToken)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	req.Header.Set("Authorization", "bearer "+jwtToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("apns-topic", s.cfg.BundleID)
	req.Header.Set("apns-push-type", "alert")
	req.Header.Set("apns-priority", apnsPriorityHeader(payload.Priority))
	if ttl > 0 {
		exp := s.cfg.Now().UTC().Add(ttl).Unix()
		req.Header.Set("apns-expiration", strconv.FormatInt(exp, 10))
	}
	if collapseID := sanitizeAPNSCollapseID(payload.Tag); collapseID != "" {
		req.Header.Set("apns-collapse-id", collapseID)
	}

	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("notifications: apns request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorResponseBytes))
		return nil
	}

	snippet := readBoundedErrorBody(resp.Body, jwtToken, cleanToken)
	if isAPNSUnregisteredResponse(resp.StatusCode, snippet) {
		return fmt.Errorf("%w: apns status %d: %s", ErrDeviceUnregistered, resp.StatusCode, snippet)
	}
	if resp.StatusCode == http.StatusRequestEntityTooLarge {
		return fmt.Errorf("%w: apns status 413: %s", ErrPushPayloadTooLarge, snippet)
	}
	return fmt.Errorf("notifications: apns returned HTTP %d: %s", resp.StatusCode, snippet)
}

func (s *APNSSender) providerJWT() string {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.cfg.Now().UTC()
	if s.cachedJWT != "" && now.Sub(s.jwtIssuedAt) < apnsJWTRefreshWindow {
		return s.cachedJWT
	}
	s.cachedJWT = signAPNSJWT(s.cfg.TeamID, s.cfg.KeyID, s.key, now)
	s.jwtIssuedAt = now
	return s.cachedJWT
}

func signAPNSJWT(teamID, keyID string, priv *ecdsa.PrivateKey, now time.Time) string {
	header, _ := json.Marshal(struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}{
		Alg: "ES256",
		Kid: keyID,
	})
	claims, _ := json.Marshal(struct {
		Iss string `json:"iss"`
		Iat int64  `json:"iat"`
	}{
		Iss: teamID,
		Iat: now.Unix(),
	})
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." +
		base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signingInput))

	r, sVal, _ := ecdsa.Sign(rand.Reader, priv, digest[:])
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	sVal.FillBytes(sig[32:])

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func parseAPNSPrivateKeyPEM(pemStr string) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, fmt.Errorf("%w: invalid PEM private key", ErrInvalidAPNSConfig)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid PKCS8 .p8 private key: %w", ErrInvalidAPNSConfig, err)
	}
	ecKey, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || ecKey.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%w: .p8 private key must be ECDSA P-256", ErrInvalidAPNSConfig)
	}
	return ecKey, nil
}

func validateAPNSDeviceToken(raw string) (string, error) {
	clean := strings.ToLower(strings.TrimSpace(raw))
	if len(clean) < minAPNSTokenHexLen || len(clean) > maxAPNSTokenHexLen || len(clean)%2 != 0 {
		return "", fmt.Errorf("%w: APNs device token must be a valid hex string (32..256 chars)", ErrInvalidPushSubscription)
	}
	if _, err := hex.DecodeString(clean); err != nil {
		return "", fmt.Errorf("%w: APNs device token must be hexadecimal", ErrInvalidPushSubscription)
	}
	return clean, nil
}

func buildAPNSRequestBody(p PushPayload) []byte {
	clickPath := p.ClickPath
	if clickPath == "" {
		clickPath = "/"
	}
	category := p.Category
	if category == "" {
		category = "system"
	}
	threadID := p.Tag
	if threadID == "" {
		threadID = category
	}

	aps := map[string]any{
		"alert": map[string]string{
			"title": p.Title,
			"body":  p.Body,
		},
		"sound":           "default",
		"mutable-content": 1,
		"category":        category,
		"thread-id":       threadID,
	}
	if p.BadgeCount != nil {
		aps["badge"] = *p.BadgeCount
	}

	envelope := map[string]any{
		"aps":            aps,
		"v":              1,
		"notificationId": p.NotificationID,
		"category":       category,
		"clickPath":      clickPath,
		"priority":       string(p.Priority),
	}
	if p.IconURL != "" {
		envelope["iconUrl"] = p.IconURL
	}
	if p.ImageURL != "" {
		envelope["imageUrl"] = p.ImageURL
	}
	if p.ReceiptToken != "" {
		envelope["receiptToken"] = p.ReceiptToken
	}
	raw, _ := json.Marshal(envelope)
	return raw
}

func apnsPriorityHeader(p Priority) string {
	if p == PriorityHigh || p == PriorityCritical {
		return "10"
	}
	return "5"
}

func sanitizeAPNSCollapseID(tag string) string {
	clean := strings.TrimSpace(tag)
	if clean == "" || hasASCIIControl(clean) {
		return ""
	}
	if len(clean) > maxAPNSCollapseIDBytes {
		return clean[:maxAPNSCollapseIDBytes]
	}
	return clean
}

func isAPNSUnregisteredResponse(statusCode int, body string) bool {
	if statusCode == http.StatusGone {
		return true
	}
	if statusCode != http.StatusBadRequest {
		return false
	}
	var apnsErr struct {
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal([]byte(body), &apnsErr); err == nil {
		switch apnsErr.Reason {
		case "BadDeviceToken", "DeviceTokenNotForTopic", "Unregistered":
			return true
		}
	}
	return false
}
