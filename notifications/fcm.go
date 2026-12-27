// SPDX-License-Identifier: MIT

package notifications

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	defaultFCMBaseURL       = "https://fcm.googleapis.com"
	defaultFCMOAuthEndpoint = "https://oauth2.googleapis.com/token"
	defaultFCMScope         = "https://www.googleapis.com/auth/firebase.messaging"
	defaultFCMTimeout       = 15 * time.Second
	fcmTokenRefreshBuffer   = 2 * time.Minute
)

// FCMTokenProvider supplies a short-lived OAuth2 bearer access token for FCM HTTP v1.
type FCMTokenProvider func(ctx context.Context) (string, error)

// FCMConfig configures the pure-stdlib Firebase Cloud Messaging HTTP v1 sender.
type FCMConfig struct {
	// ProjectID is the Firebase / GCP project identifier.
	ProjectID string
	// BaseURL optionally overrides "https://fcm.googleapis.com" (useful for testing).
	BaseURL string
	// TokenProvider returns a valid OAuth2 access token with firebase.messaging scope.
	TokenProvider FCMTokenProvider
	// HTTPClient optionally overrides the no-redirect default HTTP client.
	HTTPClient HTTPClient
	// Timeout controls the default HTTP client timeout when HTTPClient is nil (default 15s).
	Timeout time.Duration
}

// FCMSender delivers push messages to Android, iOS, and Web clients via Firebase HTTP v1.
type FCMSender struct {
	cfg FCMConfig
}

var _ Sender = (*FCMSender)(nil)

// NewFCMSender validates cfg and builds a Firebase Cloud Messaging HTTP v1 sender.
func NewFCMSender(cfg FCMConfig) (*FCMSender, error) {
	cfg.ProjectID = strings.TrimSpace(cfg.ProjectID)
	if cfg.ProjectID == "" || hasASCIIControl(cfg.ProjectID) || strings.ContainsAny(cfg.ProjectID, "/\\? ") {
		return nil, fmt.Errorf("%w: project ID is required and must be URL-safe", ErrInvalidFCMConfig)
	}
	if cfg.TokenProvider == nil {
		return nil, fmt.Errorf("%w: token provider is required", ErrInvalidFCMConfig)
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = defaultFCMBaseURL
	}
	if err := validateHTTPURL(baseURL, false); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidFCMConfig, err)
	}
	cfg.BaseURL = baseURL
	if cfg.HTTPClient == nil {
		timeout := cfg.Timeout
		if timeout <= 0 {
			timeout = defaultFCMTimeout
		}
		cfg.HTTPClient = newNoRedirectHTTPClient(timeout)
	}
	return &FCMSender{cfg: cfg}, nil
}

// Channel identifies this sender as ChannelPush inside notifications.Broker.
func (s *FCMSender) Channel() Channel {
	return ChannelPush
}

// Send dispatches msg via notifications.Broker where each entry in msg.Recipients is an FCM token.
func (s *FCMSender) Send(ctx context.Context, msg Message) error {
	return dispatchPushMessage(ctx, msg, s.SendToToken)
}

// SendToToken sends payload to a single FCM registration token via FCM HTTP v1.
// Returns ErrDeviceUnregistered when FCM reports UNREGISTERED or an invalid registration token.
func (s *FCMSender) SendToToken(ctx context.Context, token string, payload PushPayload) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cleanToken := strings.TrimSpace(token)
	if cleanToken == "" || hasASCIIControl(cleanToken) {
		return fmt.Errorf("%w: empty or malformed FCM token", ErrInvalidPushSubscription)
	}
	if _, err := payload.MarshalBounded(); err != nil {
		return err
	}
	accessToken, err := s.cfg.TokenProvider(ctx)
	if err != nil {
		return fmt.Errorf("notifications: fcm token provider failed: %w", err)
	}
	accessToken = strings.TrimSpace(accessToken)
	if accessToken == "" || hasASCIIControl(accessToken) {
		return fmt.Errorf("%w: token provider returned empty or invalid bearer token", ErrInvalidFCMConfig)
	}

	bodyBytes := buildFCMRequestBody(cleanToken, payload)
	endpoint := fmt.Sprintf("%s/v1/projects/%s/messages:send", s.cfg.BaseURL, s.cfg.ProjectID)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("notifications: fcm request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorResponseBytes))
		return nil
	}

	snippet := readBoundedErrorBody(resp.Body, accessToken, cleanToken)
	if isFCMUnregisteredResponse(resp.StatusCode, snippet) {
		return fmt.Errorf("%w: fcm status %d: %s", ErrDeviceUnregistered, resp.StatusCode, snippet)
	}
	return fmt.Errorf("notifications: fcm returned HTTP %d: %s", resp.StatusCode, snippet)
}

func buildFCMRequestBody(token string, p PushPayload) []byte {
	p = normalizePushPayload(p)
	clickPath := p.ClickPath
	if clickPath == "" {
		clickPath = "/"
	}
	category := p.Category
	if category == "" {
		category = "system"
	}
	if p.Priority == "" {
		p.Priority = PriorityNormal
	}
	data := map[string]string{
		"v":              "1",
		"notificationId": p.NotificationID,
		"category":       category,
		"clickPath":      clickPath,
		"priority":       string(p.Priority),
	}
	if p.Tag != "" {
		data["tag"] = p.Tag
	}
	if p.ReceiptToken != "" {
		data["receiptToken"] = p.ReceiptToken
	}
	if p.BadgeCount != nil {
		data["badgeCount"] = strconv.Itoa(*p.BadgeCount)
	}

	androidPriority := "NORMAL"
	if p.Priority == PriorityHigh || p.Priority == PriorityCritical {
		androidPriority = "HIGH"
	}
	aps := map[string]any{
		"mutable-content": 1,
		"sound":           "default",
	}
	if p.BadgeCount != nil {
		aps["badge"] = *p.BadgeCount
	}

	envelope := map[string]any{
		"message": map[string]any{
			"token": token,
			"notification": map[string]any{
				"title": p.Title,
				"body":  p.Body,
				"image": p.ImageURL,
			},
			"data": data,
			"android": map[string]any{
				"priority": androidPriority,
				"notification": map[string]any{
					"channel_id": category,
					"tag":        p.Tag,
				},
			},
			"apns": map[string]any{
				"payload": map[string]any{
					"aps": aps,
				},
			},
			"webpush": map[string]any{
				"headers": map[string]string{
					"Urgency": pushUrgencyHeader(p.Priority),
				},
				"notification": buildFCMWebPushNotification(p),
				"fcm_options": map[string]string{
					"link": clickPath,
				},
			},
		},
	}
	raw, _ := json.Marshal(envelope)
	return raw
}

func buildFCMWebPushNotification(p PushPayload) map[string]any {
	n := map[string]any{
		"title": p.Title,
		"body":  p.Body,
	}
	if p.IconURL != "" {
		n["icon"] = p.IconURL
	}
	if p.BadgeURL != "" {
		n["badge"] = p.BadgeURL
	}
	if p.ImageURL != "" {
		n["image"] = p.ImageURL
	}
	if p.Tag != "" {
		n["tag"] = p.Tag
	}
	return n
}

func isFCMUnregisteredResponse(statusCode int, body string) bool {
	if statusCode == http.StatusNotFound {
		return true
	}
	upper := strings.ToUpper(body)
	return strings.Contains(upper, "UNREGISTERED") ||
		(statusCode == http.StatusBadRequest && strings.Contains(upper, "REGISTRATION TOKEN"))
}

// ServiceAccountTokenConfig configures pure-stdlib Google OAuth2 JWT token exchange for FCM HTTP v1.
type ServiceAccountTokenConfig struct {
	ClientEmail   string
	PrivateKeyPEM string
	TokenURL      string
	Scope         string
	HTTPClient    HTTPClient
	Now           func() time.Time
}

// NewServiceAccountTokenProvider constructs a thread-safe cached FCMTokenProvider using
// RS256 JWT assertion exchange against Google's OAuth2 token endpoint with zero external dependencies.
func NewServiceAccountTokenProvider(cfg ServiceAccountTokenConfig) (FCMTokenProvider, error) {
	cfg.ClientEmail = strings.TrimSpace(cfg.ClientEmail)
	if cfg.ClientEmail == "" || hasASCIIControl(cfg.ClientEmail) {
		return nil, fmt.Errorf("%w: client email is required", ErrInvalidFCMConfig)
	}
	privKey, err := parseRSAPrivateKeyPEM(cfg.PrivateKeyPEM)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.TokenURL) == "" {
		cfg.TokenURL = defaultFCMOAuthEndpoint
	}
	if err := validateHTTPURL(cfg.TokenURL, false); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidFCMConfig, err)
	}
	if strings.TrimSpace(cfg.Scope) == "" {
		cfg.Scope = defaultFCMScope
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = newNoRedirectHTTPClient(defaultFCMTimeout)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	var (
		sem         = make(chan struct{}, 1)
		cachedToken string
		expiresAt   time.Time
	)

	return func(ctx context.Context) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		case <-ctx.Done():
			return "", ctx.Err()
		}

		now := cfg.Now().UTC()
		if cachedToken != "" && now.Add(fcmTokenRefreshBuffer).Before(expiresAt) {
			return cachedToken, nil
		}
		token, ttl, err := exchangeOAuthToken(ctx, cfg, privKey, now)
		if err != nil {
			return "", err
		}
		cachedToken = token
		expiresAt = now.Add(ttl)
		return cachedToken, nil
	}, nil
}

func exchangeOAuthToken(ctx context.Context, cfg ServiceAccountTokenConfig, privKey *rsa.PrivateKey, now time.Time) (string, time.Duration, error) {
	assertion, err := signRS256JWT(cfg.ClientEmail, cfg.Scope, cfg.TokenURL, privKey, now)
	if err != nil {
		return "", 0, err
	}
	form := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {assertion},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, fmt.Errorf("fcm: build oauth token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := cfg.HTTPClient.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return "", 0, fmt.Errorf("notifications: oauth token exchange returned HTTP %d: %s", resp.StatusCode, readBoundedErrorBody(resp.Body, assertion))
	}
	var tokenResp struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxErrorResponseBytes)).Decode(&tokenResp); err != nil {
		return "", 0, err
	}
	if strings.TrimSpace(tokenResp.AccessToken) == "" {
		return "", 0, fmt.Errorf("%w: oauth token response missing access_token", ErrInvalidFCMConfig)
	}
	ttl := time.Duration(tokenResp.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = time.Hour
	}
	return tokenResp.AccessToken, ttl, nil
}

func parseRSAPrivateKeyPEM(pemStr string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, fmt.Errorf("%w: invalid PEM private key", ErrInvalidFCMConfig)
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if rsaKey, ok := key.(*rsa.PrivateKey); ok {
			return rsaKey, nil
		}
		return nil, fmt.Errorf("%w: PKCS8 key is not RSA", ErrInvalidFCMConfig)
	}
	rsaKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid RSA private key: %w", ErrInvalidFCMConfig, err)
	}
	return rsaKey, nil
}

func signRS256JWT(clientEmail, scope, audience string, priv *rsa.PrivateKey, now time.Time) (string, error) {
	header := `{"alg":"RS256","typ":"JWT"}`
	claims, _ := json.Marshal(struct {
		Iss   string `json:"iss"`
		Scope string `json:"scope"`
		Aud   string `json:"aud"`
		Iat   int64  `json:"iat"`
		Exp   int64  `json:"exp"`
	}{
		Iss:   clientEmail,
		Scope: scope,
		Aud:   audience,
		Iat:   now.Unix(),
		Exp:   now.Add(time.Hour).Unix(),
	})
	signingInput := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." +
		base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(nil, priv, crypto.SHA256, digest[:])
	if err != nil {
		// Without this check a failed signature sent "<jwt>." to the token
		// endpoint and surfaced as a confusing OAuth error.
		return "", fmt.Errorf("fcm: sign service-account assertion: %w", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}
