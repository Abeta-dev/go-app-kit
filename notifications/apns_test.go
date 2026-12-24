// SPDX-License-Identifier: MIT

package notifications

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func generateTestP8Key(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal PKCS8: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	return priv, string(pemBytes)
}

func TestNewAPNSSender_Validation(t *testing.T) {
	_, p8PEM := generateTestP8Key(t)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	rsaDER, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatalf("marshal RSA PKCS8: %v", err)
	}
	rsaPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaDER}))

	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-384 key: %v", err)
	}
	p384DER, err := x509.MarshalPKCS8PrivateKey(p384Key)
	if err != nil {
		t.Fatalf("marshal P-384 PKCS8: %v", err)
	}
	p384PEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p384DER}))

	badPKCS8PEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not-der")}))

	tests := []struct {
		name string
		cfg  APNSConfig
	}{
		{name: "missing team ID", cfg: APNSConfig{KeyID: "KEY1234567", BundleID: "dev.abeta.app", PrivateKeyPEM: p8PEM}},
		{name: "control char team ID", cfg: APNSConfig{TeamID: "TEAM\n123", KeyID: "KEY1234567", BundleID: "dev.abeta.app", PrivateKeyPEM: p8PEM}},
		{name: "missing key ID", cfg: APNSConfig{TeamID: "TEAM123456", BundleID: "dev.abeta.app", PrivateKeyPEM: p8PEM}},
		{name: "missing bundle ID", cfg: APNSConfig{TeamID: "TEAM123456", KeyID: "KEY1234567", PrivateKeyPEM: p8PEM}},
		{name: "invalid PEM", cfg: APNSConfig{TeamID: "TEAM123456", KeyID: "KEY1234567", BundleID: "dev.abeta.app", PrivateKeyPEM: "not-a-pem"}},
		{name: "invalid PKCS8 bytes", cfg: APNSConfig{TeamID: "TEAM123456", KeyID: "KEY1234567", BundleID: "dev.abeta.app", PrivateKeyPEM: badPKCS8PEM}},
		{name: "non-ECDSA key", cfg: APNSConfig{TeamID: "TEAM123456", KeyID: "KEY1234567", BundleID: "dev.abeta.app", PrivateKeyPEM: rsaPEM}},
		{name: "wrong curve P-384", cfg: APNSConfig{TeamID: "TEAM123456", KeyID: "KEY1234567", BundleID: "dev.abeta.app", PrivateKeyPEM: p384PEM}},
		{name: "bad base URL", cfg: APNSConfig{TeamID: "TEAM123456", KeyID: "KEY1234567", BundleID: "dev.abeta.app", PrivateKeyPEM: p8PEM, BaseURL: "ftp://bad.apple.com"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewAPNSSender(tc.cfg); !errors.Is(err, ErrInvalidAPNSConfig) {
				t.Fatalf("expected ErrInvalidAPNSConfig, got %v", err)
			}
		})
	}

	prod, err := NewAPNSSender(APNSConfig{
		TeamID:        "TEAM123456",
		KeyID:         "KEY1234567",
		BundleID:      "dev.abeta.app",
		PrivateKeyPEM: p8PEM,
	})
	if err != nil {
		t.Fatalf("expected prod sender, got %v", err)
	}
	if prod.cfg.BaseURL != APNSProductionBaseURL || prod.Channel() != ChannelPush {
		t.Fatalf("unexpected prod config: %q / %q", prod.cfg.BaseURL, prod.Channel())
	}

	sandbox, err := NewAPNSSender(APNSConfig{
		TeamID:        "TEAM123456",
		KeyID:         "KEY1234567",
		BundleID:      "dev.abeta.app",
		PrivateKeyPEM: p8PEM,
		Sandbox:       true,
		Timeout:       5 * time.Second,
	})
	if err != nil {
		t.Fatalf("expected sandbox sender, got %v", err)
	}
	if sandbox.cfg.BaseURL != APNSSandboxBaseURL {
		t.Fatalf("expected sandbox URL, got %q", sandbox.cfg.BaseURL)
	}
}

func TestAPNSSender_SendToToken_JWTCacheAndRotation(t *testing.T) {
	priv, p8PEM := generateTestP8Key(t)
	validToken := strings.Repeat("a1b2c3d4", 8) // 64 hex chars

	var (
		seenAuths  []string
		seenPath   string
		seenTopic  string
		seenType   string
		seenPrio   string
		seenExp    string
		seenColl   string
		seenBody   map[string]any
		reqCounter atomic.Int32
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCounter.Add(1)
		seenAuths = append(seenAuths, r.Header.Get("Authorization"))
		seenPath = r.URL.Path
		seenTopic = r.Header.Get("apns-topic")
		seenType = r.Header.Get("apns-push-type")
		seenPrio = r.Header.Get("apns-priority")
		seenExp = r.Header.Get("apns-expiration")
		seenColl = r.Header.Get("apns-collapse-id")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &seenBody)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	clock := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	sender, err := NewAPNSSender(APNSConfig{
		TeamID:        "TEAM123456",
		KeyID:         "KEY1234567",
		BundleID:      "dev.abeta.kmp",
		PrivateKeyPEM: p8PEM,
		BaseURL:       srv.URL,
		HTTPClient:    srv.Client(),
		Now:           func() time.Time { return clock },
	})
	if err != nil {
		t.Fatalf("NewAPNSSender: %v", err)
	}

	badge := 4
	payload := PushPayload{
		NotificationID: "notif-apns-1",
		Category:       "approvals",
		Title:          "PO #4821 Approved",
		Body:           "Tap to view approval details.",
		ClickPath:      "/orders/PO-4821",
		Tag:            strings.Repeat("x", 80), // truncated to 64 bytes
		IconURL:        "https://cdn.abeta.dev/icon.png",
		ImageURL:       "https://cdn.abeta.dev/preview.png",
		ReceiptToken:   "rcpt-1",
		BadgeCount:     &badge,
		Priority:       PriorityHigh,
	}

	if err := sender.SendToToken(context.Background(), strings.ToUpper(validToken), payload, 5*time.Minute); err != nil {
		t.Fatalf("first SendToToken failed: %v", err)
	}

	if seenPath != "/3/device/"+validToken {
		t.Fatalf("unexpected path: %q", seenPath)
	}
	if seenTopic != "dev.abeta.kmp" || seenType != "alert" || seenPrio != "10" || seenExp == "" {
		t.Fatalf("unexpected headers: topic=%q type=%q prio=%q exp=%q", seenTopic, seenType, seenPrio, seenExp)
	}
	if len(seenColl) != maxAPNSCollapseIDBytes {
		t.Fatalf("expected collapse-id len %d, got %d", maxAPNSCollapseIDBytes, len(seenColl))
	}
	apsMap, _ := seenBody["aps"].(map[string]any)
	if apsMap["badge"] != float64(4) || apsMap["mutable-content"] != float64(1) {
		t.Fatalf("unexpected aps map: %#v", apsMap)
	}

	// Verify ES256 JWT cryptographic signature against public key.
	jwtParts := strings.Split(strings.TrimPrefix(seenAuths[0], "bearer "), ".")
	if len(jwtParts) != 3 {
		t.Fatalf("expected 3 JWT parts, got %d", len(jwtParts))
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(jwtParts[2])
	if err != nil || len(sigBytes) != 64 {
		t.Fatalf("invalid ES256 sig bytes: err=%v len=%d", err, len(sigBytes))
	}
	digest := sha256.Sum256([]byte(jwtParts[0] + "." + jwtParts[1]))
	rInt := new(big.Int).SetBytes(sigBytes[:32])
	sInt := new(big.Int).SetBytes(sigBytes[32:])
	if !ecdsa.Verify(&priv.PublicKey, digest[:], rInt, sInt) {
		t.Fatalf("APNs ES256 JWT signature failed verification")
	}

	// Second call within 45 min reuses exact cached JWT and short collapse-id.
	clock = clock.Add(20 * time.Minute)
	if err := sender.SendToToken(context.Background(), validToken, PushPayload{Title: "Normal", Body: "Cached JWT", Tag: "order-42"}, 0); err != nil {
		t.Fatalf("second SendToToken failed: %v", err)
	}
	if seenAuths[1] != seenAuths[0] {
		t.Fatalf("expected cached JWT within 45m window")
	}
	if seenPrio != "5" || seenColl != "order-42" {
		t.Fatalf("expected normal priority 5 and collapse-id order-42, got prio=%q coll=%q", seenPrio, seenColl)
	}

	// Third call after 45 min rotates JWT.
	clock = clock.Add(30 * time.Minute)
	if err := sender.SendToToken(context.Background(), validToken, PushPayload{Title: "Rotated", Body: "Fresh JWT"}, 0); err != nil {
		t.Fatalf("third SendToToken failed: %v", err)
	}
	if seenAuths[2] == seenAuths[0] {
		t.Fatalf("expected JWT rotation after 45m window")
	}
	if reqCounter.Load() != 3 {
		t.Fatalf("expected 3 requests, got %d", reqCounter.Load())
	}
}

func TestAPNSSender_BrokerSend_ErrorsAndStatusMapping(t *testing.T) {
	_, p8PEM := generateTestP8Key(t)
	validToken := strings.Repeat("deadbeef", 8)

	statusToReturn := http.StatusOK
	bodyToReturn := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(statusToReturn)
		_, _ = w.Write([]byte(bodyToReturn))
	}))
	defer srv.Close()

	sender, err := NewAPNSSender(APNSConfig{
		TeamID:        "TEAM123456",
		KeyID:         "KEY1234567",
		BundleID:      "dev.abeta.kmp",
		PrivateKeyPEM: p8PEM,
		BaseURL:       srv.URL,
		HTTPClient:    srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewAPNSSender: %v", err)
	}

	// Context cancellation & empty recipients in Send.
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sender.Send(canceled, Message{Recipients: []string{validToken}, Title: "Hi"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from Send, got %v", err)
	}
	if err := sender.Send(context.Background(), Message{Title: "Hi"}); !errors.Is(err, ErrEmptyRecipients) {
		t.Fatalf("expected ErrEmptyRecipients, got %v", err)
	}
	if err := sender.SendToToken(canceled, validToken, PushPayload{Title: "Hi"}, 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from SendToToken, got %v", err)
	}

	// Invalid device tokens.
	for _, bad := range []string{"", "short", "zzzz" + strings.Repeat("a", 60), strings.Repeat("a", 63)} {
		if err := sender.SendToToken(context.Background(), bad, PushPayload{Title: "Hi"}, 0); !errors.Is(err, ErrInvalidPushSubscription) {
			t.Fatalf("token %q: expected ErrInvalidPushSubscription, got %v", bad, err)
		}
	}

	// Invalid payload & APNs envelope > 4096 bytes.
	if err := sender.SendToToken(context.Background(), validToken, PushPayload{Title: ""}, 0); !errors.Is(err, ErrInvalidPushSubscription) {
		t.Fatalf("expected ErrInvalidPushSubscription for empty title, got %v", err)
	}
	// Fits canonical PushPayload (<4096) but overflows APNs envelope due to aps wrapper fields.
	nearLimit := PushPayload{
		NotificationID: "n-big",
		Category:       "updates",
		Title:          "Big",
		Body:           strings.Repeat("b", 3930),
		ClickPath:      "/big",
		Tag:            "big-tag",
	}
	if err := sender.SendToToken(context.Background(), validToken, nearLimit, 0); !errors.Is(err, ErrPushPayloadTooLarge) {
		t.Fatalf("expected ErrPushPayloadTooLarge for APNs envelope overflow, got %v", err)
	}

	// Send via Broker path success and error propagation.
	if err := sender.Send(context.Background(), Message{
		ID:         "m-1",
		Title:      "Hello iOS",
		Body:       "Direct APNs",
		Recipients: []string{validToken},
		Metadata:   map[string]string{"category": "security", "click_path": "/security"},
	}); err != nil {
		t.Fatalf("Send failed: %v", err)
	}
	if err := sender.Send(context.Background(), Message{
		ID:         "m-2",
		Title:      "Bad token",
		Recipients: []string{"invalid"},
	}); !errors.Is(err, ErrInvalidPushSubscription) {
		t.Fatalf("expected Send error propagation, got %v", err)
	}

	// HTTP 410 Unregistered.
	statusToReturn = http.StatusGone
	bodyToReturn = `{"reason":"Unregistered","timestamp":1734000000000}`
	if err := sender.SendToToken(context.Background(), validToken, PushPayload{Title: "Gone"}, 0); !errors.Is(err, ErrDeviceUnregistered) {
		t.Fatalf("expected ErrDeviceUnregistered for 410, got %v", err)
	}

	// HTTP 400 BadDeviceToken -> ErrDeviceUnregistered.
	statusToReturn = http.StatusBadRequest
	bodyToReturn = `{"reason":"BadDeviceToken"}`
	if err := sender.SendToToken(context.Background(), validToken, PushPayload{Title: "Bad"}, 0); !errors.Is(err, ErrDeviceUnregistered) {
		t.Fatalf("expected ErrDeviceUnregistered for 400 BadDeviceToken, got %v", err)
	}

	// HTTP 400 other reason -> generic error (not ErrDeviceUnregistered).
	statusToReturn = http.StatusBadRequest
	bodyToReturn = `{"reason":"BadTopic"}`
	if err := sender.SendToToken(context.Background(), validToken, PushPayload{Title: "BadTopic"}, 0); err == nil || errors.Is(err, ErrDeviceUnregistered) {
		t.Fatalf("expected non-unregistered error for BadTopic, got %v", err)
	}

	// HTTP 413 PayloadTooLarge.
	statusToReturn = http.StatusRequestEntityTooLarge
	bodyToReturn = `{"reason":"PayloadTooLarge"}`
	if err := sender.SendToToken(context.Background(), validToken, PushPayload{Title: "413"}, 0); !errors.Is(err, ErrPushPayloadTooLarge) {
		t.Fatalf("expected ErrPushPayloadTooLarge for 413, got %v", err)
	}

	// HTTP 500 redacts device token & bearer JWT.
	statusToReturn = http.StatusInternalServerError
	bodyToReturn = "boom for token " + validToken
	err = sender.SendToToken(context.Background(), validToken, PushPayload{Title: "500"}, 0)
	if err == nil || strings.Contains(err.Error(), validToken) {
		t.Fatalf("expected redacted 500 error, got %v", err)
	}

	// Transport failure.
	brokenSender, err := NewAPNSSender(APNSConfig{
		TeamID:        "TEAM123456",
		KeyID:         "KEY1234567",
		BundleID:      "dev.abeta.kmp",
		PrivateKeyPEM: p8PEM,
		BaseURL:       srv.URL,
		HTTPClient:    roundTripperFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("dial tcp failed") }),
	})
	if err != nil {
		t.Fatalf("NewAPNSSender broken: %v", err)
	}
	if err := brokenSender.SendToToken(context.Background(), validToken, PushPayload{Title: "Net"}, 0); err == nil {
		t.Fatalf("expected network error")
	}
}

func TestPushDispatcher_APNSRoutingAndAutoPruning(t *testing.T) {
	_, p8PEM := generateTestP8Key(t)
	tokOK := strings.Repeat("11", 32)
	tokGone := strings.Repeat("22", 32)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, tokGone) {
			w.WriteHeader(http.StatusGone)
			_, _ = w.Write([]byte(`{"reason":"Unregistered"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	apnsSender, err := NewAPNSSender(APNSConfig{
		TeamID:        "TEAM123456",
		KeyID:         "KEY1234567",
		BundleID:      "dev.abeta.kmp",
		PrivateKeyPEM: p8PEM,
		BaseURL:       srv.URL,
		HTTPClient:    srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewAPNSSender: %v", err)
	}

	store := NewMemoryPushDeviceStore()
	_, _ = store.UpsertDevice(context.Background(), PushDevice{
		TenantID:  "t1",
		UserID:    "u1",
		DeviceID:  "ios-1",
		Transport: PushTransportAPNSIOS,
		Platform:  PushPlatformIOS,
		Token:     tokOK,
	})
	_, _ = store.UpsertDevice(context.Background(), PushDevice{
		TenantID:  "t1",
		UserID:    "u1",
		DeviceID:  "ios-2",
		Transport: PushTransportAPNSIOS,
		Platform:  PushPlatformIOS,
		Token:     tokGone,
	})

	// Without APNs sender configured -> ErrNoSenderRegistered.
	noAPNS := NewPushDispatcher(store, nil, nil)
	resNo, errNo := noAPNS.Dispatch(context.Background(), "t1", "u1", PushPayload{Title: "Hi"})
	if !errors.Is(errNo, ErrNoSenderRegistered) || resNo.Failed != 2 {
		t.Fatalf("expected ErrNoSenderRegistered for 2 devices, got res=%+v err=%v", resNo, errNo)
	}

	// With APNs sender configured -> 1 sent, 1 pruned.
	dispatcher := NewPushDispatcher(store, nil, nil, WithPushAPNS(apnsSender))
	res, err := dispatcher.Dispatch(context.Background(), "t1", "u1", PushPayload{Title: "Invoice Paid"})
	if err != nil || res.Sent != 1 || res.Pruned != 1 || res.Failed != 0 {
		t.Fatalf("unexpected APNs dispatch result: res=%+v err=%v", res, err)
	}

	remaining, _ := store.ListActiveDevices(context.Background(), "t1", "u1")
	if len(remaining) != 1 || remaining[0].DeviceID != "ios-1" {
		t.Fatalf("expected only ios-1 active after pruning, got %+v", remaining)
	}

	// Unsupported transport returned from a legacy/corrupt store falls through to default branch -> ErrNoSenderRegistered.
	unknownDisp := NewPushDispatcher(unsortedDeviceStore{
		devices: []PushDevice{{
			TenantID:  "t1",
			UserID:    "u2",
			DeviceID:  "custom-1",
			Transport: PushTransport("custom_unknown"),
			Platform:  PushPlatformDesktop,
			Token:     "tok-custom",
		}},
	}, nil, nil, WithPushAPNS(apnsSender))
	resUnk, errUnk := unknownDisp.Dispatch(context.Background(), "t1", "u2", PushPayload{Title: "Unknown"})
	if !errors.Is(errUnk, ErrNoSenderRegistered) || resUnk.Failed != 1 {
		t.Fatalf("expected ErrNoSenderRegistered for unknown transport, got res=%+v err=%v", resUnk, errUnk)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) Do(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestAPNSSender_SendToToken_SanitizesPushPayloadAssetURLs(t *testing.T) {
	_, p8PEM := generateTestP8Key(t)
	validToken := strings.Repeat("a1b2c3d4", 8)

	var seenBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		seenBody = nil
		_ = json.Unmarshal(raw, &seenBody)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sender, err := NewAPNSSender(APNSConfig{
		TeamID:        "TEAM123456",
		KeyID:         "KEY1234567",
		BundleID:      "dev.abeta.kmp",
		PrivateKeyPEM: p8PEM,
		BaseURL:       srv.URL,
		HTTPClient:    srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewAPNSSender: %v", err)
	}

	unsafeVectors := []string{
		"/icons/logo.svg",
		"https://cdn.abeta.dev/logo.svgz",
		"javascript:alert(1)",
		"data:image/png;base64,iVBORw0KGgo=",
		"http://cdn.abeta.dev/insecure.png",
		"//evil.com/icon.png",
	}
	for _, unsafeURL := range unsafeVectors {
		err := sender.SendToToken(context.Background(), validToken, PushPayload{
			Title:    "Unsafe Asset",
			Body:     "Must be stripped",
			IconURL:  unsafeURL,
			BadgeURL: unsafeURL,
			ImageURL: unsafeURL,
		}, 0)
		if err != nil {
			t.Fatalf("SendToToken(%q) unexpected error: %v", unsafeURL, err)
		}
		if _, exists := seenBody["iconUrl"]; exists {
			t.Fatalf("expected unsafe iconUrl %q to be stripped, got %#v", unsafeURL, seenBody["iconUrl"])
		}
		if _, exists := seenBody["imageUrl"]; exists {
			t.Fatalf("expected unsafe imageUrl %q to be stripped, got %#v", unsafeURL, seenBody["imageUrl"])
		}
	}

	err = sender.SendToToken(context.Background(), validToken, PushPayload{
		Title:    "Valid Asset",
		Body:     "Must pass through",
		IconURL:  "  https://cdn.abeta.dev/icon.png  ",
		ImageURL: "https://cdn.abeta.dev/image.png",
	}, 0)
	if err != nil {
		t.Fatalf("SendToToken valid unexpected error: %v", err)
	}
	if seenBody["iconUrl"] != "https://cdn.abeta.dev/icon.png" {
		t.Fatalf("expected trimmed valid iconUrl, got %#v", seenBody["iconUrl"])
	}
	if seenBody["imageUrl"] != "https://cdn.abeta.dev/image.png" {
		t.Fatalf("expected valid imageUrl, got %#v", seenBody["imageUrl"])
	}
}
