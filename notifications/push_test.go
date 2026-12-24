// SPDX-License-Identifier: MIT

package notifications

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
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

	"github.com/abeta-dev/go-libs/urlguard"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) {
	return 0, errors.New("entropy unavailable")
}

type pushMockHTTPClient struct {
	err error
}

func (c *pushMockHTTPClient) Do(*http.Request) (*http.Response, error) {
	return nil, c.err
}

type limitedReader struct {
	remaining int
}

func (r *limitedReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, errors.New("short entropy")
	}
	n := min(len(p), r.remaining)
	for i := 0; i < n; i++ {
		p[i] = byte(i + 1)
	}
	r.remaining -= n
	return n, nil
}

type failingDeviceStore struct {
	listErr error
}

func (f failingDeviceStore) UpsertDevice(context.Context, PushDevice) (PushDevice, error) {
	return PushDevice{}, f.listErr
}

func (f failingDeviceStore) RevokeDevice(context.Context, string, string, string) error {
	return f.listErr
}

func (f failingDeviceStore) ListActiveDevices(context.Context, string, string) ([]PushDevice, error) {
	return nil, f.listErr
}

// decryptRFC8291 verifies interoperability by decrypting an aes128gcm Web Push payload
// using the user-agent's P-256 private key and 16-byte auth secret.
func decryptRFC8291(t *testing.T, body []byte, uaPriv *ecdh.PrivateKey, authSecret []byte) []byte {
	t.Helper()
	require.Greater(t, len(body), 86)
	salt := body[:16]
	rs := binary.BigEndian.Uint32(body[16:20])
	require.Equal(t, uint32(4096), rs)
	idLen := int(body[20])
	require.Equal(t, 65, idLen)
	asPubBytes := body[21 : 21+idLen]
	ciphertext := body[21+idLen:]

	asPub, err := ecdh.P256().NewPublicKey(asPubBytes)
	require.NoError(t, err)
	sharedSecret, err := uaPriv.ECDH(asPub)
	require.NoError(t, err)

	uaPubBytes := uaPriv.PublicKey().Bytes()
	keyInfo := append([]byte("WebPush: info\x00"), uaPubBytes...)
	keyInfo = append(keyInfo, asPubBytes...)

	prkKey, err := hkdf.Extract(sha256.New, sharedSecret, authSecret)
	require.NoError(t, err)
	ikm, err := hkdf.Expand(sha256.New, prkKey, string(keyInfo), 32)
	require.NoError(t, err)

	prk, err := hkdf.Extract(sha256.New, ikm, salt)
	require.NoError(t, err)
	cek, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: aes128gcm\x00", 16)
	require.NoError(t, err)
	nonce, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: nonce\x00", 12)
	require.NoError(t, err)

	block, err := aes.NewCipher(cek)
	require.NoError(t, err)
	gcm, err := cipher.NewGCM(block)
	require.NoError(t, err)

	plainWithDelim, err := gcm.Open(nil, nonce, ciphertext, nil)
	require.NoError(t, err)
	require.NotEmpty(t, plainWithDelim)
	require.Equal(t, byte(0x02), plainWithDelim[len(plainWithDelim)-1])
	return plainWithDelim[:len(plainWithDelim)-1]
}

func makeTestSubscription(t *testing.T, endpoint string) (WebPushSubscription, *ecdh.PrivateKey, []byte) {
	t.Helper()
	uaPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	authSecret := make([]byte, 16)
	_, err = io.ReadFull(rand.Reader, authSecret)
	require.NoError(t, err)
	sub := WebPushSubscription{
		Endpoint: endpoint,
		Keys: WebPushKeys{
			P256DH: base64.RawURLEncoding.EncodeToString(uaPriv.PublicKey().Bytes()),
			Auth:   base64.RawURLEncoding.EncodeToString(authSecret),
		},
	}
	return sub, uaPriv, authSecret
}

func TestPushTypesValidationAndPayloadBounds(t *testing.T) {
	assert.Contains(t, DefaultWebPushAllowedHosts(), "web.push.apple.com")
	assert.Contains(t, DefaultWebPushAllowedHosts(), "fcm.googleapis.com")
	assert.Contains(t, DefaultWebPushAllowedHosts(), "updates.push.services.mozilla.com")

	// ClickPath validation
	assert.NoError(t, ValidateClickPath("/orders/PO-4821?tab=items"))
	assert.ErrorIs(t, ValidateClickPath(""), ErrInvalidClickPath)
	assert.ErrorIs(t, ValidateClickPath("https://evil.example.com"), ErrInvalidClickPath)
	assert.ErrorIs(t, ValidateClickPath("//evil.example.com"), ErrInvalidClickPath)
	assert.ErrorIs(t, ValidateClickPath("/orders\\evil"), ErrInvalidClickPath)
	assert.ErrorIs(t, ValidateClickPath("/orders\nheader"), ErrInvalidClickPath)

	// Endpoint SSRF, HTTPS port 443 & allowlist validation
	_, err := ValidateWebPushEndpoint("https://fcm.googleapis.com/fcm/send/abc", nil)
	assert.NoError(t, err)
	_, err = ValidateWebPushEndpoint("https://fcm.googleapis.com:443/fcm/send/abc", nil)
	assert.NoError(t, err)
	_, err = ValidateWebPushEndpoint("https://fcm.googleapis.com:8443/fcm/send/abc", nil)
	assert.ErrorIs(t, err, ErrInvalidPushEndpoint)
	_, err = ValidateWebPushEndpoint("https://uk.push.apple.com/3/device/abc", nil)
	assert.NoError(t, err)
	_, err = ValidateWebPushEndpoint("https://evil.example.com/push", nil)
	assert.ErrorIs(t, err, ErrInvalidPushEndpoint)
	_, err = ValidateWebPushEndpoint("http://169.254.169.254/latest/meta-data", nil)
	assert.ErrorIs(t, err, ErrInvalidPushEndpoint)
	_, err = ValidateWebPushEndpoint("https://custom.relay.test/send", []string{"", " ", "*"})
	assert.NoError(t, err)

	// Payload normalization & bounds (including BadgeURL and Data)
	badge := 3
	raw, err := (PushPayload{
		NotificationID: "n-1",
		Category:       "approvals",
		Title:          "PO Approved",
		Body:           "Purchase order PO-4821 has been approved.",
		BadgeURL:       "https://cdn.abeta.dev/badge.png",
		BadgeCount:     &badge,
		Actions:        []PushAction{{Action: "open", Title: "Open", ClickPath: "/orders/PO-4821"}},
		Data:           map[string]string{"orderId": "PO-4821"},
	}).MarshalBounded()
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"v":1`)
	assert.Contains(t, string(raw), `"clickPath":"/"`)
	assert.Contains(t, string(raw), `"badgeUrl":"https://cdn.abeta.dev/badge.png"`)
	assert.Contains(t, string(raw), `"orderId":"PO-4821"`)

	_, err = (PushPayload{Title: "   "}).MarshalBounded()
	assert.ErrorIs(t, err, ErrInvalidPushSubscription)

	_, err = (PushPayload{Title: "Bad", ClickPath: "//evil.com"}).MarshalBounded()
	assert.ErrorIs(t, err, ErrInvalidClickPath)

	_, err = (PushPayload{
		Title:   "Bad action",
		Actions: []PushAction{{Action: "x", Title: "X", ClickPath: "javascript:alert(1)"}},
	}).MarshalBounded()
	assert.ErrorIs(t, err, ErrInvalidClickPath)

	_, err = (PushPayload{
		Title: "Too large",
		Body:  strings.Repeat("a", MaxPushPayloadBytes+100),
	}).MarshalBounded()
	assert.ErrorIs(t, err, ErrPushPayloadTooLarge)

	assert.Equal(t, "high", pushUrgencyHeader(PriorityCritical))
	assert.Equal(t, "high", pushUrgencyHeader(PriorityHigh))
	assert.Equal(t, "low", pushUrgencyHeader(PriorityLow))
	assert.Equal(t, "normal", pushUrgencyHeader(PriorityNormal))
}

func TestWebPushEncryptionVAPIDAndDelivery(t *testing.T) {
	pub, priv, err := GenerateVAPIDKeys()
	require.NoError(t, err)
	pub2, _, err := GenerateVAPIDKeys()
	require.NoError(t, err)

	// Verify default AllowedHosts & Timeout construction path
	defaultSender, err := NewWebPushSender(WebPushConfig{
		Subject:    "mailto:push@abeta.dev",
		PublicKey:  pub,
		PrivateKey: priv,
	})
	require.NoError(t, err)
	assert.Equal(t, DefaultWebPushAllowedHosts(), defaultSender.cfg.AllowedHosts)

	// Invalid VAPID config branches
	_, err = NewWebPushSender(WebPushConfig{Subject: "http://insecure.example.com", PublicKey: pub, PrivateKey: priv})
	assert.ErrorIs(t, err, ErrInvalidVAPIDConfig)
	_, err = NewWebPushSender(WebPushConfig{Subject: "mailto:ops@example.com\n", PublicKey: pub, PrivateKey: priv})
	assert.ErrorIs(t, err, ErrInvalidVAPIDConfig)
	_, err = NewWebPushSender(WebPushConfig{Subject: "mailto:ops@example.com", PublicKey: "bad", PrivateKey: priv})
	assert.ErrorIs(t, err, ErrInvalidVAPIDConfig)
	_, err = NewWebPushSender(WebPushConfig{Subject: "mailto:ops@example.com", PublicKey: pub, PrivateKey: "bad"})
	assert.ErrorIs(t, err, ErrInvalidVAPIDConfig)
	zeroPriv := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	_, err = NewWebPushSender(WebPushConfig{Subject: "mailto:ops@example.com", PublicKey: pub, PrivateKey: zeroPriv})
	assert.ErrorIs(t, err, ErrInvalidVAPIDConfig)
	_, err = NewWebPushSender(WebPushConfig{Subject: "mailto:ops@example.com", PublicKey: pub2, PrivateKey: priv})
	assert.ErrorIs(t, err, ErrInvalidVAPIDConfig)

	// SignVAPIDHeader validation & signature verification
	_, err = SignVAPIDHeader("https://fcm.googleapis.com", "invalid", pub, priv, time.Now(), time.Hour)
	assert.ErrorIs(t, err, ErrInvalidVAPIDConfig)
	_, err = SignVAPIDHeader("https://fcm.googleapis.com", "https://app.example.com", "bad", priv, time.Now(), time.Hour)
	assert.ErrorIs(t, err, ErrInvalidVAPIDConfig)

	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	header, err := SignVAPIDHeader("https://fcm.googleapis.com", "mailto:push@abeta.dev", pub, priv, now, 12*time.Hour)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(header, "vapid t="))
	parts := strings.Split(strings.TrimPrefix(header, "vapid t="), ", k=")
	require.Len(t, parts, 2)
	assert.Equal(t, pub, parts[1])
	jwtParts := strings.Split(parts[0], ".")
	require.Len(t, jwtParts, 3)
	sigBytes, err := base64.RawURLEncoding.DecodeString(jwtParts[2])
	require.NoError(t, err)
	require.Len(t, sigBytes, 64)
	pubBytes, err := base64.RawURLEncoding.DecodeString(pub)
	require.NoError(t, err)
	ecdsaPub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pubBytes)
	require.NoError(t, err)
	digest := sha256.Sum256([]byte(jwtParts[0] + "." + jwtParts[1]))
	assert.True(t, ecdsa.Verify(ecdsaPub, digest[:], new(big.Int).SetBytes(sigBytes[:32]), new(big.Int).SetBytes(sigBytes[32:])))

	// EncryptWebPushPayload error paths
	_, err = EncryptWebPushPayload([]byte("hi"), WebPushSubscription{Keys: WebPushKeys{P256DH: "bad", Auth: "bad"}})
	assert.ErrorIs(t, err, ErrInvalidPushSubscription)
	_, err = EncryptWebPushPayload([]byte("hi"), WebPushSubscription{Keys: WebPushKeys{P256DH: pub, Auth: "bad"}})
	assert.ErrorIs(t, err, ErrInvalidPushSubscription)
	badPoint := make([]byte, 65)
	badPoint[0] = 0x04
	_, err = EncryptWebPushPayload([]byte("hi"), WebPushSubscription{Keys: WebPushKeys{
		P256DH: base64.RawURLEncoding.EncodeToString(badPoint),
		Auth:   base64.RawURLEncoding.EncodeToString(make([]byte, 16)),
	}})
	assert.ErrorIs(t, err, ErrInvalidPushSubscription)
	validSub, _, _ := makeTestSubscription(t, "https://fcm.googleapis.com/send/1")
	_, err = encryptWebPushPayloadWithRand([]byte("hi"), validSub, failingReader{})
	assert.Error(t, err)
	_, err = encryptWebPushPayloadWithRand([]byte("hi"), validSub, &limitedReader{remaining: 4})
	assert.Error(t, err)

	// Live httptest relay verifying decryption, headers, 410 pruning, 500 redaction, and Broker.Send
	var relayStatus atomic.Int32
	relayStatus.Store(http.StatusCreated)
	var receivedBody []byte
	var receivedHeaders http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHeaders = r.Header.Clone()
		receivedBody, _ = io.ReadAll(r.Body)
		status := int(relayStatus.Load())
		w.WriteHeader(status)
		if status >= 500 {
			_, _ = w.Write([]byte("relay error leaking " + priv))
		}
	}))
	defer srv.Close()

	sender, err := NewWebPushSender(WebPushConfig{
		Subject:         "mailto:push@abeta.dev",
		PublicKey:       pub,
		PrivateKey:      priv,
		AllowedHosts:    []string{"*"},
		URLGuardOptions: []urlguard.Option{urlguard.WithAllowHTTP(), urlguard.WithAllowPrivateIPs()},
		Now:             func() time.Time { return now },
	})
	require.NoError(t, err)
	assert.Equal(t, ChannelPush, sender.Channel())

	sub, uaPriv, authSecret := makeTestSubscription(t, srv.URL+"/push/dev-1")
	err = sender.SendToSubscription(context.Background(), sub, PushPayload{
		NotificationID: "notif-1",
		Category:       "approvals",
		Title:          "Invoice Ready",
		Body:           "Invoice #1042 approved.",
		ClickPath:      "/invoices/1042",
		Tag:            "invoice-1042-very-long-topic-tag-name-exceeding-32-chars",
		Priority:       PriorityHigh,
	}, 10*time.Minute)
	require.NoError(t, err)
	assert.Equal(t, "aes128gcm", receivedHeaders.Get("Content-Encoding"))
	assert.Equal(t, "600", receivedHeaders.Get("TTL"))
	assert.Equal(t, "high", receivedHeaders.Get("Urgency"))
	assert.Len(t, receivedHeaders.Get("Topic"), maxWebPushTopicLen)

	decrypted := decryptRFC8291(t, receivedBody, uaPriv, authSecret)
	assert.Contains(t, string(decrypted), "Invoice #1042 approved.")

	// 410 Gone -> ErrDeviceUnregistered
	relayStatus.Store(http.StatusGone)
	err = sender.SendToSubscription(context.Background(), sub, PushPayload{Title: "Gone"}, 0)
	assert.ErrorIs(t, err, ErrDeviceUnregistered)

	// 500 error redacts private key
	relayStatus.Store(http.StatusInternalServerError)
	err = sender.SendToSubscription(context.Background(), sub, PushPayload{Title: "Err"}, 0)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), priv)
	assert.Contains(t, err.Error(), "[REDACTED]")

	// Context canceled, invalid endpoint, bad payload, bad sub, network error
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	assert.ErrorIs(t, sender.SendToSubscription(canceledCtx, sub, PushPayload{Title: "Hi"}, 0), context.Canceled)
	assert.ErrorIs(t, sender.Send(canceledCtx, Message{Title: "Hi", Recipients: []string{"{}"}}), context.Canceled)
	assert.ErrorIs(t, sender.Send(context.Background(), Message{Title: "Hi"}), ErrEmptyRecipients)
	assert.ErrorIs(t, sender.Send(context.Background(), Message{Title: "Hi", Recipients: []string{"not-json"}}), ErrInvalidPushSubscription)
	assert.ErrorIs(t, sender.SendToSubscription(context.Background(), WebPushSubscription{Endpoint: "://bad"}, PushPayload{Title: "Hi"}, 0), ErrInvalidPushEndpoint)
	assert.ErrorIs(t, sender.SendToSubscription(context.Background(), sub, PushPayload{Title: ""}, 0), ErrInvalidPushSubscription)
	assert.ErrorIs(t, sender.SendToSubscription(context.Background(), WebPushSubscription{Endpoint: srv.URL + "/p"}, PushPayload{Title: "Hi"}, 0), ErrInvalidPushSubscription)

	// Send via Broker.Send path (success & error propagation)
	relayStatus.Store(http.StatusCreated)
	subJSON, err := json.Marshal(sub)
	require.NoError(t, err)
	require.NoError(t, sender.Send(context.Background(), Message{
		ID:         "m-1",
		Title:      "Via Broker",
		Body:       "Works",
		Priority:   PriorityNormal,
		Recipients: []string{string(subJSON)},
		Metadata:   map[string]string{"category": "billing", "click_path": "/billing", "tag": "b1"},
	}))
	relayStatus.Store(http.StatusNotFound)
	assert.ErrorIs(t, sender.Send(context.Background(), Message{
		ID:         "m-2",
		Title:      "Via Broker",
		Recipients: []string{string(subJSON)},
	}), ErrDeviceUnregistered)

	// Network failure path
	failSender, err := NewWebPushSender(WebPushConfig{
		Subject:         "https://abeta.dev",
		PublicKey:       pub,
		PrivateKey:      priv,
		AllowedHosts:    []string{"*"},
		URLGuardOptions: []urlguard.Option{urlguard.WithAllowHTTP(), urlguard.WithAllowPrivateIPs()},
		HTTPClient:      &pushMockHTTPClient{err: errors.New("dial tcp failed")},
	})
	require.NoError(t, err)
	assert.ErrorContains(t, failSender.SendToSubscription(context.Background(), sub, PushPayload{Title: "Net"}, 0), "web push request failed")

	// Default redirect refusal exercised
	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	defer redirectSrv.Close()
	redirSub, _, _ := makeTestSubscription(t, redirectSrv.URL+"/push")
	err = sender.SendToSubscription(context.Background(), redirSub, PushPayload{Title: "Redir"}, 0)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "HTTP 302")
}

func TestFCMSenderAndServiceAccountTokenProvider(t *testing.T) {
	// Config validation
	_, err := NewFCMSender(FCMConfig{ProjectID: "", TokenProvider: func(context.Context) (string, error) { return "tok", nil }})
	assert.ErrorIs(t, err, ErrInvalidFCMConfig)
	_, err = NewFCMSender(FCMConfig{ProjectID: "bad/proj", TokenProvider: func(context.Context) (string, error) { return "tok", nil }})
	assert.ErrorIs(t, err, ErrInvalidFCMConfig)
	_, err = NewFCMSender(FCMConfig{ProjectID: "proj-1"})
	assert.ErrorIs(t, err, ErrInvalidFCMConfig)
	_, err = NewFCMSender(FCMConfig{ProjectID: "proj-1", BaseURL: "ftp://bad", TokenProvider: func(context.Context) (string, error) { return "tok", nil }})
	assert.ErrorIs(t, err, ErrInvalidFCMConfig)

	// RSA keys for ServiceAccountTokenProvider (PKCS8 + PKCS1 + non-RSA error)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pkcs8Bytes, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	require.NoError(t, err)
	pkcs8PEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8Bytes}))
	pkcs1PEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}))

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecPKCS8, err := x509.MarshalPKCS8PrivateKey(ecKey)
	require.NoError(t, err)
	ecPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecPKCS8}))
	badKeyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte("corrupt")}))

	_, err = NewServiceAccountTokenProvider(ServiceAccountTokenConfig{PrivateKeyPEM: pkcs8PEM})
	assert.ErrorIs(t, err, ErrInvalidFCMConfig)
	_, err = NewServiceAccountTokenProvider(ServiceAccountTokenConfig{ClientEmail: "sa@proj.iam.gserviceaccount.com", PrivateKeyPEM: "not-pem"})
	assert.ErrorIs(t, err, ErrInvalidFCMConfig)
	_, err = NewServiceAccountTokenProvider(ServiceAccountTokenConfig{ClientEmail: "sa@proj.iam.gserviceaccount.com", PrivateKeyPEM: ecPEM})
	assert.ErrorIs(t, err, ErrInvalidFCMConfig)
	_, err = NewServiceAccountTokenProvider(ServiceAccountTokenConfig{ClientEmail: "sa@proj.iam.gserviceaccount.com", PrivateKeyPEM: badKeyPEM})
	assert.ErrorIs(t, err, ErrInvalidFCMConfig)
	_, err = NewServiceAccountTokenProvider(ServiceAccountTokenConfig{ClientEmail: "sa@proj.iam.gserviceaccount.com", PrivateKeyPEM: pkcs1PEM, TokenURL: "ftp://bad"})
	assert.ErrorIs(t, err, ErrInvalidFCMConfig)

	var oauthCalls atomic.Int32
	var oauthMode atomic.Int32 // 0=ok, 1=500, 2=badjson, 3=empty-token, 4=zero-expiry
	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		oauthCalls.Add(1)
		switch oauthMode.Load() {
		case 1:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("invalid_grant"))
		case 2:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{bad"))
		case 3:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"access_token":""}`))
		case 4:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"access_token":"ya29.zero","expires_in":0}`))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"access_token":"ya29.test-token","expires_in":3600}`))
		}
	}))
	defer oauthSrv.Close()

	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	tokProvider, err := NewServiceAccountTokenProvider(ServiceAccountTokenConfig{
		ClientEmail:   "sa@proj.iam.gserviceaccount.com",
		PrivateKeyPEM: pkcs8PEM,
		TokenURL:      oauthSrv.URL,
		Now:           func() time.Time { return now },
	})
	require.NoError(t, err)
	tok1, err := tokProvider(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "ya29.test-token", tok1)
	// Second call hits cache
	tok2, err := tokProvider(context.Background())
	require.NoError(t, err)
	assert.Equal(t, tok1, tok2)
	assert.Equal(t, int32(1), oauthCalls.Load())

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = tokProvider(canceledCtx)
	assert.ErrorIs(t, err, context.Canceled)

	// Exercise OAuth error modes + PKCS1 key + default expiry
	for _, mode := range []int32{1, 2, 3, 4} {
		oauthMode.Store(mode)
		tp, err := NewServiceAccountTokenProvider(ServiceAccountTokenConfig{
			ClientEmail:   "sa@proj.iam.gserviceaccount.com",
			PrivateKeyPEM: pkcs1PEM,
			TokenURL:      oauthSrv.URL,
		})
		require.NoError(t, err)
		tok, err := tp(context.Background())
		if mode == 4 {
			require.NoError(t, err)
			assert.Equal(t, "ya29.zero", tok)
		} else {
			assert.Error(t, err)
		}
	}
	failTP, err := NewServiceAccountTokenProvider(ServiceAccountTokenConfig{
		ClientEmail:   "sa@proj.iam.gserviceaccount.com",
		PrivateKeyPEM: pkcs8PEM,
		HTTPClient:    &pushMockHTTPClient{err: errors.New("oauth unreachable")},
	})
	require.NoError(t, err)
	_, err = failTP(context.Background())
	assert.ErrorContains(t, err, "oauth unreachable")

	// Regression: token refresh lock must be context-cancelable while another caller holds refresh I/O
	enteredOAuth := make(chan struct{})
	releaseOAuth := make(chan struct{})
	blockingOAuthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(enteredOAuth)
		<-releaseOAuth
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"access_token":"ya29.unblocked","expires_in":3600}`))
	}))
	defer blockingOAuthSrv.Close()
	blockingTP, err := NewServiceAccountTokenProvider(ServiceAccountTokenConfig{
		ClientEmail:   "sa@proj.iam.gserviceaccount.com",
		PrivateKeyPEM: pkcs8PEM,
		TokenURL:      blockingOAuthSrv.URL,
	})
	require.NoError(t, err)
	firstDone := make(chan error, 1)
	go func() {
		_, callErr := blockingTP(context.Background())
		firstDone <- callErr
	}()
	<-enteredOAuth
	waiterCtx, waiterCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer waiterCancel()
	_, waiterErr := blockingTP(waiterCtx)
	assert.ErrorIs(t, waiterErr, context.DeadlineExceeded)
	close(releaseOAuth)
	assert.NoError(t, <-firstDone)

	// Live FCM HTTP v1 httptest server
	var fcmStatus atomic.Int32
	var fcmBody atomic.Value
	fcmStatus.Store(http.StatusOK)
	fcmBody.Store(`{"name":"projects/abeta-prod/messages/1"}`)
	var capturedFCMReq []byte
	fcmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/projects/abeta-prod/messages:send", r.URL.Path)
		assert.Equal(t, "Bearer ya29.live", r.Header.Get("Authorization"))
		capturedFCMReq, _ = io.ReadAll(r.Body)
		w.WriteHeader(int(fcmStatus.Load()))
		_, _ = w.Write([]byte(fcmBody.Load().(string)))
	}))
	defer fcmSrv.Close()

	fcmSender, err := NewFCMSender(FCMConfig{
		ProjectID:     "abeta-prod",
		BaseURL:       fcmSrv.URL,
		TokenProvider: func(context.Context) (string, error) { return "ya29.live", nil },
	})
	require.NoError(t, err)
	assert.Equal(t, ChannelPush, fcmSender.Channel())

	badge := 5
	require.NoError(t, fcmSender.SendToToken(context.Background(), "fcm-tok-1", PushPayload{
		NotificationID: "n-fcm-1",
		Title:          "Order Dispatched",
		Body:           "Your order is on the way.",
		ClickPath:      "/orders/ord-1",
		Tag:            "ord-1",
		IconURL:        "https://cdn.abeta.dev/icon-192.png",
		BadgeURL:       "/icons/badge-72.png",
		ImageURL:       "https://cdn.abeta.dev/order-hero.png",
		BadgeCount:     &badge,
		Priority:       PriorityHigh,
		ReceiptToken:   "rcpt-1",
	}))
	assert.Contains(t, string(capturedFCMReq), `"channel_id":"system"`)
	assert.Contains(t, string(capturedFCMReq), `"priority":"HIGH"`)
	assert.Contains(t, string(capturedFCMReq), `"badge":5`)
	var parsedFCM map[string]any
	require.NoError(t, json.Unmarshal(capturedFCMReq, &parsedFCM))
	msgObj := parsedFCM["message"].(map[string]any)
	webpushObj := msgObj["webpush"].(map[string]any)
	fcmOpts := webpushObj["fcm_options"].(map[string]any)
	assert.Equal(t, "/orders/ord-1", fcmOpts["link"])
	wpNotif := webpushObj["notification"].(map[string]any)
	assert.Equal(t, "Order Dispatched", wpNotif["title"])
	assert.Equal(t, "Your order is on the way.", wpNotif["body"])
	assert.Equal(t, "https://cdn.abeta.dev/icon-192.png", wpNotif["icon"])
	assert.Equal(t, "/icons/badge-72.png", wpNotif["badge"])
	assert.Equal(t, "https://cdn.abeta.dev/order-hero.png", wpNotif["image"])
	assert.Equal(t, "ord-1", wpNotif["tag"])

	// Broker.Send path
	require.NoError(t, fcmSender.Send(context.Background(), Message{
		ID:         "m-fcm",
		Title:      "Hello",
		Body:       "World",
		Recipients: []string{"fcm-tok-2"},
		Metadata:   map[string]string{"category": "approvals", "click_path": "/approvals"},
	}))

	// 404 UNREGISTERED & 400 registration token -> ErrDeviceUnregistered
	fcmStatus.Store(http.StatusNotFound)
	fcmBody.Store(`{"error":{"status":"NOT_FOUND","details":[{"errorCode":"UNREGISTERED"}]}}`)
	assert.ErrorIs(t, fcmSender.SendToToken(context.Background(), "fcm-dead", PushPayload{Title: "Hi"}), ErrDeviceUnregistered)

	fcmStatus.Store(http.StatusBadRequest)
	fcmBody.Store(`{"error":{"message":"The registration token is not a valid FCM registration token"}}`)
	assert.ErrorIs(t, fcmSender.SendToToken(context.Background(), "fcm-bad", PushPayload{Title: "Hi"}), ErrDeviceUnregistered)

	// 500 error redacts bearer & token
	fcmStatus.Store(http.StatusInternalServerError)
	fcmBody.Store(`internal error ya29.live fcm-secret`)
	err = fcmSender.SendToToken(context.Background(), "fcm-secret", PushPayload{Title: "Hi"})
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "ya29.live")
	assert.NotContains(t, err.Error(), "fcm-secret")

	// Error edge cases
	assert.ErrorIs(t, fcmSender.Send(canceledCtx, Message{Title: "Hi", Recipients: []string{"t"}}), context.Canceled)
	assert.ErrorIs(t, fcmSender.Send(context.Background(), Message{Title: "Hi"}), ErrEmptyRecipients)
	assert.ErrorIs(t, fcmSender.Send(context.Background(), Message{Title: "Hi", Recipients: []string{" "}}), ErrInvalidPushSubscription)
	assert.ErrorIs(t, fcmSender.SendToToken(canceledCtx, "tok", PushPayload{Title: "Hi"}), context.Canceled)
	assert.ErrorIs(t, fcmSender.SendToToken(context.Background(), "tok", PushPayload{Title: ""}), ErrInvalidPushSubscription)

	errTokSender, err := NewFCMSender(FCMConfig{
		ProjectID:     "p",
		BaseURL:       fcmSrv.URL,
		TokenProvider: func(context.Context) (string, error) { return "", errors.New("token fail") },
	})
	require.NoError(t, err)
	assert.ErrorContains(t, errTokSender.SendToToken(context.Background(), "tok", PushPayload{Title: "Hi"}), "token provider failed")

	emptyTokSender, err := NewFCMSender(FCMConfig{
		ProjectID:     "p",
		BaseURL:       fcmSrv.URL,
		TokenProvider: func(context.Context) (string, error) { return "  ", nil },
	})
	require.NoError(t, err)
	assert.ErrorIs(t, emptyTokSender.SendToToken(context.Background(), "tok", PushPayload{Title: "Hi"}), ErrInvalidFCMConfig)

	netFailFCM, err := NewFCMSender(FCMConfig{
		ProjectID:     "p",
		TokenProvider: func(context.Context) (string, error) { return "tok", nil },
		HTTPClient:    &pushMockHTTPClient{err: errors.New("network down")},
	})
	require.NoError(t, err)
	assert.ErrorContains(t, netFailFCM.SendToToken(context.Background(), "tok", PushPayload{Title: "Hi"}), "fcm request failed")
}

func TestPushRegistryDispatcherAndCascadeWithPush(t *testing.T) {
	store := NewMemoryPushDeviceStore()
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	// Validation & canceled context checks
	_, err := store.UpsertDevice(canceledCtx, PushDevice{})
	assert.ErrorIs(t, err, context.Canceled)
	_, err = store.UpsertDevice(context.Background(), PushDevice{})
	assert.ErrorIs(t, err, ErrInvalidPushSubscription)
	_, err = store.UpsertDevice(context.Background(), PushDevice{TenantID: "t1", UserID: "u1", DeviceID: "d1", Transport: PushTransportWebVAPID})
	assert.ErrorIs(t, err, ErrInvalidPushSubscription)
	_, err = store.UpsertDevice(context.Background(), PushDevice{TenantID: "t1", UserID: "u1", DeviceID: "d1", Transport: PushTransportFCMAndroid})
	assert.ErrorIs(t, err, ErrInvalidPushSubscription)
	assert.ErrorIs(t, store.RevokeDevice(canceledCtx, "t1", "u1", "d1"), context.Canceled)
	_, err = store.ListActiveDevices(canceledCtx, "t1", "u1")
	assert.ErrorIs(t, err, context.Canceled)

	// Shared-device ownership rebinding: User A -> User B on same deviceId
	_, err = store.UpsertDevice(context.Background(), PushDevice{
		TenantID: "t1", UserID: "user-a", DeviceID: "shared-dev", Transport: PushTransportFCMAndroid, Token: "tok-a", Timezone: "UTC",
	})
	require.NoError(t, err)
	// Revoking with wrong user is a no-op
	require.NoError(t, store.RevokeDevice(context.Background(), "t1", "user-other", "shared-dev"))
	// Re-registering same deviceId under user-b revokes user-a's access
	rebound, err := store.UpsertDevice(context.Background(), PushDevice{
		TenantID: "t1", UserID: "user-b", DeviceID: "shared-dev", Transport: PushTransportFCMAndroid, Token: "tok-b", Timezone: "UTC",
	})
	require.NoError(t, err)
	assert.Equal(t, "user-b", rebound.UserID)
	listA, err := store.ListActiveDevices(context.Background(), "t1", "user-a")
	require.NoError(t, err)
	assert.Empty(t, listA)
	listB, err := store.ListActiveDevices(context.Background(), "t1", "user-b")
	require.NoError(t, err)
	assert.Len(t, listB, 1)

	// Setup live WebPush + FCM servers for multi-device fan-out, dead-token pruning & quiet hours
	pub, priv, err := GenerateVAPIDKeys()
	require.NoError(t, err)
	wpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/gone") {
			w.WriteHeader(http.StatusGone)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer wpSrv.Close()

	fcmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"name":"ok"}`))
	}))
	defer fcmSrv.Close()

	wpSender, err := NewWebPushSender(WebPushConfig{
		Subject:         "mailto:push@abeta.dev",
		PublicKey:       pub,
		PrivateKey:      priv,
		AllowedHosts:    []string{"*"},
		URLGuardOptions: []urlguard.Option{urlguard.WithAllowHTTP(), urlguard.WithAllowPrivateIPs()},
	})
	require.NoError(t, err)
	fcmSender, err := NewFCMSender(FCMConfig{
		ProjectID:     "abeta",
		BaseURL:       fcmSrv.URL,
		TokenProvider: func(context.Context) (string, error) { return "tok", nil },
	})
	require.NoError(t, err)

	okSub, _, _ := makeTestSubscription(t, wpSrv.URL+"/ok")
	goneSub, _, _ := makeTestSubscription(t, wpSrv.URL+"/gone")
	_, err = store.UpsertDevice(context.Background(), PushDevice{
		TenantID: "t1", UserID: "u-fan", DeviceID: "dev-1-wp-ok", Transport: PushTransportWebVAPID, WebPush: &okSub, Timezone: "Asia/Kolkata",
	})
	require.NoError(t, err)
	_, err = store.UpsertDevice(context.Background(), PushDevice{
		TenantID: "t1", UserID: "u-fan", DeviceID: "dev-2-wp-gone", Transport: PushTransportWebVAPID, WebPush: &goneSub, Timezone: "Asia/Kolkata",
	})
	require.NoError(t, err)
	_, err = store.UpsertDevice(context.Background(), PushDevice{
		TenantID: "t1", UserID: "u-fan", DeviceID: "dev-3-fcm", Transport: PushTransportFCMWeb, Token: "fcm-ok", Timezone: "Asia/Kolkata",
	})
	require.NoError(t, err)
	_, err = store.UpsertDevice(context.Background(), PushDevice{
		TenantID: "t1", UserID: "u-fan", DeviceID: "dev-4-apns", Transport: PushTransportAPNSIOS, Token: "apns-unsupported", Timezone: "Asia/Kolkata",
	})
	require.NoError(t, err)

	qh, err := NewQuietHours(22, 8, "Asia/Kolkata")
	require.NoError(t, err)
	// 23:00 IST = 17:30 UTC (quiet)
	quietNow := time.Date(2026, 12, 16, 17, 30, 0, 0, time.UTC)
	dispatcher := NewPushDispatcher(store, wpSender, fcmSender, WithPushQuietHours(qh), WithPushClock(func() time.Time { return quietNow }), nil)

	// Non-urgent push during quiet hours -> deferred
	defRes, err := dispatcher.Dispatch(context.Background(), "t1", "u-fan", PushPayload{Title: "Promo", Priority: PriorityNormal, Category: "billing"})
	require.NoError(t, err)
	assert.True(t, defRes.Deferred)
	assert.False(t, defRes.DeferredUntil.IsZero())

	// Security / High priority bypasses quiet hours -> 2 sent, 1 pruned (410), 1 failed (unsupported APNS transport)
	res, err := dispatcher.Dispatch(context.Background(), "t1", "u-fan", PushPayload{Title: "New Sign-In", Priority: PriorityNormal, Category: "security"})
	require.ErrorIs(t, err, ErrNoSenderRegistered)
	assert.Equal(t, 2, res.Sent)
	assert.Equal(t, 1, res.Pruned)
	assert.Equal(t, 1, res.Failed)

	// Verify dead device dev-2-wp-gone was pruned from active list
	remaining, err := store.ListActiveDevices(context.Background(), "t1", "u-fan")
	require.NoError(t, err)
	assert.Len(t, remaining, 3)

	// Empty devices & nil senders & store error & canceled ctx
	emptyRes, err := dispatcher.Dispatch(context.Background(), "t1", "no-devices", PushPayload{Title: "Hi"})
	require.NoError(t, err)
	assert.Equal(t, PushDispatchResult{}, emptyRes)
	_, err = dispatcher.Dispatch(canceledCtx, "t1", "u-fan", PushPayload{Title: "Hi"})
	assert.ErrorIs(t, err, context.Canceled)

	errDisp := NewPushDispatcher(failingDeviceStore{listErr: errors.New("db down")}, nil, nil)
	_, err = errDisp.Dispatch(context.Background(), "t1", "u-fan", PushPayload{Title: "Hi"})
	assert.ErrorContains(t, err, "db down")

	nilSenderDisp := NewPushDispatcher(store, nil, nil)
	_, err = nilSenderDisp.Dispatch(context.Background(), "t1", "u-fan", PushPayload{Title: "Hi"})
	assert.ErrorIs(t, err, ErrNoSenderRegistered)

	// Cascade integration: active push wins zero-cost first; inactive falls back to EvaluateCascade
	pushDec := EvaluateCascadeWithPush(quietNow, nil, true, true, CascadePolicy{})
	assert.Equal(t, ChannelPush, pushDec.Channel)
	assert.True(t, pushDec.IsZeroCost)
	fallbackDec := EvaluateCascadeWithPush(quietNow, nil, false, false, CascadePolicy{})
	assert.Equal(t, ChannelEmail, fallbackDec.Channel)
}

func TestValidateWebPushSubscriptionAndP256Curve(t *testing.T) {
	validSub, _, _ := makeTestSubscription(t, "https://fcm.googleapis.com/fcm/send/abc")
	require.NoError(t, ValidateWebPushSubscription(validSub))

	localSub, _, _ := makeTestSubscription(t, "http://127.0.0.1:8080/push")
	require.NoError(t, ValidateWebPushSubscription(localSub))

	zeroKey := base64.RawURLEncoding.EncodeToString(make([]byte, 65))
	zeroAfterPrefix := make([]byte, 65)
	zeroAfterPrefix[0] = 0x04
	zeroPointB64 := base64.RawURLEncoding.EncodeToString(zeroAfterPrefix)

	offCurve := make([]byte, 65)
	offCurve[0] = 0x04
	offCurve[32] = 0x01
	offCurve[64] = 0x01
	offCurveB64 := base64.RawURLEncoding.EncodeToString(offCurve)

	validAuth := base64.RawURLEncoding.EncodeToString(make([]byte, 16))

	badCases := []struct {
		name string
		sub  WebPushSubscription
	}{
		{name: "empty endpoint", sub: WebPushSubscription{Endpoint: "   ", Keys: validSub.Keys}},
		{name: "control char endpoint", sub: WebPushSubscription{Endpoint: "https://fcm.googleapis.com/send\n", Keys: validSub.Keys}},
		{name: "non-http scheme", sub: WebPushSubscription{Endpoint: "ftp://fcm.googleapis.com/send", Keys: validSub.Keys}},
		{name: "missing host", sub: WebPushSubscription{Endpoint: "https:///send", Keys: validSub.Keys}},
		{name: "empty hostname with port", sub: WebPushSubscription{Endpoint: "https://:443/send", Keys: validSub.Keys}},
		{name: "embedded userinfo", sub: WebPushSubscription{Endpoint: "https://user:pass@fcm.googleapis.com/send", Keys: validSub.Keys}},
		{name: "fragment not allowed", sub: WebPushSubscription{Endpoint: "https://fcm.googleapis.com/send#frag", Keys: validSub.Keys}},
		{name: "bare trailing fragment", sub: WebPushSubscription{Endpoint: "https://fcm.googleapis.com/send#", Keys: validSub.Keys}},
		{name: "port zero", sub: WebPushSubscription{Endpoint: "https://fcm.googleapis.com:0/send", Keys: validSub.Keys}},
		{name: "port out of range", sub: WebPushSubscription{Endpoint: "https://fcm.googleapis.com:70000/send", Keys: validSub.Keys}},
		{name: "malformed url", sub: WebPushSubscription{Endpoint: "://bad", Keys: validSub.Keys}},
		{name: "control char in p256dh", sub: WebPushSubscription{Endpoint: validSub.Endpoint, Keys: WebPushKeys{P256DH: validSub.Keys.P256DH + "\r\n", Auth: validAuth}}},
		{name: "control char in auth", sub: WebPushSubscription{Endpoint: validSub.Endpoint, Keys: WebPushKeys{P256DH: validSub.Keys.P256DH, Auth: validAuth + "\n"}}},
		{name: "bad padding in auth", sub: WebPushSubscription{Endpoint: validSub.Endpoint, Keys: WebPushKeys{P256DH: validSub.Keys.P256DH, Auth: validAuth + "==="}}},
		{name: "bad base64 p256dh", sub: WebPushSubscription{Endpoint: validSub.Endpoint, Keys: WebPushKeys{P256DH: "!!!", Auth: validAuth}}},
		{name: "short p256dh", sub: WebPushSubscription{Endpoint: validSub.Endpoint, Keys: WebPushKeys{P256DH: base64.RawURLEncoding.EncodeToString([]byte("short")), Auth: validAuth}}},
		{name: "short auth", sub: WebPushSubscription{Endpoint: validSub.Endpoint, Keys: WebPushKeys{P256DH: validSub.Keys.P256DH, Auth: base64.RawURLEncoding.EncodeToString(make([]byte, 12))}}},
		{name: "65 zero bytes", sub: WebPushSubscription{Endpoint: validSub.Endpoint, Keys: WebPushKeys{P256DH: zeroKey, Auth: validAuth}}},
		{name: "0x04 plus 64 zero bytes", sub: WebPushSubscription{Endpoint: validSub.Endpoint, Keys: WebPushKeys{P256DH: zeroPointB64, Auth: validAuth}}},
		{name: "off-curve point", sub: WebPushSubscription{Endpoint: validSub.Endpoint, Keys: WebPushKeys{P256DH: offCurveB64, Auth: validAuth}}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.ErrorIs(t, ValidateWebPushSubscription(tc.sub), ErrInvalidPushSubscription)
		})
	}

	// Valid RFC 4648 padded base64url auth secret is accepted (while bad padding above is rejected)
	paddedSub := validSub
	paddedSub.Keys.Auth = base64.URLEncoding.EncodeToString(make([]byte, 16))
	require.NoError(t, ValidateWebPushSubscription(paddedSub))

	// Untrimmed transport " web_vapid " must NOT bypass WebPush P-256 curve validation
	assert.ErrorIs(t, ValidatePushDevice(PushDevice{
		TenantID: "t1", UserID: "u1", DeviceID: "d-ws-vapid",
		Transport: PushTransport("  web_vapid  "),
		WebPush:   &WebPushSubscription{Endpoint: validSub.Endpoint, Keys: WebPushKeys{P256DH: zeroKey, Auth: validAuth}},
	}), ErrInvalidPushSubscription)
	normFCM, err := NormalizePushDevice(PushDevice{
		TenantID: " t1 ", UserID: " u1 ", DeviceID: " d-ws-fcm ",
		Transport: PushTransport("  fcm_android  "),
		Platform:  PushPlatform("  android  "),
		Token:     "  tok-1  ",
	})
	require.NoError(t, err)
	assert.Equal(t, PushTransportFCMAndroid, normFCM.Transport)
	assert.Equal(t, PushPlatformAndroid, normFCM.Platform)
	assert.Equal(t, "tok-1", normFCM.Token)

	// Canonical PushTransport*, ASCII control-char rejection, and DDL VARCHAR ceiling enforcement
	badDevices := []struct {
		name string
		dev  PushDevice
	}{
		{name: "unknown transport", dev: PushDevice{TenantID: "t1", UserID: "u1", DeviceID: "d1", Transport: PushTransport("custom_unknown"), Token: "tok"}},
		{name: "uppercase transport", dev: PushDevice{TenantID: "t1", UserID: "u1", DeviceID: "d1", Transport: PushTransport("FCM_ANDROID"), Token: "tok"}},
		{name: "control char in transport", dev: PushDevice{TenantID: "t1", UserID: "u1", DeviceID: "d1", Transport: PushTransport("fcm_android\n"), Token: "tok"}},
		{name: "control char in id", dev: PushDevice{ID: "id\x001", TenantID: "t1", UserID: "u1", DeviceID: "d1", Transport: PushTransportFCMAndroid, Token: "tok"}},
		{name: "control char in tenantId", dev: PushDevice{TenantID: "t1\x00", UserID: "u1", DeviceID: "d1", Transport: PushTransportFCMAndroid, Token: "tok"}},
		{name: "control char in userId", dev: PushDevice{TenantID: "t1", UserID: "u1\r\n", DeviceID: "d1", Transport: PushTransportFCMAndroid, Token: "tok"}},
		{name: "control char in deviceId", dev: PushDevice{TenantID: "t1", UserID: "u1", DeviceID: "d1\t", Transport: PushTransportFCMAndroid, Token: "tok"}},
		{name: "control char in token", dev: PushDevice{TenantID: "t1", UserID: "u1", DeviceID: "d1", Transport: PushTransportFCMAndroid, Token: "tok\n"}},
		{name: "control char in consentVersion", dev: PushDevice{TenantID: "t1", UserID: "u1", DeviceID: "d1", Transport: PushTransportFCMAndroid, Token: "tok", ConsentVersion: "v1\r\n"}},
		{name: "platform exceeds VARCHAR(32)", dev: PushDevice{TenantID: "t1", UserID: "u1", DeviceID: "d1", Transport: PushTransportFCMAndroid, Platform: PushPlatform(strings.Repeat("p", 33)), Token: "tok"}},
		{name: "locale exceeds VARCHAR(32)", dev: PushDevice{TenantID: "t1", UserID: "u1", DeviceID: "d1", Transport: PushTransportFCMAndroid, Locale: strings.Repeat("l", 33), Token: "tok"}},
		{name: "timezone exceeds VARCHAR(64)", dev: PushDevice{TenantID: "t1", UserID: "u1", DeviceID: "d1", Transport: PushTransportFCMAndroid, Timezone: strings.Repeat("z", 65), Token: "tok"}},
		{name: "appVersion exceeds VARCHAR(64)", dev: PushDevice{TenantID: "t1", UserID: "u1", DeviceID: "d1", Transport: PushTransportFCMAndroid, AppVersion: strings.Repeat("a", 65), Token: "tok"}},
		{name: "consentVersion exceeds VARCHAR(64)", dev: PushDevice{TenantID: "t1", UserID: "u1", DeviceID: "d1", Transport: PushTransportFCMAndroid, ConsentVersion: strings.Repeat("c", 65), Token: "tok"}},
	}
	for _, tc := range badDevices {
		t.Run("ValidatePushDevice/"+tc.name, func(t *testing.T) {
			assert.ErrorIs(t, ValidatePushDevice(tc.dev), ErrInvalidPushSubscription)
		})
	}
	// Exact DDL VARCHAR boundary lengths (32/64) and all 5 canonical transports pass
	require.NoError(t, ValidatePushDevice(PushDevice{
		TenantID:       "t1",
		UserID:         "u1",
		DeviceID:       "d-max-bounds",
		Transport:      PushTransportFCMIOS,
		Platform:       PushPlatform(strings.Repeat("p", 32)),
		Token:          "fcm-ios-tok",
		Locale:         strings.Repeat("l", 32),
		Timezone:       strings.Repeat("z", 64),
		AppVersion:     strings.Repeat("a", 64),
		ConsentVersion: strings.Repeat("c", 64),
	}))

	// MemoryPushDeviceStore must fail fast on invalid P-256 keys and empty transport without persisting
	store := NewMemoryPushDeviceStore()
	_, err = store.UpsertDevice(context.Background(), PushDevice{
		TenantID: "t1", UserID: "u1", DeviceID: "bad-zero",
		Transport: PushTransportWebVAPID,
		WebPush:   &WebPushSubscription{Endpoint: validSub.Endpoint, Keys: WebPushKeys{P256DH: zeroKey, Auth: validAuth}},
	})
	assert.ErrorIs(t, err, ErrInvalidPushSubscription)
	_, err = store.UpsertDevice(context.Background(), PushDevice{
		TenantID: "t1", UserID: "u1", DeviceID: "bad-curve",
		Transport: PushTransportWebVAPID,
		WebPush:   &WebPushSubscription{Endpoint: validSub.Endpoint, Keys: WebPushKeys{P256DH: offCurveB64, Auth: validAuth}},
	})
	assert.ErrorIs(t, err, ErrInvalidPushSubscription)
	_, err = store.UpsertDevice(context.Background(), PushDevice{
		TenantID: "t1", UserID: "u1", DeviceID: "no-transport", Token: "tok-1",
	})
	assert.ErrorIs(t, err, ErrInvalidPushSubscription)

	active, err := store.ListActiveDevices(context.Background(), "t1", "u1")
	require.NoError(t, err)
	assert.Empty(t, active)

	// WebPushSender.SendToSubscription rejects 65-zero-byte & off-curve points before contacting relay
	var relayHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		relayHits.Add(1)
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	pub, priv, err := GenerateVAPIDKeys()
	require.NoError(t, err)
	sender, err := NewWebPushSender(WebPushConfig{
		Subject:         "mailto:push@abeta.dev",
		PublicKey:       pub,
		PrivateKey:      priv,
		AllowedHosts:    []string{"*"},
		URLGuardOptions: []urlguard.Option{urlguard.WithAllowHTTP(), urlguard.WithAllowPrivateIPs()},
	})
	require.NoError(t, err)
	assert.ErrorIs(t, sender.SendToSubscription(context.Background(), WebPushSubscription{
		Endpoint: srv.URL + "/push",
		Keys:     WebPushKeys{P256DH: zeroKey, Auth: validAuth},
	}, PushPayload{Title: "Hi"}, 0), ErrInvalidPushSubscription)
	assert.ErrorIs(t, sender.SendToSubscription(context.Background(), WebPushSubscription{
		Endpoint: srv.URL + "/push",
		Keys:     WebPushKeys{P256DH: offCurveB64, Auth: validAuth},
	}, PushPayload{Title: "Hi"}, 0), ErrInvalidPushSubscription)
	assert.Equal(t, int32(0), relayHits.Load())
}

func TestPushDeviceConsentVersionAndSharedDeviceRebind(t *testing.T) {
	store := NewMemoryPushDeviceStore()
	sub, _, _ := makeTestSubscription(t, "https://fcm.googleapis.com/fcm/send/dev-consent")
	exp := int64(1893456000)
	sub.ExpirationTime = &exp

	saved, err := store.UpsertDevice(context.Background(), PushDevice{
		TenantID:       "t1",
		UserID:         "user-a",
		DeviceID:       "shared-browser",
		Transport:      PushTransportWebVAPID,
		Platform:       PushPlatformWebDesktop,
		WebPush:        &sub,
		Token:          "ignored-for-webpush",
		ConsentVersion: "  2026-01-v1  ",
	})
	require.NoError(t, err)
	assert.Equal(t, "2026-01-v1", saved.ConsentVersion)
	assert.Empty(t, saved.Token)
	require.NotNil(t, saved.WebPush)
	require.NotNil(t, saved.WebPush.ExpirationTime)
	assert.Equal(t, int64(1893456000), *saved.WebPush.ExpirationTime)

	// Mutating caller's pointer must not mutate internal store state
	*sub.ExpirationTime = 0
	*saved.WebPush.ExpirationTime = 1
	listedA, err := store.ListActiveDevices(context.Background(), "t1", "user-a")
	require.NoError(t, err)
	require.Len(t, listedA, 1)
	assert.Equal(t, int64(1893456000), *listedA[0].WebPush.ExpirationTime)

	rawJSON, err := json.Marshal(listedA[0])
	require.NoError(t, err)
	assert.Contains(t, string(rawJSON), `"consent_version":"2026-01-v1"`)

	// Rebind shared device to user-b without consent -> atomically clears ConsentVersion & switches transport
	rebound, err := store.UpsertDevice(context.Background(), PushDevice{
		TenantID:       "t1",
		UserID:         "user-b",
		DeviceID:       "shared-browser",
		Transport:      PushTransportFCMAndroid,
		Platform:       PushPlatformAndroid,
		Token:          "fcm-tok-b",
		ConsentVersion: "",
	})
	require.NoError(t, err)
	assert.Equal(t, saved.ID, rebound.ID)
	assert.Equal(t, saved.CreatedAt, rebound.CreatedAt)
	assert.Equal(t, "user-b", rebound.UserID)
	assert.Empty(t, rebound.ConsentVersion)
	assert.Nil(t, rebound.WebPush)
	rawEmptyJSON, err := json.Marshal(rebound)
	require.NoError(t, err)
	assert.NotContains(t, string(rawEmptyJSON), `"consent_version"`)

	// Update consent version on user-b
	updated, err := store.UpsertDevice(context.Background(), PushDevice{
		TenantID:       "t1",
		UserID:         "user-b",
		DeviceID:       "shared-browser",
		Transport:      PushTransportFCMAndroid,
		Platform:       PushPlatformAndroid,
		Token:          "fcm-tok-b2",
		ConsentVersion: "2026-06-v2",
	})
	require.NoError(t, err)
	assert.Equal(t, "2026-06-v2", updated.ConsentVersion)

	// Cross-tenant delimiter collision regression: ("a:b", "c") vs ("a", "b:c") must never collide
	d1, err := store.UpsertDevice(context.Background(), PushDevice{
		TenantID: "a:b", UserID: "u1", DeviceID: "c",
		Transport: PushTransportFCMAndroid, Token: "tok-1",
	})
	require.NoError(t, err)
	d2, err := store.UpsertDevice(context.Background(), PushDevice{
		TenantID: "a", UserID: "u2", DeviceID: "b:c",
		Transport: PushTransportFCMAndroid, Token: "tok-2",
	})
	require.NoError(t, err)
	assert.NotEqual(t, d1.ID, d2.ID)
	l1, err := store.ListActiveDevices(context.Background(), "a:b", "u1")
	require.NoError(t, err)
	require.Len(t, l1, 1)
	assert.Equal(t, "tok-1", l1[0].Token)
	l2, err := store.ListActiveDevices(context.Background(), "a", "u2")
	require.NoError(t, err)
	require.Len(t, l2, 1)
	assert.Equal(t, "tok-2", l2[0].Token)

	// Repeated RevokeDevice preserves original RevokedAt timestamp
	tFirst := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	tSecond := tFirst.Add(time.Hour)
	now := tFirst
	clockStore := NewMemoryPushDeviceStore()
	clockStore.now = func() time.Time { return now }
	_, err = clockStore.UpsertDevice(context.Background(), PushDevice{
		TenantID: "t1", UserID: "u1", DeviceID: "rev-once",
		Transport: PushTransportFCMAndroid, Token: "tok-r",
	})
	require.NoError(t, err)
	require.NoError(t, clockStore.RevokeDevice(context.Background(), "t1", "u1", "rev-once"))
	now = tSecond
	require.NoError(t, clockStore.RevokeDevice(context.Background(), "t1", "u1", "rev-once"))
	key := makePushDeviceKey("t1", "rev-once")
	require.NotNil(t, clockStore.devices[key].RevokedAt)
	assert.Equal(t, tFirst, *clockStore.devices[key].RevokedAt)
}

type unsortedDeviceStore struct {
	devices []PushDevice
}

func (u unsortedDeviceStore) UpsertDevice(context.Context, PushDevice) (PushDevice, error) {
	return PushDevice{}, nil
}

func (u unsortedDeviceStore) RevokeDevice(context.Context, string, string, string) error {
	return nil
}

func (u unsortedDeviceStore) ListActiveDevices(context.Context, string, string) ([]PushDevice, error) {
	return u.devices, nil
}

func TestPushDispatcher_TimezonePrecedenceAndPerCallQuietHours(t *testing.T) {
	store := NewMemoryPushDeviceStore()
	var fcmHits atomic.Int32
	fcmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fcmHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"name":"ok"}`))
	}))
	defer fcmSrv.Close()

	fcmSender, err := NewFCMSender(FCMConfig{
		ProjectID:     "abeta",
		BaseURL:       fcmSrv.URL,
		TokenProvider: func(context.Context) (string, error) { return "tok", nil },
	})
	require.NoError(t, err)

	// Device "dev-a" has empty timezone while "dev-b" has "Asia/Kolkata".
	// At 17:30 UTC: UTC is 17:30 (allowed), America/New_York is 12:30 (allowed), Asia/Kolkata is 23:00 (quiet for 22..8).
	_, err = store.UpsertDevice(context.Background(), PushDevice{
		TenantID: "t1", UserID: "u-tz", DeviceID: "dev-a",
		Transport: PushTransportFCMAndroid, Token: "tok-a", Timezone: "   ",
	})
	require.NoError(t, err)
	_, err = store.UpsertDevice(context.Background(), PushDevice{
		TenantID: "t1", UserID: "u-tz", DeviceID: "dev-b",
		Transport: PushTransportFCMAndroid, Token: "tok-b", Timezone: "Asia/Kolkata",
	})
	require.NoError(t, err)

	// User with NO timezone on any device (exercises precedence #4 -> "" -> UTC)
	_, err = store.UpsertDevice(context.Background(), PushDevice{
		TenantID: "t1", UserID: "u-notz", DeviceID: "dev-1",
		Transport: PushTransportFCMAndroid, Token: "tok-notz",
	})
	require.NoError(t, err)

	qhOvernight, err := NewQuietHours(22, 8, "UTC")
	require.NoError(t, err)
	now1730UTC := time.Date(2026, 12, 16, 17, 30, 0, 0, time.UTC)

	// Precedence #3: first non-empty active device timezone ("Asia/Kolkata" on dev-b) triggers deferral
	// even though devices[0] ("dev-a") has an empty timezone.
	dDeviceFallback := NewPushDispatcher(store, nil, fcmSender,
		WithPushQuietHours(qhOvernight),
		WithPushClock(func() time.Time { return now1730UTC }),
	)
	res, err := dDeviceFallback.Dispatch(context.Background(), "t1", "u-tz", PushPayload{Title: "Digest"})
	require.NoError(t, err)
	assert.True(t, res.Deferred)
	assert.Equal(t, time.Date(2026, 12, 17, 2, 30, 0, 0, time.UTC), res.DeferredUntil)
	assert.Equal(t, int32(0), fcmHits.Load())

	// Precedence #4: all devices have empty TZ -> falls back to "" -> QuietHours.DefaultTimezone ("UTC")
	resNoTZ, err := dDeviceFallback.Dispatch(context.Background(), "t1", "u-notz", PushPayload{Title: "Digest"})
	require.NoError(t, err)
	assert.False(t, resNoTZ.Deferred)
	assert.Equal(t, 1, resNoTZ.Sent)

	// Precedence #2: WithPushRecipientTimezone overrides device timezone
	dDefaultTZ := NewPushDispatcher(store, nil, fcmSender,
		WithPushQuietHours(qhOvernight),
		WithPushRecipientTimezone("  America/New_York  "),
		WithPushClock(func() time.Time { return now1730UTC }),
	)
	resDefaultTZ, err := dDefaultTZ.Dispatch(context.Background(), "t1", "u-tz", PushPayload{Title: "Digest"})
	require.NoError(t, err)
	assert.False(t, resDefaultTZ.Deferred)
	assert.Equal(t, 2, resDefaultTZ.Sent)

	// Precedence #1: explicit per-call WithDispatchTimezone overrides dispatcher WithPushRecipientTimezone
	resExplicitTZ, err := dDefaultTZ.DispatchWithOptions(
		context.Background(), "t1", "u-tz", PushPayload{Title: "Digest"},
		nil,
		WithDispatchTimezone("  Asia/Kolkata  "),
	)
	require.NoError(t, err)
	assert.True(t, resExplicitTZ.Deferred)
	assert.Equal(t, time.Date(2026, 12, 17, 2, 30, 0, 0, time.UTC), resExplicitTZ.DeferredUntil)

	// Per-call WithDispatchQuietHours disables dispatcher default quiet hours (StartHour == EndHour)
	resOptOut, err := dDeviceFallback.DispatchWithOptions(
		context.Background(), "t1", "u-tz", PushPayload{Title: "OptOut"},
		WithDispatchQuietHours(QuietHours{}),
	)
	require.NoError(t, err)
	assert.False(t, resOptOut.Deferred)
	assert.Equal(t, 2, resOptOut.Sent)

	// Single shared dispatcher with NO default quiet hours serves multi-user per-call preferences concurrently
	shared := NewPushDispatcher(store, nil, fcmSender, WithPushClock(func() time.Time { return now1730UTC }))
	errCh := make(chan error, 2)
	go func() {
		r, e := shared.DispatchWithOptions(
			context.Background(), "t1", "u-notz", PushPayload{Title: "QuietUser"},
			WithDispatchTimezone("Asia/Kolkata"),
			WithDispatchQuietHours(qhOvernight),
		)
		if e != nil || !r.Deferred {
			errCh <- errors.New("expected deferred for IST quiet user")
			return
		}
		errCh <- nil
	}()
	go func() {
		r, e := shared.DispatchWithOptions(
			context.Background(), "t1", "u-notz", PushPayload{Title: "ActiveUser"},
			WithDispatchTimezone("America/New_York"),
			WithDispatchQuietHours(qhOvernight),
		)
		if e != nil || r.Deferred || r.Sent != 1 {
			errCh <- errors.New("expected sent for NY active user")
			return
		}
		errCh <- nil
	}()
	require.NoError(t, <-errCh)
	require.NoError(t, <-errCh)

	// Nil dispatcher / nil store guards fail closed with ErrMissingPushStore
	var nilDisp *PushDispatcher
	_, err = nilDisp.DispatchWithOptions(context.Background(), "t1", "u-tz", PushPayload{Title: "Nil"})
	assert.ErrorIs(t, err, ErrMissingPushStore)
	_, err = NewPushDispatcher(nil, nil, fcmSender).Dispatch(context.Background(), "t1", "u-tz", PushPayload{Title: "NilStore"})
	assert.ErrorIs(t, err, ErrMissingPushStore)

	// Invalid QuietHours bounds (<0 or >23) fail closed with ErrInvalidQuietHours
	_, err = shared.DispatchWithOptions(
		context.Background(), "t1", "u-tz", PushPayload{Title: "BadQH"},
		WithDispatchQuietHours(QuietHours{StartHour: -1, EndHour: 8}),
	)
	assert.ErrorIs(t, err, ErrInvalidQuietHours)
	_, err = NewPushDispatcher(store, nil, fcmSender, WithPushQuietHours(QuietHours{StartHour: 22, EndHour: 24})).
		Dispatch(context.Background(), "t1", "u-tz", PushPayload{Title: "BadDefaultQH"})
	assert.ErrorIs(t, err, ErrInvalidQuietHours)

	// Invalid IANA timezone does not short-circuit valid lower-precedence timezone
	resBadExplicit, err := dDefaultTZ.DispatchWithOptions(
		context.Background(), "t1", "u-tz", PushPayload{Title: "Fallback"},
		WithDispatchTimezone("Invalid/Nonexistent_Zone"),
	)
	require.NoError(t, err)
	// Falls through Invalid/Nonexistent_Zone -> dDefaultTZ's America/New_York (12:30 -> allowed)
	assert.False(t, resBadExplicit.Deferred)
	assert.Equal(t, 2, resBadExplicit.Sent)

	dBadDefault := NewPushDispatcher(store, nil, fcmSender,
		WithPushQuietHours(qhOvernight),
		WithPushRecipientTimezone("Invalid/Default_Zone"),
		WithPushClock(func() time.Time { return now1730UTC }),
	)
	resBadDefault, err := dBadDefault.Dispatch(context.Background(), "t1", "u-tz", PushPayload{Title: "FallbackToDev"})
	require.NoError(t, err)
	// Falls through Invalid/Default_Zone -> device Asia/Kolkata (23:00 -> deferred)
	assert.True(t, resBadDefault.Deferred)

	// "Local" (Go stdlib host-OS keyword) is rejected as non-IANA and falls through cleanly
	resLocalExplicit, err := dDefaultTZ.DispatchWithOptions(
		context.Background(), "t1", "u-tz", PushPayload{Title: "LocalFallback"},
		WithDispatchTimezone("Local"),
	)
	require.NoError(t, err)
	assert.False(t, resLocalExplicit.Deferred)
	assert.Equal(t, 2, resLocalExplicit.Sent)

	dLocalDefault := NewPushDispatcher(store, nil, fcmSender,
		WithPushQuietHours(qhOvernight),
		WithPushRecipientTimezone("local"),
		WithPushClock(func() time.Time { return now1730UTC }),
	)
	resLocalDefault, err := dLocalDefault.Dispatch(context.Background(), "t1", "u-tz", PushPayload{Title: "LocalDefaultFallback"})
	require.NoError(t, err)
	assert.True(t, resLocalDefault.Deferred)

	// Unsorted custom PushDeviceStore still deterministically selects lexicographically smallest DeviceID with valid IANA TZ
	// while skipping "Local" and short-circuiting larger DeviceIDs ("dev-m") once "dev-a" wins
	unsorted := unsortedDeviceStore{
		devices: []PushDevice{
			{TenantID: "t1", UserID: "u-unsort", DeviceID: "dev-z", Transport: PushTransportFCMAndroid, Token: "tz", Timezone: "America/New_York"},
			{TenantID: "t1", UserID: "u-unsort", DeviceID: "dev-0-bad", Transport: PushTransportFCMAndroid, Token: "t0", Timezone: "Not/A_Zone"},
			{TenantID: "t1", UserID: "u-unsort", DeviceID: "dev-0-local", Transport: PushTransportFCMAndroid, Token: "tl", Timezone: "Local"},
			{TenantID: "t1", UserID: "u-unsort", DeviceID: "dev-a", Transport: PushTransportFCMAndroid, Token: "ta", Timezone: "Asia/Kolkata"},
			{TenantID: "t1", UserID: "u-unsort", DeviceID: "dev-m", Transport: PushTransportFCMAndroid, Token: "tm", Timezone: "America/New_York"},
		},
	}
	dUnsorted := NewPushDispatcher(unsorted, nil, fcmSender,
		WithPushQuietHours(qhOvernight),
		WithPushClock(func() time.Time { return now1730UTC }),
	)
	resUnsorted, err := dUnsorted.Dispatch(context.Background(), "t1", "u-unsort", PushPayload{Title: "Unsorted"})
	require.NoError(t, err)
	// dev-0-bad is skipped (invalid IANA), dev-a ("Asia/Kolkata") beats dev-z ("America/New_York") -> deferred!
	assert.True(t, resUnsorted.Deferred)
	assert.Equal(t, time.Date(2026, 12, 17, 2, 30, 0, 0, time.UTC), resUnsorted.DeferredUntil)
}

func TestSanitizePushAssetURL(t *testing.T) {
	const fallback = "/icons/default-192.png"
	label63 := strings.Repeat("a", 63)
	label64 := strings.Repeat("a", 64)
	host253 := label63 + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	host254 := label63 + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 62)
	require.Len(t, host253, 253)
	require.Len(t, host254, 254)

	tests := []struct {
		name string
		raw  string
		want string
	}{
		// Valid relative raster paths
		{name: "relative png", raw: "/icons/icon-192.png", want: "/icons/icon-192.png"},
		{name: "relative png with query", raw: "/app/icons/badge-72.png?v=2", want: "/app/icons/badge-72.png?v=2"},
		{name: "relative webp with query and fragment trimmed", raw: "  /app/icons/hero.webp?v=2#top  ", want: "/app/icons/hero.webp?v=2#top"},
		{name: "relative jpeg with percent-encoded space", raw: "/icons/brand%20badge.jpeg", want: "/icons/brand%20badge.jpeg"},
		{name: "relative png with percent-encoded slash inside filename", raw: "/icons/brand%2fbadge.png", want: "/icons/brand%2fbadge.png"},
		{name: "relative png with matrix param on parent dir", raw: "/icons/dir;v=1/icon.png", want: "/icons/dir;v=1/icon.png"},
		{name: "relative png with trailing dot matrix param", raw: "/icons/ok.png/.;v=1", want: "/icons/ok.png/.;v=1"},
		{name: "relative png with valid query space and fragment space", raw: "/icons/icon.png?q=hello%20world&v=2#section%201", want: "/icons/icon.png?q=hello%20world&v=2#section%201"},
		{name: "relative svg stem with png ext", raw: "/icons/logo.svg.png", want: "/icons/logo.svg.png"},
		{name: "relative png with svg in query", raw: "/icons/icon.png?ref=logo.svg", want: "/icons/icon.png?ref=logo.svg"},
		{name: "relative short path", raw: "/a", want: "/a"},

		// Valid absolute HTTPS URLs
		{name: "https png", raw: "https://cdn.example.com/icon.png", want: "https://cdn.example.com/icon.png"},
		{name: "https uppercase host", raw: "https://CDN-1.Example.COM/icon.png", want: "https://CDN-1.Example.COM/icon.png"},
		{name: "https punycode host", raw: "https://xn--bcher-kva.example.com/icon.png", want: "https://xn--bcher-kva.example.com/icon.png"},
		{name: "https max 63-char dns label", raw: "https://" + label63 + ".example.com/icon.png", want: "https://" + label63 + ".example.com/icon.png"},
		{name: "https max 253-char hostname", raw: "https://" + host253 + "/icon.png", want: "https://" + host253 + "/icon.png"},
		{name: "https png with single percent-encoded space", raw: "https://cdn.example.com/my%20icon.png", want: "https://cdn.example.com/my%20icon.png"},
		{name: "https uppercase scheme webp", raw: "HTTPS://cdn.example.com/assets/hero.webp?w=600", want: "HTTPS://cdn.example.com/assets/hero.webp?w=600"},
		{name: "https explicit port jpeg", raw: "https://cdn.example.com:443/images/photo.jpeg", want: "https://cdn.example.com:443/images/photo.jpeg"},
		{name: "https max valid port", raw: "https://cdn.example.com:65535/icon.png", want: "https://cdn.example.com:65535/icon.png"},
		{name: "https ipv4 host", raw: "https://203.0.113.10/icon.png", want: "https://203.0.113.10/icon.png"},
		{name: "https ipv4 host with port", raw: "https://203.0.113.10:8443/icon.png", want: "https://203.0.113.10:8443/icon.png"},
		{name: "https ipv6 host", raw: "https://[2001:db8::1]/icon.png", want: "https://[2001:db8::1]/icon.png"},
		{name: "https ipv6 host with port", raw: "https://[2001:db8::1]:443/icon.png", want: "https://[2001:db8::1]:443/icon.png"},
		{name: "https signed query preserving valid escape", raw: "https://cdn.example.com/icon.png?sig=abc%252B#top", want: "https://cdn.example.com/icon.png?sig=abc%252B#top"},

		// Empty / whitespace
		{name: "empty", raw: "", want: fallback},
		{name: "whitespace only", raw: "   \t\n  ", want: fallback},

		// Blocked SVG / SVGZ variants (trailing slash, dot, encoded space, NBSP, matrix param, Cf)
		{name: "svg relative", raw: "/icons/logo.svg", want: fallback},
		{name: "svg uppercase with query", raw: "/icons/logo.SVG?v=1", want: fallback},
		{name: "svg with fragment", raw: "/icons/logo.svg#frag", want: fallback},
		{name: "svg trailing slash", raw: "/icons/logo.svg/", want: fallback},
		{name: "svg multiple trailing slashes", raw: "/icons/logo.svg///", want: fallback},
		{name: "svg trailing dot segment", raw: "/icons/logo.svg/.", want: fallback},
		{name: "svg trailing encoded space", raw: "/icons/logo.svg%20", want: fallback},
		{name: "svg trailing encoded space then slash", raw: "/icons/logo.svg%20/", want: fallback},
		{name: "svg trailing slash then encoded space", raw: "/icons/logo.svg/%20", want: fallback},
		{name: "svg trailing encoded space before dot segment", raw: "/icons/logo.svg%20/.", want: fallback},
		{name: "svg trailing encoded NBSP", raw: "/icons/logo.svg%C2%A0", want: fallback},
		{name: "svg raw ZWSP", raw: "/icons/logo.svg\u200b", want: fallback},
		{name: "svg encoded ZWSP", raw: "/icons/logo.svg%e2%80%8b", want: fallback},
		{name: "svg raw BOM", raw: "/icons/logo.svg\ufeff", want: fallback},
		{name: "svg encoded BOM", raw: "/icons/logo.svg%ef%bb%bf", want: fallback},
		{name: "svg matrix param", raw: "/icons/logo.svg;v=1", want: fallback},
		{name: "svg matrix param trailing slash", raw: "/icons/logo.svg;v=1/", want: fallback},
		{name: "svg matrix param before dot segment", raw: "/icons/logo.svg;v=1/.", want: fallback},
		{name: "svg encoded space before matrix param", raw: "/icons/logo.svg%20;v=1", want: fallback},
		{name: "svg slash before matrix param", raw: "/icons/logo.svg/;v=1", want: fallback},
		{name: "svg encoded semicolon matrix param", raw: "/icons/logo.svg%3bv=1", want: fallback},
		{name: "svg layered dot encoded space dot", raw: "/icons/logo.svg/.%20/.", want: fallback},
		{name: "svg layered matrix params and dot segments", raw: "/icons/logo.svg;a=1/.;b=2/.", want: fallback},
		{name: "svg layered slash matrix param chain", raw: "/icons/logo.svg/;a=1/;b=2/;c=3", want: fallback},
		{name: "svg literal semicolon filename", raw: "/icons/a;b.svg", want: fallback},
		{name: "svg literal semicolon filename with extra matrix param", raw: "/icons/a;b.svg;v=1", want: fallback},
		{name: "svg matrix param suffix on png filename", raw: "/icons/ok.png;a=logo.svg", want: fallback},
		{name: "svg literal semicolon before dot matrix segment", raw: "/icons/a;b.svg/.;v=1", want: fallback},
		{name: "svg literal semicolon space before dot matrix segment", raw: "/icons/a;b.svg%20/.;v=1", want: fallback},
		{name: "svgz literal semicolon before dot matrix segment", raw: "/icons/a;b.SVGZ/.;v=1", want: fallback},
		{name: "svg empty base leading semicolon", raw: "/icons/;logo.svg", want: fallback},
		{name: "svg empty base leading semicolon before dot matrix segment", raw: "/icons/;logo.svg/.;v=1", want: fallback},
		{name: "svg empty base leading semicolon with trailing param", raw: "/icons/;logo.svg;v=1", want: fallback},
		{name: "svg dot base matrix param segment", raw: "/icons/ok.png/.;logo.svg", want: fallback},
		{name: "svg trailing dot", raw: "/icons/logo.svg.", want: fallback},
		{name: "svg trailing encoded space and dot", raw: "/icons/logo.svg%20.", want: fallback},
		{name: "svgz trailing dots", raw: "/icons/logo.svgz..", want: fallback},
		{name: "svg matrix param with encoded slash smuggling", raw: "/icons/logo.svg;v=1%2f2", want: fallback},
		{name: "svg matrix param with encoded slash png suffix", raw: "/icons/logo.svg;a%2fb.png", want: fallback},
		{name: "svg percent-encoded g and encoded slash matrix param", raw: "/icons/a.sv%67;x=1%2fb.png", want: fallback},
		{name: "svg encoded space and encoded slash matrix param", raw: "/icons/a.svg%20;x=1%2fb.png", want: fallback},
		{name: "svgz relative", raw: "/icons/logo.svgz", want: fallback},
		{name: "svgz uppercase", raw: "https://cdn.example.com/icons/logo.SVGZ", want: fallback},
		{name: "svgz trailing encoded space", raw: "/icons/logo.svgz%20", want: fallback},
		{name: "svgz matrix param", raw: "/icons/logo.svgz;v=1", want: fallback},
		{name: "svg percent-encoded g", raw: "/icons/logo.sv%67", want: fallback},
		{name: "svg percent-encoded uppercase", raw: "/icons/logo.%53%56%47", want: fallback},
		{name: "svgz percent-encoded z", raw: "/icons/logo.svg%7a", want: fallback},
		{name: "svg percent-encoded trailing slash", raw: "/icons/logo.svg%2f", want: fallback},
		{name: "svg double-encoded g", raw: "/icons/logo.sv%2567", want: fallback},
		{name: "svg double-encoded trailing slash", raw: "/icons/logo.svg%252f", want: fallback},

		// Malformed & multi-level percent encodings (any surviving "%" after url.Parse decode)
		{name: "malformed percent escape", raw: "/icons/%E0%A4%A", want: fallback},
		{name: "double-encoded malformed percent escape", raw: "/icons/%25E0%25A4%25A", want: fallback},
		{name: "double-encoded question mark", raw: "/icons/a%253f.png", want: fallback},
		{name: "double-encoded hash", raw: "/icons/a%2523.png", want: fallback},
		{name: "double-encoded slash", raw: "/icons/a%252f.png", want: fallback},
		{name: "double-encoded space", raw: "/icons/a%2520.png", want: fallback},
		{name: "double-encoded letter", raw: "/icons/a%2561.png", want: fallback},
		{name: "literal encoded percent", raw: "/icons/100%25.png", want: fallback},
		{name: "https double-encoded question mark", raw: "https://cdn.example.com/a%253f.png", want: fallback},
		{name: "triple-encoded traversal", raw: "/icons/%25252e%25252e/secret.png", want: fallback},

		// Root-only, whitespace-only & empty paths
		{name: "root slash", raw: "/", want: fallback},
		{name: "root encoded space", raw: "/%20", want: fallback},
		{name: "root encoded NBSP", raw: "/%C2%A0", want: fallback},
		{name: "root encoded space dot", raw: "/%20/.", want: fallback},
		{name: "root dot encoded space", raw: "/.%20", want: fallback},
		{name: "root matrix param", raw: "/;v=1", want: fallback},
		{name: "root layered matrix dot", raw: "/.;v=1/.", want: fallback},
		{name: "root repeated dot matrix params", raw: "/.;v=1/.;v=2", want: fallback},
		{name: "root layered dot encoded space dot", raw: "/.%20/.", want: fallback},
		{name: "root layered slash matrix chain", raw: "/;a=1/;b=2/;c=3", want: fallback},
		{name: "root slash with query", raw: "/?v=1", want: fallback},
		{name: "root slash with fragment", raw: "/#frag", want: fallback},
		{name: "root dot", raw: "/.", want: fallback},
		{name: "root dot slash", raw: "/./", want: fallback},
		{name: "encoded double slash root", raw: "/%2f", want: fallback},
		{name: "encoded protocol-relative smuggling", raw: "/%2fevil.com/a.png", want: fallback},
		{name: "relative mid-path double slash", raw: "/icons//icon.png", want: fallback},
		{name: "relative mid-path encoded slash creating double slash", raw: "/icons/%2ficon.png", want: fallback},
		{name: "relative adjacent encoded slashes", raw: "/icons/a%2f%2fb.png", want: fallback},
		{name: "https empty path", raw: "https://cdn.example.com", want: fallback},
		{name: "https root slash", raw: "https://cdn.example.com/", want: fallback},
		{name: "https root encoded space", raw: "https://cdn.example.com/%20", want: fallback},
		{name: "https root slash with query", raw: "https://cdn.example.com/?v=1", want: fallback},
		{name: "https root dot", raw: "https://cdn.example.com/.", want: fallback},
		{name: "https encoded root slash", raw: "https://cdn.example.com/%2f", want: fallback},
		{name: "https double-encoded root slash", raw: "https://cdn.example.com/%252f", want: fallback},
		{name: "https leading double slash path", raw: "https://cdn.example.com//icons/alert.png", want: fallback},
		{name: "https mid-path double slash", raw: "https://cdn.example.com/icons//alert.png", want: fallback},
		{name: "https encoded slash creating leading double slash", raw: "https://cdn.example.com/%2f/icons/alert.png", want: fallback},
		{name: "https mid-path encoded slash creating double slash", raw: "https://cdn.example.com/icons/%2falert.png", want: fallback},

		// Scheme, host, port, IPv6 zone, authority chars, userinfo, opaque & protocol-relative rejections
		{name: "https empty host", raw: "https://", want: fallback},
		{name: "https empty brackets host", raw: "https://[]/a.png", want: fallback},
		{name: "https port only without hostname", raw: "https://:443/a.png", want: fallback},
		{name: "https trailing colon empty port", raw: "https://cdn.example.com:/a.png", want: fallback},
		{name: "https ipv6 trailing colon empty port", raw: "https://[::1]:/a.png", want: fallback},
		{name: "https port zero", raw: "https://cdn.example.com:0/a.png", want: fallback},
		{name: "https port 65536", raw: "https://cdn.example.com:65536/a.png", want: fallback},
		{name: "https port overflow", raw: "https://cdn.example.com:999999999999999999999/a.png", want: fallback},
		{name: "https non-digit port", raw: "https://cdn.example.com:abc/a.png", want: fallback},
		{name: "https signed port", raw: "https://cdn.example.com:+443/a.png", want: fallback},
		{name: "https ipv6 zone id", raw: "https://[fe80::1%25eth0]/a.png", want: fallback},
		{name: "https ipv6 zone id with port", raw: "https://[fe80::1%25en0]:443/a.png", want: fallback},
		{name: "https ipv6 empty zone id", raw: "https://[fe80::1%25]/a.png", want: fallback},
		{name: "https ipv4 in ipv6 brackets", raw: "https://[192.0.2.1]/icon.png", want: fallback},
		{name: "https hostname in brackets", raw: "https://[cdn.example.com]/icon.png", want: fallback},
		{name: "https dot hostname", raw: "https://./a.png", want: fallback},
		{name: "https dotdot hostname", raw: "https://../a.png", want: fallback},
		{name: "https multi-dot hostname", raw: "https://.../a.png", want: fallback},
		{name: "https empty interior dns label", raw: "https://cdn..example.com/icon.png", want: fallback},
		{name: "https leading dot hostname", raw: "https://.example.com/icon.png", want: fallback},
		{name: "https trailing dot hostname", raw: "https://cdn.example.com./icon.png", want: fallback},
		{name: "https bang in hostname", raw: "https://bad!host.example.com/x.png", want: fallback},
		{name: "https leading hyphen label", raw: "https://-cdn.example.com/x.png", want: fallback},
		{name: "https trailing hyphen label", raw: "https://cdn-.example.com/x.png", want: fallback},
		{name: "https underscore in hostname", raw: "https://bad_host.example.com/x.png", want: fallback},
		{name: "https 64-char dns label", raw: "https://" + label64 + ".example.com/x.png", want: fallback},
		{name: "https 254-char hostname", raw: "https://" + host254 + "/x.png", want: fallback},
		{name: "https invalid ipv4 numeric tld", raw: "https://999.999.999.999/icon.png", want: fallback},
		{name: "https all-numeric host", raw: "https://2130706433/icon.png", want: fallback},
		{name: "https raw non-ascii unicode host", raw: "https://bücher.example.com/x.png", want: fallback},
		{name: "https quote in host", raw: `https://evil"com/a.png`, want: fallback},
		{name: "https lt in host", raw: "https://evil<com/a.png", want: fallback},
		{name: "https gt in host", raw: "https://evil>com/a.png", want: fallback},
		{name: "https backtick in host", raw: "https://evil`com/a.png", want: fallback},
		{name: "https lbrace in host", raw: "https://evil{com/a.png", want: fallback},
		{name: "https rbrace in host", raw: "https://evil}com/a.png", want: fallback},
		{name: "https pipe in host", raw: "https://evil|com/a.png", want: fallback},
		{name: "https caret in host", raw: "https://evil^com/a.png", want: fallback},
		{name: "https with userinfo", raw: "https://user:pass@cdn.example.com/a.png", want: fallback},
		{name: "https opaque without slashes", raw: "https:cdn.example.com/a.png", want: fallback},
		{name: "http insecure scheme", raw: "http://cdn.example.com/a.png", want: fallback},
		{name: "protocol-relative", raw: "//evil.com/a.png", want: fallback},
		{name: "javascript scheme", raw: "javascript:alert(1)", want: fallback},
		{name: "data URI", raw: "data:image/png;base64,iVBORw0KGgo=", want: fallback},

		// Path traversal
		{name: "relative parent without leading slash", raw: "../secret.png", want: fallback},
		{name: "relative dotdot segment", raw: "/icons/../secret.png", want: fallback},
		{name: "relative dotdot with matrix param", raw: "/icons/..;v=1/secret.png", want: fallback},
		{name: "relative space-padded dotdot before matrix param", raw: "/icons/..%20;v=1/secret.png", want: fallback},
		{name: "relative leading-space dotdot segment", raw: "/icons/%20../secret.png", want: fallback},
		{name: "relative surrounding-space dotdot segment", raw: "/icons/%20..%20/secret.png", want: fallback},
		{name: "relative nbsp-padded dotdot segment", raw: "/icons/%c2%a0../secret.png", want: fallback},
		{name: "relative trailing-nbsp dotdot segment", raw: "/icons/..%c2%a0/secret.png", want: fallback},
		{name: "relative space-padded trailing dotdot", raw: "/icons/..%20", want: fallback},
		{name: "percent-encoded dotdot segment", raw: "/icons/%2e%2e/secret.png", want: fallback},
		{name: "dotdot with encoded slash", raw: "/icons/..%2fsecret.png", want: fallback},
		{name: "double-encoded dotdot segment", raw: "/icons/%252e%252e/secret.png", want: fallback},
		{name: "https percent-encoded dotdot segment", raw: "https://cdn.example.com/icons/%2e%2e/secret.png", want: fallback},

		// Query & fragment percent-escape and unsafe-rune rejections
		{name: "query truncated percent escape", raw: "/icons/icon.png?v=%2", want: fallback},
		{name: "query trailing percent", raw: "/icons/icon.png?v=%", want: fallback},
		{name: "query invalid hex escape", raw: "https://cdn.example.com/icon.png?v=%ZZ", want: fallback},
		{name: "query encoded null byte", raw: "/icons/icon.png?v=%00", want: fallback},
		{name: "query encoded LF", raw: "/icons/icon.png?v=%0a", want: fallback},
		{name: "query encoded backslash", raw: "/icons/icon.png?v=%5c", want: fallback},
		{name: "query encoded invalid UTF-8", raw: "/icons/icon.png?v=%ff", want: fallback},
		{name: "query encoded ZWSP", raw: "/icons/icon.png?v=%e2%80%8b", want: fallback},
		{name: "query encoded BiDi RLO", raw: "https://cdn.example.com/icon.png?v=%e2%80%ae", want: fallback},
		{name: "fragment encoded null byte", raw: "/icons/icon.png#%00", want: fallback},
		{name: "fragment encoded LF", raw: "/icons/icon.png#%0a", want: fallback},
		{name: "fragment encoded backslash", raw: "/icons/icon.png#%5c", want: fallback},
		{name: "fragment encoded invalid UTF-8", raw: "/icons/icon.png#%ff", want: fallback},
		{name: "fragment raw BiDi RLO", raw: "/icons/icon.png#\u202e", want: fallback},
		{name: "fragment encoded BiDi RLO", raw: "/icons/icon.png#%e2%80%ae", want: fallback},
		{name: "fragment truncated percent escape", raw: "https://cdn.example.com/icon.png#%2", want: fallback},

		// Control characters, unicode.Cf, line/paragraph separators, invalid UTF-8, backslashes & internal whitespace
		{name: "raw null byte", raw: "/icons/a\x00.png", want: fallback},
		{name: "raw DEL char", raw: "/icons/a\x7f.png", want: fallback},
		{name: "raw C1 control char", raw: "/icons/a\u0085.png", want: fallback},
		{name: "raw C1 upper bound control char", raw: "/icons/a\u009f.png", want: fallback},
		{name: "raw BiDi RLO spoofing", raw: "/icons/icon\u202egnp.png", want: fallback},
		{name: "encoded BiDi RLO spoofing", raw: "/icons/icon%e2%80%aegnp.png", want: fallback},
		{name: "raw line separator", raw: "/icons/a\u2028.png", want: fallback},
		{name: "encoded line separator", raw: "/icons/a%e2%80%a8.png", want: fallback},
		{name: "encoded paragraph separator", raw: "/icons/a%e2%80%a9.png", want: fallback},
		{name: "decoded null byte", raw: "/icons/a%00.png", want: fallback},
		{name: "decoded LF", raw: "/icons/a%0a.png", want: fallback},
		{name: "decoded DEL", raw: "/icons/a%7f.png", want: fallback},
		{name: "decoded C1 control char", raw: "/icons/a%c2%85.png", want: fallback},
		{name: "raw invalid UTF-8", raw: "/icons/\xff.png", want: fallback},
		{name: "decoded invalid UTF-8", raw: "/icons/%ff.png", want: fallback},
		{name: "raw backslash", raw: `/icons/a\b.png`, want: fallback},
		{name: "decoded backslash", raw: "/icons/a%5cb.png", want: fallback},
		{name: "double-encoded backslash", raw: "/icons/a%255cb.png", want: fallback},
		{name: "internal ASCII space", raw: "/icons/a b.png", want: fallback},
		{name: "internal Unicode space", raw: "/icons/a\u2000b.png", want: fallback},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, SanitizePushAssetURL(tc.raw, fallback))
		})
	}

	// Fallback validation must fail closed to "" when fallback itself is unsafe.
	fallbackTests := []struct {
		name     string
		raw      string
		fallback string
		want     string
	}{
		{name: "valid relative fallback trimmed", raw: "/icons/logo.svg", fallback: "  /icons/default-192.png  ", want: "/icons/default-192.png"},
		{name: "valid https fallback trimmed", raw: "javascript:alert(1)", fallback: "  https://cdn.example.com/default.png  ", want: "https://cdn.example.com/default.png"},
		{name: "empty fallback", raw: "/icons/logo.svg", fallback: "", want: ""},
		{name: "unsafe svg fallback fails closed", raw: "javascript:alert(1)", fallback: "/evil.svg", want: ""},
		{name: "unsafe semicolon svg fallback fails closed", raw: "", fallback: "/icons/a;b.svg", want: ""},
		{name: "unsafe javascript fallback fails closed", raw: "", fallback: "javascript:alert(1)", want: ""},
		{name: "unsafe root fallback fails closed", raw: "", fallback: "/", want: ""},
		{name: "unsafe double-slash fallback fails closed", raw: "", fallback: "https://cdn.example.com//icons/x.png", want: ""},
		{name: "unsafe malformed host fallback fails closed", raw: "", fallback: "https://cdn..example.com/x.png", want: ""},
		{name: "unsafe http fallback fails closed", raw: "", fallback: "http://cdn.example.com/x.png", want: ""},
		{name: "unsafe space-traversal fallback fails closed", raw: "", fallback: "/icons/%20../secret.png", want: ""},
		{name: "valid raw ignores unsafe fallback", raw: "/icons/ok.png", fallback: "/evil.svg", want: "/icons/ok.png"},
	}
	for _, tc := range fallbackTests {
		t.Run("fallback/"+tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, SanitizePushAssetURL(tc.raw, tc.fallback))
		})
	}
}

func TestPushPayloadFromMessageSanitizesAssetURLs(t *testing.T) {
	validPayload := pushPayloadFromMessage(Message{
		ID:       "msg-1",
		Title:    "Order Shipped",
		Body:     "Package is on the way.",
		Priority: PriorityHigh,
		Metadata: map[string]string{
			"category":   "shipping",
			"click_path": "/orders/123",
			"icon_url":   "  /icons/icon-192.png  ",
			"badge_url":  "/icons/badge-72.png?v=2",
			"image_url":  "https://cdn.example.com/images/box.webp",
		},
	})
	assert.Equal(t, "/icons/icon-192.png", validPayload.IconURL)
	assert.Equal(t, "/icons/badge-72.png?v=2", validPayload.BadgeURL)
	assert.Equal(t, "https://cdn.example.com/images/box.webp", validPayload.ImageURL)

	sanitizedPayload := pushPayloadFromMessage(Message{
		ID:       "msg-2",
		Title:    "Unsafe Assets",
		Body:     "Blocked vectors must be stripped.",
		Priority: PriorityNormal,
		Metadata: map[string]string{
			"icon_url":  "/icons/logo.svg",
			"badge_url": "javascript:alert(1)",
			"image_url": "http://cdn.example.com/insecure.png",
		},
	})
	assert.Empty(t, sanitizedPayload.IconURL)
	assert.Empty(t, sanitizedPayload.BadgeURL)
	assert.Empty(t, sanitizedPayload.ImageURL)

	raw, err := sanitizedPayload.MarshalBounded()
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "iconUrl")
	assert.NotContains(t, string(raw), "badgeUrl")
	assert.NotContains(t, string(raw), "imageUrl")

	emptyMetaPayload := pushPayloadFromMessage(Message{
		ID:    "msg-3",
		Title: "No Metadata",
		Body:  "Plain push.",
	})
	assert.Empty(t, emptyMetaPayload.IconURL)
	assert.Empty(t, emptyMetaPayload.BadgeURL)
	assert.Empty(t, emptyMetaPayload.ImageURL)
}

func TestPushDeliveryPathsSanitizeDirectPushPayloadAssetURLs(t *testing.T) {
	unsafeVectors := []string{
		"/icons/logo.svg",
		"https://cdn.abeta.dev/logo.svgz",
		"javascript:alert(1)",
		"data:image/png;base64,iVBORw0KGgo=",
		"http://cdn.abeta.dev/insecure.png",
		"//evil.com/icon.png",
	}

	// 1. PushPayload.MarshalBounded strips unsafe asset URLs and preserves valid HTTPS raster URLs
	for _, unsafeURL := range unsafeVectors {
		t.Run("MarshalBounded/strip/"+unsafeURL, func(t *testing.T) {
			raw, err := (PushPayload{
				Title:    "Direct Payload",
				Body:     "Body",
				IconURL:  unsafeURL,
				BadgeURL: unsafeURL,
				ImageURL: unsafeURL,
			}).MarshalBounded()
			require.NoError(t, err)
			var decoded PushPayload
			require.NoError(t, json.Unmarshal(raw, &decoded))
			assert.Empty(t, decoded.IconURL)
			assert.Empty(t, decoded.BadgeURL)
			assert.Empty(t, decoded.ImageURL)
		})
	}
	validRaw, err := (PushPayload{
		Title:    "Direct Valid",
		Body:     "Body",
		IconURL:  "  https://cdn.abeta.dev/icon.png  ",
		BadgeURL: "https://cdn.abeta.dev/badge.png",
		ImageURL: "https://cdn.abeta.dev/image.png",
	}).MarshalBounded()
	require.NoError(t, err)
	var validDecoded PushPayload
	require.NoError(t, json.Unmarshal(validRaw, &validDecoded))
	assert.Equal(t, "https://cdn.abeta.dev/icon.png", validDecoded.IconURL)
	assert.Equal(t, "https://cdn.abeta.dev/badge.png", validDecoded.BadgeURL)
	assert.Equal(t, "https://cdn.abeta.dev/image.png", validDecoded.ImageURL)

	// 2. FCMSender.SendToToken strips unsafe ImageURL and preserves valid HTTPS raster ImageURL
	var capturedFCM map[string]any
	fcmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		capturedFCM = nil
		_ = json.Unmarshal(raw, &capturedFCM)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"name":"ok"}`))
	}))
	defer fcmSrv.Close()

	fcmSender, err := NewFCMSender(FCMConfig{
		ProjectID:     "abeta-prod",
		BaseURL:       fcmSrv.URL,
		TokenProvider: func(context.Context) (string, error) { return "ya29.tok", nil },
	})
	require.NoError(t, err)

	for _, unsafeURL := range unsafeVectors {
		require.NoError(t, fcmSender.SendToToken(context.Background(), "fcm-tok-1", PushPayload{
			Title:    "FCM Unsafe",
			Body:     "Body",
			IconURL:  unsafeURL,
			BadgeURL: unsafeURL,
			ImageURL: unsafeURL,
		}))
		msgMap, _ := capturedFCM["message"].(map[string]any)
		notifMap, _ := msgMap["notification"].(map[string]any)
		assert.Equal(t, "", notifMap["image"], "FCM image must be stripped for %q", unsafeURL)
		wpMap, _ := msgMap["webpush"].(map[string]any)
		wpNotifMap, _ := wpMap["notification"].(map[string]any)
		assert.Equal(t, "FCM Unsafe", wpNotifMap["title"])
		assert.Equal(t, "Body", wpNotifMap["body"])
		assert.NotContains(t, wpNotifMap, "icon", "FCM webpush.notification.icon must be omitted for %q", unsafeURL)
		assert.NotContains(t, wpNotifMap, "badge", "FCM webpush.notification.badge must be omitted for %q", unsafeURL)
		assert.NotContains(t, wpNotifMap, "image", "FCM webpush.notification.image must be omitted for %q", unsafeURL)
		assert.NotContains(t, wpNotifMap, "tag")
		wpOpts, _ := wpMap["fcm_options"].(map[string]any)
		assert.Equal(t, "/", wpOpts["link"])
	}
	require.NoError(t, fcmSender.SendToToken(context.Background(), "fcm-tok-1", PushPayload{
		Title:     "FCM Valid",
		Body:      "Body",
		ClickPath: "/deals/42",
		Tag:       "deal-42",
		IconURL:   "  /icons/app-192.png  ",
		BadgeURL:  "  https://cdn.abeta.dev/badge.png  ",
		ImageURL:  "  https://cdn.abeta.dev/banner.png  ",
	}))
	fcmMsgMap, _ := capturedFCM["message"].(map[string]any)
	fcmNotifMap, _ := fcmMsgMap["notification"].(map[string]any)
	assert.Equal(t, "https://cdn.abeta.dev/banner.png", fcmNotifMap["image"])
	fcmWPMap, _ := fcmMsgMap["webpush"].(map[string]any)
	fcmWPNotif, _ := fcmWPMap["notification"].(map[string]any)
	assert.Equal(t, "FCM Valid", fcmWPNotif["title"])
	assert.Equal(t, "Body", fcmWPNotif["body"])
	assert.Equal(t, "/icons/app-192.png", fcmWPNotif["icon"])
	assert.Equal(t, "https://cdn.abeta.dev/badge.png", fcmWPNotif["badge"])
	assert.Equal(t, "https://cdn.abeta.dev/banner.png", fcmWPNotif["image"])
	assert.Equal(t, "deal-42", fcmWPNotif["tag"])
	fcmWPOpts, _ := fcmWPMap["fcm_options"].(map[string]any)
	assert.Equal(t, "/deals/42", fcmWPOpts["link"])
	fcmDataMap, _ := fcmMsgMap["data"].(map[string]any)
	assert.Equal(t, string(PriorityNormal), fcmDataMap["priority"])

	// 3. WebPushSender.SendToSubscription + APNSSender.SendToToken + PushDispatcher.Dispatch fan-out
	pub, priv, err := GenerateVAPIDKeys()
	require.NoError(t, err)
	var capturedWP []byte
	wpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedWP, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
	}))
	defer wpSrv.Close()

	wpSender, err := NewWebPushSender(WebPushConfig{
		Subject:         "mailto:push@abeta.dev",
		PublicKey:       pub,
		PrivateKey:      priv,
		AllowedHosts:    []string{"*"},
		URLGuardOptions: []urlguard.Option{urlguard.WithAllowHTTP(), urlguard.WithAllowPrivateIPs()},
	})
	require.NoError(t, err)

	_, p8PEM := generateTestP8Key(t)
	var capturedAPNS map[string]any
	apnsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		capturedAPNS = nil
		_ = json.Unmarshal(raw, &capturedAPNS)
		w.WriteHeader(http.StatusOK)
	}))
	defer apnsSrv.Close()

	apnsSender, err := NewAPNSSender(APNSConfig{
		TeamID:        "TEAM123456",
		KeyID:         "KEY1234567",
		BundleID:      "dev.abeta.kmp",
		PrivateKeyPEM: p8PEM,
		BaseURL:       apnsSrv.URL,
		HTTPClient:    apnsSrv.Client(),
	})
	require.NoError(t, err)

	sub, uaPriv, authSecret := makeTestSubscription(t, wpSrv.URL+"/push/1")
	store := NewMemoryPushDeviceStore()
	_, err = store.UpsertDevice(context.Background(), PushDevice{
		TenantID:  "t1",
		UserID:    "u-assets",
		DeviceID:  "dev-wp",
		Transport: PushTransportWebVAPID,
		WebPush:   &sub,
	})
	require.NoError(t, err)
	_, err = store.UpsertDevice(context.Background(), PushDevice{
		TenantID:  "t1",
		UserID:    "u-assets",
		DeviceID:  "dev-fcm",
		Transport: PushTransportFCMAndroid,
		Token:     "fcm-tok-dispatch",
	})
	require.NoError(t, err)
	_, err = store.UpsertDevice(context.Background(), PushDevice{
		TenantID:  "t1",
		UserID:    "u-assets",
		DeviceID:  "dev-apns",
		Transport: PushTransportAPNSIOS,
		Token:     strings.Repeat("ab", 32),
	})
	require.NoError(t, err)

	dispatcher := NewPushDispatcher(store, wpSender, fcmSender, WithPushAPNS(apnsSender))

	// Dispatch unsafe asset URLs across all 3 transports
	for _, unsafeURL := range unsafeVectors {
		res, err := dispatcher.Dispatch(context.Background(), "t1", "u-assets", PushPayload{
			Title:    "Dispatch Unsafe",
			Body:     "Body",
			IconURL:  unsafeURL,
			BadgeURL: unsafeURL,
			ImageURL: unsafeURL,
		})
		require.NoError(t, err)
		assert.Equal(t, 3, res.Sent)

		var wpPayload PushPayload
		require.NoError(t, json.Unmarshal(decryptRFC8291(t, capturedWP, uaPriv, authSecret), &wpPayload))
		assert.Empty(t, wpPayload.IconURL, "WebPush iconUrl stripped for %q", unsafeURL)
		assert.Empty(t, wpPayload.BadgeURL, "WebPush badgeUrl stripped for %q", unsafeURL)
		assert.Empty(t, wpPayload.ImageURL, "WebPush imageUrl stripped for %q", unsafeURL)

		dm, _ := capturedFCM["message"].(map[string]any)
		dn, _ := dm["notification"].(map[string]any)
		assert.Equal(t, "", dn["image"], "Dispatcher FCM image stripped for %q", unsafeURL)

		_, hasIcon := capturedAPNS["iconUrl"]
		_, hasImage := capturedAPNS["imageUrl"]
		assert.False(t, hasIcon, "Dispatcher APNs iconUrl stripped for %q", unsafeURL)
		assert.False(t, hasImage, "Dispatcher APNs imageUrl stripped for %q", unsafeURL)
	}

	// Dispatch valid HTTPS raster URLs across all 3 transports
	res, err := dispatcher.Dispatch(context.Background(), "t1", "u-assets", PushPayload{
		Title:    "Dispatch Valid",
		Body:     "Body",
		IconURL:  "https://cdn.abeta.dev/icon.png",
		BadgeURL: "https://cdn.abeta.dev/badge.png",
		ImageURL: "https://cdn.abeta.dev/hero.png",
	})
	require.NoError(t, err)
	assert.Equal(t, 3, res.Sent)

	var wpValid PushPayload
	require.NoError(t, json.Unmarshal(decryptRFC8291(t, capturedWP, uaPriv, authSecret), &wpValid))
	assert.Equal(t, "https://cdn.abeta.dev/icon.png", wpValid.IconURL)
	assert.Equal(t, "https://cdn.abeta.dev/badge.png", wpValid.BadgeURL)
	assert.Equal(t, "https://cdn.abeta.dev/hero.png", wpValid.ImageURL)

	dm, _ := capturedFCM["message"].(map[string]any)
	dn, _ := dm["notification"].(map[string]any)
	assert.Equal(t, "https://cdn.abeta.dev/hero.png", dn["image"])

	assert.Equal(t, "https://cdn.abeta.dev/icon.png", capturedAPNS["iconUrl"])
	assert.Equal(t, "https://cdn.abeta.dev/hero.png", capturedAPNS["imageUrl"])
}
