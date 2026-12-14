// SPDX-License-Identifier: MIT

package notifications_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/abeta-dev/go-app-kit/notifications"
)

func TestWhatsAppSender_Simulated(t *testing.T) {
	sender, err := notifications.NewWhatsAppSender(notifications.WhatsAppConfig{
		IsSimulated: true,
	})
	if err != nil {
		t.Fatalf("expected nil error for simulated sender, got: %v", err)
	}

	if sender.Channel() != notifications.ChannelWhatsApp {
		t.Fatalf("expected ChannelWhatsApp, got: %s", sender.Channel())
	}

	err = sender.Send(context.Background(), notifications.Message{
		Recipients: []string{"+919876543210"},
		Body:       "Test notification",
	})
	if err != nil {
		t.Fatalf("expected nil error for simulated send, got: %v", err)
	}
}

func TestWhatsAppSender_LiveHTTP(t *testing.T) {
	var receivedAuth string
	var receivedBody string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = r.Header.Get("Authorization")
		buf := make([]byte, 1024)
		n, _ := r.Body.Read(buf)
		receivedBody = string(buf[:n])

		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"messages":[{"id":"wamid.12345"}]}`))
	}))
	defer server.Close()

	sender, err := notifications.NewWhatsAppSender(notifications.WhatsAppConfig{
		AccessToken:   "test-access-token",
		PhoneNumberID: "100200300",
		BaseURL:       server.URL,
	})
	if err != nil {
		t.Fatalf("failed to create whatsapp sender: %v", err)
	}

	err = sender.Send(context.Background(), notifications.Message{
		Recipients: []string{"   ", "+", "+919876543210"},
		Body:       "Hello via WhatsApp",
	})
	if err != nil {
		t.Fatalf("unexpected send error: %v", err)
	}

	if receivedAuth != "Bearer test-access-token" {
		t.Fatalf("unexpected Authorization header: %s", receivedAuth)
	}
	if receivedBody == "" {
		t.Fatal("expected non-empty request body sent to server")
	}
}

func TestWhatsAppSender_MissingCredentialsAndErrors(t *testing.T) {
	_, err := notifications.NewWhatsAppSender(notifications.WhatsAppConfig{})
	if !errors.Is(err, notifications.ErrWhatsAppTokenMissing) {
		t.Fatalf("expected ErrWhatsAppTokenMissing, got %v", err)
	}

	_, err = notifications.NewWhatsAppSender(notifications.WhatsAppConfig{
		AccessToken: "token-only",
	})
	if !errors.Is(err, notifications.ErrWhatsAppPhoneIDMissing) {
		t.Fatalf("expected ErrWhatsAppPhoneIDMissing, got %v", err)
	}

	// 1. Invalid URL error in NewRequestWithContext
	badURLSender, err := notifications.NewWhatsAppSender(notifications.WhatsAppConfig{
		AccessToken:   "tok",
		PhoneNumberID: "123",
		BaseURL:       "http://\x7f",
	})
	if err != nil {
		t.Fatalf("NewWhatsAppSender failed: %v", err)
	}
	if err := badURLSender.Send(context.Background(), notifications.Message{
		Recipients: []string{"+919876543210"},
		Body:       "test",
	}); err == nil {
		t.Fatal("expected error for invalid WhatsApp BaseURL")
	}

	// 2. Non-2xx status and transport error
	errServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"bad request"}`))
	}))
	statusSender, _ := notifications.NewWhatsAppSender(notifications.WhatsAppConfig{
		AccessToken:   "tok",
		PhoneNumberID: "123",
		BaseURL:       errServer.URL,
	})
	if err := statusSender.Send(context.Background(), notifications.Message{
		Recipients: []string{"+919876543210"},
		Body:       "test",
	}); err == nil || !strings.Contains(err.Error(), "status 400") {
		t.Fatalf("expected status 400 error, got: %v", err)
	}

	errServer.Close()
	if err := statusSender.Send(context.Background(), notifications.Message{
		Recipients: []string{"+919876543210"},
		Body:       "test",
	}); err == nil {
		t.Fatal("expected transport error when WhatsApp server is closed")
	}
}

func TestWhatsAppSender_TemplateDispatch(t *testing.T) {
	var payloads []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 4096)
		n, _ := r.Body.Read(buf)
		payloads = append(payloads, string(buf[:n]))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"messages":[{"id":"wamid.tmpl"}]}`))
	}))
	defer server.Close()

	sender, err := notifications.NewWhatsAppSender(notifications.WhatsAppConfig{
		AccessToken:   "tok",
		PhoneNumberID: "100200300",
		BaseURL:       server.URL,
	})
	if err != nil {
		t.Fatalf("NewWhatsAppSender failed: %v", err)
	}

	// 1. Template with string array params and default language ("en")
	err = sender.Send(context.Background(), notifications.Message{
		Recipients: []string{"+919876543210"},
		Metadata: map[string]string{
			"template_name":        "invoice_ready",
			"template_params_json": `["INV-2026-001","INR 1,500.00"]`,
		},
	})
	if err != nil {
		t.Fatalf("template send (string array) failed: %v", err)
	}
	if len(payloads) != 1 || !strings.Contains(payloads[0], `"type":"template"`) ||
		!strings.Contains(payloads[0], `"name":"invoice_ready"`) ||
		!strings.Contains(payloads[0], `"code":"en"`) ||
		!strings.Contains(payloads[0], `"INV-2026-001"`) {
		t.Fatalf("unexpected template payload: %v", payloads)
	}

	// 2. Template with empty array params and explicit language
	err = sender.Send(context.Background(), notifications.Message{
		Recipients: []string{"+919876543210"},
		Metadata: map[string]string{
			"template_name":        "simple_alert",
			"template_lang":        "en_US",
			"template_params_json": `[]`,
		},
	})
	if err != nil {
		t.Fatalf("template send (empty array) failed: %v", err)
	}
	if !strings.Contains(payloads[1], `"code":"en_US"`) || strings.Contains(payloads[1], `"components"`) {
		t.Fatalf("unexpected empty-params template payload: %s", payloads[1])
	}

	// 3. Template with raw Meta components JSON array
	err = sender.Send(context.Background(), notifications.Message{
		Recipients: []string{"+919876543210"},
		Metadata: map[string]string{
			"template_name":        "header_and_body",
			"template_params_json": `[{"type":"body","parameters":[{"type":"text","text":"Alice"}]}]`,
		},
	})
	if err != nil {
		t.Fatalf("template send (raw components) failed: %v", err)
	}
	if !strings.Contains(payloads[2], `"Alice"`) {
		t.Fatalf("unexpected raw components payload: %s", payloads[2])
	}

	// 4. Template with parameter objects array (wrapped in body component)
	err = sender.Send(context.Background(), notifications.Message{
		Recipients: []string{"+919876543210"},
		Metadata: map[string]string{
			"template_name":        "currency_notice",
			"template_params_json": `[{"type":"text","text":"Bob"}]`,
		},
	})
	if err != nil {
		t.Fatalf("template send (param objects) failed: %v", err)
	}
	if !strings.Contains(payloads[3], `"type":"body"`) || !strings.Contains(payloads[3], `"Bob"`) {
		t.Fatalf("unexpected param objects payload: %s", payloads[3])
	}

	// 5. Invalid template_params_json returns ErrInvalidTemplateParams (including null/mixed arrays, no panic)
	for _, badParams := range []string{
		`{not-an-array}`,
		`null`,
		`[null]`,
		`["ok", null]`,
		`[{"type":"text"}, null]`,
		`[123]`,
		`[invalid`,
	} {
		err = sender.Send(context.Background(), notifications.Message{
			Recipients: []string{"+919876543210"},
			Metadata: map[string]string{
				"template_name":        "broken_template",
				"template_params_json": badParams,
			},
		})
		if !errors.Is(err, notifications.ErrInvalidTemplateParams) {
			t.Fatalf("template_params_json=%q: expected ErrInvalidTemplateParams, got: %v", badParams, err)
		}
	}
}

func TestWhatsAppSender_SecurityAndRecipientHardening(t *testing.T) {
	// 1. Control chars in AccessToken and path traversal in PhoneNumberID rejected
	if _, err := notifications.NewWhatsAppSender(notifications.WhatsAppConfig{
		AccessToken:   "tok\r\nX-Evil: 1",
		PhoneNumberID: "12345",
	}); err == nil {
		t.Fatal("expected error for control chars in AccessToken")
	}
	if _, err := notifications.NewWhatsAppSender(notifications.WhatsAppConfig{
		AccessToken:   "valid-tok",
		PhoneNumberID: "123/../oauth",
	}); err == nil {
		t.Fatal("expected error for path traversal in PhoneNumberID")
	}

	// 2. Leading whitespace before '+', canceled context, empty recipients, invalid phone, secret redaction & redirect block
	var gotBody string
	token := "wa-secret-token-999"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 1024)
		n, _ := r.Body.Read(buf)
		gotBody = string(buf[:n])
		if strings.Contains(gotBody, "919999999999") {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("invalid bearer " + token))
			return
		}
		if strings.Contains(gotBody, "918888888888") {
			http.Redirect(w, r, "https://example.com/leak", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"messages":[{"id":"wamid.ok"}]}`))
	}))
	defer server.Close()

	sender, err := notifications.NewWhatsAppSender(notifications.WhatsAppConfig{
		AccessToken:   token,
		PhoneNumberID: "100200300",
		BaseURL:       server.URL,
	})
	if err != nil {
		t.Fatalf("NewWhatsAppSender failed: %v", err)
	}

	// Canceled context
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sender.Send(canceledCtx, notifications.Message{Recipients: []string{"+919876543210"}, Body: "hi"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Leading space before '+' normalized cleanly
	if err := sender.Send(context.Background(), notifications.Message{
		Recipients: []string{"  +919876543210  "},
		Body:       "trimmed",
	}); err != nil {
		t.Fatalf("unexpected error for spaced E.164 phone: %v", err)
	}
	if !strings.Contains(gotBody, `"to":"919876543210"`) {
		t.Fatalf("expected stripped '+' phone in body, got %s", gotBody)
	}

	// Blank-only recipients return ErrEmptyRecipients
	if err := sender.Send(context.Background(), notifications.Message{
		Recipients: []string{"  ", "+"},
		Body:       "empty",
	}); !errors.Is(err, notifications.ErrEmptyRecipients) {
		t.Fatalf("expected ErrEmptyRecipients, got %v", err)
	}

	// Malformed phone numbers rejected
	for _, badPhone := range []string{"123", "919876543210123456", "9198765abcde"} {
		if err := sender.Send(context.Background(), notifications.Message{
			Recipients: []string{badPhone},
			Body:       "bad",
		}); err == nil {
			t.Fatalf("expected error for invalid phone %q", badPhone)
		}
	}

	// AccessToken redacted in error response
	err = sender.Send(context.Background(), notifications.Message{
		Recipients: []string{"+919999999999"},
		Body:       "err",
	})
	if err == nil || strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected redacted token error, got %v", err)
	}

	// Redirect blocked on default client
	err = sender.Send(context.Background(), notifications.Message{
		Recipients: []string{"+918888888888"},
		Body:       "redir",
	})
	if err == nil || !strings.Contains(err.Error(), "status 302") {
		t.Fatalf("expected status 302 error on redirect, got %v", err)
	}
}
