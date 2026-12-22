// SPDX-License-Identifier: MIT

package notifications

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewResendSender_ValidationAndDefaults(t *testing.T) {
	t.Parallel()

	sender, err := NewResendSender(ResendConfig{
		FromEmail: "noreply@example.com",
	})
	assert.ErrorIs(t, err, ErrResendAPIKeyMissing)
	assert.Nil(t, sender)

	sender, err = NewResendSender(ResendConfig{
		APIKey:    "re_test_mock\r\nX-Injected: 1",
		FromEmail: "noreply@example.com",
	})
	assert.ErrorIs(t, err, ErrResendInvalidAPIKey)
	assert.Nil(t, sender)

	sender, err = NewResendSender(ResendConfig{
		APIKey: "re_test_mock_key",
	})
	assert.ErrorIs(t, err, ErrResendFromEmailMissing)
	assert.Nil(t, sender)

	// Invalid BaseURLs rejected at construction time (SSRF / scheme / control chars / userinfo / query / fragment)
	for _, badURL := range []string{
		"file:///etc/passwd",
		"ftp://api.resend.com",
		"https://",
		"http://\x7f",
		"http://[::1",
		"https://user:pass@api.resend.com",
		"https://api.resend.com?foo=1",
		"https://api.resend.com#frag",
	} {
		sender, err = NewResendSender(ResendConfig{
			APIKey:    "re_test_mock_key",
			FromEmail: "noreply@example.com",
			BaseURL:   badURL,
		})
		assert.ErrorIs(t, err, ErrResendInvalidBaseURL, "expected ErrResendInvalidBaseURL for %q", badURL)
		assert.Nil(t, sender)
	}

	// Valid config with defaults (FromName strips control chars, angle brackets, and quotes)
	sender, err = NewResendSender(ResendConfig{
		APIKey:    "re_test_mock_key",
		FromEmail: "noreply@example.com",
		FromName:  "Platform \"Alerts\" <spoof@evil.com>\r\n",
	})
	require.NoError(t, err)
	require.NotNil(t, sender)
	assert.Equal(t, ChannelEmail, sender.Channel())
	assert.Equal(t, "Platform Alerts spoof@evil.com", sender.cfg.FromName)
	assert.Equal(t, defaultResendBaseURL, sender.cfg.BaseURL)
	assert.Equal(t, defaultResendTimeout, sender.cfg.HTTPClient.Timeout)
	assert.Equal(t, "https://api.resend.com/emails", sender.endpointURL())

	// Valid config with custom Timeout and explicit /emails BaseURL
	customSender, err := NewResendSender(ResendConfig{
		APIKey:    "re_test_mock_key",
		FromEmail: "noreply@example.com",
		BaseURL:   "https://api.resend.com/emails/",
		Timeout:   5 * time.Second,
	})
	require.NoError(t, err)
	assert.Equal(t, 5*time.Second, customSender.cfg.HTTPClient.Timeout)
	assert.Equal(t, "https://api.resend.com/emails", customSender.endpointURL())
}

func TestResendSender_Send_SuccessAndHeaders(t *testing.T) {
	t.Parallel()

	var receivedHeaders http.Header
	var receivedBody resendSendEmailRequest
	var receivedPath string

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedPath = r.URL.Path
		receivedHeaders = r.Header.Clone()
		err := json.NewDecoder(r.Body).Decode(&receivedBody)
		assert.NoError(t, err)

		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"email_01J9XYZ"}`))
	}))
	defer ts.Close()

	sender, err := NewResendSender(ResendConfig{
		APIKey:     "re_test_token_123",
		FromEmail:  "billing@example.com",
		FromName:   "Enterprise Billing",
		BaseURL:    ts.URL,
		HTTPClient: ts.Client(),
	})
	require.NoError(t, err)

	attachmentData := []byte("%PDF-1.4 sample invoice")
	msg := Message{
		ID:         "msg-resend-1",
		Title:      "Monthly Statement Ready",
		Body:       "Your statement is ready for review.",
		Recipients: []string{" finance@example.com ", "  ", "ops@example.com"},
		Channels:   []Channel{ChannelEmail},
		Metadata: map[string]string{
			"html":            "<p>Your statement is ready.</p>",
			"reply_to":        "support@example.com\x00\r\n",
			"idempotency_key": "stmt-2026-12-001\x00\r\n",
		},
		Attachments: []Attachment{
			{
				Filename:    "statement.pdf",
				ContentType: "application/pdf",
				Data:        attachmentData,
			},
		},
	}

	err = sender.Send(context.Background(), msg)
	require.NoError(t, err)

	assert.Equal(t, "/emails", receivedPath)
	assert.Equal(t, "Bearer re_test_token_123", receivedHeaders.Get("Authorization"))
	assert.Equal(t, "application/json", receivedHeaders.Get("Content-Type"))
	assert.Equal(t, "application/json", receivedHeaders.Get("Accept"))
	assert.Equal(t, "stmt-2026-12-001", receivedHeaders.Get("Idempotency-Key"))

	assert.Equal(t, `"Enterprise Billing" <billing@example.com>`, receivedBody.From)
	assert.Equal(t, []string{"finance@example.com", "ops@example.com"}, receivedBody.To)
	assert.Equal(t, "Monthly Statement Ready", receivedBody.Subject)
	assert.Equal(t, "Your statement is ready for review.", receivedBody.Text)
	assert.Equal(t, "<p>Your statement is ready.</p>", receivedBody.HTML)
	assert.Equal(t, "support@example.com", receivedBody.ReplyTo)
	require.Len(t, receivedBody.Attachments, 1)
	assert.Equal(t, "statement.pdf", receivedBody.Attachments[0].Filename)
	assert.Equal(t, base64.StdEncoding.EncodeToString(attachmentData), receivedBody.Attachments[0].Content)
}

func TestResendSender_Send_HTMLBodyAndNoFromName(t *testing.T) {
	t.Parallel()

	var receivedBody resendSendEmailRequest
	var receivedIdem string

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedIdem = r.Header.Get("Idempotency-Key")
		_ = json.NewDecoder(r.Body).Decode(&receivedBody)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"email_02"}`))
	}))
	defer ts.Close()

	sender, err := NewResendSender(ResendConfig{
		APIKey:     "re_test_token_456",
		FromEmail:  "alerts@example.com",
		BaseURL:    ts.URL + "/emails",
		HTTPClient: ts.Client(),
	})
	require.NoError(t, err)

	err = sender.Send(context.Background(), Message{
		Title:      "System Alert",
		Body:       "Plain body",
		HTMLBody:   "<strong>HTML body takes precedence</strong>",
		Recipients: []string{"admin@example.com"},
		Metadata: map[string]string{
			"html": "<p>ignored when HTMLBody is populated</p>",
		},
	})
	require.NoError(t, err)

	assert.Empty(t, receivedIdem)
	assert.Equal(t, "alerts@example.com", receivedBody.From)
	assert.Equal(t, "<strong>HTML body takes precedence</strong>", receivedBody.HTML)
	assert.Empty(t, receivedBody.ReplyTo)

	// RFC 5322 quoting for display names containing commas (e.g., "Abeta, Inc.")
	commaSender, err := NewResendSender(ResendConfig{
		APIKey:     "re_test_token_comma",
		FromEmail:  "billing@abeta.dev",
		FromName:   "Abeta, Inc.",
		BaseURL:    ts.URL,
		HTTPClient: ts.Client(),
	})
	require.NoError(t, err)
	err = commaSender.Send(context.Background(), Message{
		Title:      "Invoice",
		Body:       "Attached",
		Recipients: []string{"customer@example.com"},
	})
	require.NoError(t, err)
	assert.Equal(t, `"Abeta, Inc." <billing@abeta.dev>`, receivedBody.From)
}

func TestResendSender_Send_ErrorPathsAndKeyRedaction(t *testing.T) {
	t.Parallel()

	const secretKey = "re_test_super_secret_token"

	// 1. Non-2xx response with large body echoing API key and recipient PII:
	// must return structured *ProviderError without leaking raw body or PII!
	const recipientPII = "sensitive-customer@example.com"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "45")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"name":"rate_limit_exceeded","message":"Too many requests for ` + recipientPII + ` token=` + secretKey + ` ` + strings.Repeat("x", 2048) + `"}`))
	}))
	defer ts.Close()

	sender, err := NewResendSender(ResendConfig{
		APIKey:     secretKey,
		FromEmail:  "noreply@example.com",
		BaseURL:    ts.URL,
		HTTPClient: ts.Client(),
	})
	require.NoError(t, err)

	err = sender.Send(context.Background(), Message{
		Title:      "Rate Limit Test",
		Body:       "Hello",
		Recipients: []string{recipientPII},
	})
	require.Error(t, err)
	var provErr *ProviderError
	require.True(t, errors.As(err, &provErr))
	assert.Equal(t, "resend", provErr.Provider)
	assert.Equal(t, http.StatusTooManyRequests, provErr.StatusCode)
	assert.Equal(t, "rate_limit_exceeded", provErr.Code)
	assert.True(t, provErr.Retryable)
	assert.Equal(t, 45*time.Second, provErr.RetryAfter)
	assert.Contains(t, err.Error(), "resend api error (status 429, code rate_limit_exceeded)")
	assert.NotContains(t, err.Error(), secretKey)
	assert.NotContains(t, err.Error(), recipientPII)

	// 2. Context canceled
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = sender.Send(ctx, Message{
		Title:      "Canceled",
		Body:       "Hello",
		Recipients: []string{"user@example.com"},
	})
	assert.ErrorIs(t, err, context.Canceled)

	// 3. Empty recipients / blank recipients
	err = sender.Send(context.Background(), Message{
		Title:      "Missing Recipients",
		Body:       "Hello",
		Recipients: []string{"  ", "\r\n"},
	})
	assert.ErrorIs(t, err, ErrEmptyRecipients)

	// 4. Empty subject
	err = sender.Send(context.Background(), Message{
		Title:      "  \r\n ",
		Body:       "Hello",
		Recipients: []string{"user@example.com"},
	})
	assert.ErrorIs(t, err, ErrResendSubjectMissing)

	// 5. Invalid BaseURL -> NewRequestWithContext error (white-box zero-validation guard)
	badURLSender := &ResendSender{
		cfg: ResendConfig{
			APIKey:     "re_test_key",
			FromEmail:  "noreply@example.com",
			BaseURL:    "http://\x7f",
			HTTPClient: http.DefaultClient,
		},
	}
	err = badURLSender.Send(context.Background(), Message{
		Title:      "Bad URL",
		Body:       "Hello",
		Recipients: []string{"user@example.com"},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to create resend request")

	// 5b. Default HTTPClient refuses redirects (prevents POST->GET conversion and token forwarding)
	redirectedTargetCalled := false
	targetTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectedTargetCalled = true
		w.WriteHeader(http.StatusOK)
	}))
	defer targetTS.Close()

	redirectTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetTS.URL, http.StatusFound)
	}))
	defer redirectTS.Close()

	noRedirectSender, err := NewResendSender(ResendConfig{
		APIKey:    "re_test_redirect_key",
		FromEmail: "noreply@example.com",
		BaseURL:   redirectTS.URL,
	})
	require.NoError(t, err)
	err = noRedirectSender.Send(context.Background(), Message{
		Title:      "Redirect Test",
		Body:       "Hello",
		Recipients: []string{"user@example.com"},
	})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "status 302")
	assert.False(t, redirectedTargetCalled, "ResendSender default client must never follow redirects")

	// 5c. Custom HTTPClient with nil CheckRedirect is shallow-cloned with redirects disabled
	customClient := redirectTS.Client()
	require.Nil(t, customClient.CheckRedirect)
	customNoRedirectSender, err := NewResendSender(ResendConfig{
		APIKey:     "re_test_custom_redirect_key",
		FromEmail:  "noreply@example.com",
		BaseURL:    redirectTS.URL,
		HTTPClient: customClient,
	})
	require.NoError(t, err)
	assert.Nil(t, customClient.CheckRedirect, "NewResendSender must not mutate caller HTTPClient")
	err = customNoRedirectSender.Send(context.Background(), Message{
		Title:      "Custom Redirect Test",
		Body:       "Hello",
		Recipients: []string{"user@example.com"},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "status 302")
	assert.False(t, redirectedTargetCalled, "ResendSender custom client without CheckRedirect must refuse redirects")

	// 5d. Malformed 2xx JSON body returns decode error (never false-positive success)
	badJSONTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{not-valid-json`))
	}))
	defer badJSONTS.Close()
	badJSONSender, err := NewResendSender(ResendConfig{
		APIKey:     "re_test_bad_json",
		FromEmail:  "noreply@example.com",
		BaseURL:    badJSONTS.URL,
		HTTPClient: badJSONTS.Client(),
	})
	require.NoError(t, err)
	_, err = badJSONSender.SendWithResult(context.Background(), Message{
		Title:      "Bad JSON",
		Body:       "Hi",
		Recipients: []string{"user@example.com"},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to decode resend response")

	// 5e. 2xx response body read error returns read error
	errBodySender, err := NewResendSender(ResendConfig{
		APIKey:    "re_test_read_err",
		FromEmail: "noreply@example.com",
		BaseURL:   "https://api.resend.com",
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       errBodyReadCloser{err: errors.New("connection reset while reading body")},
				}, nil
			}),
		},
	})
	require.NoError(t, err)
	_, err = errBodySender.SendWithResult(context.Background(), Message{
		Title:      "Read Err",
		Body:       "Hi",
		Recipients: []string{"user@example.com"},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to read resend response")

	// 6. Transport failure
	closedTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedTS.Close()
	failSender, err := NewResendSender(ResendConfig{
		APIKey:     "re_test_key",
		FromEmail:  "noreply@example.com",
		BaseURL:    closedTS.URL,
		HTTPClient: closedTS.Client(),
	})
	require.NoError(t, err)
	err = failSender.Send(context.Background(), Message{
		Title:      "Transport Error",
		Body:       "Hello",
		Recipients: []string{"user@example.com"},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to send resend email")
}

func TestResendSender_BrokerIntegration(t *testing.T) {
	t.Parallel()

	dispatched := make(chan string, 1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req resendSendEmailRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		dispatched <- req.Subject
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"email_broker_1"}`))
	}))
	defer ts.Close()

	resendSender, err := NewResendSender(ResendConfig{
		APIKey:     "re_test_broker",
		FromEmail:  "noreply@example.com",
		BaseURL:    ts.URL,
		HTTPClient: ts.Client(),
	})
	require.NoError(t, err)

	broker := NewBroker(Config{Workers: 2, QueueSize: 10})
	defer broker.Close()
	broker.RegisterSender(resendSender)

	err = broker.Send(context.Background(), Message{
		ID:         "brk-resend-1",
		Title:      "Broker Dispatched via Resend",
		Body:       "Message payload",
		Recipients: []string{"ops@example.com"},
		Channels:   []Channel{ChannelEmail},
	})
	require.NoError(t, err)

	select {
	case subject := <-dispatched:
		assert.Equal(t, "Broker Dispatched via Resend", subject)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for resend email delivery")
	}
}

func TestResendSender_ConcurrentSend(t *testing.T) {
	t.Parallel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"email_concurrent"}`))
	}))
	defer ts.Close()

	sender, err := NewResendSender(ResendConfig{
		APIKey:     "re_test_concurrent",
		FromEmail:  "noreply@example.com",
		BaseURL:    ts.URL,
		HTTPClient: ts.Client(),
	})
	require.NoError(t, err)

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := sender.Send(context.Background(), Message{
				Title:      "Concurrent Alert",
				Body:       "Payload",
				Recipients: []string{"ops@example.com"},
			})
			assert.NoError(t, err)
		}()
	}
	wg.Wait()
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type errBodyReadCloser struct {
	err error
}

func (e errBodyReadCloser) Read([]byte) (int, error) { return 0, e.err }
func (e errBodyReadCloser) Close() error             { return nil }

func TestResendSender_CustomHeaders_DefaultPerMessageAndInjectionDefense(t *testing.T) {
	t.Parallel()

	var receivedRaw map[string]any
	var receivedBody resendSendEmailRequest
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedRaw = nil
		receivedBody = resendSendEmailRequest{}
		var raw bytes.Buffer
		_, _ = raw.ReadFrom(r.Body)
		assert.NoError(t, json.Unmarshal(raw.Bytes(), &receivedRaw))
		assert.NoError(t, json.Unmarshal(raw.Bytes(), &receivedBody))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"email_hdr_01"}`))
	}))
	defer ts.Close()

	// 1. Omitted when neither default headers nor per-message header:* metadata are set
	plainSender, err := NewResendSender(ResendConfig{
		APIKey:     "re_test_hdr_plain",
		FromEmail:  "noreply@example.com",
		BaseURL:    ts.URL,
		HTTPClient: ts.Client(),
	}, nil, WithDefaultHeaders(nil))
	require.NoError(t, err)
	require.NoError(t, plainSender.Send(context.Background(), Message{
		Title:      "No Headers",
		Body:       "Plain body",
		Recipients: []string{"user@example.com"},
	}))
	_, hasHeadersKey := receivedRaw["headers"]
	assert.False(t, hasHeadersKey, "headers key must be omitted from JSON when empty")
	assert.Nil(t, receivedBody.Headers)

	// 2. Default headers via ResendConfig.DefaultHeaders + WithDefaultHeaders (RFC 8058),
	// defensive cloning against caller mutation, and per-message header:* merge & case-insensitive override
	cfgHeaders := map[string]string{
		"X-Entity-Ref-ID": "default-ref",
	}
	optHeaders := map[string]string{
		"List-Unsubscribe":      "<https://example.com/unsubscribe/default>",
		"List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
	}
	sender, err := NewResendSender(ResendConfig{
		APIKey:         "re_test_hdr_merge",
		FromEmail:      "updates@example.com",
		BaseURL:        ts.URL,
		HTTPClient:     ts.Client(),
		DefaultHeaders: cfgHeaders,
	}, WithDefaultHeaders(optHeaders))
	require.NoError(t, err)

	// Mutate caller maps after construction to prove defensive cloning
	cfgHeaders["X-Entity-Ref-ID"] = "mutated"
	optHeaders["List-Unsubscribe"] = "<https://evil.example/mutated>"

	// 2a. Defaults only
	require.NoError(t, sender.Send(context.Background(), Message{
		Title:      "Weekly Digest",
		Body:       "Digest body",
		Recipients: []string{"reader@example.com"},
	}))
	assert.Equal(t, map[string]string{
		"X-Entity-Ref-ID":       "default-ref",
		"List-Unsubscribe":      "<https://example.com/unsubscribe/default>",
		"List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
	}, receivedBody.Headers)

	// 2b. Per-message header:* overrides default case-insensitively without duplicate JSON keys
	require.NoError(t, sender.Send(context.Background(), Message{
		Title:      "Personalized Digest",
		Body:       "Digest body",
		Recipients: []string{"reader@example.com"},
		Metadata: map[string]string{
			"header:list-unsubscribe": " <https://example.com/unsubscribe/tok-42>, <mailto:unsub@example.com> ",
			"header:X-Trace-ID":       "trace-99",
			"non_header_key":          "ignored",
		},
	}))
	assert.Equal(t, map[string]string{
		"X-Entity-Ref-ID":       "default-ref",
		"list-unsubscribe":      "<https://example.com/unsubscribe/tok-42>, <mailto:unsub@example.com>",
		"List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
		"X-Trace-ID":            "trace-99",
	}, receivedBody.Headers)

	// 2c. WithDefaultHeaders initializes DefaultHeaders when ResendConfig.DefaultHeaders is nil
	optOnlySender, err := NewResendSender(ResendConfig{
		APIKey:     "re_test_hdr_opt_only",
		FromEmail:  "updates@example.com",
		BaseURL:    ts.URL,
		HTTPClient: ts.Client(),
	}, WithDefaultHeaders(map[string]string{
		"List-Unsubscribe":      "<https://example.com/unsub>",
		"List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
	}))
	require.NoError(t, err)
	require.NoError(t, optOnlySender.Send(context.Background(), Message{
		Title:      "Opt Only",
		Body:       "Body",
		Recipients: []string{"reader@example.com"},
	}))
	assert.Equal(t, map[string]string{
		"List-Unsubscribe":      "<https://example.com/unsub>",
		"List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
	}, receivedBody.Headers)

	// 3. Invalid default headers rejected fail-closed at NewResendSender
	tooManyHeaders := make(map[string]string, maxResendHeaders+1)
	for i := range maxResendHeaders + 1 {
		tooManyHeaders[fmt.Sprintf("X-Hdr-%d", i)] = "ok"
	}
	invalidHeaderMaps := []map[string]string{
		{"": "val"},
		{"Bad Name": "val"},
		{"X-Injected:Name": "val"},
		{"X-CR\rName": "val"},
		{"X-LF\nName": "val"},
		{"X-NonASCII-\u00e9": "val"},
		{strings.Repeat("X", maxResendHeaderNameBytes+1): "val"},
		{"List-Unsubscribe": "<https://example.com>\r\nBcc: attacker@example.com"},
		{"List-Unsubscribe": "<https://example.com>\n"},
		{"List-Unsubscribe": "<https://example.com>\r"},
		{"List-Unsubscribe": "<https://example.com>\x00"},
		{"List-Unsubscribe": "<https://example.com>\u0085"},
		{"List-Unsubscribe": "<https://example.com>\u2028"},
		{"List-Unsubscribe": "<https://example.com>\u202e"},
		{"List-Unsubscribe": "bad-\xff-utf8"},
		{"List-Unsubscribe": strings.Repeat("a", maxResendHeaderValueBytes+1)},
		{"List-Unsubscribe": "   "},
		{"X-Dup": "one", "x-dup": "two"},
		// Reserved RFC 5322 / MIME / HTTP headers must be rejected case-insensitively
		{"Authorization": "Bearer forged"},
		{"authorization": "Bearer forged"},
		{"Content-Type": "multipart/mixed"},
		{"Host": "evil.example"},
		{"Content-Length": "999"},
		{"Idempotency-Key": "forged"},
		{"Bcc": "exfil@evil.example"},
		{"From": "ceo@victim.example"},
		{"Reply-To": "spoof@evil.example"},
		{"DKIM-Signature": "forged"},
		tooManyHeaders,
	}
	for _, badHeaders := range invalidHeaderMaps {
		s, err := NewResendSender(ResendConfig{
			APIKey:    "re_test_hdr_bad",
			FromEmail: "updates@example.com",
		}, WithDefaultHeaders(badHeaders))
		assert.ErrorIs(t, err, ErrResendInvalidHeader, "expected ErrResendInvalidHeader for %#v", badHeaders)
		assert.Nil(t, s)
	}

	// 4. Invalid per-message Metadata["header:*"] rejected fail-closed at SendWithResult
	tooManyMeta := make(map[string]string, maxResendHeaders+1)
	for i := range maxResendHeaders + 1 {
		tooManyMeta[fmt.Sprintf("header:X-Meta-%d", i)] = "ok"
	}
	invalidPerMsgMeta := []map[string]string{
		{"header:": "val"},
		{"header:Bad Name": "val"},
		{"header:X-Col:on": "val"},
		{"header:X-CRLF\r\n": "val"},
		{"header:List-Unsubscribe": "<https://example.com>\r\nBcc: evil@example.com"},
		{"header:List-Unsubscribe": "<https://example.com>\n"},
		{"header:List-Unsubscribe": "<https://example.com>\u202e"},
		{"header:List-Unsubscribe": "   "},
		{"header:X-Dup": "one", "header:x-dup": "two"},
		{"header:Bcc": "attacker@evil.example"},
		{"header:Authorization": "Bearer spoof"},
		{"header:Content-Type": "text/html"},
		{"header:Idempotency-Key": "spoof"},
		tooManyMeta,
	}
	for _, badMeta := range invalidPerMsgMeta {
		_, err := plainSender.SendWithResult(context.Background(), Message{
			Title:      "Bad Header",
			Body:       "Body",
			Recipients: []string{"reader@example.com"},
			Metadata:   badMeta,
		})
		assert.ErrorIs(t, err, ErrResendInvalidHeader, "expected ErrResendInvalidHeader for %#v", badMeta)
	}
}
