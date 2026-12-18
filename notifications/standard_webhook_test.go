// SPDX-License-Identifier: MIT

package notifications

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResendSender_Tags_SendWithResult_OnSent_AndProviderErrors(t *testing.T) {
	t.Parallel()

	var receivedBody resendSendEmailRequest
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&receivedBody)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"re_msg_98765\r\n"}`))
	}))
	defer ts.Close()

	var hookResult ResendSendResult
	sender, err := NewResendSender(ResendConfig{
		APIKey:     "re_test_tags",
		FromEmail:  "noreply@example.com",
		BaseURL:    ts.URL,
		HTTPClient: ts.Client(),
		DefaultTags: []ResendTag{
			{Name: "env", Value: "prod"},
			{Name: "category", Value: "default"},
			{Name: " ", Value: "ignored"},
		},
		OnSent: func(ctx context.Context, msg Message, res ResendSendResult) {
			hookResult = res
		},
	})
	require.NoError(t, err)

	res, err := sender.SendWithResult(context.Background(), Message{
		Title:      "Invoice Sent",
		Body:       "Attached",
		Recipients: []string{"buyer@example.com"},
		Metadata: map[string]string{
			"tags":       `[{"name":"category","value":"invoice"},{"name":"campaign","value":"q4\r\n"}]`,
			"tag:region": "in",
			"tag:empty":  "   ",
		},
	})
	require.NoError(t, err)
	assert.Equal(t, "re_msg_98765", res.ID)
	assert.Equal(t, res, hookResult)
	assert.Equal(t, []ResendTag{
		{Name: "env", Value: "prod"},
		{Name: "category", Value: "invoice"},
		{Name: "campaign", Value: "q4"},
		{Name: "region", Value: "in"},
	}, receivedBody.Tags)

	// Tags resolving to empty after sanitization -> omitted cleanly
	emptyTagSender, err := NewResendSender(ResendConfig{
		APIKey:      "re_test_empty_tags",
		FromEmail:   "noreply@example.com",
		BaseURL:     ts.URL,
		HTTPClient:  ts.Client(),
		DefaultTags: []ResendTag{{Name: "  ", Value: "  "}},
	})
	require.NoError(t, err)
	receivedBody = resendSendEmailRequest{}
	require.NoError(t, emptyTagSender.Send(context.Background(), Message{
		Title:      "No Valid Tags",
		Body:       "Hi",
		Recipients: []string{"buyer@example.com"},
	}))
	assert.Nil(t, receivedBody.Tags)

	// Invalid JSON tags metadata rejected
	_, err = sender.SendWithResult(context.Background(), Message{
		Title:      "Bad Tags",
		Body:       "Hi",
		Recipients: []string{"buyer@example.com"},
		Metadata:   map[string]string{"tags": "{not-an-array"},
	})
	assert.ErrorIs(t, err, ErrResendInvalidTags)

	// ProviderError edge cases: empty body, non-JSON body, invalid name chars, HTTP-date Retry-After, negative/zero Retry-After
	assert.Equal(t, "", parseResendErrorCode(nil))
	assert.Equal(t, "", parseResendErrorCode([]byte("not json")))
	assert.Equal(t, "", parseResendErrorCode([]byte(`{"name":"bad name with spaces and pii@example.com"}`)))
	assert.Equal(t, "", parseResendErrorCode([]byte(`{"name":"   "}`)))

	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	assert.Equal(t, time.Duration(0), parseRetryAfterHeader("", now))
	assert.Equal(t, time.Duration(0), parseRetryAfterHeader("0", now))
	assert.Equal(t, time.Duration(0), parseRetryAfterHeader("-5", now))
	assert.Equal(t, maxResendRetryAfter, parseRetryAfterHeader("999999999999999", now))
	assert.Equal(t, maxResendRetryAfter, parseRetryAfterHeader("9223372036854775807", now))
	assert.Equal(t, 30*time.Second, parseRetryAfterHeader(now.Add(30*time.Second).Format(http.TimeFormat), now))
	assert.Equal(t, maxResendRetryAfter, parseRetryAfterHeader(now.Add(72*time.Hour).Format(http.TimeFormat), now))
	assert.Equal(t, time.Duration(0), parseRetryAfterHeader(now.Add(-10*time.Second).Format(http.TimeFormat), now))
	assert.Equal(t, time.Duration(0), parseRetryAfterHeader("not-a-date", now))

	// Non-retryable 422 without safe code
	ts422 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"message":"invalid email victim@example.com"}`))
	}))
	defer ts422.Close()

	s422, err := NewResendSender(ResendConfig{
		APIKey:     "re_test_422",
		FromEmail:  "noreply@example.com",
		BaseURL:    ts422.URL,
		HTTPClient: ts422.Client(),
	})
	require.NoError(t, err)
	err = s422.Send(context.Background(), Message{Title: "Hi", Body: "Test", Recipients: []string{"victim@example.com"}})
	var pe *ProviderError
	require.True(t, errors.As(err, &pe))
	assert.Equal(t, http.StatusUnprocessableEntity, pe.StatusCode)
	assert.False(t, pe.Retryable)
	assert.Equal(t, "", pe.Code)
	assert.Equal(t, "notifications: resend api error (status 422)", pe.Error())
	assert.NotContains(t, pe.Error(), "victim@example.com")
}

func TestQuietHours_LocationMethods(t *testing.T) {
	t.Parallel()

	ist, err := time.LoadLocation("Asia/Kolkata")
	require.NoError(t, err)

	qh, err := NewQuietHours(22, 8, "Asia/Kolkata")
	require.NoError(t, err)

	// 17:00 UTC == 22:30 IST -> quiet; ends 02:30 UTC (08:00 IST next day)
	eveningUTC := time.Date(2026, 6, 15, 17, 0, 0, 0, time.UTC)
	expectedNext := time.Date(2026, 6, 16, 2, 30, 0, 0, time.UTC)

	assert.True(t, qh.IsQuietIn(eveningUTC, ist))
	assert.Equal(t, expectedNext, qh.NextAllowedTimeIn(eveningUTC, ist))

	// Nil location falls back to DefaultTimezone (Asia/Kolkata)
	assert.True(t, qh.IsQuietIn(eveningUTC, nil))
	assert.Equal(t, expectedNext, qh.NextAllowedTimeIn(eveningUTC, nil))

	// Daytime allowed instant returns unchanged
	noonIST := time.Date(2026, 6, 15, 6, 30, 0, 0, time.UTC) // 12:00 IST
	assert.False(t, qh.IsQuietIn(noonIST, ist))
	assert.Equal(t, noonIST, qh.NextAllowedTimeIn(noonIST, ist))
}

func TestStandardWebhookVerifier_SvixAndStandardHeaders(t *testing.T) {
	t.Parallel()

	rawKey := []byte("super-secret-standard-webhook-key-32b")
	b64Key := base64.StdEncoding.EncodeToString(rawKey)
	whsec := "whsec_" + b64Key
	unpaddedKey := base64.RawStdEncoding.EncodeToString([]byte("unpadded-key-bytes"))

	fixedNow := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	tsStr := strconv.FormatInt(fixedNow.Unix(), 10)
	msgID := "msg_2pStandardWebhook001"
	payload := []byte(`{"type":"email.delivered","data":{"email_id":"re_123"}}`)

	// Secret validation errors
	for _, badSecret := range []string{"", "whsec_", "whsec_!!!not-base64!!!", "   "} {
		_, err := NewStandardWebhookVerifier(badSecret)
		assert.ErrorIs(t, err, ErrInvalidWebhookSecret, "secret=%q", badSecret)

		_, err = SignStandardWebhook(badSecret, msgID, tsStr, payload)
		assert.ErrorIs(t, err, ErrInvalidWebhookSecret)

		err = VerifyStandardWebhook(badSecret, http.Header{}, payload)
		assert.ErrorIs(t, err, ErrInvalidWebhookSecret)
	}
	// Valid base64 that decodes to 0 bytes (empty after strip covered above; test "====" invalid)
	_, err := decodeStandardWebhookSecret("====")
	assert.ErrorIs(t, err, ErrInvalidWebhookSecret)

	// Unpadded secret decodes cleanly
	unpaddedSig, err := SignStandardWebhook("whsec_"+unpaddedKey, msgID, tsStr, payload)
	require.NoError(t, err)
	unpaddedHeaders := http.Header{}
	unpaddedHeaders.Set(HeaderStandardWebhookID, msgID)
	unpaddedHeaders.Set(HeaderStandardWebhookTimestamp, tsStr)
	unpaddedHeaders.Set(HeaderStandardWebhookSignature, unpaddedSig)
	require.NoError(t, VerifyStandardWebhook(
		"whsec_"+unpaddedKey,
		unpaddedHeaders,
		payload,
		nil,
		WithStandardWebhookTolerance(2*time.Minute),
		WithStandardWebhookClock(func() time.Time { return fixedNow }),
	))

	// Valid signature with key rotation (space-delimited multiple signatures: invalid v2, wrong v1, malformed, then valid v1)
	validSig, err := SignStandardWebhook(whsec, msgID, tsStr, payload)
	require.NoError(t, err)
	rotatedHeader := "v2,ignored v1,!!!badb64!!! v1," + base64.StdEncoding.EncodeToString([]byte("wrong-mac")) + " " + validSig

	// 1. Standard webhook-* headers (also supports multiple header lines via Add)
	stdHeaders := http.Header{}
	stdHeaders.Set(HeaderStandardWebhookID, msgID)
	stdHeaders.Set(HeaderStandardWebhookTimestamp, tsStr)
	stdHeaders.Add(HeaderStandardWebhookSignature, "v2,ignored v1,!!!badb64!!!")
	stdHeaders.Add(HeaderStandardWebhookSignature, validSig)
	require.NoError(t, VerifyStandardWebhook(whsec, stdHeaders, payload, WithStandardWebhookClock(func() time.Time { return fixedNow })))

	// 1b. Unpadded RawStdEncoding v1 signature succeeds
	unpaddedValidSig := "v1," + base64.RawStdEncoding.EncodeToString(computeStandardWebhookMAC(rawKey, msgID, tsStr, payload))
	require.NoError(t, VerifyStandardWebhook(whsec, http.Header{
		http.CanonicalHeaderKey(HeaderStandardWebhookID):        []string{msgID},
		http.CanonicalHeaderKey(HeaderStandardWebhookTimestamp): []string{tsStr},
		http.CanonicalHeaderKey(HeaderStandardWebhookSignature): []string{unpaddedValidSig},
	}, payload, WithStandardWebhookClock(func() time.Time { return fixedNow })))

	// 2. Svix svix-* headers
	svixHeaders := http.Header{}
	svixHeaders.Set(HeaderSvixID, msgID)
	svixHeaders.Set(HeaderSvixTimestamp, tsStr)
	svixHeaders.Set(HeaderSvixSignature, rotatedHeader)
	require.NoError(t, VerifyStandardWebhook(whsec, svixHeaders, payload, WithStandardWebhookClock(func() time.Time { return fixedNow })))

	// 3. Error cases: missing ID, missing TS, invalid TS, empty sig, expired past, expired future, overflow timestamps, signature cap, tampered payload
	v, err := NewStandardWebhookVerifier(whsec, WithStandardWebhookTolerance(5*time.Minute), WithStandardWebhookClock(func() time.Time { return fixedNow }))
	require.NoError(t, err)

	assert.ErrorIs(t, v.Verify("", tsStr, validSig, payload), ErrMissingWebhookID)
	assert.ErrorIs(t, v.Verify(msgID, "", validSig, payload), ErrMissingTimestamp)
	assert.ErrorIs(t, v.Verify(msgID, "not-an-int", validSig, payload), ErrInvalidTimestamp)
	assert.ErrorIs(t, v.Verify(msgID, tsStr, "   ", payload), ErrEmptySignature)

	oldTS := strconv.FormatInt(fixedNow.Add(-6*time.Minute).Unix(), 10)
	assert.ErrorIs(t, v.Verify(msgID, oldTS, validSig, payload), ErrTimestampExpired)

	futureTS := strconv.FormatInt(fixedNow.Add(6*time.Minute).Unix(), 10)
	assert.ErrorIs(t, v.Verify(msgID, futureTS, validSig, payload), ErrTimestampExpired)

	// Extreme timestamps (> 292 years) must never bypass tolerance via math.MinInt64 negation overflow
	assert.ErrorIs(t, v.Verify(msgID, "99999999999", validSig, payload), ErrTimestampExpired)
	assert.ErrorIs(t, v.Verify(msgID, "-99999999999", validSig, payload), ErrTimestampExpired)

	// Signature entry count cap prevents unbounded CPU work: valid sig at index 17 is ignored
	var paddedEntries string
	for i := 0; i < maxStandardWebhookSignatures; i++ {
		paddedEntries += "v1,AAAA "
	}
	assert.ErrorIs(t, v.Verify(msgID, tsStr, paddedEntries+validSig, payload), ErrInvalidSignature)

	assert.ErrorIs(t, v.Verify(msgID, tsStr, validSig, []byte(`{"tampered":true}`)), ErrInvalidSignature)
	assert.ErrorIs(t, v.Verify(msgID, tsStr, "v1,notbase64 v2,abc", payload), ErrInvalidSignature)
}
