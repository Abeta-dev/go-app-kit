// SPDX-License-Identifier: MIT

package notifications

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseResendWebhookEvent_ValidPayloadsAndSuppression(t *testing.T) {
	t.Parallel()

	// 1. Hard / Permanent bounce paired end-to-end with StandardWebhookVerifier
	rawSecret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("resend-webhook-signing-secret-32b"))
	fixedNow := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	tsStr := strconv.FormatInt(fixedNow.Unix(), 10)
	msgID := "msg_resend_bounce_01"

	permanentBouncePayload := []byte(`{
		"type": "email.bounced",
		"created_at": "2026-12-22T15:30:00.126+05:30",
		"data": {
			"email_id": " 56761188-7520-42d8-8898-ff6fc54ce618 ",
			"from": " Notifications <noreply@example.com> ",
			"to": [" bounced@example.com ", "  "],
			"subject": " Account Update ",
			"bounce": {
				"type": " Permanent ",
				"subType": " Suppressed ",
				"message": " The recipient email address is on the suppression list. "
			}
		}
	}`)

	sig, err := SignStandardWebhook(rawSecret, msgID, tsStr, permanentBouncePayload)
	require.NoError(t, err)
	headers := http.Header{}
	headers.Set(HeaderSvixID, msgID)
	headers.Set(HeaderSvixTimestamp, tsStr)
	headers.Set(HeaderSvixSignature, sig)

	verifier, err := NewStandardWebhookVerifier(rawSecret, WithStandardWebhookClock(func() time.Time { return fixedNow }))
	require.NoError(t, err)
	require.NoError(t, verifier.VerifyHeaders(headers, permanentBouncePayload))

	evt, err := verifier.VerifyAndParseResendWebhook(headers, permanentBouncePayload)
	require.NoError(t, err)
	evtOneShot, err := VerifyAndParseResendWebhook(rawSecret, headers, permanentBouncePayload, WithStandardWebhookClock(func() time.Time { return fixedNow }))
	require.NoError(t, err)
	assert.Equal(t, evt, evtOneShot)
	assert.Equal(t, ResendEventEmailBounced, evt.Type)
	assert.Equal(t, time.Date(2026, 12, 22, 10, 0, 0, 126_000_000, time.UTC), evt.CreatedAt)
	assert.Equal(t, "56761188-7520-42d8-8898-ff6fc54ce618", evt.Data.EmailID)
	assert.Equal(t, "Notifications <noreply@example.com>", evt.Data.From)
	assert.Equal(t, []string{"bounced@example.com"}, evt.Data.To)
	assert.Equal(t, "Account Update", evt.Data.Subject)
	require.NotNil(t, evt.Data.Bounce)
	assert.Equal(t, "Permanent", evt.Data.Bounce.Type)
	assert.Equal(t, "Suppressed", evt.Data.Bounce.SubType)
	assert.Equal(t, "The recipient email address is on the suppression list.", evt.Data.Bounce.Message)
	assert.True(t, evt.IsPermanentSuppression())

	// 2. Spam complaint -> permanent suppression
	complaintPayload := []byte(`{
		"type": "email.complained",
		"created_at": "2026-12-22T10:05:00Z",
		"data": {
			"email_id": "re_complaint_1",
			"from": "noreply@example.com",
			"to": ["complainer@example.com"],
			"subject": "Weekly Digest"
		}
	}`)
	compEvt, err := ParseResendWebhookEvent(complaintPayload)
	require.NoError(t, err)
	assert.Equal(t, ResendEventEmailComplained, compEvt.Type)
	assert.Nil(t, compEvt.Data.Bounce)
	assert.True(t, compEvt.IsPermanentSuppression())

	// 3. Bounce taxonomy edge cases
	cases := []struct {
		name            string
		payload         string
		wantSuppression bool
	}{
		{
			name:            "hard bounce explicit hard type",
			payload:         `{"type":"email.bounced","data":{"email_id":"e1","to":["u@example.com"],"bounce":{"type":"hard","message":"user unknown"}}}`,
			wantSuppression: true,
		},
		{
			name:            "legacy bounce without bounce object",
			payload:         `{"type":"email.bounced","data":{"email_id":"e2","to":["u@example.com"]}}`,
			wantSuppression: true,
		},
		{
			name:            "bounce with empty bounce type",
			payload:         `{"type":"email.bounced","data":{"email_id":"e3","to":["u@example.com"],"bounce":{"message":"550 5.1.1"}}}`,
			wantSuppression: true,
		},
		{
			name:            "transient soft bounce does not suppress",
			payload:         `{"type":"email.bounced","data":{"email_id":"e4","to":["u@example.com"],"bounce":{"type":"Transient","subType":"MailboxFull","message":"mailbox full"}}}`,
			wantSuppression: false,
		},
		{
			name:            "undetermined bounce does not suppress",
			payload:         `{"type":"email.bounced","data":{"email_id":"e5","to":["u@example.com"],"bounce":{"type":"Undetermined","subType":"General"}}}`,
			wantSuppression: false,
		},
		{
			name:            "delivered event does not suppress",
			payload:         `{"type":"email.delivered","data":{"email_id":"e6","to":["u@example.com"]}}`,
			wantSuppression: false,
		},
		{
			name:            "delivery delayed event does not suppress",
			payload:         `{"type":"email.delivery_delayed","data":{"email_id":"e7","to":["u@example.com"]}}`,
			wantSuppression: false,
		},
		{
			name:            "sent event does not suppress",
			payload:         `{"type":"email.sent","data":{"email_id":"e8","to":["  ", ""]}}`,
			wantSuppression: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, parseErr := ParseResendWebhookEvent([]byte(tc.payload))
			require.NoError(t, parseErr)
			assert.Equal(t, tc.wantSuppression, parsed.IsPermanentSuppression())
			if parsed.Type == ResendEventEmailSent {
				assert.Nil(t, parsed.Data.To, "blank-only recipient slices must normalize to nil")
				assert.True(t, parsed.CreatedAt.IsZero())
			}
		})
	}
}

func TestParseResendWebhookEvent_Errors(t *testing.T) {
	t.Parallel()

	oversized := bytes.Repeat([]byte(" "), maxResendWebhookBodyBytes+1)
	badInputs := []struct {
		name string
		body []byte
	}{
		{name: "nil body", body: nil},
		{name: "empty body", body: []byte("")},
		{name: "whitespace body", body: []byte("   \n\t ")},
		{name: "oversized body", body: oversized},
		{name: "malformed json", body: []byte(`{"type":"email.bounced"`)},
		{name: "json array", body: []byte(`[{"type":"email.bounced"}]`)},
		{name: "json null", body: []byte(`null`)},
		{name: "missing type", body: []byte(`{"data":{"email_id":"e1"}}`)},
		{name: "blank type", body: []byte(`{"type":"   ","data":{"email_id":"e1"}}`)},
		{name: "type with internal whitespace", body: []byte(`{"type":"email.bounced evil","data":{"email_id":"e1"}}`)},
		{name: "control char in type", body: []byte("{\"type\":\"email.bounced\\r\\n\"}")},
		{name: "bidi override in type", body: []byte("{\"type\":\"email.bounced\u202e\"}")},
		{name: "invalid created_at", body: []byte(`{"type":"email.delivered","created_at":"not-a-date"}`)},
		{name: "trailing garbage", body: []byte(`{"type":"email.delivered"}{"extra":true}`)},
	}

	for _, tc := range badInputs {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseResendWebhookEvent(tc.body)
			assert.ErrorIs(t, err, ErrInvalidResendWebhook)
		})
	}

	// Sanitized JSON error must NEVER leak untrusted payload secrets/PII into err.Error()
	const secretCanary = "whsec_SUPER_SECRET_CANARY_TOKEN"
	_, err := ParseResendWebhookEvent([]byte(`{"type":"email.bounced","created_at":"` + secretCanary + `"}`))
	require.ErrorIs(t, err, ErrInvalidResendWebhook)
	assert.NotContains(t, err.Error(), secretCanary)

	// Uppercase type normalizes to canonical lowercase; empty To slice normalizes to nil; BiDi/controls stripped
	dirtyEvt, err := ParseResendWebhookEvent([]byte("{\"type\":\" EMAIL.BOUNCED \",\"data\":{\"email_id\":\"e1\\r\\n\u202e\",\"to\":[],\"subject\":\"Hi\\u0000\u202eThere\",\"bounce\":{\"type\":\"Permanent\u202e\",\"message\":\"550\\r\\nInjected\"}}}"))
	require.NoError(t, err)
	assert.Equal(t, ResendEventEmailBounced, dirtyEvt.Type)
	assert.Equal(t, "e1", dirtyEvt.Data.EmailID)
	assert.Nil(t, dirtyEvt.Data.To)
	assert.Equal(t, "HiThere", dirtyEvt.Data.Subject)
	require.NotNil(t, dirtyEvt.Data.Bounce)
	assert.Equal(t, "Permanent", dirtyEvt.Data.Bounce.Type)
	assert.Equal(t, "550Injected", dirtyEvt.Data.Bounce.Message)
	assert.True(t, dirtyEvt.IsPermanentSuppression())

	// VerifyAndParseResendWebhook enforces size cap BEFORE HMAC verification and rejects invalid secret/signature
	rawSecret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("resend-webhook-signing-secret-32b"))
	verifier, err := NewStandardWebhookVerifier(rawSecret)
	require.NoError(t, err)
	_, err = verifier.VerifyAndParseResendWebhook(http.Header{}, oversized)
	assert.ErrorIs(t, err, ErrInvalidResendWebhook)
	_, err = VerifyAndParseResendWebhook(rawSecret, http.Header{}, oversized)
	assert.ErrorIs(t, err, ErrInvalidResendWebhook)
	_, err = VerifyAndParseResendWebhook("!!!invalid-base64!!!", http.Header{}, []byte(`{"type":"email.sent"}`))
	assert.ErrorIs(t, err, ErrInvalidWebhookSecret)
	_, err = verifier.VerifyAndParseResendWebhook(http.Header{}, []byte(`{"type":"email.sent"}`))
	assert.ErrorIs(t, err, ErrMissingWebhookID)
}
