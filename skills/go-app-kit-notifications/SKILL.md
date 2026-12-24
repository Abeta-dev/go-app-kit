---
name: go-app-kit-notifications
description: "Dispatch synchronous and asynchronous multi-channel notifications (pure-stdlib Web Push RFC 8291/8292 VAPID, FCM HTTP v1, direct APNs HTTP/2 .p8, multi-device PushDispatcher, SMTP Email, Brevo Email, Resend HTTP API Email, Recipient-Timezone Quiet-Hours Deferrer, Meta WhatsApp Cloud API, Indian DLT SMS, Slack, HMAC-SHA256 Webhooks, and push-first 24h Service-Window Cascade Router) using github.com/abeta-dev/go-app-kit/notifications. Use when wiring notification brokers, Web Push/FCM/APNs device dispatch, Resend/Brevo email delivery, quiet-hours deferral, cost-aware channel cascades, or verifying webhook signatures."
---

# `go-app-kit/notifications` — Multi-Channel Notification Broker Subskill

Use this skill when dispatching notifications across Email, Brevo, WhatsApp, SMS, Slack, or signed Webhooks via `github.com/abeta-dev/go-app-kit/notifications`.

## 1. Broker Setup & Pluggable Channel Senders

`notifications.Broker` uses `github.com/abeta-dev/go-libs/workerpool` under the hood for bounded, panic-safe asynchronous fan-out:

```go
import (
	"context"
	"time"
	"github.com/abeta-dev/go-app-kit/notifications"
)

cfg := notifications.DefaultConfig()
cfg.Workers = 8
cfg.QueueSize = 256

broker := notifications.NewBroker(cfg)
defer broker.Close() // drains in-flight async tasks gracefully

// Register only the channels your service uses:
broker.RegisterSender(notifications.NewEmailSender(emailCfg)) // RFC 2047 MIME + attachments
if whatsappSender, err := notifications.NewWhatsAppSender(whatsappCfg); err == nil {
	broker.RegisterSender(whatsappSender) // Meta Cloud API v20+ (text or Metadata["template_name"] templates)
}
if smsSender, err := notifications.NewSMSSender(smsCfg); err == nil {
	broker.RegisterSender(smsSender) // Indian DLT (PEID, TemplateID, or per-message Metadata["template_id"])
}
if brevoSender, err := notifications.NewBrevoSender(brevoCfg); err == nil {
	broker.RegisterSender(brevoSender) // Brevo API v3 transactional email (HTML-escaped fallback, 1 MiB response cap)
}
if resendSender, err := notifications.NewResendSender(resendCfg); err == nil {
	broker.RegisterSender(resendSender) // Pure-stdlib Resend HTTP API transactional email
}
broker.RegisterSender(notifications.NewSlackSender(slackCfg))     // Priority color-coded blocks
broker.RegisterSender(notifications.NewWebhookSender(webhookCfg)) // HMAC-SHA256 signed POST
```

---

## 2. Synchronous vs. Asynchronous Dispatch

Use `broker.Send(ctx, msg)` when the caller must block on delivery confirmation, or `broker.SendAsync(ctx, msg)` for non-blocking background fan-out:

```go
err := broker.SendAsync(ctx, notifications.Message{
	ID:         "msg-inv-100",
	Title:      "Tax Invoice INV-100 Issued",
	Body:       "Please find your GST tax invoice attached.",
	Priority:   notifications.PriorityHigh,
	Recipients: []string{"accounts@buyer.in"},
	Channels:   []notifications.Channel{notifications.ChannelEmail, notifications.ChannelSlack},
	Attachments: []notifications.Attachment{
		{
			Filename:    "INV-100.pdf",
			ContentType: "application/pdf",
			Data:        pdfBytes,
		},
	},
})
```

---

## 3. Outbound & Inbound Webhook Security (HMAC-SHA256, Standard Webhooks / Svix & Replay Defense)

`NewWebhookSender` signs payloads with `X-Signature-SHA256` and binds the timestamp. On the receiving end, verify custom webhooks with `WebhookVerifier` or verify Standard Webhooks / Svix providers (e.g., Resend, Clerk, Svix) with `StandardWebhookVerifier` (`whsec_<base64>` secret format, `webhook-*` and `svix-*` headers, space-delimited multi-signature key rotation `v1,<base64>`, constant-time HMAC-SHA256, configurable replay window):

```go
verifier := notifications.NewWebhookVerifier(sharedSecret, 5*time.Minute)
if err := verifier.Verify(timestampHeader, signatureHeader, payloadBytes); err != nil {
	// Reject with HTTP 401 Unauthorized
}

// Standard Webhooks / Svix verification (Resend, Svix, etc.) + Resend event decoding
svixVerifier, _ := notifications.NewStandardWebhookVerifier(whsecSecret,
	notifications.WithStandardWebhookTolerance(5*time.Minute),
)
evt, err := svixVerifier.VerifyAndParseResendWebhook(r.Header, rawBody)
if err == nil && evt.IsPermanentSuppression() {
	// Suppress future non-essential sends to evt.Data.To
}
```

---

## 4. Fallback Chains & 24-Hour Cascade Router

Use `broker.SendWithFallback(ctx, msg, chain)` for ordered channel failover and `EvaluateCascade(now, window, urgent, policy)` to select zero-cost delivery before urgent paid fallbacks (`ChannelWhatsAppTemplate`, `ChannelDLTSMS`):

```go
_, _ = broker.SendWithFallback(ctx, msg, []notifications.Channel{
	notifications.ChannelWhatsApp,
	notifications.ChannelSMS,
	notifications.ChannelEmail,
})

decision := notifications.EvaluateCascade(
	time.Now().UTC(),
	&notifications.ServiceWindow{Recipient: "+919876543210", ExpiresAt: expiresAt},
	true,
	notifications.CascadePolicy{PreferFreeSessionWindow: true, FallbackToSMSOnUrgent: true},
)
```

---

## 5. Resend HTTP API Sender (`Headers`, `Tags`, `SendWithResult`, `*ProviderError`) & Quiet-Hours (`*time.Location`)

Use `NewResendSender` for pure-stdlib `POST /emails` dispatch (validating strict HTTP/HTTPS `BaseURL` via `ErrResendInvalidBaseURL`, rejecting control characters in `APIKey` via `ErrResendInvalidAPIKey`, refusing HTTP redirects on the default client, supporting `HTMLBody` or `Metadata["html"]`, `Metadata["reply_to"]`, `Metadata["idempotency_key"]`, custom email headers via `WithDefaultHeaders` / `DefaultHeaders` and per-message `Metadata["header:<Name>"]` with `ErrResendInvalidHeader` rejecting reserved RFC 5322/MIME/HTTP headers, CR/LF, Unicode C1/BiDi controls, and excessive header counts/lengths for RFC 8058 `List-Unsubscribe`, typed `ResendTag` via `DefaultTags` / `Metadata["tags"]` / `Metadata["tag:<name>"]`, message ID capture via `SendWithResult` or `OnSent`, and PII-free structured `*ProviderError` never leaking raw HTTP bodies). Use `NewQuietHours` (`IsQuiet`/`NextAllowedTime` by IANA string or `IsQuietIn`/`NextAllowedTimeIn` by pre-loaded `*time.Location`) to defer non-urgent notifications across daytime, overnight, and DST transitions:

```go
resendSender, err := notifications.NewResendSender(notifications.ResendConfig{
	APIKey:      "re_test_key",
	FromEmail:   "alerts@example.com",
	FromName:    "Platform Notifications",
	DefaultTags: []notifications.ResendTag{{Name: "service", Value: "billing"}},
	OnSent:      func(_ context.Context, _ notifications.Message, res notifications.ResendSendResult) { _ = res.MessageID },
	Timeout:     10 * time.Second,
})
if err == nil {
	broker.RegisterSender(resendSender)
}

qh, _ := notifications.NewQuietHours(22, 8, "UTC") // 22:00..08:00 overnight local quiet window
now := time.Now().UTC()
ist, _ := time.LoadLocation("Asia/Kolkata")
if qh.IsQuietIn(now, ist) {
	deliverAt := qh.NextAllowedTimeIn(now, ist) // exact UTC instant at 08:00 local
	_ = deliverAt
}
```

---

## 6. Pure-Stdlib Web Push (RFC 8291/8292), FCM HTTP v1, Direct APNs HTTP/2 `.p8`, Multi-Device `PushDispatcher` & PostgreSQL `notifications/pgstore`

Use `NewWebPushSender` for zero-dependency W3C Web Push (`aes128gcm` + ES256 VAPID + `go-libs/urlguard` SSRF allowlisting + `ValidateWebPushSubscription` mathematical NIST P-256 curve validation via `crypto/ecdh` + `SanitizePushAssetURL` raster-only push asset URL hygiene (validating both `raw` and `fallback` fail-closed to `""`, enforced centrally across `PushPayload.MarshalBounded`, Web Push, FCM, APNs, `PushDispatcher`, and `icon_url`/`badge_url`/`image_url` metadata against `.svg`/`.svgz` across raw and percent-decoded paths including trailing whitespace/dots/slashes, dot segments, literal `;` filenames, and `;...` matrix params, `unicode.Cf`/BiDi/control chars, multi-level `%` encodings, malformed/non-RFC 1123 hosts, IPv6 zones, invalid ports/queries/fragments, non-HTTPS/opaque/userinfo/protocol-relative URLs, empty/`//` path segments on relative and absolute paths, space-padded `..` traversal, and root-only/whitespace-only paths), `NewFCMSender` + `NewServiceAccountTokenProvider` for FCM HTTP v1 (Android notification channels, APNs headers, webpush `fcm_options.link` + sanitized `webpush.notification`), `NewAPNSSender` for direct Apple APNs HTTP/2 `.p8` delivery (stateless ES256 JWT with automatic 45-minute rotation), and `NewPushDispatcher` (`WithPushAPNS`, `WithPushQuietHours`, `WithPushRecipientTimezone`) + `DispatchWithOptions` (`WithDispatchTimezone`, `WithDispatchQuietHours`) for multi-user quiet-hours-aware multi-device fan-out with automatic HTTP `404`/`410`, APNs `BadDeviceToken`, and FCM `UNREGISTERED` dead-token pruning.

Timezone resolution in `DispatchWithOptions` follows a strict 4-level deterministic precedence (skipping invalid IANA strings and Go's non-IANA `"Local"` keyword rather than short-circuiting valid fallbacks):
1. Explicit per-call `WithDispatchTimezone(tz)` (trimmed, valid IANA)
2. Dispatcher default `WithPushRecipientTimezone(tz)` (pre-loaded valid IANA)
3. Lexicographically smallest active `DeviceID` whose trimmed `device.Timezone` is a valid IANA zone
4. `nil` (handled by `QuietHours.DefaultTimezone`, then `time.UTC`)

For durable PostgreSQL persistence while keeping core `notifications` `pgx`-free, apply `notifications/ddl/001_push_devices.sql` and import `github.com/abeta-dev/go-app-kit/notifications/pgstore` (`pgstore.NewStore(pool)`), enforcing `UNIQUE (tenant_id, device_id)` atomic ownership rebinding (atomically updating or clearing `PushDevice.ConsentVersion`), `ValidatePushDevice` / `NormalizePushDevice` (canonical `PushTransport*` membership, ASCII control-char rejection, DDL `VARCHAR` bounds, and RFC 8291 P-256 curve validation), `json.RawMessage` `QueryExecModeSimpleProtocol` (PgBouncer) compatibility, tenant-scoped idempotent revocation, and deterministic `device_id` ordering:

```go
import (
	"github.com/abeta-dev/go-app-kit/notifications"
	notifpg "github.com/abeta-dev/go-app-kit/notifications/pgstore"
)

pubKey, privKey, _ := notifications.GenerateVAPIDKeys()
webPush, _ := notifications.NewWebPushSender(notifications.WebPushConfig{
	Subject:         "mailto:alerts@abeta.dev",
	PublicKey:       pubKey,
	PrivateKey:      privKey,
})
apnsSender, _ := notifications.NewAPNSSender(notifications.APNSConfig{
	TeamID:        teamID,
	KeyID:         keyID,
	BundleID:      "dev.abeta.app",
	PrivateKeyPEM: p8PEM,
})
store, _ := notifpg.NewStore(pgPool) // or notifications.NewMemoryPushDeviceStore()
dispatcher := notifications.NewPushDispatcher(
	store, webPush, nil,
	notifications.WithPushAPNS(apnsSender),
	notifications.WithPushQuietHours(qh),
	notifications.WithPushRecipientTimezone("UTC"),
)

res, _ := dispatcher.DispatchWithOptions(
	ctx, "tenant-1", "user-1",
	notifications.PushPayload{
		NotificationID: "evt-inv-42",
		Category:       "billing",
		Priority:       notifications.PriorityNormal,
		Title:          "Invoice Paid",
		Body:           "Invoice INV-42 settled.",
		ClickPath:      "/invoices/INV-42",
	},
	notifications.WithDispatchTimezone("Asia/Kolkata"),
	notifications.WithDispatchQuietHours(userQuietHours),
)
_ = res // Sent, Pruned, Deferred, DeferredUntil, Failed
```
