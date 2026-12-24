// SPDX-License-Identifier: MIT

package notifications

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/abeta-dev/go-libs/urlguard"
)

// MaxPushPayloadBytes is the cross-platform push payload byte ceiling enforced
// across W3C Web Push (RFC 8291), FCM HTTP v1, and APNs.
const MaxPushPayloadBytes = 4096

// PushTransport identifies the push delivery protocol for a registered device.
type PushTransport string

// Supported push delivery transports matching the cross-repo wire contract.
const (
	PushTransportWebVAPID   PushTransport = "web_vapid"
	PushTransportFCMWeb     PushTransport = "fcm_web"
	PushTransportFCMAndroid PushTransport = "fcm_android"
	PushTransportFCMIOS     PushTransport = "fcm_ios"
	PushTransportAPNSIOS    PushTransport = "apns_ios"
)

// PushPlatform identifies the client operating environment for a device.
type PushPlatform string

// Supported push client platforms matching the cross-repo wire contract.
const (
	PushPlatformWebDesktop PushPlatform = "web_desktop"
	PushPlatformWebAndroid PushPlatform = "web_android"
	//nolint:gosec // platform enum identifier, not a credential
	PushPlatformWebIOSPWA PushPlatform = "web_ios_pwa"
	PushPlatformAndroid   PushPlatform = "android"
	PushPlatformIOS       PushPlatform = "ios"
	PushPlatformDesktop   PushPlatform = "desktop"
)

// Sentinel errors returned by push senders, validators, and dispatchers.
var (
	// ErrDeviceUnregistered indicates the browser/OS push relay permanently revoked
	// the subscription or registration token (HTTP 404/410 or FCM UNREGISTERED).
	// Callers and workers should prune the device immediately upon receiving this error.
	ErrDeviceUnregistered = errors.New("notifications: push device unregistered or expired")
	// ErrPushPayloadTooLarge indicates the serialized push payload exceeds MaxPushPayloadBytes.
	ErrPushPayloadTooLarge = errors.New("notifications: push payload exceeds 4096 byte limit")
	// ErrInvalidPushEndpoint indicates a Web Push endpoint failed SSRF or relay allowlist validation.
	ErrInvalidPushEndpoint = errors.New("notifications: invalid or disallowed web push endpoint")
	// ErrInvalidPushSubscription indicates missing or malformed Web Push keys or device registration fields.
	ErrInvalidPushSubscription = errors.New("notifications: invalid push subscription or device")
	// ErrInvalidVAPIDConfig indicates missing or malformed VAPID keys or subject.
	ErrInvalidVAPIDConfig = errors.New("notifications: invalid VAPID configuration")
	// ErrInvalidFCMConfig indicates missing or malformed FCM HTTP v1 configuration.
	ErrInvalidFCMConfig = errors.New("notifications: invalid FCM configuration")
	// ErrInvalidAPNSConfig indicates missing or malformed Apple Push Notification service (.p8) configuration.
	ErrInvalidAPNSConfig = errors.New("notifications: invalid APNs configuration")
	// ErrInvalidClickPath indicates a notification clickPath is not a safe relative app path.
	ErrInvalidClickPath = errors.New("notifications: invalid notification click path")
	// ErrMissingPushStore indicates PushDispatcher was invoked without a configured PushDeviceStore.
	ErrMissingPushStore = errors.New("notifications: push device store is required")
)

// WebPushKeys holds the browser-generated P-256 ECDH public key and 16-byte auth secret
// encoded in URL-safe Base64 (RFC 8291).
type WebPushKeys struct {
	P256DH string `json:"p256dh"`
	Auth   string `json:"auth"`
}

// WebPushSubscription is the W3C PushSubscription wire payload produced by browsers.
type WebPushSubscription struct {
	Endpoint       string      `json:"endpoint"`
	ExpirationTime *int64      `json:"expirationTime,omitempty"`
	Keys           WebPushKeys `json:"keys"`
}

// PushDevice represents a persisted push registration bound to a tenant and user.
type PushDevice struct {
	ID         string               `json:"id"`
	TenantID   string               `json:"tenantId"`
	UserID     string               `json:"userId"`
	DeviceID   string               `json:"deviceId"`
	Transport  PushTransport        `json:"transport"`
	Platform   PushPlatform         `json:"platform"`
	WebPush    *WebPushSubscription `json:"webPush,omitempty"`
	Token      string               `json:"token,omitempty"`
	Locale     string               `json:"locale,omitempty"`
	Timezone   string               `json:"timezone,omitempty"`
	AppVersion string               `json:"appVersion,omitempty"`
	// ConsentVersion uses snake_case json:"consent_version,omitempty" to match the
	// cross-repo wire contract (sdui-bff OpenAPI schema and @abeta.dev/push client).
	ConsentVersion string     `json:"consent_version,omitempty"`
	FailureCount   int        `json:"failureCount"`
	LastSeenAt     time.Time  `json:"lastSeenAt"`
	RevokedAt      *time.Time `json:"revokedAt,omitempty"`
	CreatedAt      time.Time  `json:"createdAt"`
	UpdatedAt      time.Time  `json:"updatedAt"`
}

// PushAction describes an interactive button rendered on supported push platforms.
type PushAction struct {
	Action    string `json:"action"`
	Title     string `json:"title"`
	ClickPath string `json:"clickPath"`
}

// PushPayload is the canonical cross-platform push notification envelope shared across
// go-app-kit, sdui-bff, react-libs (@abeta.dev/push), and kmp (:push).
type PushPayload struct {
	Version        int               `json:"v"`
	NotificationID string            `json:"notificationId"`
	Category       string            `json:"category"`
	Title          string            `json:"title"`
	Body           string            `json:"body"`
	ClickPath      string            `json:"clickPath"`
	Tag            string            `json:"tag,omitempty"`
	IconURL        string            `json:"iconUrl,omitempty"`
	BadgeURL       string            `json:"badgeUrl,omitempty"`
	ImageURL       string            `json:"imageUrl,omitempty"`
	Actions        []PushAction      `json:"actions,omitempty"`
	BadgeCount     *int              `json:"badgeCount,omitempty"`
	Priority       Priority          `json:"priority"`
	SentAt         string            `json:"sentAt"`
	ReceiptToken   string            `json:"receiptToken,omitempty"`
	Data           map[string]string `json:"data,omitempty"`
}

// DefaultWebPushAllowedHosts returns the default allowlist of trusted browser push relay
// hostnames and suffix patterns (leading dot matches subdomains) used to prevent SSRF.
func DefaultWebPushAllowedHosts() []string {
	return []string{
		"fcm.googleapis.com",
		"android.googleapis.com",
		"updates.push.services.mozilla.com",
		"web.push.apple.com",
		".push.apple.com",
		".notify.windows.com",
	}
}

// ValidateClickPath verifies that clickPath is a safe application-relative path starting
// with "/" and free of protocol-relative prefixes ("//"), backslashes, or control characters.
func ValidateClickPath(clickPath string) error {
	if clickPath == "" || !strings.HasPrefix(clickPath, "/") || strings.HasPrefix(clickPath, "//") {
		return fmt.Errorf("%w: must be a relative path starting with '/'", ErrInvalidClickPath)
	}
	if strings.Contains(clickPath, "\\") || hasASCIIControl(clickPath) {
		return fmt.Errorf("%w: contains forbidden characters", ErrInvalidClickPath)
	}
	return nil
}

const (
	maxPushAssetHostnameLen = 253
	maxPushAssetDNSLabelLen = 63
)

// SanitizePushAssetURL validates raw as a safe raster push notification asset URL
// (icon, badge, or image) for W3C Web Push, FCM, and APNs payloads, returning the
// trimmed URL when safe. When raw is rejected, fallback is validated with the same
// rules and returned trimmed if safe, failing closed to "" otherwise.
//
// It permits only application-relative paths starting with "/" (excluding root-only
// or whitespace-only paths such as "/", "/%20", "/?v=1", or "/#frag") and absolute
// "https://" URLs with a valid non-empty IPv4/IPv6 literal (without IPv6 zone IDs)
// or RFC 1123 ASCII hostname (1..253 chars, labels 1..63 chars matching
// [A-Za-z0-9] boundaries with interior hyphens and a non-numeric TLD, no trailing
// ":", and optional port in 1..65535) and non-root path. It rejects ASCII/Unicode
// C1 control characters, Unicode format/BiDi/zero-width characters (unicode.Cf)
// and line/paragraph separators, invalid UTF-8, internal whitespace, backslashes,
// protocol-relative prefixes or empty/double-slash segments ("//", raw or via
// percent-decoded "%2f") on both relative and absolute paths, embedded userinfo,
// opaque/non-HTTPS schemes (such as "http:", "javascript:", or "data:"), malformed
// query escapes or unsafe query/fragment runes, any surviving "%" from multi-level
// percent encodings in paths, path traversal segments ("..", including space-padded
// and ";..." matrix-parameterized variants), and vector asset extensions (".svg"
// and ".svgz", case-insensitive across raw and percent-decoded paths, trailing
// whitespace/dots/slashes, dot segments, literal ";"-containing filenames, and
// ";..." matrix parameters) that OS notification trays fail to render.
func SanitizePushAssetURL(raw, fallback string) string {
	if clean, ok := sanitizePushAssetCandidate(raw); ok {
		return clean
	}
	if clean, ok := sanitizePushAssetCandidate(fallback); ok {
		return clean
	}
	return ""
}

func sanitizePushAssetCandidate(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.HasPrefix(trimmed, "//") || hasUnsafePushAssetRune(trimmed, true) {
		return "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", false
	}
	isRelative := strings.HasPrefix(trimmed, "/")
	if !isAllowedPushAssetURLStructure(u, isRelative) {
		return "", false
	}
	if strings.Contains(u.Path, "%") || !isSafePushAssetPath(u.Path, false) || (u.RawPath != "" && !isSafePushAssetPath(u.RawPath, true)) {
		return "", false
	}
	if !isSafePushAssetQueryAndFragment(u) {
		return "", false
	}
	return trimmed, true
}

func hasUnsafePushAssetRune(s string, rejectSpace bool) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == '\\' ||
			unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' ||
			(rejectSpace && unicode.IsSpace(r)) {
			return true
		}
	}
	return false
}

func isAllowedPushAssetURLStructure(u *url.URL, relative bool) bool {
	if u.User != nil || u.Opaque != "" {
		return false
	}
	if relative {
		return u.Scheme == "" && u.Host == ""
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	return isValidPushAssetHost(u)
}

func isValidPushAssetHost(u *url.URL) bool {
	host := u.Hostname()
	if host == "" || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if port := u.Port(); port != "" {
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil || p == 0 {
			return false
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == ""
	}
	return isValidPushAssetHostname(host)
}

func isValidPushAssetHostname(host string) bool {
	if len(host) > maxPushAssetHostnameLen {
		return false
	}
	var lastLabel string
	for label := range strings.SplitSeq(host, ".") {
		if !isValidPushAssetDNSLabel(label) {
			return false
		}
		lastLabel = label
	}
	return !isAllASCIIDigits(lastLabel)
}

func isValidPushAssetDNSLabel(label string) bool {
	if label == "" || len(label) > maxPushAssetDNSLabelLen {
		return false
	}
	if !isASCIIAlphaNum(label[0]) || !isASCIIAlphaNum(label[len(label)-1]) {
		return false
	}
	for i := 1; i < len(label)-1; i++ {
		b := label[i]
		if !isASCIIAlphaNum(b) && b != '-' {
			return false
		}
	}
	return true
}

func isASCIIAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isAllASCIIDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isSafePushAssetQueryAndFragment(u *url.URL) bool {
	if u.RawQuery != "" {
		decodedQuery, err := url.QueryUnescape(u.RawQuery)
		if err != nil || hasUnsafePushAssetRune(decodedQuery, false) {
			return false
		}
	}
	return !hasUnsafePushAssetRune(u.Fragment, false)
}

func isSafePushAssetPath(p string, unescapeSeg bool) bool {
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "//") || hasUnsafePushAssetRune(p, false) {
		return false
	}
	var lastSeg string
	for seg := range strings.SplitSeq(p, "/") {
		if unescapeSeg {
			seg, _ = url.PathUnescape(seg)
		}
		trimmed := strings.TrimSpace(seg)
		if trimmed == "" || trimmed == "." {
			continue
		}
		base, _, _ := strings.Cut(trimmed, ";")
		base = strings.TrimSpace(base)
		if base == ".." {
			return false
		}
		if base == "" || base == "." {
			if hasDisallowedPushAssetSegment(trimmed) {
				return false
			}
			continue
		}
		lastSeg = trimmed
	}
	return lastSeg != "" && !hasDisallowedPushAssetSegment(lastSeg)
}

func hasDisallowedPushAssetSegment(seg string) bool {
	for part := range strings.SplitSeq(seg, ";") {
		if hasDisallowedPushAssetExt(part) {
			return true
		}
	}
	return false
}

func hasDisallowedPushAssetExt(p string) bool {
	s := strings.TrimRightFunc(p, func(r rune) bool {
		return r == '.' || unicode.IsSpace(r)
	})
	n := len(s)
	return (n >= 4 && strings.EqualFold(s[n-4:], ".svg")) ||
		(n >= 5 && strings.EqualFold(s[n-5:], ".svgz"))
}

func normalizePushPayload(p PushPayload) PushPayload {
	p.IconURL = SanitizePushAssetURL(p.IconURL, "")
	p.BadgeURL = SanitizePushAssetURL(p.BadgeURL, "")
	p.ImageURL = SanitizePushAssetURL(p.ImageURL, "")
	return p
}

// ValidateWebPushEndpoint validates a client-supplied Web Push endpoint URL against
// go-libs/urlguard SSRF defenses and the configured push relay host allowlist.
func ValidateWebPushEndpoint(raw string, allowedHosts []string, opts ...urlguard.Option) (*url.URL, error) {
	parsed, err := urlguard.Validate(raw, opts...)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPushEndpoint, err)
	}
	if parsed.Scheme == "https" {
		if port := parsed.Port(); port != "" && port != "443" {
			return nil, fmt.Errorf("%w: web push HTTPS endpoint must use port 443, got %q", ErrInvalidPushEndpoint, port)
		}
	}
	if len(allowedHosts) == 0 {
		allowedHosts = DefaultWebPushAllowedHosts()
	}
	host := strings.ToLower(parsed.Hostname())
	if !matchesAllowedHost(host, allowedHosts) {
		return nil, fmt.Errorf("%w: host %q is not in push relay allowlist", ErrInvalidPushEndpoint, host)
	}
	return parsed, nil
}

func matchesAllowedHost(host string, allowed []string) bool {
	for _, pattern := range allowed {
		p := strings.ToLower(strings.TrimSpace(pattern))
		if p == "" {
			continue
		}
		if p == "*" {
			return true
		}
		if strings.HasPrefix(p, ".") {
			if strings.HasSuffix(host, p) && len(host) > len(p) {
				return true
			}
			continue
		}
		if host == p {
			return true
		}
	}
	return false
}

// MarshalBounded normalizes defaults, sanitizes IconURL/BadgeURL/ImageURL via
// SanitizePushAssetURL, validates ClickPath and Actions, marshals the canonical
// PushPayload to JSON, and enforces the 4,096-byte cross-platform ceiling.
func (p PushPayload) MarshalBounded() ([]byte, error) {
	normalized := normalizePushPayload(p)
	if normalized.Version <= 0 {
		normalized.Version = 1
	}
	if strings.TrimSpace(normalized.Title) == "" {
		return nil, fmt.Errorf("%w: title is required", ErrInvalidPushSubscription)
	}
	if normalized.ClickPath == "" {
		normalized.ClickPath = "/"
	}
	if err := ValidateClickPath(normalized.ClickPath); err != nil {
		return nil, err
	}
	for _, act := range normalized.Actions {
		if err := ValidateClickPath(act.ClickPath); err != nil {
			return nil, err
		}
	}
	if normalized.Priority == "" {
		normalized.Priority = PriorityNormal
	}
	if normalized.SentAt == "" {
		normalized.SentAt = time.Now().UTC().Format(time.RFC3339)
	}
	raw, _ := json.Marshal(normalized)
	if len(raw) > MaxPushPayloadBytes {
		return nil, fmt.Errorf("%w: got %d bytes", ErrPushPayloadTooLarge, len(raw))
	}
	return raw, nil
}

func pushUrgencyHeader(p Priority) string {
	switch p {
	case PriorityCritical, PriorityHigh:
		return "high"
	case PriorityLow:
		return "low"
	default:
		return "normal"
	}
}

func pushPayloadFromMessage(msg Message) PushPayload {
	return normalizePushPayload(PushPayload{
		Version:        1,
		NotificationID: msg.ID,
		Category:       msg.Metadata["category"],
		Title:          msg.Title,
		Body:           msg.Body,
		ClickPath:      msg.Metadata["click_path"],
		Tag:            msg.Metadata["tag"],
		IconURL:        msg.Metadata["icon_url"],
		BadgeURL:       msg.Metadata["badge_url"],
		ImageURL:       msg.Metadata["image_url"],
		Priority:       msg.Priority,
		ReceiptToken:   msg.Metadata["receipt_token"],
	})
}

func dispatchPushMessage(ctx context.Context, msg Message, deliver func(ctx context.Context, recipient string, payload PushPayload) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(msg.Recipients) == 0 {
		return ErrEmptyRecipients
	}
	payload := pushPayloadFromMessage(msg)
	for _, recipient := range msg.Recipients {
		if err := deliver(ctx, recipient, payload); err != nil {
			return err
		}
	}
	return nil
}
