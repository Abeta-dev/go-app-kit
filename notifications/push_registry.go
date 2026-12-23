// SPDX-License-Identifier: MIT

package notifications

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// PushDeviceStore persists active and revoked push registrations per (tenant, user, device).
type PushDeviceStore interface {
	UpsertDevice(ctx context.Context, device PushDevice) (PushDevice, error)
	RevokeDevice(ctx context.Context, tenantID, userID, deviceID string) error
	ListActiveDevices(ctx context.Context, tenantID, userID string) ([]PushDevice, error)
}

type pushDeviceKey struct {
	tenantID string
	deviceID string
}

// MemoryPushDeviceStore is a concurrency-safe in-memory PushDeviceStore enforcing
// unique (tenantID, deviceID) ownership rebinding so shared devices never leak across users.
type MemoryPushDeviceStore struct {
	mu      sync.RWMutex
	devices map[pushDeviceKey]PushDevice
	now     func() time.Time
}

var _ PushDeviceStore = (*MemoryPushDeviceStore)(nil)

// NewMemoryPushDeviceStore constructs a thread-safe in-memory PushDeviceStore.
func NewMemoryPushDeviceStore() *MemoryPushDeviceStore {
	return &MemoryPushDeviceStore{
		devices: make(map[pushDeviceKey]PushDevice),
		now:     time.Now,
	}
}

func makePushDeviceKey(tenantID, deviceID string) pushDeviceKey {
	return pushDeviceKey{
		tenantID: strings.TrimSpace(tenantID),
		deviceID: strings.TrimSpace(deviceID),
	}
}

const (
	maxPushPlatformLen       = 32
	maxPushLocaleLen         = 32
	maxPushTimezoneLen       = 64
	maxPushAppVersionLen     = 64
	maxPushConsentVersionLen = 64
)

func isValidPushTransport(t PushTransport) bool {
	switch t {
	case PushTransportWebVAPID,
		PushTransportFCMWeb,
		PushTransportFCMAndroid,
		PushTransportFCMIOS,
		PushTransportAPNSIOS:
		return true
	default:
		return false
	}
}

func validatePushMetadataField(name, raw string, maxLen int) error {
	if hasASCIIControl(raw) {
		return fmt.Errorf("%w: %s contains control characters", ErrInvalidPushSubscription, name)
	}
	if maxLen > 0 && len(strings.TrimSpace(raw)) > maxLen {
		return fmt.Errorf("%w: %s exceeds %d bytes", ErrInvalidPushSubscription, name, maxLen)
	}
	return nil
}

// ValidatePushDevice verifies required ownership identifiers, canonical PushTransport
// membership, ASCII control-character hygiene, PostgreSQL DDL VARCHAR length ceilings
// (platform/locale <= 32, timezone/appVersion/consentVersion <= 64), and transport-specific
// credentials including RFC 8291 P-256 curve validation for PushTransportWebVAPID.
func ValidatePushDevice(device PushDevice) error {
	if strings.TrimSpace(device.TenantID) == "" || strings.TrimSpace(device.UserID) == "" || strings.TrimSpace(device.DeviceID) == "" {
		return fmt.Errorf("%w: tenantId, userId, and deviceId are required", ErrInvalidPushSubscription)
	}
	fields := [...]struct {
		name   string
		value  string
		maxLen int
	}{
		{"id", device.ID, 0},
		{"tenantId", device.TenantID, 0},
		{"userId", device.UserID, 0},
		{"deviceId", device.DeviceID, 0},
		{"transport", string(device.Transport), 0},
		{"platform", string(device.Platform), maxPushPlatformLen},
		{"locale", device.Locale, maxPushLocaleLen},
		{"timezone", device.Timezone, maxPushTimezoneLen},
		{"appVersion", device.AppVersion, maxPushAppVersionLen},
		{"consentVersion", device.ConsentVersion, maxPushConsentVersionLen},
	}
	for _, f := range fields {
		if err := validatePushMetadataField(f.name, f.value, f.maxLen); err != nil {
			return err
		}
	}
	transport := PushTransport(strings.TrimSpace(string(device.Transport)))
	if !isValidPushTransport(transport) {
		return fmt.Errorf("%w: unsupported transport %q", ErrInvalidPushSubscription, transport)
	}
	if transport == PushTransportWebVAPID {
		if device.WebPush == nil {
			return fmt.Errorf("%w: webPush subscription is required for web_vapid", ErrInvalidPushSubscription)
		}
		return ValidateWebPushSubscription(*device.WebPush)
	}
	if hasASCIIControl(device.Token) || strings.TrimSpace(device.Token) == "" {
		return fmt.Errorf("%w: token is required and must not contain control characters for transport %q", ErrInvalidPushSubscription, transport)
	}
	return nil
}

func cloneWebPushSubscription(wp *WebPushSubscription) *WebPushSubscription {
	if wp == nil {
		return nil
	}
	cp := *wp
	if cp.ExpirationTime != nil {
		exp := *cp.ExpirationTime
		cp.ExpirationTime = &exp
	}
	return &cp
}

// NormalizePushDevice validates device via ValidatePushDevice, trims all string fields
// (including Transport and Platform), defensively clones WebPush (and ExpirationTime),
// and clears opposite-transport credentials so store adapters share one canonical shape.
func NormalizePushDevice(device PushDevice) (PushDevice, error) {
	if err := ValidatePushDevice(device); err != nil {
		return PushDevice{}, err
	}
	device.ID = strings.TrimSpace(device.ID)
	device.TenantID = strings.TrimSpace(device.TenantID)
	device.UserID = strings.TrimSpace(device.UserID)
	device.DeviceID = strings.TrimSpace(device.DeviceID)
	device.Transport = PushTransport(strings.TrimSpace(string(device.Transport)))
	device.Platform = PushPlatform(strings.TrimSpace(string(device.Platform)))
	device.Token = strings.TrimSpace(device.Token)
	device.Locale = strings.TrimSpace(device.Locale)
	device.Timezone = strings.TrimSpace(device.Timezone)
	device.AppVersion = strings.TrimSpace(device.AppVersion)
	device.ConsentVersion = strings.TrimSpace(device.ConsentVersion)
	if device.Transport == PushTransportWebVAPID {
		wp := cloneWebPushSubscription(device.WebPush)
		wp.Endpoint = strings.TrimSpace(wp.Endpoint)
		wp.Keys.P256DH = strings.TrimSpace(wp.Keys.P256DH)
		wp.Keys.Auth = strings.TrimSpace(wp.Keys.Auth)
		device.WebPush = wp
		device.Token = ""
	} else {
		device.WebPush = nil
	}
	return device, nil
}

func clonePushDevice(dev PushDevice) PushDevice {
	dev.WebPush = cloneWebPushSubscription(dev.WebPush)
	return dev
}

// UpsertDevice validates and inserts or rebinds a device registration for (tenantID, deviceID),
// atomically updating or clearing ConsentVersion on shared-device ownership rebinding.
func (s *MemoryPushDeviceStore) UpsertDevice(ctx context.Context, device PushDevice) (PushDevice, error) {
	if err := ctx.Err(); err != nil {
		return PushDevice{}, err
	}
	normalized, err := NormalizePushDevice(device)
	if err != nil {
		return PushDevice{}, err
	}

	now := s.now().UTC()
	key := makePushDeviceKey(normalized.TenantID, normalized.DeviceID)

	s.mu.Lock()
	defer s.mu.Unlock()

	if existing, ok := s.devices[key]; ok {
		normalized.ID = existing.ID
		normalized.CreatedAt = existing.CreatedAt
	} else {
		if normalized.ID == "" {
			normalized.ID = uuid.Must(uuid.NewV7()).String()
		}
		normalized.CreatedAt = now
	}
	normalized.RevokedAt = nil
	normalized.FailureCount = 0
	normalized.LastSeenAt = now
	normalized.UpdatedAt = now
	s.devices[key] = normalized
	return clonePushDevice(normalized), nil
}

// RevokeDevice marks an active device revoked if it belongs to (tenantID, userID).
// Repeated revocations preserve the original RevokedAt timestamp.
func (s *MemoryPushDeviceStore) RevokeDevice(ctx context.Context, tenantID, userID, deviceID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	key := makePushDeviceKey(tenantID, deviceID)
	trimmedUser := strings.TrimSpace(userID)
	now := s.now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	dev, ok := s.devices[key]
	if !ok || dev.UserID != trimmedUser || dev.RevokedAt != nil {
		return nil
	}
	dev.RevokedAt = &now
	dev.UpdatedAt = now
	s.devices[key] = dev
	return nil
}

// ListActiveDevices returns all non-revoked push devices for (tenantID, userID) ordered by DeviceID.
func (s *MemoryPushDeviceStore) ListActiveDevices(ctx context.Context, tenantID, userID string) ([]PushDevice, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	trimmedTenant := strings.TrimSpace(tenantID)
	trimmedUser := strings.TrimSpace(userID)

	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]PushDevice, 0)
	for _, dev := range s.devices {
		if dev.TenantID == trimmedTenant && dev.UserID == trimmedUser && dev.RevokedAt == nil {
			out = append(out, clonePushDevice(dev))
		}
	}
	slices.SortFunc(out, func(a, b PushDevice) int {
		return strings.Compare(a.DeviceID, b.DeviceID)
	})
	return out, nil
}

// PushDispatchResult summarizes multi-device delivery outcomes for a single notification dispatch.
type PushDispatchResult struct {
	Sent          int
	Failed        int
	Pruned        int
	Deferred      bool
	DeferredUntil time.Time
}

// PushDispatcher coordinates fan-out delivery across a user's active WebPush, FCM, and APNs devices,
// enforcing recipient quiet hours and automatically pruning unregistered/expired devices.
type PushDispatcher struct {
	store        PushDeviceStore
	webPush      *WebPushSender
	fcm          *FCMSender
	apns         *APNSSender
	quietHours   *QuietHours
	recipientLoc *time.Location
	now          func() time.Time
}

// PushDispatcherOption configures optional behavior on PushDispatcher.
type PushDispatcherOption func(*PushDispatcher)

// PushDispatchOption configures per-call overrides on PushDispatcher.DispatchWithOptions
// so a single shared PushDispatcher can serve multi-user timezone and quiet-hours preferences.
type PushDispatchOption func(*pushDispatchConfig)

type pushDispatchConfig struct {
	timezone   string
	quietHours *QuietHours
}

// WithPushAPNS configures direct APNs HTTP/2 (.p8) delivery for PushTransportAPNSIOS devices.
func WithPushAPNS(apns *APNSSender) PushDispatcherOption {
	return func(d *PushDispatcher) {
		d.apns = apns
	}
}

// WithPushQuietHours configures recipient-timezone quiet-hours deferral for non-urgent pushes.
func WithPushQuietHours(qh QuietHours) PushDispatcherOption {
	return func(d *PushDispatcher) {
		q := qh
		d.quietHours = &q
	}
}

// WithPushRecipientTimezone configures a default fallback recipient IANA timezone used when
// no per-call WithDispatchTimezone override is provided. The location is pre-loaded once at
// construction time (invalid identifiers and "Local" are ignored and fall through cleanly).
func WithPushRecipientTimezone(tz string) PushDispatcherOption {
	return func(d *PushDispatcher) {
		d.recipientLoc = loadIANALocation(tz)
	}
}

// WithPushClock overrides wall-clock time for deterministic tests.
func WithPushClock(now func() time.Time) PushDispatcherOption {
	return func(d *PushDispatcher) {
		if now != nil {
			d.now = now
		}
	}
}

// WithDispatchTimezone overrides the recipient IANA timezone for a single DispatchWithOptions call.
func WithDispatchTimezone(tz string) PushDispatchOption {
	return func(cfg *pushDispatchConfig) {
		cfg.timezone = strings.TrimSpace(tz)
	}
}

// WithDispatchQuietHours overrides the dispatcher's default QuietHours for a single
// DispatchWithOptions call (including disabling quiet hours via StartHour == EndHour).
func WithDispatchQuietHours(qh QuietHours) PushDispatchOption {
	return func(cfg *pushDispatchConfig) {
		q := qh
		cfg.quietHours = &q
	}
}

// NewPushDispatcher builds a multi-device PushDispatcher backed by store and optional senders.
func NewPushDispatcher(store PushDeviceStore, webPush *WebPushSender, fcm *FCMSender, opts ...PushDispatcherOption) *PushDispatcher {
	d := &PushDispatcher{
		store:   store,
		webPush: webPush,
		fcm:     fcm,
		now:     time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(d)
		}
	}
	return d
}

// Dispatch fans out payload across every active device of (tenantID, userID), pruning dead
// tokens automatically when a provider returns ErrDeviceUnregistered.
func (d *PushDispatcher) Dispatch(ctx context.Context, tenantID, userID string, payload PushPayload) (PushDispatchResult, error) {
	return d.DispatchWithOptions(ctx, tenantID, userID, payload)
}

// DispatchWithOptions fans out payload across every active device of (tenantID, userID) with
// optional per-recipient overrides (WithDispatchTimezone, WithDispatchQuietHours).
//
// Invalid QuietHours bounds (< 0 or > 23) fail closed with ErrInvalidQuietHours (StartHour == EndHour
// within 0..23 remains a valid opt-out that disables quiet hours).
//
// Quiet-hours *time.Location resolution follows a strict deterministic precedence, skipping
// invalid IANA identifiers (and Go's non-IANA "Local" keyword) rather than short-circuiting
// valid lower-precedence timezones:
//  1. Explicit per-call WithDispatchTimezone(tz) (trimmed, valid IANA)
//  2. Dispatcher default WithPushRecipientTimezone(tz) (pre-loaded valid IANA)
//  3. Lexicographically smallest DeviceID whose trimmed device.Timezone is a valid IANA zone
//  4. nil (handled by QuietHours.DefaultTimezone, then time.UTC)
func (d *PushDispatcher) DispatchWithOptions(
	ctx context.Context,
	tenantID, userID string,
	payload PushPayload,
	opts ...PushDispatchOption,
) (PushDispatchResult, error) {
	if err := ctx.Err(); err != nil {
		return PushDispatchResult{}, err
	}
	if d == nil || d.store == nil {
		return PushDispatchResult{}, ErrMissingPushStore
	}

	explicitTZ, effectiveQH, err := resolveDispatchOptions(d.quietHours, opts)
	if err != nil {
		return PushDispatchResult{}, err
	}

	devices, err := d.store.ListActiveDevices(ctx, tenantID, userID)
	if err != nil {
		return PushDispatchResult{}, err
	}
	if len(devices) == 0 {
		return PushDispatchResult{}, nil
	}

	if shouldEvaluateQuietHours(effectiveQH, payload) {
		loc := resolveDispatchLocation(explicitTZ, d.recipientLoc, devices)
		now := d.now().UTC()
		if effectiveQH.IsQuietIn(now, loc) {
			until := effectiveQH.NextAllowedTimeIn(now, loc)
			return PushDispatchResult{Deferred: true, DeferredUntil: until}, nil
		}
	}

	return d.fanOutDevices(ctx, tenantID, userID, devices, payload)
}

func resolveDispatchOptions(defaultQH *QuietHours, opts []PushDispatchOption) (explicitTZ string, effectiveQH *QuietHours, err error) {
	var cfg pushDispatchConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	effectiveQH = defaultQH
	if cfg.quietHours != nil {
		effectiveQH = cfg.quietHours
	}
	if effectiveQH != nil && (!isValidQuietHour(effectiveQH.StartHour) || !isValidQuietHour(effectiveQH.EndHour)) {
		return "", nil, fmt.Errorf("%w: hours must be within 0..23 (got %d..%d)", ErrInvalidQuietHours, effectiveQH.StartHour, effectiveQH.EndHour)
	}
	return cfg.timezone, effectiveQH, nil
}

func (d *PushDispatcher) fanOutDevices(
	ctx context.Context,
	tenantID, userID string,
	devices []PushDevice,
	payload PushPayload,
) (PushDispatchResult, error) {
	var (
		res  PushDispatchResult
		errs []error
	)
	for _, dev := range devices {
		sendErr := d.sendToDevice(ctx, dev, payload)
		if sendErr == nil {
			res.Sent++
			continue
		}
		if errors.Is(sendErr, ErrDeviceUnregistered) {
			_ = d.store.RevokeDevice(ctx, tenantID, userID, dev.DeviceID)
			res.Pruned++
			continue
		}
		res.Failed++
		errs = append(errs, sendErr)
	}
	return res, errors.Join(errs...)
}

func shouldEvaluateQuietHours(qh *QuietHours, payload PushPayload) bool {
	if qh == nil || !qh.isActive() {
		return false
	}
	return payload.Priority != PriorityCritical && payload.Priority != PriorityHigh && payload.Category != "security"
}

func loadIANALocation(tz string) *time.Location {
	clean := strings.TrimSpace(tz)
	if clean == "" || strings.EqualFold(clean, "local") {
		return nil
	}
	loc, err := time.LoadLocation(clean)
	if err != nil {
		return nil
	}
	return loc
}

func resolveDispatchLocation(explicitTZ string, defaultLoc *time.Location, devices []PushDevice) *time.Location {
	if loc := loadIANALocation(explicitTZ); loc != nil {
		return loc
	}
	if defaultLoc != nil {
		return defaultLoc
	}
	var (
		bestDeviceID string
		bestLoc      *time.Location
	)
	for i := range devices {
		if bestLoc != nil && devices[i].DeviceID >= bestDeviceID {
			continue
		}
		loc := loadIANALocation(devices[i].Timezone)
		if loc == nil {
			continue
		}
		bestDeviceID = devices[i].DeviceID
		bestLoc = loc
	}
	return bestLoc
}

func (d *PushDispatcher) sendToDevice(ctx context.Context, dev PushDevice, payload PushPayload) error {
	switch dev.Transport {
	case PushTransportWebVAPID:
		if d.webPush == nil || dev.WebPush == nil {
			return fmt.Errorf("%w: %s", ErrNoSenderRegistered, dev.Transport)
		}
		return d.webPush.SendToSubscription(ctx, *dev.WebPush, payload, 0)
	case PushTransportFCMWeb, PushTransportFCMAndroid, PushTransportFCMIOS:
		if d.fcm == nil {
			return fmt.Errorf("%w: %s", ErrNoSenderRegistered, dev.Transport)
		}
		return d.fcm.SendToToken(ctx, dev.Token, payload)
	case PushTransportAPNSIOS:
		if d.apns == nil {
			return fmt.Errorf("%w: %s", ErrNoSenderRegistered, dev.Transport)
		}
		return d.apns.SendToToken(ctx, dev.Token, payload, 0)
	default:
		return fmt.Errorf("%w: %s", ErrNoSenderRegistered, dev.Transport)
	}
}
