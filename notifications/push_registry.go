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
)

// PushDeviceStore persists active and revoked push registrations per (tenant, user, device).
type PushDeviceStore interface {
	UpsertDevice(ctx context.Context, device PushDevice) (PushDevice, error)
	RevokeDevice(ctx context.Context, tenantID, userID, deviceID string) error
	ListActiveDevices(ctx context.Context, tenantID, userID string) ([]PushDevice, error)
}

// MemoryPushDeviceStore is a concurrency-safe in-memory PushDeviceStore enforcing
// unique (tenantID, deviceID) ownership rebinding so shared devices never leak across users.
type MemoryPushDeviceStore struct {
	mu      sync.RWMutex
	devices map[string]PushDevice // key: tenantID + ":" + deviceID
	now     func() time.Time
}

var _ PushDeviceStore = (*MemoryPushDeviceStore)(nil)

// NewMemoryPushDeviceStore constructs a thread-safe in-memory PushDeviceStore.
func NewMemoryPushDeviceStore() *MemoryPushDeviceStore {
	return &MemoryPushDeviceStore{
		devices: make(map[string]PushDevice),
		now:     time.Now,
	}
}

func deviceStoreKey(tenantID, deviceID string) string {
	return strings.TrimSpace(tenantID) + ":" + strings.TrimSpace(deviceID)
}

// ValidatePushDevice verifies required ownership identifiers and transport-specific
// registration credentials, including RFC 8291 P-256 curve validation for PushTransportWebVAPID.
func ValidatePushDevice(device PushDevice) error {
	if strings.TrimSpace(device.TenantID) == "" || strings.TrimSpace(device.UserID) == "" || strings.TrimSpace(device.DeviceID) == "" {
		return fmt.Errorf("%w: tenantId, userId, and deviceId are required", ErrInvalidPushSubscription)
	}
	if device.Transport == PushTransportWebVAPID {
		if device.WebPush == nil {
			return fmt.Errorf("%w: webPush subscription is required for web_vapid", ErrInvalidPushSubscription)
		}
		return ValidateWebPushSubscription(*device.WebPush)
	}
	if strings.TrimSpace(string(device.Transport)) == "" {
		return fmt.Errorf("%w: transport is required", ErrInvalidPushSubscription)
	}
	if strings.TrimSpace(device.Token) == "" {
		return fmt.Errorf("%w: token is required for transport %q", ErrInvalidPushSubscription, device.Transport)
	}
	return nil
}

func clonePushDevice(dev PushDevice) PushDevice {
	if dev.WebPush != nil {
		wpCopy := *dev.WebPush
		if wpCopy.ExpirationTime != nil {
			exp := *wpCopy.ExpirationTime
			wpCopy.ExpirationTime = &exp
		}
		dev.WebPush = &wpCopy
	}
	return dev
}

// UpsertDevice validates and inserts or rebinds a device registration for (tenantID, deviceID),
// atomically updating or clearing ConsentVersion on shared-device ownership rebinding.
func (s *MemoryPushDeviceStore) UpsertDevice(ctx context.Context, device PushDevice) (PushDevice, error) {
	if err := ctx.Err(); err != nil {
		return PushDevice{}, err
	}
	if err := ValidatePushDevice(device); err != nil {
		return PushDevice{}, err
	}

	device.ID = strings.TrimSpace(device.ID)
	device.TenantID = strings.TrimSpace(device.TenantID)
	device.UserID = strings.TrimSpace(device.UserID)
	device.DeviceID = strings.TrimSpace(device.DeviceID)
	device.Platform = PushPlatform(strings.TrimSpace(string(device.Platform)))
	device.Token = strings.TrimSpace(device.Token)
	device.Locale = strings.TrimSpace(device.Locale)
	device.Timezone = strings.TrimSpace(device.Timezone)
	device.AppVersion = strings.TrimSpace(device.AppVersion)
	device.ConsentVersion = strings.TrimSpace(device.ConsentVersion)
	if device.Transport == PushTransportWebVAPID {
		wp := *device.WebPush
		wp.Endpoint = strings.TrimSpace(wp.Endpoint)
		wp.Keys.P256DH = strings.TrimSpace(wp.Keys.P256DH)
		wp.Keys.Auth = strings.TrimSpace(wp.Keys.Auth)
		device.WebPush = &wp
		device.Token = ""
	} else {
		device.WebPush = nil
	}

	now := s.now().UTC()
	key := deviceStoreKey(device.TenantID, device.DeviceID)

	s.mu.Lock()
	defer s.mu.Unlock()

	if existing, ok := s.devices[key]; ok {
		device.ID = existing.ID
		device.CreatedAt = existing.CreatedAt
	} else {
		if device.ID == "" {
			device.ID = key
		}
		device.CreatedAt = now
	}
	device.RevokedAt = nil
	device.FailureCount = 0
	device.LastSeenAt = now
	device.UpdatedAt = now
	stored := clonePushDevice(device)
	s.devices[key] = stored
	return clonePushDevice(stored), nil
}

// RevokeDevice marks a device revoked if it belongs to (tenantID, userID).
func (s *MemoryPushDeviceStore) RevokeDevice(ctx context.Context, tenantID, userID, deviceID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	key := deviceStoreKey(tenantID, deviceID)
	trimmedUser := strings.TrimSpace(userID)
	now := s.now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	dev, ok := s.devices[key]
	if !ok || dev.UserID != trimmedUser {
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
	store       PushDeviceStore
	webPush     *WebPushSender
	fcm         *FCMSender
	apns        *APNSSender
	quietHours  *QuietHours
	recipientTZ string
	now         func() time.Time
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
// no per-call WithDispatchTimezone override is provided.
func WithPushRecipientTimezone(tz string) PushDispatcherOption {
	return func(d *PushDispatcher) {
		d.recipientTZ = strings.TrimSpace(tz)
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
// Quiet-hours timezone resolution follows a strict deterministic precedence:
//  1. Explicit per-call WithDispatchTimezone(tz) (trimmed, non-empty)
//  2. Dispatcher default WithPushRecipientTimezone(tz) (trimmed, non-empty)
//  3. First non-empty device.Timezone across active devices ordered by DeviceID
//  4. Empty string (handled by QuietHours.DefaultTimezone, then UTC)
func (d *PushDispatcher) DispatchWithOptions(
	ctx context.Context,
	tenantID, userID string,
	payload PushPayload,
	opts ...PushDispatchOption,
) (PushDispatchResult, error) {
	if err := ctx.Err(); err != nil {
		return PushDispatchResult{}, err
	}
	devices, err := d.store.ListActiveDevices(ctx, tenantID, userID)
	if err != nil {
		return PushDispatchResult{}, err
	}
	if len(devices) == 0 {
		return PushDispatchResult{}, nil
	}

	var cfg pushDispatchConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	effectiveQH := d.quietHours
	if cfg.quietHours != nil {
		effectiveQH = cfg.quietHours
	}
	effectiveTZ := resolveDispatchTimezone(cfg.timezone, d.recipientTZ, devices)
	now := d.now().UTC()
	if shouldDeferQuietHours(effectiveQH, now, payload, effectiveTZ) {
		until := effectiveQH.NextAllowedTime(now, effectiveTZ)
		return PushDispatchResult{Deferred: true, DeferredUntil: until}, nil
	}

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

func resolveDispatchTimezone(explicitTZ, defaultTZ string, devices []PushDevice) string {
	if tz := strings.TrimSpace(explicitTZ); tz != "" {
		return tz
	}
	if tz := strings.TrimSpace(defaultTZ); tz != "" {
		return tz
	}
	for i := range devices {
		if tz := strings.TrimSpace(devices[i].Timezone); tz != "" {
			return tz
		}
	}
	return ""
}

func shouldDeferQuietHours(qh *QuietHours, now time.Time, payload PushPayload, tz string) bool {
	if qh == nil {
		return false
	}
	if payload.Priority == PriorityCritical || payload.Priority == PriorityHigh || payload.Category == "security" {
		return false
	}
	return qh.IsQuiet(now, tz)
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
