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

// UpsertDevice validates and inserts or rebinds a device registration for (tenantID, deviceID).
func (s *MemoryPushDeviceStore) UpsertDevice(ctx context.Context, device PushDevice) (PushDevice, error) {
	if err := ctx.Err(); err != nil {
		return PushDevice{}, err
	}
	if strings.TrimSpace(device.TenantID) == "" || strings.TrimSpace(device.UserID) == "" || strings.TrimSpace(device.DeviceID) == "" {
		return PushDevice{}, fmt.Errorf("%w: tenantId, userId, and deviceId are required", ErrInvalidPushSubscription)
	}
	if device.Transport == PushTransportWebVAPID {
		if device.WebPush == nil || strings.TrimSpace(device.WebPush.Endpoint) == "" {
			return PushDevice{}, fmt.Errorf("%w: webPush subscription is required for web_vapid", ErrInvalidPushSubscription)
		}
	} else if strings.TrimSpace(device.Token) == "" {
		return PushDevice{}, fmt.Errorf("%w: token is required for transport %q", ErrInvalidPushSubscription, device.Transport)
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
	if device.WebPush != nil {
		wpCopy := *device.WebPush
		device.WebPush = &wpCopy
	}
	s.devices[key] = device
	return device, nil
}

// RevokeDevice marks a device revoked if it belongs to (tenantID, userID).
func (s *MemoryPushDeviceStore) RevokeDevice(ctx context.Context, tenantID, userID, deviceID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	key := deviceStoreKey(tenantID, deviceID)
	now := s.now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	dev, ok := s.devices[key]
	if !ok || dev.UserID != userID {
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
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]PushDevice, 0)
	for _, dev := range s.devices {
		if dev.TenantID == tenantID && dev.UserID == userID && dev.RevokedAt == nil {
			if dev.WebPush != nil {
				wpCopy := *dev.WebPush
				dev.WebPush = &wpCopy
			}
			out = append(out, dev)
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
	store      PushDeviceStore
	webPush    *WebPushSender
	fcm        *FCMSender
	apns       *APNSSender
	quietHours *QuietHours
	now        func() time.Time
}

// PushDispatcherOption configures optional behavior on PushDispatcher.
type PushDispatcherOption func(*PushDispatcher)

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

// WithPushClock overrides wall-clock time for deterministic tests.
func WithPushClock(now func() time.Time) PushDispatcherOption {
	return func(d *PushDispatcher) {
		if now != nil {
			d.now = now
		}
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

	if d.shouldDeferQuietHours(payload, devices[0].Timezone) {
		until := d.quietHours.NextAllowedTime(d.now().UTC(), devices[0].Timezone)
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

func (d *PushDispatcher) shouldDeferQuietHours(payload PushPayload, tz string) bool {
	if d.quietHours == nil {
		return false
	}
	if payload.Priority == PriorityCritical || payload.Priority == PriorityHigh || payload.Category == "security" {
		return false
	}
	return d.quietHours.IsQuiet(d.now().UTC(), tz)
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
