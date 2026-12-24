package outbox

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

const (
	defaultPersistTimeout = 5 * time.Second
	maxCustomBackoff      = 30 * 24 * time.Hour
)

var (
	ErrMissingStore         = errors.New("outbox store is required")
	ErrMissingPublisher     = errors.New("outbox publisher is required")
	ErrInvalidLeaseDuration = errors.New("outbox lease duration must be >= 5s and strictly greater than publish timeout")
)

// Publisher publishes an event to an external broker (Kafka, RabbitMQ, SQS, Webhook, etc.).
type Publisher interface {
	Publish(ctx context.Context, event Event) error
}

// PublisherFunc allows using an inline function as a Publisher.
type PublisherFunc func(ctx context.Context, event Event) error

func (f PublisherFunc) Publish(ctx context.Context, event Event) error {
	return f(ctx, event)
}

// RelayConfig configures the outbox poller and dispatcher engine.
type RelayConfig struct {
	BatchSize      int
	PollInterval   time.Duration
	PublishTimeout time.Duration // Bounded timeout for individual event publish (default: 5s)
	LeaseDuration  time.Duration // Worker lease lock duration (default: 60s, minimum: 5s, must exceed PublishTimeout)
	BackoffBase    time.Duration
	BackoffMax     time.Duration
	BackoffFunc    func(attempt int) time.Duration // Optional custom retry backoff schedule; receives 0-based attempt (RetryCount before increment), clamps negative durations to 0 and extreme durations to 30 days, recovers panics by falling back to BackoffWithJitter, and must be safe for concurrent calls when Concurrency > 1; defaults to BackoffWithJitter when nil
	Now            func() time.Time                // Optional clock source for deterministic tests and custom time providers; must be safe for concurrent calls when Concurrency > 1; defaults to time.Now when nil
	Concurrency    int                             // Number of parallel poller worker goroutines (default: 1)
	RelayStore     RelayStore                      // Driver-agnostic outbox persistence adapter
	Publisher      Publisher
	Logger         *slog.Logger
}

// Relay executes polling and reliable event delivery.
type Relay struct {
	cfg RelayConfig
}

func validateLeaseDuration(cfg *RelayConfig) error {
	if provider, ok := cfg.RelayStore.(LeaseDurationProvider); ok {
		storeLease := provider.LeaseDuration()
		if storeLease < 5*time.Second || storeLease <= cfg.PublishTimeout {
			return fmt.Errorf("%w: store lease_duration=%v, publish_timeout=%v", ErrInvalidLeaseDuration, storeLease, cfg.PublishTimeout)
		}
		if cfg.LeaseDuration <= 0 {
			cfg.LeaseDuration = storeLease
		}
	}
	if cfg.LeaseDuration <= 0 {
		cfg.LeaseDuration = 60 * time.Second
	}
	if cfg.LeaseDuration < 5*time.Second || cfg.LeaseDuration <= cfg.PublishTimeout {
		return fmt.Errorf("%w: lease_duration=%v, publish_timeout=%v", ErrInvalidLeaseDuration, cfg.LeaseDuration, cfg.PublishTimeout)
	}
	return nil
}

func validateConfig(cfg *RelayConfig) error {
	if cfg.RelayStore == nil {
		return ErrMissingStore
	}
	if cfg.Publisher == nil {
		return ErrMissingPublisher
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 50
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 1 * time.Second
	}
	if cfg.PublishTimeout <= 0 {
		cfg.PublishTimeout = 5 * time.Second
	}
	if err := validateLeaseDuration(cfg); err != nil {
		return err
	}
	if cfg.BackoffBase <= 0 {
		cfg.BackoffBase = 2 * time.Second
	}
	if cfg.BackoffMax <= 0 {
		cfg.BackoffMax = 1 * time.Minute
	}
	if cfg.BackoffMax < cfg.BackoffBase {
		cfg.BackoffMax = cfg.BackoffBase
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 1
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return nil
}

// NewRelay instantiates an outbox relay engine.
func NewRelay(cfg RelayConfig) (*Relay, error) {
	if err := validateConfig(&cfg); err != nil {
		return nil, err
	}
	return &Relay{cfg: cfg}, nil
}

func (r *Relay) now() time.Time {
	if r.cfg.Now != nil {
		return r.cfg.Now()
	}
	return time.Now()
}

func (r *Relay) publishContext(ctx context.Context, event Event, now time.Time) (context.Context, context.CancelFunc) {
	if r.cfg.Now == nil {
		deadline := now.Add(r.cfg.PublishTimeout)
		if event.LockedUntil != nil && event.LockedUntil.Before(deadline) {
			deadline = *event.LockedUntil
		}
		return context.WithDeadline(ctx, deadline)
	}

	timeout := r.cfg.PublishTimeout
	if event.LockedUntil != nil {
		if remaining := event.LockedUntil.Sub(now); remaining < timeout {
			timeout = remaining
		}
	}
	return context.WithTimeout(ctx, timeout)
}

func (r *Relay) publishWithRecovery(ctx context.Context, event Event, now time.Time) (pubErr error) {
	pubCtx, cancel := r.publishContext(ctx, event, now)
	defer cancel()

	defer func() {
		if rec := recover(); rec != nil {
			pubErr = fmt.Errorf("publisher panic: %v", rec)
		}
	}()

	return r.cfg.Publisher.Publish(pubCtx, event)
}

func (r *Relay) handleDeferral(ctx context.Context, event Event, until time.Time, reason string) error {
	if until.IsZero() {
		until = r.now().UTC().Add(r.cfg.BackoffBase)
	}
	if reason == "" {
		reason = ErrDeferred.Error()
	}

	r.cfg.Logger.Info("outbox event deferred",
		"id", event.ID,
		"event_type", event.EventType,
		"next_attempt_at", until,
		"reason", reason,
	)

	if rescheduler, ok := r.cfg.RelayStore.(Rescheduler); ok {
		if event.LeaseToken != nil {
			return rescheduler.Reschedule(ctx, event.ID, until, reason, *event.LeaseToken)
		}
		return rescheduler.Reschedule(ctx, event.ID, until, reason)
	}

	if event.LeaseToken != nil {
		return r.cfg.RelayStore.MarkFailed(ctx, event.ID, reason, until, false, *event.LeaseToken)
	}
	return r.cfg.RelayStore.MarkFailed(ctx, event.ID, reason, until, false)
}

func (r *Relay) computeBackoff(attempt int) (delay time.Duration) {
	if r.cfg.BackoffFunc != nil {
		clampedAttempt := max(attempt, 0)
		defer func() {
			if rec := recover(); rec != nil {
				r.cfg.Logger.Error("outbox BackoffFunc panicked; falling back to default jittered backoff",
					"attempt", clampedAttempt,
					"panic", rec,
				)
				delay = BackoffWithJitter(clampedAttempt, r.cfg.BackoffBase, r.cfg.BackoffMax)
			}
		}()
		d := r.cfg.BackoffFunc(clampedAttempt)
		if d <= 0 {
			return 0
		}
		return min(d, maxCustomBackoff)
	}
	return BackoffWithJitter(attempt, r.cfg.BackoffBase, r.cfg.BackoffMax)
}

func (r *Relay) handlePublishFailure(ctx context.Context, event Event, pubErr error) error {
	if deferUntil, reason, ok := AsDeferUntil(pubErr); ok {
		return r.handleDeferral(ctx, event, deferUntil, reason)
	}

	newRetryCount := event.RetryCount + 1
	isPoisonPill := IsNonRetryable(pubErr)
	finalFail := newRetryCount >= event.MaxRetries || isPoisonPill

	var backoff time.Duration
	if !finalFail {
		backoff = r.computeBackoff(event.RetryCount)
	}
	nextRetry := r.now().UTC().Add(backoff)

	r.cfg.Logger.Warn("outbox event publish failed",
		"id", event.ID,
		"event_type", event.EventType,
		"retry_count", newRetryCount,
		"max_retries", event.MaxRetries,
		"final_fail", finalFail,
		"poison_pill", isPoisonPill,
		"backoff", backoff,
		"error", pubErr,
	)

	if event.LeaseToken != nil {
		return r.cfg.RelayStore.MarkFailed(ctx, event.ID, pubErr.Error(), nextRetry, finalFail, *event.LeaseToken)
	}
	return r.cfg.RelayStore.MarkFailed(ctx, event.ID, pubErr.Error(), nextRetry, finalFail)
}

func (r *Relay) markPublished(ctx context.Context, event Event) error {
	if event.LeaseToken != nil {
		return r.cfg.RelayStore.MarkPublished(ctx, event.ID, *event.LeaseToken)
	}
	return r.cfg.RelayStore.MarkPublished(ctx, event.ID)
}

func (r *Relay) releaseEventsOnShutdown(ctx context.Context, events []Event) error {
	rescheduler, ok := r.cfg.RelayStore.(Rescheduler)
	if !ok {
		return nil
	}
	releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultPersistTimeout)
	defer cancel()

	now := r.now().UTC()
	var relErr error
	for _, ev := range events {
		var err error
		if ev.LeaseToken != nil {
			err = rescheduler.Reschedule(releaseCtx, ev.ID, now, "", *ev.LeaseToken)
		} else {
			err = rescheduler.Reschedule(releaseCtx, ev.ID, now, "")
		}
		if err != nil {
			r.cfg.Logger.Error("failed to release outbox event on shutdown", "id", ev.ID, "error", err)
			relErr = errors.Join(relErr, fmt.Errorf("failed to release outbox event %s on shutdown: %w", ev.ID, err))
		}
	}
	return relErr
}

func isShutdownCancel(ctxErr, pubErr error) bool {
	if ctxErr == nil || IsNonRetryable(pubErr) {
		return false
	}
	if _, _, deferred := AsDeferUntil(pubErr); deferred {
		return false
	}
	return errors.Is(pubErr, ctxErr) || errors.Is(ctxErr, context.Canceled)
}

// ProcessBatch retrieves and dispatches a single batch of events.
// Returns the count of processed events in this iteration.
func (r *Relay) ProcessBatch(ctx context.Context) (int, error) {
	events, err := r.cfg.RelayStore.FetchPendingBatch(ctx, r.cfg.BatchSize)
	if err != nil {
		return 0, fmt.Errorf("relay batch fetch failed: %w", err)
	}

	if len(events) == 0 {
		return 0, nil
	}

	var batchErr error
	processedCount := 0
	for i, event := range events {
		if ctxErr := ctx.Err(); ctxErr != nil {
			relErr := r.releaseEventsOnShutdown(ctx, events[i:])
			return processedCount, errors.Join(batchErr, relErr, ctxErr)
		}

		now := r.now()
		// Bound event publish context to PublishTimeout to prevent hanging goroutines and double delivery
		if event.LockedUntil != nil && !event.LockedUntil.After(now) {
			r.cfg.Logger.Warn("outbox event lease already expired before publish", "id", event.ID)
			continue
		}

		pubErr := r.publishWithRecovery(ctx, event, now)
		if pubErr != nil && isShutdownCancel(ctx.Err(), pubErr) {
			r.cfg.Logger.Info("outbox event publish canceled by relay shutdown; releasing batch leases without retry increment",
				"id", event.ID,
				"event_type", event.EventType,
				"remaining", len(events)-i,
			)
			relErr := r.releaseEventsOnShutdown(ctx, events[i:])
			return processedCount, errors.Join(batchErr, relErr, ctx.Err())
		}

		persistCtx, cancelPersist := context.WithTimeout(context.WithoutCancel(ctx), defaultPersistTimeout)
		if pubErr == nil {
			markErr := r.markPublished(persistCtx, event)
			cancelPersist()
			if markErr != nil {
				r.cfg.Logger.Error("failed to mark outbox event published", "id", event.ID, "error", markErr)
				batchErr = errors.Join(batchErr, fmt.Errorf("failed to mark outbox event %s as published: %w", event.ID, markErr))
				continue
			}
			processedCount++
			continue
		}

		failErr := r.handlePublishFailure(persistCtx, event, pubErr)
		cancelPersist()
		if failErr != nil {
			r.cfg.Logger.Error("failed to record outbox failure state", "id", event.ID, "error", failErr)
			batchErr = errors.Join(batchErr, fmt.Errorf("failed to record failure state for outbox event %s: %w", event.ID, failErr))
			continue
		}
		processedCount++
	}

	return processedCount, batchErr
}

// Start begins the polling loop, blocking until the context is canceled.
// When Concurrency > 1, it spawns multiple concurrent worker loops.
func (r *Relay) Start(ctx context.Context) error {
	r.cfg.Logger.Info("outbox relay poller started",
		"poll_interval", r.cfg.PollInterval,
		"batch_size", r.cfg.BatchSize,
		"concurrency", r.cfg.Concurrency,
	)

	var wg sync.WaitGroup
	for i := 0; i < r.cfg.Concurrency; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			r.runWorker(ctx, workerID)
		}(i)
	}

	<-ctx.Done()
	r.cfg.Logger.Info("outbox relay poller stopping")
	wg.Wait()
	return ctx.Err()
}

func (r *Relay) runWorkerTick(ctx context.Context, workerID int) {
	defer func() {
		if rec := recover(); rec != nil {
			r.cfg.Logger.Error("outbox worker recovered from unexpected panic",
				"worker_id", workerID,
				"panic", rec,
			)
		}
	}()

	count, err := r.ProcessBatch(ctx)
	if err != nil && !errors.Is(err, context.Canceled) {
		r.cfg.Logger.Error("error processing outbox batch", "worker_id", workerID, "error", err)
	}
	// If we processed a full batch, immediately check for another batch without waiting
	if count == r.cfg.BatchSize {
		for count == r.cfg.BatchSize {
			if ctx.Err() != nil {
				return
			}
			count, err = r.ProcessBatch(ctx)
			if err != nil {
				if !errors.Is(err, context.Canceled) {
					r.cfg.Logger.Error("error processing outbox batch during worker drain", "worker_id", workerID, "error", err)
				}
				break
			}
		}
	}
}

func (r *Relay) runWorker(ctx context.Context, workerID int) {
	ticker := time.NewTicker(r.cfg.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.runWorkerTick(ctx, workerID)
		}
	}
}
