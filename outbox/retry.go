package outbox

import (
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"time"
)

// BackoffWithJitter calculates a full-jitter exponential backoff duration for a given attempt.
// Full jitter computes ceiling = min(maxDelay, baseDelay * 2^attempt) and returns a random
// duration uniformly distributed in [0, ceiling], preventing thundering-herd issues on downstream services.
func BackoffWithJitter(attempt int, baseDelay, maxDelay time.Duration) time.Duration {
	if baseDelay <= 0 {
		return 0
	}
	if attempt < 0 {
		attempt = 0
	}
	// Avoid bit-shift overflow (1 << 30 is ~1.07e9, multiplied by baseDelay can approach MaxInt64)
	if attempt > 30 {
		attempt = 30
	}

	multiplier := int64(1) << attempt
	var ceiling time.Duration
	if multiplier > math.MaxInt64/int64(baseDelay) {
		ceiling = time.Duration(math.MaxInt64)
	} else {
		ceiling = baseDelay * time.Duration(multiplier)
	}

	if maxDelay > 0 && ceiling > maxDelay {
		ceiling = maxDelay
	}

	if int64(ceiling) == math.MaxInt64 {
		//nolint:gosec // G404: backoff jitter does not require cryptographic PRNG
		return time.Duration(rand.Int64N(math.MaxInt64))
	}
	//nolint:gosec // G404: backoff jitter does not require cryptographic PRNG
	return time.Duration(rand.Int64N(int64(ceiling) + 1))
}

// Sentinel errors representing non-retryable poison pill and deferral scenarios.
var (
	ErrNonRetryable = errors.New("outbox: non-retryable error")
	ErrPoisonPill   = fmt.Errorf("%w: poison pill event", ErrNonRetryable)
	ErrDeferred     = errors.New("outbox: event deferred")
)

// DeferError directs the outbox relay to reschedule an event to Until without
// incrementing its retry count (e.g., recipient quiet hours or rate-window deferral).
type DeferError struct {
	Until  time.Time
	Reason string
}

// Error returns a human-readable description of the deferral.
func (e *DeferError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("outbox: deferred until %s: %s", e.Until.UTC().Format(time.RFC3339), e.Reason)
	}
	return fmt.Sprintf("outbox: deferred until %s", e.Until.UTC().Format(time.RFC3339))
}

// Is reports whether target matches ErrDeferred.
func (e *DeferError) Is(target error) bool {
	return target == ErrDeferred
}

// DeferUntil constructs a *DeferError requesting that Relay reschedule the event
// to at without incrementing retry_count.
func DeferUntil(at time.Time, reason string) error {
	return &DeferError{
		Until:  at.UTC(),
		Reason: reason,
	}
}

// AsDeferUntil extracts deferral details if err is or wraps a *DeferError.
func AsDeferUntil(err error) (until time.Time, reason string, ok bool) {
	if err == nil {
		return time.Time{}, "", false
	}
	var de *DeferError
	if !errors.As(err, &de) {
		return time.Time{}, "", false
	}
	return de.Until, de.Reason, true
}

// NonRetryableError marks an error as permanently unprocessable (poison pill),
// which directs the outbox relay poller to transition the event directly
// to StatusDeadLetter without wasting retry attempts.
type NonRetryableError struct {
	Err error
}

func (e *NonRetryableError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return "non-retryable error"
}

func (e *NonRetryableError) Unwrap() error {
	return e.Err
}

// Is reports whether target matches ErrNonRetryable.
func (e *NonRetryableError) Is(target error) bool {
	return target == ErrNonRetryable
}

func (e *NonRetryableError) NonRetryable() bool {
	return true
}

// MarkNonRetryable wraps an existing error into a NonRetryableError.
func MarkNonRetryable(err error) error {
	if err == nil {
		return nil
	}
	return &NonRetryableError{Err: err}
}

// IsNonRetryable reports whether err represents a permanent, non-retryable failure.
//
// An error is classified as non-retryable if:
//  1. It matches ErrNonRetryable (or ErrPoisonPill) via errors.Is.
//  2. It wraps or is an instance of *NonRetryableError (e.g. produced via MarkNonRetryable).
//
// Consumers should either return ErrNonRetryable directly or wrap errors using
// MarkNonRetryable(err) to signal that an outbox event must immediately transition
// to dead-letter status without further retry attempts.
func IsNonRetryable(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrNonRetryable) {
		return true
	}
	var nr *NonRetryableError
	return errors.As(err, &nr)
}
