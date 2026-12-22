// SPDX-License-Identifier: MIT

package privacy

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"time"
)

// LegalHoldChecker evaluates whether an active legal, dispute, or statutory
// retention hold blocks erasure for a subject.
// Implementations MUST fail closed: returning held=true or a non-nil error
// halts erasure before any mutating ErasureStep executes.
type LegalHoldChecker interface {
	CheckLegalHold(ctx context.Context, subject Subject) (held bool, reason string, err error)
}

// LegalHoldCheckFunc adapts a function to LegalHoldChecker.
type LegalHoldCheckFunc func(ctx context.Context, subject Subject) (held bool, reason string, err error)

// CheckLegalHold invokes f, failing closed with ErrInvalidConfig when f is nil.
func (f LegalHoldCheckFunc) CheckLegalHold(ctx context.Context, subject Subject) (held bool, reason string, err error) {
	if f == nil {
		return true, "nil legal hold checker", fmt.Errorf("%w: nil legal hold checker", ErrInvalidConfig)
	}
	return f(ctx, subject)
}

// ErasureStep executes one idempotent hard-delete or pseudonymization stage for
// a subject and returns the count of affected records.
type ErasureStep interface {
	Name() string
	Mode() ErasureMode
	Execute(ctx context.Context, subject Subject) (affected int64, err error)
}

// StepFunc adapts a plain function into a named ErasureStep with an explicit ErasureMode.
type StepFunc struct {
	StepName string
	StepMode ErasureMode
	Fn       func(ctx context.Context, subject Subject) (int64, error)
}

// NewStepFunc constructs a StepFunc with the given step name, mode, and executor function.
func NewStepFunc(name string, mode ErasureMode, fn func(ctx context.Context, subject Subject) (int64, error)) StepFunc {
	return StepFunc{StepName: name, StepMode: mode, Fn: fn}
}

// Name returns the configured step name.
func (f StepFunc) Name() string {
	return f.StepName
}

// Mode returns the configured ErasureMode.
func (f StepFunc) Mode() ErasureMode {
	return f.StepMode
}

// Execute invokes Fn for subject, returning ErrInvalidConfig when Fn is nil.
func (f StepFunc) Execute(ctx context.Context, subject Subject) (int64, error) {
	if f.Fn == nil {
		return 0, fmt.Errorf("%w: step %q has nil execute function", ErrInvalidConfig, f.StepName)
	}
	return f.Fn(ctx, subject)
}

// OnStepCompleteFunc is invoked after each ErasureStep completes cleanly.
type OnStepCompleteFunc func(ctx context.Context, subject Subject, result StepResult) error

// OnCompleteFunc is invoked after all registered ErasureSteps succeed.
type OnCompleteFunc func(ctx context.Context, report ErasureReport) error

// ErasureOption configures an ErasureOrchestrator created by NewErasureOrchestrator.
type ErasureOption func(*erasureConfig)

type erasureConfig struct {
	checkers                []LegalHoldChecker
	onStepComplete          OnStepCompleteFunc
	onComplete              OnCompleteFunc
	clock                   func() time.Time
	requireTenant           bool
	requireLegalHoldChecker bool
	invalidOption           error
}

// WithErasureRequireTenant enforces that Subject.TenantID is non-empty on every
// Erase call, failing closed with ErrInvalidSubject before any checker or step runs.
func WithErasureRequireTenant() ErasureOption {
	return func(c *erasureConfig) {
		c.requireTenant = true
	}
}

// WithRequireLegalHoldChecker enforces that at least one LegalHoldChecker is
// registered before Erase executes, failing closed with ErrInvalidConfig otherwise.
func WithRequireLegalHoldChecker() ErasureOption {
	return func(c *erasureConfig) {
		c.requireLegalHoldChecker = true
	}
}

// WithLegalHoldCheckers registers one or more LegalHoldChecker guards evaluated
// fail-closed before any mutating ErasureStep runs.
func WithLegalHoldCheckers(checkers ...LegalHoldChecker) ErasureOption {
	return func(c *erasureConfig) {
		for _, chk := range checkers {
			if chk == nil {
				c.invalidOption = fmt.Errorf("%w: legal hold checker must not be nil", ErrInvalidConfig)
				return
			}
			c.checkers = append(c.checkers, chk)
		}
	}
}

// WithOnStepComplete installs a hook invoked after each ErasureStep succeeds.
func WithOnStepComplete(fn OnStepCompleteFunc) ErasureOption {
	return func(c *erasureConfig) {
		c.onStepComplete = fn
	}
}

// WithOnComplete installs a post-erasure hook invoked once all ErasureSteps succeed
// (for example, to emit an audit record, cancel pending outbox jobs, revoke sessions,
// disconnect live streams, or bump a cache epoch).
func WithOnComplete(fn OnCompleteFunc) ErasureOption {
	return func(c *erasureConfig) {
		c.onComplete = fn
	}
}

// WithErasureClock injects a deterministic clock for ErasureReport timestamps and durations.
func WithErasureClock(fn func() time.Time) ErasureOption {
	return func(c *erasureConfig) {
		if fn == nil {
			c.invalidOption = fmt.Errorf("%w: clock function must not be nil", ErrInvalidConfig)
			return
		}
		c.clock = fn
	}
}

type registeredStep struct {
	name string
	mode ErasureMode
	step ErasureStep
}

type subjectLockKey struct {
	tenantID string
	id       string
}

type subjectLockEntry struct {
	ch   chan struct{}
	refs int
}

// ErasureOrchestrator evaluates legal holds fail-closed and runs ordered
// idempotent ErasureSteps for a data subject.
type ErasureOrchestrator struct {
	onStepComplete          OnStepCompleteFunc
	onComplete              OnCompleteFunc
	clock                   func() time.Time
	requireTenant           bool
	requireLegalHoldChecker bool

	mu        sync.RWMutex
	checkers  []LegalHoldChecker
	steps     []registeredStep
	seenSteps map[string]struct{}

	locksMu      sync.Mutex
	subjectLocks map[subjectLockKey]*subjectLockEntry
}

// NewErasureOrchestrator constructs an ErasureOrchestrator with the supplied options.
func NewErasureOrchestrator(opts ...ErasureOption) (*ErasureOrchestrator, error) {
	cfg := erasureConfig{
		clock: defaultClock,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.invalidOption != nil {
		return nil, cfg.invalidOption
	}
	return &ErasureOrchestrator{
		onStepComplete:          cfg.onStepComplete,
		onComplete:              cfg.onComplete,
		clock:                   cfg.clock,
		requireTenant:           cfg.requireTenant,
		requireLegalHoldChecker: cfg.requireLegalHoldChecker,
		checkers:                cfg.checkers,
		seenSteps:               make(map[string]struct{}),
		subjectLocks:            make(map[subjectLockKey]*subjectLockEntry),
	}, nil
}

// RegisterLegalHoldChecker appends a fail-closed LegalHoldChecker evaluated
// before any mutating step executes.
func (o *ErasureOrchestrator) RegisterLegalHoldChecker(checker LegalHoldChecker) error {
	if o == nil || checker == nil {
		return fmt.Errorf("%w: orchestrator and legal hold checker must not be nil", ErrInvalidConfig)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.checkers = append(o.checkers, checker)
	return nil
}

// RegisterStep appends an idempotent ErasureStep in deterministic execution order.
// Duplicate step names (matched case-insensitively) fail with ErrDuplicateStep.
func (o *ErasureOrchestrator) RegisterStep(step ErasureStep) error {
	if o == nil || step == nil {
		return fmt.Errorf("%w: orchestrator and step must not be nil", ErrInvalidConfig)
	}
	name := step.Name()
	if err := validateIdentifier("step", name); err != nil {
		return err
	}
	mode := step.Mode()
	if !mode.Valid() {
		return fmt.Errorf("%w: unsupported erasure mode %q", ErrInvalidConfig, mode)
	}
	key := strings.ToLower(name)

	o.mu.Lock()
	defer o.mu.Unlock()
	if _, exists := o.seenSteps[key]; exists {
		return fmt.Errorf("%w: %q", ErrDuplicateStep, name)
	}
	o.seenSteps[key] = struct{}{}
	o.steps = append(o.steps, registeredStep{name: name, mode: mode, step: step})
	return nil
}

// Erase validates subject and pipeline completeness, evaluates all registered
// LegalHoldCheckers fail-closed, executes every registered ErasureStep in
// registration order, and invokes OnComplete on full success.
// On step failure, Erase halts immediately and returns the partial ErasureReport
// alongside the wrapped error for safe idempotent retry.
func (o *ErasureOrchestrator) Erase(ctx context.Context, subject Subject) (ErasureReport, error) {
	if o == nil || ctx == nil {
		return ErasureReport{}, fmt.Errorf("%w: orchestrator and context must not be nil", ErrInvalidConfig)
	}
	normSubject, err := normalizeSubject(subject, o.requireTenant)
	if err != nil {
		return ErasureReport{}, err
	}

	o.mu.RLock()
	checkers := slices.Clone(o.checkers)
	steps := slices.Clone(o.steps)
	o.mu.RUnlock()

	if len(steps) == 0 {
		return ErasureReport{}, fmt.Errorf("%w: no erasure steps registered", ErrEmptyPipeline)
	}
	if o.requireLegalHoldChecker && len(checkers) == 0 {
		return ErasureReport{}, fmt.Errorf("%w: at least one legal hold checker is required", ErrInvalidConfig)
	}

	unlock, err := o.lockSubject(ctx, normSubject)
	if err != nil {
		return ErasureReport{}, err
	}
	defer unlock()

	startedAt := o.clock().UTC()
	report := ErasureReport{
		Subject:   normSubject,
		StartedAt: startedAt,
	}

	if err := o.checkLegalHolds(ctx, normSubject, checkers, &report); err != nil {
		report.PendingSteps = remainingStepNames(steps)
		report.Duration = nonNegativeDuration(o.clock().UTC().Sub(startedAt))
		return report, err
	}

	report.Steps = make([]StepResult, 0, len(steps))
	if err := o.runSteps(ctx, normSubject, steps, &report); err != nil {
		report.Duration = nonNegativeDuration(o.clock().UTC().Sub(startedAt))
		return report, err
	}

	completedAt := o.clock().UTC()
	report.Completed = true
	report.CompletedAt = completedAt
	report.Duration = nonNegativeDuration(completedAt.Sub(startedAt))

	if o.onComplete != nil {
		hookReport := report
		hookReport.Steps = slices.Clone(report.Steps)
		if err := o.onComplete(ctx, hookReport); err != nil {
			report.Completed = false
			report.CompletedAt = time.Time{}
			return report, fmt.Errorf("privacy: on-complete hook: %w", err)
		}
	}
	return report, nil
}

func (o *ErasureOrchestrator) lockSubject(ctx context.Context, subject Subject) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key := subjectLockKey{tenantID: subject.TenantID, id: subject.ID}
	o.locksMu.Lock()
	entry, ok := o.subjectLocks[key]
	if !ok {
		entry = &subjectLockEntry{ch: make(chan struct{}, 1)}
		o.subjectLocks[key] = entry
	}
	entry.refs++
	o.locksMu.Unlock()

	select {
	case entry.ch <- struct{}{}:
		return func() {
			<-entry.ch
			o.releaseSubjectLockRef(key, entry)
		}, nil
	case <-ctx.Done():
		o.releaseSubjectLockRef(key, entry)
		return nil, ctx.Err()
	}
}

func (o *ErasureOrchestrator) releaseSubjectLockRef(key subjectLockKey, entry *subjectLockEntry) {
	o.locksMu.Lock()
	entry.refs--
	if entry.refs == 0 {
		delete(o.subjectLocks, key)
	}
	o.locksMu.Unlock()
}

func (o *ErasureOrchestrator) checkLegalHolds(
	ctx context.Context,
	subject Subject,
	checkers []LegalHoldChecker,
	report *ErasureReport,
) error {
	for _, chk := range checkers {
		if err := ctx.Err(); err != nil {
			return err
		}
		held, reason, err := chk.CheckLegalHold(ctx, subject)
		if err != nil {
			sanitized := sanitizeAuditText(reason, "legal hold check failed", maxSubjectFieldBytes)
			report.LegalHold = LegalHoldStatus{Held: true, Reason: sanitized}
			return fmt.Errorf("%w: %s: %w", ErrLegalHoldActive, sanitized, err)
		}
		if held {
			sanitized := sanitizeAuditText(reason, "active legal hold", maxSubjectFieldBytes)
			report.LegalHold = LegalHoldStatus{Held: true, Reason: sanitized}
			return fmt.Errorf("%w: %s", ErrLegalHoldActive, sanitized)
		}
	}
	return nil
}

func (o *ErasureOrchestrator) runSteps(
	ctx context.Context,
	subject Subject,
	steps []registeredStep,
	report *ErasureReport,
) error {
	for i, reg := range steps {
		if err := ctx.Err(); err != nil {
			report.PendingSteps = remainingStepNames(steps[i:])
			return err
		}
		stepStart := o.clock().UTC()
		affected, err := reg.step.Execute(ctx, subject)
		stepDur := nonNegativeDuration(o.clock().UTC().Sub(stepStart))
		if affected < 0 {
			affected = 0
		}

		status := StepStatusSucceeded
		if err != nil {
			status = StepStatusFailed
		}
		res := StepResult{
			Name:     reg.name,
			Mode:     reg.mode,
			Status:   status,
			Affected: affected,
			Duration: stepDur,
			Err:      err,
		}
		report.Steps = append(report.Steps, res)
		report.TotalRows = addRowsClamped(report.TotalRows, affected)
		if err != nil {
			report.FailedStep = reg.name
			report.PendingSteps = remainingStepNames(steps[i+1:])
			return fmt.Errorf("privacy: step %q (%s): %w", reg.name, reg.mode, err)
		}
		if o.onStepComplete != nil {
			if hookErr := o.onStepComplete(ctx, subject, res); hookErr != nil {
				report.FailedStep = reg.name
				report.PendingSteps = remainingStepNames(steps[i+1:])
				return fmt.Errorf("privacy: on-step-complete hook for %q: %w", reg.name, hookErr)
			}
		}
	}
	return nil
}

func remainingStepNames(steps []registeredStep) []string {
	if len(steps) == 0 {
		return nil
	}
	names := make([]string, len(steps))
	for i, s := range steps {
		names[i] = s.name
	}
	return names
}

func addRowsClamped(total, delta int64) int64 {
	if delta > math.MaxInt64-total {
		return math.MaxInt64
	}
	return total + delta
}

func nonNegativeDuration(d time.Duration) time.Duration {
	if d < 0 {
		return 0
	}
	return d
}
