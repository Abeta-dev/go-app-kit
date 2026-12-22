// SPDX-License-Identifier: MIT

package privacy

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewErasureOrchestratorAndRegisterValidation(t *testing.T) {
	if _, err := NewErasureOrchestrator(WithLegalHoldCheckers(nil)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil legal hold checker, got %v", err)
	}
	if _, err := NewErasureOrchestrator(WithErasureClock(nil)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil clock, got %v", err)
	}

	var nilOrch *ErasureOrchestrator
	if err := nilOrch.RegisterLegalHoldChecker(LegalHoldCheckFunc(func(context.Context, Subject) (bool, string, error) {
		return false, "", nil
	})); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig on nil orchestrator RegisterLegalHoldChecker, got %v", err)
	}
	if err := nilOrch.RegisterStep(NewStepFunc("s1", ModeHardDelete, func(context.Context, Subject) (int64, error) { return 0, nil })); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig on nil orchestrator RegisterStep, got %v", err)
	}
	if _, err := nilOrch.Erase(context.Background(), Subject{ID: "u1"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig on nil orchestrator Erase, got %v", err)
	}

	orch, err := NewErasureOrchestrator(nil)
	if err != nil {
		t.Fatalf("NewErasureOrchestrator failed: %v", err)
	}
	if err := orch.RegisterLegalHoldChecker(nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil checker, got %v", err)
	}
	if err := orch.RegisterStep(nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil step, got %v", err)
	}
	if err := orch.RegisterStep(NewStepFunc("../bad", ModeHardDelete, func(context.Context, Subject) (int64, error) { return 0, nil })); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for invalid step name, got %v", err)
	}
	if err := orch.RegisterStep(NewStepFunc("bad_mode", ErasureMode("soft"), func(context.Context, Subject) (int64, error) { return 0, nil })); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for invalid mode, got %v", err)
	}
	if err := orch.RegisterStep(NewStepFunc("Messages", ModePseudonymize, func(context.Context, Subject) (int64, error) { return 1, nil })); err != nil {
		t.Fatalf("RegisterStep failed: %v", err)
	}
	if err := orch.RegisterStep(NewStepFunc("messages", ModeHardDelete, func(context.Context, Subject) (int64, error) { return 1, nil })); !errors.Is(err, ErrDuplicateStep) {
		t.Fatalf("expected ErrDuplicateStep for case-colliding step, got %v", err)
	}

	// Nil LegalHoldCheckFunc fails closed.
	var nilCheckFn LegalHoldCheckFunc
	held, reason, err := nilCheckFn.CheckLegalHold(context.Background(), Subject{ID: "u1"})
	if !held || reason == "" || !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected fail-closed nil LegalHoldCheckFunc, got held=%v reason=%q err=%v", held, reason, err)
	}

	// Nil StepFunc.Fn fails with ErrInvalidConfig.
	if _, err := (StepFunc{StepName: "nilfn", StepMode: ModeHardDelete}).Execute(context.Background(), Subject{ID: "u1"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil StepFunc.Fn, got %v", err)
	}
}

func TestErasureFailClosedLegalHolds(t *testing.T) {
	dbErr := errors.New("hold registry timeout")

	cases := []struct {
		name         string
		checkers     []LegalHoldChecker
		wantErr      error
		wantReason   string
		wantSubErr   error
		cancelBefore bool
	}{
		{
			name: "held true with reason",
			checkers: []LegalHoldChecker{
				LegalHoldCheckFunc(func(context.Context, Subject) (bool, string, error) { return false, "", nil }),
				LegalHoldCheckFunc(func(context.Context, Subject) (bool, string, error) { return true, "open billing dispute", nil }),
			},
			wantErr:    ErrLegalHoldActive,
			wantReason: "open billing dispute",
		},
		{
			name: "held true with blank reason defaults",
			checkers: []LegalHoldChecker{
				LegalHoldCheckFunc(func(context.Context, Subject) (bool, string, error) { return true, "   ", nil }),
			},
			wantErr:    ErrLegalHoldActive,
			wantReason: "active legal hold",
		},
		{
			name: "checker error fails closed with blank reason",
			checkers: []LegalHoldChecker{
				LegalHoldCheckFunc(func(context.Context, Subject) (bool, string, error) { return false, "", dbErr }),
			},
			wantErr:    ErrLegalHoldActive,
			wantReason: "legal hold check failed",
			wantSubErr: dbErr,
		},
		{
			name: "checker error fails closed preserving reason",
			checkers: []LegalHoldChecker{
				LegalHoldCheckFunc(func(context.Context, Subject) (bool, string, error) { return false, "compliance store offline", dbErr }),
			},
			wantErr:    ErrLegalHoldActive,
			wantReason: "compliance store offline",
			wantSubErr: dbErr,
		},
		{
			name: "canceled context before checker",
			checkers: []LegalHoldChecker{
				LegalHoldCheckFunc(func(context.Context, Subject) (bool, string, error) { return false, "", nil }),
			},
			wantErr:      context.Canceled,
			cancelBefore: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stepExecuted atomic.Bool
			var completeCalled atomic.Bool

			orch, err := NewErasureOrchestrator(
				WithLegalHoldCheckers(tc.checkers...),
				WithOnComplete(func(context.Context, ErasureReport) error {
					completeCalled.Store(true)
					return nil
				}),
			)
			if err != nil {
				t.Fatalf("NewErasureOrchestrator: %v", err)
			}
			_ = orch.RegisterStep(NewStepFunc("delete_profile", ModeHardDelete, func(context.Context, Subject) (int64, error) {
				stepExecuted.Store(true)
				return 1, nil
			}))

			ctx := context.Background()
			if tc.cancelBefore {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}

			report, err := orch.Erase(ctx, Subject{ID: "u-hold"})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected %v, got %v", tc.wantErr, err)
			}
			if tc.wantSubErr != nil && !errors.Is(err, tc.wantSubErr) {
				t.Fatalf("expected wrapped %v, got %v", tc.wantSubErr, err)
			}
			if stepExecuted.Load() {
				t.Fatalf("mutating erasure step ran despite legal hold / cancellation")
			}
			if completeCalled.Load() {
				t.Fatalf("OnComplete hook ran despite legal hold")
			}
			if report.Completed {
				t.Fatalf("report.Completed should be false")
			}
			if tc.wantReason != "" && (!report.LegalHold.Held || report.LegalHold.Reason != tc.wantReason) {
				t.Fatalf("unexpected LegalHold status: %+v", report.LegalHold)
			}
		})
	}
}

func TestErasureOrderedPseudonymizeAndHardDeleteWithHooks(t *testing.T) {
	ticks := []time.Time{
		time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC),
		time.Date(2026, 6, 15, 12, 0, 1, 0, time.UTC),
		time.Date(2026, 6, 15, 12, 0, 0, 500, time.UTC), // backward clock skew -> clamped to 0
		time.Date(2026, 6, 15, 12, 0, 2, 0, time.UTC),
		time.Date(2026, 6, 15, 12, 0, 3, 0, time.UTC),
		time.Date(2026, 6, 15, 12, 0, 4, 0, time.UTC),
	}
	var tickIdx atomic.Int32
	clk := func() time.Time {
		i := int(tickIdx.Add(1) - 1)
		if i >= len(ticks) {
			return ticks[len(ticks)-1]
		}
		return ticks[i]
	}

	var events []string
	var finalReport ErasureReport

	orch, err := NewErasureOrchestrator(
		WithErasureClock(clk),
		WithOnStepComplete(func(_ context.Context, s Subject, r StepResult) error {
			events = append(events, "step_done:"+r.Name+":"+string(r.Mode)+":"+s.ID)
			return nil
		}),
		WithOnComplete(func(_ context.Context, rep ErasureReport) error {
			finalReport = rep
			events = append(events, "complete:"+rep.Subject.ID)
			return nil
		}),
	)
	if err != nil {
		t.Fatalf("NewErasureOrchestrator: %v", err)
	}
	if err := orch.RegisterLegalHoldChecker(LegalHoldCheckFunc(func(context.Context, Subject) (bool, string, error) {
		events = append(events, "hold_ok")
		return false, "", nil
	})); err != nil {
		t.Fatalf("RegisterLegalHoldChecker: %v", err)
	}
	_ = orch.RegisterStep(NewStepFunc("pseudonymize_threads", ModePseudonymize, func(context.Context, Subject) (int64, error) {
		events = append(events, "run:pseudonymize_threads")
		return 7, nil
	}))
	_ = orch.RegisterStep(NewStepFunc("delete_preferences", ModeHardDelete, func(context.Context, Subject) (int64, error) {
		events = append(events, "run:delete_preferences")
		return 3, nil
	}))

	rep, err := orch.Erase(context.Background(), Subject{ID: " u-77 ", TenantID: "t-1"})
	if err != nil {
		t.Fatalf("Erase failed: %v", err)
	}
	if !rep.Completed || rep.TotalRows != 10 || len(rep.Steps) != 2 {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if rep.Steps[0].Duration != 0 {
		t.Fatalf("expected backward clock skew duration clamped to 0, got %v", rep.Steps[0].Duration)
	}
	if !finalReport.Completed || finalReport.TotalRows != 10 {
		t.Fatalf("OnComplete did not receive completed report: %+v", finalReport)
	}

	wantOrder := strings.Join([]string{
		"hold_ok",
		"run:pseudonymize_threads",
		"step_done:pseudonymize_threads:pseudonymize:u-77",
		"run:delete_preferences",
		"step_done:delete_preferences:hard_delete:u-77",
		"complete:u-77",
	}, ",")
	if got := strings.Join(events, ","); got != wantOrder {
		t.Fatalf("unexpected event order:\ngot:  %s\nwant: %s", got, wantOrder)
	}
}

func TestErasurePartialFailureAndIdempotentRetry(t *testing.T) {
	transientErr := errors.New("temporary write conflict")
	state := map[string]int64{
		"prefs":    4,
		"messages": 6,
		"vault":    2,
	}
	var failOnce atomic.Bool
	failOnce.Store(true)
	var completedCount atomic.Int32

	orch, err := NewErasureOrchestrator(
		WithOnComplete(func(context.Context, ErasureReport) error {
			completedCount.Add(1)
			return nil
		}),
	)
	if err != nil {
		t.Fatalf("NewErasureOrchestrator: %v", err)
	}

	_ = orch.RegisterStep(NewStepFunc("delete_prefs", ModeHardDelete, func(context.Context, Subject) (int64, error) {
		n := state["prefs"]
		state["prefs"] = 0
		return n, nil
	}))
	_ = orch.RegisterStep(NewStepFunc("pseudonymize_messages", ModePseudonymize, func(context.Context, Subject) (int64, error) {
		if failOnce.Swap(false) {
			return 0, transientErr
		}
		n := state["messages"]
		state["messages"] = 0
		return n, nil
	}))
	_ = orch.RegisterStep(NewStepFunc("delete_vault", ModeHardDelete, func(context.Context, Subject) (int64, error) {
		n := state["vault"]
		state["vault"] = 0
		return n, nil
	}))

	// Attempt 1: step 1 runs, step 2 fails, step 3 and OnComplete do NOT run.
	rep1, err := orch.Erase(context.Background(), Subject{ID: "u-retry"})
	if !errors.Is(err, transientErr) {
		t.Fatalf("attempt 1 expected transientErr, got %v", err)
	}
	if rep1.Completed || len(rep1.Steps) != 2 || rep1.TotalRows != 4 || rep1.FailedStep != "pseudonymize_messages" {
		t.Fatalf("unexpected partial report: %+v", rep1)
	}
	if rep1.Steps[0].Status != StepStatusSucceeded || rep1.Steps[1].Status != StepStatusFailed {
		t.Fatalf("unexpected step statuses: %+v", rep1.Steps)
	}
	if len(rep1.PendingSteps) != 1 || rep1.PendingSteps[0] != "delete_vault" {
		t.Fatalf("unexpected pending steps: %+v", rep1.PendingSteps)
	}
	// Verify JSON persistence unambiguously distinguishes succeeded vs failed steps.
	rawReport, mErr := json.Marshal(rep1)
	if mErr != nil || !strings.Contains(string(rawReport), `"status":"failed"`) || !strings.Contains(string(rawReport), `"failed_step":"pseudonymize_messages"`) {
		t.Fatalf("expected persisted JSON partial failure state, got %s (err=%v)", rawReport, mErr)
	}
	if rep1.Steps[0].Err != nil || !errors.Is(rep1.Steps[1].Err, transientErr) {
		t.Fatalf("unexpected step errors: %+v", rep1.Steps)
	}
	if state["vault"] != 2 || completedCount.Load() != 0 {
		t.Fatalf("step 3 or OnComplete should not have run on partial failure")
	}

	// Attempt 2 (idempotent retry): step 1 affects 0, step 2 affects 6, step 3 affects 2, OnComplete runs once.
	rep2, err := orch.Erase(context.Background(), Subject{ID: "u-retry"})
	if err != nil {
		t.Fatalf("attempt 2 failed: %v", err)
	}
	if !rep2.Completed || len(rep2.Steps) != 3 || rep2.TotalRows != 8 || rep2.FailedStep != "" || len(rep2.PendingSteps) != 0 {
		t.Fatalf("unexpected retry report: %+v", rep2)
	}
	if rep2.Steps[0].Affected != 0 || rep2.Steps[1].Affected != 6 || rep2.Steps[2].Affected != 2 {
		t.Fatalf("unexpected step affected counts on retry: %+v", rep2.Steps)
	}
	if completedCount.Load() != 1 {
		t.Fatalf("expected OnComplete called once, got %d", completedCount.Load())
	}
}

func TestErasureHookErrorsAndContextCancel(t *testing.T) {
	emptyOrch, _ := NewErasureOrchestrator()
	if _, err := emptyOrch.Erase(nil, Subject{ID: "u1"}); !errors.Is(err, ErrInvalidConfig) { //nolint:staticcheck // deliberate nil ctx check
		t.Fatalf("expected ErrInvalidConfig for nil ctx, got %v", err)
	}
	if _, err := emptyOrch.Erase(context.Background(), Subject{}); !errors.Is(err, ErrInvalidSubject) {
		t.Fatalf("expected ErrInvalidSubject, got %v", err)
	}
	if _, err := emptyOrch.Erase(context.Background(), Subject{ID: "u1"}); !errors.Is(err, ErrEmptyPipeline) {
		t.Fatalf("expected ErrEmptyPipeline, got %v", err)
	}

	// OnStepComplete error stops pipeline cleanly.
	stepHookErr := errors.New("checkpoint failed")
	var step2Ran atomic.Bool
	stepHookOrch, _ := NewErasureOrchestrator(WithOnStepComplete(func(context.Context, Subject, StepResult) error {
		return stepHookErr
	}))
	_ = stepHookOrch.RegisterStep(NewStepFunc("s1", ModeHardDelete, func(context.Context, Subject) (int64, error) { return 1, nil }))
	_ = stepHookOrch.RegisterStep(NewStepFunc("s2", ModeHardDelete, func(context.Context, Subject) (int64, error) {
		step2Ran.Store(true)
		return 1, nil
	}))
	rep, err := stepHookOrch.Erase(context.Background(), Subject{ID: "u1"})
	if !errors.Is(err, stepHookErr) || rep.Completed || step2Ran.Load() {
		t.Fatalf("expected stepHookErr halting before s2, got rep=%+v err=%v", rep, err)
	}

	// OnComplete error returns Completed=false on returned report while OnComplete received Completed=true + cloned Steps.
	completeHookErr := errors.New("audit write failed")
	var hookSawCompleted bool
	completeHookOrch, _ := NewErasureOrchestrator(WithOnComplete(func(_ context.Context, r ErasureReport) error {
		hookSawCompleted = r.Completed
		if len(r.Steps) > 0 {
			r.Steps[0].Name = "mutated-by-hook"
		}
		return completeHookErr
	}))
	_ = completeHookOrch.RegisterStep(NewStepFunc("s1", ModeHardDelete, func(context.Context, Subject) (int64, error) { return 2, nil }))
	rep, err = completeHookOrch.Erase(context.Background(), Subject{ID: "u1"})
	if !errors.Is(err, completeHookErr) || !hookSawCompleted || rep.Completed || !rep.CompletedAt.IsZero() || rep.TotalRows != 2 || rep.Steps[0].Name != "s1" {
		t.Fatalf("expected Completed=false on OnComplete failure with unmutated Steps, got rep=%+v err=%v", rep, err)
	}

	// WithErasureRequireTenant & WithRequireLegalHoldChecker fail-closed checks.
	strictOrch, err := NewErasureOrchestrator(WithErasureRequireTenant(), WithRequireLegalHoldChecker())
	if err != nil {
		t.Fatalf("NewErasureOrchestrator strict: %v", err)
	}
	_ = strictOrch.RegisterStep(NewStepFunc("s1", ModeHardDelete, func(context.Context, Subject) (int64, error) { return -5, nil }))
	if _, err := strictOrch.Erase(context.Background(), Subject{ID: "u1"}); !errors.Is(err, ErrInvalidSubject) {
		t.Fatalf("expected ErrInvalidSubject for missing tenant, got %v", err)
	}
	if _, err := strictOrch.Erase(context.Background(), Subject{ID: "u1", TenantID: "t1"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for missing legal hold checker, got %v", err)
	}
	_ = strictOrch.RegisterLegalHoldChecker(LegalHoldCheckFunc(func(context.Context, Subject) (bool, string, error) { return false, "", nil }))
	_ = strictOrch.RegisterStep(NewStepFunc("s2", ModeHardDelete, func(context.Context, Subject) (int64, error) { return math.MaxInt64, nil }))
	_ = strictOrch.RegisterStep(NewStepFunc("s3", ModeHardDelete, func(context.Context, Subject) (int64, error) { return 10, nil }))
	strictRep, err := strictOrch.Erase(context.Background(), Subject{ID: "u1", TenantID: "t1"})
	if err != nil || strictRep.Steps[0].Affected != 0 || strictRep.TotalRows != math.MaxInt64 {
		t.Fatalf("expected negative affected clamped to 0 and saturating TotalRows, got (%+v, %v)", strictRep, err)
	}

	// Context canceled before lock acquisition, before step runs, and while waiting on per-subject lock.
	cancelOrch, _ := NewErasureOrchestrator()
	_ = cancelOrch.RegisterStep(NewStepFunc("s1", ModeHardDelete, func(context.Context, Subject) (int64, error) { return 1, nil }))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := cancelOrch.Erase(ctx, Subject{ID: "u1"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Context canceled between first and second legal hold checker.
	holdCancelCtx, holdCancel := context.WithCancel(context.Background())
	holdCancelOrch, _ := NewErasureOrchestrator(
		WithLegalHoldCheckers(
			LegalHoldCheckFunc(func(context.Context, Subject) (bool, string, error) {
				holdCancel()
				return false, "", nil
			}),
			LegalHoldCheckFunc(func(context.Context, Subject) (bool, string, error) {
				return false, "", nil
			}),
		),
	)
	_ = holdCancelOrch.RegisterStep(NewStepFunc("s1", ModeHardDelete, func(context.Context, Subject) (int64, error) { return 1, nil }))
	if _, err := holdCancelOrch.Erase(holdCancelCtx, Subject{ID: "u-hold-cancel"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled between legal hold checkers, got %v", err)
	}

	// Failure on the final step leaves PendingSteps empty (nil).
	lastFailOrch, _ := NewErasureOrchestrator()
	_ = lastFailOrch.RegisterStep(NewStepFunc("only_step", ModeHardDelete, func(context.Context, Subject) (int64, error) {
		return 0, errors.New("last step failed")
	}))
	lastFailRep, lastFailErr := lastFailOrch.Erase(context.Background(), Subject{ID: "u-last-fail"})
	if lastFailErr == nil || lastFailRep.FailedStep != "only_step" || len(lastFailRep.PendingSteps) != 0 {
		t.Fatalf("expected failed final step with empty PendingSteps, got (%+v, %v)", lastFailRep, lastFailErr)
	}

	// Context canceled mid-pipeline between step 1 and step 2 populates PendingSteps.
	midCtx, midCancel := context.WithCancel(context.Background())
	midOrch, _ := NewErasureOrchestrator()
	_ = midOrch.RegisterStep(NewStepFunc("m1", ModeHardDelete, func(context.Context, Subject) (int64, error) {
		midCancel()
		return 1, nil
	}))
	_ = midOrch.RegisterStep(NewStepFunc("m2", ModeHardDelete, func(context.Context, Subject) (int64, error) { return 1, nil }))
	midRep, midErr := midOrch.Erase(midCtx, Subject{ID: "u-mid"})
	if !errors.Is(midErr, context.Canceled) || len(midRep.PendingSteps) != 1 || midRep.PendingSteps[0] != "m2" {
		t.Fatalf("expected mid-pipeline cancel with pending m2, got (%+v, %v)", midRep, midErr)
	}

	// Context cancellation while waiting on another goroutine holding the per-subject lock.
	started := make(chan struct{})
	release := make(chan struct{})
	lockOrch, _ := NewErasureOrchestrator()
	_ = lockOrch.RegisterStep(NewStepFunc("slow", ModeHardDelete, func(context.Context, Subject) (int64, error) {
		select {
		case <-started:
		default:
			close(started)
		}
		<-release
		return 1, nil
	}))
	var holdWG sync.WaitGroup
	holdWG.Add(1)
	go func() {
		defer holdWG.Done()
		_, _ = lockOrch.Erase(context.Background(), Subject{ID: "u-lock", TenantID: "t-lock"})
	}()
	<-started
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer waitCancel()
	if _, err := lockOrch.Erase(waitCtx, Subject{ID: "u-lock", TenantID: "t-lock"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded waiting on per-subject lock, got %v", err)
	}
	close(release)
	holdWG.Wait()
}

func TestErasureConcurrentRaceSafety(t *testing.T) {
	orch, err := NewErasureOrchestrator(
		WithLegalHoldCheckers(LegalHoldCheckFunc(func(context.Context, Subject) (bool, string, error) {
			return false, "", nil
		})),
	)
	if err != nil {
		t.Fatalf("NewErasureOrchestrator: %v", err)
	}
	_ = orch.RegisterStep(NewStepFunc("step1", ModePseudonymize, func(context.Context, Subject) (int64, error) {
		return 1, nil
	}))

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if _, err := orch.Erase(context.Background(), Subject{ID: "u-concurrent"}); err != nil {
				t.Errorf("worker %d erase failed: %v", idx, err)
			}
		}(i)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = orch.RegisterStep(NewStepFunc("step2", ModeHardDelete, func(context.Context, Subject) (int64, error) {
			return 1, nil
		}))
	}()
	wg.Wait()
}
