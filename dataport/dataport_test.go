// SPDX-License-Identifier: MIT

package dataport

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abeta-dev/go-libs/csvimport"
)

type ledgerRecord struct {
	Code   string
	Amount int
}

func testValidator(line int, values map[string]string) (ledgerRecord, []RowException) {
	var errs []RowException
	code := strings.TrimSpace(values["code"])
	if code == "" {
		errs = append(errs, RowException{
			Line:    0, // intentionally zero to exercise line auto-fill
			Field:   "code",
			Message: "code is required",
		})
	}
	rawAmount := strings.TrimSpace(values["amount"])
	amount, err := strconv.Atoi(rawAmount)
	if err != nil || amount <= 0 {
		errs = append(errs, RowException{
			Line:    line,
			Field:   "amount",
			Message: "amount must be a positive integer",
		})
	}
	if len(errs) > 0 {
		return ledgerRecord{}, errs
	}
	return ledgerRecord{Code: code, Amount: amount}, nil
}

type failingJobStore struct {
	inner   JobStore
	saveErr error
	getErr  error
}

func (f *failingJobStore) Save(ctx context.Context, job Job) error {
	if f.saveErr != nil {
		return f.saveErr
	}
	return f.inner.Save(ctx, job)
}

func (f *failingJobStore) Get(ctx context.Context, id string) (Job, error) {
	if f.getErr != nil {
		return Job{}, f.getErr
	}
	return f.inner.Get(ctx, id)
}

func (f *failingJobStore) List(ctx context.Context, dataset string) ([]Job, error) {
	return f.inner.List(ctx, dataset)
}

func TestNewLifecycleMachine(t *testing.T) {
	machine := NewLifecycleMachine()

	tests := []struct {
		name    string
		from    string
		to      string
		action  string
		allowed bool
	}{
		{
			name:    "allow dry_run to committed via commit",
			from:    string(StatusDryRun),
			to:      string(StatusCommitted),
			action:  ActionCommit,
			allowed: true,
		},
		{
			name:    "allow committed to rolled_back via rollback",
			from:    string(StatusCommitted),
			to:      string(StatusRolledBack),
			action:  ActionRollback,
			allowed: true,
		},
		{
			name:    "reject dry_run to rolled_back via rollback",
			from:    string(StatusDryRun),
			to:      string(StatusRolledBack),
			action:  ActionRollback,
			allowed: false,
		},
		{
			name:    "reject committed to dry_run",
			from:    string(StatusCommitted),
			to:      string(StatusDryRun),
			action:  ActionRollback,
			allowed: false,
		},
		{
			name:    "reject rolled_back to committed",
			from:    string(StatusRolledBack),
			to:      string(StatusCommitted),
			action:  ActionCommit,
			allowed: false,
		},
		{
			name:    "reject rolled_back to dry_run",
			from:    string(StatusRolledBack),
			to:      string(StatusDryRun),
			action:  ActionCommit,
			allowed: false,
		},
		{
			name:    "reject rolled_back to rolled_back",
			from:    string(StatusRolledBack),
			to:      string(StatusRolledBack),
			action:  ActionRollback,
			allowed: false,
		},
		{
			name:    "reject wrong action on valid state pair",
			from:    string(StatusDryRun),
			to:      string(StatusCommitted),
			action:  ActionRollback,
			allowed: false,
		},
		{
			name:    "reject unknown source state",
			from:    "unknown",
			to:      string(StatusCommitted),
			action:  ActionCommit,
			allowed: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := machine.CanTransition(tc.from, tc.to, tc.action); got != tc.allowed {
				t.Fatalf("CanTransition(%q -> %q, %q) = %v, want %v", tc.from, tc.to, tc.action, got, tc.allowed)
			}
			err := machine.ValidateTransition(tc.from, tc.to, tc.action)
			if tc.allowed && err != nil {
				t.Fatalf("ValidateTransition unexpected error: %v", err)
			}
			if !tc.allowed && err == nil {
				t.Fatalf("ValidateTransition expected error for %q -> %q (%q)", tc.from, tc.to, tc.action)
			}
		})
	}
}

func TestMemoryJobStore_CRUDCloneAndOrdering(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryJobStore()

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()

	// Context cancellation checks
	if err := store.Save(canceledCtx, Job{ID: "j1", Dataset: "orders"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Save with canceled ctx = %v, want context.Canceled", err)
	}
	if _, err := store.Get(canceledCtx, "j1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Get with canceled ctx = %v, want context.Canceled", err)
	}
	if _, err := store.List(canceledCtx, ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("List with canceled ctx = %v, want context.Canceled", err)
	}

	// Validation checks
	if err := store.Save(ctx, Job{ID: "   ", Dataset: "orders"}); !errors.Is(err, ErrInvalidJobID) {
		t.Fatalf("Save empty ID = %v, want ErrInvalidJobID", err)
	}
	if err := store.Save(ctx, Job{ID: "j1", Dataset: "   "}); !errors.Is(err, ErrInvalidDataset) {
		t.Fatalf("Save empty Dataset = %v, want ErrInvalidDataset", err)
	}
	if _, err := store.Get(ctx, "  "); !errors.Is(err, ErrInvalidJobID) {
		t.Fatalf("Get empty ID = %v, want ErrInvalidJobID", err)
	}
	if _, err := store.Get(ctx, "missing"); !errors.Is(err, ErrJobNotFound) {
		t.Fatalf("Get missing ID = %v, want ErrJobNotFound", err)
	}

	// Deep-clone mutation isolation on Save and Get
	t1 := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	expectedCommittedAt := t1.Add(time.Minute)
	expectedRolledAt := t1.Add(2 * time.Minute)
	committedAt := expectedCommittedAt
	rolledAt := expectedRolledAt
	orig := Job{
		ID:           " job-b ",
		Dataset:      " accounts ",
		Status:       StatusRolledBack,
		Exceptions:   []RowException{{Line: 2, Field: "code", Message: "bad"}},
		CommittedIDs: []string{"rec-1", "rec-2"},
		CreatedAt:    t1,
		CommittedAt:  &committedAt,
		RolledBackAt: &rolledAt,
	}
	if err := store.Save(ctx, orig); err != nil {
		t.Fatalf("Save orig: %v", err)
	}

	// Mutate caller's slices & timestamps after Save
	orig.Exceptions[0].Message = "mutated"
	orig.CommittedIDs[0] = "mutated-id"
	*orig.CommittedAt = time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC)
	*orig.RolledBackAt = time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC)

	got, err := store.Get(ctx, "job-b")
	if err != nil {
		t.Fatalf("Get job-b: %v", err)
	}
	if got.ID != "job-b" || got.Dataset != "accounts" {
		t.Fatalf("trimmed fields mismatch: %+v", got)
	}
	if got.Exceptions[0].Message != "bad" || got.CommittedIDs[0] != "rec-1" {
		t.Fatalf("caller mutation leaked into stored slices: %+v", got)
	}
	if !got.CommittedAt.Equal(expectedCommittedAt) || !got.RolledBackAt.Equal(expectedRolledAt) {
		t.Fatalf("caller mutation leaked into stored timestamps: %+v", got)
	}

	// Mutate returned copy and verify store remains intact
	got.CommittedIDs[1] = "corrupted"
	got2, err := store.Get(ctx, "job-b")
	if err != nil {
		t.Fatalf("second Get job-b: %v", err)
	}
	if got2.CommittedIDs[1] != "rec-2" {
		t.Fatalf("returned copy mutation leaked into store: %+v", got2)
	}

	// Save additional jobs to verify List filtering and deterministic sorting
	if err := store.Save(ctx, Job{ID: "job-a", Dataset: "accounts", Status: StatusDryRun, CreatedAt: t1}); err != nil {
		t.Fatalf("Save job-a: %v", err)
	}
	if err := store.Save(ctx, Job{ID: "job-c", Dataset: "orders", Status: StatusDryRun, CreatedAt: t1.Add(time.Hour)}); err != nil {
		t.Fatalf("Save job-c: %v", err)
	}

	all, err := store.List(ctx, "")
	if err != nil {
		t.Fatalf("List all: %v", err)
	}
	if len(all) != 3 || all[0].ID != "job-c" || all[1].ID != "job-a" || all[2].ID != "job-b" {
		t.Fatalf("unexpected List all order: %+v", all)
	}

	filtered, err := store.List(ctx, "accounts")
	if err != nil {
		t.Fatalf("List accounts: %v", err)
	}
	if len(filtered) != 2 || filtered[0].ID != "job-a" || filtered[1].ID != "job-b" {
		t.Fatalf("unexpected List accounts result: %+v", filtered)
	}
}

func TestNewEngine_ValidationAndDefaults(t *testing.T) {
	store := NewMemoryJobStore()

	if _, err := NewEngine[ledgerRecord](nil, testValidator); !errors.Is(err, ErrNilStore) {
		t.Fatalf("NewEngine(nil store) = %v, want ErrNilStore", err)
	}
	if _, err := NewEngine[ledgerRecord](store, nil); !errors.Is(err, ErrNilValidator) {
		t.Fatalf("NewEngine(nil validator) = %v, want ErrNilValidator", err)
	}

	// Pass nil options and nil option callbacks to confirm graceful defaults
	engine, err := NewEngine(store, testValidator, nil, WithClock[ledgerRecord](nil), WithIDGenerator[ledgerRecord](nil))
	if err != nil {
		t.Fatalf("NewEngine with nil opts: %v", err)
	}
	res, err := engine.DryRun(context.Background(), strings.NewReader("code,amount\nITEM-1,42\n"), DryRunOptions{
		Dataset:  "items",
		Filename: "items.csv",
	})
	if err != nil {
		t.Fatalf("DryRun with default clock/idGen: %v", err)
	}
	if res.Job.ID == "" || res.Job.CreatedAt.IsZero() {
		t.Fatalf("expected generated UUID and timestamp, got %+v", res.Job)
	}
}

func TestEngine_LifecycleDryRunCommitRollback(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryJobStore()

	baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	step := 0
	engine, err := NewEngine(
		store,
		testValidator,
		WithClock[ledgerRecord](func() time.Time {
			step++
			return baseTime.Add(time.Duration(step) * time.Minute)
		}),
		WithIDGenerator[ledgerRecord](func() string { return "job-001" }),
	)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// UTF-8 BOM + column alias + blank row + valid rows
	csvInput := "\xEF\xBB\xBFItem Code,Total Amount\nACC-01,100\n\nACC-02,250\n"
	dryRes, err := engine.DryRun(ctx, strings.NewReader(csvInput), DryRunOptions{
		Dataset:  "ledger",
		Filename: "ledger_dec.csv",
		Columns: []csvimport.ColumnSpec{
			{Key: "code", Aliases: []string{"item_code"}, Required: true},
			{Key: "amount", Aliases: []string{"total_amount"}, Required: true},
		},
		CSVOptions: csvimport.DefaultOptions(),
	})
	if err != nil {
		t.Fatalf("DryRun: %v", err)
	}

	if dryRes.Job.ID != "job-001" || dryRes.Job.Status != StatusDryRun {
		t.Fatalf("unexpected dry-run job: %+v", dryRes.Job)
	}
	if dryRes.Job.TotalRows != 2 || dryRes.Job.ValidCount != 2 || dryRes.Job.ErrorCount != 0 {
		t.Fatalf("unexpected row counts: %+v", dryRes.Job)
	}
	if len(dryRes.ValidRecords) != 2 || dryRes.ValidRecords[0].Code != "ACC-01" || dryRes.ValidRecords[1].Amount != 250 {
		t.Fatalf("unexpected valid records: %+v", dryRes.ValidRecords)
	}
	if len(dryRes.Exceptions) != 0 {
		t.Fatalf("expected 0 exceptions, got %+v", dryRes.Exceptions)
	}

	// Reject dry_run -> rolled_back transition
	if _, err := engine.Rollback(ctx, dryRes.Job.ID, "premature", func(context.Context, Job, []string, string) error {
		return nil
	}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("Rollback from dry_run = %v, want ErrInvalidTransition", err)
	}

	// Commit dry_run -> committed
	var liveRows map[string]int
	committedJob, err := engine.Commit(ctx, dryRes.Job.ID, dryRes.ValidRecords,
		func(_ context.Context, job Job, records []ledgerRecord) ([]string, error) {
			if job.Status != StatusDryRun {
				return nil, fmt.Errorf("unexpected job status in commitFn: %s", job.Status)
			}
			liveRows = make(map[string]int, len(records))
			ids := make([]string, 0, len(records))
			for _, rec := range records {
				liveRows[rec.Code] = rec.Amount
				ids = append(ids, rec.Code)
			}
			return ids, nil
		},
		CommitOptions{SkipInvalid: false},
	)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if committedJob.Status != StatusCommitted || committedJob.CommittedAt == nil {
		t.Fatalf("unexpected committed job: %+v", committedJob)
	}
	if len(committedJob.CommittedIDs) != 2 || committedJob.CommittedIDs[0] != "ACC-01" || committedJob.CommittedIDs[1] != "ACC-02" {
		t.Fatalf("unexpected committed IDs: %+v", committedJob.CommittedIDs)
	}

	// Reject duplicate commit (committed -> committed)
	if _, err := engine.Commit(ctx, dryRes.Job.ID, dryRes.ValidRecords, func(context.Context, Job, []ledgerRecord) ([]string, error) {
		return nil, nil
	}, CommitOptions{}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("second Commit = %v, want ErrInvalidTransition", err)
	}

	// Rollback committed -> rolled_back
	var reverted []string
	var capturedReason string
	rolledJob, err := engine.Rollback(ctx, committedJob.ID, "  upstream duplicate feed  ",
		func(_ context.Context, _ Job, committedIDs []string, reason string) error {
			reverted = append(reverted, committedIDs...)
			capturedReason = reason
			for _, id := range committedIDs {
				delete(liveRows, id)
			}
			return nil
		},
	)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if rolledJob.Status != StatusRolledBack || rolledJob.RolledBackAt == nil {
		t.Fatalf("unexpected rolled-back job: %+v", rolledJob)
	}
	if rolledJob.RollbackReason != "upstream duplicate feed" || capturedReason != "upstream duplicate feed" {
		t.Fatalf("unexpected rollback reason: job=%q captured=%q", rolledJob.RollbackReason, capturedReason)
	}
	if len(reverted) != 2 || len(liveRows) != 0 {
		t.Fatalf("expected all live rows reverted, reverted=%v liveRows=%v", reverted, liveRows)
	}

	// Reject any transition out of rolled_back
	if _, err := engine.Rollback(ctx, rolledJob.ID, "again", func(context.Context, Job, []string, string) error {
		return nil
	}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("second Rollback = %v, want ErrInvalidTransition", err)
	}
	if _, err := engine.Commit(ctx, rolledJob.ID, dryRes.ValidRecords, func(context.Context, Job, []ledgerRecord) ([]string, error) {
		return nil, nil
	}, CommitOptions{}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("Commit after Rollback = %v, want ErrInvalidTransition", err)
	}
}

func TestEngine_PartialValidationAndSkipInvalid(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryJobStore()
	engine, err := NewEngine(store, testValidator, WithIDGenerator[ledgerRecord](func() string { return "job-partial" }))
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Line 2 valid, line 3 missing code & bad amount (2 exceptions for 1 row), line 4 valid
	csvInput := "code,amount\nSKU-1,10\n,-5\nSKU-2,20\n"
	res, err := engine.DryRun(ctx, strings.NewReader(csvInput), DryRunOptions{
		Dataset:    "inventory",
		Filename:   "inv.csv",
		CSVOptions: csvimport.DefaultOptions(),
	})
	if err != nil {
		t.Fatalf("DryRun partial: %v", err)
	}

	if res.Job.TotalRows != 3 || res.Job.ValidCount != 2 || res.Job.ErrorCount != 1 {
		t.Fatalf("unexpected partial counts: %+v", res.Job)
	}
	if len(res.Exceptions) != 2 {
		t.Fatalf("expected 2 row exceptions, got %+v", res.Exceptions)
	}
	if res.Exceptions[0].Line != 3 || res.Exceptions[0].Field != "code" {
		t.Fatalf("expected auto-filled line 3 for code exception, got %+v", res.Exceptions[0])
	}
	if res.Exceptions[1].Line != 3 || res.Exceptions[1].Field != "amount" {
		t.Fatalf("expected line 3 for amount exception, got %+v", res.Exceptions[1])
	}

	// Commit with SkipInvalid=false must fail with ErrHasRowExceptions
	if _, err := engine.Commit(ctx, res.Job.ID, res.ValidRecords, func(context.Context, Job, []ledgerRecord) ([]string, error) {
		return []string{"should-not-run"}, nil
	}, CommitOptions{SkipInvalid: false}); !errors.Is(err, ErrHasRowExceptions) {
		t.Fatalf("Commit SkipInvalid=false = %v, want ErrHasRowExceptions", err)
	}

	// Commit with SkipInvalid=true but empty records must fail with ErrNoValidRows
	if _, err := engine.Commit(ctx, res.Job.ID, nil, func(context.Context, Job, []ledgerRecord) ([]string, error) {
		return nil, nil
	}, CommitOptions{SkipInvalid: true}); !errors.Is(err, ErrNoValidRows) {
		t.Fatalf("Commit empty records = %v, want ErrNoValidRows", err)
	}

	// Commit with SkipInvalid=true and valid records succeeds
	job, err := engine.Commit(ctx, res.Job.ID, res.ValidRecords, func(_ context.Context, _ Job, recs []ledgerRecord) ([]string, error) {
		ids := make([]string, len(recs))
		for i, r := range recs {
			ids[i] = r.Code
		}
		return ids, nil
	}, CommitOptions{SkipInvalid: true})
	if err != nil {
		t.Fatalf("Commit SkipInvalid=true: %v", err)
	}
	if job.Status != StatusCommitted || len(job.CommittedIDs) != 2 {
		t.Fatalf("unexpected committed partial job: %+v", job)
	}
}

func TestEngine_ErrorPathsAndFailureInjection(t *testing.T) {
	ctx := context.Background()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()

	baseStore := NewMemoryJobStore()
	engine, err := NewEngine(baseStore, testValidator, WithIDGenerator[ledgerRecord](func() string { return "job-err" }))
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// DryRun error branches
	if _, err := engine.DryRun(canceledCtx, strings.NewReader("code,amount\nA,1\n"), DryRunOptions{Dataset: "ds"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("DryRun canceled ctx = %v, want context.Canceled", err)
	}
	if _, err := engine.DryRun(ctx, strings.NewReader("code,amount\nA,1\n"), DryRunOptions{Dataset: "   "}); !errors.Is(err, ErrInvalidDataset) {
		t.Fatalf("DryRun blank dataset = %v, want ErrInvalidDataset", err)
	}
	if _, err := engine.DryRun(ctx, nil, DryRunOptions{Dataset: "ds"}); !errors.Is(err, csvimport.ErrEmptyInput) {
		t.Fatalf("DryRun nil reader = %v, want csvimport.ErrEmptyInput", err)
	}

	// Mid-loop cancellation during DryRun validation
	midCtx, midCancel := context.WithCancel(ctx)
	cancelEngine, err := NewEngine(baseStore, func(line int, values map[string]string) (ledgerRecord, []RowException) {
		midCancel()
		return testValidator(line, values)
	})
	if err != nil {
		t.Fatalf("NewEngine cancelEngine: %v", err)
	}
	if _, err := cancelEngine.DryRun(midCtx, strings.NewReader("code,amount\nA,1\nB,2\n"), DryRunOptions{Dataset: "ds"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("DryRun mid-loop cancel = %v, want context.Canceled", err)
	}

	// Blank ID generator in DryRun
	emptyIDEngine, err := NewEngine(baseStore, testValidator, WithIDGenerator[ledgerRecord](func() string { return "   " }))
	if err != nil {
		t.Fatalf("NewEngine emptyIDEngine: %v", err)
	}
	if _, err := emptyIDEngine.DryRun(ctx, strings.NewReader("code,amount\nA,1\n"), DryRunOptions{Dataset: "ds"}); !errors.Is(err, ErrInvalidJobID) {
		t.Fatalf("DryRun empty generated ID = %v, want ErrInvalidJobID", err)
	}

	// Failing store.Save during DryRun
	saveBoom := errors.New("storage unavailable")
	failStore := &failingJobStore{inner: baseStore, saveErr: saveBoom}
	failEngine, err := NewEngine(failStore, testValidator, WithIDGenerator[ledgerRecord](func() string { return "job-save-fail" }))
	if err != nil {
		t.Fatalf("NewEngine failEngine: %v", err)
	}
	if _, err := failEngine.DryRun(ctx, strings.NewReader("code,amount\nA,1\n"), DryRunOptions{Dataset: "ds"}); !errors.Is(err, saveBoom) {
		t.Fatalf("DryRun save error = %v, want saveBoom", err)
	}

	// Commit guard and error paths
	if _, err := engine.Commit(canceledCtx, "job-err", []ledgerRecord{{Code: "A", Amount: 1}}, func(context.Context, Job, []ledgerRecord) ([]string, error) {
		return nil, nil
	}, CommitOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Commit canceled ctx = %v, want context.Canceled", err)
	}
	if _, err := engine.Commit(ctx, "  ", []ledgerRecord{{Code: "A", Amount: 1}}, func(context.Context, Job, []ledgerRecord) ([]string, error) {
		return nil, nil
	}, CommitOptions{}); !errors.Is(err, ErrInvalidJobID) {
		t.Fatalf("Commit blank jobID = %v, want ErrInvalidJobID", err)
	}
	if _, err := engine.Commit(ctx, "job-err", []ledgerRecord{{Code: "A", Amount: 1}}, nil, CommitOptions{}); !errors.Is(err, ErrNilCommitter) {
		t.Fatalf("Commit nil commitFn = %v, want ErrNilCommitter", err)
	}
	if _, err := engine.Commit(ctx, "non-existent", []ledgerRecord{{Code: "A", Amount: 1}}, func(context.Context, Job, []ledgerRecord) ([]string, error) {
		return nil, nil
	}, CommitOptions{}); !errors.Is(err, ErrJobNotFound) {
		t.Fatalf("Commit unknown job = %v, want ErrJobNotFound", err)
	}

	// Create valid dry-run job to test commitFn failure & store.Save failure on Commit/Rollback
	failStore.saveErr = nil
	res, err := failEngine.DryRun(ctx, strings.NewReader("code,amount\nA,1\n"), DryRunOptions{Dataset: "ds"})
	if err != nil {
		t.Fatalf("DryRun for failure injection: %v", err)
	}

	commitBoom := errors.New("tx aborted")
	if _, err := failEngine.Commit(ctx, res.Job.ID, res.ValidRecords, func(context.Context, Job, []ledgerRecord) ([]string, error) {
		return nil, commitBoom
	}, CommitOptions{}); !errors.Is(err, commitBoom) {
		t.Fatalf("Commit callback err = %v, want commitBoom", err)
	}

	// Store Save fails during Commit: returns updated Job with CommittedIDs so caller can recover/rollback
	failStore.saveErr = saveBoom
	partialCommit, err := failEngine.Commit(ctx, res.Job.ID, res.ValidRecords, func(context.Context, Job, []ledgerRecord) ([]string, error) {
		return []string{"A"}, nil
	}, CommitOptions{})
	if !errors.Is(err, saveBoom) {
		t.Fatalf("Commit save err = %v, want saveBoom", err)
	}
	if partialCommit.Status != StatusCommitted || len(partialCommit.CommittedIDs) != 1 || partialCommit.CommittedIDs[0] != "A" {
		t.Fatalf("expected partial committed job with CommittedIDs on Save error, got %+v", partialCommit)
	}

	// Allow Commit to succeed, then exercise Rollback error paths
	failStore.saveErr = nil
	committed, err := failEngine.Commit(ctx, res.Job.ID, res.ValidRecords, func(context.Context, Job, []ledgerRecord) ([]string, error) {
		return []string{"A"}, nil
	}, CommitOptions{})
	if err != nil {
		t.Fatalf("Commit retry after failure: %v", err)
	}

	if _, err := failEngine.Rollback(canceledCtx, committed.ID, "r", func(context.Context, Job, []string, string) error {
		return nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Rollback canceled ctx = %v, want context.Canceled", err)
	}
	if _, err := failEngine.Rollback(ctx, "  ", "r", func(context.Context, Job, []string, string) error {
		return nil
	}); !errors.Is(err, ErrInvalidJobID) {
		t.Fatalf("Rollback blank jobID = %v, want ErrInvalidJobID", err)
	}
	if _, err := failEngine.Rollback(ctx, committed.ID, "r", nil); !errors.Is(err, ErrNilRollbacker) {
		t.Fatalf("Rollback nil rollbackFn = %v, want ErrNilRollbacker", err)
	}
	if _, err := failEngine.Rollback(ctx, "missing", "r", func(context.Context, Job, []string, string) error {
		return nil
	}); !errors.Is(err, ErrJobNotFound) {
		t.Fatalf("Rollback unknown job = %v, want ErrJobNotFound", err)
	}

	rollbackBoom := errors.New("compensating delete failed")
	if _, err := failEngine.Rollback(ctx, committed.ID, "r", func(context.Context, Job, []string, string) error {
		return rollbackBoom
	}); !errors.Is(err, rollbackBoom) {
		t.Fatalf("Rollback callback err = %v, want rollbackBoom", err)
	}

	failStore.saveErr = saveBoom
	partialRollback, err := failEngine.Rollback(ctx, committed.ID, "recovery reason", func(context.Context, Job, []string, string) error {
		return nil
	})
	if !errors.Is(err, saveBoom) {
		t.Fatalf("Rollback save err = %v, want saveBoom", err)
	}
	if partialRollback.Status != StatusRolledBack || partialRollback.RollbackReason != "recovery reason" {
		t.Fatalf("expected partial rolled-back job on Save error, got %+v", partialRollback)
	}

	// Dry-run job with ValidCount == 0 must reject Commit even if fabricated records are passed
	failStore.saveErr = nil
	zeroValidRes, err := engine.DryRun(ctx, strings.NewReader("code,amount\n,-1\n"), DryRunOptions{Dataset: "zero_valid"})
	if err != nil {
		t.Fatalf("DryRun zero valid: %v", err)
	}
	if _, err := engine.Commit(ctx, zeroValidRes.Job.ID, []ledgerRecord{{Code: "FAB", Amount: 1}}, func(context.Context, Job, []ledgerRecord) ([]string, error) {
		return []string{"FAB"}, nil
	}, CommitOptions{SkipInvalid: true}); !errors.Is(err, ErrNoValidRows) {
		t.Fatalf("Commit on ValidCount==0 job = %v, want ErrNoValidRows", err)
	}

	// Context cancellation while waiting for a contended job lock unblocks immediately before lock release
	lockCancelRes, err := engine.DryRun(ctx, strings.NewReader("code,amount\nLC-1,5\n"), DryRunOptions{Dataset: "lock_cancel"})
	if err != nil {
		t.Fatalf("DryRun lock_cancel: %v", err)
	}
	unlockCommit, err := engine.lockJob(ctx, lockCancelRes.Job.ID)
	if err != nil {
		t.Fatalf("lockJob commit setup: %v", err)
	}
	waitCommitCtx, cancelWaitCommit := context.WithCancel(ctx)
	commitErrCh := make(chan error, 1)
	go func() {
		_, cErr := engine.Commit(waitCommitCtx, lockCancelRes.Job.ID, lockCancelRes.ValidRecords, func(context.Context, Job, []ledgerRecord) ([]string, error) {
			return []string{"LC-1"}, nil
		}, CommitOptions{})
		commitErrCh <- cErr
	}()
	time.Sleep(15 * time.Millisecond)
	cancelWaitCommit()
	if cErr := <-commitErrCh; !errors.Is(cErr, context.Canceled) {
		unlockCommit()
		t.Fatalf("contended Commit cancel = %v, want context.Canceled", cErr)
	}
	unlockCommit()

	committedLC, err := engine.Commit(ctx, lockCancelRes.Job.ID, lockCancelRes.ValidRecords, func(context.Context, Job, []ledgerRecord) ([]string, error) {
		return []string{"LC-1"}, nil
	}, CommitOptions{})
	if err != nil {
		t.Fatalf("Commit lock_cancel: %v", err)
	}
	unlockRollback, err := engine.lockJob(ctx, committedLC.ID)
	if err != nil {
		t.Fatalf("lockJob rollback setup: %v", err)
	}
	waitRollbackCtx, cancelWaitRollback := context.WithCancel(ctx)
	rollbackErrCh := make(chan error, 1)
	go func() {
		_, rErr := engine.Rollback(waitRollbackCtx, committedLC.ID, "cancel", func(context.Context, Job, []string, string) error {
			return nil
		})
		rollbackErrCh <- rErr
	}()
	time.Sleep(15 * time.Millisecond)
	cancelWaitRollback()
	if rErr := <-rollbackErrCh; !errors.Is(rErr, context.Canceled) {
		unlockRollback()
		t.Fatalf("contended Rollback cancel = %v, want context.Canceled", rErr)
	}
	unlockRollback()
}

func TestEngine_ConcurrentCommitSerializationAndRaceSafety(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryJobStore()
	engine, err := NewEngine(store, testValidator)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// 1. Concurrent commits racing on the exact same jobID must serialize cleanly:
	//    exactly one succeeds, all others fail with ErrInvalidTransition.
	dryRes, err := engine.DryRun(ctx, strings.NewReader("code,amount\nRACE-1,100\n"), DryRunOptions{
		Dataset: "concurrent_same",
	})
	if err != nil {
		t.Fatalf("DryRun same-job race setup: %v", err)
	}

	const contenders = 12
	var (
		wg        sync.WaitGroup
		succeeded atomic.Int32
		rejected  atomic.Int32
		entered   = make(chan struct{}, 1)
		release   = make(chan struct{})
	)

	for i := 0; i < contenders; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, commitErr := engine.Commit(ctx, dryRes.Job.ID, dryRes.ValidRecords,
				func(_ context.Context, _ Job, recs []ledgerRecord) ([]string, error) {
					select {
					case entered <- struct{}{}:
					default:
					}
					<-release
					return []string{recs[0].Code}, nil
				},
				CommitOptions{},
			)
			if commitErr == nil {
				succeeded.Add(1)
				return
			}
			if errors.Is(commitErr, ErrInvalidTransition) {
				rejected.Add(1)
				return
			}
			t.Errorf("unexpected commit error: %v", commitErr)
		}()
	}

	// Wait until the winning goroutine enters commitFn, give peers a brief window
	// to contend on the per-job mutex, then release.
	<-entered
	time.Sleep(10 * time.Millisecond)
	close(release)
	wg.Wait()

	if succeeded.Load() != 1 || rejected.Load() != contenders-1 {
		t.Fatalf("expected 1 success and %d rejections, got %d / %d", contenders-1, succeeded.Load(), rejected.Load())
	}

	engine.locksMu.Lock()
	remainingLocks := len(engine.jobLocks)
	engine.locksMu.Unlock()
	if remainingLocks != 0 {
		t.Fatalf("expected all per-job locks released, found %d", remainingLocks)
	}

	// 2. Concurrent independent jobs across DryRun -> Commit -> Rollback + List/Get
	const workers = 16
	var wg2 sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg2.Add(1)
		go func(idx int) {
			defer wg2.Done()
			csvBody := fmt.Sprintf("code,amount\nW-%d,%d\n", idx, idx+1)
			r, err := engine.DryRun(ctx, strings.NewReader(csvBody), DryRunOptions{
				Dataset:  "parallel_jobs",
				Filename: fmt.Sprintf("batch_%d.csv", idx),
			})
			if err != nil {
				t.Errorf("worker %d DryRun: %v", idx, err)
				return
			}
			c, err := engine.Commit(ctx, r.Job.ID, r.ValidRecords, func(_ context.Context, _ Job, recs []ledgerRecord) ([]string, error) {
				return []string{recs[0].Code}, nil
			}, CommitOptions{})
			if err != nil {
				t.Errorf("worker %d Commit: %v", idx, err)
				return
			}
			if _, err := store.List(ctx, "parallel_jobs"); err != nil {
				t.Errorf("worker %d List: %v", idx, err)
				return
			}
			if _, err := engine.Rollback(ctx, c.ID, "parallel test cleanup", func(context.Context, Job, []string, string) error {
				return nil
			}); err != nil {
				t.Errorf("worker %d Rollback: %v", idx, err)
			}
		}(i)
	}
	wg2.Wait()

	jobs, err := store.List(ctx, "parallel_jobs")
	if err != nil {
		t.Fatalf("List parallel_jobs: %v", err)
	}
	if len(jobs) != workers {
		t.Fatalf("expected %d parallel jobs, got %d", workers, len(jobs))
	}
	for _, job := range jobs {
		if job.Status != StatusRolledBack {
			t.Fatalf("expected rolled_back status, got %+v", job)
		}
	}
}

type unmarshalableRecord struct {
	Ch chan int
}

func TestEngine_RecordsDigestTOCTOU_DetachedPersist_AndCompareAndSwap(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryJobStore()
	engine, err := NewEngine(store, testValidator)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	dryRes, err := engine.DryRun(ctx, strings.NewReader("code,amount\nSKU-1,100\nSKU-2,200\n"), DryRunOptions{
		Dataset: "payments",
	})
	if err != nil {
		t.Fatalf("DryRun: %v", err)
	}
	if len(dryRes.Job.RecordsDigest) != 64 {
		t.Fatalf("expected 64-char SHA-256 RecordsDigest on DryRun job, got %q", dryRes.Job.RecordsDigest)
	}

	// 1. Tampered payload (same count, modified Amount) MUST be rejected before commitFn runs!
	commitInvoked := false
	tampered := []ledgerRecord{{Code: "SKU-1", Amount: 999999}, {Code: "SKU-2", Amount: 200}}
	if _, err := engine.Commit(ctx, dryRes.Job.ID, tampered, func(context.Context, Job, []ledgerRecord) ([]string, error) {
		commitInvoked = true
		return []string{"SKU-1", "SKU-2"}, nil
	}, CommitOptions{}); !errors.Is(err, ErrRecordsDigestMismatch) {
		t.Fatalf("expected ErrRecordsDigestMismatch on tampered records, got %v", err)
	}
	if commitInvoked {
		t.Fatalf("commitFn must never be called when RecordsDigest mismatches")
	}

	// 2. Wrong record count MUST be rejected before commitFn runs!
	if _, err := engine.Commit(ctx, dryRes.Job.ID, dryRes.ValidRecords[:1], func(context.Context, Job, []ledgerRecord) ([]string, error) {
		commitInvoked = true
		return []string{"SKU-1"}, nil
	}, CommitOptions{}); !errors.Is(err, ErrRecordsDigestMismatch) {
		t.Fatalf("expected ErrRecordsDigestMismatch on count mismatch, got %v", err)
	}
	if commitInvoked {
		t.Fatalf("commitFn must never be called when record count mismatches")
	}

	// 3. Detached context persistence: canceling ctx inside commitFn / rollbackFn MUST still persist StatusCommitted / StatusRolledBack!
	commitCtx, cancelCommit := context.WithCancel(ctx)
	committedJob, err := engine.Commit(commitCtx, dryRes.Job.ID, dryRes.ValidRecords, func(context.Context, Job, []ledgerRecord) ([]string, error) {
		cancelCommit()
		return []string{"SKU-1", "SKU-2"}, nil
	}, CommitOptions{})
	if err != nil {
		t.Fatalf("Commit persistence must survive caller ctx cancel after commitFn succeeds, got %v", err)
	}
	if committedJob.Status != StatusCommitted {
		t.Fatalf("expected StatusCommitted, got %s", committedJob.Status)
	}
	persisted, err := store.Get(ctx, dryRes.Job.ID)
	if err != nil || persisted.Status != StatusCommitted {
		t.Fatalf("expected persisted StatusCommitted in store, got %+v err=%v", persisted, err)
	}

	rollbackCtx, cancelRollback := context.WithCancel(ctx)
	rolledJob, err := engine.Rollback(rollbackCtx, dryRes.Job.ID, "client disconnect after rollback", func(context.Context, Job, []string, string) error {
		cancelRollback()
		return nil
	})
	if err != nil {
		t.Fatalf("Rollback persistence must survive caller ctx cancel after rollbackFn succeeds, got %v", err)
	}
	if rolledJob.Status != StatusRolledBack {
		t.Fatalf("expected StatusRolledBack, got %s", rolledJob.Status)
	}

	// 4. MemoryJobStore.CompareAndSwap direct validation + multi-replica CAS protection
	canceledCtx, cancelNow := context.WithCancel(ctx)
	cancelNow()
	if err := store.CompareAndSwap(canceledCtx, StatusDryRun, Job{ID: "j1", Dataset: "ds"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("CompareAndSwap canceled ctx = %v, want context.Canceled", err)
	}
	if err := store.CompareAndSwap(ctx, StatusDryRun, Job{ID: "  ", Dataset: "ds"}); !errors.Is(err, ErrInvalidJobID) {
		t.Fatalf("CompareAndSwap empty ID = %v, want ErrInvalidJobID", err)
	}
	if err := store.CompareAndSwap(ctx, StatusDryRun, Job{ID: "j1", Dataset: "  "}); !errors.Is(err, ErrInvalidDataset) {
		t.Fatalf("CompareAndSwap empty dataset = %v, want ErrInvalidDataset", err)
	}
	if err := store.CompareAndSwap(ctx, StatusDryRun, Job{ID: "missing-cas", Dataset: "ds"}); !errors.Is(err, ErrJobNotFound) {
		t.Fatalf("CompareAndSwap missing job = %v, want ErrJobNotFound", err)
	}
	if err := store.CompareAndSwap(ctx, StatusDryRun, persisted); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("CompareAndSwap stale expectedStatus = %v, want ErrInvalidTransition", err)
	}

	// Simulate two separate Engine replicas racing on the same job via CompareAndSwap
	engineB, err := NewEngine(store, testValidator)
	if err != nil {
		t.Fatalf("NewEngine B: %v", err)
	}
	raceDry, err := engine.DryRun(ctx, strings.NewReader("code,amount\nR-1,50\n"), DryRunOptions{Dataset: "cas_race"})
	if err != nil {
		t.Fatalf("DryRun cas_race: %v", err)
	}
	_, raceErr := engine.Commit(ctx, raceDry.Job.ID, raceDry.ValidRecords, func(cbCtx context.Context, _ Job, recs []ledgerRecord) ([]string, error) {
		// Before replica A finishes, replica B commits the same job!
		if _, errB := engineB.Commit(cbCtx, raceDry.Job.ID, recs, func(context.Context, Job, []ledgerRecord) ([]string, error) {
			return []string{"R-1-B"}, nil
		}, CommitOptions{}); errB != nil {
			return nil, errB
		}
		return []string{"R-1-A"}, nil
	}, CommitOptions{})
	if !errors.Is(raceErr, ErrInvalidTransition) {
		t.Fatalf("expected atomic CompareAndSwap ErrInvalidTransition for racing replica A, got %v", raceErr)
	}

	// 5. Unmarshalable record type covers computeRecordsDigest error paths in DryRun and Commit
	badEngine, err := NewEngine(store, func(_ int, _ map[string]string) (unmarshalableRecord, []RowException) {
		return unmarshalableRecord{Ch: make(chan int)}, nil
	})
	if err != nil {
		t.Fatalf("NewEngine badEngine: %v", err)
	}
	if _, err := badEngine.DryRun(ctx, strings.NewReader("code,amount\nA,1\n"), DryRunOptions{Dataset: "bad_digest"}); err == nil {
		t.Fatalf("expected DryRun digest marshal error for unmarshalable T")
	}
	if err := store.Save(ctx, Job{
		ID:            "bad-commit-digest",
		Dataset:       "bad_digest",
		Status:        StatusDryRun,
		ValidCount:    1,
		RecordsDigest: strings.Repeat("a", 64),
	}); err != nil {
		t.Fatalf("Save bad-commit-digest: %v", err)
	}
	if _, err := badEngine.Commit(ctx, "bad-commit-digest", []unmarshalableRecord{{Ch: make(chan int)}}, func(context.Context, Job, []unmarshalableRecord) ([]string, error) {
		return nil, nil
	}, CommitOptions{}); err == nil {
		t.Fatalf("expected Commit digest marshal error for unmarshalable T")
	}

	// 6. Negative ValidCount fails closed with ErrNoValidRows; uppercase/padded RecordsDigest normalizes cleanly.
	if err := store.Save(ctx, Job{
		ID:         "neg-valid-count",
		Dataset:    "payments",
		Status:     StatusDryRun,
		ValidCount: -1,
	}); err != nil {
		t.Fatalf("Save neg-valid-count: %v", err)
	}
	if _, err := engine.Commit(ctx, "neg-valid-count", []ledgerRecord{{Code: "A", Amount: 1}}, func(context.Context, Job, []ledgerRecord) ([]string, error) {
		return []string{"A"}, nil
	}, CommitOptions{}); !errors.Is(err, ErrNoValidRows) {
		t.Fatalf("expected ErrNoValidRows for negative ValidCount, got %v", err)
	}

	upperDry, err := engine.DryRun(ctx, strings.NewReader("code,amount\nU-1,42\n"), DryRunOptions{Dataset: "upper_digest"})
	if err != nil {
		t.Fatalf("DryRun upper_digest: %v", err)
	}
	upperJob := upperDry.Job
	upperJob.RecordsDigest = "  " + strings.ToUpper(upperJob.RecordsDigest) + "  "
	if err := store.Save(ctx, upperJob); err != nil {
		t.Fatalf("Save upperJob: %v", err)
	}
	if _, err := engine.Commit(ctx, upperJob.ID, upperDry.ValidRecords, func(context.Context, Job, []ledgerRecord) ([]string, error) {
		return []string{"U-1"}, nil
	}, CommitOptions{}); err != nil {
		t.Fatalf("uppercase/padded RecordsDigest should normalize and commit cleanly, got %v", err)
	}
}
