// SPDX-License-Identifier: MIT

package dataport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/abeta-dev/go-libs/csvimport"
	"github.com/abeta-dev/go-libs/fsm"
	"github.com/google/uuid"
)

// Status represents the lifecycle state of a staged data-import job.
type Status string

// Supported lifecycle states for data-import jobs.
const (
	StatusDryRun     Status = "dry_run"
	StatusCommitted  Status = "committed"
	StatusRolledBack Status = "rolled_back"
)

// FSM transition action names enforced by NewLifecycleMachine.
const (
	ActionCommit   = "commit"
	ActionRollback = "rollback"
)

var (
	// ErrJobNotFound is returned when a job ID does not exist in JobStore.
	ErrJobNotFound = errors.New("dataport: job not found")
	// ErrInvalidTransition is returned when a requested job lifecycle transition is forbidden.
	ErrInvalidTransition = errors.New("dataport: invalid lifecycle transition")
	// ErrNoValidRows is returned when Commit is invoked with no valid records to persist.
	ErrNoValidRows = errors.New("dataport: no valid rows to commit")
	// ErrHasRowExceptions is returned when Commit is blocked because validation errors exist and SkipInvalid is false.
	ErrHasRowExceptions = errors.New("dataport: job has validation exceptions")
	// ErrInvalidDataset is returned when a dataset identifier is empty or whitespace-only.
	ErrInvalidDataset = errors.New("dataport: invalid dataset name")
	// ErrInvalidJobID is returned when a job identifier is empty or whitespace-only.
	ErrInvalidJobID = errors.New("dataport: invalid job id")
	// ErrNilStore is returned when NewEngine receives a nil JobStore.
	ErrNilStore = errors.New("dataport: nil job store")
	// ErrNilValidator is returned when NewEngine receives a nil RowValidator.
	ErrNilValidator = errors.New("dataport: nil row validator")
	// ErrNilCommitter is returned when Commit receives a nil CommitFunc.
	ErrNilCommitter = errors.New("dataport: nil commit function")
	// ErrNilRollbacker is returned when Rollback receives a nil RollbackFunc.
	ErrNilRollbacker = errors.New("dataport: nil rollback function")
)

// NewLifecycleMachine constructs the finite state machine governing job
// lifecycle transitions:
//
//   - dry_run -> committed (via ActionCommit)
//   - committed -> rolled_back (via ActionRollback)
//
// All other transitions (including dry_run -> rolled_back, committed -> dry_run,
// and any transition out of rolled_back) are rejected.
func NewLifecycleMachine() *fsm.Machine {
	return fsm.NewMachine([]fsm.Transition{
		{
			From:   string(StatusDryRun),
			To:     string(StatusCommitted),
			Action: ActionCommit,
		},
		{
			From:   string(StatusCommitted),
			To:     string(StatusRolledBack),
			Action: ActionRollback,
		},
	})
}

// RowException captures a structured validation error on a specific 1-based
// CSV source line and column field.
type RowException struct {
	Line    int    `json:"line"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}

// Job records the metadata, validation summary, exceptions, committed record
// identifiers, and lifecycle timestamps of a CSV migration job.
type Job struct {
	ID             string         `json:"id"`
	Dataset        string         `json:"dataset"`
	Filename       string         `json:"filename,omitempty"`
	Status         Status         `json:"status"`
	TotalRows      int            `json:"total_rows"`
	ValidCount     int            `json:"valid_count"`
	ErrorCount     int            `json:"error_count"`
	Exceptions     []RowException `json:"exceptions,omitempty"`
	CommittedIDs   []string       `json:"committed_ids,omitempty"`
	RollbackReason string         `json:"rollback_reason,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
	CommittedAt    *time.Time     `json:"committed_at,omitempty"`
	RolledBackAt   *time.Time     `json:"rolled_back_at,omitempty"`
}

// DryRunOptions configures dataset metadata, column mappings, and CSV parsing
// limits for an Engine.DryRun execution.
type DryRunOptions struct {
	Dataset    string
	Filename   string
	Columns    []csvimport.ColumnSpec
	CSVOptions csvimport.Options
}

// DryRunResult pairs the persisted StatusDryRun Job summary with the parsed
// valid typed records and any per-row validation exceptions.
type DryRunResult[T any] struct {
	Job          Job            `json:"job"`
	ValidRecords []T            `json:"valid_records,omitempty"`
	Exceptions   []RowException `json:"exceptions,omitempty"`
}

// CommitOptions controls partial-failure handling when committing a staged job.
type CommitOptions struct {
	// SkipInvalid permits committing ValidRecords even when the dry-run job
	// recorded one or more invalid rows (ErrorCount > 0).
	SkipInvalid bool
}

// RowValidator transforms and validates a single parsed CSV row (1-based line
// number and canonical column values) into a typed record T or one or more
// RowException entries.
type RowValidator[T any] func(line int, values map[string]string) (T, []RowException)

// CommitFunc persists validated records for job and returns the identifiers of
// the created or updated live records so they can later be rolled back.
type CommitFunc[T any] func(ctx context.Context, job Job, records []T) (committedIDs []string, err error)

// RollbackFunc reverses live changes previously created during Commit using
// the job's recorded committedIDs and an operator-supplied rollback reason.
type RollbackFunc func(ctx context.Context, job Job, committedIDs []string, reason string) error

// JobStore defines the persistence port for storing and querying migration Jobs.
type JobStore interface {
	Save(ctx context.Context, job Job) error
	Get(ctx context.Context, id string) (Job, error)
	List(ctx context.Context, dataset string) ([]Job, error)
}

// MemoryJobStore is a concurrency-safe in-memory JobStore implementation that
// defensively clones stored and returned Jobs to prevent caller-mutation races.
type MemoryJobStore struct {
	mu   sync.RWMutex
	jobs map[string]Job
}

// NewMemoryJobStore constructs an initialized, empty MemoryJobStore.
func NewMemoryJobStore() *MemoryJobStore {
	return &MemoryJobStore{
		jobs: make(map[string]Job),
	}
}

// Save upserts a deep copy of job into the in-memory store.
func (s *MemoryJobStore) Save(ctx context.Context, job Job) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	id := strings.TrimSpace(job.ID)
	if id == "" {
		return ErrInvalidJobID
	}
	dataset := strings.TrimSpace(job.Dataset)
	if dataset == "" {
		return ErrInvalidDataset
	}

	stored := cloneJob(job)
	stored.ID = id
	stored.Dataset = dataset

	s.mu.Lock()
	s.jobs[id] = stored
	s.mu.Unlock()
	return nil
}

// Get returns a deep copy of the Job with the given id, or ErrJobNotFound if absent.
func (s *MemoryJobStore) Get(ctx context.Context, id string) (Job, error) {
	if err := ctx.Err(); err != nil {
		return Job{}, err
	}
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return Job{}, ErrInvalidJobID
	}

	s.mu.RLock()
	job, ok := s.jobs[trimmed]
	s.mu.RUnlock()
	if !ok {
		return Job{}, fmt.Errorf("%w: %s", ErrJobNotFound, trimmed)
	}
	return cloneJob(job), nil
}

// List returns deep copies of jobs matching dataset (or all jobs when dataset is
// empty), ordered deterministically newest-first by CreatedAt with ID tie-breaking.
func (s *MemoryJobStore) List(ctx context.Context, dataset string) ([]Job, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	filter := strings.TrimSpace(dataset)

	s.mu.RLock()
	out := make([]Job, 0, len(s.jobs))
	for _, job := range s.jobs {
		if filter != "" && job.Dataset != filter {
			continue
		}
		out = append(out, cloneJob(job))
	}
	s.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// EngineOption configures optional behavior on an Engine constructed via NewEngine.
type EngineOption[T any] func(*Engine[T])

// WithClock overrides the clock used for job lifecycle timestamps (always converted to UTC).
func WithClock[T any](now func() time.Time) EngineOption[T] {
	return func(e *Engine[T]) {
		if now != nil {
			e.now = now
		}
	}
}

// WithIDGenerator overrides the unique job identifier generator (defaults to UUIDv4).
func WithIDGenerator[T any](gen func() string) EngineOption[T] {
	return func(e *Engine[T]) {
		if gen != nil {
			e.idGen = gen
		}
	}
}

type jobLock struct {
	mu   sync.Mutex
	refs int
}

// Engine coordinates staged CSV ingestion across DryRun, Commit, and Rollback
// using go-libs/csvimport for bounded parsing and go-libs/fsm for lifecycle
// transition enforcement.
type Engine[T any] struct {
	store     JobStore
	validator RowValidator[T]
	machine   *fsm.Machine
	now       func() time.Time
	idGen     func() string

	locksMu  sync.Mutex
	jobLocks map[string]*jobLock
}

// NewEngine constructs a generic migration Engine backed by store and validator.
func NewEngine[T any](store JobStore, validator RowValidator[T], opts ...EngineOption[T]) (*Engine[T], error) {
	if store == nil {
		return nil, ErrNilStore
	}
	if validator == nil {
		return nil, ErrNilValidator
	}

	e := &Engine[T]{
		store:     store,
		validator: validator,
		machine:   NewLifecycleMachine(),
		now:       func() time.Time { return time.Now().UTC() },
		idGen:     uuid.NewString,
		jobLocks:  make(map[string]*jobLock),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}
	return e, nil
}

// DryRun parses the bounded CSV stream r via csvimport.Parse, validates every
// data row through the configured RowValidator, persists a StatusDryRun job in
// JobStore, and returns the validated records and per-row exceptions without
// writing any live domain records.
func (e *Engine[T]) DryRun(ctx context.Context, r io.Reader, opts DryRunOptions) (*DryRunResult[T], error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dataset := strings.TrimSpace(opts.Dataset)
	if dataset == "" {
		return nil, ErrInvalidDataset
	}

	parsed, err := csvimport.Parse(r, opts.Columns, opts.CSVOptions)
	if err != nil {
		return nil, fmt.Errorf("dataport: parse csv: %w", err)
	}

	validRecords := make([]T, 0, len(parsed.Rows))
	var exceptions []RowException
	errorRows := 0

	for _, row := range parsed.Rows {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		record, rowErrs := e.validator(row.Line, row.Values)
		if len(rowErrs) > 0 {
			errorRows++
			for _, ex := range rowErrs {
				if ex.Line == 0 {
					ex.Line = row.Line
				}
				exceptions = append(exceptions, ex)
			}
			continue
		}
		validRecords = append(validRecords, record)
	}

	jobID := strings.TrimSpace(e.idGen())
	if jobID == "" {
		return nil, ErrInvalidJobID
	}

	job := Job{
		ID:         jobID,
		Dataset:    dataset,
		Filename:   strings.TrimSpace(opts.Filename),
		Status:     StatusDryRun,
		TotalRows:  len(parsed.Rows),
		ValidCount: len(validRecords),
		ErrorCount: errorRows,
		Exceptions: exceptions,
		CreatedAt:  e.now().UTC(),
	}

	if err := e.store.Save(ctx, job); err != nil {
		return nil, fmt.Errorf("dataport: save dry-run job: %w", err)
	}

	return &DryRunResult[T]{
		Job:          cloneJob(job),
		ValidRecords: validRecords,
		Exceptions:   cloneExceptions(exceptions),
	}, nil
}

// Commit validates the FSM transition dry_run -> committed, enforces row
// exception and non-empty record guards, invokes commitFn, records the returned
// CommittedIDs and CommittedAt timestamp, and saves the StatusCommitted job.
// Concurrent transitions on the same jobID within the same Engine are serialized
// to prevent double-commit races.
func (e *Engine[T]) Commit(ctx context.Context, jobID string, records []T, commitFn CommitFunc[T], opts CommitOptions) (Job, error) {
	if err := ctx.Err(); err != nil {
		return Job{}, err
	}
	trimmedID := strings.TrimSpace(jobID)
	if trimmedID == "" {
		return Job{}, ErrInvalidJobID
	}
	if commitFn == nil {
		return Job{}, ErrNilCommitter
	}

	unlock := e.lockJob(trimmedID)
	defer unlock()

	if err := ctx.Err(); err != nil {
		return Job{}, err
	}

	job, err := e.store.Get(ctx, trimmedID)
	if err != nil {
		return Job{}, fmt.Errorf("dataport: load job: %w", err)
	}
	if err := e.machine.ValidateTransition(string(job.Status), string(StatusCommitted), ActionCommit); err != nil {
		return Job{}, fmt.Errorf("%w: %w", ErrInvalidTransition, err)
	}
	if !opts.SkipInvalid && job.ErrorCount > 0 {
		return Job{}, fmt.Errorf("%w: %d invalid row(s)", ErrHasRowExceptions, job.ErrorCount)
	}
	if job.ValidCount == 0 || len(records) == 0 {
		return Job{}, ErrNoValidRows
	}

	committedIDs, err := commitFn(ctx, cloneJob(job), records)
	if err != nil {
		return Job{}, fmt.Errorf("dataport: commit records: %w", err)
	}

	committedAt := e.now().UTC()
	job.Status = StatusCommitted
	job.CommittedIDs = cloneStrings(committedIDs)
	job.CommittedAt = &committedAt

	if err := e.store.Save(ctx, job); err != nil {
		return cloneJob(job), fmt.Errorf("dataport: save committed job: %w", err)
	}
	return cloneJob(job), nil
}

// Rollback validates the FSM transition committed -> rolled_back, invokes
// rollbackFn with the job's recorded CommittedIDs and trimmed reason, records
// RollbackReason and RolledBackAt, and saves the StatusRolledBack job.
// Concurrent transitions on the same jobID within the same Engine are serialized.
func (e *Engine[T]) Rollback(ctx context.Context, jobID, reason string, rollbackFn RollbackFunc) (Job, error) {
	if err := ctx.Err(); err != nil {
		return Job{}, err
	}
	trimmedID := strings.TrimSpace(jobID)
	if trimmedID == "" {
		return Job{}, ErrInvalidJobID
	}
	if rollbackFn == nil {
		return Job{}, ErrNilRollbacker
	}

	unlock := e.lockJob(trimmedID)
	defer unlock()

	if err := ctx.Err(); err != nil {
		return Job{}, err
	}

	job, err := e.store.Get(ctx, trimmedID)
	if err != nil {
		return Job{}, fmt.Errorf("dataport: load job: %w", err)
	}
	if err := e.machine.ValidateTransition(string(job.Status), string(StatusRolledBack), ActionRollback); err != nil {
		return Job{}, fmt.Errorf("%w: %w", ErrInvalidTransition, err)
	}

	trimmedReason := strings.TrimSpace(reason)
	if err := rollbackFn(ctx, cloneJob(job), cloneStrings(job.CommittedIDs), trimmedReason); err != nil {
		return Job{}, fmt.Errorf("dataport: rollback records: %w", err)
	}

	rolledBackAt := e.now().UTC()
	job.Status = StatusRolledBack
	job.RollbackReason = trimmedReason
	job.RolledBackAt = &rolledBackAt

	if err := e.store.Save(ctx, job); err != nil {
		return cloneJob(job), fmt.Errorf("dataport: save rolled-back job: %w", err)
	}
	return cloneJob(job), nil
}

func (e *Engine[T]) lockJob(jobID string) func() {
	e.locksMu.Lock()
	lk, ok := e.jobLocks[jobID]
	if !ok {
		lk = &jobLock{}
		e.jobLocks[jobID] = lk
	}
	lk.refs++
	e.locksMu.Unlock()

	lk.mu.Lock()
	return func() {
		lk.mu.Unlock()
		e.locksMu.Lock()
		lk.refs--
		if lk.refs == 0 {
			delete(e.jobLocks, jobID)
		}
		e.locksMu.Unlock()
	}
}

func cloneJob(job Job) Job {
	cp := job
	cp.Exceptions = cloneExceptions(job.Exceptions)
	cp.CommittedIDs = cloneStrings(job.CommittedIDs)
	cp.CreatedAt = job.CreatedAt.UTC()
	cp.CommittedAt = cloneTimePtr(job.CommittedAt)
	cp.RolledBackAt = cloneTimePtr(job.RolledBackAt)
	return cp
}

func cloneExceptions(in []RowException) []RowException {
	if len(in) == 0 {
		return nil
	}
	out := make([]RowException, len(in))
	copy(out, in)
	return out
}

func cloneStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	cp := t.UTC()
	return &cp
}
