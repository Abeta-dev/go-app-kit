# `dataport`

Generic, zero-coupling CSV data-migration and staged ingestion engine with dry-run validation, FSM-enforced lifecycle transitions (`dry_run` → `committed` → `rolled_back`), and reversible commit/rollback tracking.

---

## When to Use

- **Two-Phase Bulk CSV Imports**: Parse bounded CSV uploads with UTF-8 BOM stripping, header alias resolution, and 1-based source line numbers (`go-libs/csvimport`), validate every row into typed records, and inspect `RowException` reports before mutating live data.
- **FSM-Protected Migration Lifecycles**: Enforce valid state transitions (`NewLifecycleMachine` atop `go-libs/fsm`) so dry-run jobs cannot be rolled back, committed jobs cannot be re-committed or reverted to dry-run, and rolled-back jobs are terminal.
- **Reversible Batch Commits**: Track `CommittedIDs` on `StatusCommitted` jobs and execute compensating `RollbackFunc` callbacks with operator reasons.
- **Lightweight Leaf Footprint**: Depends only on `go-libs/csvimport`, `go-libs/fsm`, `google/uuid`, and the Go standard library — zero `pgx`, zero `gin`, zero `go-fintech-india`, and zero sibling `go-app-kit` imports.

---

## Usage Example

```go
package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/abeta-dev/go-app-kit/dataport"
	"github.com/abeta-dev/go-libs/csvimport"
)

type AccountRow struct {
	Code  string
	Email string
}

func main() {
	ctx := context.Background()
	store := dataport.NewMemoryJobStore()

	validator := func(line int, values map[string]string) (AccountRow, []dataport.RowException) {
		var errs []dataport.RowException
		code := strings.TrimSpace(values["account_code"])
		email := strings.TrimSpace(values["email"])
		if code == "" {
			errs = append(errs, dataport.RowException{Line: line, Field: "account_code", Message: "required"})
		}
		if !strings.Contains(email, "@") {
			errs = append(errs, dataport.RowException{Line: line, Field: "email", Message: "invalid email"})
		}
		if len(errs) > 0 {
			return AccountRow{}, errs
		}
		return AccountRow{Code: code, Email: email}, nil
	}

	engine, err := dataport.NewEngine(store, validator)
	if err != nil {
		panic(err)
	}

	// 1. Dry-Run: parse and validate without mutating live tables
	csvBody := "Account Code,Email\nACC-001,ops@example.com\nACC-002,billing@example.com\n"
	dryRun, err := engine.DryRun(ctx, strings.NewReader(csvBody), dataport.DryRunOptions{
		Dataset:  "accounts",
		Filename: "accounts.csv",
		Columns: []csvimport.ColumnSpec{
			{Key: "account_code", Aliases: []string{"code"}, Required: true},
			{Key: "email", Required: true},
		},
		CSVOptions: csvimport.DefaultOptions(),
	})
	if err != nil {
		panic(err)
	}

	// 2. Commit validated records (dry_run -> committed)
	committed, err := engine.Commit(ctx, dryRun.Job.ID, dryRun.ValidRecords,
		func(ctx context.Context, job dataport.Job, records []AccountRow) ([]string, error) {
			ids := make([]string, 0, len(records))
			for _, rec := range records {
				ids = append(ids, rec.Code)
			}
			return ids, nil
		},
		dataport.CommitOptions{SkipInvalid: false},
	)
	if err != nil {
		panic(err)
	}

	// 3. Rollback if an operator detects an upstream feed anomaly (committed -> rolled_back)
	rolledBack, err := engine.Rollback(ctx, committed.ID, "duplicate upstream extract",
		func(ctx context.Context, job dataport.Job, committedIDs []string, reason string) error {
			fmt.Printf("Reverting %d records (%s)\n", len(committedIDs), reason)
			return nil
		},
	)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Final job status: %s\n", rolledBack.Status)
}
```
