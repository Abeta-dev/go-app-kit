package pgstore_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/audit"
	"github.com/abeta-dev/go-app-kit/audit/pgstore"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func rehydrateInserts(t *testing.T, db *mockDB) []audit.Event {
	t.Helper()
	out := make([]audit.Event, 0, len(db.executedArgs))
	for _, args := range db.executedArgs {
		after, err := pgstore.DecodeJSONMap(args[10].([]byte))
		if err != nil {
			t.Fatalf("DecodeJSONMap: %v", err)
		}
		var meta map[string]string
		if err := json.Unmarshal(args[13].([]byte), &meta); err != nil {
			t.Fatalf("metadata: %v", err)
		}
		out = append(out, audit.Event{
			ID:         args[0].(uuid.UUID),
			TenantID:   meta["tenant_id"],
			Actor:      audit.Actor{ID: args[1].(string)},
			Action:     args[6].(string),
			EntityType: args[7].(string),
			EntityID:   args[8].(string),
			AfterState: after,
			Metadata:   meta,
			CreatedAt:  args[14].(time.Time).UTC().Truncate(time.Microsecond),
		})
	}
	return out
}

func TestNewRecorder_KeyedV3ChainRoundTrip(t *testing.T) {
	key := audit.HashKey{ID: "kms-audit-1", Secret: []byte("kms-audit-secret-key-material-32")}
	db := &mockDB{tailErr: pgx.ErrNoRows}
	rec, err := pgstore.NewRecorder(pgstore.Config{DB: db}, audit.WithHashKey(key))
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	defer rec.Close()

	for i := 0; i < 3; i++ {
		ev := audit.Event{
			TenantID:   "abeta",
			Actor:      audit.Actor{ID: "u-1"},
			Action:     "INVOICE_ISSUED",
			EntityType: "Invoice",
			EntityID:   "INV-1",
			AfterState: map[string]any{"seq": i},
			CreatedAt:  time.Date(2026, 12, 28, 9, 0, i, 0, time.UTC),
		}
		if err := rec.Record(context.Background(), ev); err != nil {
			t.Fatalf("Record %d: %v", i, err)
		}
	}

	secretRaw := string(key.Secret)
	secretHex := hex.EncodeToString(key.Secret)
	secretB64 := base64.StdEncoding.EncodeToString(key.Secret)

	events := rehydrateInserts(t, db)
	if len(events) != 3 || len(db.executedArgs) != 3 {
		t.Fatalf("expected 3 inserted rows, got events=%d args=%d", len(events), len(db.executedArgs))
	}
	for i, ev := range events {
		if ev.Metadata[audit.MetadataHashKeyIDKey] != key.ID || ev.Metadata[audit.MetadataHashVersionKey] != "v3" {
			t.Fatalf("row %d: stored metadata lacks v3 key id: %v", i, ev.Metadata)
		}
		for col, arg := range db.executedArgs[i] {
			var serialized string
			switch v := arg.(type) {
			case []byte:
				if bytes.Contains(v, key.Secret) {
					t.Fatalf("row %d col %d: raw secret bytes written to database", i, col)
				}
				serialized = string(v)
			case string:
				serialized = v
			default:
				serialized = fmt.Sprint(v)
			}
			for _, needle := range []string{secretRaw, secretHex, secretB64} {
				if strings.Contains(serialized, needle) {
					t.Fatalf("row %d col %d: secret leaked into database argument", i, col)
				}
			}
		}
	}
	if res := audit.VerifyChainV3(events, "", key); !res.Valid || res.Checked != 3 {
		t.Fatalf("expected a valid v3 chain from the pgstore round trip, got %+v", res)
	}

	events[1].AfterState = map[string]any{"seq": 99}
	if res := audit.VerifyChainV3(events, "", key); !errors.Is(res.Err, audit.ErrHashMismatch) || res.FailedIndex != 1 || res.ExpectedHash != "" {
		t.Fatalf("edited row must fail with empty ExpectedHash: %+v", res)
	}

	if _, err := pgstore.NewRecorder(pgstore.Config{DB: db, HashVersion: audit.HashVersionV3}); !errors.Is(err, audit.ErrMissingHashKey) {
		t.Fatalf("Config.HashVersion v3 without a key: %v", err)
	}
	if _, err := pgstore.NewRecorder(pgstore.Config{DB: db}); !errors.Is(err, audit.ErrHashKeyRequired) {
		t.Fatalf("Config without HashVersion or WithHashKey must fail closed: %v", err)
	}
}
