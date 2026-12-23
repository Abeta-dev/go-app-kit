//go:build integration

// SPDX-License-Identifier: MIT

package pgstore_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/notifications"
	notifpg "github.com/abeta-dev/go-app-kit/notifications/pgstore"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
)

func readPushDDL(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "ddl", name))
	require.NoError(t, err)
	return string(b)
}

var (
	sharedPushPool   *pgxpool.Pool
	sharedPushDSN    string
	pushPoolInitOnce sync.Once
	pushPoolInitErr  error
)

func initPushDockerHost() {
	if os.Getenv("DOCKER_HOST") == "" {
		home, err := os.UserHomeDir()
		if err == nil {
			macDockerSock := filepath.Join(home, ".docker/run/docker.sock")
			if _, err := os.Stat(macDockerSock); err == nil {
				_ = os.Setenv("DOCKER_HOST", "unix://"+macDockerSock)
			}
		}
	}
	if os.Getenv("TESTCONTAINERS_RYUK_DISABLED") == "" {
		_ = os.Setenv("TESTCONTAINERS_RYUK_DISABLED", "true")
	}
}

func getPushTestPGXPool(t *testing.T) (*pgxpool.Pool, string) {
	t.Helper()

	pushPoolInitOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()

		var dsn string
		if envDSN := os.Getenv("POSTGRES_TEST_URL"); envDSN != "" {
			dsn = envDSN
		} else {
			initPushDockerHost()

			pgContainer, err := tcpostgres.Run(ctx,
				"postgres:14-alpine",
				tcpostgres.WithDatabase("notifications_test"),
				tcpostgres.WithUsername("postgres"),
				tcpostgres.WithPassword("postgres"),
				testcontainers.WithWaitStrategy(
					wait.ForLog("database system is ready to accept connections").
						WithOccurrence(2).
						WithStartupTimeout(60*time.Second),
				),
			)
			if err != nil {
				pushPoolInitErr = fmt.Errorf("failed to start postgres container: %w", err)
				return
			}

			connStr, err := pgContainer.ConnectionString(ctx, "sslmode=disable")
			if err != nil {
				pushPoolInitErr = fmt.Errorf("failed to get container connection string: %w", err)
				return
			}
			dsn = connStr
		}

		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			pushPoolInitErr = fmt.Errorf("failed to create pgxpool: %w", err)
			return
		}
		if err := pool.Ping(ctx); err != nil {
			pool.Close()
			pushPoolInitErr = fmt.Errorf("failed to ping postgres: %w", err)
			return
		}

		ddl := readPushDDL(t, "001_push_devices.sql")
		// Apply twice to prove idempotency.
		for range 2 {
			if _, err := pool.Exec(ctx, ddl); err != nil {
				pool.Close()
				pushPoolInitErr = fmt.Errorf("failed to apply 001_push_devices.sql: %w", err)
				return
			}
		}

		sharedPushPool = pool
		sharedPushDSN = dsn
	})

	if pushPoolInitErr != nil {
		t.Fatalf("failed to initialize test postgres instance: %v", pushPoolInitErr)
	}
	return sharedPushPool, sharedPushDSN
}

func makeIntegrationWebPushSub(t *testing.T, endpoint string) notifications.WebPushSubscription {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	auth := make([]byte, 16)
	_, err = io.ReadFull(rand.Reader, auth)
	require.NoError(t, err)
	return notifications.WebPushSubscription{
		Endpoint: endpoint,
		Keys: notifications.WebPushKeys{
			P256DH: base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
			Auth:   base64.RawURLEncoding.EncodeToString(auth),
		},
	}
}

func TestPushStore_Postgres_RebindConsentJSONBAndSimpleProtocol(t *testing.T) {
	pool, dsn := getPushTestPGXPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Exercise both default Extended Protocol and PgBouncer-compatible QueryExecModeSimpleProtocol.
	simpleCfg, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	simpleCfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	simplePool, err := pgxpool.NewWithConfig(ctx, simpleCfg)
	require.NoError(t, err)
	defer simplePool.Close()

	modes := []struct {
		name string
		pool *pgxpool.Pool
	}{
		{name: "extended_protocol", pool: pool},
		{name: "simple_protocol_pgbouncer", pool: simplePool},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			_, err := mode.pool.Exec(ctx, "TRUNCATE TABLE push_devices;")
			require.NoError(t, err)

			store, err := notifpg.NewStore(mode.pool)
			require.NoError(t, err)

			sub := makeIntegrationWebPushSub(t, "https://fcm.googleapis.com/fcm/send/integ-1")
			exp := int64(1920000000)
			sub.ExpirationTime = &exp

			// 1. Insert WebPush device (JSONB non-NULL) with ConsentVersion
			saved, err := store.UpsertDevice(ctx, notifications.PushDevice{
				TenantID:       "tenant-1",
				UserID:         "user-a",
				DeviceID:       "shared-dev",
				Transport:      notifications.PushTransportWebVAPID,
				Platform:       notifications.PushPlatformWebDesktop,
				WebPush:        &sub,
				Locale:         "en-US",
				Timezone:       "Asia/Kolkata",
				AppVersion:     "1.0.0",
				ConsentVersion: "2026-01-v1",
			})
			require.NoError(t, err)
			assert.Equal(t, "2026-01-v1", saved.ConsentVersion)
			require.NotNil(t, saved.WebPush)
			require.NotNil(t, saved.WebPush.ExpirationTime)
			assert.Equal(t, exp, *saved.WebPush.ExpirationTime)

			// 2. Atomic rebind to user-b (FCM, web_push = NULL, consent_version cleared)
			rebound, err := store.UpsertDevice(ctx, notifications.PushDevice{
				TenantID:       "tenant-1",
				UserID:         "user-b",
				DeviceID:       "shared-dev",
				Transport:      notifications.PushTransportFCMAndroid,
				Platform:       notifications.PushPlatformAndroid,
				Token:          "fcm-token-b",
				ConsentVersion: "",
			})
			require.NoError(t, err)
			assert.Equal(t, saved.ID, rebound.ID)
			assert.Equal(t, saved.CreatedAt, rebound.CreatedAt)
			assert.Equal(t, "user-b", rebound.UserID)
			assert.Empty(t, rebound.ConsentVersion)
			assert.Nil(t, rebound.WebPush)

			// 3. Verify ordering, wrong-user revoke no-op, and idempotent revocation
			_, err = store.UpsertDevice(ctx, notifications.PushDevice{
				TenantID: "tenant-1", UserID: "user-b", DeviceID: "dev-a",
				Transport: notifications.PushTransportAPNSIOS, Token: "apns-a",
			})
			require.NoError(t, err)

			listA, err := store.ListActiveDevices(ctx, "tenant-1", "user-a")
			require.NoError(t, err)
			assert.Empty(t, listA)

			listB, err := store.ListActiveDevices(ctx, "tenant-1", "user-b")
			require.NoError(t, err)
			require.Len(t, listB, 2)
			assert.Equal(t, []string{"dev-a", "shared-dev"}, []string{listB[0].DeviceID, listB[1].DeviceID})

			require.NoError(t, store.RevokeDevice(ctx, "tenant-1", "user-other", "dev-a"))
			listB, err = store.ListActiveDevices(ctx, "tenant-1", "user-b")
			require.NoError(t, err)
			assert.Len(t, listB, 2)

			require.NoError(t, store.RevokeDevice(ctx, "tenant-1", "user-b", "dev-a"))
			var firstRevokedAt time.Time
			require.NoError(t, mode.pool.QueryRow(ctx,
				"SELECT revoked_at FROM push_devices WHERE tenant_id = $1 AND device_id = $2",
				"tenant-1", "dev-a",
			).Scan(&firstRevokedAt))

			time.Sleep(5 * time.Millisecond)
			require.NoError(t, store.RevokeDevice(ctx, "tenant-1", "user-b", "dev-a"))
			var secondRevokedAt time.Time
			require.NoError(t, mode.pool.QueryRow(ctx,
				"SELECT revoked_at FROM push_devices WHERE tenant_id = $1 AND device_id = $2",
				"tenant-1", "dev-a",
			).Scan(&secondRevokedAt))
			assert.Equal(t, firstRevokedAt, secondRevokedAt)

			// 4. Verify legacy 'null'::jsonb row survives ListActiveDevices cleanly with WebPush == nil
			_, err = mode.pool.Exec(ctx,
				"UPDATE push_devices SET web_push = 'null'::jsonb WHERE tenant_id = $1 AND device_id = $2",
				"tenant-1", "shared-dev",
			)
			require.NoError(t, err)
			listB, err = store.ListActiveDevices(ctx, "tenant-1", "user-b")
			require.NoError(t, err)
			require.Len(t, listB, 1)
			assert.Nil(t, listB[0].WebPush)
		})
	}
}
