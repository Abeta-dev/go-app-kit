// SPDX-License-Identifier: MIT

package s3

import (
	"net/url"
	"strings"
	"time"

	"github.com/abeta-dev/go-app-kit/storage"
	"github.com/minio/minio-go/v7"
)

// ScopedConfig configures a dual-bucket (or single-bucket shared) storage.ScopedStore
// backed by S3-compatible buckets with optional tenant key prefixing, default Cache-Control
// headers per scope, presigned URL rewriting, and single-RPC idempotent Delete.
type ScopedConfig struct {
	PublicBucket        string
	PrivateBucket       string
	PublicPrefix        string
	PrivatePrefix       string
	PublicBaseURL       string
	TenantPrefix        string
	MaxObjectBytes      int64
	Clock               func() time.Time
	PublicCacheControl  string
	PrivateCacheControl string
	IdempotentDelete    bool
	PresignURLRewriter  func(*url.URL) string
}

// NewScopedStore constructs a storage.ScopedStore backed by PublicBucket and PrivateBucket.
// Both backing *Store instances share the same underlying S3 client, so storage.ScopedStore.Promote
// executes a zero-RAM server-side S3 CopyObject across both shared-bucket and dual-bucket
// configurations when expectedSHA256 is empty (on github.com/abeta-dev/go-app-kit >= v0.19.0 via
// CrossBucketCopier; same-bucket with identical Cache-Control also shares a single *Store instance
// for Copier fast-path parity; non-empty expectedSHA256 falls back to bounded streaming SHA-256
// verification because S3 user metadata is never trusted as a verified digest).
//
// When TenantPrefix is non-empty, every key in both buckets is namespaced under TenantPrefix,
// and PublicBaseURL (when set) has the normalized, path-escaped TenantPrefix appended so
// ScopedStore.PublicURL matches the real stored S3 object key.
//
// Because *Store implements MaxObjectBytes() int64, storage.ScopedStore.Promote enforces
// ScopedConfig.MaxObjectBytes via Stat/Head without buffering payload bytes in RAM.
func NewScopedStore(client *minio.Client, cfg ScopedConfig) (*storage.ScopedStore, error) {
	if client == nil {
		return nil, ErrNilClient
	}
	return newScopedStoreWithAPI(minioAPI{client: client}, cfg)
}

func buildScopedBaseOptions(cfg ScopedConfig) []Option {
	var baseOpts []Option
	if cfg.MaxObjectBytes != 0 {
		baseOpts = append(baseOpts, WithMaxObjectBytes(cfg.MaxObjectBytes))
	}
	if strings.TrimSpace(cfg.TenantPrefix) != "" {
		baseOpts = append(baseOpts, WithKeyPrefix(cfg.TenantPrefix))
	}
	if cfg.Clock != nil {
		baseOpts = append(baseOpts, WithClock(cfg.Clock))
	}
	if cfg.IdempotentDelete {
		baseOpts = append(baseOpts, WithIdempotentDelete(true))
	}
	if cfg.PresignURLRewriter != nil {
		baseOpts = append(baseOpts, WithPresignURLRewriter(cfg.PresignURLRewriter))
	}
	return baseOpts
}

func buildScopedRouterOptions(cfg ScopedConfig, keyPrefix string) []storage.ScopedOption {
	var scopedOpts []storage.ScopedOption
	if strings.TrimSpace(cfg.PublicPrefix) != "" {
		scopedOpts = append(scopedOpts, storage.WithPublicPrefix(cfg.PublicPrefix))
	}
	if strings.TrimSpace(cfg.PrivatePrefix) != "" {
		scopedOpts = append(scopedOpts, storage.WithPrivatePrefix(cfg.PrivatePrefix))
	}
	if base := strings.TrimSpace(cfg.PublicBaseURL); base != "" {
		if keyPrefix != "" {
			prefix := strings.TrimSuffix(keyPrefix, "/")
			base = strings.TrimRight(base, "/") + "/" + escapePathSegments(prefix)
		}
		scopedOpts = append(scopedOpts, storage.WithPublicBaseURL(base))
	}
	return scopedOpts
}

func newScopedStoreWithAPI(api objectAPI, cfg ScopedConfig) (*storage.ScopedStore, error) {
	pubCC, err := validateCacheControl(cfg.PublicCacheControl)
	if err != nil {
		return nil, err
	}
	privCC, err := validateCacheControl(cfg.PrivateCacheControl)
	if err != nil {
		return nil, err
	}

	baseOpts := buildScopedBaseOptions(cfg)
	pubBucket := strings.TrimSpace(cfg.PublicBucket)
	privBucket := strings.TrimSpace(cfg.PrivateBucket)

	pubOpts := append([]Option(nil), baseOpts...)
	if pubCC != "" {
		pubOpts = append(pubOpts, WithDefaultCacheControl(pubCC))
	}
	pubStore, err := newStoreWithAPI(api, pubBucket, pubOpts...)
	if err != nil {
		return nil, err
	}

	privStore := pubStore
	if privBucket != pubBucket || privCC != pubCC {
		privOpts := append([]Option(nil), baseOpts...)
		if privCC != "" {
			privOpts = append(privOpts, WithDefaultCacheControl(privCC))
		}
		privStore, err = newStoreWithAPI(api, privBucket, privOpts...)
		if err != nil {
			return nil, err
		}
	}

	return storage.NewScopedStore(pubStore, privStore, buildScopedRouterOptions(cfg, pubStore.keyPrefix)...)
}
