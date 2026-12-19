package s3

import (
	"strings"
	"time"

	"github.com/abeta-dev/go-app-kit/storage"
	"github.com/minio/minio-go/v7"
)

// ScopedConfig configures a dual-bucket (or single-bucket shared) storage.ScopedStore
// backed by S3-compatible buckets with optional tenant key prefixing.
type ScopedConfig struct {
	PublicBucket   string
	PrivateBucket  string
	PublicPrefix   string
	PrivatePrefix  string
	PublicBaseURL  string
	TenantPrefix   string
	MaxObjectBytes int64
	Clock          func() time.Time
}

// NewScopedStore constructs a storage.ScopedStore backed by publicBucket and privateBucket.
// When PublicBucket equals PrivateBucket, both scopes share a single *Store instance so
// ScopedStore.Promote executes a zero-RAM server-side S3 CopyObject.
// When TenantPrefix is non-empty, every key in both buckets is namespaced under TenantPrefix.
func NewScopedStore(client *minio.Client, cfg ScopedConfig) (*storage.ScopedStore, error) {
	if client == nil {
		return nil, ErrNilClient
	}
	return newScopedStoreWithAPI(minioAPI{client: client}, cfg)
}

func newScopedStoreWithAPI(api objectAPI, cfg ScopedConfig) (*storage.ScopedStore, error) {
	var storeOpts []Option
	if cfg.MaxObjectBytes != 0 {
		storeOpts = append(storeOpts, WithMaxObjectBytes(cfg.MaxObjectBytes))
	}
	if strings.TrimSpace(cfg.TenantPrefix) != "" {
		storeOpts = append(storeOpts, WithKeyPrefix(cfg.TenantPrefix))
	}
	if cfg.Clock != nil {
		storeOpts = append(storeOpts, WithClock(cfg.Clock))
	}

	pubBucket := strings.TrimSpace(cfg.PublicBucket)
	privBucket := strings.TrimSpace(cfg.PrivateBucket)

	pubStore, err := newStoreWithAPI(api, pubBucket, storeOpts...)
	if err != nil {
		return nil, err
	}
	privStore := pubStore
	if privBucket != pubBucket {
		privStore, err = newStoreWithAPI(api, privBucket, storeOpts...)
		if err != nil {
			return nil, err
		}
	}

	var scopedOpts []storage.ScopedOption
	if strings.TrimSpace(cfg.PublicPrefix) != "" {
		scopedOpts = append(scopedOpts, storage.WithPublicPrefix(cfg.PublicPrefix))
	}
	if strings.TrimSpace(cfg.PrivatePrefix) != "" {
		scopedOpts = append(scopedOpts, storage.WithPrivatePrefix(cfg.PrivatePrefix))
	}
	if strings.TrimSpace(cfg.PublicBaseURL) != "" {
		scopedOpts = append(scopedOpts, storage.WithPublicBaseURL(cfg.PublicBaseURL))
	}

	return storage.NewScopedStore(pubStore, privStore, scopedOpts...)
}
