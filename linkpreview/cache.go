package linkpreview

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultCacheMaxEntries is the default maximum number of cached URL entries.
	DefaultCacheMaxEntries = 1024
	// DefaultPositiveTTL is the default cache TTL for successful preview fetches.
	DefaultPositiveTTL = 24 * time.Hour
	// DefaultNegativeTTL is the default cache TTL for failed preview fetches.
	DefaultNegativeTTL = 15 * time.Minute

	maxCacheKeyBytes = 4096
)

var errInflightAborted = errors.New("linkpreview: in-flight fetch aborted")

// CacheOption configures a CachedFetcher.
type CacheOption func(*CachedFetcher)

// WithCacheMaxEntries sets the bounded LRU capacity of a CachedFetcher.
// Non-positive values are ignored.
func WithCacheMaxEntries(n int) CacheOption {
	return func(c *CachedFetcher) {
		if n > 0 {
			c.maxEntries = n
		}
	}
}

// WithPositiveTTL sets the TTL for caching successful Preview results.
// A zero duration disables positive caching; negative durations are ignored.
func WithPositiveTTL(d time.Duration) CacheOption {
	return func(c *CachedFetcher) {
		if d >= 0 {
			c.positiveTTL = d
		}
	}
}

// WithNegativeTTL sets the TTL for caching failed fetch results (excluding
// caller context cancellations and deadlines). A zero duration disables
// negative caching; negative durations are ignored.
func WithNegativeTTL(d time.Duration) CacheOption {
	return func(c *CachedFetcher) {
		if d >= 0 {
			c.negativeTTL = d
		}
	}
}

// WithCacheClock injects a deterministic clock for TTL expiration checks.
// Passing nil is ignored.
func WithCacheClock(nowFn func() time.Time) CacheOption {
	return func(c *CachedFetcher) {
		if nowFn != nil {
			c.now = nowFn
		}
	}
}

type cacheEntry struct {
	key       string
	preview   Preview
	err       error
	expiresAt time.Time
}

type inflightCall struct {
	done           chan struct{}
	preview        Preview
	err            error
	leaderCanceled bool
	waiters        int
}

// CachedFetcher wraps any Fetcher with a bounded LRU cache (supporting separate
// positive and negative TTLs) and singleflight request coalescing so concurrent
// calls for the same URL issue at most one outbound fetch.
type CachedFetcher struct {
	base        Fetcher
	maxEntries  int
	positiveTTL time.Duration
	negativeTTL time.Duration
	now         func() time.Time

	mu       sync.Mutex
	entries  map[string]*list.Element
	lru      *list.List
	inflight map[string]*inflightCall
}

// NewCachedFetcher wraps base with bounded LRU positive/negative TTL caching
// and singleflight coalescing.
func NewCachedFetcher(base Fetcher, opts ...CacheOption) *CachedFetcher {
	c := &CachedFetcher{
		base:        base,
		maxEntries:  DefaultCacheMaxEntries,
		positiveTTL: DefaultPositiveTTL,
		negativeTTL: DefaultNegativeTTL,
		now:         time.Now,
		entries:     make(map[string]*list.Element),
		lru:         list.New(),
		inflight:    make(map[string]*inflightCall),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c
}

func normalizeCacheKey(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if len(trimmed) > maxCacheKeyBytes {
		return trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return trimmed
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return trimmed
	}
	u.Scheme = scheme
	u.Fragment = ""
	u.RawFragment = ""
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if ip, ipErr := netip.ParseAddr(host); ipErr == nil {
		host = ip.Unmap().String()
	}
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	u.Host = formatCanonicalHostPort(host, port)
	return u.String()
}

// Fetch returns a cached Preview/error when unexpired, coalesces concurrent
// misses for the same URL via singleflight (respecting each waiter's context),
// and caches completed results using the configured positive or negative TTL.
func (c *CachedFetcher) Fetch(ctx context.Context, rawURL string) (Preview, error) {
	if err := ctx.Err(); err != nil {
		return Preview{}, err
	}
	if c.base == nil {
		return Preview{}, fmt.Errorf("%w: base fetcher must not be nil", ErrInvalidConfig)
	}

	key := normalizeCacheKey(rawURL)
	if len(key) > maxCacheKeyBytes {
		return c.base.Fetch(ctx, rawURL)
	}

	for {
		c.mu.Lock()
		if entry, hit := c.lookupLocked(key); hit {
			preview, err := entry.preview, entry.err
			c.mu.Unlock()
			return preview, err
		}
		if call, ok := c.inflight[key]; ok {
			call.waiters++
			c.mu.Unlock()
			select {
			case <-call.done:
				if call.leaderCanceled && ctx.Err() == nil {
					continue
				}
				return call.preview, call.err
			case <-ctx.Done():
				return Preview{}, ctx.Err()
			}
		}
		call := &inflightCall{
			done: make(chan struct{}),
			err:  errInflightAborted,
		}
		c.inflight[key] = call
		c.mu.Unlock()

		return c.runInflight(ctx, key, rawURL, call)
	}
}

func (c *CachedFetcher) lookupLocked(key string) (*cacheEntry, bool) {
	elem, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	entry := elem.Value.(*cacheEntry)
	if c.now().Before(entry.expiresAt) {
		c.lru.MoveToFront(elem)
		return entry, true
	}
	c.lru.Remove(elem)
	delete(c.entries, key)
	return nil, false
}

func (c *CachedFetcher) runInflight(ctx context.Context, key, rawURL string, call *inflightCall) (Preview, error) {
	completed := false
	defer func() {
		c.mu.Lock()
		delete(c.inflight, key)
		if completed {
			c.storeLocked(key, call.preview, call.err, !call.leaderCanceled)
		}
		c.mu.Unlock()
		close(call.done)
	}()

	preview, err := c.base.Fetch(ctx, rawURL)
	call.preview = preview
	call.err = err
	call.leaderCanceled = err != nil && ctx.Err() != nil
	completed = true
	return preview, err
}

func (c *CachedFetcher) storeLocked(key string, preview Preview, err error, allowNegative bool) {
	var ttl time.Duration
	if err == nil {
		ttl = c.positiveTTL
	} else {
		if !allowNegative {
			return
		}
		ttl = c.negativeTTL
	}
	if ttl <= 0 {
		return
	}

	expiresAt := c.now().Add(ttl)
	if existing, ok := c.entries[key]; ok {
		entry := existing.Value.(*cacheEntry)
		entry.preview = preview
		entry.err = err
		entry.expiresAt = expiresAt
		c.lru.MoveToFront(existing)
		return
	}

	for c.lru.Len() >= c.maxEntries {
		oldest := c.lru.Back()
		c.lru.Remove(oldest)
		delete(c.entries, oldest.Value.(*cacheEntry).key)
	}

	elem := c.lru.PushFront(&cacheEntry{
		key:       key,
		preview:   preview,
		err:       err,
		expiresAt: expiresAt,
	})
	c.entries[key] = elem
}

var _ Fetcher = (*CachedFetcher)(nil)
