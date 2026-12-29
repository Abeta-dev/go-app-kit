package audit

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"log/slog"
	"sync"
)

// HashVersionV3 keys the HashVersionV2 event envelope with HMAC-SHA256 under a
// HashKey held outside the audit database, so a party that can write to the
// audit table but does not hold the key cannot recompute valid digests.
const HashVersionV3 HashVersion = 3

const (
	hashV3DomainSeparator = "audit-chain-v3-hmac\x00"

	// MetadataHashKeyIDKey is the reserved metadata key recording which HashKey
	// signed a HashVersionV3 event. The key ID is authenticated inside the digest.
	MetadataHashKeyIDKey = "hash_key_id"

	// MinHashKeySize is the minimum HashKey.Secret length in bytes.
	MinHashKeySize = 32

	maxHashKeyIDLen = 64
)

var (
	// ErrMissingHashKey is returned when HashVersionV3 is selected or verified without a HashKey.
	ErrMissingHashKey = errors.New("audit: hash key is required for HashVersionV3")
	// ErrHashKeyRequired is returned by NewRecorder (and audit/pgstore.NewRecorder)
	// when neither WithHashKey nor an explicit WithHashVersion is supplied. Keyed
	// HashVersionV3 chains are the default; an unkeyed chain must be chosen
	// explicitly with WithHashVersion(HashVersionV2). It wraps ErrMissingHashKey,
	// so errors.Is(err, ErrMissingHashKey) also reports true.
	ErrHashKeyRequired = fmt.Errorf("%w: pass WithHashKey for a keyed HashVersionV3 chain, or WithHashVersion(HashVersionV2) to keep the unkeyed chain", ErrMissingHashKey)
	// ErrInvalidHashKey is returned for a HashKey whose ID is empty, too long or
	// non-printable, or whose Secret is shorter than MinHashKeySize or all zeros.
	ErrInvalidHashKey = errors.New("audit: invalid hash key")
	// ErrUnknownHashKey is returned when a HashVersionV3 event names a key ID that
	// is not among the keys passed to a keyed verifier.
	ErrUnknownHashKey = errors.New("audit: unknown hash key id")

	hashV3DomainBytes = []byte(hashV3DomainSeparator)
)

// HashKey is an HMAC key for HashVersionV3 chains. ID is stored with each event
// (MetadataHashKeyIDKey) so verifiers can pick the key after a rotation; Secret
// must never be stored in the audit database and is omitted from JSON and
// redacted in fmt and slog output.
type HashKey struct {
	ID     string `json:"id"`
	Secret []byte `json:"-"`
}

// String returns a redacted representation of k that omits Secret bytes.
func (k HashKey) String() string {
	return fmt.Sprintf("HashKey{ID:%q, Secret:[REDACTED]}", k.ID)
}

// GoString returns a redacted Go-syntax representation of k that omits Secret bytes.
func (k HashKey) GoString() string {
	return k.String()
}

// LogValue implements slog.LogValuer to prevent Secret bytes from leaking into structured logs.
func (k HashKey) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("id", k.ID),
		slog.String("secret", "[REDACTED]"),
	)
}

// Validate reports ErrInvalidHashKey when ID is empty, longer than 64 bytes or
// contains bytes outside printable ASCII, or when Secret is shorter than
// MinHashKeySize or consists entirely of zero bytes.
func (k HashKey) Validate() error {
	if k.ID == "" || len(k.ID) > maxHashKeyIDLen {
		return fmt.Errorf("%w: id must be 1-%d bytes", ErrInvalidHashKey, maxHashKeyIDLen)
	}
	for i := 0; i < len(k.ID); i++ {
		if k.ID[i] < 0x21 || k.ID[i] > 0x7e {
			return fmt.Errorf("%w: id must be printable ASCII without spaces", ErrInvalidHashKey)
		}
	}
	if len(k.Secret) < MinHashKeySize {
		return fmt.Errorf("%w: secret must be at least %d bytes", ErrInvalidHashKey, MinHashKeySize)
	}
	var nonZero byte
	for _, b := range k.Secret {
		nonZero |= b
	}
	if nonZero == 0 {
		return fmt.Errorf("%w: secret must not be all zeros", ErrInvalidHashKey)
	}
	return nil
}

func computeHashV3WithMAC(mac hash.Hash, keyID, prevHash string, event Event) (string, error) {
	mac.Reset()
	_, _ = mac.Write(hashV3DomainBytes)
	writeFramedString(mac, "key_id", keyID)
	if err := writeEventEnvelope(mac, prevHash, event, canonicalMetadataJSONExcluding(event.Metadata, MetadataHashKeyIDKey)); err != nil {
		return "", err
	}
	var sum [sha256.Size]byte
	return hex.EncodeToString(mac.Sum(sum[:0])), nil
}

// ComputeHashV3 computes a HashVersionV3 digest: HMAC-SHA256 under key.Secret over
// a v3 domain separator, the key ID, and the same length-prefixed envelope as
// ComputeHashV2. User metadata is framed as in ComputeHashV2, additionally
// excluding MetadataHashKeyIDKey (framed separately above).
func ComputeHashV3(key HashKey, prevHash string, event Event) (string, error) {
	if err := key.Validate(); err != nil {
		return "", err
	}
	return computeHashV3WithMAC(hmac.New(sha256.New, key.Secret), key.ID, prevHash, event)
}

func newHashCodecV3(key HashKey) hashCodec {
	secret := bytes.Clone(key.Secret)
	keyID := key.ID
	pool := &sync.Pool{
		New: func() any {
			return hmac.New(sha256.New, secret)
		},
	}
	return hashCodec{
		version: HashVersionV3,
		tag:     "v3",
		keyID:   keyID,
		compute: func(prevHash string, event Event) (string, error) {
			mac := pool.Get().(hash.Hash)
			defer pool.Put(mac)
			return computeHashV3WithMAC(mac, keyID, prevHash, event)
		},
	}
}

// hashKeyring resolves HashVersionV3 events to the pre-built HMAC codec named
// in their metadata. Each entry reuses a single hash.Hash via Reset; callers
// must only use a hashKeyring within a single-goroutine VerifyChain* scan.
type hashKeyring map[string]hashCodec

func newHashKeyring(keys []HashKey) (hashKeyring, error) {
	ring := make(hashKeyring, len(keys))
	for _, k := range keys {
		if err := k.Validate(); err != nil {
			return nil, err
		}
		if _, dup := ring[k.ID]; dup {
			return nil, fmt.Errorf("%w: duplicate id %q", ErrInvalidHashKey, k.ID)
		}
		mac := hmac.New(sha256.New, k.Secret)
		keyID := k.ID
		ring[keyID] = hashCodec{
			version: HashVersionV3,
			tag:     "v3",
			keyID:   keyID,
			compute: func(prevHash string, event Event) (string, error) {
				return computeHashV3WithMAC(mac, keyID, prevHash, event)
			},
		}
	}
	return ring, nil
}

func (r hashKeyring) resolve(event Event) (hashCodec, error) {
	codec, err := resolveHashCodec(event)
	if err != nil {
		return hashCodec{}, err
	}
	if codec.version != HashVersionV3 {
		return codec, nil
	}
	if len(r) == 0 {
		return hashCodec{}, ErrMissingHashKey
	}
	id := event.Metadata[MetadataHashKeyIDKey]
	keyedCodec, ok := r[id]
	if !ok {
		return hashCodec{}, fmt.Errorf("%w: %q", ErrUnknownHashKey, id)
	}
	return keyedCodec, nil
}

// VerifyChainV3 validates a chronological sequence in which every event is a
// HashVersionV3 event signed by one of keys (selected by MetadataHashKeyIDKey).
// Calling VerifyChainV3 with no keys fails closed with ErrMissingHashKey
// (FailedIndex == -1), even when events is empty. Any v1 or v2 event fails with
// ErrHashVersionDowngrade.
func VerifyChainV3(events []Event, initialPrevHash string, keys ...HashKey) ChainVerification {
	return VerifyChainAcrossEpochsWithKeys(events, initialPrevHash, HashVersionV3, keys...)
}

// VerifyChainAcrossEpochsWithKeys is VerifyChainAcrossEpochsFrom that can also
// verify HashVersionV3 events using keys. Pass initialVersion HashVersionV3 for
// any segment recorded entirely after the switch to keyed hashing, so a rewritten
// segment that falls back to unkeyed v1 or v2 digests is rejected with
// ErrHashVersionDowngrade; calling with initialVersion == HashVersionV3 and no
// keys fails closed with ErrMissingHashKey (FailedIndex == -1). Invalid or
// duplicate keys fail with ErrInvalidHashKey.
//
// Security note for mixed v2->v3 scans (initialVersion == 0): once a tenant has
// adopted HashVersionV3, callers MUST also assert res.FinalVersion == HashVersionV3
// (and compare res.LastHash against an external tail anchor stored outside the
// audit database to detect tail truncation). Otherwise, a database writer without
// the HMAC key could rewrite all v3 rows back to unkeyed v2 digests (or truncate
// the v3 suffix) and still pass a monotonic version-0 scan.
func VerifyChainAcrossEpochsWithKeys(events []Event, initialPrevHash string, initialVersion HashVersion, keys ...HashKey) ChainVerification {
	if initialVersion == HashVersionV3 && len(keys) == 0 {
		return ChainVerification{Valid: false, FailedIndex: -1, Err: ErrMissingHashKey}
	}
	ring, err := newHashKeyring(keys)
	if err != nil {
		return ChainVerification{Valid: false, FailedIndex: -1, Err: err}
	}
	return verifyAcrossEpochs(events, initialPrevHash, initialVersion, ring.resolve)
}
