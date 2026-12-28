package audit

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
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
	// ErrInvalidHashKey is returned for a HashKey whose ID is empty, too long or
	// non-printable, or whose Secret is shorter than MinHashKeySize.
	ErrInvalidHashKey = errors.New("audit: invalid hash key")
	// ErrUnknownHashKey is returned when a HashVersionV3 event names a key ID that
	// is not among the keys passed to a keyed verifier.
	ErrUnknownHashKey = errors.New("audit: unknown hash key id")

	hashV3DomainBytes = []byte(hashV3DomainSeparator)
)

// HashKey is an HMAC key for HashVersionV3 chains. ID is stored with each event
// (MetadataHashKeyIDKey) so verifiers can pick the key after a rotation; Secret
// must never be stored in the audit database.
type HashKey struct {
	ID     string
	Secret []byte
}

// Validate reports ErrInvalidHashKey when ID is empty, longer than 64 bytes or
// contains bytes outside printable ASCII, or when Secret is shorter than MinHashKeySize.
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
	return nil
}

// ComputeHashV3 computes a HashVersionV3 digest: HMAC-SHA256 under key.Secret over
// a v3 domain separator, the key ID, and the same length-prefixed envelope as
// ComputeHashV2. User metadata is framed as in ComputeHashV2, additionally
// excluding MetadataHashKeyIDKey (framed separately above).
func ComputeHashV3(key HashKey, prevHash string, event Event) (string, error) {
	if err := key.Validate(); err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key.Secret)
	_, _ = mac.Write(hashV3DomainBytes)
	writeFramedString(mac, "key_id", key.ID)
	if err := writeEventEnvelope(mac, prevHash, event, canonicalMetadataJSONExcluding(event.Metadata, MetadataHashKeyIDKey)); err != nil {
		return "", err
	}
	var sum [sha256.Size]byte
	return hex.EncodeToString(mac.Sum(sum[:0])), nil
}

func newHashCodecV3(key HashKey) hashCodec {
	return hashCodec{
		version: HashVersionV3,
		tag:     "v3",
		keyID:   key.ID,
		compute: func(prevHash string, event Event) (string, error) {
			return ComputeHashV3(key, prevHash, event)
		},
	}
}

// hashKeyring resolves HashVersionV3 events to the key named in their metadata.
type hashKeyring map[string]HashKey

func newHashKeyring(keys []HashKey) (hashKeyring, error) {
	ring := make(hashKeyring, len(keys))
	for _, k := range keys {
		if err := k.Validate(); err != nil {
			return nil, err
		}
		if _, dup := ring[k.ID]; dup {
			return nil, fmt.Errorf("%w: duplicate id %q", ErrInvalidHashKey, k.ID)
		}
		ring[k.ID] = k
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
	key, ok := r[id]
	if !ok {
		return hashCodec{}, fmt.Errorf("%w: %q", ErrUnknownHashKey, id)
	}
	return newHashCodecV3(key), nil
}

// VerifyChainV3 validates a chronological sequence in which every event is a
// HashVersionV3 event signed by one of keys (selected by MetadataHashKeyIDKey).
// Any v1 or v2 event fails with ErrHashVersionDowngrade.
func VerifyChainV3(events []Event, initialPrevHash string, keys ...HashKey) ChainVerification {
	return VerifyChainAcrossEpochsWithKeys(events, initialPrevHash, HashVersionV3, keys...)
}

// VerifyChainAcrossEpochsWithKeys is VerifyChainAcrossEpochsFrom that can also
// verify HashVersionV3 events using keys. Pass initialVersion HashVersionV3 for
// any segment recorded entirely after the switch to keyed hashing, so a rewritten
// segment that falls back to unkeyed v1 or v2 digests is rejected with
// ErrHashVersionDowngrade. Invalid or duplicate keys fail with ErrInvalidHashKey.
func VerifyChainAcrossEpochsWithKeys(events []Event, initialPrevHash string, initialVersion HashVersion, keys ...HashKey) ChainVerification {
	ring, err := newHashKeyring(keys)
	if err != nil {
		return ChainVerification{Valid: false, FailedIndex: -1, Err: err}
	}
	return verifyAcrossEpochs(events, initialPrevHash, initialVersion, ring.resolve)
}
