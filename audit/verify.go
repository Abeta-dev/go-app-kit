package audit

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	hashV2DomainSeparator = "audit-chain-v2\x00"

	// MetadataHashVersionKey is the reserved metadata key recording the hash format ("v1", "v2", or "v3").
	MetadataHashVersionKey = "hash_version"
	// MetadataHashEpochKey is the reserved metadata key marking an epoch migration boundary.
	// It is cryptographically authenticated inside ComputeHashV2 and ComputeHashV3 digests.
	MetadataHashEpochKey = "hash_epoch"
	// HashEpochV1ToV2 marks the first HashVersionV2 event chained onto a legacy HashVersionV1 tail.
	HashEpochV1ToV2 = "v1-to-v2"
)

// HashVersion selects the cryptographic hash-chaining format used by a Recorder.
type HashVersion int

const (
	// HashVersionV1 uses legacy pipe-delimited ComputeHash for backward compatibility.
	HashVersionV1 HashVersion = 1
	// HashVersionV2 uses length-prefixed canonical ComputeHashV2 covering the full event envelope.
	HashVersionV2 HashVersion = 2
)

var (
	// ErrEmptyHash is returned by VerifyChain, VerifyChainV2, VerifyChainV3, VerifyChainAcrossEpochs, VerifyChainAcrossEpochsFrom, and VerifyChainAcrossEpochsWithKeys when an event lacks a recorded hash digest.
	ErrEmptyHash = errors.New("audit: event missing hash")
	// ErrPrevHashMismatch is returned when an event's previous hash does not link to the prior event or conflicts with metadata.
	ErrPrevHashMismatch = errors.New("audit: previous hash link broken")
	// ErrHashMismatch is returned when an event's recorded hash does not match the computed digest or conflicts with metadata.
	ErrHashMismatch = errors.New("audit: event hash does not match computed digest")
	// ErrUnsupportedHashVersion is returned when an event or option declares an unknown hash version.
	ErrUnsupportedHashVersion = errors.New("audit: unsupported hash version")
	// ErrHashVersionDowngrade is returned by VerifyChainV3, VerifyChainAcrossEpochs, VerifyChainAcrossEpochsFrom, and VerifyChainAcrossEpochsWithKeys when an event's HashVersion decreases below an earlier event's version or initialVersion floor.
	ErrHashVersionDowngrade = errors.New("audit: hash version downgrade is forbidden")

	hashV2DomainBytes = []byte(hashV2DomainSeparator)
	nullJSONBytes     = []byte("null")
	emptyObjJSONBytes = []byte("{}")
	newlineBytes      = []byte{'\n'}
)

// hashCodec encapsulates the version, canonical metadata tag, and digest function
// for a supported audit hash-chain format (Strategy / Codec Registry).
type hashCodec struct {
	version HashVersion
	tag     string
	keyID   string
	compute func(prevHash string, event Event) (string, error)
}

var (
	hashCodecV1 = hashCodec{
		version: HashVersionV1,
		tag:     "v1",
		compute: func(prevHash string, event Event) (string, error) {
			return ComputeHash(prevHash, event), nil
		},
	}
	hashCodecV2 = hashCodec{
		version: HashVersionV2,
		tag:     "v2",
		compute: ComputeHashV2,
	}
	// hashCodecV3Unkeyed recognizes HashVersionV3 events but fails closed with
	// ErrMissingHashKey; keyed callers substitute newHashCodecV3.
	hashCodecV3Unkeyed = hashCodec{
		version: HashVersionV3,
		tag:     "v3",
		compute: func(string, Event) (string, error) {
			return "", ErrMissingHashKey
		},
	}

	hashCodecsByVersion = map[HashVersion]hashCodec{
		HashVersionV1: hashCodecV1,
		HashVersionV2: hashCodecV2,
		HashVersionV3: hashCodecV3Unkeyed,
	}

	hashCodecsByTag = map[string]hashCodec{
		"":   hashCodecV1,
		"v1": hashCodecV1,
		"1":  hashCodecV1,
		"v2": hashCodecV2,
		"2":  hashCodecV2,
		"v3": hashCodecV3Unkeyed,
		"3":  hashCodecV3Unkeyed,
	}
)

func lookupHashCodec(version HashVersion) (hashCodec, error) {
	codec, ok := hashCodecsByVersion[version]
	if !ok {
		return hashCodec{}, fmt.Errorf("%w: %d", ErrUnsupportedHashVersion, version)
	}
	return codec, nil
}

func resolveHashCodec(event Event) (hashCodec, error) {
	raw := event.Metadata[MetadataHashVersionKey]
	codec, ok := hashCodecsByTag[raw]
	if !ok {
		return hashCodec{}, fmt.Errorf("%w: %q", ErrUnsupportedHashVersion, raw)
	}
	return codec, nil
}

// ChainVerification summarizes the result of verifying a chronological sequence
// of hash-chained audit events via VerifyChain, VerifyChainV2, VerifyChainV3,
// VerifyChainAcrossEpochs, VerifyChainAcrossEpochsFrom, or
// VerifyChainAcrossEpochsWithKeys.
//
// When Valid is true, LastHash and FinalVersion carry the continuation anchor
// required to verify the next page via VerifyChainAcrossEpochsFrom or
// VerifyChainAcrossEpochsWithKeys.
//
// ExpectedHash holds the expected prev_hash on ErrPrevHashMismatch or the
// recomputed digest on unkeyed (HashVersionV1 / HashVersionV2) ErrHashMismatch.
// On keyed HashVersionV3 ErrHashMismatch, ExpectedHash is intentionally omitted
// ("") to prevent a chosen-message HMAC signing oracle.
type ChainVerification struct {
	Valid         bool      `json:"valid"`
	Checked       int       `json:"checked"`
	FailedIndex   int       `json:"failed_index"`
	FailedEventID uuid.UUID `json:"failed_event_id,omitzero"`
	// ExpectedHash holds the expected prev_hash on ErrPrevHashMismatch or the
	// computed digest on unkeyed ErrHashMismatch. Keyed HashVersionV3 mismatches
	// omit ExpectedHash ("") to prevent a chosen-message HMAC signing oracle.
	ExpectedHash string      `json:"expected_hash,omitempty"`
	ActualHash   string      `json:"actual_hash,omitempty"`
	FinalVersion HashVersion `json:"final_version,omitempty"`
	LastHash     string      `json:"last_hash,omitempty"`
	Err          error       `json:"-"`
}

func writeFramedString(w io.Writer, label, value string) {
	var hdr [64]byte
	b := append(hdr[:0], label...)
	b = append(b, ':')
	b = strconv.AppendInt(b, int64(len(value)), 10)
	b = append(b, ':')
	_, _ = w.Write(b)
	_, _ = io.WriteString(w, value)
	_, _ = w.Write(newlineBytes)
}

func writeFramedBytes(w io.Writer, label string, data []byte) {
	var hdr [64]byte
	b := append(hdr[:0], label...)
	b = append(b, ':')
	b = strconv.AppendInt(b, int64(len(data)), 10)
	b = append(b, ':')
	_, _ = w.Write(b)
	_, _ = w.Write(data)
	_, _ = w.Write(newlineBytes)
}

const maxCanonicalDecimalExp = 350

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

type parsedJSONDecimal struct {
	neg         bool
	intPart     string
	fracPart    string
	exp         int64
	expOverflow bool
}

func parseJSONDecimal(raw string) (parsedJSONDecimal, bool) {
	var out parsedJSONDecimal
	s := raw
	if strings.HasPrefix(s, "-") {
		out.neg = true
		s = s[1:]
	}
	if idx := strings.IndexAny(s, "eE"); idx >= 0 {
		expStr := s[idx+1:]
		s = s[:idx]
		expDigits := expStr
		if expDigits != "" && (expDigits[0] == '+' || expDigits[0] == '-') {
			expDigits = expDigits[1:]
		}
		if !isAllASCIIDigits(expDigits) {
			return parsedJSONDecimal{}, false
		}
		parsedExp, err := strconv.ParseInt(expStr, 10, 64)
		if err != nil {
			out.expOverflow = true
		} else {
			out.exp = parsedExp
		}
	}
	var hasDot bool
	out.intPart, out.fracPart, hasDot = strings.Cut(s, ".")
	if !isAllASCIIDigits(out.intPart) || (hasDot && !isAllASCIIDigits(out.fracPart)) {
		return parsedJSONDecimal{}, false
	}
	return out, true
}

func formatCanonicalDecimal(neg bool, prefix string, leadZeros int, sig string, trailZeros int) json.Number {
	var b strings.Builder
	b.Grow(1 + len(prefix) + leadZeros + len(sig) + trailZeros)
	if neg {
		b.WriteByte('-')
	}
	b.WriteString(prefix)
	for range leadZeros {
		b.WriteByte('0')
	}
	b.WriteString(sig)
	for range trailZeros {
		b.WriteByte('0')
	}
	return json.Number(b.String())
}

func canonicalizeJSONNumber(n json.Number) json.Number {
	raw := string(n)
	dec, ok := parseJSONDecimal(raw)
	if !ok {
		return n
	}

	digits := dec.intPart + dec.fracPart
	trimmedLead := strings.TrimLeft(digits, "0")
	if trimmedLead == "" {
		return json.Number("0")
	}
	if dec.expOverflow || dec.exp < -maxCanonicalDecimalExp || dec.exp > maxCanonicalDecimalExp {
		return n
	}

	leadZeros := len(digits) - len(trimmedLead)
	sig := strings.TrimRight(trimmedLead, "0")
	scale := int64(len(dec.intPart)-leadZeros) + dec.exp
	sigLen := int64(len(sig))

	if scale <= 0 {
		if -scale > maxCanonicalDecimalExp {
			return n
		}
		return formatCanonicalDecimal(dec.neg, "0.", int(-scale), sig, 0)
	}
	if scale >= sigLen {
		pad := scale - sigLen
		if pad > maxCanonicalDecimalExp {
			return n
		}
		return formatCanonicalDecimal(dec.neg, "", 0, sig, int(pad))
	}

	var b strings.Builder
	b.Grow(len(sig) + 2)
	if dec.neg {
		b.WriteByte('-')
	}
	b.WriteString(sig[:scale])
	b.WriteByte('.')
	b.WriteString(sig[scale:])
	return json.Number(b.String())
}

func canonicalizeDecodedValue(v any) any {
	switch val := v.(type) {
	case map[string]any:
		for k, elem := range val {
			val[k] = canonicalizeDecodedValue(elem)
		}
		return val
	case []any:
		for i, elem := range val {
			val[i] = canonicalizeDecodedValue(elem)
		}
		return val
	case json.Number:
		return canonicalizeJSONNumber(val)
	default:
		return val
	}
}

func canonicalizeJSONValue(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var normalized any
	if err := dec.Decode(&normalized); err != nil {
		return nil, err
	}
	return json.Marshal(canonicalizeDecodedValue(normalized))
}

func canonicalJSONMap[V any](m map[string]V, field string) ([]byte, error) {
	if len(m) == 0 {
		return nullJSONBytes, nil
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("audit: failed to marshal %s for hash envelope: %w", field, err)
	}
	return canonicalizeJSONValue(raw)
}

func canonicalMetadataJSON(metadata map[string]string) []byte {
	return canonicalMetadataJSONExcluding(metadata, "")
}

// canonicalMetadataJSONExcluding is canonicalMetadataJSON that also drops extraKey
// (HashVersionV3 passes MetadataHashKeyIDKey, which it frames separately).
func canonicalMetadataJSONExcluding(metadata map[string]string, extraKey string) []byte {
	if len(metadata) == 0 {
		return emptyObjJSONBytes
	}
	filtered := make(map[string]string, len(metadata))
	for k, v := range metadata {
		if k == "prev_hash" || k == "hash" || k == MetadataHashVersionKey || k == "tenant_id" || (extraKey != "" && k == extraKey) {
			continue
		}
		filtered[k] = v
	}
	if len(filtered) == 0 {
		return emptyObjJSONBytes
	}
	raw, _ := json.Marshal(filtered)
	return raw
}

// ComputeHashV2 calculates a deterministic SHA-256 tamper-evident hash using
// domain-separated, length-prefixed framing over the full event integrity envelope:
// PrevHash, ID, TenantID, Action, EntityType, EntityID, Actor (ID/Email/Role/IPAddress/UserAgent),
// Comment, CreatedAt (UTC UnixNano truncated to microsecond precision for PostgreSQL TIMESTAMPTZ
// parity; valid for years in [1678, 2262] per time.Time.UnixNano),
// BeforeState, AfterState, Diff, and user Metadata (including MetadataHashEpochKey "hash_epoch",
// and excluding only reserved chain-envelope metadata keys "prev_hash", "hash", "hash_version",
// and "tenant_id").
//
// Empty BeforeState, AfterState, and Diff maps normalize deterministically to JSON "null",
// and nested JSON objects/numbers are canonicalized via encoding/json.Decoder.UseNumber so
// struct keys are sorted alphabetically and int64 values > 2^53 survive JSON, PostgreSQL JSONB,
// and MongoDB persistence round-trips identically.
func ComputeHashV2(prevHash string, event Event) (string, error) {
	h := sha256.New()
	_, _ = h.Write(hashV2DomainBytes)
	if err := writeEventEnvelope(h, prevHash, event, canonicalMetadataJSON(event.Metadata)); err != nil {
		return "", err
	}

	var sum [sha256.Size]byte
	return hex.EncodeToString(h.Sum(sum[:0])), nil
}

// writeEventEnvelope writes the length-prefixed HashVersionV2 event envelope
// (every field after the domain separator) to w. HashVersionV3 reuses it with
// its own domain separator, key ID frame and metadata filter.
func writeEventEnvelope(w io.Writer, prevHash string, event Event, metadataJSON []byte) error {
	beforeJSON, err := canonicalJSONMap(event.BeforeState, "before_state")
	if err != nil {
		return err
	}
	afterJSON, err := canonicalJSONMap(event.AfterState, "after_state")
	if err != nil {
		return err
	}
	diffJSON, err := canonicalJSONMap(event.Diff, "diff")
	if err != nil {
		return err
	}

	var tsBuf [24]byte
	tsBytes := strconv.AppendInt(tsBuf[:0], event.CreatedAt.UTC().Truncate(time.Microsecond).UnixNano(), 10)

	writeFramedString(w, "prev_hash", prevHash)
	writeFramedString(w, "id", event.ID.String())
	writeFramedString(w, "tenant_id", event.TenantID)
	writeFramedString(w, "action", event.Action)
	writeFramedString(w, "entity_type", event.EntityType)
	writeFramedString(w, "entity_id", event.EntityID)
	writeFramedString(w, "actor_id", event.Actor.ID)
	writeFramedString(w, "actor_email", event.Actor.Email)
	writeFramedString(w, "actor_role", event.Actor.Role)
	writeFramedString(w, "actor_ip", event.Actor.IPAddress)
	writeFramedString(w, "actor_ua", event.Actor.UserAgent)
	writeFramedString(w, "comment", event.Comment)
	writeFramedBytes(w, "created_at", tsBytes)
	writeFramedBytes(w, "before_state", beforeJSON)
	writeFramedBytes(w, "after_state", afterJSON)
	writeFramedBytes(w, "diff", diffJSON)
	writeFramedBytes(w, "metadata", metadataJSON)
	return nil
}

// ResolveEventHashes returns an event's previous and current chain hashes,
// preferring direct struct fields (Event.PrevHash, Event.Hash) and falling
// back to Event.Metadata["prev_hash"] and Event.Metadata["hash"] so callers
// can verify both in-memory structs and rows rehydrated from audit_logs.metadata JSONB.
func ResolveEventHashes(event Event) (prevHash, hash string) {
	prevHash = event.PrevHash
	if prevHash == "" {
		prevHash = event.Metadata["prev_hash"]
	}
	hash = event.Hash
	if hash == "" {
		hash = event.Metadata["hash"]
	}
	return prevHash, hash
}

func checkMetadataHashConflict(directVal, metaVal string) bool {
	return directVal != "" && metaVal != "" && subtle.ConstantTimeCompare([]byte(directVal), []byte(metaVal)) != 1
}

func failVerification(index int, id uuid.UUID, expectedHash, actualHash string, err error) *ChainVerification {
	return &ChainVerification{
		Valid:         false,
		Checked:       index,
		FailedIndex:   index,
		FailedEventID: id,
		ExpectedHash:  expectedHash,
		ActualHash:    actualHash,
		Err:           err,
	}
}

func verifyEventStep(
	i int,
	ev *Event,
	expectedPrev string,
	resolveFn func(Event) (hashCodec, error),
) (string, HashVersion, *ChainVerification) {
	prevHash, hash := ResolveEventHashes(*ev)
	if hash == "" {
		return "", 0, failVerification(i, ev.ID, "", "", ErrEmptyHash)
	}

	codec, err := resolveFn(*ev)
	if err != nil {
		return "", 0, failVerification(i, ev.ID, "", hash, err)
	}

	if checkMetadataHashConflict(ev.PrevHash, ev.Metadata["prev_hash"]) {
		return "", 0, failVerification(i, ev.ID, ev.PrevHash, ev.Metadata["prev_hash"], ErrPrevHashMismatch)
	}
	if subtle.ConstantTimeCompare([]byte(prevHash), []byte(expectedPrev)) != 1 {
		return "", 0, failVerification(i, ev.ID, expectedPrev, prevHash, ErrPrevHashMismatch)
	}
	if checkMetadataHashConflict(ev.Hash, ev.Metadata["hash"]) {
		return "", 0, failVerification(i, ev.ID, ev.Hash, ev.Metadata["hash"], ErrHashMismatch)
	}

	computed, err := codec.compute(expectedPrev, *ev)
	if err != nil {
		return "", 0, failVerification(i, ev.ID, "", hash, err)
	}
	if subtle.ConstantTimeCompare([]byte(hash), []byte(computed)) != 1 {
		expected := computed
		if codec.version == HashVersionV3 {
			expected = ""
		}
		return "", 0, failVerification(i, ev.ID, expected, hash, ErrHashMismatch)
	}

	return hash, codec.version, nil
}

func verifyChainWith(
	events []Event,
	initialPrevHash string,
	initialVersion HashVersion,
	resolveFn func(Event) (hashCodec, error),
) ChainVerification {
	expectedPrev := initialPrevHash
	lastVersion := initialVersion

	for i := range events {
		hash, version, fail := verifyEventStep(i, &events[i], expectedPrev, resolveFn)
		if fail != nil {
			return *fail
		}
		expectedPrev = hash
		lastVersion = version
	}

	return ChainVerification{
		Valid:        true,
		Checked:      len(events),
		FailedIndex:  -1,
		FinalVersion: lastVersion,
		LastHash:     expectedPrev,
	}
}

// VerifyChain validates a chronological sequence of legacy v1 hash-chained audit events
// starting from initialPrevHash (pass "" for a genesis chain or the prior
// page's tail hash when verifying paginated segments).
//
// Each event's link and SHA-256 digest are verified using constant-time byte
// comparisons against ComputeHash. An empty slice is treated as valid and
// returns ChainVerification{Valid: true, Checked: 0, FailedIndex: -1, LastHash: initialPrevHash}.
func VerifyChain(events []Event, initialPrevHash string) ChainVerification {
	return verifyChainWith(events, initialPrevHash, 0, func(Event) (hashCodec, error) {
		return hashCodecV1, nil
	})
}

// VerifyChainV2 validates a chronological sequence of v2 hash-chained audit events
// starting from initialPrevHash using ComputeHashV2 and constant-time comparisons.
func VerifyChainV2(events []Event, initialPrevHash string) ChainVerification {
	return verifyChainWith(events, initialPrevHash, 0, func(Event) (hashCodec, error) {
		return hashCodecV2, nil
	})
}

// ResolveHashVersion determines the hash format recorded on event from
// Event.Metadata[MetadataHashVersionKey]. Legacy events lacking the key (or set
// to "v1"/"1") resolve to HashVersionV1; "v2"/"2" resolves to HashVersionV2;
// "v3"/"3" resolves to HashVersionV3.
func ResolveHashVersion(event Event) (HashVersion, error) {
	codec, err := resolveHashCodec(event)
	if err != nil {
		return 0, err
	}
	return codec.version, nil
}

// ComputeHashForVersion computes an event's chain digest using the specified HashVersion.
// HashVersionV3 needs a key and returns ErrMissingHashKey here; use ComputeHashV3.
func ComputeHashForVersion(version HashVersion, prevHash string, event Event) (string, error) {
	codec, err := lookupHashCodec(version)
	if err != nil {
		return "", err
	}
	return codec.compute(prevHash, event)
}

// VerifyChainAcrossEpochs validates a chronological chain starting from genesis
// or initialPrevHash without an initial version floor. For paginated verification
// across pages that may span a v1->v2 epoch migration, pass the prior page's
// FinalVersion to VerifyChainAcrossEpochsFrom so v2->v1 downgrades across page
// boundaries are rejected fail-closed.
func VerifyChainAcrossEpochs(events []Event, initialPrevHash string) ChainVerification {
	return VerifyChainAcrossEpochsFrom(events, initialPrevHash, 0)
}

// VerifyChainAcrossEpochsFrom validates a chronological chain (or paginated segment)
// starting from initialPrevHash and initialVersion (pass 0 for genesis / unknown
// prior version, or the previous page's ChainVerification.FinalVersion).
// Any invalid non-zero initialVersion fails with ErrUnsupportedHashVersion, and any
// event whose resolved HashVersion decreases below the current monotonic watermark
// fails with ErrHashVersionDowngrade. Passing initialVersion == HashVersionV3
// (even for an empty events slice) or encountering HashVersionV3 events fails
// closed with ErrMissingHashKey; verify keyed chains with VerifyChainV3 or
// VerifyChainAcrossEpochsWithKeys.
func VerifyChainAcrossEpochsFrom(events []Event, initialPrevHash string, initialVersion HashVersion) ChainVerification {
	if initialVersion == HashVersionV3 {
		return ChainVerification{Valid: false, FailedIndex: -1, Err: ErrMissingHashKey}
	}
	return verifyAcrossEpochs(events, initialPrevHash, initialVersion, resolveHashCodec)
}

func verifyAcrossEpochs(events []Event, initialPrevHash string, initialVersion HashVersion, resolve func(Event) (hashCodec, error)) ChainVerification {
	if initialVersion != 0 {
		if _, err := lookupHashCodec(initialVersion); err != nil {
			return ChainVerification{
				Valid:       false,
				Checked:     0,
				FailedIndex: -1,
				Err:         err,
			}
		}
	}

	currentVersion := initialVersion
	return verifyChainWith(events, initialPrevHash, initialVersion, func(ev Event) (hashCodec, error) {
		codec, err := resolve(ev)
		if err != nil {
			return hashCodec{}, err
		}
		if currentVersion != 0 && codec.version < currentVersion {
			return hashCodec{}, ErrHashVersionDowngrade
		}
		currentVersion = codec.version
		return codec, nil
	})
}
