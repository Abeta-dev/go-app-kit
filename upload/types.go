// SPDX-License-Identifier: MIT

package upload

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/abeta-dev/go-libs/fileguard"
)

const (
	// DefaultMaxSizeBytes is the default maximum permitted upload size (10 MiB).
	DefaultMaxSizeBytes int64 = 10 << 20
	// DefaultStageTTL is the default validity window for a pending staging slot.
	DefaultStageTTL = 15 * time.Minute
	// DefaultStagingPrefix is the default storage key prefix for untrusted staged uploads.
	DefaultStagingPrefix = "private/staging"
	// DefaultFinalPrefix is the default storage key prefix for verified promoted uploads.
	DefaultFinalPrefix = "private/uploads"
	// DefaultGCBatchSize is the default maximum number of records processed per GC pass.
	DefaultGCBatchSize = 100
	// DefaultOrphanGrace is a recommended grace window matching typical signed download URL TTLs.
	DefaultOrphanGrace = 15 * time.Minute
	// QuarantineCacheControl is the mandatory Cache-Control directive applied to staged and
	// quarantined objects so CDNs, proxies, and browsers never cache untrusted or infected payloads.
	QuarantineCacheControl = "private, no-store"

	maxFilenameBytes      = 255
	maxOwnerIDBytes       = 256
	maxReasonBytes        = 256
	defaultCleanupTimeout = 5 * time.Second
)

// Status represents the lifecycle state of a managed upload record.
type Status string

// Supported upload lifecycle states.
const (
	StatusPending     Status = "pending"
	StatusScanning    Status = "scanning"
	StatusClean       Status = "clean"
	StatusQuarantined Status = "quarantined"
	StatusRejected    Status = "rejected"
	StatusDeleted     Status = "deleted"
)

// Valid reports whether s is a recognized upload lifecycle status.
func (s Status) Valid() bool {
	switch s {
	case StatusPending, StatusScanning, StatusClean, StatusQuarantined, StatusRejected, StatusDeleted:
		return true
	default:
		return false
	}
}

// IsTerminal reports whether s is a terminal upload lifecycle state.
func (s Status) IsTerminal() bool {
	return s == StatusDeleted
}

// CanTransition reports whether transitioning an upload record from -> to is permitted.
func CanTransition(from, to Status) bool {
	switch from {
	case StatusPending:
		return to == StatusScanning || to == StatusClean || to == StatusRejected || to == StatusDeleted
	case StatusScanning:
		return to == StatusClean || to == StatusQuarantined || to == StatusDeleted
	case StatusClean, StatusQuarantined, StatusRejected:
		return to == StatusDeleted
	default:
		return false
	}
}

// PresignMethod identifies the HTTP method required to upload to a presigned staging slot.
type PresignMethod string

// Supported presigned upload HTTP methods.
const (
	PresignPUT  PresignMethod = "PUT"
	PresignPOST PresignMethod = "POST"
)

var (
	// ErrInvalidConfig is returned when pipeline, worker, or request configuration is invalid.
	ErrInvalidConfig = errors.New("upload: invalid configuration")
	// ErrInvalidFilename is returned when an upload filename is empty, oversized, or contains unsafe path/control characters.
	ErrInvalidFilename = errors.New("upload: invalid filename")
	// ErrInvalidMIME is returned when a declared or detected MIME type is disallowed or mismatched.
	ErrInvalidMIME = errors.New("upload: invalid or disallowed MIME type")
	// ErrSizeExceeded is returned when an upload payload exceeds the configured maximum byte limit.
	ErrSizeExceeded = errors.New("upload: payload exceeds maximum allowed size")
	// ErrNotFound is returned when an upload record or backing storage object does not exist.
	ErrNotFound = errors.New("upload: record not found")
	// ErrInvalidState is returned when an upload is not in a valid state for the requested transition.
	ErrInvalidState = errors.New("upload: invalid state transition")
	// ErrHashMismatch is returned when an object's SHA-256 digest does not match the expected digest.
	ErrHashMismatch = errors.New("upload: SHA-256 digest mismatch")
	// ErrLegalHoldActive is returned when deletion is blocked by an active legal hold or hold-check error.
	ErrLegalHoldActive = errors.New("upload: record is under active legal hold")
	// ErrMalwareDetected is returned when antivirus scanning flags an upload payload as infected.
	ErrMalwareDetected = errors.New("upload: malware detected")
	// ErrScannerUnavailable is returned when the antivirus scanner fails transiently or is unreachable.
	ErrScannerUnavailable = errors.New("upload: antivirus scanner unavailable")
	// ErrUnsupportedOperation is returned by a storage adapter when an optional capability (such as POST presigning) is unsupported.
	ErrUnsupportedOperation = errors.New("upload: storage backend does not support this operation")
)

// Record represents a generic upload lifecycle record tracked across staging,
// verification, antivirus scanning, and legal-hold-aware garbage collection.
type Record struct {
	ID               string    `json:"id"`
	OwnerID          string    `json:"owner_id"`
	TenantID         string    `json:"tenant_id,omitempty"`
	StagingKey       string    `json:"staging_key"`
	FinalKey         string    `json:"final_key,omitempty"`
	DeclaredMIME     string    `json:"declared_mime"`
	DetectedMIME     string    `json:"detected_mime,omitempty"`
	Filename         string    `json:"filename"`
	SizeBytes        int64     `json:"size_bytes"`
	SHA256           string    `json:"sha256,omitempty"`
	Status           Status    `json:"status"`
	QuarantineReason string    `json:"quarantine_reason,omitempty"`
	CreatedAt        time.Time `json:"created_at,omitzero"`
	UpdatedAt        time.Time `json:"updated_at,omitzero"`
	ExpiresAt        time.Time `json:"expires_at,omitzero"`
}

// TransitionPatch describes the fields atomically applied during a Store.Transition call.
type TransitionPatch struct {
	FinalKey         string
	DetectedMIME     string
	SizeBytes        int64
	SHA256           string
	QuarantineReason string
	ExpiresAt        *time.Time
	UpdatedAt        time.Time
}

// Policy defines upload validation rules, key-prefix isolation, and post-promotion scanning behavior.
type Policy struct {
	AllowedMIMEs     []string
	MaxSizeBytes     int64
	StageTTL         time.Duration
	StagingPrefix    string
	FinalPrefix      string
	RequireAVScan    bool
	RetentionTTL     time.Duration
	FileGuardOptions []fileguard.Option
}

// StageRequest carries caller inputs for creating a presigned upload staging slot.
type StageRequest struct {
	OwnerID      string `json:"owner_id"`
	TenantID     string `json:"tenant_id,omitempty"`
	Filename     string `json:"filename"`
	DeclaredMIME string `json:"declared_mime"`
	SizeBytes    int64  `json:"size_bytes"`
}

// StageResult returns the created pending Record along with presigned upload instructions.
type StageResult struct {
	Record    Record            `json:"record"`
	Method    PresignMethod     `json:"method"`
	URL       string            `json:"url"`
	Headers   map[string]string `json:"headers,omitempty"`
	Fields    map[string]string `json:"fields,omitempty"`
	ExpiresAt time.Time         `json:"expires_at,omitzero"`
}

// CompleteRequest carries caller inputs for verifying and promoting a staged upload.
type CompleteRequest struct {
	UploadID       string `json:"upload_id"`
	OwnerID        string `json:"owner_id,omitempty"`
	TenantID       string `json:"tenant_id,omitempty"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
}

// PresignedPut describes a Content-Length-bound presigned HTTP PUT upload request.
type PresignedPut struct {
	URL       string            `json:"url"`
	Headers   map[string]string `json:"headers,omitempty"`
	ExpiresAt time.Time         `json:"expires_at,omitzero"`
}

// PresignedPost describes a policy-constrained presigned HTTP POST upload form.
type PresignedPost struct {
	URL       string            `json:"url"`
	Fields    map[string]string `json:"fields,omitempty"`
	ExpiresAt time.Time         `json:"expires_at,omitzero"`
}

// AVVerdict captures the structured outcome of an antivirus scan.
type AVVerdict struct {
	Clean     bool   `json:"clean"`
	Signature string `json:"signature,omitempty"`
}

// GCReport summarizes the outcome of a single GCWorker.RunOnce sweep.
type GCReport struct {
	ExpiredDeleted   int `json:"expired_deleted"`
	OrphansDeleted   int `json:"orphans_deleted"`
	SkippedLegalHold int `json:"skipped_legal_hold"`
	Errors           int `json:"errors"`
}

var mimeExtensions = map[string]string{
	"image/jpeg":      ".jpg",
	"image/png":       ".png",
	"image/gif":       ".gif",
	"image/webp":      ".webp",
	"application/pdf": ".pdf",
	"application/zip": ".zip",
	"application/vnd.openxmlformats-officedocument.wordprocessingml.document":   ".docx",
	"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":         ".xlsx",
	"application/vnd.openxmlformats-officedocument.presentationml.presentation": ".pptx",
	"text/plain": ".txt",
	"text/csv":   ".csv",
}

var extensionMIMEs = map[string]string{
	".jpg":  "image/jpeg",
	".jpeg": "image/jpeg",
	".png":  "image/png",
	".gif":  "image/gif",
	".webp": "image/webp",
	".pdf":  "application/pdf",
	".zip":  "application/zip",
	".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
	".txt":  "text/plain",
	".csv":  "text/csv",
}

var dangerousFilenameExtensions = map[string]struct{}{
	".html": {}, ".htm": {}, ".xhtml": {}, ".svg": {}, ".svgz": {}, ".xml": {},
	".js": {}, ".mjs": {}, ".cjs": {}, ".exe": {}, ".dll": {}, ".scr": {},
	".bat": {}, ".cmd": {}, ".ps1": {}, ".vbs": {}, ".msi": {}, ".com": {},
	".pif": {}, ".hta": {}, ".jar": {}, ".sh": {}, ".php": {}, ".jsp": {},
	".asp": {}, ".aspx": {}, ".docm": {}, ".xlsm": {}, ".pptm": {}, ".vba": {}, ".wsf": {},
}

func extForMIME(mime string) string {
	if ext, ok := mimeExtensions[mime]; ok {
		return ext
	}
	return ".bin"
}

func validateFilenameForMIME(filename, declaredMIME string) error {
	ext := strings.ToLower(path.Ext(filename))
	if ext == "" {
		return nil
	}
	if _, dangerous := dangerousFilenameExtensions[ext]; dangerous {
		return fmt.Errorf("%w: disallowed filename extension %q", ErrInvalidFilename, ext)
	}
	if expectedMIME, known := extensionMIMEs[ext]; known && expectedMIME != declaredMIME {
		return fmt.Errorf("%w: filename extension %q conflicts with declared MIME %q", ErrInvalidMIME, ext, declaredMIME)
	}
	return nil
}

func normalizeMIME(raw string) string {
	mediaType, _, _ := strings.Cut(raw, ";")
	return strings.ToLower(strings.TrimSpace(mediaType))
}

func isUnsafeTextRune(r rune) bool {
	return r == 0 || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
}

func sanitizeFilename(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxFilenameBytes || !utf8.ValidString(trimmed) {
		return "", ErrInvalidFilename
	}
	if trimmed == "." || trimmed == ".." || strings.Contains(trimmed, "..") {
		return "", ErrInvalidFilename
	}
	for _, r := range trimmed {
		if r == '/' || r == '\\' || isUnsafeTextRune(r) {
			return "", ErrInvalidFilename
		}
	}
	return trimmed, nil
}

func sanitizeReason(raw, fallback string) string {
	var sb strings.Builder
	for _, r := range raw {
		if isUnsafeTextRune(r) {
			continue
		}
		if sb.Len()+utf8.RuneLen(r) > maxReasonBytes {
			break
		}
		sb.WriteRune(r)
	}
	cleaned := strings.TrimSpace(sb.String())
	if cleaned == "" {
		return fallback
	}
	return cleaned
}

func validateKeyPath(raw string) error {
	if raw == "" || !utf8.ValidString(raw) || strings.HasPrefix(raw, "/") || strings.HasSuffix(raw, "/") {
		return ErrInvalidConfig
	}
	if strings.ContainsAny(raw, "\\?#%") {
		return ErrInvalidConfig
	}
	for _, r := range raw {
		if isUnsafeTextRune(r) || unicode.IsSpace(r) {
			return ErrInvalidConfig
		}
	}
	for seg := range strings.SplitSeq(raw, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return ErrInvalidConfig
		}
	}
	return nil
}

func isPublicPrefix(prefix string) bool {
	lower := strings.ToLower(prefix)
	return lower == "public" || strings.HasPrefix(lower, "public/")
}

func expectedPrefixDir(prefix, tenantID string) string {
	if tenantID != "" {
		return prefix + "/" + tenantID + "/"
	}
	return prefix + "/"
}

func validateKeySegment(seg string) error {
	if strings.Contains(seg, "/") {
		return ErrInvalidConfig
	}
	return validateKeyPath(seg)
}

func normalizeKeyPrefix(prefix string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(prefix), "/")
	if err := validateKeyPath(trimmed); err != nil {
		return "", err
	}
	return trimmed, nil
}

func prefixesOverlap(a, b string) bool {
	aSlash, bSlash := a+"/", b+"/"
	return a == b || strings.HasPrefix(aSlash, bSlash) || strings.HasPrefix(bSlash, aSlash)
}

func buildScopedKey(prefix, tenantID, id, ext string) string {
	if tenantID != "" {
		return prefix + "/" + tenantID + "/" + id + ext
	}
	return prefix + "/" + id + ext
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func normalizeExpectedSHA256(raw string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) != 64 {
		return "", ErrHashMismatch
	}
	for i := range len(trimmed) {
		c := trimmed[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
		if !isHex {
			return "", ErrHashMismatch
		}
	}
	return trimmed, nil
}
