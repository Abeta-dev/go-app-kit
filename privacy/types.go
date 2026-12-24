// SPDX-License-Identifier: MIT

package privacy

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// DefaultMaxExportBytes is the default maximum byte size for a portability export (25 MiB).
	DefaultMaxExportBytes int64 = 25 * 1024 * 1024

	maxIdentifierLen     = 64
	maxSubjectFieldBytes = 256
)

var (
	// ErrInvalidSubject is returned when a Subject fails validation (for example,
	// missing ID, unsafe control characters, invalid UTF-8, or excessive length).
	ErrInvalidSubject = errors.New("privacy: invalid subject")
	// ErrInvalidConfig is returned when exporter, orchestrator, collector, step,
	// or call configuration arguments are nil or invalid.
	ErrInvalidConfig = errors.New("privacy: invalid configuration")
	// ErrDuplicateSection is returned when registering a SectionCollector whose
	// case-insensitive name collides with an already registered section.
	ErrDuplicateSection = errors.New("privacy: duplicate export section")
	// ErrExportTooLarge is returned when collected section JSON or the final
	// serialized export payload exceeds the configured MaxBytes cap.
	ErrExportTooLarge = errors.New("privacy: export exceeds max bytes")
	// ErrSecretLeakDetected is returned fail-closed when any serialized export
	// section contains a forbidden secret key at any nesting depth.
	ErrSecretLeakDetected = errors.New("privacy: secret leak detected")
	// ErrLegalHoldActive is returned fail-closed when a LegalHoldChecker reports
	// an active hold or fails during verification before any erasure step runs.
	ErrLegalHoldActive = errors.New("privacy: legal hold active")
	// ErrEmptyPipeline is returned when running an export or erasure pipeline
	// that has no registered sections or steps.
	ErrEmptyPipeline = errors.New("privacy: pipeline has no registered stages")
	// ErrDuplicateStep is returned when registering an ErasureStep whose
	// case-insensitive name collides with an already registered step.
	ErrDuplicateStep = errors.New("privacy: duplicate erasure step")
)

// ExportFormat selects the wire format emitted by Exporter.Export.
type ExportFormat string

const (
	// FormatJSON emits a single deterministic JSON portability bundle.
	FormatJSON ExportFormat = "json"
	// FormatZIP emits a deterministic ZIP archive containing manifest.json and
	// sections/<name>.json entries.
	FormatZIP ExportFormat = "zip"
)

// Valid reports whether f is a supported ExportFormat.
func (f ExportFormat) Valid() bool {
	return f == FormatJSON || f == FormatZIP
}

// ErasureMode classifies how an ErasureStep processes subject records.
type ErasureMode string

const (
	// ModeHardDelete permanently removes subject-owned records.
	ModeHardDelete ErasureMode = "hard_delete"
	// ModePseudonymize replaces subject identifiers while preserving shared or
	// statutory records needed by counterparties or legal retention rules.
	ModePseudonymize ErasureMode = "pseudonymize"
)

// Valid reports whether m is a supported ErasureMode.
func (m ErasureMode) Valid() bool {
	return m == ModeHardDelete || m == ModePseudonymize
}

// StepStatus classifies the persisted outcome of an executed ErasureStep.
type StepStatus string

const (
	// StepStatusSucceeded indicates the ErasureStep returned a nil error.
	StepStatusSucceeded StepStatus = "succeeded"
	// StepStatusFailed indicates the ErasureStep returned a non-nil error.
	StepStatusFailed StepStatus = "failed"
)

// Valid reports whether s is a recognized StepStatus.
func (s StepStatus) Valid() bool {
	return s == StepStatusSucceeded || s == StepStatusFailed
}

// Subject identifies the data principal and request context for portability
// export or erasure operations.
type Subject struct {
	ID          string `json:"id"`
	TenantID    string `json:"tenant_id,omitempty"`
	Kind        string `json:"kind,omitempty"`
	RequestedBy string `json:"requested_by,omitempty"`
	RequestID   string `json:"request_id,omitempty"`
}

// Validate verifies that Subject carries a non-empty ID and that all populated
// fields are valid UTF-8 free of control or Unicode format/BiDi runes.
func (s Subject) Validate() error {
	if strings.TrimSpace(s.ID) == "" {
		return fmt.Errorf("%w: id is required", ErrInvalidSubject)
	}
	fields := [...]struct {
		name  string
		value string
	}{
		{"id", s.ID},
		{"tenant_id", s.TenantID},
		{"kind", s.Kind},
		{"requested_by", s.RequestedBy},
		{"request_id", s.RequestID},
	}
	for _, f := range fields {
		if err := validateSubjectField(f.name, f.value); err != nil {
			return err
		}
	}
	return nil
}

func isUnsafeSubjectRune(r rune) bool {
	return r < 0x20 || r == 0x7f || unicode.IsControl(r) || unicode.In(r, unicode.Cf) || r == '\u2028' || r == '\u2029'
}

func validateSubjectField(name, value string) error {
	if len(value) > maxSubjectFieldBytes {
		return fmt.Errorf("%w: %s exceeds %d bytes", ErrInvalidSubject, name, maxSubjectFieldBytes)
	}
	if !utf8.ValidString(value) {
		return fmt.Errorf("%w: %s contains invalid UTF-8", ErrInvalidSubject, name)
	}
	if value != "" && strings.TrimSpace(value) == "" {
		return fmt.Errorf("%w: %s must not be whitespace-only", ErrInvalidSubject, name)
	}
	for _, r := range value {
		if isUnsafeSubjectRune(r) {
			return fmt.Errorf("%w: %s contains disallowed control character", ErrInvalidSubject, name)
		}
	}
	return nil
}

func normalizeSubject(s Subject, requireTenant bool) (Subject, error) {
	if err := s.Validate(); err != nil {
		return Subject{}, err
	}
	norm := Subject{
		ID:          strings.TrimSpace(s.ID),
		TenantID:    strings.TrimSpace(s.TenantID),
		Kind:        strings.TrimSpace(s.Kind),
		RequestedBy: strings.TrimSpace(s.RequestedBy),
		RequestID:   strings.TrimSpace(s.RequestID),
	}
	if requireTenant && norm.TenantID == "" {
		return Subject{}, fmt.Errorf("%w: tenant_id is required", ErrInvalidSubject)
	}
	return norm, nil
}

func sanitizeAuditText(raw, fallback string, maxBytes int) string {
	var sb strings.Builder
	for _, r := range raw {
		if isUnsafeSubjectRune(r) {
			continue
		}
		if sb.Len()+utf8.RuneLen(r) > maxBytes {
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

// SectionDigest records the measured byte size and SHA-256 hex digest of one
// exported JSON section.
type SectionDigest struct {
	Name   string `json:"name"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// ExportManifest summarizes a completed portability export written by Exporter.
type ExportManifest struct {
	Format     ExportFormat    `json:"format"`
	Subject    Subject         `json:"subject"`
	ExportedAt time.Time       `json:"exported_at"`
	Sections   []string        `json:"sections"`
	Digests    []SectionDigest `json:"digests,omitempty"`
	Bytes      int64           `json:"bytes"`
	SHA256     string          `json:"sha256"`
	Truncated  bool            `json:"truncated,omitempty"`
}

// StepResult captures the outcome of executing one ErasureStep.
type StepResult struct {
	Name     string        `json:"name"`
	Mode     ErasureMode   `json:"mode"`
	Status   StepStatus    `json:"status"`
	Affected int64         `json:"affected"`
	Duration time.Duration `json:"duration"`
	Err      error         `json:"-"`
}

// LegalHoldStatus reports whether erasure was blocked by a legal hold.
type LegalHoldStatus struct {
	Held   bool   `json:"held"`
	Reason string `json:"reason,omitempty"`
}

// ErasureReport summarizes an ErasureOrchestrator.Erase execution, including
// partial step results when an error halts the pipeline for safe retry.
type ErasureReport struct {
	Subject      Subject         `json:"subject"`
	StartedAt    time.Time       `json:"started_at"`
	CompletedAt  time.Time       `json:"completed_at,omitzero"`
	Duration     time.Duration   `json:"duration"`
	Completed    bool            `json:"completed"`
	LegalHold    LegalHoldStatus `json:"legal_hold,omitzero"`
	FailedStep   string          `json:"failed_step,omitempty"`
	PendingSteps []string        `json:"pending_steps,omitempty"`
	Steps        []StepResult    `json:"steps"`
	TotalRows    int64           `json:"total_rows"`
}

func defaultClock() time.Time {
	return time.Now().UTC()
}

func validateIdentifier(kind, name string) error {
	if name == "" || len(name) > maxIdentifierLen {
		return fmt.Errorf("%w: %s name must be 1..%d ASCII characters", ErrInvalidConfig, kind, maxIdentifierLen)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		isSep := c == '_' || c == '-'
		if i == 0 && !isAlphaNum {
			return fmt.Errorf("%w: %s name %q must start with ASCII alphanumeric", ErrInvalidConfig, kind, name)
		}
		if !isAlphaNum && !isSep {
			return fmt.Errorf("%w: %s name %q contains disallowed character", ErrInvalidConfig, kind, name)
		}
	}
	return nil
}
