// SPDX-License-Identifier: MIT

package privacy

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxBudgetTruncationAttempts = 8

// SectionCollector gathers one named domain section for a subject's portability export.
type SectionCollector interface {
	Name() string
	Collect(ctx context.Context, subject Subject) (any, error)
}

// SectionFunc adapts a plain function into a named SectionCollector.
type SectionFunc struct {
	SectionName string
	Fn          func(ctx context.Context, subject Subject) (any, error)
}

// NewSectionFunc constructs a SectionFunc with the given section name and collector function.
func NewSectionFunc(name string, fn func(ctx context.Context, subject Subject) (any, error)) SectionFunc {
	return SectionFunc{SectionName: name, Fn: fn}
}

// Name returns the configured section name.
func (f SectionFunc) Name() string {
	return f.SectionName
}

// Collect invokes Fn for subject, returning ErrInvalidConfig when Fn is nil.
func (f SectionFunc) Collect(ctx context.Context, subject Subject) (any, error) {
	if f.Fn == nil {
		return nil, fmt.Errorf("%w: section %q has nil collect function", ErrInvalidConfig, f.SectionName)
	}
	return f.Fn(ctx, subject)
}

// BudgetTruncator deterministically sheds data from collected export sections when
// the serialized export would exceed the Exporter's MaxBytes cap.
//
// sections maps each registered section name to its collected Go payload, and maxBytes
// is the Exporter's hard byte budget. When changed is true, Exporter re-serializes,
// re-redacts (when WithValueRedactor is set), and re-audits the updated sections
// against forbidden keys, marking ExportManifest.Truncated = true on success.
// Returning changed == false, a non-nil error, or a bundle that still exceeds maxBytes
// after bounded attempts fails closed.
type BudgetTruncator func(ctx context.Context, subject Subject, sections map[string]any, maxBytes int64) (map[string]any, bool, error)

// ExporterOption configures an Exporter created by NewExporter.
type ExporterOption func(*exporterConfig)

type exporterConfig struct {
	maxBytes        int64
	extraKeys       []string
	clock           func() time.Time
	format          ExportFormat
	requireTenant   bool
	valueRedactor   func(string) string
	budgetTruncator BudgetTruncator
	invalidOption   error
}

// WithMaxBytes sets the hard maximum export size in bytes (defaults to DefaultMaxExportBytes).
func WithMaxBytes(n int64) ExporterOption {
	return func(c *exporterConfig) {
		if n <= 0 || n == math.MaxInt64 {
			c.invalidOption = fmt.Errorf("%w: max bytes must be positive and below math.MaxInt64", ErrInvalidConfig)
			return
		}
		c.maxBytes = n
	}
}

// WithRequireTenant enforces that Subject.TenantID is non-empty on every Export call,
// failing closed with ErrInvalidSubject when omitted in multi-tenant deployments.
func WithRequireTenant() ExporterOption {
	return func(c *exporterConfig) {
		c.requireTenant = true
	}
}

// WithForbiddenKeys adds extra forbidden secret key names on top of DefaultForbiddenKeys.
// Keys are matched case-insensitively after stripping underscores, hyphens, and whitespace.
func WithForbiddenKeys(keys ...string) ExporterOption {
	return func(c *exporterConfig) {
		c.extraKeys = append(c.extraKeys, keys...)
	}
}

// WithClock injects a deterministic clock for export timestamps and ZIP entry metadata.
func WithClock(fn func() time.Time) ExporterOption {
	return func(c *exporterConfig) {
		if fn == nil {
			c.invalidOption = fmt.Errorf("%w: clock function must not be nil", ErrInvalidConfig)
			return
		}
		c.clock = fn
	}
}

// WithFormat selects the output bundle format (FormatJSON or FormatZIP; defaults to FormatJSON).
func WithFormat(format ExportFormat) ExporterOption {
	return func(c *exporterConfig) {
		if !format.Valid() {
			c.invalidOption = fmt.Errorf("%w: unsupported export format %q", ErrInvalidConfig, format)
			return
		}
		c.format = format
	}
}

// WithValueRedactor configures an optional pre-audit string-value redaction function
// (such as RedactSecretStringValues) executed copy-on-write on JSON string values
// before the secret-leak audit guard runs. JSON object keys are never passed to fn,
// so forbidden server-side secret field keys continue to fail closed with
// ErrSecretLeakDetected. Passing a nil function fails closed with ErrInvalidConfig.
func WithValueRedactor(fn func(string) string) ExporterOption {
	return func(c *exporterConfig) {
		if fn == nil {
			c.invalidOption = fmt.Errorf("%w: value redactor function must not be nil", ErrInvalidConfig)
			return
		}
		c.valueRedactor = fn
	}
}

// WithBudgetTruncation configures an optional BudgetTruncator invoked whenever the
// serialized export exceeds MaxBytes so callers can deterministically shed oversized
// collection slices and emit a valid truncated export (ExportManifest.Truncated = true)
// instead of failing with ErrExportTooLarge. Truncated payloads always run through
// value redaction (if configured) and the fail-closed secret-leak audit guard.
// Passing a nil truncator fails closed with ErrInvalidConfig.
func WithBudgetTruncation(fn BudgetTruncator) ExporterOption {
	return func(c *exporterConfig) {
		if fn == nil {
			c.invalidOption = fmt.Errorf("%w: budget truncator function must not be nil", ErrInvalidConfig)
			return
		}
		c.budgetTruncator = fn
	}
}

type registeredSection struct {
	name      string
	collector SectionCollector
}

// Exporter executes registered SectionCollectors deterministically, audits all
// serialized payloads for secret-key leaks, enforces MaxBytes, and emits a
// deterministic JSON bundle or ZIP archive.
type Exporter struct {
	maxBytes        int64
	forbiddenKeys   map[string]struct{}
	clock           func() time.Time
	format          ExportFormat
	requireTenant   bool
	valueRedactor   func(string) string
	budgetTruncator BudgetTruncator

	mu         sync.RWMutex
	collectors []registeredSection
	seenNames  map[string]struct{}
}

// NewExporter builds a configured portability Exporter.
func NewExporter(opts ...ExporterOption) (*Exporter, error) {
	cfg := exporterConfig{
		maxBytes: DefaultMaxExportBytes,
		clock:    defaultClock,
		format:   FormatJSON,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.invalidOption != nil {
		return nil, cfg.invalidOption
	}
	return &Exporter{
		maxBytes:        cfg.maxBytes,
		forbiddenKeys:   buildForbiddenKeySet(cfg.extraKeys),
		clock:           cfg.clock,
		format:          cfg.format,
		requireTenant:   cfg.requireTenant,
		valueRedactor:   cfg.valueRedactor,
		budgetTruncator: cfg.budgetTruncator,
		seenNames:       make(map[string]struct{}),
	}, nil
}

// Register adds a SectionCollector to the Exporter in deterministic execution order.
// Duplicate section names (matched case-insensitively) fail with ErrDuplicateSection.
func (e *Exporter) Register(collector SectionCollector) error {
	if e == nil || collector == nil {
		return fmt.Errorf("%w: exporter and collector must not be nil", ErrInvalidConfig)
	}
	name := collector.Name()
	if err := validateIdentifier("section", name); err != nil {
		return err
	}
	key := strings.ToLower(name)

	e.mu.Lock()
	defer e.mu.Unlock()
	if _, exists := e.seenNames[key]; exists {
		return fmt.Errorf("%w: %q", ErrDuplicateSection, name)
	}
	e.seenNames[key] = struct{}{}
	e.collectors = append(e.collectors, registeredSection{name: name, collector: collector})
	return nil
}

type collectedSection struct {
	name   string
	raw    []byte
	digest SectionDigest
}

// Export collects all registered sections for subject in registration order,
// audits every serialized section against ForbiddenKeys, enforces MaxBytes, and
// atomically writes the verified JSON or ZIP export to w.
func (e *Exporter) Export(ctx context.Context, subject Subject, w io.Writer) (ExportManifest, error) {
	if e == nil || ctx == nil || w == nil {
		return ExportManifest{}, fmt.Errorf("%w: exporter, context, and writer must not be nil", ErrInvalidConfig)
	}
	normSubject, err := normalizeSubject(subject, e.requireTenant)
	if err != nil {
		return ExportManifest{}, err
	}

	e.mu.RLock()
	collectors := slices.Clone(e.collectors)
	e.mu.RUnlock()

	if len(collectors) == 0 {
		return ExportManifest{}, fmt.Errorf("%w: no export sections registered", ErrEmptyPipeline)
	}

	exportedAt := e.clock().UTC()
	var bundle encodedBundle
	if e.budgetTruncator == nil {
		var collected []collectedSection
		collected, err = e.collectAndAudit(ctx, normSubject, collectors)
		if err != nil {
			return ExportManifest{}, err
		}
		bundle.sections, bundle.digests = summarizeSections(collected)
		bundle.out, err = e.encodeBundle(normSubject, exportedAt, bundle.sections, bundle.digests, collected, false)
	} else {
		bundle, err = e.exportWithBudgetTruncation(ctx, normSubject, exportedAt, collectors)
	}
	if err != nil {
		return ExportManifest{}, err
	}
	if _, err := w.Write(bundle.out); err != nil {
		return ExportManifest{}, fmt.Errorf("privacy: write export: %w", err)
	}

	sum := sha256.Sum256(bundle.out)
	return ExportManifest{
		Format:     e.format,
		Subject:    normSubject,
		ExportedAt: exportedAt,
		Sections:   bundle.sections,
		Digests:    bundle.digests,
		Bytes:      int64(len(bundle.out)),
		SHA256:     hex.EncodeToString(sum[:]),
		Truncated:  bundle.truncated,
	}, nil
}

func (e *Exporter) collectAndAudit(ctx context.Context, subject Subject, collectors []registeredSection) ([]collectedSection, error) {
	collected := make([]collectedSection, 0, len(collectors))
	var totalRaw int64

	for _, reg := range collectors {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name := reg.name
		payload, err := reg.collector.Collect(ctx, subject)
		if err != nil {
			return nil, fmt.Errorf("privacy: collect section %q: %w", name, err)
		}
		sec, err := e.prepareSection(name, payload, e.maxBytes-totalRaw)
		if err != nil {
			return nil, err
		}
		totalRaw += int64(len(sec.raw))
		collected = append(collected, sec)
	}
	return collected, nil
}

func (e *Exporter) prepareSection(name string, payload any, remaining int64) (collectedSection, error) {
	raw, err := marshalBoundedSection(name, payload, remaining, e.maxBytes)
	if err != nil {
		return collectedSection{}, err
	}
	if e.valueRedactor != nil {
		raw, err = redactJSONStringValues(name, raw, e.valueRedactor, remaining, e.maxBytes)
		if err != nil {
			return collectedSection{}, err
		}
	}
	if err := auditJSONBytes(name, raw, e.forbiddenKeys); err != nil {
		return collectedSection{}, err
	}
	sum := sha256.Sum256(raw)
	return collectedSection{
		name: name,
		raw:  raw,
		digest: SectionDigest{
			Name:   name,
			Bytes:  int64(len(raw)),
			SHA256: hex.EncodeToString(sum[:]),
		},
	}, nil
}

type encodedBundle struct {
	out       []byte
	sections  []string
	digests   []SectionDigest
	truncated bool
}

func (e *Exporter) exportWithBudgetTruncation(
	ctx context.Context,
	subject Subject,
	exportedAt time.Time,
	collectors []registeredSection,
) (encodedBundle, error) {
	payloads, err := collectRawPayloads(ctx, subject, collectors)
	if err != nil {
		return encodedBundle{}, err
	}
	bundle, err := e.buildBundleFromPayloads(ctx, subject, exportedAt, collectors, payloads, false)
	if err == nil || !errors.Is(err, ErrExportTooLarge) {
		return bundle, err
	}

	lastErr := err
	for range maxBudgetTruncationAttempts {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return encodedBundle{}, ctxErr
		}
		updated, changed, tErr := e.budgetTruncator(ctx, subject, maps.Clone(payloads), e.maxBytes)
		if tErr != nil {
			return encodedBundle{}, fmt.Errorf("privacy: budget truncation: %w", tErr)
		}
		if !changed || updated == nil {
			return encodedBundle{}, lastErr
		}
		next := make(map[string]any, len(collectors))
		for _, reg := range collectors {
			next[reg.name] = updated[reg.name]
		}
		payloads = next
		bundle, err = e.buildBundleFromPayloads(ctx, subject, exportedAt, collectors, payloads, true)
		if err == nil {
			return bundle, nil
		}
		if !errors.Is(err, ErrExportTooLarge) {
			return encodedBundle{}, err
		}
		lastErr = err
	}
	return encodedBundle{}, lastErr
}

func collectRawPayloads(ctx context.Context, subject Subject, collectors []registeredSection) (map[string]any, error) {
	payloads := make(map[string]any, len(collectors))
	for _, reg := range collectors {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		payload, err := reg.collector.Collect(ctx, subject)
		if err != nil {
			return nil, fmt.Errorf("privacy: collect section %q: %w", reg.name, err)
		}
		payloads[reg.name] = payload
	}
	return payloads, nil
}

func (e *Exporter) buildBundleFromPayloads(
	ctx context.Context,
	subject Subject,
	exportedAt time.Time,
	collectors []registeredSection,
	payloads map[string]any,
	truncated bool,
) (encodedBundle, error) {
	collected := make([]collectedSection, 0, len(collectors))
	var totalRaw int64
	for _, reg := range collectors {
		if err := ctx.Err(); err != nil {
			return encodedBundle{}, err
		}
		sec, err := e.prepareSection(reg.name, payloads[reg.name], e.maxBytes-totalRaw)
		if err != nil {
			return encodedBundle{}, err
		}
		totalRaw += int64(len(sec.raw))
		collected = append(collected, sec)
	}
	names, digests := summarizeSections(collected)
	out, err := e.encodeBundle(subject, exportedAt, names, digests, collected, truncated)
	if err != nil {
		return encodedBundle{}, err
	}
	return encodedBundle{
		out:       out,
		sections:  names,
		digests:   digests,
		truncated: truncated,
	}, nil
}

func marshalBoundedSection(name string, payload any, remaining, maxTotal int64) ([]byte, error) {
	lb := limitedBuffer{max: remaining + 1}
	enc := json.NewEncoder(&lb)
	if err := enc.Encode(payload); err != nil {
		if errors.Is(err, ErrExportTooLarge) {
			return nil, fmt.Errorf("%w: section %q exceeds limit %d bytes", ErrExportTooLarge, name, maxTotal)
		}
		return nil, fmt.Errorf("privacy: marshal section %q failed (%T)", name, err)
	}
	return bytes.TrimSuffix(lb.buf.Bytes(), []byte{'\n'}), nil
}

func summarizeSections(collected []collectedSection) ([]string, []SectionDigest) {
	names := make([]string, len(collected))
	digests := make([]SectionDigest, len(collected))
	for i, s := range collected {
		names[i] = s.name
		digests[i] = s.digest
	}
	return names, digests
}

func (e *Exporter) encodeBundle(
	subject Subject,
	exportedAt time.Time,
	sectionNames []string,
	digests []SectionDigest,
	collected []collectedSection,
	truncated bool,
) ([]byte, error) {
	if e.format == FormatZIP {
		return e.encodeZIPBundle(subject, exportedAt, sectionNames, digests, collected, truncated)
	}
	return e.encodeJSONBundle(subject, exportedAt, digests, collected, truncated)
}

func (e *Exporter) encodeJSONBundle(subject Subject, exportedAt time.Time, digests []SectionDigest, collected []collectedSection, truncated bool) ([]byte, error) {
	hdr, err := json.Marshal(struct {
		Format     ExportFormat    `json:"format"`
		ExportedAt time.Time       `json:"exported_at"`
		Subject    Subject         `json:"subject"`
		Truncated  bool            `json:"truncated,omitempty"`
		Digests    []SectionDigest `json:"digests"`
	}{
		Format:     FormatJSON,
		ExportedAt: exportedAt,
		Subject:    subject,
		Truncated:  truncated,
		Digests:    digests,
	})
	if err != nil {
		return nil, fmt.Errorf("privacy: marshal export header: %w", err)
	}

	lb := limitedBuffer{max: e.maxBytes}
	if err := writeParts(&lb, hdr[:len(hdr)-1], []byte(`,"sections":{`)); err != nil {
		return nil, err
	}
	var quoteBuf [maxIdentifierLen + 2]byte
	for i, s := range collected {
		if i > 0 {
			if err := writeParts(&lb, []byte{','}); err != nil {
				return nil, err
			}
		}
		quoted := strconv.AppendQuote(quoteBuf[:0], s.name)
		if err := writeParts(&lb, quoted, []byte{':'}, s.raw); err != nil {
			return nil, err
		}
	}
	if err := writeParts(&lb, []byte(`}}`)); err != nil {
		return nil, err
	}
	return lb.buf.Bytes(), nil
}

func writeParts(w io.Writer, parts ...[]byte) error {
	for _, p := range parts {
		if _, err := w.Write(p); err != nil {
			return err
		}
	}
	return nil
}

type zipManifestPayload struct {
	Format     ExportFormat    `json:"format"`
	ExportedAt time.Time       `json:"exported_at"`
	Subject    Subject         `json:"subject"`
	Truncated  bool            `json:"truncated,omitempty"`
	Sections   []string        `json:"sections"`
	Digests    []SectionDigest `json:"digests"`
}

type zipEntrySpec struct {
	name string
	data []byte
}

func (e *Exporter) encodeZIPBundle(
	subject Subject,
	exportedAt time.Time,
	sectionNames []string,
	digests []SectionDigest,
	collected []collectedSection,
	truncated bool,
) ([]byte, error) {
	manifestBytes, err := json.Marshal(zipManifestPayload{
		Format:     FormatZIP,
		ExportedAt: exportedAt,
		Subject:    subject,
		Truncated:  truncated,
		Sections:   sectionNames,
		Digests:    digests,
	})
	if err != nil {
		return nil, fmt.Errorf("privacy: marshal zip manifest: %w", err)
	}

	entries := make([]zipEntrySpec, 0, len(collected)+1)
	entries = append(entries, zipEntrySpec{name: "manifest.json", data: manifestBytes})
	for _, s := range collected {
		entries = append(entries, zipEntrySpec{name: "sections/" + s.name + ".json", data: s.raw})
	}

	lb := limitedBuffer{max: e.maxBytes}
	zw := zip.NewWriter(&lb)

	for _, entry := range entries {
		if err := writeZIPEntry(zw, entry.name, entry.data, exportedAt); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return lb.buf.Bytes(), nil
}

func writeZIPEntry(zw *zip.Writer, name string, data []byte, modified time.Time) error {
	if err := validateZIPEntryPath(name); err != nil {
		return err
	}
	hdr := &zip.FileHeader{
		Name:     name,
		Method:   zip.Deflate,
		Modified: modified,
	}
	hdr.SetMode(0o644)
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

func validateZIPEntryPath(name string) error {
	if name == "" || strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") || strings.ContainsRune(name, '\\') {
		return fmt.Errorf("%w: unsafe archive entry path %q", ErrInvalidConfig, name)
	}
	for _, r := range name {
		if isUnsafeSubjectRune(r) {
			return fmt.Errorf("%w: unsafe archive entry path %q", ErrInvalidConfig, name)
		}
	}
	for seg := range strings.SplitSeq(name, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: unsafe archive entry path %q", ErrInvalidConfig, name)
		}
	}
	return nil
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int64
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if int64(len(p)) > l.max-int64(l.buf.Len()) {
		return 0, fmt.Errorf("%w: limit %d bytes", ErrExportTooLarge, l.max)
	}
	return l.buf.Write(p)
}
