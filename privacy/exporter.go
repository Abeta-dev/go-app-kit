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
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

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

// ExporterOption configures an Exporter created by NewExporter.
type ExporterOption func(*exporterConfig)

type exporterConfig struct {
	maxBytes      int64
	extraKeys     []string
	clock         func() time.Time
	format        ExportFormat
	requireTenant bool
	invalidOption error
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

type registeredSection struct {
	name      string
	collector SectionCollector
}

// Exporter executes registered SectionCollectors deterministically, audits all
// serialized payloads for secret-key leaks, enforces MaxBytes, and emits a
// deterministic JSON bundle or ZIP archive.
type Exporter struct {
	maxBytes      int64
	forbiddenKeys map[string]struct{}
	clock         func() time.Time
	format        ExportFormat
	requireTenant bool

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
		maxBytes:      cfg.maxBytes,
		forbiddenKeys: buildForbiddenKeySet(cfg.extraKeys),
		clock:         cfg.clock,
		format:        cfg.format,
		requireTenant: cfg.requireTenant,
		seenNames:     make(map[string]struct{}),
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

	collected, err := e.collectAndAudit(ctx, normSubject, collectors)
	if err != nil {
		return ExportManifest{}, err
	}

	exportedAt := e.clock().UTC()
	sectionNames, digests := summarizeSections(collected)
	out, err := e.encodeBundle(normSubject, exportedAt, sectionNames, digests, collected)
	if err != nil {
		return ExportManifest{}, err
	}
	if _, err := w.Write(out); err != nil {
		return ExportManifest{}, fmt.Errorf("privacy: write export: %w", err)
	}

	sum := sha256.Sum256(out)
	return ExportManifest{
		Format:     e.format,
		Subject:    normSubject,
		ExportedAt: exportedAt,
		Sections:   sectionNames,
		Digests:    digests,
		Bytes:      int64(len(out)),
		SHA256:     hex.EncodeToString(sum[:]),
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
		raw, err := marshalBoundedSection(name, payload, e.maxBytes-totalRaw, e.maxBytes)
		if err != nil {
			return nil, err
		}
		totalRaw += int64(len(raw))

		if err := auditJSONBytes(name, raw, e.forbiddenKeys); err != nil {
			return nil, err
		}

		sum := sha256.Sum256(raw)
		collected = append(collected, collectedSection{
			name: name,
			raw:  raw,
			digest: SectionDigest{
				Name:   name,
				Bytes:  int64(len(raw)),
				SHA256: hex.EncodeToString(sum[:]),
			},
		})
	}
	return collected, nil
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
) ([]byte, error) {
	if e.format == FormatZIP {
		return e.encodeZIPBundle(subject, exportedAt, sectionNames, digests, collected)
	}
	return e.encodeJSONBundle(subject, exportedAt, digests, collected)
}

func (e *Exporter) encodeJSONBundle(subject Subject, exportedAt time.Time, digests []SectionDigest, collected []collectedSection) ([]byte, error) {
	hdr, err := json.Marshal(struct {
		Format     ExportFormat    `json:"format"`
		ExportedAt time.Time       `json:"exported_at"`
		Subject    Subject         `json:"subject"`
		Digests    []SectionDigest `json:"digests"`
	}{
		Format:     FormatJSON,
		ExportedAt: exportedAt,
		Subject:    subject,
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
) ([]byte, error) {
	manifestBytes, err := json.Marshal(zipManifestPayload{
		Format:     FormatZIP,
		ExportedAt: exportedAt,
		Subject:    subject,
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
