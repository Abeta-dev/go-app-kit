// Package pdf provides in-memory HTML-to-PDF compilation via pluggable Renderers
// (sandboxed headless Chromium by default, or the zero-dependency pure-Go PDF 1.4
// renderer) with production-ready options, template helpers, and document templates.
package pdf

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html/template"
	"strings"
	"sync"
)

// ErrNoRendererAvailable is returned when no PDF rendering engine is available
// on the host system and no custom Renderer has been configured.
var ErrNoRendererAvailable = errors.New("pdf: no renderer available: chromium or chrome not found (set CHROMIUM_PATH, or pass WithRenderer, e.g. NewPureGoRenderer())")

// Renderer defines an abstract interface for compiling HTML into PDF bytes.
// This decouples document compilation from any specific engine (e.g. headless Chrome, Gotenberg, the pure-Go renderer, or test mocks).
type Renderer interface {
	Render(html string, opts Options) ([]byte, error)
}

// DefaultMaxConcurrency is the default upper bound for simultaneous renders (headless Chromium processes).
const DefaultMaxConcurrency = 10

// maxDefaultConcurrency caps the concurrency of the shared default renderers,
// and so the number of them Generate keeps (one per distinct value up to the cap).
const maxDefaultConcurrency = 64

var (
	defaultRenderersMu sync.Mutex
	// defaultRenderers holds one shared default renderer per Options.MaxConcurrency value,
	// so the concurrency bound applies across Generate calls. Guarded by defaultRenderersMu.
	defaultRenderers = map[int]Renderer{}
	// newDefaultRenderer builds the default renderer used when no WithRenderer option is given.
	// Guarded by defaultRenderersMu.
	newDefaultRenderer = func(maxConcurrency int) Renderer {
		return NewChromiumRenderer(WithChromiumMaxConcurrency(maxConcurrency))
	}
)

// defaultRendererFor returns the shared sandboxed ChromiumRenderer for maxConcurrency
// (DefaultMaxConcurrency when maxConcurrency <= 0), creating it on first use.
func defaultRendererFor(maxConcurrency int) Renderer {
	if maxConcurrency <= 0 {
		maxConcurrency = DefaultMaxConcurrency
	}
	// Values above maxDefaultConcurrency share one pool, so the cache holds at
	// most maxDefaultConcurrency renderers however many distinct values callers pass.
	if maxConcurrency > maxDefaultConcurrency {
		maxConcurrency = maxDefaultConcurrency
	}
	defaultRenderersMu.Lock()
	defer defaultRenderersMu.Unlock()
	r, ok := defaultRenderers[maxConcurrency]
	if !ok {
		r = newDefaultRenderer(maxConcurrency)
		defaultRenderers[maxConcurrency] = r
	}
	return r
}

// Options configures PDF rendering properties.
type Options struct {
	PageSize              string // "A4", "Letter", etc. (Default: "A4")
	Orientation           string // "Portrait", "Landscape" (Default: "Portrait")
	DPI                   uint   // DPI resolution (Default: 300). Neither built-in renderer uses it (Chromium prints vector PDF; the pure-Go renderer is vector too); only a custom WithRenderer engine may
	MarginTop             uint   // Margins in mm (Default: 10)
	MarginBottom          uint   // Margins in mm (Default: 10)
	MarginLeft            uint   // Margins in mm (Default: 10)
	MarginRight           uint   // Margins in mm (Default: 10)
	Title                 string // Document title
	EnableLocalFileAccess bool   // Default: false (prevents file:/// exfiltration)
	MaxConcurrency        int    // Max simultaneous renders by the default Chromium renderer (Default: 10)
	Context               context.Context
	Semaphore             chan struct{}
	renderer              Renderer

	// EnableNetworkAccess lets the renderer fetch http(s) resources referenced by the HTML.
	// Default: false. Fetches go to a loopback proxy that refuses them, so untrusted HTML
	// cannot make the server request internal or cloud-metadata URLs (SSRF). Embed images and
	// fonts as data: URIs, or opt in with WithNetworkAccess(true) for trusted HTML only.
	EnableNetworkAccess bool
	// EnableJavaScript runs scripts in the HTML. Default: false.
	EnableJavaScript bool
}

// Option modifies Options.
type Option func(*Options)

// DefaultOptions returns standard A4 portrait settings with 10mm margins.
// Note: EnableLocalFileAccess defaults to false to prevent local file inclusion.
func DefaultOptions() Options {
	return Options{
		PageSize:              "A4",
		Orientation:           "Portrait",
		DPI:                   300,
		MarginTop:             10,
		MarginBottom:          10,
		MarginLeft:            10,
		MarginRight:           10,
		EnableLocalFileAccess: false,
		MaxConcurrency:        DefaultMaxConcurrency,
		Context:               context.Background(),
	}
}

// WithContext sets the context for cancellation and timeout of the PDF generation process.
func WithContext(ctx context.Context) Option {
	return func(o *Options) {
		if ctx != nil {
			o.Context = ctx
		}
	}
}

// WithMaxConcurrency bounds the maximum number of simultaneous headless Chromium processes
// started by the default renderer (default: 10, at most 64). Generate keeps one shared default
// renderer, with its own pool, per distinct value, so the bound applies across calls with the
// same value; values above 64 share the 64 pool. Ignored when WithRenderer is set.
func WithMaxConcurrency(n int) Option {
	return func(o *Options) {
		if n > 0 {
			o.MaxConcurrency = n
		}
	}
}

// WithSemaphore configures a custom concurrency semaphore channel.
func WithSemaphore(sem chan struct{}) Option {
	return func(o *Options) {
		o.Semaphore = sem
	}
}

// WithPageSize sets the page size (e.g. "A4", "Letter").
func WithPageSize(size string) Option {
	return func(o *Options) { o.PageSize = size }
}

// WithOrientation sets page orientation ("Portrait" or "Landscape").
func WithOrientation(orientation string) Option {
	return func(o *Options) { o.Orientation = orientation }
}

// WithMargins sets top, bottom, left, and right margins in millimeters.
func WithMargins(top, bottom, left, right uint) Option {
	return func(o *Options) {
		o.MarginTop = top
		o.MarginBottom = bottom
		o.MarginLeft = left
		o.MarginRight = right
	}
}

// WithDPI sets rendering DPI for renderers that use it. Neither built-in renderer
// (ChromiumRenderer, PureGoRenderer) does; set it only with WithRenderer and an engine that honours DPI.
func WithDPI(dpi uint) Option {
	return func(o *Options) { o.DPI = dpi }
}

// WithTitle sets document title metadata.
func WithTitle(title string) Option {
	return func(o *Options) { o.Title = title }
}

// WithLocalFileAccess controls whether local file access is permitted during rendering.
// By default, this is disabled (false) to prevent SSRF and arbitrary local file exfiltration (e.g. file:///etc/passwd).
func WithLocalFileAccess(enable bool) Option {
	return func(o *Options) { o.EnableLocalFileAccess = enable }
}

// WithNetworkAccess controls whether the renderer may fetch http(s) resources referenced by the
// HTML (images, stylesheets, fonts, iframes). Disabled by default to prevent SSRF: enable it only
// for HTML you fully control.
func WithNetworkAccess(enable bool) Option {
	return func(o *Options) { o.EnableNetworkAccess = enable }
}

// WithJavaScript controls whether scripts in the HTML run during rendering (default: false).
func WithJavaScript(enable bool) Option {
	return func(o *Options) { o.EnableJavaScript = enable }
}

// WithRenderer configures a custom PDF rendering engine (e.g. a configured ChromiumRenderer,
// PureGoRenderer, Gotenberg, or a mock) instead of the default sandboxed ChromiumRenderer.
func WithRenderer(r Renderer) Option {
	return func(o *Options) {
		o.renderer = r
	}
}

// Generate accepts a raw HTML string and optional configurations, compiling it into a PDF bytes buffer.
//
// Without WithRenderer it uses a shared sandboxed ChromiumRenderer: network fetches go to a
// loopback proxy that refuses them and JavaScript is off unless WithNetworkAccess or
// WithJavaScript opt in. When no Chrome/Chromium binary is found it fails with
// ErrNoRendererAvailable; pass WithRenderer(NewPureGoRenderer()) for hosts without Chromium.
func Generate(html string, opts ...Option) (*bytes.Buffer, error) {
	config := DefaultOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&config)
		}
	}

	renderer := config.renderer
	if renderer == nil {
		renderer = defaultRendererFor(config.MaxConcurrency)
	}

	data, err := renderer.Render(html, config)
	if err != nil {
		return nil, err
	}

	return bytes.NewBuffer(data), nil
}

// GenerateWithContext accepts a context, raw HTML string, and optional configurations,
// compiling it into a PDF bytes buffer with context cancellation support.
func GenerateWithContext(ctx context.Context, html string, opts ...Option) (*bytes.Buffer, error) {
	allOpts := make([]Option, 0, len(opts)+1)
	allOpts = append(allOpts, WithContext(ctx))
	allOpts = append(allOpts, opts...)
	return Generate(html, allOpts...)
}

// RenderTemplate evaluates an HTML Go template string against a data context.
func RenderTemplate(tmplStr string, data any) (string, error) {
	tmpl, err := template.New("pdf").Funcs(template.FuncMap{
		"upper": strings.ToUpper,
		"lower": strings.ToLower,
	}).Parse(tmplStr)
	if err != nil {
		return "", fmt.Errorf("failed to parse template: %w", err)
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("failed to execute template: %w", err)
	}

	return buf.String(), nil
}

// GenerateFromTemplate executes an HTML template with the given data context and renders it into a PDF buffer.
func GenerateFromTemplate(tmplStr string, data any, opts ...Option) (*bytes.Buffer, error) {
	rendered, err := RenderTemplate(tmplStr, data)
	if err != nil {
		return nil, err
	}
	return Generate(rendered, opts...)
}

// GenerateFromTemplateWithContext executes an HTML template with the given data context and
// renders it into a PDF buffer with context cancellation support.
func GenerateFromTemplateWithContext(ctx context.Context, tmplStr string, data any, opts ...Option) (*bytes.Buffer, error) {
	rendered, err := RenderTemplate(tmplStr, data)
	if err != nil {
		return nil, err
	}
	return GenerateWithContext(ctx, rendered, opts...)
}
