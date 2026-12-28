package pdf

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// SetDefaultRendererFactoryForTesting replaces the factory that builds the default renderer
// used by Generate when no WithRenderer option is given, clearing the shared default
// renderer cache. The returned function restores the original factory and clears the cache.
func SetDefaultRendererFactoryForTesting(fn func(maxConcurrency int) Renderer) func() {
	defaultRenderersMu.Lock()
	orig := newDefaultRenderer
	newDefaultRenderer = fn
	defaultRenderers = map[int]Renderer{}
	defaultRenderersMu.Unlock()
	return func() {
		defaultRenderersMu.Lock()
		newDefaultRenderer = orig
		defaultRenderers = map[int]Renderer{}
		defaultRenderersMu.Unlock()
	}
}

func TestOptions_ConcurrencyAndContext(t *testing.T) {
	opts := DefaultOptions()

	WithMaxConcurrency(5)(&opts)
	if opts.MaxConcurrency != 5 {
		t.Errorf("expected MaxConcurrency 5, got %d", opts.MaxConcurrency)
	}
	WithMaxConcurrency(-1)(&opts)
	if opts.MaxConcurrency != 5 {
		t.Errorf("expected MaxConcurrency to remain 5, got %d", opts.MaxConcurrency)
	}

	type testContextKey string
	const ctxKey testContextKey = "testKey"
	ctx := context.WithValue(context.Background(), ctxKey, "val")
	WithContext(ctx)(&opts)
	if opts.Context != ctx {
		t.Errorf("expected context to be set")
	}
	var nilCtx context.Context
	WithContext(nilCtx)(&opts)
	if opts.Context != ctx {
		t.Errorf("expected context to remain unchanged on nil")
	}

	sem := make(chan struct{}, 3)
	WithSemaphore(sem)(&opts)
	if opts.Semaphore != sem {
		t.Errorf("expected semaphore to be set")
	}
}

func TestDefaultRendererFor_SharedChromiumPerConcurrency(t *testing.T) { //nolint:paralleltest // swaps the package-level default renderer cache
	reset := SetDefaultRendererFactoryForTesting(newDefaultRenderer)
	defer reset()

	def := defaultRendererFor(DefaultMaxConcurrency)
	cr, ok := def.(*ChromiumRenderer)
	if !ok {
		t.Fatalf("expected the default renderer to be *ChromiumRenderer, got %T", def)
	}
	if cr.maxConcurrency != DefaultMaxConcurrency || cap(cr.sem) != DefaultMaxConcurrency {
		t.Fatalf("expected default concurrency %d, got %d (sem cap %d)", DefaultMaxConcurrency, cr.maxConcurrency, cap(cr.sem))
	}
	if defaultRendererFor(0) != def || defaultRendererFor(-3) != def || defaultRendererFor(DefaultMaxConcurrency) != def {
		t.Fatalf("non-positive and default concurrency must share the default renderer")
	}

	four := defaultRendererFor(4)
	cr4, ok := four.(*ChromiumRenderer)
	if !ok || cr4.maxConcurrency != 4 || cap(cr4.sem) != 4 {
		t.Fatalf("expected a ChromiumRenderer bounded to 4, got %T %+v", four, four)
	}
	if four == def || defaultRendererFor(4) != four {
		t.Fatalf("expected one shared renderer per concurrency value")
	}
}

func TestGenerate_NoRendererAvailable(t *testing.T) { //nolint:paralleltest // swaps the package-level default renderer factory
	reset := SetDefaultRendererFactoryForTesting(func(maxConcurrency int) Renderer {
		r := NewChromiumRenderer(WithChromiumMaxConcurrency(maxConcurrency))
		r.findBinary = func() (string, error) { return "", ErrChromiumNotFound }
		return r
	})
	defer reset()

	buf, err := Generate("<html><body>No host binary</body></html>")
	if buf != nil || !errors.Is(err, ErrNoRendererAvailable) || !errors.Is(err, ErrChromiumNotFound) {
		t.Fatalf("expected ErrNoRendererAvailable wrapping ErrChromiumNotFound, got buf=%v err=%v", buf, err)
	}
	for _, want := range []string{"chromium", "WithRenderer", "NewPureGoRenderer"} {
		if !strings.Contains(ErrNoRendererAvailable.Error(), want) {
			t.Fatalf("ErrNoRendererAvailable message %q must mention %s", ErrNoRendererAvailable, want)
		}
	}
}

type mockTestRenderer struct {
	renderFunc func(html string, opts Options) ([]byte, error)
}

func (m *mockTestRenderer) Render(html string, opts Options) ([]byte, error) {
	if m.renderFunc != nil {
		return m.renderFunc(html, opts)
	}
	return []byte("%PDF-1.4 Mock Test Renderer"), nil
}

func TestGenerateFromTemplateWithContext_Branches(t *testing.T) {
	ctx := context.Background()

	// 1. Invalid template syntax error
	_, err := GenerateFromTemplateWithContext(ctx, "{{.Bad", nil)
	if err == nil {
		t.Errorf("expected template syntax error, got nil")
	}

	// 2. Successful execution with custom renderer
	mock := &mockTestRenderer{
		renderFunc: func(html string, opts Options) ([]byte, error) {
			return []byte("%PDF-1.4 Template Output"), nil
		},
	}
	buf, err := GenerateFromTemplateWithContext(ctx, "<b>{{.Title}}</b>", map[string]string{"Title": "Invoice"}, WithRenderer(mock))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(buf.String(), "Template Output") {
		t.Errorf("expected rendered content in buffer, got: %s", buf.String())
	}
}
