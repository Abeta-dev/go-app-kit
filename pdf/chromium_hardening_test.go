package pdf

import (
	"context"
	"os"
	"strings"
	"testing"
)

func fakeRunner(captured *[][]string) func(ctx context.Context, _ string, args []string) ([]byte, error) {
	return func(_ context.Context, _ string, args []string) ([]byte, error) {
		*captured = append(*captured, append([]string(nil), args...))
		for _, a := range args {
			if out, ok := strings.CutPrefix(a, "--print-to-pdf="); ok {
				return nil, os.WriteFile(out, []byte("%PDF-1.4"), 0o600)
			}
		}
		return nil, nil
	}
}

func userDataDir(t *testing.T, args []string) string {
	t.Helper()
	for _, a := range args {
		if dir, ok := strings.CutPrefix(a, "--user-data-dir="); ok {
			return dir
		}
	}
	t.Fatalf("no --user-data-dir in %v", args)
	return ""
}

func TestChromiumRender_UsesFreshProfilePerRender(t *testing.T) {
	var captured [][]string
	r := NewChromiumRenderer(WithChromiumBinary("fake-chromium"), WithChromiumCommandRunner(fakeRunner(&captured)))
	for i := 0; i < 2; i++ {
		if _, err := r.Render("<html><head></head><body>x</body></html>", DefaultOptions()); err != nil {
			t.Fatalf("Render: %v", err)
		}
	}
	first, second := userDataDir(t, captured[0]), userDataDir(t, captured[1])
	if first == second {
		t.Fatalf("both renders used profile %q; each render needs its own", first)
	}
	if _, err := os.Stat(first); !os.IsNotExist(err) {
		t.Fatalf("profile dir %q should be removed with the render's temp dir (stat err %v)", first, err)
	}
}

func TestChromiumRender_RejectsUnsafePageSize(t *testing.T) {
	var captured [][]string
	r := NewChromiumRenderer(WithChromiumBinary("fake-chromium"), WithChromiumCommandRunner(fakeRunner(&captured)))
	for _, size := range []string{"A4;} body{display:none", "</style><script>x</script>", "A4\nB5"} {
		opts := DefaultOptions()
		opts.PageSize = size
		if _, err := r.Render("<p>x</p>", opts); err == nil || !strings.Contains(err.Error(), "invalid page size") {
			t.Fatalf("PageSize %q: got %v, want an invalid page size error", size, err)
		}
	}
	if len(captured) != 0 {
		t.Fatalf("Chromium ran %d times for rejected page sizes", len(captured))
	}
	for _, size := range []string{"", "A4", "Letter", "210mm 297mm", "8.5in 11in"} {
		opts := DefaultOptions()
		opts.PageSize = size
		if _, err := r.Render("<p>x</p>", opts); err != nil {
			t.Fatalf("PageSize %q: %v", size, err)
		}
	}
}

func TestInjectChromiumPageCSS_UnsafePageSizeFallsBackToA4(t *testing.T) {
	opts := DefaultOptions()
	opts.PageSize = "</style><b>"
	out := injectChromiumPageCSS("<p>x</p>", opts)
	if strings.Contains(out, "</style><b>") || !strings.Contains(out, "size: A4 portrait") {
		t.Fatalf("unsafe page size reached the @page rule: %s", out)
	}
}

func TestInjectChromiumPageCSS_NonASCIIBeforeHead(t *testing.T) {
	opts := DefaultOptions()
	// U+023A lowercases to a longer UTF-8 sequence and U+0130 to a shorter one;
	// an index taken from strings.ToLower(html) would be wrong for html.
	for _, title := range []string{"\u023a\u023a\u023a", "\u0130\u0130\u0130", "plain"} {
		in := "<html><head><title>" + title + "</title></HEAD><body>x</body></html>"
		out := injectChromiumPageCSS(in, opts)
		want := "<title>" + title + "</title><style>@page"
		if !strings.Contains(out, want) {
			t.Fatalf("title %q: style not inserted right before </HEAD>: %s", title, out)
		}
		if !strings.Contains(out, "</style></HEAD>") {
			t.Fatalf("title %q: </HEAD> damaged: %s", title, out)
		}
	}
}

func TestIndexASCIIFold(t *testing.T) {
	cases := []struct {
		s    string
		want int
	}{
		{"</HEAD>", 0},
		{"ab</Head>", 2},
		{"\u023a</head>", 2},
		{"no head here", -1},
		{"</hea", -1},
	}
	for _, c := range cases {
		if got := indexASCIIFold(c.s, "</head>"); got != c.want {
			t.Errorf("indexASCIIFold(%q) = %d, want %d", c.s, got, c.want)
		}
	}
}

func TestDefaultRendererFor_CapsCachedPools(t *testing.T) {
	reset := SetDefaultRendererFactoryForTesting(func(int) Renderer { return &PureGoRenderer{} })
	defer reset()
	for n := 1; n <= 500; n++ {
		_ = defaultRendererFor(n)
	}
	defaultRenderersMu.Lock()
	got := len(defaultRenderers)
	defaultRenderersMu.Unlock()
	if got != maxDefaultConcurrency {
		t.Fatalf("cached default renderers = %d, want at most %d", got, maxDefaultConcurrency)
	}
	if defaultRendererFor(1000) != defaultRendererFor(maxDefaultConcurrency) {
		t.Fatal("values above the cap should share the capped pool")
	}
}
