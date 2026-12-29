package pdf

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

var (
	// ErrChromiumNotFound is returned when no Chrome or Chromium executable can be located.
	ErrChromiumNotFound = errors.New("pdf: chromium or chrome binary not found")
	// ErrInvalidPDFOutput is returned when a renderer produces empty or non-PDF output bytes.
	ErrInvalidPDFOutput = errors.New("pdf: renderer produced invalid or empty PDF output")
)

// ChromiumCommandRunner executes the headless Chromium CLI command and returns combined stdout/stderr.
// Supplying a custom runner via WithChromiumCommandRunner enables container wrappers or deterministic tests.
type ChromiumCommandRunner func(ctx context.Context, binary string, args []string) ([]byte, error)

// ChromiumOption configures a ChromiumRenderer instance.
type ChromiumOption func(*ChromiumRenderer)

// WithChromiumBinary sets an explicit path to the Chrome or Chromium executable.
func WithChromiumBinary(path string) ChromiumOption {
	return func(r *ChromiumRenderer) {
		r.binaryPath = strings.TrimSpace(path)
	}
}

// WithChromiumExtraArgs appends additional CLI flags passed to the headless Chromium invocation.
func WithChromiumExtraArgs(args ...string) ChromiumOption {
	return func(r *ChromiumRenderer) {
		for _, a := range args {
			if trimmed := strings.TrimSpace(a); trimmed != "" {
				r.extraArgs = append(r.extraArgs, trimmed)
			}
		}
	}
}

// WithChromiumMaxConcurrency bounds simultaneous headless Chromium processes (default: DefaultMaxConcurrency).
func WithChromiumMaxConcurrency(n int) ChromiumOption {
	return func(r *ChromiumRenderer) {
		if n > 0 {
			r.maxConcurrency = n
		}
	}
}

// WithChromiumNoSandbox appends --no-sandbox when running inside unprivileged Linux containers.
func WithChromiumNoSandbox(disable bool) ChromiumOption {
	return func(r *ChromiumRenderer) {
		r.noSandbox = disable
	}
}

// WithChromiumCommandRunner overrides the subprocess execution function for ChromiumRenderer.
func WithChromiumCommandRunner(runner ChromiumCommandRunner) ChromiumOption {
	return func(r *ChromiumRenderer) {
		if runner != nil {
			r.runner = runner
		}
	}
}

// ChromiumRenderer compiles HTML into PDF bytes using modern headless Chromium/Chrome
// (`--headless=new --print-to-pdf=...`) behind the Renderer interface.
// When Options.EnableLocalFileAccess is false (the default), HTML is served over an ephemeral
// loopback HTTP endpoint rather than a file:// URL so Chromium's browser origin sandbox blocks
// local filesystem exfiltration (e.g. file:///etc/passwd).
//
// When Options.EnableNetworkAccess is false (the default), every request Chromium makes is sent
// through a package-owned loopback proxy that answers 403 to anything but the page itself, and
// the page is served with a Content-Security-Policy that forbids remote subresources, so HTML
// such as <img src="http://169.254.169.254/..."> or <iframe src="http://internal/"> cannot reach
// the network. JavaScript is disabled unless Options.EnableJavaScript is true.
type ChromiumRenderer struct {
	binaryPath     string
	extraArgs      []string
	maxConcurrency int
	noSandbox      bool
	sem            chan struct{}
	runner         ChromiumCommandRunner
	findBinary     func() (string, error)
	mkdirTemp      func(string, string) (string, error)
	listenLoopback func(ctx context.Context) (net.Listener, error)
}

// NewChromiumRenderer constructs a ChromiumRenderer with an encapsulated concurrency semaphore.
func NewChromiumRenderer(opts ...ChromiumOption) *ChromiumRenderer {
	r := &ChromiumRenderer{
		maxConcurrency: DefaultMaxConcurrency,
		runner:         defaultChromiumRunner,
		findBinary:     FindChromiumBinary,
		mkdirTemp:      os.MkdirTemp,
		listenLoopback: listenLoopback,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}
	r.sem = make(chan struct{}, r.maxConcurrency)
	return r
}

var chromiumCandidateNames = []string{
	"chromium",
	"chromium-browser",
	"google-chrome",
	"google-chrome-stable",
}

var chromiumCandidatePaths = []string{
	"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
	"/Applications/Chromium.app/Contents/MacOS/Chromium",
	"/usr/bin/chromium",
	"/usr/bin/chromium-browser",
	"/usr/bin/google-chrome",
}

// FindChromiumBinary locates a Chrome or Chromium executable via CHROMIUM_PATH, CHROME_PATH,
// PATH lookup, or standard macOS/Linux installation paths.
func FindChromiumBinary() (string, error) {
	return findChromiumBinaryWith(os.Getenv, exec.LookPath, os.Stat)
}

func findChromiumBinaryWith(
	getenv func(string) string,
	lookPath func(string) (string, error),
	stat func(string) (os.FileInfo, error),
) (string, error) {
	for _, envKey := range []string{"CHROMIUM_PATH", "CHROME_PATH"} {
		if candidate := strings.TrimSpace(getenv(envKey)); candidate != "" {
			if info, err := stat(candidate); err == nil && !info.IsDir() {
				return candidate, nil
			}
		}
	}
	for _, name := range chromiumCandidateNames {
		if found, err := lookPath(name); err == nil && found != "" {
			return found, nil
		}
	}
	for _, path := range chromiumCandidatePaths {
		if info, err := stat(path); err == nil && !info.IsDir() {
			return path, nil
		}
	}
	return "", ErrChromiumNotFound
}

func defaultChromiumRunner(ctx context.Context, binary string, args []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, binary, args...) //nolint:gosec // G204: binary is resolved via FindChromiumBinary or explicit WithChromiumBinary
	return cmd.CombinedOutput()
}

// Render compiles rawHTML into PDF bytes via headless Chromium, respecting context cancellation,
// page size/orientation/margin CSS @page rules, concurrency limits, and SSRF origin isolation.
func (r *ChromiumRenderer) Render(rawHTML string, opts Options) ([]byte, error) {
	ctx := opts.Context
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	sem := r.sem
	if opts.Semaphore != nil {
		sem = opts.Semaphore
	}
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	binary, err := r.resolveBinary()
	if err != nil {
		return nil, err
	}

	tmpDir, err := r.mkdirTemp("", "go-app-kit-pdf-*")
	if err != nil {
		return nil, fmt.Errorf("pdf: failed to create temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	if !validPageSize(opts.PageSize) {
		return nil, fmt.Errorf("pdf: invalid page size %q: use a size name such as A4 or Letter, or dimensions such as \"210mm 297mm\"", opts.PageSize)
	}
	styledHTML := injectChromiumPageCSS(rawHTML, opts)
	target, err := r.prepareTarget(ctx, tmpDir, styledHTML, opts)
	if err != nil {
		return nil, err
	}
	if target.cleanup != nil {
		defer target.cleanup()
	}

	outPath := filepath.Join(tmpDir, "output.pdf")
	args := r.buildChromiumArgs(outPath, target, opts)
	return r.runAndReadPDF(ctx, binary, args, outPath)
}

func (r *ChromiumRenderer) runAndReadPDF(ctx context.Context, binary string, args []string, outPath string) ([]byte, error) {
	if out, err := r.runner(ctx, binary, args); err != nil {
		if trimmedOut := strings.TrimSpace(string(out)); trimmedOut != "" {
			return nil, fmt.Errorf("pdf: chromium render failed: %w: %s", err, trimmedOut)
		}
		return nil, fmt.Errorf("pdf: chromium render failed: %w", err)
	}

	pdfBytes, err := os.ReadFile(outPath) //nolint:gosec // G304: outPath is created inside an isolated package-owned temp directory
	if err != nil {
		return nil, fmt.Errorf("pdf: failed to read chromium output: %w", err)
	}
	if !bytes.HasPrefix(pdfBytes, []byte("%PDF-")) {
		return nil, ErrInvalidPDFOutput
	}
	return pdfBytes, nil
}

func (r *ChromiumRenderer) resolveBinary() (string, error) {
	if r.binaryPath != "" {
		return r.binaryPath, nil
	}
	found, err := r.findBinary()
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrNoRendererAvailable, err)
	}
	return found, nil
}

// chromiumTarget is the URL Chromium prints plus the optional sandbox proxy it must use.
type chromiumTarget struct {
	url       string
	proxyAddr string // host:port of the blocking loopback proxy; empty when network access is allowed
	cleanup   func()
}

func (r *ChromiumRenderer) prepareTarget(ctx context.Context, tmpDir, styledHTML string, opts Options) (chromiumTarget, error) {
	if opts.EnableLocalFileAccess {
		inputPath := filepath.Join(tmpDir, "index.html")
		if writeErr := os.WriteFile(inputPath, []byte(styledHTML), 0o600); writeErr != nil {
			return chromiumTarget{}, fmt.Errorf("pdf: failed to write html input: %w", writeErr)
		}
		target := chromiumTarget{url: "file://" + filepath.ToSlash(inputPath)}
		if !opts.EnableNetworkAccess {
			srv, err := startSandboxServer(ctx, r.listenLoopback, false, "", "")
			if err != nil {
				return chromiumTarget{}, fmt.Errorf("pdf: failed to start loopback sandbox proxy: %w", err)
			}
			target.proxyAddr, target.cleanup = srv.addr, srv.stop
		}
		return target, nil
	}

	csp := ""
	if !opts.EnableNetworkAccess {
		csp = sandboxCSP(opts.EnableJavaScript)
	}
	srv, err := startSandboxServer(ctx, r.listenLoopback, true, styledHTML, csp)
	if err != nil {
		return chromiumTarget{}, fmt.Errorf("pdf: failed to start loopback html server: %w", err)
	}
	target := chromiumTarget{url: srv.pageURL, cleanup: srv.stop}
	if !opts.EnableNetworkAccess {
		target.proxyAddr = srv.addr
	}
	return target, nil
}

func (r *ChromiumRenderer) buildChromiumArgs(outPath string, target chromiumTarget, opts Options) []string {
	args := []string{
		"--headless=new",
		// A fresh profile per render, inside the render's temp dir (removed with it).
		// Without it, --headless=new uses the OS user's default profile and its
		// process-singleton lock: concurrent renders contend on the lock, and a
		// Chrome already running as the same user would take the URL over and
		// ignore this render's proxy and JavaScript flags.
		"--user-data-dir=" + filepath.Join(filepath.Dir(outPath), "chrome-profile"),
		"--disable-gpu",
		"--disable-extensions",
		"--disable-background-networking",
		"--disable-sync",
		"--no-first-run",
		"--no-pdf-header-footer",
		"--run-all-compositor-stages-before-draw",
	}
	if r.noSandbox {
		args = append(args, "--no-sandbox")
	}
	if opts.EnableLocalFileAccess {
		args = append(args, "--allow-file-access-from-files")
	}
	if target.proxyAddr != "" {
		// "<-loopback>" removes Chromium's implicit proxy bypass for localhost, so even
		// loopback and IP-literal requests (e.g. 169.254.169.254) go to the blocking proxy.
		args = append(args,
			"--proxy-server=http://"+target.proxyAddr,
			"--proxy-bypass-list=<-loopback>",
		)
	}
	if !opts.EnableJavaScript {
		args = append(args, "--blink-settings=scriptEnabled=false")
	}
	args = append(args, r.extraArgs...)
	return append(args, "--print-to-pdf="+outPath, target.url)
}

// sandboxCSP returns the Content-Security-Policy served with the page when network access is
// disabled: only inline styles and data: URIs load; scripts run only when JavaScript is enabled.
func sandboxCSP(enableJavaScript bool) string {
	script := "script-src 'none'"
	if enableJavaScript {
		script = "script-src 'unsafe-inline'"
	}
	return "default-src 'none'; " + script + "; style-src 'unsafe-inline' data:; img-src data: blob:; " +
		"font-src data:; media-src data:; connect-src 'none'; frame-src 'none'; object-src 'none'; " +
		"base-uri 'none'; form-action 'none'"
}

func listenLoopback(ctx context.Context) (net.Listener, error) {
	var lc net.ListenConfig
	return lc.Listen(ctx, "tcp", "127.0.0.1:0")
}

// sandboxServer serves one HTML document on a random loopback path and doubles as a blocking
// forward proxy: every other request, including proxied absolute-form and CONNECT requests for
// other hosts, gets 403.
type sandboxServer struct {
	addr    string
	pageURL string
	stop    func()
}

func startSandboxServer(ctx context.Context, listen func(context.Context) (net.Listener, error), servePage bool, payload, csp string) (sandboxServer, error) {
	ln, err := listen(ctx)
	if err != nil {
		return sandboxServer{}, err
	}
	addr := ln.Addr().String()

	var tokenPath string
	if servePage {
		var tokenBytes [16]byte
		_, _ = rand.Read(tokenBytes[:])
		tokenPath = "/" + hex.EncodeToString(tokenBytes[:]) + ".html"
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !servePage || (req.Method != http.MethodGet && req.Method != http.MethodHead) || req.Host != addr || req.URL.Path != tokenPath || req.URL.RawQuery != "" {
			http.Error(w, "blocked by go-app-kit pdf sandbox", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		if csp != "" {
			w.Header().Set("Content-Security-Policy", csp)
		}
		_, _ = w.Write([]byte(payload))
	})

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()

	return sandboxServer{
		addr:    addr,
		pageURL: "http://" + addr + tokenPath,
		stop: func() {
			_ = srv.Close()
			_ = ln.Close()
		},
	}, nil
}

// validPageSize reports whether size is safe to place in the CSS @page rule:
// empty (meaning A4) or only letters, digits, dots, spaces and hyphens, so it
// can't close the <style> element or add CSS of its own.
func validPageSize(size string) bool {
	for i := 0; i < len(size); i++ {
		c := size[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == ' ' || c == '-' {
			continue
		}
		return false
	}
	return true
}

// indexASCIIFold returns the byte index of the first ASCII case-insensitive
// match of lowerSub (which must be lowercase ASCII) in s, or -1. Unlike
// strings.Index on strings.ToLower(s), the index is always valid for s, even
// when s holds characters whose lowercase form has a different byte length.
func indexASCIIFold(s, lowerSub string) int {
	n := len(lowerSub)
	for i := 0; i+n <= len(s); i++ {
		match := true
		for j := 0; j < n; j++ {
			c := s[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != lowerSub[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func injectChromiumPageCSS(rawHTML string, opts Options) string {
	pageSize := strings.TrimSpace(opts.PageSize)
	if pageSize == "" || !validPageSize(pageSize) {
		pageSize = "A4"
	}
	orientation := strings.ToLower(strings.TrimSpace(opts.Orientation))
	if orientation != "landscape" {
		orientation = "portrait"
	}

	var headInject strings.Builder
	fmt.Fprintf(&headInject,
		"<style>@page { size: %s %s; margin: %dmm %dmm %dmm %dmm; }</style>",
		pageSize, orientation, opts.MarginTop, opts.MarginRight, opts.MarginBottom, opts.MarginLeft,
	)
	if title := strings.TrimSpace(opts.Title); title != "" {
		fmt.Fprintf(&headInject, "<title>%s</title>", html.EscapeString(title))
	}

	if idx := indexASCIIFold(rawHTML, "</head>"); idx >= 0 {
		return rawHTML[:idx] + headInject.String() + rawHTML[idx:]
	}
	return "<!DOCTYPE html><html><head><meta charset=\"utf-8\">" + headInject.String() + "</head><body>" + rawHTML + "</body></html>"
}
