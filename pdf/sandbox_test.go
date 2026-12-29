package pdf

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
)

// fakeChromium records the args of one Chromium invocation, writes a valid PDF, and lets the
// test act as the browser by calling fetch with the printed URL and the configured proxy.
func fakeChromium(t *testing.T, fetch func(target string, proxyAddr string)) (*ChromiumRenderer, *[]string) {
	t.Helper()
	var captured []string
	r := NewChromiumRenderer(
		WithChromiumBinary("/usr/bin/chromium"),
		WithChromiumCommandRunner(func(_ context.Context, _ string, args []string) ([]byte, error) {
			captured = append([]string(nil), args...)
			var outPath, proxyAddr string
			for _, a := range args {
				if strings.HasPrefix(a, "--print-to-pdf=") {
					outPath = strings.TrimPrefix(a, "--print-to-pdf=")
				}
				if strings.HasPrefix(a, "--proxy-server=http://") {
					proxyAddr = strings.TrimPrefix(a, "--proxy-server=http://")
				}
			}
			if fetch != nil {
				fetch(args[len(args)-1], proxyAddr)
			}
			return nil, os.WriteFile(outPath, []byte("%PDF-1.4 sandbox"), 0o600)
		}),
	)
	return r, &captured
}

func proxiedGet(t *testing.T, proxyAddr, target string) (int, error) {
	t.Helper()
	proxyURL, err := url.Parse("http://" + proxyAddr)
	if err != nil {
		t.Fatalf("parse proxy: %v", err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := client.Get(target) //nolint:noctx // loopback test proxy
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

func hasArg(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}

func hasArgPrefix(args []string, prefix string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, prefix) {
			return true
		}
	}
	return false
}

func TestChromiumRenderer_DefaultBlocksNetworkAndJavaScript(t *testing.T) {
	t.Parallel()

	var (
		pageStatus, metadataStatus, otherPathStatus, spoofedHostStatus, queryStatus int
		pageCSP, pageBody                                                           string
		connectErr                                                                  error
		postStatus                                                                  int
	)
	r, args := fakeChromium(t, func(target, proxyAddr string) {
		if proxyAddr == "" {
			t.Errorf("expected a sandbox proxy in the Chromium args")
			return
		}
		// The page itself loads through the proxy (loopback is not bypassed).
		proxyURL, _ := url.Parse("http://" + proxyAddr)
		client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
		resp, err := client.Get(target) //nolint:noctx // loopback test proxy
		if err != nil {
			t.Errorf("page fetch via proxy: %v", err)
			return
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		pageStatus, pageCSP, pageBody = resp.StatusCode, resp.Header.Get("Content-Security-Policy"), string(body)

		metadataStatus, _ = proxiedGet(t, proxyAddr, "http://169.254.169.254/latest/meta-data/")
		otherPathStatus, _ = proxiedGet(t, proxyAddr, "http://"+proxyAddr+"/other.html")
		tokenPath := target[strings.LastIndex(target, "/"):]
		spoofedHostStatus, _ = proxiedGet(t, proxyAddr, "http://internal.example"+tokenPath)
		queryStatus, _ = proxiedGet(t, proxyAddr, target+"?exfil=1")
		_, connectErr = proxiedGet(t, proxyAddr, "https://169.254.169.254/")

		postResp, err := http.Post(target, "text/plain", strings.NewReader("x")) //nolint:noctx,gosec // loopback test URL
		if err == nil {
			postStatus = postResp.StatusCode
			_ = postResp.Body.Close()
		}
	})

	html := `<html><head></head><body><img src="http://169.254.169.254/latest/meta-data/"><script>document.write("x")</script></body></html>`
	if _, err := Generate(html, WithRenderer(r)); err != nil {
		t.Fatalf("Generate: %v", err)
	}

	if pageStatus != http.StatusOK || !strings.Contains(pageBody, "169.254.169.254") {
		t.Fatalf("page not served through proxy: status=%d body=%q", pageStatus, pageBody)
	}
	if !strings.Contains(pageCSP, "default-src 'none'") || !strings.Contains(pageCSP, "script-src 'none'") {
		t.Fatalf("expected a blocking CSP, got %q", pageCSP)
	}
	for name, status := range map[string]int{
		"metadata": metadataStatus, "other path": otherPathStatus, "spoofed host": spoofedHostStatus, "query": queryStatus, "POST": postStatus,
	} {
		if status != http.StatusForbidden {
			t.Errorf("%s request: expected 403, got %d", name, status)
		}
	}
	if connectErr == nil {
		t.Errorf("expected CONNECT through the sandbox proxy to fail")
	}
	if !hasArg(*args, "--proxy-bypass-list=<-loopback>") || !hasArg(*args, "--blink-settings=scriptEnabled=false") {
		t.Fatalf("expected proxy bypass removal and scripts disabled, got %q", *args)
	}
}

func TestChromiumRenderer_OptInNetworkAndJavaScript(t *testing.T) {
	t.Parallel()

	var csp string
	r, args := fakeChromium(t, func(target, proxyAddr string) {
		if proxyAddr != "" {
			t.Errorf("did not expect a sandbox proxy, got %q", proxyAddr)
		}
		resp, err := http.Get(target) //nolint:noctx,gosec // loopback test URL
		if err != nil {
			t.Errorf("page fetch: %v", err)
			return
		}
		_ = resp.Body.Close()
		csp = resp.Header.Get("Content-Security-Policy")
	})
	if _, err := Generate("<p>trusted</p>", WithRenderer(r), WithNetworkAccess(true), WithJavaScript(true)); err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if csp != "" {
		t.Fatalf("expected no CSP when network access is enabled, got %q", csp)
	}
	if hasArgPrefix(*args, "--proxy-server=") || hasArgPrefix(*args, "--blink-settings=") {
		t.Fatalf("expected no sandbox flags, got %q", *args)
	}
}

func TestChromiumRenderer_JavaScriptWithoutNetwork(t *testing.T) {
	t.Parallel()

	var csp string
	r, args := fakeChromium(t, func(target, _ string) {
		resp, err := http.Get(target) //nolint:noctx,gosec // loopback test URL
		if err != nil {
			t.Errorf("page fetch: %v", err)
			return
		}
		_ = resp.Body.Close()
		csp = resp.Header.Get("Content-Security-Policy")
	})
	if _, err := Generate("<p>charts</p>", WithRenderer(r), WithJavaScript(true)); err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if !strings.Contains(csp, "script-src 'unsafe-inline'") || !strings.Contains(csp, "connect-src 'none'") {
		t.Fatalf("expected inline scripts allowed but network still blocked, got %q", csp)
	}
	if !hasArgPrefix(*args, "--proxy-server=") || hasArgPrefix(*args, "--blink-settings=") {
		t.Fatalf("expected proxy but no script blocking, got %q", *args)
	}
}

func TestChromiumRenderer_LocalFileModeStillBlocksNetwork(t *testing.T) {
	t.Parallel()

	var metadataStatus int
	r, args := fakeChromium(t, func(target, proxyAddr string) {
		if !strings.HasPrefix(target, "file://") {
			t.Errorf("expected file:// target, got %q", target)
		}
		if proxyAddr == "" {
			t.Errorf("expected a sandbox proxy in local file mode")
			return
		}
		metadataStatus, _ = proxiedGet(t, proxyAddr, "http://169.254.169.254/latest/meta-data/")
	})
	if _, err := r.Render("<p>local</p>", Options{EnableLocalFileAccess: true}); err != nil {
		t.Fatalf("Render: %v", err)
	}
	if metadataStatus != http.StatusForbidden {
		t.Fatalf("expected metadata request to be refused, got %d", metadataStatus)
	}
	if !hasArg(*args, "--allow-file-access-from-files") {
		t.Fatalf("expected local file flag, got %q", *args)
	}

	rOpen, openArgs := fakeChromium(t, nil)
	if _, err := rOpen.Render("<p>local</p>", Options{EnableLocalFileAccess: true, EnableNetworkAccess: true}); err != nil {
		t.Fatalf("Render with network: %v", err)
	}
	if hasArgPrefix(*openArgs, "--proxy-server=") {
		t.Fatalf("did not expect a proxy with network access enabled, got %q", *openArgs)
	}

	simErr := errors.New("listen failed")
	rFail, _ := fakeChromium(t, nil)
	rFail.listenLoopback = func(context.Context) (net.Listener, error) { return nil, simErr }
	if _, err := rFail.Render("<p>x</p>", Options{EnableLocalFileAccess: true}); !errors.Is(err, simErr) ||
		!strings.Contains(err.Error(), "sandbox proxy") {
		t.Fatalf("expected sandbox proxy listen error, got %v", err)
	}
}

func TestGenerate_DefaultRendererIsSandboxedChromium(t *testing.T) { //nolint:paralleltest // swaps the package-level default renderer factory
	var built []*ChromiumRenderer
	var captured *[]string
	var blockedStatus int
	reset := SetDefaultRendererFactoryForTesting(func(maxConcurrency int) Renderer {
		r, args := fakeChromium(t, func(target, proxyAddr string) {
			if proxyAddr == "" {
				return
			}
			code, err := proxiedGet(t, proxyAddr, "http://169.254.169.254/latest/meta-data/")
			if err != nil {
				t.Errorf("proxied metadata fetch: %v", err)
			}
			blockedStatus = code
		})
		if maxConcurrency != DefaultMaxConcurrency {
			t.Errorf("expected DefaultMaxConcurrency, got %d", maxConcurrency)
		}
		built = append(built, r)
		captured = args
		return r
	})
	defer reset()

	buf, err := Generate("<p>untrusted <img src=\"http://169.254.169.254/\"></p>")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if !strings.HasPrefix(buf.String(), "%PDF-") {
		t.Fatalf("expected PDF bytes, got %q", buf.String())
	}
	if len(built) != 1 || built[0].maxConcurrency != DefaultMaxConcurrency {
		t.Fatalf("expected one default ChromiumRenderer with DefaultMaxConcurrency, got %+v", built)
	}
	args := *captured
	if !hasArgPrefix(args, "--proxy-server=http://127.0.0.1:") || !hasArg(args, "--proxy-bypass-list=<-loopback>") ||
		!hasArg(args, "--blink-settings=scriptEnabled=false") || hasArg(args, "--allow-file-access-from-files") {
		t.Fatalf("default renderer must block network, JavaScript and local files, got %q", args)
	}
	if blockedStatus != http.StatusForbidden {
		t.Fatalf("default renderer proxy must refuse metadata fetches with 403, got %d", blockedStatus)
	}

	// The default renderer is shared across calls, so its concurrency bound holds process-wide.
	if _, err := Generate("<p>again</p>"); err != nil {
		t.Fatalf("Generate again: %v", err)
	}
	if len(built) != 1 {
		t.Fatalf("expected the default renderer to be reused, built %d", len(built))
	}

	// Opting in removes the sandbox flags.
	if _, err := Generate("<p>trusted</p>", WithNetworkAccess(true), WithJavaScript(true)); err != nil {
		t.Fatalf("Generate opt-in: %v", err)
	}
	args = *captured
	if hasArgPrefix(args, "--proxy-server=") || hasArg(args, "--blink-settings=scriptEnabled=false") {
		t.Fatalf("expected no sandbox flags with opt-in, got %q", args)
	}
}
