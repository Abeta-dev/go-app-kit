package linkpreview

import (
	"strings"
	"testing"
)

func TestExtractFirstURL(t *testing.T) {
	tests := []struct {
		name string
		text string
		want string
	}{
		{
			name: "empty string",
			text: "",
			want: "",
		},
		{
			name: "no url in prose",
			text: "Hello world! Check out example.com without scheme.",
			want: "",
		},
		{
			name: "non-http schemes ignored",
			text: "Use ftp://files.example.com or javascript:alert(1) or mailto:a@b.com",
			want: "",
		},
		{
			name: "simple https url",
			text: "Check out https://example.com/articles/go today",
			want: "https://example.com/articles/go",
		},
		{
			name: "simple http url",
			text: "Legacy link http://example.com/index.html works",
			want: "http://example.com/index.html",
		},
		{
			name: "uppercase scheme preserved",
			text: "Read HTTPS://Example.com/News!",
			want: "HTTPS://Example.com/News",
		},
		{
			name: "trailing sentence punctuation stripped",
			text: "See https://example.com/release.,;:!? right now",
			want: "https://example.com/release",
		},
		{
			name: "trailing ellipsis stripped",
			text: "More at https://example.com/docs...",
			want: "https://example.com/docs",
		},
		{
			name: "wikipedia url with balanced parentheses preserved",
			text: "Learn Go at https://en.wikipedia.org/wiki/Go_(programming_language).",
			want: "https://en.wikipedia.org/wiki/Go_(programming_language)",
		},
		{
			name: "parenthesized wikipedia url trims outer paren only",
			text: "Go (see https://en.wikipedia.org/wiki/Go_(programming_language)).",
			want: "https://en.wikipedia.org/wiki/Go_(programming_language)",
		},
		{
			name: "nested balanced parentheses preserved",
			text: "Ref (https://example.com/a_(b_(c)))!",
			want: "https://example.com/a_(b_(c))",
		},
		{
			name: "multiple balanced paren groups with trailing unmatched",
			text: "Link: (https://example.com/path?a=(1)&b=(2))",
			want: "https://example.com/path?a=(1)&b=(2)",
		},
		{
			name: "markdown link strips closing paren",
			text: "Check [Go HTTP](https://pkg.go.dev/net/http) and [Other](https://example.org)",
			want: "https://pkg.go.dev/net/http",
		},
		{
			name: "brackets and braces unbalanced stripped",
			text: "Wrapped [https://example.com/a] and {https://example.com/b}",
			want: "https://example.com/a",
		},
		{
			name: "curly braces unbalanced stripped",
			text: "JSON-like {https://example.com/item}",
			want: "https://example.com/item",
		},
		{
			name: "balanced square brackets preserved",
			text: "Query https://example.com/items?filter=[go].",
			want: "https://example.com/items?filter=[go]",
		},
		{
			name: "balanced ipv6 host brackets preserved",
			text: "IPv6 https://[2001:db8::1]:8080/status.",
			want: "https://[2001:db8::1]:8080/status",
		},
		{
			name: "single and smart quotes stripped",
			text: "Quoted 'https://example.com/quoted'\u201d\u2019\u00bb.",
			want: "https://example.com/quoted",
		},
		{
			name: "double quotes angle brackets and backticks stop scan",
			text: `HTML "<https://example.com/in-angles>" and ` + "`https://example.com/two`",
			want: "https://example.com/in-angles",
		},
		{
			name: "internal apostrophe preserved",
			text: "Read https://en.wikipedia.org/wiki/O'Brien, great article!",
			want: "https://en.wikipedia.org/wiki/O'Brien",
		},
		{
			name: "port preserved while trailing colon stripped",
			text: "Server https://example.com:8443/api: ready",
			want: "https://example.com:8443/api",
		},
		{
			name: "trailing colon after host stripped",
			text: "See https://example.com: great site",
			want: "https://example.com",
		},
		{
			name: "word boundary skips prefixed non-scheme",
			text: "Ignore nothttp://fake.example.com and myhttps://bad.example.com; use https://real.example.com/ok",
			want: "https://real.example.com/ok",
		},
		{
			name: "skips empty-host and malformed url to find next valid url",
			text: "Broken http:// and https://... and https://example.com/bad%ZZ then https://valid.example.com/page!",
			want: "https://valid.example.com/page",
		},
		{
			name: "only empty scheme at end returns empty",
			text: "Just http://",
			want: "",
		},
		{
			name: "stops at bidi or control characters",
			text: "URL https://example.com/clean\u202espoof.exe",
			want: "https://example.com/clean",
		},
		{
			name: "first of multiple urls returned",
			text: "First https://first.example.com/1 then https://second.example.com/2",
			want: "https://first.example.com/1",
		},
		{
			name: "balanced curly braces preserved and unmatched trailing brace stripped",
			text: "Template {https://example.com/items/{id}}.",
			want: "https://example.com/items/{id}",
		},
		{
			name: "skips backslash and out-of-range ports to find next valid url",
			text: `Bad https://foo\bar/x and https://example.com:99999/bad and https://example.com:0/bad then https://valid.example.com:443/ok`,
			want: "https://valid.example.com:443/ok",
		},
		{
			name: "linear O(n) pathological trailing closers stripped quickly",
			text: "Pathological https://example.com/ok" + strings.Repeat(")", 50_000),
			want: "https://example.com/ok",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ExtractFirstURL(tc.text); got != tc.want {
				t.Fatalf("ExtractFirstURL(%q) = %q, want %q", tc.text, got, tc.want)
			}
		})
	}
}

func FuzzExtractFirstURL(f *testing.F) {
	seeds := []string{
		"",
		"Check https://en.wikipedia.org/wiki/Go_(programming_language).",
		"(https://example.com/a_(b_(c)))!",
		"http:// https://... https://example.com/bad%ZZ https://ok.example.com",
		"nothttp://a.com <https://b.com> [c](https://c.com/x)",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		got := ExtractFirstURL(text)
		if got != "" && !isValidExtractedURL(got) {
			t.Fatalf("ExtractFirstURL(%q) returned invalid URL %q", text, got)
		}
	})
}

func BenchmarkExtractFirstURL(b *testing.B) {
	prose := "Read the reference article (https://en.wikipedia.org/wiki/Go_(programming_language)) and follow-up https://example.com/docs."
	b.ReportAllocs()
	for b.Loop() {
		_ = ExtractFirstURL(prose)
	}
}
