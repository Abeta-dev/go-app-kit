package linkpreview

import (
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ExtractFirstURL extracts the first syntactically valid http:// or https:// URL
// from free-form prose. Trailing sentence punctuation (., ,, ;, :, !, ?, quotes)
// and unmatched closing delimiters (), [], {} are stripped while balanced
// parentheses and brackets inside the URL (such as Wikipedia article URLs) are
// preserved. Returns "" when no valid http/https URL is present.
func ExtractFirstURL(text string) string {
	for i := 0; i < len(text); {
		start, schemeLen := findNextHTTPScheme(text, i)
		if start < 0 {
			return ""
		}
		end := scanURLTokenEnd(text, start+schemeLen)
		candidate := trimURLTrailingPunctuation(text[start:end])
		if isValidExtractedURL(candidate) {
			return candidate
		}
		i = end
	}
	return ""
}

func findNextHTTPScheme(text string, from int) (start, schemeLen int) {
	const minSchemeLen = len("http://")
	for i := from; i+minSchemeLen <= len(text); i++ {
		if toLowerASCII(text[i]) != 'h' {
			continue
		}
		if i > 0 && isASCIILetterOrDigit(text[i-1]) {
			continue
		}
		if sLen := matchHTTPSchemePrefix(text[i:]); sLen > 0 {
			return i, sLen
		}
	}
	return -1, 0
}

func matchHTTPSchemePrefix(s string) int {
	if len(s) >= 7 &&
		toLowerASCII(s[0]) == 'h' &&
		toLowerASCII(s[1]) == 't' &&
		toLowerASCII(s[2]) == 't' &&
		toLowerASCII(s[3]) == 'p' {
		if s[4] == ':' && s[5] == '/' && s[6] == '/' {
			return 7
		}
		if len(s) >= 8 && toLowerASCII(s[4]) == 's' && s[5] == ':' && s[6] == '/' && s[7] == '/' {
			return 8
		}
	}
	return 0
}

func scanURLTokenEnd(text string, pos int) int {
	for pos < len(text) {
		r, size := utf8.DecodeRuneInString(text[pos:])
		if unicode.IsSpace(r) || isUnsafeTextRune(r) || isHardURLStopRune(r) {
			break
		}
		pos += size
	}
	return pos
}

func isHardURLStopRune(r rune) bool {
	return r == '<' || r == '>' || r == '"' || r == '`'
}

func trimURLTrailingPunctuation(raw string) string {
	s := raw
	for s != "" {
		r, size := utf8.DecodeLastRuneInString(s)
		if isTrailingURLPunctuation(r) {
			s = s[:len(s)-size]
			continue
		}
		if open, closeByte, isCloser := matchingOpenBracket(r); isCloser && isUnmatchedTrailingCloser(s, open, closeByte) {
			s = s[:len(s)-1]
			continue
		}
		break
	}
	return s
}

func isTrailingURLPunctuation(r rune) bool {
	switch r {
	case '.', ',', ';', ':', '!', '?', '\'', '\u2019', '\u201d', '\u00bb':
		return true
	default:
		return false
	}
}

func matchingOpenBracket(r rune) (open, closeByte byte, ok bool) {
	switch r {
	case ')':
		return '(', ')', true
	case ']':
		return '[', ']', true
	case '}':
		return '{', '}', true
	default:
		return 0, 0, false
	}
}

func isUnmatchedTrailingCloser(s string, open, closeByte byte) bool {
	depth := 0
	for i := 0; i < len(s)-1; i++ {
		switch s[i] {
		case open:
			depth++
		case closeByte:
			if depth > 0 {
				depth--
			}
		}
	}
	return depth == 0
}

func isValidExtractedURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	return (scheme == "http" || scheme == "https") && u.Hostname() != ""
}

func isASCIILetterOrDigit(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}
