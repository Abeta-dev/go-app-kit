package linkpreview

import (
	"net/url"
	"strconv"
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
	var lastMatched [3]int
	computed := false
	for s != "" {
		r, size := utf8.DecodeLastRuneInString(s)
		if isTrailingURLPunctuation(r) {
			s = s[:len(s)-size]
			continue
		}
		if pair, isCloser := closerBracketPair(r); isCloser {
			if !computed {
				lastMatched = computeLastMatchedClosers(s)
				computed = true
			}
			if len(s)-1 > lastMatched[pair] {
				s = s[:len(s)-1]
				continue
			}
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

func closerBracketPair(r rune) (int, bool) {
	switch r {
	case ')':
		return 0, true
	case ']':
		return 1, true
	case '}':
		return 2, true
	default:
		return 0, false
	}
}

func computeLastMatchedClosers(s string) [3]int {
	lastMatched := [3]int{-1, -1, -1}
	var depth [3]int
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth[0]++
		case ')':
			if depth[0] > 0 {
				depth[0]--
				lastMatched[0] = i
			}
		case '[':
			depth[1]++
		case ']':
			if depth[1] > 0 {
				depth[1]--
				lastMatched[1] = i
			}
		case '{':
			depth[2]++
		case '}':
			if depth[2] > 0 {
				depth[2]--
				lastMatched[2] = i
			}
		}
	}
	return lastMatched
}

func isValidExtractedURL(raw string) bool {
	if strings.ContainsRune(raw, '\\') {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Hostname() == "" {
		return false
	}
	if port := u.Port(); port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return false
		}
	}
	return true
}

func isASCIILetterOrDigit(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}
