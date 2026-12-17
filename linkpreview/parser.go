package linkpreview

import (
	"bytes"
	"errors"
	"html"
	"io"
	"strings"
	"unicode"
)

const maxURLCandidates = 16

var (
	commentOpen  = []byte("<!--")
	commentClose = []byte("-->")
)

type rawMetadata struct {
	ogTitle       string
	twitterTitle  string
	htmlTitle     string
	ogDesc        string
	twitterDesc   string
	metaDesc      string
	ogImages      []string
	twitterImages []string
	ogSiteName    string
	appName       string
	canonicalLink string
	ogURL         string
	icons         []string
	appleIcons    []string
}

type attrKV struct {
	key string
	val string
}

type headScanState uint8

const (
	headStateNormal headScanState = iota
	headStateComment
	headStateScript
	headStateStyle
	headStateTitle
)

type headEndScanner struct {
	state headScanState
	pos   int
}

// readHeadBounded reads up to maxBytes from r, stopping early as soon as a real
// </head> (or <body>) tag is encountered outside comments, <script>, <style>,
// and <title> blocks so large HTML bodies are never downloaded unnecessarily.
func readHeadBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	initCap := int(min(maxBytes, 8*1024))
	buf := make([]byte, 0, initCap)
	var chunk [4096]byte
	var scanner headEndScanner

	for int64(len(buf)) < maxBytes {
		remaining := maxBytes - int64(len(buf))
		toRead := chunk[:min(int64(len(chunk)), remaining)]
		n, err := r.Read(toRead)
		if n > 0 {
			buf = append(buf, toRead[:n]...)
			if end := scanner.scan(buf); end >= 0 {
				return buf[:end], nil
			}
		}
		if errors.Is(err, io.EOF) {
			return buf, nil
		}
		if err != nil {
			return nil, err
		}
	}
	return buf, nil
}

func (s *headEndScanner) scan(buf []byte) int {
	for s.pos < len(buf) {
		switch s.state {
		case headStateComment:
			if !s.advanceComment(buf) {
				return -1
			}
		case headStateScript:
			if !s.advanceRaw(buf, "</script") {
				return -1
			}
		case headStateStyle:
			if !s.advanceRaw(buf, "</style") {
				return -1
			}
		case headStateTitle:
			if !s.advanceRaw(buf, "</title") {
				return -1
			}
		default:
			done, end := s.scanNormal(buf)
			if done {
				return end
			}
		}
	}
	return -1
}

func (s *headEndScanner) advanceComment(buf []byte) bool {
	if idx := bytes.Index(buf[s.pos:], commentClose); idx >= 0 {
		s.pos += idx + len(commentClose)
		s.state = headStateNormal
		return true
	}
	s.pos = max(s.pos, len(buf)-(len(commentClose)-1))
	return false
}

func (s *headEndScanner) advanceRaw(buf []byte, closePrefix string) bool {
	start, end, incomplete := findClosingTag(buf, s.pos, closePrefix)
	if end >= 0 {
		s.pos = end
		s.state = headStateNormal
		return true
	}
	if incomplete {
		s.pos = start
		return false
	}
	s.pos = max(s.pos, len(buf)-(len(closePrefix)-1))
	return false
}

func (s *headEndScanner) scanNormal(buf []byte) (done bool, end int) {
	lt := bytes.IndexByte(buf[s.pos:], '<')
	if lt < 0 {
		s.pos = len(buf)
		return false, -1
	}
	s.pos += lt
	if len(buf)-s.pos < len(commentOpen) {
		return true, -1
	}
	if bytes.HasPrefix(buf[s.pos:], commentOpen) {
		s.pos += len(commentOpen)
		s.state = headStateComment
		return false, -1
	}
	tagEnd := findTagEnd(buf, s.pos)
	if tagEnd < 0 {
		return true, -1
	}
	name, _, closing := readTagName(buf[s.pos+1 : tagEnd])
	s.pos = tagEnd + 1
	if closing {
		if name == "head" {
			return true, s.pos
		}
		return false, -1
	}
	switch name {
	case "body":
		return true, s.pos
	case "script":
		s.state = headStateScript
	case "style":
		s.state = headStateStyle
	case "title":
		s.state = headStateTitle
	}
	return false, -1
}

// extractHTMLMetadata performs a single-pass O(n) scan of HTML head metadata.
func extractHTMLMetadata(doc []byte) rawMetadata {
	var meta rawMetadata
	i := 0
	for i < len(doc) {
		lt := bytes.IndexByte(doc[i:], '<')
		if lt < 0 {
			break
		}
		i += lt
		if bytes.HasPrefix(doc[i:], commentOpen) {
			end := bytes.Index(doc[i+len(commentOpen):], commentClose)
			if end < 0 {
				break
			}
			i += len(commentOpen) + end + len(commentClose)
			continue
		}

		tagEnd := findTagEnd(doc, i)
		if tagEnd < 0 {
			break
		}
		nextPos, stop := processTag(&meta, doc, i, tagEnd)
		if stop {
			break
		}
		i = nextPos
	}
	return meta
}

func processTag(meta *rawMetadata, doc []byte, tagStart, tagEnd int) (int, bool) {
	inner := doc[tagStart+1 : tagEnd]
	name, attrOffset, closing := readTagName(inner)
	nextPos := tagEnd + 1
	if name == "" {
		return nextPos, false
	}

	if closing {
		return nextPos, name == "head"
	}

	switch name {
	case "body":
		return nextPos, true
	case "script":
		return skipRawElement(doc, nextPos, "</script"), false
	case "style":
		return skipRawElement(doc, nextPos, "</style"), false
	case "title":
		return extractTitleText(meta, doc, nextPos), false
	case "meta":
		meta.applyMetaTag(parseTagAttrs(inner[attrOffset:]))
	case "link":
		meta.applyLinkTag(parseTagAttrs(inner[attrOffset:]))
	}
	return nextPos, false
}

func findClosingTag(doc []byte, pos int, closePrefix string) (start, end int, incomplete bool) {
	pLen := len(closePrefix)
	for {
		idx := indexASCIIFold(doc[pos:], closePrefix)
		if idx < 0 {
			return -1, -1, false
		}
		tagStart := pos + idx
		after := skipASCIIWhitespace(doc, tagStart+pLen)
		if after >= len(doc) {
			return tagStart, -1, true
		}
		if doc[after] == '>' {
			return tagStart, after + 1, false
		}
		pos = tagStart + pLen
	}
}

func skipRawElement(doc []byte, pos int, closePrefix string) int {
	_, end, _ := findClosingTag(doc, pos, closePrefix)
	if end < 0 {
		return len(doc)
	}
	return end
}

func extractTitleText(meta *rawMetadata, doc []byte, pos int) int {
	start, end, _ := findClosingTag(doc, pos, "</title")
	if end < 0 {
		return len(doc)
	}
	if meta.htmlTitle == "" {
		meta.htmlTitle = string(doc[pos:start])
	}
	return end
}

func (m *rawMetadata) applyMetaTag(attrs []attrKV) {
	content := strings.TrimSpace(getAttr(attrs, "content"))
	if content == "" {
		return
	}
	key := strings.ToLower(strings.TrimSpace(getAttr(attrs, "property")))
	if key == "" {
		key = strings.ToLower(strings.TrimSpace(getAttr(attrs, "name")))
	}
	switch key {
	case "og:title":
		setIfEmpty(&m.ogTitle, content)
	case "twitter:title":
		setIfEmpty(&m.twitterTitle, content)
	case "og:description":
		setIfEmpty(&m.ogDesc, content)
	case "twitter:description":
		setIfEmpty(&m.twitterDesc, content)
	case "description":
		setIfEmpty(&m.metaDesc, content)
	case "og:image", "og:image:secure_url", "og:image:url":
		m.ogImages = appendBounded(m.ogImages, content)
	case "twitter:image", "twitter:image:src":
		m.twitterImages = appendBounded(m.twitterImages, content)
	case "og:site_name":
		setIfEmpty(&m.ogSiteName, content)
	case "application-name":
		setIfEmpty(&m.appName, content)
	case "og:url":
		setIfEmpty(&m.ogURL, content)
	}
}

func (m *rawMetadata) applyLinkTag(attrs []attrKV) {
	href := strings.TrimSpace(getAttr(attrs, "href"))
	if href == "" {
		return
	}
	relTokens := strings.Fields(strings.ToLower(getAttr(attrs, "rel")))
	for _, tok := range relTokens {
		switch tok {
		case "canonical":
			setIfEmpty(&m.canonicalLink, href)
		case "icon":
			m.icons = appendBounded(m.icons, href)
		case "apple-touch-icon", "apple-touch-icon-precomposed":
			m.appleIcons = appendBounded(m.appleIcons, href)
		}
	}
}

func appendBounded(dst []string, val string) []string {
	if len(dst) >= maxURLCandidates {
		return dst
	}
	return append(dst, val)
}

func setIfEmpty(dst *string, val string) {
	if *dst == "" {
		*dst = val
	}
}

func findTagEnd(doc []byte, start int) int {
	var quote byte
	for i := start + 1; i < len(doc); i++ {
		b := doc[i]
		if quote != 0 {
			if b == quote {
				quote = 0
			}
			continue
		}
		if b == '"' || b == '\'' {
			quote = b
			continue
		}
		if b == '>' {
			return i
		}
	}
	return -1
}

func readTagName(inner []byte) (name string, attrOffset int, closing bool) {
	i := skipASCIIWhitespace(inner, 0)
	if i < len(inner) && inner[i] == '/' {
		closing = true
		i = skipASCIIWhitespace(inner, i+1)
	}
	start := i
	for i < len(inner) && isTagNameByte(inner[i]) {
		i++
	}
	if i == start {
		return "", i, closing
	}
	return asciiLowerString(inner[start:i]), i, closing
}

func parseTagAttrs(raw []byte) []attrKV {
	attrs := make([]attrKV, 0, 4)
	i := 0
	for i < len(raw) {
		i = skipASCIIWhitespace(raw, i)
		if i >= len(raw) {
			break
		}
		if raw[i] == '/' {
			i++
			continue
		}
		nameStart := i
		for i < len(raw) && !isASCIIWhitespace(raw[i]) && raw[i] != '=' && raw[i] != '/' {
			i++
		}
		if i == nameStart {
			i++
			continue
		}
		key := asciiLowerString(raw[nameStart:i])
		val, nextIdx := readAttrValue(raw, i)
		attrs = append(attrs, attrKV{key: key, val: val})
		i = nextIdx
	}
	return attrs
}

func readAttrValue(raw []byte, pos int) (val string, nextIdx int) {
	i := skipASCIIWhitespace(raw, pos)
	if i >= len(raw) || raw[i] != '=' {
		return "", i
	}
	i = skipASCIIWhitespace(raw, i+1)
	if i >= len(raw) {
		return "", i
	}
	if raw[i] == '"' || raw[i] == '\'' {
		quote := raw[i]
		i++
		valStart := i
		for i < len(raw) && raw[i] != quote {
			i++
		}
		val = string(raw[valStart:i])
		if i < len(raw) {
			i++
		}
		return val, i
	}
	valStart := i
	for i < len(raw) && !isASCIIWhitespace(raw[i]) {
		i++
	}
	return string(raw[valStart:i]), i
}

func getAttr(attrs []attrKV, key string) string {
	for _, a := range attrs {
		if a.key == key {
			return a.val
		}
	}
	return ""
}

func normalizeText(raw string, maxRunes int) string {
	if raw == "" {
		return ""
	}
	unescaped := strings.ToValidUTF8(html.UnescapeString(raw), "")
	var sb strings.Builder
	sb.Grow(min(len(unescaped), maxRunes*4))
	inSpace := true
	runeCount := 0
	for _, r := range unescaped {
		if unicode.IsSpace(r) {
			inSpace = true
			continue
		}
		if isUnsafeTextRune(r) {
			continue
		}
		if sb.Len() > 0 && inSpace {
			if runeCount+2 > maxRunes {
				break
			}
			sb.WriteByte(' ')
			runeCount++
		}
		if runeCount >= maxRunes {
			break
		}
		sb.WriteRune(r)
		runeCount++
		inSpace = false
	}
	return sb.String()
}

func isUnsafeTextRune(r rune) bool {
	if unicode.IsControl(r) {
		return true
	}
	return r == 0x061C ||
		r == 0x200E ||
		r == 0x200F ||
		(r >= 0x202A && r <= 0x202E) ||
		(r >= 0x2066 && r <= 0x2069)
}

// indexASCIIFold finds needleLower (which must already be lowercase ASCII) in
// haystack using case-insensitive ASCII matching without allocating.
func indexASCIIFold(haystack []byte, needleLower string) int {
	nLen := len(needleLower)
	if len(haystack) < nLen {
		return -1
	}
	limit := len(haystack) - nLen
	first := needleLower[0]
	for i := 0; i <= limit; i++ {
		if toLowerASCII(haystack[i]) != first {
			continue
		}
		match := true
		for j := 1; j < nLen; j++ {
			if toLowerASCII(haystack[i+j]) != needleLower[j] {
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

func skipASCIIWhitespace(b []byte, i int) int {
	for i < len(b) && isASCIIWhitespace(b[i]) {
		i++
	}
	return i
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f'
}

func isTagNameByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == ':'
}

func toLowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func asciiLowerString(b []byte) string {
	var stack [32]byte
	var buf []byte
	if len(b) <= len(stack) {
		buf = stack[:len(b)]
	} else {
		buf = make([]byte, len(b))
	}
	for i, c := range b {
		buf[i] = toLowerASCII(c)
	}
	return string(buf)
}
