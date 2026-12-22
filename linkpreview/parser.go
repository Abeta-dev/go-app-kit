package linkpreview

import (
	"bytes"
	"html"
	"strings"
	"unicode"
)

const maxURLCandidates = 16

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

// extractHTMLMetadata performs a single-pass O(n) scan of HTML head metadata,
// skipping comments (including HTML5 short/bang comments), <script>, <style>,
// and inert <template> subtrees.
func extractHTMLMetadata(doc []byte) rawMetadata {
	var meta rawMetadata
	i := 0
	templateDepth := 0
	for i < len(doc) {
		lt := bytes.IndexByte(doc[i:], '<')
		if lt < 0 {
			break
		}
		i += lt
		if bytes.HasPrefix(doc[i:], commentOpen) {
			var cm commentMatcher
			end, closed := cm.advance(doc, i+len(commentOpen))
			if !closed {
				break
			}
			i = end
			continue
		}

		tagEnd := findTagEnd(doc, i)
		if tagEnd < 0 {
			break
		}
		nextPos, stop := processTag(&meta, doc, i, tagEnd, &templateDepth)
		if stop {
			break
		}
		i = nextPos
	}
	return meta
}

func processTag(meta *rawMetadata, doc []byte, tagStart, tagEnd int, templateDepth *int) (int, bool) {
	inner := doc[tagStart+1 : tagEnd]
	name, attrOffset, closing := readTagName(inner)
	nextPos := tagEnd + 1
	if name == "" {
		return nextPos, false
	}

	if closing {
		if name == "template" && *templateDepth > 0 {
			*templateDepth--
			return nextPos, false
		}
		return nextPos, name == "head" && *templateDepth == 0
	}

	return processOpeningTag(meta, doc, inner, name, attrOffset, nextPos, templateDepth)
}

func processOpeningTag(meta *rawMetadata, doc, inner []byte, name string, attrOffset, nextPos int, templateDepth *int) (int, bool) {
	switch name {
	case "body":
		return nextPos, *templateDepth == 0
	case "template":
		*templateDepth++
	case "script":
		return skipRawElement(doc, nextPos, "</script"), false
	case "style":
		return skipRawElement(doc, nextPos, "</style"), false
	case "title":
		if *templateDepth > 0 {
			return skipRawElement(doc, nextPos, "</title"), false
		}
		return extractTitleText(meta, doc, nextPos), false
	case "meta":
		if *templateDepth == 0 {
			meta.applyMetaTag(parseTagAttrs(inner[attrOffset:]))
		}
	case "link":
		if *templateDepth == 0 {
			meta.applyLinkTag(parseTagAttrs(inner[attrOffset:]))
		}
	}
	return nextPos, false
}

func findClosingTag(doc []byte, pos int, closePrefix string) (start, end int) {
	pLen := len(closePrefix)
	for {
		idx := indexASCIIFold(doc[pos:], closePrefix)
		if idx < 0 {
			return -1, -1
		}
		tagStart := pos + idx
		after := skipASCIIWhitespace(doc, tagStart+pLen)
		if after >= len(doc) {
			return tagStart, -1
		}
		if doc[after] == '>' {
			return tagStart, after + 1
		}
		pos = after
	}
}

func skipRawElement(doc []byte, pos int, closePrefix string) int {
	_, end := findClosingTag(doc, pos, closePrefix)
	if end < 0 {
		return len(doc)
	}
	return end
}

func extractTitleText(meta *rawMetadata, doc []byte, pos int) int {
	start, end := findClosingTag(doc, pos, "</title")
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
	var m tagEndMatcher
	if pos, found := m.advance(doc, start+1); found {
		return pos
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
	return sanitizeText(html.UnescapeString(raw), maxRunes)
}

func sanitizeText(raw string, maxRunes int) string {
	if raw == "" {
		return ""
	}
	valid := strings.ToValidUTF8(raw, "")
	var sb strings.Builder
	sb.Grow(min(len(valid), maxRunes*4))
	inSpace := true
	runeCount := 0
	for _, r := range valid {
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

func containsUnsafeTextRune(s string) bool {
	for _, r := range s {
		if isUnsafeTextRune(r) {
			return true
		}
	}
	return false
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
