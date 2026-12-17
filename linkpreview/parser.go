package linkpreview

import (
	"bytes"
	"errors"
	"html"
	"io"
	"strings"
	"unicode"
)

var commentOpen = []byte("<!--")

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

// readHeadBounded reads up to maxBytes from r, stopping early as soon as </head>
// is encountered so large HTML bodies are never downloaded unnecessarily.
func readHeadBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	const closeHead = "</head>"
	initCap := int(min(maxBytes, 8*1024))
	buf := make([]byte, 0, initCap)
	var chunk [4096]byte

	for int64(len(buf)) < maxBytes {
		remaining := maxBytes - int64(len(buf))
		toRead := chunk[:min(int64(len(chunk)), remaining)]
		n, err := r.Read(toRead)
		if n > 0 {
			prevLen := len(buf)
			buf = append(buf, toRead[:n]...)
			scanStart := max(0, prevLen-len(closeHead))
			if idx := indexASCIIFold(buf[scanStart:], closeHead); idx >= 0 {
				return buf[:scanStart+idx+len(closeHead)], nil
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
			end := indexASCIIFold(doc[i+len(commentOpen):], "-->")
			if end < 0 {
				break
			}
			i += len(commentOpen) + end + 3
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
		return skipRawElement(doc, nextPos, "</script>"), false
	case "style":
		return skipRawElement(doc, nextPos, "</style>"), false
	case "title":
		return extractTitleText(meta, doc, nextPos), false
	case "meta":
		meta.applyMetaTag(parseTagAttrs(inner[attrOffset:]))
	case "link":
		meta.applyLinkTag(parseTagAttrs(inner[attrOffset:]))
	}
	return nextPos, false
}

func skipRawElement(doc []byte, pos int, closeTag string) int {
	end := indexASCIIFold(doc[pos:], closeTag)
	if end < 0 {
		return len(doc)
	}
	return pos + end + len(closeTag)
}

func extractTitleText(meta *rawMetadata, doc []byte, pos int) int {
	const closeTitle = "</title>"
	end := indexASCIIFold(doc[pos:], closeTitle)
	if end < 0 {
		return len(doc)
	}
	if meta.htmlTitle == "" {
		meta.htmlTitle = string(doc[pos : pos+end])
	}
	return pos + end + len(closeTitle)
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
		m.ogImages = append(m.ogImages, content)
	case "twitter:image", "twitter:image:src":
		m.twitterImages = append(m.twitterImages, content)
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
			m.icons = append(m.icons, href)
		case "apple-touch-icon", "apple-touch-icon-precomposed":
			m.appleIcons = append(m.appleIcons, href)
		}
	}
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
			if !inSpace {
				inSpace = true
			}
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
