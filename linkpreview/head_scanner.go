package linkpreview

import (
	"bytes"
	"errors"
	"io"
)

var commentOpen = []byte("<!--")

type headScanState uint8

const (
	headStateNormal headScanState = iota
	headStateOpenLT
	headStateTag
	headStateComment
	headStateRaw
)

type headEndScanner struct {
	state         headScanState
	pos           int
	tagStart      int
	templateDepth int
	rawTarget     string
	comment       commentMatcher
	tag           tagEndMatcher
	raw           rawCloseMatcher
}

// readHeadBounded reads up to maxBytes from r, stopping early as soon as a real
// </head> (or <body>) tag is encountered outside comments, <script>, <style>,
// <title>, and inert <template> blocks. Every buffered byte is scanned strictly
// once (O(n)) even when upstream trickles 1-byte or 64-byte TCP segments.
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
		case headStateNormal:
			s.advanceNormal(buf)
		case headStateOpenLT:
			if !s.advanceOpenLT(buf) {
				return -1
			}
		case headStateTag:
			if done, end := s.advanceTag(buf); done {
				return end
			}
		case headStateComment:
			if !s.advanceComment(buf) {
				return -1
			}
		case headStateRaw:
			if !s.advanceRaw(buf) {
				return -1
			}
		}
	}
	return -1
}

func (s *headEndScanner) advanceNormal(buf []byte) {
	lt := bytes.IndexByte(buf[s.pos:], '<')
	if lt < 0 {
		s.pos = len(buf)
		return
	}
	s.tagStart = s.pos + lt
	s.pos = s.tagStart + 1
	s.state = headStateOpenLT
}

func (s *headEndScanner) advanceOpenLT(buf []byte) bool {
	avail := buf[s.tagStart:]
	if len(avail) < len(commentOpen) {
		if bytes.HasPrefix(commentOpen, avail) {
			s.pos = len(buf)
			return false
		}
		s.enterTag()
		return true
	}
	if bytes.HasPrefix(avail, commentOpen) {
		s.state = headStateComment
		s.comment = commentMatcher{}
		s.pos = s.tagStart + len(commentOpen)
		return true
	}
	s.enterTag()
	return true
}

func (s *headEndScanner) enterTag() {
	s.state = headStateTag
	s.tag = tagEndMatcher{}
	s.pos = s.tagStart + 1
}

func (s *headEndScanner) enterRaw(target string) {
	s.state = headStateRaw
	s.rawTarget = target
	s.raw = rawCloseMatcher{}
}

func (s *headEndScanner) advanceComment(buf []byte) bool {
	nextPos, closed := s.comment.advance(buf, s.pos)
	s.pos = nextPos
	if !closed {
		return false
	}
	s.state = headStateNormal
	return true
}

func (s *headEndScanner) advanceRaw(buf []byte) bool {
	nextPos, closed := s.raw.advance(buf, s.pos, s.rawTarget)
	s.pos = nextPos
	if !closed {
		return false
	}
	s.state = headStateNormal
	return true
}

func (s *headEndScanner) advanceTag(buf []byte) (done bool, end int) {
	nextPos, closed := s.tag.advance(buf, s.pos)
	if !closed {
		s.pos = nextPos
		return true, -1
	}
	name, _, closing := readTagName(buf[s.tagStart+1 : nextPos])
	s.pos = nextPos + 1
	s.state = headStateNormal
	return s.applyTagTransition(name, closing)
}

func (s *headEndScanner) applyTagTransition(name string, closing bool) (done bool, end int) {
	if closing {
		if name == "template" && s.templateDepth > 0 {
			s.templateDepth--
		} else if name == "head" && s.templateDepth == 0 {
			return true, s.pos
		}
		return false, -1
	}
	switch name {
	case "body":
		if s.templateDepth == 0 {
			return true, s.pos
		}
	case "template":
		s.templateDepth++
	case "script":
		s.enterRaw("</script")
	case "style":
		s.enterRaw("</style")
	case "title":
		s.enterRaw("</title")
	}
	return false, -1
}

const (
	commentStageStart uint8 = iota
	commentStageStartDash
	commentStageData
	commentStageDash1
	commentStageEnd
	commentStageEndBang
)

// commentMatcher incrementally matches HTML5 comment terminators including
// short comments (<!-->, <!--->), standard (-->, --->), and bang (--!>).
type commentMatcher struct {
	stage uint8
}

func (m *commentMatcher) advance(buf []byte, pos int) (int, bool) {
	for pos < len(buf) {
		if m.stage == commentStageData {
			idx := bytes.IndexByte(buf[pos:], '-')
			if idx < 0 {
				return len(buf), false
			}
			pos += idx + 1
			m.stage = commentStageDash1
			continue
		}
		b := buf[pos]
		pos++
		if m.stepByte(b) {
			return pos, true
		}
	}
	return pos, false
}

func (m *commentMatcher) stepByte(b byte) bool {
	if b == '>' && m.stage != commentStageDash1 {
		return true
	}
	switch m.stage {
	case commentStageStart:
		m.stage = pickStage(b == '-', commentStageStartDash, commentStageData)
	case commentStageStartDash, commentStageDash1:
		m.stage = pickStage(b == '-', commentStageEnd, commentStageData)
	case commentStageEnd:
		if b == '!' {
			m.stage = commentStageEndBang
		} else if b != '-' {
			m.stage = commentStageData
		}
	case commentStageEndBang:
		m.stage = pickStage(b == '-', commentStageDash1, commentStageData)
	}
	return false
}

func pickStage(cond bool, yes, no uint8) uint8 {
	if cond {
		return yes
	}
	return no
}

type tagAttrState uint8

const (
	tagStateName tagAttrState = iota
	tagStateBeforeAttr
	tagStateAttrName
	tagStateAfterAttrName
	tagStateBeforeAttrVal
	tagStateUnquotedVal
	tagStateQuotedVal
)

// tagEndMatcher incrementally finds the closing '>' of an HTML tag while only
// entering quote mode immediately after '=' (optional whitespace), so apostrophes
// or quotes inside unquoted attribute values (e.g. content=O'Brien) stay literal.
type tagEndMatcher struct {
	state tagAttrState
	quote byte
}

func (m *tagEndMatcher) advance(buf []byte, pos int) (int, bool) {
	for pos < len(buf) {
		if m.state == tagStateQuotedVal {
			idx := bytes.IndexByte(buf[pos:], m.quote)
			if idx < 0 {
				return len(buf), false
			}
			pos += idx + 1
			m.state = tagStateBeforeAttr
			m.quote = 0
			continue
		}
		b := buf[pos]
		if b == '>' {
			return pos, true
		}
		m.stepUnquoted(b)
		pos++
	}
	return pos, false
}

func (m *tagEndMatcher) stepUnquoted(b byte) {
	if isASCIIWhitespace(b) {
		switch m.state {
		case tagStateName, tagStateUnquotedVal:
			m.state = tagStateBeforeAttr
		case tagStateAttrName:
			m.state = tagStateAfterAttrName
		}
		return
	}
	switch m.state {
	case tagStateBeforeAttr:
		if b != '/' {
			m.state = tagStateAttrName
		}
	case tagStateAttrName, tagStateAfterAttrName:
		if b == '=' {
			m.state = tagStateBeforeAttrVal
		} else {
			m.state = tagStateAttrName
		}
	case tagStateBeforeAttrVal:
		if b == '"' || b == '\'' {
			m.state = tagStateQuotedVal
			m.quote = b
		} else {
			m.state = tagStateUnquotedVal
		}
	}
}

// rawCloseMatcher incrementally matches an ASCII case-insensitive raw-text
// closing tag prefix (e.g. "</script") followed by optional ASCII whitespace
// and '>' in strict O(n) time without backtracking across chunks.
type rawCloseMatcher struct {
	matched int
}

func (m *rawCloseMatcher) advance(buf []byte, pos int, target string) (int, bool) {
	tLen := len(target)
	for pos < len(buf) {
		if m.matched == 0 {
			idx := bytes.IndexByte(buf[pos:], '<')
			if idx < 0 {
				return len(buf), false
			}
			pos += idx + 1
			m.matched = 1
			continue
		}
		b := buf[pos]
		pos++
		if m.matched < tLen {
			if toLowerASCII(b) == target[m.matched] {
				m.matched++
			} else {
				m.resetOnByte(b)
			}
			continue
		}
		if b == '>' {
			return pos, true
		}
		if !isASCIIWhitespace(b) {
			m.resetOnByte(b)
		}
	}
	return pos, false
}

func (m *rawCloseMatcher) resetOnByte(b byte) {
	if b == '<' {
		m.matched = 1
		return
	}
	m.matched = 0
}
