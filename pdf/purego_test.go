package pdf

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"testing"
)

func TestPureGoRenderer_OptionsAndValidPDFStructure(t *testing.T) {
	t.Parallel()

	r := NewPureGoRenderer(
		nil,
		WithPureGoFontSize(0),
		WithPureGoFontSize(11),
		WithPureGoLineHeight(0.5),
		WithPureGoLineHeight(1.35),
	)

	// Canceled context
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.Render("<p>hi</p>", Options{Context: canceledCtx}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Empty HTML with nil context yields a valid 1-page PDF 1.4
	emptyPDF, err := r.Render("   ", Options{})
	if err != nil {
		t.Fatalf("Render empty HTML failed: %v", err)
	}
	if !bytes.HasPrefix(emptyPDF, []byte("%PDF-1.4\n")) || !bytes.Contains(emptyPDF, []byte("/Count 1")) || !bytes.HasSuffix(emptyPDF, []byte("%%EOF\n")) {
		t.Fatalf("invalid empty PDF structure: %s", string(emptyPDF))
	}

	// Rich HTML with comments, style/script/head, headings, tables, lists, hr, br, entities, Unicode, escaping, long tokens
	richHTML := `<!DOCTYPE html>
	<html>
	<head><title>Ignored Head</title><style>body { color: red; }</style><script>alert(1)</script></head>
	<body>
		<!-- HTML comment stripped -->
		<h1>Tax Invoice (FY 2026-27)</h1>
		<h2>Supplier &amp; Buyer</h2>
		<h3>Line Items</h3>
		<h4>Notes &lt;Confidential&gt;</h4>
		<p>Amount: ₹59,000.00 — “Verified” ‘OK’ • Path C:\invoices\inv.pdf नमस्ते</p>
		<ul>
			<li>First item with line break<br>continued line</li>
			<li>Second item with SuperLongUnbreakableTokenExceedingSingleLineWidth1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ</li>
		</ul>
		<hr>
		<table>
			<tr><th>HSN</th><th>Description</th><th>Total</th></tr>
			<tr><td>998313</td><td>Cloud Hosting</td><td>₹59,000.00</td></tr>
		</table>
		<p>Trailing text without closing tag <unclosed
	`

	buf, err := Generate(
		richHTML,
		WithRenderer(r),
		WithPageSize("Letter"),
		WithOrientation("Landscape"),
		WithMargins(15, 15, 15, 15),
		WithTitle("GST Invoice (2026)"),
	)
	if err != nil {
		t.Fatalf("Generate rich HTML via PureGoRenderer failed: %v", err)
	}
	pdfStr := buf.String()
	for _, want := range []string{
		"%PDF-1.4\n",
		"/BaseFont /Helvetica",
		"/BaseFont /Helvetica-Bold",
		"/Title (GST Invoice \\(2026\\))",
		"INR 59,000.00",
		"998313 | Cloud Hosting | INR 59,000.00",
		"xref\n",
		"trailer\n",
		"startxref\n",
		"%%EOF\n",
	} {
		if !strings.Contains(pdfStr, want) {
			t.Fatalf("expected PDF output to contain %q", want)
		}
	}
}

func TestPureGoRenderer_PaginationDimensionsAndTemplates(t *testing.T) {
	t.Parallel()

	r := NewPureGoRenderer(WithPureGoFontSize(14), WithPureGoLineHeight(1.6))

	// Legal size + excessive margins clamping + multi-page overflow
	var bigHTML strings.Builder
	bigHTML.WriteString("<h1>Multi-Page Ledger</h1>")
	for i := 0; i < 60; i++ {
		bigHTML.WriteString("<p>Ledger entry row with enough descriptive content to force clean word wrapping and multi-page pagination across pages.</p>")
	}

	pdfBytes, err := r.Render(bigHTML.String(), Options{
		PageSize:     "Legal",
		Orientation:  "Portrait",
		MarginTop:    300, // exceeds page height -> clamped
		MarginBottom: 300,
		MarginLeft:   250, // exceeds page width -> clamped
		MarginRight:  250,
	})
	if err != nil {
		t.Fatalf("multi-page Render failed: %v", err)
	}
	if !bytes.Contains(pdfBytes, []byte("/Count ")) || bytes.Contains(pdfBytes, []byte("/Count 1 ")) {
		t.Fatalf("expected multi-page PDF (/Count > 1)")
	}

	// Unterminated comment & unterminated style tag handling + tiny maxChars clamp
	edgeHTML := "<!-- unclosed comment"
	if _, err := r.Render(edgeHTML, DefaultOptions()); err != nil {
		t.Fatalf("unclosed comment failed: %v", err)
	}
	edgeHTML2 := "<style>body{color:blue}"
	if _, err := r.Render(edgeHTML2, DefaultOptions()); err != nil {
		t.Fatalf("unclosed style failed: %v", err)
	}
	if lines := wrapPDFText("hello world", 10, 20); len(lines) == 0 {
		t.Fatalf("expected non-empty wrapped lines with narrow width clamp")
	}

	// End-to-end compile of embedded GSTInvoiceTemplate using zero-dep PureGoRenderer
	invoiceData := map[string]any{
		"InvoiceNumber": "INV-2026-042",
		"InvoiceDate":   "15-Apr-2026",
		"DueDate":       "30-Apr-2026",
		"PlaceOfSupply": "Karnataka (29)",
		"ReverseCharge": false,
		"IsInterState":  false,
		"Supplier": map[string]string{
			"Name":      "Abeta Cloud Pvt Ltd",
			"Address":   "Bengaluru",
			"GSTIN":     "29AACCG0527D1Z0",
			"StateName": "Karnataka",
			"StateCode": "29",
			"PAN":       "AACCG0527D",
			"Email":     "billing@abeta.dev",
		},
		"Customer": map[string]string{
			"Name":      "Demo Corp",
			"Address":   "Bengaluru",
			"GSTIN":     "29AACCG0527D1Z0",
			"StateName": "Karnataka",
			"StateCode": "29",
			"PAN":       "AACCG0527D",
		},
		"Items": []map[string]any{
			{
				"Index":         1,
				"Description":   "Enterprise Platform License",
				"HSN":           "998313",
				"Quantity":      1,
				"UnitPrice":     "10,000.00",
				"TaxableAmount": "10,000.00",
				"CGSTRate":      9,
				"CGSTAmount":    "900.00",
				"SGSTRate":      9,
				"SGSTAmount":    "900.00",
				"TotalAmount":   "11,800.00",
			},
		},
		"SubTotal":      "10,000.00",
		"TotalCGST":     "900.00",
		"TotalSGST":     "900.00",
		"GrandTotal":    "11,800.00",
		"AmountInWords": "Eleven Thousand Eight Hundred Rupees Only",
		"BankDetails": map[string]string{
			"BankName":      "HDFC Bank",
			"AccountNumber": "50200012345678",
			"IFSC":          "HDFC0000001",
			"Branch":        "Indiranagar",
		},
	}

	pdfBuf, err := GenerateFromTemplate(GSTInvoiceTemplate, invoiceData, WithRenderer(NewPureGoRenderer()), WithTitle("INV-2026-042"))
	if err != nil {
		t.Fatalf("GenerateFromTemplate with PureGoRenderer failed: %v", err)
	}
	if !bytes.HasPrefix(pdfBuf.Bytes(), []byte("%PDF-1.4\n")) || !strings.Contains(pdfBuf.String(), "INV-2026-042") {
		t.Fatalf("expected valid invoice PDF output")
	}
}

func TestPureGoRenderer_RenderLines_CurrencyTransliteration_And_PageNumbers(t *testing.T) {
	t.Parallel()

	r := NewPureGoRenderer(
		WithPureGoFontSize(12),
		WithPureGoLineHeight(1.5),
		WithPureGoPageNumbers(true),
	)

	// 1. Canceled context in RenderLines
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.RenderLines([]string{"hello"}, Options{Context: canceledCtx}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from RenderLines, got %v", err)
	}

	// 2. Currency transliteration (₹, €, £), dashes, curly quotes, blank lines, and zero-margin page numbers
	lines := []string{
		"Summary — Q1 – Q4 “Statement” ‘Verified’",
		"Amounts: ₹1,250.00 | €450.50 | £320.00",
		"",
		"   ",
	}
	for i := 0; i < 60; i++ {
		lines = append(lines, "Multi-page ledger detail line ensuring deterministic wrapping and footer numbering across generated pages.")
	}

	pdfBytes, err := r.RenderLines(lines, Options{Title: "Financial Statement"})
	if err != nil {
		t.Fatalf("RenderLines failed: %v", err)
	}
	pdfStr := string(pdfBytes)
	for _, want := range []string{
		"%PDF-1.4\n",
		"Summary - Q1 - Q4 \"Statement\" 'Verified'",
		"Amounts: INR 1,250.00 | EUR 450.50 | GBP 320.00",
		"(Page 1 of ",
		"(Page 2 of ",
		"%%EOF\n",
	} {
		if !strings.Contains(pdfStr, want) {
			t.Fatalf("expected RenderLines PDF output to contain %q", want)
		}
	}

	// 3. Single-page empty RenderLines with page numbers disabled
	rNoFooter := NewPureGoRenderer(WithPureGoPageNumbers(false))
	emptyBytes, err := rNoFooter.RenderLines(nil, DefaultOptions())
	if err != nil {
		t.Fatalf("RenderLines(nil) failed: %v", err)
	}
	if strings.Contains(string(emptyBytes), "Page 1 of") {
		t.Fatalf("expected no page footer when page numbers disabled")
	}
}

func assertValidPDF14XrefAndStreams(t *testing.T, pdfBytes []byte) {
	t.Helper()
	if !bytes.HasPrefix(pdfBytes, []byte("%PDF-1.4\n")) {
		t.Fatal("missing %PDF-1.4 header")
	}
	startXrefIdx := bytes.LastIndex(pdfBytes, []byte("startxref\n"))
	if startXrefIdx < 0 {
		t.Fatal("missing startxref")
	}
	rest := string(pdfBytes[startXrefIdx+len("startxref\n"):])
	offsetLine, _, ok := strings.Cut(rest, "\n")
	if !ok {
		t.Fatal("malformed startxref section")
	}
	xrefOffset, err := strconv.Atoi(strings.TrimSpace(offsetLine))
	if err != nil || xrefOffset <= 0 || xrefOffset >= len(pdfBytes) {
		t.Fatalf("invalid xref offset %q: %v", offsetLine, err)
	}
	xrefSection := string(pdfBytes[xrefOffset:])
	if !strings.HasPrefix(xrefSection, "xref\n") {
		t.Fatalf("startxref offset %d does not point to xref table", xrefOffset)
	}
	lines := strings.Split(xrefSection, "\n")
	headerParts := strings.Fields(lines[1])
	if len(headerParts) != 2 {
		t.Fatalf("unexpected xref header: %q", lines[1])
	}
	totalObjs, err := strconv.Atoi(headerParts[1])
	if err != nil || totalObjs < 6 {
		t.Fatalf("unexpected object count %q", headerParts[1])
	}
	for id := 1; id < totalObjs; id++ {
		entry := lines[2+id]
		objOff, err := strconv.Atoi(strings.Fields(entry)[0])
		if err != nil || objOff <= 0 || objOff >= len(pdfBytes) {
			t.Fatalf("invalid offset for obj %d: %q", id, entry)
		}
		wantPrefix := fmt.Sprintf("%d 0 obj\n", id)
		if !bytes.HasPrefix(pdfBytes[objOff:], []byte(wantPrefix)) {
			t.Fatalf("obj %d offset %d does not start with %q", id, objOff, wantPrefix)
		}
	}

	// Verify every stream's declared /Length matches exact byte count between stream\n and endstream
	pos := 0
	for {
		lenIdx := bytes.Index(pdfBytes[pos:], []byte("<< /Length "))
		if lenIdx < 0 {
			break
		}
		absIdx := pos + lenIdx + len("<< /Length ")
		closeIdx := bytes.Index(pdfBytes[absIdx:], []byte(" >>\nstream\n"))
		if closeIdx < 0 {
			t.Fatal("malformed stream header")
		}
		declaredLen, err := strconv.Atoi(string(pdfBytes[absIdx : absIdx+closeIdx]))
		if err != nil {
			t.Fatalf("invalid /Length: %v", err)
		}
		streamStart := absIdx + closeIdx + len(" >>\nstream\n")
		endRel := bytes.Index(pdfBytes[streamStart:], []byte("endstream"))
		if endRel != declaredLen {
			t.Fatalf("stream byte length mismatch: declared %d, actual %d", declaredLen, endRel)
		}
		pos = streamStart + endRel + len("endstream")
	}
}

func TestPureGoRenderer_AdversarialSecurityXrefAndLimits(t *testing.T) {
	t.Parallel()

	// 1. <header> must NOT be truncated by <head> stripper; nested </header> inside <head> & unclosed </style handled cleanly
	r := NewPureGoRenderer(
		WithPureGoFontSize(math.NaN()),
		WithPureGoFontSize(math.Inf(1)),
		WithPureGoFontSize(500),
		WithPureGoLineHeight(math.NaN()),
		WithPureGoLineHeight(math.Inf(1)),
		WithPureGoLineHeight(50),
		WithPureGoPageNumbers(true),
	)
	if r.fontSize != defaultPureGoFontSize || r.lineHeight != defaultPureGoLineHeight {
		t.Fatalf("invalid typography options mutated defaults: fontSize=%v lineHeight=%v", r.fontSize, r.lineHeight)
	}

	htmlDoc := `<head><header>ignored inside head</header><title>Hidden</title></head>` +
		`<body><header><h1>Visible Header (FY 26\27)</h1></header>` +
		`<p>Total: ₹1,000 €200 £300 नमस्ते</p>` +
		strings.Repeat(`<!-- c --><style>a{}</style>`, 200) +
		`<p>Final Line</p></body>`
	pdfBytes, err := r.Render(htmlDoc, Options{
		Title:        "Report (A\\B) ₹100",
		MarginLeft:   0,
		MarginRight:  0,
		MarginTop:    0,
		MarginBottom: 0,
	})
	if err != nil {
		t.Fatalf("Render with <header> and zero margins failed: %v", err)
	}
	pdfStr := string(pdfBytes)
	if !strings.Contains(pdfStr, `Visible Header \(FY 26\\27\)`) || !strings.Contains(pdfStr, "Final Line") {
		t.Fatalf("expected <header> and trailing body content to survive stripping: %s", pdfStr)
	}
	if strings.Contains(pdfStr, "ignored inside head") || strings.Contains(pdfStr, "NaN") || strings.Contains(pdfStr, "+Inf") || strings.Contains(pdfStr, "-Inf") {
		t.Fatalf("unexpected head leak or non-finite coordinate in PDF")
	}
	assertValidPDF14XrefAndStreams(t, pdfBytes)

	// Unterminated closing tag without '>'
	if _, err := r.Render("<p>Keep</p><style>x</style", DefaultOptions()); err != nil {
		t.Fatalf("unterminated closing style tag failed: %v", err)
	}

	// 2. DoS safety limits (input size & max pages) on both Render and RenderLines
	smallLimit := NewPureGoRenderer()
	smallLimit.maxInputBytes = 32
	smallLimit.maxPages = 1

	if _, err := smallLimit.Render(strings.Repeat("a", 33), DefaultOptions()); !errors.Is(err, ErrPureGoLimitExceeded) {
		t.Fatalf("expected ErrPureGoLimitExceeded for oversized HTML, got %v", err)
	}
	if _, err := smallLimit.RenderLines([]string{strings.Repeat("a", 33)}, DefaultOptions()); !errors.Is(err, ErrPureGoLimitExceeded) {
		t.Fatalf("expected ErrPureGoLimitExceeded for oversized lines, got %v", err)
	}

	pageLimited := NewPureGoRenderer(WithPureGoFontSize(14), WithPureGoLineHeight(1.6))
	pageLimited.maxPages = 1
	manyLines := make([]string, 60)
	var manyHTML strings.Builder
	for i := range manyLines {
		manyLines[i] = "Line content to force multi-page overflow quickly."
		manyHTML.WriteString("<p>Paragraph content to force multi-page overflow quickly.</p>")
	}
	if _, err := pageLimited.Render(manyHTML.String(), DefaultOptions()); !errors.Is(err, ErrPureGoLimitExceeded) {
		t.Fatalf("expected ErrPureGoLimitExceeded for HTML page overflow, got %v", err)
	}
	if _, err := pageLimited.RenderLines(manyLines, DefaultOptions()); !errors.Is(err, ErrPureGoLimitExceeded) {
		t.Fatalf("expected ErrPureGoLimitExceeded for RenderLines page overflow, got %v", err)
	}
}
