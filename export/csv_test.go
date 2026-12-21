package export_test

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/abeta-dev/go-app-kit/export"
)

type InvoiceRecord struct {
	ID        string
	Customer  string
	Amount    float64
	Status    string
	GSTNumber string
}

type errWriter struct {
	failOnWrite bool
}

func (e *errWriter) Write(p []byte) (n int, err error) {
	if e.failOnWrite {
		return 0, errors.New("simulated disk write failure")
	}
	return len(p), nil
}

type mockCloserWriter struct {
	bytes.Buffer
	closed bool
}

func (m *mockCloserWriter) Close() error {
	m.closed = true
	return nil
}

func TestCSVStreamer_Basic(t *testing.T) {
	columns := []export.Column[InvoiceRecord]{
		{Header: "Invoice ID", Extractor: func(r InvoiceRecord) string { return r.ID }},
		{Header: "Customer", Extractor: func(r InvoiceRecord) string { return r.Customer }},
		{Header: "Amount", Extractor: func(r InvoiceRecord) string { return fmt.Sprintf("%.2f", r.Amount) }},
		{Header: "Status", Extractor: func(r InvoiceRecord) string { return r.Status }},
		{Header: "GSTIN", Extractor: func(r InvoiceRecord) string { return r.GSTNumber }},
	}

	var buf bytes.Buffer
	streamer := export.NewCSVStreamer(&buf, columns,
		export.WithBOM(true),
		export.WithCRLF(true),
		export.WithFlushInterval(2),
	)

	items := []InvoiceRecord{
		{ID: "INV-001", Customer: "Abeta Cloud", Amount: 15000.50, Status: "PAID", GSTNumber: "27AAPFU0939F1ZV"},
		{ID: "INV-002", Customer: "Beta Ltd", Amount: 2400.00, Status: "PENDING", GSTNumber: "29AAPFU0939F1ZV"},
		{ID: "INV-003", Customer: "Gamma LLC", Amount: 990.00, Status: "CANCELLED", GSTNumber: "07AAPFU0939F1ZV"},
	}

	if err := streamer.WriteRows(items); err != nil {
		t.Fatalf("WriteRows failed: %v", err)
	}
	if err := streamer.Flush(); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}

	if streamer.RowCount() != 3 {
		t.Fatalf("expected 3 rows written, got %d", streamer.RowCount())
	}

	out := buf.Bytes()
	// Verify UTF-8 BOM
	if len(out) < 3 || out[0] != 0xEF || out[1] != 0xBB || out[2] != 0xBF {
		t.Fatalf("expected UTF-8 BOM at start of buffer")
	}

	content := string(out[3:])
	if !strings.Contains(content, "Invoice ID,Customer,Amount,Status,GSTIN\r\n") {
		t.Fatalf("missing or malformed header line: %s", content)
	}
	if !strings.Contains(content, "INV-001,Abeta Cloud,15000.50,PAID,27AAPFU0939F1ZV\r\n") {
		t.Fatalf("missing row 1: %s", content)
	}
	if !strings.Contains(content, "INV-003,Gamma LLC,990.00,CANCELLED,07AAPFU0939F1ZV\r\n") {
		t.Fatalf("missing row 3: %s", content)
	}
}

func TestCSVStreamer_CustomDelimiter(t *testing.T) {
	columns := []export.Column[InvoiceRecord]{
		{Header: "ID", Extractor: func(r InvoiceRecord) string { return r.ID }},
		{Header: "Customer", Extractor: func(r InvoiceRecord) string { return r.Customer }},
	}

	var buf bytes.Buffer
	streamer := export.NewCSVStreamer(&buf, columns,
		export.WithDelimiter(';'),
		export.WithBOM(false),
		export.WithCRLF(false),
	)

	err := streamer.WriteRow(InvoiceRecord{ID: "1", Customer: "Test"})
	if err != nil {
		t.Fatalf("WriteRow failed: %v", err)
	}
	_ = streamer.Flush()

	expected := "ID;Customer\n1;Test\n"
	if buf.String() != expected {
		t.Fatalf("expected %q, got %q", expected, buf.String())
	}
}

func TestCSVStreamer_Close(t *testing.T) {
	columns := []export.Column[InvoiceRecord]{
		{Header: "ID", Extractor: func(r InvoiceRecord) string { return r.ID }},
	}

	mockWriter := &mockCloserWriter{}
	streamer := export.NewCSVStreamer(mockWriter, columns)

	_ = streamer.WriteRow(InvoiceRecord{ID: "INV-1"})
	err := streamer.Close()
	if err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	// Per security hardening, Close() flushes the buffer but does NOT close non-owned io.Writer
	if mockWriter.closed {
		t.Fatalf("expected underlying non-owned writer NOT to be closed")
	}
	if !strings.Contains(mockWriter.String(), "INV-1") {
		t.Fatalf("expected buffered data to be flushed on Close()")
	}
}

func TestCSVStreamer_FormulaInjectionGuard(t *testing.T) {
	// CWE-1236: sanitize cell values starting with =, +, -, @, \t, \r, \n, |, % by prefixing with '
	// while preserving ONLY strict finite negative decimal numbers without leading control chars.
	cases := []struct {
		input    string
		expected string
	}{
		{"=cmd|' /C calc'!A0", "'=cmd|' /C calc'!A0"},
		{"+1+1", "'+1+1"},
		{"-1+2", "'-1+2"},
		{"-2+3*cmd", "'-2+3*cmd"},
		{"-12.50", "-12.50"},
		{"-1234.50", "-1234.50"},
		{"-0.05", "-0.05"},
		{"+42.00", "'+42.00"},
		{"+919876543210", "'+919876543210"},
		{"@SUM(A1:B2)", "'@SUM(A1:B2)"},
		{"|calc", "'|calc"},
		{"%cmd", "'%cmd"},
		{"\tmalicious_tab", "'\tmalicious_tab"},
		{"\rmalicious_cr", "'\rmalicious_cr"},
		{" =cmd|' /C calc'!A0", "' =cmd|' /C calc'!A0"},
		{"  =1+1", "'  =1+1"},
		{"\t=cmd", "'\t=cmd"},
		{"   ", "   "},
		{" -12.50", " -12.50"},
		{"SAFE_VALUE", "SAFE_VALUE"},
		{"", ""},

		// Non-decimal ParseFloat bypasses must be escaped
		{"+Inf", "'+Inf"},
		{"-Inf", "'-Inf"},
		{"+NaN", "'+NaN"},
		{"-NaN", "'-NaN"},
		{"+1_000", "'+1_000"},
		{"-1_000", "'-1_000"},
		{"+0x1p2", "'+0x1p2"},
		{"-0x1p2", "'-0x1p2"},
		{"-1e5", "'-1e5"},
		{"-12.50\n=cmd", "'-12.50\n=cmd"},

		// Leading ASCII control char (\x00-\x1f, \x7f) evasion tests
		{"\x00=cmd|' /C calc'!A0", "'\x00=cmd|' /C calc'!A0"},
		{"\x0b=1+1", "'\x0b=1+1"},
		{"\x0c+1+1", "'\x0c+1+1"},
		{"\x1f@SUM(A1)", "'\x1f@SUM(A1)"},
		{"\x7f=cmd", "'\x7f=cmd"},
		{"\x00|calc", "'\x00|calc"},
		{"\x00%cmd", "'\x00%cmd"},
		{"\x00-12.50", "'\x00-12.50"},
		{"\x7f-12.50", "'\x7f-12.50"},

		// Leading newline (\n) and CRLF (\r\n) tests
		{"\n=cmd|' /C calc'!A0", "'\n=cmd|' /C calc'!A0"},
		{"\n+1+1", "'\n+1+1"},
		{"\n-1+2", "'\n-1+2"},
		{"\n@SUM(A1:B2)", "'\n@SUM(A1:B2)"},
		{"\n\tmalicious_tab", "'\n\tmalicious_tab"},
		{"\n\rmalicious_cr", "'\n\rmalicious_cr"},
		{"\n-12.50", "'\n-12.50"},
		{"\n+42.00", "'\n+42.00"},
		{"\n", "'\n"},
		{"\nSAFE_VALUE", "'\nSAFE_VALUE"},
		{"\r\n=cmd|' /C calc'!A0", "'\r\n=cmd|' /C calc'!A0"},
		{"\r\n+1+1", "'\r\n+1+1"},
		{"\r\n-1+2", "'\r\n-1+2"},
		{"\r\n@SUM(A1:B2)", "'\r\n@SUM(A1:B2)"},
		{"\r\n\tmalicious_tab", "'\r\n\tmalicious_tab"},
		{"\r\n\rmalicious_cr", "'\r\n\rmalicious_cr"},
		{"\r\n-12.50", "'\r\n-12.50"},
		{"\r\n+42.00", "'\r\n+42.00"},
		{"\r\n", "'\r\n"},
		{"\r\nSAFE_VALUE", "'\r\nSAFE_VALUE"},

		// Leading Unicode spaces, zero-width chars, and BOM evasion tests
		{"\u00a0=cmd|' /C calc'!A0", "'\u00a0=cmd|' /C calc'!A0"},
		{"\u00a0+1+1", "'\u00a0+1+1"},
		{"\u00a0-1+2", "'\u00a0-1+2"},
		{"\u00a0@SUM(A1:B2)", "'\u00a0@SUM(A1:B2)"},
		{"\u00a0\tmalicious_tab", "'\u00a0\tmalicious_tab"},
		{"\u00a0\rmalicious_cr", "'\u00a0\rmalicious_cr"},
		{"\u00a0-12.50", "'\u00a0-12.50"},
		{"\u00a0+42.00", "'\u00a0+42.00"},
		{"\u00a0", "\u00a0"},
		{"\u00a0SAFE_VALUE", "\u00a0SAFE_VALUE"},
		{"\u200b=cmd", "'\u200b=cmd"},
		{"\u200c+1+1", "'\u200c+1+1"},
		{"\u200d-1+1", "'\u200d-1+1"},
		{"\u2060@SUM(A1)", "'\u2060@SUM(A1)"},
		{"\ufeff=cmd", "'\ufeff=cmd"},
		{"\u3000=cmd", "'\u3000=cmd"},
		{"\u3000|calc", "'\u3000|calc"},
		{"\ufeff-12.50", "'\ufeff-12.50"},

		// Mixed leading whitespace/control evasion tests
		{" \n\u00a0=cmd", "' \n\u00a0=cmd"},
		{"\r\n \u00a0-1234.50", "'\r\n \u00a0-1234.50"},
		{"\x00\u200b\ufeff\u3000%cmd", "'\x00\u200b\ufeff\u3000%cmd"},

		// Additional Unicode Format (Cf) evasion tests (soft hyphen, Mongolian vowel sep, BiDi, invisible math)
		{"\u00ad=cmd", "'\u00ad=cmd"},
		{"\u180e+1+1", "'\u180e+1+1"},
		{"\u200e=1+1", "'\u200e=1+1"},
		{"\u202e=cmd", "'\u202e=cmd"},
		{"\u2063-1+1", "'\u2063-1+1"},
		{"\u2066@SUM(A1)", "'\u2066@SUM(A1)"},
	}

	for _, tc := range cases {
		sanitized := export.SanitizeCSVCell(tc.input)
		if sanitized != tc.expected {
			t.Errorf("SanitizeCSVCell(%q) = %q, expected %q", tc.input, sanitized, tc.expected)
		}
	}

	// Test full row streaming sanitization with legitimate numbers and malicious formulas
	columns := []export.Column[InvoiceRecord]{
		{Header: "FormulaCell", Extractor: func(r InvoiceRecord) string { return r.Customer }},
		{Header: "AmountCell", Extractor: func(r InvoiceRecord) string { return fmt.Sprintf("%.2f", r.Amount) }},
	}

	var buf bytes.Buffer
	streamer := export.NewCSVStreamer(&buf, columns, export.WithBOM(false), export.WithCRLF(false))

	_ = streamer.WriteRow(InvoiceRecord{Customer: "=2+5", Amount: -1234.50})
	_ = streamer.WriteRow(InvoiceRecord{Customer: "@SUM(1,2)", Amount: 500.00})
	_ = streamer.Flush()

	out := buf.String()
	if !strings.Contains(out, "'=2+5") {
		t.Errorf("expected '=2+5 to be sanitized in CSV output: %s", out)
	}
	if !strings.Contains(out, "'@SUM(1,2)") {
		t.Errorf("expected '@SUM(1,2) to be sanitized in CSV output: %s", out)
	}
	// Legitimate negative amount must NOT be corrupted
	if !strings.Contains(out, "-1234.50") || strings.Contains(out, "'-1234.50") {
		t.Errorf("expected -1234.50 NOT to be corrupted with leading quote: %s", out)
	}

	// Test header cell sanitization
	headerCols := []export.Column[InvoiceRecord]{
		{Header: "=CMD()", Extractor: func(r InvoiceRecord) string { return r.ID }},
	}
	var headerBuf bytes.Buffer
	headerStreamer := export.NewCSVStreamer(&headerBuf, headerCols, export.WithBOM(false), export.WithCRLF(false))
	_ = headerStreamer.WriteHeader()
	if !strings.Contains(headerBuf.String(), "'=CMD()") {
		t.Errorf("expected header to be sanitized: %s", headerBuf.String())
	}

	// Test opt-out via WithFormulaSanitization(false)
	var optOutBuf bytes.Buffer
	optOutStreamer := export.NewCSVStreamer(&optOutBuf, headerCols,
		export.WithBOM(false),
		export.WithCRLF(false),
		export.WithFormulaSanitization(false),
	)
	_ = optOutStreamer.WriteRow(InvoiceRecord{ID: "=RAW_FORMULA"})
	_ = optOutStreamer.Flush()
	optOutStr := optOutBuf.String()
	if strings.Contains(optOutStr, "'=CMD()") || strings.Contains(optOutStr, "'=RAW_FORMULA") {
		t.Errorf("expected formulas NOT to be sanitized when opt-out enabled: %s", optOutStr)
	}
}

func TestCSVStreamer_ErrorHandling(t *testing.T) {
	columns := []export.Column[InvoiceRecord]{
		{Header: "ID", Extractor: func(r InvoiceRecord) string { return r.ID }},
	}

	badWriter := &errWriter{failOnWrite: true}
	streamer := export.NewCSVStreamer(badWriter, columns, export.WithBOM(true))

	err := streamer.WriteHeader()
	if err == nil {
		t.Fatalf("expected error on bad writer WriteHeader")
	}

	// WriteRow on failed writer
	badWriter2 := &errWriter{failOnWrite: true}
	streamer2 := export.NewCSVStreamer(badWriter2, columns, export.WithBOM(false))
	err = streamer2.WriteRow(InvoiceRecord{ID: "1"})
	if err == nil {
		t.Fatalf("expected error on bad writer WriteRow")
	}
}

type failAfterNWriter struct {
	writesAllowed int
}

func (f *failAfterNWriter) Write(p []byte) (int, error) {
	if f.writesAllowed <= 0 {
		return 0, errors.New("write limit exceeded")
	}
	f.writesAllowed--
	return len(p), nil
}

func TestCSVStreamer_FlushAndWriteRows_Errors(t *testing.T) {
	columns := []export.Column[InvoiceRecord]{
		{Header: "ID", Extractor: func(r InvoiceRecord) string { return r.ID }},
	}

	// 1. WriteRows error propagation
	badWriter := &errWriter{failOnWrite: true}
	streamer := export.NewCSVStreamer(badWriter, columns, export.WithBOM(false))
	err := streamer.WriteRows([]InvoiceRecord{{ID: "1"}})
	if err == nil {
		t.Fatalf("expected error from WriteRows, got nil")
	}

	// 2. WriteHeader idempotency
	var buf bytes.Buffer
	validStreamer := export.NewCSVStreamer(&buf, columns, export.WithBOM(false))
	if err := validStreamer.WriteHeader(); err != nil {
		t.Fatalf("first WriteHeader failed: %v", err)
	}
	if err := validStreamer.WriteHeader(); err != nil {
		t.Fatalf("second WriteHeader failed: %v", err)
	}

	// 3. Periodic flush error during WriteRow
	w := &failAfterNWriter{writesAllowed: 1} // header write succeeds
	streamer3 := export.NewCSVStreamer(w, columns, export.WithBOM(false), export.WithFlushInterval(1))
	if err := streamer3.WriteHeader(); err != nil {
		t.Fatalf("header write failed: %v", err)
	}
	// Row write attempts flush with writesAllowed = 0
	err = streamer3.WriteRow(InvoiceRecord{ID: "99"})
	if err == nil {
		t.Fatalf("expected error from periodic flush, got nil")
	}

	// 4. Direct csvWriter.Write error in WriteHeader and WriteRow (invalid delimiter)
	var invalidDelimBuf bytes.Buffer
	invalidHeaderStreamer := export.NewCSVStreamer(&invalidDelimBuf, columns, export.WithDelimiter('\n'))
	if err := invalidHeaderStreamer.WriteHeader(); err == nil {
		t.Fatalf("expected error from WriteHeader with invalid delimiter, got nil")
	}

	// 5. Direct csvWriter.Write error in WriteRow (>4096 byte row flushing to failing writer after header)
	wRowErr := &failAfterNWriter{writesAllowed: 1} // header flush succeeds
	rowErrStreamer := export.NewCSVStreamer(wRowErr, columns, export.WithBOM(false), export.WithFlushInterval(100))
	if err := rowErrStreamer.WriteHeader(); err != nil {
		t.Fatalf("expected WriteHeader to succeed, got %v", err)
	}
	if err := rowErrStreamer.WriteRow(InvoiceRecord{ID: strings.Repeat("X", 5000)}); err == nil {
		t.Fatalf("expected error from WriteRow when buffer overflows onto failing writer")
	}
}

func TestSanitizeCSVRow_And_RenderCSVBytes(t *testing.T) {
	if got := export.SanitizeCSVRow(nil); got != nil {
		t.Fatalf("expected nil for nil slice, got %v", got)
	}

	raw := []string{"=SUM(A1)", "+Inf", "-12.50", "|calc", "safe"}
	sanitized := export.SanitizeCSVRow(raw)
	expected := []string{"'=SUM(A1)", "'+Inf", "-12.50", "'|calc", "safe"}
	if len(sanitized) != len(expected) {
		t.Fatalf("expected len %d, got %d", len(expected), len(sanitized))
	}
	for i := range expected {
		if sanitized[i] != expected[i] {
			t.Errorf("SanitizeCSVRow[%d] = %q, want %q", i, sanitized[i], expected[i])
		}
	}
	// Verify original input slice was not mutated
	if raw[0] != "=SUM(A1)" {
		t.Fatalf("SanitizeCSVRow mutated caller input slice")
	}

	cols := []export.Column[InvoiceRecord]{
		{Header: "ID", Extractor: func(r InvoiceRecord) string { return r.ID }},
		{Header: "Customer", Extractor: func(r InvoiceRecord) string { return r.Customer }},
	}
	items := []InvoiceRecord{
		{ID: "INV-1", Customer: "=evil()"},
		{ID: "INV-2", Customer: "Abeta"},
	}

	data, err := export.RenderCSVBytes(cols, items, export.WithBOM(false), export.WithCRLF(false))
	if err != nil {
		t.Fatalf("RenderCSVBytes failed: %v", err)
	}
	wantCSV := "ID,Customer\nINV-1,'=evil()\nINV-2,Abeta\n"
	if string(data) != wantCSV {
		t.Fatalf("RenderCSVBytes = %q, want %q", string(data), wantCSV)
	}

	if _, err := export.RenderCSVBytes(cols, items, export.WithDelimiter('\n')); err == nil {
		t.Fatalf("expected error from RenderCSVBytes with invalid delimiter")
	}

	// Nil option and nil extractor must not panic
	nilCols := []export.Column[InvoiceRecord]{
		{Header: "ID", Extractor: func(r InvoiceRecord) string { return r.ID }},
		{Header: "Empty", Extractor: nil},
	}
	out, err := export.RenderCSVBytes(nilCols, []InvoiceRecord{{ID: "INV-3"}}, nil, export.WithBOM(false), export.WithCRLF(false))
	if err != nil {
		t.Fatalf("RenderCSVBytes with nil option/extractor failed: %v", err)
	}
	if string(out) != "ID,Empty\nINV-3,\n" {
		t.Fatalf("unexpected CSV with nil extractor: %q", string(out))
	}
}
