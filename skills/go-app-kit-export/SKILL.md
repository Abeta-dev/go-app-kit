---
name: go-app-kit-export
description: "Stream large CSV datasets with constant memory, Excel UTF-8 BOM support, and spreadsheet formula-injection escaping using github.com/abeta-dev/go-app-kit/export. Use when building CSV download endpoints, streaming database cursors to HTTP responses, or preventing CSV injection attacks."
---

# `go-app-kit/export` — Streaming CSV Exporter Subskill

Use this skill when building CSV report downloads or streaming database query cursors with `github.com/abeta-dev/go-app-kit/export`.

## 1. Security & Memory Guarantees

- **Hardened CWE-1236 Formula-Injection Defense**: `SanitizeCSVCell` and `SanitizeCSVRow` strip leading ASCII/Unicode control characters, Unicode spaces, and all Unicode format (`unicode.Cf`) characters (zero-width chars, soft hyphen, BiDi marks, BOM) before escaping formula triggers (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`, `|`, `%`), rejecting non-decimal literals (`+Inf`, `-Inf`, `+NaN`, `+1_000`, `+0x1p2`) while preserving strict finite negative decimals without leading control chars.
- **In-Memory & Streaming Helpers**: Use `RenderCSVBytes[T]` for bounded in-memory CSV byte slices, `StreamHTTP[T]` / `StreamHTTPCompressed[T]` for HTTP downloads (sanitizing `Content-Disposition` filenames by stripping `;`, quotes, path separators, whitespace-padded traversal basenames, ASCII/C1 control chars, and Unicode format/BiDi overrides), and `NewCSVStreamer[T]` for cursor streaming.
- **Excel UTF-8 BOM Support**: Prepends `\xEF\xBB\xBF` when `WithBOM(true)` is enabled (enabled by default in `StreamHTTP`), ensuring `₹` and non-ASCII characters render cleanly in Excel.
- **Zero Full-Dataset Buffering**: Flushes rows in configurable batches (`WithFlushInterval(n)`).

---

## 2. One-Line HTTP Download Endpoint (`StreamHTTP[T]` & `StreamHTTPCompressed[T]`)

For slices already loaded in memory, use `export.StreamHTTP` or `export.StreamHTTPCompressed` (sets `Content-Type: text/csv; charset=utf-8`, sanitized `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, UTF-8 BOM, and CRLF line endings; `StreamHTTPCompressed` also negotiates RFC 9110 `Accept-Encoding` for `br` or `gzip` via `export.NegotiateEncoding` using pooled Brotli/Gzip writers and sets `Vary: Accept-Encoding`):

```go
import (
	"net/http"
	"github.com/abeta-dev/go-app-kit/export"
	fintech "github.com/abeta-dev/go-fintech-india"
)

var invoiceColumns = []export.Column[InvoiceRow]{
	{Header: "Invoice Number", Extractor: func(r InvoiceRow) string { return r.Number }},
	{Header: "Buyer GSTIN", Extractor: func(r InvoiceRow) string { return r.BuyerGSTIN }},
	{Header: "Amount (INR)", Extractor: func(r InvoiceRow) string { return fintech.NewMoney(r.AmountPaise).String() }},
}

func DownloadInvoicesCSV(w http.ResponseWriter, r *http.Request) {
	rows := fetchInvoices(r.Context())
	// Automatically streams Brotli (br), Gzip (gzip), or uncompressed CSV based on r.Header.Get("Accept-Encoding")
	_ = export.StreamHTTPCompressed(w, r, "gst-invoices-fy26.csv", invoiceColumns, rows)
}
```

---

## 3. Cursor-Based Streaming for Million-Row Datasets (`NewCSVStreamer[T]`)

When streaming directly from a `pgx.Rows` database cursor without holding all rows in RAM:

```go
streamer := export.NewCSVStreamer(
	w,
	invoiceColumns,
	export.WithBOM(true),
	export.WithCRLF(true),
	export.WithFlushInterval(500),
)

for dbRows.Next() {
	var row InvoiceRow
	if err := dbRows.Scan(&row.Number, &row.BuyerGSTIN, &row.AmountPaise); err != nil {
		return err
	}
	if err := streamer.WriteRow(row); err != nil {
		return err
	}
}
return streamer.Close()
```
