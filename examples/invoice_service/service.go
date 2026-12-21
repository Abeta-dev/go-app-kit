package main

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/abeta-dev/go-app-kit/audit"
	"github.com/abeta-dev/go-app-kit/export"
	"github.com/abeta-dev/go-app-kit/notifications"
	"github.com/abeta-dev/go-app-kit/outbox"
	outboxpg "github.com/abeta-dev/go-app-kit/outbox/pgstore"
	"github.com/abeta-dev/go-app-kit/pdf"
	fintech "github.com/abeta-dev/go-fintech-india"
)

// OutboxStore composes transactional PostgreSQL insertion with driver-agnostic relay polling.
type OutboxStore interface {
	Insert(ctx context.Context, op outboxpg.DBOperator, event outbox.Event) error
	outbox.RelayStore
}

// InvoiceItem models an individual invoice line item with exact monetary precision.
type InvoiceItem struct {
	Index         int           `json:"index"`
	Description   string        `json:"description"`
	HSN           string        `json:"hsn"`
	Quantity      int           `json:"quantity"`
	UnitPrice     fintech.Money `json:"unit_price"`
	TaxableAmount fintech.Money `json:"taxable_amount"`
	CGSTRate      float64       `json:"cgst_rate"`
	CGSTAmount    fintech.Money `json:"cgst_amount"`
	SGSTRate      float64       `json:"sgst_rate"`
	SGSTAmount    fintech.Money `json:"sgst_amount"`
	TotalAmount   fintech.Money `json:"total_amount"`
}

// InvoiceRequest contains inputs for creating a GST compliant invoice.
type InvoiceRequest struct {
	Tx            outboxpg.DBOperator
	InvoiceNumber string
	SupplierGSTIN string
	SupplierName  string
	BuyerGSTIN    string
	BuyerName     string
	BuyerEmail    string
	Description   string
	TaxableAmount fintech.Money // migrated from float64 to fintech.Money (integer paise precision)
	CGSTRate      float64
	SGSTRate      float64
	BankIFSC      string
	BankAccount   string
	BankName      string
	Branch        string
	Items         []InvoiceItem // optional line items with exact monetary precision
}

// InvoiceService coordinates validation, PDF generation, outbox transactional dispatch, and audit logs.
type InvoiceService struct {
	auditRecorder      audit.Recorder
	outboxStore        OutboxStore
	notificationBroker notifications.Broker
	pdfOpts            []pdf.Option
}

// NewInvoiceService initializes the invoice service.
func NewInvoiceService(ar audit.Recorder, os OutboxStore, nb notifications.Broker, pdfOpts ...pdf.Option) *InvoiceService {
	return &InvoiceService{
		auditRecorder:      ar,
		outboxStore:        os,
		notificationBroker: nb,
		pdfOpts:            pdfOpts,
	}
}

type gstinDetails struct {
	GSTIN     string
	StateCode string
	StateName string
	PAN       string
}

type invoiceTotals struct {
	items   []map[string]any
	taxable fintech.Money
	cgst    fintech.Money
	sgst    fintech.Money
	total   fintech.Money
}

func parseGSTIN(gstin string) gstinDetails {
	clean := strings.ToUpper(strings.TrimSpace(gstin))
	stateCode := fintech.StateCode(clean)
	stateName, _ := fintech.StateName(stateCode)
	return gstinDetails{
		GSTIN:     clean,
		StateCode: stateCode,
		StateName: stateName,
		PAN:       fintech.ExtractPAN(clean),
	}
}

func formatMoney(m fintech.Money) string {
	return fintech.FormatINR(m.Paise())
}

func percentageMoney(m fintech.Money, rate float64) fintech.Money {
	return fintech.NewMoney(int64(math.Round(float64(m.Paise()) * (rate / 100.0))))
}

func validateRequest(req InvoiceRequest) error {
	if err := fintech.ValidateGSTIN(req.SupplierGSTIN); err != nil {
		return fmt.Errorf("invalid supplier GSTIN: %w", err)
	}
	if err := fintech.ValidateGSTIN(req.BuyerGSTIN); err != nil {
		return fmt.Errorf("invalid buyer GSTIN: %w", err)
	}
	if err := fintech.ValidateIFSC(req.BankIFSC); err != nil {
		return fmt.Errorf("invalid bank IFSC: %w", err)
	}
	return nil
}

func calculateLineItem(i int, item InvoiceItem, req InvoiceRequest) (map[string]any, fintech.Money, fintech.Money, fintech.Money) {
	idx := item.Index
	if idx <= 0 {
		idx = i + 1
	}
	qty := item.Quantity
	if qty <= 0 {
		qty = 1
	}
	itemTaxable := item.TaxableAmount
	if itemTaxable.IsZero() && !item.UnitPrice.IsZero() {
		itemTaxable = item.UnitPrice.Mul(int64(qty))
	}
	cgstRate := item.CGSTRate
	if cgstRate == 0 && req.CGSTRate != 0 {
		cgstRate = req.CGSTRate
	}
	sgstRate := item.SGSTRate
	if sgstRate == 0 && req.SGSTRate != 0 {
		sgstRate = req.SGSTRate
	}
	itemCGST := item.CGSTAmount
	if itemCGST.IsZero() && cgstRate > 0 {
		itemCGST = percentageMoney(itemTaxable, cgstRate)
	}
	itemSGST := item.SGSTAmount
	if itemSGST.IsZero() && sgstRate > 0 {
		itemSGST = percentageMoney(itemTaxable, sgstRate)
	}
	itemTotal := item.TotalAmount
	if itemTotal.IsZero() {
		itemTotal = itemTaxable.Add(itemCGST).Add(itemSGST)
	}
	hsn := item.HSN
	if hsn == "" {
		hsn = "998313"
	}
	desc := item.Description
	if desc == "" {
		desc = req.Description
	}
	unitPrice := item.UnitPrice
	if unitPrice.IsZero() {
		unitPrice = itemTaxable
	}
	row := map[string]any{
		"Index":         idx,
		"Description":   desc,
		"HSN":           hsn,
		"Quantity":      qty,
		"UnitPrice":     formatMoney(unitPrice),
		"TaxableAmount": formatMoney(itemTaxable),
		"CGSTRate":      cgstRate,
		"CGSTAmount":    formatMoney(itemCGST),
		"SGSTRate":      sgstRate,
		"SGSTAmount":    formatMoney(itemSGST),
		"TotalAmount":   formatMoney(itemTotal),
	}
	return row, itemTaxable, itemCGST, itemSGST
}

func calculateTotals(req InvoiceRequest) invoiceTotals {
	if len(req.Items) > 0 {
		items := make([]map[string]any, 0, len(req.Items))
		var taxable, cgst, sgst fintech.Money
		for i, item := range req.Items {
			row, itemTaxable, itemCGST, itemSGST := calculateLineItem(i, item, req)
			taxable = taxable.Add(itemTaxable)
			cgst = cgst.Add(itemCGST)
			sgst = sgst.Add(itemSGST)
			items = append(items, row)
		}
		return invoiceTotals{
			items:   items,
			taxable: taxable,
			cgst:    cgst,
			sgst:    sgst,
			total:   taxable.Add(cgst).Add(sgst),
		}
	}

	taxable := req.TaxableAmount
	cgst := percentageMoney(taxable, req.CGSTRate)
	sgst := percentageMoney(taxable, req.SGSTRate)
	total := taxable.Add(cgst).Add(sgst)
	return invoiceTotals{
		taxable: taxable,
		cgst:    cgst,
		sgst:    sgst,
		total:   total,
		items: []map[string]any{
			{
				"Index":         1,
				"Description":   req.Description,
				"HSN":           "998313",
				"Quantity":      1,
				"UnitPrice":     formatMoney(taxable),
				"TaxableAmount": formatMoney(taxable),
				"CGSTRate":      req.CGSTRate,
				"CGSTAmount":    formatMoney(cgst),
				"SGSTRate":      req.SGSTRate,
				"SGSTAmount":    formatMoney(sgst),
				"TotalAmount":   formatMoney(total),
			},
		},
	}
}

func buildTemplateData(req InvoiceRequest, supplier, buyer gstinDetails, totals invoiceTotals, now time.Time) map[string]any {
	fy := fintech.CurrentFY()
	dateStr := now.Format("02-Jan-2006")
	return map[string]any{
		"InvoiceNumber": req.InvoiceNumber,
		"InvoiceDate":   dateStr,
		"DueDate":       now.Add(15 * 24 * time.Hour).Format("02-Jan-2006"),
		"PlaceOfSupply": supplier.StateName,
		"ReverseCharge": false,
		"IsInterState":  false,
		"PONumber":      "PO-REF-2026",
		"PODate":        dateStr,
		"PaymentTerms":  "Due on Receipt",
		"FinancialYear": fy.Label(),
		"Supplier": map[string]string{
			"Name":      req.SupplierName,
			"Address":   "Bandra Kurla Complex, Mumbai",
			"GSTIN":     supplier.GSTIN,
			"StateName": supplier.StateName,
			"StateCode": supplier.StateCode,
			"PAN":       supplier.PAN,
			"Email":     "billing@supplier.com",
		},
		"Customer": map[string]string{
			"Name":      req.BuyerName,
			"Address":   "Cyber City, Gurugram, Haryana",
			"GSTIN":     buyer.GSTIN,
			"StateName": buyer.StateName,
			"StateCode": buyer.StateCode,
			"PAN":       buyer.PAN,
		},
		"Items":         totals.items,
		"SubTotal":      formatMoney(totals.taxable),
		"TotalCGST":     formatMoney(totals.cgst),
		"TotalSGST":     formatMoney(totals.sgst),
		"GrandTotal":    formatMoney(totals.total),
		"AmountInWords": fintech.InWords(totals.total),
		"BankDetails": map[string]string{
			"BankName":      req.BankName,
			"AccountNumber": req.BankAccount,
			"IFSC":          req.BankIFSC,
			"Branch":        req.Branch,
		},
	}
}

func (s *InvoiceService) enqueueInvoiceEvent(ctx context.Context, tx outboxpg.DBOperator, invoiceNumber string, payload any) error {
	outboxEvt, err := outbox.NewEvent("Invoice", invoiceNumber, "InvoiceIssued", payload)
	if err != nil {
		return fmt.Errorf("outbox event build failed: %w", err)
	}
	if err := s.outboxStore.Insert(ctx, tx, *outboxEvt); err != nil {
		return fmt.Errorf("outbox insert failed: %w", err)
	}
	return nil
}

// ProcessInvoice executes end-to-end invoice creation, PDF generation, audit recording, and notifications.
// It persists the domain event to the outbox store using the provided active database transaction.
func (s *InvoiceService) ProcessInvoice(ctx context.Context, tx outboxpg.DBOperator, req InvoiceRequest) ([]byte, error) {
	if tx == nil && req.Tx != nil {
		tx = req.Tx
	}
	if err := validateRequest(req); err != nil {
		return nil, err
	}

	now := time.Now()
	totals := calculateTotals(req)
	templateData := buildTemplateData(req, parseGSTIN(req.SupplierGSTIN), parseGSTIN(req.BuyerGSTIN), totals, now)

	pdfBuf, err := pdf.GenerateFromTemplate(pdf.GSTInvoiceTemplate, templateData, s.pdfOpts...)
	if err != nil {
		return nil, fmt.Errorf("failed to compile invoice PDF: %w", err)
	}

	auditEvt := audit.NewEvent(ctx, "INVOICE_GENERATED", "Invoice", req.InvoiceNumber, nil, map[string]any{
		"invoice_number": req.InvoiceNumber,
		"grand_total":    formatMoney(totals.total),
		"total_paise":    totals.total.Paise(),
		"currency":       "INR",
		"buyer_gstin":    req.BuyerGSTIN,
	})
	if err := s.auditRecorder.Record(ctx, auditEvt); err != nil {
		return nil, fmt.Errorf("audit log recording failed: %w", err)
	}

	outboxPayload := map[string]any{
		"invoice_number": req.InvoiceNumber,
		"grand_total":    formatMoney(totals.total),
		"total_paise":    totals.total.Paise(),
		"currency":       "INR",
		"buyer_email":    req.BuyerEmail,
	}
	if err := s.enqueueInvoiceEvent(ctx, tx, req.InvoiceNumber, outboxPayload); err != nil {
		return nil, err
	}

	notifMsg := notifications.Message{
		Title:      fmt.Sprintf("Invoice %s Ready", req.InvoiceNumber),
		Body:       fmt.Sprintf("Dear %s, your invoice for %s is ready. Total: ₹ %s", req.BuyerName, req.Description, formatMoney(totals.total)),
		Priority:   notifications.PriorityHigh,
		Recipients: []string{req.BuyerEmail},
		Channels:   []notifications.Channel{notifications.ChannelEmail},
		Attachments: []notifications.Attachment{
			{
				Filename:    fmt.Sprintf("%s.pdf", req.InvoiceNumber),
				ContentType: "application/pdf",
				Data:        pdfBuf.Bytes(),
			},
		},
	}
	if err := s.notificationBroker.SendAsync(ctx, notifMsg); err != nil {
		return nil, fmt.Errorf("notification dispatch failed: %w", err)
	}

	return pdfBuf.Bytes(), nil
}

// ExportInvoicesCSV streams a slice of InvoiceRequest records as a formula-safe CSV attachment over HTTP.
func (s *InvoiceService) ExportInvoicesCSV(w http.ResponseWriter, filename string, invoices []InvoiceRequest) error {
	cols := []export.Column[InvoiceRequest]{
		{Header: "Invoice Number", Extractor: func(r InvoiceRequest) string { return r.InvoiceNumber }},
		{Header: "Supplier GSTIN", Extractor: func(r InvoiceRequest) string { return r.SupplierGSTIN }},
		{Header: "Buyer Name", Extractor: func(r InvoiceRequest) string { return r.BuyerName }},
		{Header: "Buyer GSTIN", Extractor: func(r InvoiceRequest) string { return r.BuyerGSTIN }},
		{Header: "Taxable Amount (INR)", Extractor: func(r InvoiceRequest) string { return formatMoney(r.TaxableAmount) }},
	}
	return export.StreamHTTP(w, filename, cols, invoices)
}

func main() {
	fmt.Println("Invoice reference service module")
}
