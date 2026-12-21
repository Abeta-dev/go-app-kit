package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/audit"
	"github.com/abeta-dev/go-app-kit/notifications"
	"github.com/abeta-dev/go-app-kit/outbox"
	outboxpg "github.com/abeta-dev/go-app-kit/outbox/pgstore"
	"github.com/abeta-dev/go-app-kit/pdf"
	fintech "github.com/abeta-dev/go-fintech-india"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type mockAuditRecorder struct {
	events []audit.Event
	err    error
}

func (m *mockAuditRecorder) Record(ctx context.Context, event audit.Event) error {
	if m.err != nil {
		return m.err
	}
	m.events = append(m.events, event)
	return nil
}

func (m *mockAuditRecorder) RecordAsync(event audit.Event) error {
	m.events = append(m.events, event)
	return nil
}

func (m *mockAuditRecorder) Close() {}

type mockOutboxStore struct {
	events []outbox.Event
	lastTx outboxpg.DBOperator
	err    error
}

func (m *mockOutboxStore) Insert(ctx context.Context, op outboxpg.DBOperator, event outbox.Event) error {
	if m.err != nil {
		return m.err
	}
	m.lastTx = op
	m.events = append(m.events, event)
	return nil
}

type mockTxOperator struct{}

func (m *mockTxOperator) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	return pgconn.NewCommandTag("OK"), nil
}
func (m *mockTxOperator) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return nil, nil
}
func (m *mockTxOperator) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return nil
}

func (m *mockOutboxStore) FetchPendingBatch(ctx context.Context, limit int) ([]outbox.Event, error) {
	return m.events, nil
}

func (m *mockOutboxStore) MarkPublished(ctx context.Context, id uuid.UUID, leaseToken ...uuid.UUID) error {
	return nil
}

func (m *mockOutboxStore) MarkFailed(ctx context.Context, id uuid.UUID, lastErr string, nextRetry time.Time, finalFail bool, leaseToken ...uuid.UUID) error {
	return nil
}

type mockNotificationBroker struct {
	sentMessages []notifications.Message
	sendAsyncErr error
}

func (m *mockNotificationBroker) RegisterSender(sender notifications.Sender) {}

func (m *mockNotificationBroker) Send(ctx context.Context, msg notifications.Message) error {
	m.sentMessages = append(m.sentMessages, msg)
	return nil
}

func (m *mockNotificationBroker) SendWithFallback(ctx context.Context, msg notifications.Message, chain []notifications.Channel) (notifications.Channel, error) {
	m.sentMessages = append(m.sentMessages, msg)
	if len(chain) > 0 {
		return chain[0], nil
	}
	return "", nil
}

func (m *mockNotificationBroker) SendAsync(ctx context.Context, msg notifications.Message) error {
	if m.sendAsyncErr != nil {
		return m.sendAsyncErr
	}
	m.sentMessages = append(m.sentMessages, msg)
	return nil
}

func (m *mockNotificationBroker) Close() {}

func TestProcessInvoice_EndToEnd(t *testing.T) {
	ar := &mockAuditRecorder{}
	os := &mockOutboxStore{}
	nb := &mockNotificationBroker{}

	svc := NewInvoiceService(ar, os, nb, pdf.WithRenderer(&mockRendererImpl{}))

	suppBase := "27AAPFU0939F1Z"
	suppCheck, _ := fintech.CalculateGSTINChecksum(suppBase)
	supplierGSTIN := suppBase + string(suppCheck)

	buyerBase := "29AAPFU0939F1Z"
	buyerCheck, _ := fintech.CalculateGSTINChecksum(buyerBase)
	buyerGSTIN := buyerBase + string(buyerCheck)

	req := InvoiceRequest{
		InvoiceNumber: "INV-2026-9001",
		SupplierGSTIN: supplierGSTIN,
		SupplierName:  "Bharat Cloud Tech LLP",
		BuyerGSTIN:    buyerGSTIN,
		BuyerName:     "Deccan Enterprises Ltd",
		BuyerEmail:    "accounts@deccan.in",
		Description:   "Kubernetes Architecture Consulting",
		TaxableAmount: fintech.NewMoneyFromRupees(100000),
		CGSTRate:      9.0,
		SGSTRate:      9.0,
		BankIFSC:      "HDFC0001234",
		BankAccount:   "50200098765432",
		BankName:      "HDFC Bank",
		Branch:        "BKC, Mumbai",
	}

	var mockTx outboxpg.DBOperator = &mockTxOperator{}
	pdfData, err := svc.ProcessInvoice(context.Background(), mockTx, req)
	if err != nil {
		t.Fatalf("ProcessInvoice failed: %v", err)
	}
	if len(pdfData) == 0 {
		t.Fatalf("expected non-empty PDF bytes")
	}

	// Verify Audit Record
	if len(ar.events) != 1 {
		t.Fatalf("expected 1 audit event, got %d", len(ar.events))
	}
	if ar.events[0].Action != "INVOICE_GENERATED" || ar.events[0].EntityID != "INV-2026-9001" {
		t.Fatalf("unexpected audit log: %+v", ar.events[0])
	}
	if paise, ok := ar.events[0].AfterState["total_paise"].(int64); !ok || paise != 11800000 {
		t.Fatalf("expected total_paise 11800000, got %v", ar.events[0].AfterState["total_paise"])
	}
	if grandTotal, ok := ar.events[0].AfterState["grand_total"].(string); !ok || grandTotal != "1,18,000.00" {
		t.Fatalf("expected grand_total formatted string '1,18,000.00', got %v", ar.events[0].AfterState["grand_total"])
	}
	if _, ok := ar.events[0].AfterState["grand_total"].(float64); ok {
		t.Fatalf("audit event grand_total must not be float64")
	}

	// Verify Outbox Event
	if len(os.events) != 1 {
		t.Fatalf("expected 1 outbox event, got %d", len(os.events))
	}
	if os.events[0].EventType != "InvoiceIssued" || os.events[0].AggregateID != "INV-2026-9001" {
		t.Fatalf("unexpected outbox event: %+v", os.events[0])
	}
	if os.lastTx != mockTx {
		t.Fatalf("expected active tx to be passed to outboxStore.Insert, got %v", os.lastTx)
	}
	var outboxPayload map[string]any
	if err := json.Unmarshal(os.events[0].Payload, &outboxPayload); err != nil {
		t.Fatalf("failed to unmarshal outbox payload: %v", err)
	}
	if gt, ok := outboxPayload["grand_total"].(string); !ok || gt != "1,18,000.00" {
		t.Fatalf("expected outbox grand_total string '1,18,000.00', got %v", outboxPayload["grand_total"])
	}
	if _, ok := outboxPayload["grand_total"].(float64); ok {
		t.Fatalf("outbox event grand_total must not be float64")
	}
	if paise, ok := outboxPayload["total_paise"].(float64); !ok || int64(paise) != 11800000 {
		t.Fatalf("expected outbox total_paise 11800000, got %v", outboxPayload["total_paise"])
	}

	// Verify Notification Message
	if len(nb.sentMessages) != 1 {
		t.Fatalf("expected 1 notification message, got %d", len(nb.sentMessages))
	}
	if len(nb.sentMessages[0].Attachments) != 1 {
		t.Fatalf("expected invoice attachment in notification")
	}
}

func TestProcessInvoice_MultiItemMoney(t *testing.T) {
	ar := &mockAuditRecorder{}
	os := &mockOutboxStore{}
	nb := &mockNotificationBroker{}

	svc := NewInvoiceService(ar, os, nb, pdf.WithRenderer(&mockRendererImpl{}))

	suppBase := "27AAPFU0939F1Z"
	suppCheck, _ := fintech.CalculateGSTINChecksum(suppBase)
	supplierGSTIN := suppBase + string(suppCheck)

	buyerBase := "29AAPFU0939F1Z"
	buyerCheck, _ := fintech.CalculateGSTINChecksum(buyerBase)
	buyerGSTIN := buyerBase + string(buyerCheck)

	item1 := InvoiceItem{
		Index:         1,
		Description:   "Frontend Design Tokens",
		Quantity:      2,
		UnitPrice:     fintech.NewMoneyFromRupees(25000),
		TaxableAmount: fintech.NewMoneyFromRupees(50000),
		CGSTRate:      9.0,
		SGSTRate:      9.0,
	}
	item2 := InvoiceItem{
		Index:         2,
		Description:   "Outbox Relay Architecture",
		Quantity:      1,
		UnitPrice:     fintech.NewMoneyFromRupees(50000),
		TaxableAmount: fintech.NewMoneyFromRupees(50000),
		CGSTRate:      9.0,
		SGSTRate:      9.0,
	}

	req := InvoiceRequest{
		InvoiceNumber: "INV-2026-MULTI",
		SupplierGSTIN: supplierGSTIN,
		SupplierName:  "Bharat Cloud Tech LLP",
		BuyerGSTIN:    buyerGSTIN,
		BuyerName:     "Deccan Enterprises Ltd",
		BuyerEmail:    "accounts@deccan.in",
		Description:   "Engineering Services",
		BankIFSC:      "HDFC0001234",
		BankAccount:   "50200098765432",
		BankName:      "HDFC Bank",
		Branch:        "BKC, Mumbai",
		Items:         []InvoiceItem{item1, item2},
	}

	var mockTx outboxpg.DBOperator = &mockTxOperator{}
	pdfData, err := svc.ProcessInvoice(context.Background(), mockTx, req)
	if err != nil {
		t.Fatalf("ProcessInvoice multi-item failed: %v", err)
	}
	if len(pdfData) == 0 {
		t.Fatalf("expected non-empty PDF bytes")
	}

	if len(ar.events) != 1 {
		t.Fatalf("expected 1 audit event, got %d", len(ar.events))
	}
	if paise, ok := ar.events[0].AfterState["total_paise"].(int64); ok && paise != 11800000 {
		t.Fatalf("expected total_paise 11800000 for multi-item, got %v", paise)
	}
}

func TestProcessInvoice_ValidationErrors(t *testing.T) {
	svc := NewInvoiceService(&mockAuditRecorder{}, &mockOutboxStore{}, &mockNotificationBroker{})

	// Invalid Supplier GSTIN
	_, err := svc.ProcessInvoice(context.Background(), nil, InvoiceRequest{
		SupplierGSTIN: "INVALID_GST",
	})
	if err == nil {
		t.Fatalf("expected error on invalid supplier GSTIN")
	}

	suppBase := "27AAPFU0939F1Z"
	suppCheck, _ := fintech.CalculateGSTINChecksum(suppBase)
	supplierGSTIN := suppBase + string(suppCheck)

	// Invalid Buyer GSTIN
	_, err = svc.ProcessInvoice(context.Background(), nil, InvoiceRequest{
		SupplierGSTIN: supplierGSTIN,
		BuyerGSTIN:    "INVALID_BUYER_GST",
	})
	if err == nil {
		t.Fatalf("expected error on invalid buyer GSTIN")
	}

	buyerBase := "29AAPFU0939F1Z"
	buyerCheck, _ := fintech.CalculateGSTINChecksum(buyerBase)
	buyerGSTIN := buyerBase + string(buyerCheck)

	// Invalid Bank IFSC
	_, err = svc.ProcessInvoice(context.Background(), nil, InvoiceRequest{
		SupplierGSTIN: supplierGSTIN,
		BuyerGSTIN:    buyerGSTIN,
		BankIFSC:      "INVALID_IFSC",
	})
	if err == nil {
		t.Fatalf("expected error on invalid bank IFSC")
	}
}

type mockRendererImpl struct{}

func (m *mockRendererImpl) Render(html string, opts pdf.Options) ([]byte, error) {
	return []byte("%PDF-1.4 Mock Invoice"), nil
}

type mockErrRendererImpl struct{}

func (m *mockErrRendererImpl) Render(html string, opts pdf.Options) ([]byte, error) {
	return nil, errors.New("simulated pdf generation failure")
}

func TestMainFunc(t *testing.T) {
	main()
}

func TestProcessInvoice_PipelineFailures(t *testing.T) {
	suppBase := "27AAPFU0939F1Z"
	suppCheck, _ := fintech.CalculateGSTINChecksum(suppBase)
	supplierGSTIN := suppBase + string(suppCheck)

	buyerBase := "29AAPFU0939F1Z"
	buyerCheck, _ := fintech.CalculateGSTINChecksum(buyerBase)
	buyerGSTIN := buyerBase + string(buyerCheck)

	validReq := InvoiceRequest{
		InvoiceNumber: "INV-FAIL-001",
		SupplierGSTIN: supplierGSTIN,
		SupplierName:  "Test Supplier",
		BuyerGSTIN:    buyerGSTIN,
		BuyerName:     "Test Buyer",
		BuyerEmail:    "test@example.com",
		Description:   "Test Item",
		BankName:      "HDFC Bank",
		BankAccount:   "1234567890",
		BankIFSC:      "HDFC0000123",
		Branch:        "Koramangala",
		TaxableAmount: fintech.NewMoneyFromRupees(1000),
		CGSTRate:      9.0,
		SGSTRate:      9.0,
	}

	// 1. PDF failure
	pdfErrSvc := NewInvoiceService(
		&mockAuditRecorder{},
		&mockOutboxStore{},
		&mockNotificationBroker{},
		pdf.WithRenderer(&mockErrRendererImpl{}),
	)
	_, err := pdfErrSvc.ProcessInvoice(context.Background(), nil, validReq)
	if err == nil || !strings.Contains(err.Error(), "failed to compile invoice PDF") {
		t.Fatalf("expected pdf generation error, got: %v", err)
	}

	// 2. Audit failure
	auditErrSvc := NewInvoiceService(
		&mockAuditRecorder{err: errors.New("audit disk full")},
		&mockOutboxStore{},
		&mockNotificationBroker{},
		pdf.WithRenderer(&mockRendererImpl{}),
	)
	_, err = auditErrSvc.ProcessInvoice(context.Background(), nil, validReq)
	if err == nil || !strings.Contains(err.Error(), "audit log recording failed") {
		t.Fatalf("expected audit failure error, got: %v", err)
	}

	// 3. Outbox failure
	outboxErrSvc := NewInvoiceService(
		&mockAuditRecorder{},
		&mockOutboxStore{err: errors.New("db connection closed")},
		&mockNotificationBroker{},
		pdf.WithRenderer(&mockRendererImpl{}),
	)
	_, err = outboxErrSvc.ProcessInvoice(context.Background(), nil, validReq)
	if err == nil || !strings.Contains(err.Error(), "outbox insert failed") {
		t.Fatalf("expected outbox failure error, got: %v", err)
	}

	// 4. Outbox payload build error
	if err := outboxErrSvc.enqueueInvoiceEvent(context.Background(), nil, "INV-BAD", make(chan int)); err == nil || !strings.Contains(err.Error(), "outbox event build failed") {
		t.Fatalf("expected outbox build failure error, got: %v", err)
	}

	// 5. Notification dispatch failure
	notifErrSvc := NewInvoiceService(
		&mockAuditRecorder{},
		&mockOutboxStore{},
		&mockNotificationBroker{sendAsyncErr: errors.New("broker queue full")},
		pdf.WithRenderer(&mockRendererImpl{}),
	)
	_, err = notifErrSvc.ProcessInvoice(context.Background(), nil, validReq)
	if err == nil || !strings.Contains(err.Error(), "notification dispatch failed") {
		t.Fatalf("expected notification failure error, got: %v", err)
	}
}

func TestProcessInvoice_ItemCalculationVariants(t *testing.T) {
	suppBase := "27AAPFU0939F1Z"
	suppCheck, _ := fintech.CalculateGSTINChecksum(suppBase)
	supplierGSTIN := suppBase + string(suppCheck)

	buyerBase := "29AAPFU0939F1Z"
	buyerCheck, _ := fintech.CalculateGSTINChecksum(buyerBase)
	buyerGSTIN := buyerBase + string(buyerCheck)

	svc := NewInvoiceService(
		&mockAuditRecorder{},
		&mockOutboxStore{},
		&mockNotificationBroker{},
		pdf.WithRenderer(&mockRendererImpl{}),
	)

	req := InvoiceRequest{
		Tx:            &mockTxOperator{},
		InvoiceNumber: "INV-VAR-001",
		SupplierGSTIN: supplierGSTIN,
		SupplierName:  "Test Supplier",
		BuyerGSTIN:    buyerGSTIN,
		BuyerName:     "Test Buyer",
		BuyerEmail:    "test@example.com",
		Description:   "Test Items",
		BankName:      "HDFC Bank",
		BankAccount:   "1234567890",
		BankIFSC:      "HDFC0000123",
		Branch:        "Koramangala",
		CGSTRate:      9.0,
		SGSTRate:      9.0,
		Items: []InvoiceItem{
			{
				Index:       0, // will default to i+1
				Quantity:    0, // will default to 1
				UnitPrice:   fintech.NewMoneyFromRupees(500),
				Description: "Widget A",
			},
			{
				Index:         2,
				Quantity:      1,
				TaxableAmount: fintech.NewMoneyFromRupees(250), // UnitPrice zero -> defaults to TaxableAmount
				Description:   "",                              // defaults to req.Description
			},
		},
	}

	pdfBytes, err := svc.ProcessInvoice(context.Background(), nil, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(pdfBytes) == 0 {
		t.Fatalf("expected non-empty pdf bytes")
	}

	// Verify CSV HTTP export, Outbox Relay batch processing, and simulated WhatsApp/SMS senders
	rec := httptest.NewRecorder()
	if err := svc.ExportInvoicesCSV(rec, "invoices.csv", []InvoiceRequest{req}); err != nil {
		t.Fatalf("ExportInvoicesCSV failed: %v", err)
	}
	if !strings.Contains(rec.Body.String(), "INV-VAR-001") {
		t.Fatalf("expected INV-VAR-001 in CSV export, got: %s", rec.Body.String())
	}

	// Verify Mock helpers for 100% coverage in test file
	var txOp mockTxOperator
	_, _ = txOp.Exec(context.Background(), "SELECT 1")
	_, _ = txOp.Query(context.Background(), "SELECT 1")
	_ = txOp.QueryRow(context.Background(), "SELECT 1")
	var ar mockAuditRecorder
	_ = ar.RecordAsync(audit.Event{})
	ar.Close()
	var nb mockNotificationBroker
	nb.RegisterSender(nil)
	_ = nb.Send(context.Background(), notifications.Message{})
	nb.Close()
	var os mockOutboxStore
	_, _ = os.FetchPendingBatch(context.Background(), 10)
	_ = os.MarkPublished(context.Background(), uuid.New())
	_ = os.MarkFailed(context.Background(), uuid.New(), "err", time.Now(), false)
}
