# CodeGraph & Exported Symbol Index — `go-app-kit` (v0.9.0)

> **Step 5 of the Mandatory Grounding Order** (`AGENTS.md` -> `docs/ARCHITECTURE.md` -> `docs/FLOWS.md` -> `skills/*/SKILL.md` -> **`docs/CODEGRAPH.md`** -> targeted source reads only for verification).

This deterministic AST index maps every production package, internal/external dependency edge, and exported symbol with exact `file:line` coordinates for `github.com/abeta-dev/go-app-kit` (`v0.9.0`, Go `1.26.0`). Use it to jump directly to verified targets instead of scanning entire source trees.

## 1. Graph Summary

| Metric | Measured Value |
| :--- | :--- |
| **Module** | `github.com/abeta-dev/go-app-kit` (`v0.9.0`) |
| **Indexed Go Packages** | `10` (`9` Depth-0 internal leaf packages) |
| **Exported AST Symbols** | `343` (types, interfaces, structs, functions, methods, consts, vars) |
| **Distinct External Packages Imported** | `7` |
| **Local Semantic Graph (Optional)** | `graphify-out/GRAPH_REPORT.md` & `graphify-out/graph.json` (gitignored local cache) |

## 2. Package Dependency Graph (DAG)

| Package | DAG Depth | Fan-In | Internal Imports (`github.com/abeta-dev/go-app-kit/*`) | External Imports | Exported Symbols |
| :--- | :---: | :---: | :--- | :--- | :---: |
| `audit` | 0 | 1 | _none (pure leaf)_ | `github.com/abeta-dev/go-libs/workerpool`, `github.com/google/uuid`, `github.com/jackc/pgx/v5/pgconn` | 27 |
| `consent` | 0 | 0 | _none (pure leaf)_ | `github.com/google/uuid` | 17 |
| `examples/invoice_service` | 1 | 0 | `audit`, `export`, `notifications`, `outbox`, `pdf` | `github.com/abeta-dev/go-fintech-india` | 6 |
| `expirywatch` | 0 | 0 | _none (pure leaf)_ | _stdlib only_ | 10 |
| `export` | 0 | 1 | _none (pure leaf)_ | `github.com/andybalholm/brotli` | 24 |
| `notifications` | 0 | 1 | _none (pure leaf)_ | `github.com/abeta-dev/go-libs/workerpool`, `github.com/google/uuid` | 82 |
| `outbox` | 0 | 1 | _none (pure leaf)_ | `github.com/google/uuid`, `github.com/jackc/pgx/v5`, `github.com/jackc/pgx/v5/pgconn` | 48 |
| `pdf` | 0 | 1 | _none (pure leaf)_ | `github.com/SebastiaanKlippert/go-wkhtmltopdf` | 49 |
| `scheduler` | 0 | 0 | _none (pure leaf)_ | _stdlib only_ | 35 |
| `storage` | 0 | 0 | _none (pure leaf)_ | _stdlib only_ | 45 |

### High Fan-In Internal Hub Packages

- **`audit`** — imported by `1` internal packages
- **`export`** — imported by `1` internal packages
- **`notifications`** — imported by `1` internal packages
- **`outbox`** — imported by `1` internal packages
- **`pdf`** — imported by `1` internal packages

## 3. Exported Symbol Coordinates (`file:line`)

Use these exact `file:line` coordinates in **Step 6** to verify signatures and edge cases without broad directory scans.

### `audit` (27 symbols)

- **Types / Interfaces / Structs**: `DBOperator` (`audit/audit.go:32`), `Actor` (`audit/audit.go:37`), `FieldDiff` (`audit/audit.go:75`), `Event` (`audit/audit.go:81`), `Recorder` (`audit/audit.go:165`), `QueueFullPolicy` (`audit/audit.go:172`), `Option` (`audit/audit.go:190`), `Config` (`audit/audit.go:216`)
- **Functions / Methods**: `ContextWithActor` (`audit/audit.go:46`), `ActorFromContext` (`audit/audit.go:51`), `WithComment` (`audit/audit.go:58`), `Comment` (`audit/audit.go:63`), `ComputeHash` (`audit/audit.go:98`), `ComputeDiff` (`audit/audit.go:114`), `NewEvent` (`audit/audit.go:140`), `WithTableName` (`audit/audit.go:195`), `WithSyncFallbackTimeout` (`audit/audit.go:207`), `NewPGRecorder` (`audit/audit.go:240`), `*pgRecorder.Record` (`audit/audit.go:304`), `*pgRecorder.RecordAsync` (`audit/audit.go:374`), `*pgRecorder.Close` (`audit/audit.go:423`)
- **Constants / Vars**: `ErrMissingDB` (`audit/audit.go:22`), `ErrInvalidTableName` (`audit/audit.go:23`), `PolicyFallbackSync` (`audit/audit.go:177`), `PolicyBlock` (`audit/audit.go:180`), `PolicyDrop` (`audit/audit.go:183`), `DefaultSyncFallbackTimeout` (`audit/audit.go:187`)

### `consent` (17 symbols)

- **Types / Interfaces / Structs**: `Decision` (`consent/consent.go:20`), `Receipt` (`consent/consent.go:38`), `Option` (`consent/consent.go:51`), `Summary` (`consent/consent.go:154`)
- **Functions / Methods**: `WithID` (`consent/consent.go:54`), `WithRemarks` (`consent/consent.go:63`), `WithIPHash` (`consent/consent.go:70`), `WithRecordedAt` (`consent/consent.go:77`), `ValidateDecision` (`consent/consent.go:87`), `NewReceipt` (`consent/consent.go:102`), `HashIP` (`consent/consent.go:144`), `Summarize` (`consent/consent.go:165`)
- **Constants / Vars**: `DecisionAcknowledged` (`consent/consent.go:24`), `DecisionConsented` (`consent/consent.go:25`), `DecisionDeclined` (`consent/consent.go:26`), `ErrInvalidDecision` (`consent/consent.go:31`), `ErrMissingField` (`consent/consent.go:33`)

### `examples/invoice_service` (6 symbols)

- **Types / Interfaces / Structs**: `InvoiceItem` (`examples/invoice_service/service.go:20`), `InvoiceRequest` (`examples/invoice_service/service.go:35`), `InvoiceService` (`examples/invoice_service/service.go:55`)
- **Functions / Methods**: `NewInvoiceService` (`examples/invoice_service/service.go:63`), `*InvoiceService.ProcessInvoice` (`examples/invoice_service/service.go:101`), `*InvoiceService.ExportInvoicesCSV` (`examples/invoice_service/service.go:309`)

### `expirywatch` (10 symbols)

- **Types / Interfaces / Structs**: `Status` (`expirywatch/expirywatch.go:14`), `Item` (`expirywatch/expirywatch.go:25`), `EvaluatedItem` (`expirywatch/expirywatch.go:34`), `Alert` (`expirywatch/expirywatch.go:41`), `Report` (`expirywatch/expirywatch.go:53`)
- **Functions / Methods**: `Evaluate` (`expirywatch/expirywatch.go:70`)
- **Constants / Vars**: `StatusVerified` (`expirywatch/expirywatch.go:18`), `StatusExpiring` (`expirywatch/expirywatch.go:19`), `StatusExpired` (`expirywatch/expirywatch.go:20`), `StatusPending` (`expirywatch/expirywatch.go:21`)

### `export` (24 symbols)

- **Types / Interfaces / Structs**: `CSVOptions` (`export/csv.go:12`), `CSVOption` (`export/csv.go:21`), `Option` (`export/csv.go:24`), `CSVStreamer` (`export/csv.go:63`), `Column` (`export/export.go:6`), `Exporter` (`export/export.go:12`), `WriterFlusher` (`export/export.go:21`)
- **Functions / Methods**: `DefaultCSVOptions` (`export/csv.go:27`), `WithDelimiter` (`export/csv.go:38`), `WithCRLF` (`export/csv.go:43`), `WithBOM` (`export/csv.go:48`), `WithFlushInterval` (`export/csv.go:53`), `WithFormulaSanitization` (`export/csv.go:58`), `NewCSVStreamer` (`export/csv.go:73`), `*CSVStreamer[T].WriteHeader` (`export/csv.go:92`), `SanitizeCSVCell` (`export/csv.go:150`), `*CSVStreamer[T].WriteRow` (`export/csv.go:175`), `*CSVStreamer[T].WriteRows` (`export/csv.go:207`), `*CSVStreamer[T].RowCount` (`export/csv.go:217`), `*CSVStreamer[T].Flush` (`export/csv.go:222`), `*CSVStreamer[T].Close` (`export/csv.go:228`), `NegotiateEncoding` (`export/http.go:73`), `StreamHTTP` (`export/http.go:176`), `StreamHTTPCompressed` (`export/http.go:184`)

### `notifications` (82 symbols)

- **Types / Interfaces / Structs**: `BrevoConfig` (`notifications/brevo.go:25`), `Broker` (`notifications/broker.go:22`), `Config` (`notifications/broker.go:30`), `ServiceWindow` (`notifications/cascade.go:18`), `CascadePolicy` (`notifications/cascade.go:34`), `CascadeDecision` (`notifications/cascade.go:42`), `SendMailFunc` (`notifications/email.go:20`), `EmailConfig` (`notifications/email.go:23`), `HTTPClient` (`notifications/slack.go:14`), `SlackConfig` (`notifications/slack.go:19`), `SMSConfig` (`notifications/sms.go:22`), `Channel` (`notifications/types.go:9`), `Priority` (`notifications/types.go:22`), `Attachment` (`notifications/types.go:33`), `Message` (`notifications/types.go:40`), `Sender` (`notifications/types.go:54`), `WebhookConfig` (`notifications/webhook.go:47`), `WebhookVerifier` (`notifications/webhook.go:145`), `WhatsAppConfig` (`notifications/whatsapp.go:26`)
- **Functions / Methods**: `NewBrevoSender` (`notifications/brevo.go:38`), `*brevoSender.Channel` (`notifications/brevo.go:74`), `*brevoSender.Send` (`notifications/brevo.go:151`), `DefaultConfig` (`notifications/broker.go:37`), `NewBroker` (`notifications/broker.go:54`), `*defaultBroker.RegisterSender` (`notifications/broker.go:75`), `*defaultBroker.Send` (`notifications/broker.go:82`), `*defaultBroker.SendAsync` (`notifications/broker.go:128`), `*defaultBroker.Close` (`notifications/broker.go:156`), `*ServiceWindow.IsOpen` (`notifications/cascade.go:25`), `EvaluateCascade` (`notifications/cascade.go:51`), `NewEmailSender` (`notifications/email.go:38`), `*emailSender.Channel` (`notifications/email.go:45`), `*emailSender.Send` (`notifications/email.go:81`), `NewSlackSender` (`notifications/slack.go:31`), `*slackSender.Channel` (`notifications/slack.go:38`), `*slackSender.Send` (`notifications/slack.go:42`), `NewSMSSender` (`notifications/sms.go:37`), `*smsSender.Channel` (`notifications/sms.go:58`), `*smsSender.Send` (`notifications/sms.go:62`), `NewWebhookSender` (`notifications/webhook.go:59`), `*webhookSender.Channel` (`notifications/webhook.go:66`), `*webhookSender.Send` (`notifications/webhook.go:70`), `ComputeWebhookSignature` (`notifications/webhook.go:114`), `ParseWebhookTimestamp` (`notifications/webhook.go:123`), `NewWebhookVerifier` (`notifications/webhook.go:152`), `*WebhookVerifier.Verify` (`notifications/webhook.go:189`), `VerifyWebhook` (`notifications/webhook.go:234`), `NewWhatsAppSender` (`notifications/whatsapp.go:39`), `*whatsAppSender.Channel` (`notifications/whatsapp.go:66`), `*whatsAppSender.Send` (`notifications/whatsapp.go:70`)
- **Constants / Vars**: `ErrBrevoAPIKeyMissing` (`notifications/brevo.go:19`), `ErrBrevoSenderMissing` (`notifications/brevo.go:21`), `ErrNoSenderRegistered` (`notifications/broker.go:16`), `ErrEmptyRecipients` (`notifications/broker.go:17`), `ErrBrokerClosed` (`notifications/broker.go:18`), `ChannelWhatsAppSession` (`notifications/cascade.go:12`), `ChannelWhatsAppTemplate` (`notifications/cascade.go:13`), `ChannelDLTSMS` (`notifications/cascade.go:14`), `ErrSMSConfigMissing` (`notifications/sms.go:18`), `ChannelEmail` (`notifications/types.go:13`), `ChannelSlack` (`notifications/types.go:14`), `ChannelWebhook` (`notifications/types.go:15`), `ChannelInApp` (`notifications/types.go:16`), `ChannelWhatsApp` (`notifications/types.go:17`), `ChannelSMS` (`notifications/types.go:18`), `PriorityLow` (`notifications/types.go:26`), `PriorityNormal` (`notifications/types.go:27`), `PriorityHigh` (`notifications/types.go:28`), `PriorityCritical` (`notifications/types.go:29`), `HeaderWebhookTimestamp` (`notifications/webhook.go:22`), `HeaderSignatureSHA256` (`notifications/webhook.go:23`), `HeaderAltTimestamp` (`notifications/webhook.go:24`), `HeaderSignatureVersion` (`notifications/webhook.go:25`), `SignatureVersionV1` (`notifications/webhook.go:26`), `DefaultWebhookTolerance` (`notifications/webhook.go:31`), `ErrInvalidSignature` (`notifications/webhook.go:35`), `ErrEmptySignature` (`notifications/webhook.go:37`), `ErrMissingTimestamp` (`notifications/webhook.go:39`), `ErrInvalidTimestamp` (`notifications/webhook.go:41`), `ErrTimestampExpired` (`notifications/webhook.go:43`), `ErrWhatsAppTokenMissing` (`notifications/whatsapp.go:20`), `ErrWhatsAppPhoneIDMissing` (`notifications/whatsapp.go:22`)

### `outbox` (48 symbols)

- **Types / Interfaces / Structs**: `Status` (`outbox/event.go:12`), `Event` (`outbox/event.go:31`), `Publisher` (`outbox/relay.go:19`), `PublisherFunc` (`outbox/relay.go:24`), `RelayConfig` (`outbox/relay.go:31`), `Relay` (`outbox/relay.go:45`), `NonRetryableError` (`outbox/retry.go:55`), `DBOperator` (`outbox/store.go:25`), `Dialect` (`outbox/store.go:32`), `StoreOption` (`outbox/store.go:39`), `Store` (`outbox/store.go:74`)
- **Functions / Methods**: `Status.IsTerminal` (`outbox/event.go:26`), `NewEvent` (`outbox/event.go:50`), `*Event.UnmarshalPayload` (`outbox/event.go:78`), `*Event.IsDeadLetter` (`outbox/event.go:86`), `*Event.MarkDeadLetter` (`outbox/event.go:91`), `PublisherFunc.Publish` (`outbox/relay.go:26`), `NewRelay` (`outbox/relay.go:90`), `*Relay.ProcessBatch` (`outbox/relay.go:137`), `*Relay.Start` (`outbox/relay.go:192`), `BackoffWithJitter` (`outbox/retry.go:14`), `*NonRetryableError.Error` (`outbox/retry.go:59`), `*NonRetryableError.Unwrap` (`outbox/retry.go:66`), `*NonRetryableError.Is` (`outbox/retry.go:71`), `*NonRetryableError.NonRetryable` (`outbox/retry.go:75`), `MarkNonRetryable` (`outbox/retry.go:80`), `IsNonRetryable` (`outbox/retry.go:96`), `WithDialect` (`outbox/store.go:42`), `WithTableName` (`outbox/store.go:51`), `WithLeaseDuration` (`outbox/store.go:63`), `NewPGStore` (`outbox/store.go:90`), `*pgStore.Insert` (`outbox/store.go:104`), `*pgStore.FetchPendingBatch` (`outbox/store.go:166`), `*pgStore.MarkPublished` (`outbox/store.go:225`), `*pgStore.MarkFailed` (`outbox/store.go:261`)
- **Constants / Vars**: `StatusPending` (`outbox/event.go:15`), `StatusProcessing` (`outbox/event.go:16`), `StatusPublished` (`outbox/event.go:17`), `StatusDeadLetter` (`outbox/event.go:18`), `StatusFailed` (`outbox/event.go:22`), `ErrMissingStore` (`outbox/relay.go:13`), `ErrMissingPublisher` (`outbox/relay.go:14`), `ErrInvalidLeaseDuration` (`outbox/relay.go:15`), `ErrNonRetryable` (`outbox/retry.go:48`), `ErrPoisonPill` (`outbox/retry.go:49`), `ErrInvalidTableName` (`outbox/store.go:18`), `ErrLeaseExpired` (`outbox/store.go:22`), `DialectPostgres` (`outbox/store.go:35`)

### `pdf` (49 symbols)

- **Types / Interfaces / Structs**: `ChromiumCommandRunner` (`pdf/chromium.go:29`), `ChromiumOption` (`pdf/chromium.go:32`), `ChromiumRenderer` (`pdf/chromium.go:82`), `Renderer` (`pdf/pdf.go:24`), `WkhtmlRenderer` (`pdf/pdf.go:35`), `Options` (`pdf/pdf.go:159`), `Option` (`pdf/pdf.go:176`), `PureGoOption` (`pdf/purego.go:19`), `PureGoRenderer` (`pdf/purego.go:42`)
- **Functions / Methods**: `WithChromiumBinary` (`pdf/chromium.go:35`), `WithChromiumExtraArgs` (`pdf/chromium.go:42`), `WithChromiumMaxConcurrency` (`pdf/chromium.go:53`), `WithChromiumNoSandbox` (`pdf/chromium.go:62`), `WithChromiumCommandRunner` (`pdf/chromium.go:69`), `NewChromiumRenderer` (`pdf/chromium.go:95`), `FindChromiumBinary` (`pdf/chromium.go:132`), `*ChromiumRenderer.Render` (`pdf/chromium.go:168`), `NewWkhtmlRenderer` (`pdf/pdf.go:45`), `*wkhtmlGenerator.AddPage` (`pdf/pdf.go:87`), `*wkhtmlGenerator.Create` (`pdf/pdf.go:91`), `*wkhtmlGenerator.CreateContext` (`pdf/pdf.go:95`), `*wkhtmlGenerator.Bytes` (`pdf/pdf.go:99`), `*WkhtmlRenderer.Render` (`pdf/pdf.go:115`), `DefaultOptions` (`pdf/pdf.go:180`), `WithContext` (`pdf/pdf.go:196`), `WithMaxConcurrency` (`pdf/pdf.go:205`), `WithSemaphore` (`pdf/pdf.go:214`), `WithPageSize` (`pdf/pdf.go:221`), `WithOrientation` (`pdf/pdf.go:226`), `WithMargins` (`pdf/pdf.go:231`), `WithDPI` (`pdf/pdf.go:241`), `WithTitle` (`pdf/pdf.go:246`), `WithLocalFileAccess` (`pdf/pdf.go:252`), `WithRenderer` (`pdf/pdf.go:257`), `Generate` (`pdf/pdf.go:285`), `GenerateWithContext` (`pdf/pdf.go:310`), `RenderTemplate` (`pdf/pdf.go:318`), `GenerateFromTemplate` (`pdf/pdf.go:336`), `GenerateFromTemplateWithContext` (`pdf/pdf.go:346`), `WithPureGoFontSize` (`pdf/purego.go:22`), `WithPureGoLineHeight` (`pdf/purego.go:31`), `NewPureGoRenderer` (`pdf/purego.go:48`), `*PureGoRenderer.Render` (`pdf/purego.go:77`)
- **Constants / Vars**: `ErrChromiumNotFound` (`pdf/chromium.go:22`), `ErrInvalidPDFOutput` (`pdf/chromium.go:24`), `ErrNoRendererAvailable` (`pdf/pdf.go:20`), `DefaultMaxConcurrency` (`pdf/pdf.go:29`), `GSTInvoiceTemplate` (`pdf/templates.go:10`), `ReceiptTemplate` (`pdf/templates.go:15`)

### `scheduler` (35 symbols)

- **Types / Interfaces / Structs**: `FileLeaseOption` (`scheduler/file_lease.go:71`), `FileLeaseStore` (`scheduler/file_lease.go:118`), `JobFunc` (`scheduler/scheduler.go:32`), `JobConfig` (`scheduler/scheduler.go:35`), `LeaseStore` (`scheduler/scheduler.go:44`), `MemoryLeaseStore` (`scheduler/scheduler.go:56`), `Option` (`scheduler/scheduler.go:125`), `Scheduler` (`scheduler/scheduler.go:147`)
- **Functions / Methods**: `WithFileLeaseMode` (`scheduler/file_lease.go:74`), `WithFileLeaseDirMode` (`scheduler/file_lease.go:85`), `WithFileLeasePID` (`scheduler/file_lease.go:96`), `WithProcessAliveChecker` (`scheduler/file_lease.go:106`), `NewFileLeaseStore` (`scheduler/file_lease.go:131`), `*FileLeaseStore.LockFilePath` (`scheduler/file_lease.go:162`), `*FileLeaseStore.TryAcquire` (`scheduler/file_lease.go:171`), `*FileLeaseStore.Release` (`scheduler/file_lease.go:270`), `*FileLeaseStore.Close` (`scheduler/file_lease.go:321`), `NewMemoryLeaseStore` (`scheduler/scheduler.go:62`), `*MemoryLeaseStore.TryAcquire` (`scheduler/scheduler.go:70`), `*MemoryLeaseStore.Release` (`scheduler/scheduler.go:102`), `WithClock` (`scheduler/scheduler.go:128`), `WithErrorHandler` (`scheduler/scheduler.go:138`), `NewScheduler` (`scheduler/scheduler.go:158`), `*Scheduler.Register` (`scheduler/scheduler.go:182`), `*Scheduler.RunOnce` (`scheduler/scheduler.go:211`), `*Scheduler.Start` (`scheduler/scheduler.go:243`)
- **Constants / Vars**: `ErrInvalidLockDir` (`scheduler/file_lease.go:24`), `ErrInvalidFileMode` (`scheduler/file_lease.go:26`), `ErrInvalidJobName` (`scheduler/scheduler.go:16`), `ErrNilJobFunc` (`scheduler/scheduler.go:18`), `ErrInvalidInterval` (`scheduler/scheduler.go:20`), `ErrInvalidLeaseTTL` (`scheduler/scheduler.go:22`), `ErrDuplicateJob` (`scheduler/scheduler.go:24`), `ErrNilLeaseStore` (`scheduler/scheduler.go:26`), `ErrEmptyNodeID` (`scheduler/scheduler.go:28`)

### `storage` (45 symbols)

- **Types / Interfaces / Structs**: `LocalOption` (`storage/local.go:59`), `LocalStore` (`storage/local.go:130`), `ObjectMeta` (`storage/storage.go:44`), `PutInput` (`storage/storage.go:54`), `PresignedURL` (`storage/storage.go:62`), `Store` (`storage/storage.go:70`), `Option` (`storage/storage.go:98`), `MemoryStore` (`storage/storage.go:151`)
- **Functions / Methods**: `WithLocalMaxObjectBytes` (`storage/local.go:62`), `WithLocalBaseURL` (`storage/local.go:73`), `WithLocalSigningSecret` (`storage/local.go:85`), `WithLocalClock` (`storage/local.go:96`), `WithFilePerm` (`storage/local.go:106`), `WithDirPerm` (`storage/local.go:117`), `NewLocalStore` (`storage/local.go:146`), `*LocalStore.RootDir` (`storage/local.go:188`), `*LocalStore.Put` (`storage/local.go:195`), `*LocalStore.Get` (`storage/local.go:238`), `*LocalStore.Head` (`storage/local.go:267`), `*LocalStore.Delete` (`storage/local.go:288`), `*LocalStore.PresignGet` (`storage/local.go:316`), `*LocalStore.PresignPut` (`storage/local.go:321`), `*LocalStore.VerifyPresignedURL` (`storage/local.go:327`), `ValidateKey` (`storage/storage.go:82`), `WithMaxObjectBytes` (`storage/storage.go:101`), `WithBaseURL` (`storage/storage.go:112`), `WithSigningSecret` (`storage/storage.go:124`), `WithClock` (`storage/storage.go:135`), `NewMemoryStore` (`storage/storage.go:161`), `*MemoryStore.Put` (`storage/storage.go:182`), `*MemoryStore.Get` (`storage/storage.go:228`), `*MemoryStore.Head` (`storage/storage.go:248`), `*MemoryStore.Delete` (`storage/storage.go:267`), `*MemoryStore.PresignGet` (`storage/storage.go:289`), `*MemoryStore.PresignPut` (`storage/storage.go:294`), `*MemoryStore.VerifyPresignedURL` (`storage/storage.go:300`)
- **Constants / Vars**: `ErrInvalidRootDir` (`storage/local.go:25`), `ErrInvalidFileMode` (`storage/local.go:27`), `ErrInvalidKey` (`storage/storage.go:28`), `ErrObjectNotFound` (`storage/storage.go:30`), `ErrObjectTooLarge` (`storage/storage.go:32`), `ErrEmptyContentType` (`storage/storage.go:34`), `ErrInvalidExpiry` (`storage/storage.go:36`), `ErrInvalidBaseURL` (`storage/storage.go:38`), `ErrEmptySigningSecret` (`storage/storage.go:40`)

## 4. Verification Lookup Commands

Before reading full source files, verify a symbol signature directly with `go doc`:

```bash
go doc github.com/abeta-dev/go-app-kit/<pkg>.<SymbolName>
```
