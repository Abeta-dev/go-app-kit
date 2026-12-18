// Package avscan provides a pluggable, zero-dependency malware and antivirus
// scanning port (Scanner) alongside a production ClamAV TCP adapter
// (ClamAVScanner) supporting the zPING and zINSTREAM wire protocol, as well as
// deterministic NoopScanner and FuncScanner test/development adapters.
//
// Security and concurrency invariants:
//   - Fail-closed by default (WithFailOpen defaults to false); infected
//     payloads, oversized streams, and caller context cancellations never fail
//     open.
//   - Bounded input streaming via WithMaxBytes and bounded ClamAV response
//     reading via MaxResponseBytes prevent unbounded memory/wire abuse.
//   - Immediate cancellation via context.AfterFunc interrupts in-flight TCP
//     I/O without leaking goroutines or file descriptors.
package avscan
