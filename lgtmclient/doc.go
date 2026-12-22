// Package lgtmclient provides an SSRF-hardened observability client for LGTM
// stacks (Loki, Grafana, Tempo, Mimir/Prometheus, Alertmanager, OpenTelemetry
// Collector, Pyroscope, and Prometheus node_exporter) plus a deterministic
// Linux procfs host metrics reader.
//
// By default, New validates all configured endpoints and outbound network dials
// with github.com/abeta-dev/go-libs/urlguard (rejecting private, loopback,
// link-local, metadata, and single-label hosts as well as embedded URL
// credentials and non-HTTP(S) schemes). Callers running LGTM components on
// internal VPC, Docker, Kubernetes, or loopback networks can explicitly opt in
// via WithAllowPrivateNetworks(true) while preserving scheme, syntax,
// credential, and redirect-blocking safeguards.
package lgtmclient
