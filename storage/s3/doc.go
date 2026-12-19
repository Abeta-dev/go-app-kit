// SPDX-License-Identifier: MIT

// Package s3 provides an S3-compatible storage.Store and storage.Copier adapter
// built on github.com/minio/minio-go/v7 for AWS S3, Cloudflare R2, and MinIO.
//
// It lives in its own Go module (github.com/abeta-dev/go-app-kit/storage/s3) so
// consumers of the root go-app-kit module never pull minio-go/v7 unless they opt in.
// In addition to storage.Store and storage.Copier (server-side CopyObject), it exposes
// SigV4 Content-Length-bound presigned PUTs, policy-constrained presigned POSTs
// (AWS S3 / MinIO; use PresignPutWithLength on Cloudflare R2), attachment-safe
// presigned GETs, and dual-bucket/tenant-prefixed ScopedStore wiring.
package s3
