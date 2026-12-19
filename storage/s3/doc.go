// Package s3 provides an optional S3-compatible object storage adapter submodule
// (AWS S3, Cloudflare R2, and MinIO) built on github.com/minio/minio-go/v7.
//
// It lives in its own Go module (github.com/abeta-dev/go-app-kit/storage/s3) so
// the root go-app-kit module remains free of object-storage SDK dependencies.
//
// Store implements storage.Store and storage.Copier (server-side CopyObject),
// adds SigV4 Content-Length-bound PresignPutWithLength, policy-constrained
// PresignPost, attachment-safe PresignGetWithOptions, and NewScopedStore for
// dual-bucket public/private routing with optional tenant key prefixing.
package s3
