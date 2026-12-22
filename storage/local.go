package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	defaultLocalFilePerm os.FileMode = 0o600
	defaultLocalDirPerm  os.FileMode = 0o700
)

var (
	// ErrInvalidRootDir is returned when NewLocalStore is called with an empty root directory.
	ErrInvalidRootDir = errors.New("storage: root directory must not be empty")
	// ErrInvalidFileMode is returned when a zero file or directory permission mode is supplied.
	ErrInvalidFileMode = errors.New("storage: permission mode must be non-zero")
)

type localFSOps struct {
	abs        func(string) (string, error)
	mkdirAll   func(string, os.FileMode) error
	createTemp func(string, string) (*os.File, error)
	chmodFile  func(*os.File, os.FileMode) error
	syncFile   func(*os.File) error
	closeFile  func(*os.File) error
	link       func(string, string) error
	rename     func(string, string) error
	remove     func(string) error
	open       func(baseDir, relPath string) (*os.File, error)
	readFile   func(baseDir, relPath string) ([]byte, error)
	lstat      func(string) (os.FileInfo, error)
}

func openInRoot(baseDir, relPath string) (*os.File, error) {
	root, err := os.OpenRoot(baseDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.Open(relPath)
}

func readFileInRoot(baseDir, relPath string) ([]byte, error) {
	root, err := os.OpenRoot(baseDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.ReadFile(relPath)
}

func defaultLocalFSOps() localFSOps {
	return localFSOps{
		abs:        filepath.Abs,
		mkdirAll:   os.MkdirAll,
		createTemp: os.CreateTemp,
		chmodFile:  func(f *os.File, perm os.FileMode) error { return f.Chmod(perm) },
		syncFile:   func(f *os.File) error { return f.Sync() },
		closeFile:  func(f *os.File) error { return f.Close() },
		link:       os.Link,
		rename:     os.Rename,
		remove:     os.Remove,
		open:       openInRoot,
		readFile:   readFileInRoot,
		lstat:      os.Lstat,
	}
}

// LocalOption configures a LocalStore instance.
type LocalOption func(*LocalStore) error

// WithLocalMaxObjectBytes sets the maximum allowed object size in bytes for LocalStore.
func WithLocalMaxObjectBytes(limit int64) LocalOption {
	return func(s *LocalStore) error {
		if limit <= 0 || limit == math.MaxInt64 {
			return ErrObjectTooLarge
		}
		s.maxObjectBytes = limit
		return nil
	}
}

// WithLocalBaseURL configures the base HTTP/HTTPS endpoint used when constructing presigned URLs.
func WithLocalBaseURL(baseURL string) LocalOption {
	return func(s *LocalStore) error {
		validated, err := validateBaseURL(baseURL)
		if err != nil {
			return err
		}
		s.baseURL = validated
		return nil
	}
}

// WithLocalSigningSecret configures the HMAC-SHA256 secret key used to sign and verify presigned URLs.
func WithLocalSigningSecret(secret []byte) LocalOption {
	return func(s *LocalStore) error {
		if len(secret) == 0 {
			return ErrEmptySigningSecret
		}
		s.signingSecret = append([]byte(nil), secret...)
		return nil
	}
}

// WithLocalClock configures a deterministic clock source for timestamps and presigned URL expiration checks.
func WithLocalClock(nowFunc func() time.Time) LocalOption {
	return func(s *LocalStore) error {
		if nowFunc != nil {
			s.now = nowFunc
		}
		return nil
	}
}

// WithFilePerm sets the file permission mode applied to stored objects and metadata sidecars (default: 0600).
func WithFilePerm(perm os.FileMode) LocalOption {
	return func(s *LocalStore) error {
		if perm == 0 {
			return ErrInvalidFileMode
		}
		s.filePerm = perm
		return nil
	}
}

// WithDirPerm sets the directory permission mode applied when creating nested directories (default: 0700).
func WithDirPerm(perm os.FileMode) LocalOption {
	return func(s *LocalStore) error {
		if perm == 0 {
			return ErrInvalidFileMode
		}
		s.dirPerm = perm
		return nil
	}
}

// LocalStore is a thread-safe, local atomic filesystem implementation of Store.
// Every Put streams into a sibling temporary file with 0600 permissions, calls fsync,
// and atomically renames both the object payload and its JSON metadata sidecar into place.
type LocalStore struct {
	mu             sync.RWMutex
	rootDir        string
	objectsDir     string
	metaDir        string
	maxObjectBytes int64
	baseURL        string
	signingSecret  []byte
	now            func() time.Time
	filePerm       os.FileMode
	dirPerm        os.FileMode
	fs             localFSOps
}

// NewLocalStore initializes a LocalStore rooted at rootDir with strict 0700 directory
// and 0600 file permissions by default.
func NewLocalStore(rootDir string, opts ...LocalOption) (*LocalStore, error) {
	trimmed := strings.TrimSpace(rootDir)
	if trimmed == "" {
		return nil, ErrInvalidRootDir
	}

	store := &LocalStore{
		maxObjectBytes: defaultMaxObjectBytes,
		baseURL:        "https://storage.local",
		now:            time.Now,
		filePerm:       defaultLocalFilePerm,
		dirPerm:        defaultLocalDirPerm,
		fs:             defaultLocalFSOps(),
	}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(store); err != nil {
			return nil, err
		}
	}

	absRoot, err := store.fs.abs(trimmed)
	if err != nil {
		return nil, err
	}
	store.rootDir = absRoot
	store.objectsDir = filepath.Join(absRoot, "objects")
	store.metaDir = filepath.Join(absRoot, ".meta")

	if err := store.fs.mkdirAll(store.objectsDir, store.dirPerm); err != nil {
		return nil, err
	}
	if err := store.fs.mkdirAll(store.metaDir, store.dirPerm); err != nil {
		return nil, err
	}
	return store, nil
}

// RootDir returns the absolute root directory backing this LocalStore.
func (s *LocalStore) RootDir() string {
	return s.rootDir
}

// MaxObjectBytes returns the configured maximum object size limit in bytes.
func (s *LocalStore) MaxObjectBytes() int64 {
	return s.maxObjectBytes
}

// Put streams the payload into a sibling temp file with owner-only permissions (0600 by default),
// computes the SHA-256 hex digest while enforcing maxObjectBytes, fsyncs outside the store lock,
// and atomically commits both the object file and its metadata sidecar into place under lock.
func (s *LocalStore) Put(ctx context.Context, in PutInput) (ObjectMeta, error) {
	contentType, cacheControl, err := validatePutInput(ctx, in)
	if err != nil {
		return ObjectMeta{}, err
	}
	return s.writeObjectAtomic(in.Key, contentType, cacheControl, in.Body, in.Metadata)
}

// Get opens the stored object file and returns an io.ReadCloser alongside its cloned metadata.
func (s *LocalStore) Get(ctx context.Context, key string) (io.ReadCloser, ObjectMeta, error) {
	if err := ctx.Err(); err != nil {
		return nil, ObjectMeta{}, err
	}
	if err := ValidateKey(key); err != nil {
		return nil, ObjectMeta{}, err
	}

	relObj := filepath.FromSlash(key)
	relMeta := relObj + ".json"

	s.mu.RLock()
	defer s.mu.RUnlock()

	if err := s.verifyPathConfinement(key); err != nil {
		return nil, ObjectMeta{}, err
	}

	meta, err := s.readMetaFile(relMeta)
	if err != nil {
		return nil, ObjectMeta{}, err
	}

	f, err := s.fs.open(s.objectsDir, relObj)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ObjectMeta{}, ErrObjectNotFound
		}
		return nil, ObjectMeta{}, err
	}
	return f, cloneObjectMeta(meta), nil
}

// Head returns the stored object's cloned metadata from its sidecar file without reading object bytes.
func (s *LocalStore) Head(ctx context.Context, key string) (ObjectMeta, error) {
	if err := ctx.Err(); err != nil {
		return ObjectMeta{}, err
	}
	if err := ValidateKey(key); err != nil {
		return ObjectMeta{}, err
	}

	relMeta := filepath.FromSlash(key) + ".json"

	s.mu.RLock()
	defer s.mu.RUnlock()

	if err := s.verifyRelNoSymlink(s.metaDir, key+".json"); err != nil {
		return ObjectMeta{}, err
	}

	meta, err := s.readMetaFile(relMeta)
	if err != nil {
		return ObjectMeta{}, err
	}
	return cloneObjectMeta(meta), nil
}

// Delete removes both the object payload file and its metadata sidecar from disk.
func (s *LocalStore) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ValidateKey(key); err != nil {
		return err
	}

	objPath, metaPath := s.objectPaths(key)

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.verifyPathConfinement(key); err != nil {
		return err
	}

	errObj := s.fs.remove(objPath)
	errMeta := s.fs.remove(metaPath)
	if errors.Is(errObj, os.ErrNotExist) && errors.Is(errMeta, os.ErrNotExist) {
		return ErrObjectNotFound
	}
	if errObj != nil && !errors.Is(errObj, os.ErrNotExist) {
		return errObj
	}
	if errMeta != nil && !errors.Is(errMeta, os.ErrNotExist) {
		return errMeta
	}
	return nil
}

var (
	_ Copier              = (*LocalStore)(nil)
	_ OptionCopier        = (*LocalStore)(nil)
	_ VerifiedSHA256Store = (*LocalStore)(nil)
	_ OptionPresignGetter = (*LocalStore)(nil)
)

// VerifiedSHA256 reports true because LocalStore computes SHA-256 directly
// over streamed payload bytes during atomic staging and persists it in an owner-only sidecar.
func (s *LocalStore) VerifiedSHA256() bool {
	return true
}

// Copy streams srcKey to dstKey on disk via atomic temp-file writes with zero full-object RAM buffering.
func (s *LocalStore) Copy(ctx context.Context, srcKey, dstKey string) error {
	return s.CopyWithOptions(ctx, srcKey, dstKey, CopyOptions{})
}

// CopyWithOptions streams srcKey to dstKey on disk via atomic temp-file writes while applying
// optional Content-Type, Cache-Control, and metadata replacement rules.
func (s *LocalStore) CopyWithOptions(ctx context.Context, srcKey, dstKey string, opts CopyOptions) error {
	if err := validateCopyKeys(ctx, srcKey, dstKey); err != nil {
		return err
	}

	relSrcObj := filepath.FromSlash(srcKey)
	relSrcMeta := relSrcObj + ".json"

	s.mu.RLock()
	if err := s.verifyPathConfinement(srcKey); err != nil {
		s.mu.RUnlock()
		return err
	}
	srcMeta, err := s.readMetaFile(relSrcMeta)
	if err != nil {
		s.mu.RUnlock()
		return err
	}
	contentType, cacheControl, metadata, err := resolveCopyMeta(srcMeta, opts)
	if err != nil {
		s.mu.RUnlock()
		return err
	}
	srcFile, err := s.fs.open(s.objectsDir, relSrcObj)
	s.mu.RUnlock()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrObjectNotFound
		}
		return err
	}
	defer func() { _ = s.fs.closeFile(srcFile) }()

	_, err = s.writeObjectAtomic(dstKey, contentType, cacheControl, srcFile, metadata)
	return err
}

// PresignGet generates a deterministic HMAC-SHA256 presigned GET URL for downloading an object.
func (s *LocalStore) PresignGet(ctx context.Context, key string, ttl time.Duration) (PresignedURL, error) {
	return presignGet(ctx, s.baseURL, s.signingSecret, s.now, key, ttl)
}

// PresignGetWithOptions generates a deterministic HMAC-SHA256 presigned GET URL with
// optional signed RFC 5987 response-content-disposition and response-content-type overrides.
func (s *LocalStore) PresignGetWithOptions(ctx context.Context, key string, ttl time.Duration, opts PresignOptions) (PresignedURL, error) {
	return presignGetWithOptions(ctx, s.baseURL, s.signingSecret, s.now, key, ttl, opts)
}

// PresignPut generates a deterministic HMAC-SHA256 presigned PUT URL bound to key, contentType, and expiration.
func (s *LocalStore) PresignPut(ctx context.Context, key, contentType string, ttl time.Duration) (PresignedURL, error) {
	return presignPut(ctx, s.baseURL, s.signingSecret, s.now, key, contentType, ttl)
}

// VerifyPresignedURL validates the base URL origin, object key, expiration timestamp,
// and constant-time HMAC-SHA256 signature of a presigned URL.
func (s *LocalStore) VerifyPresignedURL(rawURL, method string, now time.Time) error {
	return verifyPresignedURL(s.baseURL, s.signingSecret, rawURL, method, now)
}

func (s *LocalStore) objectPaths(key string) (objPath, metaPath string) {
	relPath := filepath.FromSlash(key)
	objPath = filepath.Join(s.objectsDir, relPath)
	metaPath = filepath.Join(s.metaDir, relPath+".json")
	return objPath, metaPath
}

func (s *LocalStore) readMetaFile(relMetaPath string) (ObjectMeta, error) {
	raw, err := s.fs.readFile(s.metaDir, relMetaPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ObjectMeta{}, ErrObjectNotFound
		}
		return ObjectMeta{}, err
	}
	var meta ObjectMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return ObjectMeta{}, err
	}
	return meta, nil
}

func (s *LocalStore) verifyRelNoSymlink(baseDir, relSlashPath string) error {
	info, err := s.fs.lstat(baseDir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: symlink not allowed", ErrInvalidKey)
	}
	cur := baseDir
	for _, seg := range strings.Split(relSlashPath, "/") {
		cur = filepath.Join(cur, seg)
		fi, err := s.fs.lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink not allowed", ErrInvalidKey)
		}
	}
	return nil
}

func (s *LocalStore) verifyPathConfinement(key string) error {
	if err := s.verifyRelNoSymlink(s.objectsDir, key); err != nil {
		return err
	}
	return s.verifyRelNoSymlink(s.metaDir, key+".json")
}

func (s *LocalStore) writeObjectAtomic(key, contentType, cacheControl string, body io.Reader, metadata map[string]string) (ObjectMeta, error) {
	objPath, metaPath := s.objectPaths(key)

	objTmp, sizeBytes, digestHex, err := s.stageTempStream(key, objPath, ".obj-*.tmp", s.maxObjectBytes, body)
	if err != nil {
		return ObjectMeta{}, err
	}

	meta := ObjectMeta{
		Key:          key,
		ContentType:  contentType,
		CacheControl: cacheControl,
		SizeBytes:    sizeBytes,
		SHA256Hex:    digestHex,
		CreatedAt:    s.now().UTC(),
		Metadata:     cloneMetadata(metadata),
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		_ = s.fs.remove(objTmp)
		return ObjectMeta{}, err
	}

	metaTmp, _, _, err := s.stageTempStream(key, metaPath, ".meta-*.tmp", int64(len(metaJSON)), bytes.NewReader(metaJSON))
	if err != nil {
		_ = s.fs.remove(objTmp)
		return ObjectMeta{}, err
	}

	if err := s.commitStagedPair(key, objTmp, objPath, metaTmp, metaPath); err != nil {
		return ObjectMeta{}, err
	}
	return cloneObjectMeta(meta), nil
}

func (s *LocalStore) commitStagedPair(key, objTmp, objPath, metaTmp, metaPath string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.verifyPathConfinement(key); err != nil {
		_ = s.fs.remove(objTmp)
		_ = s.fs.remove(metaTmp)
		return err
	}

	_, statErr := s.fs.lstat(objPath)
	objExisted := statErr == nil
	backupPath := objTmp + ".bak"
	if objExisted {
		if err := s.fs.link(objPath, backupPath); err != nil {
			_ = s.fs.remove(objTmp)
			_ = s.fs.remove(metaTmp)
			return err
		}
	}

	if err := s.fs.rename(objTmp, objPath); err != nil {
		_ = s.fs.remove(objTmp)
		_ = s.fs.remove(metaTmp)
		if objExisted {
			_ = s.fs.remove(backupPath)
		}
		return err
	}
	if err := s.fs.rename(metaTmp, metaPath); err != nil {
		_ = s.fs.remove(metaTmp)
		if objExisted {
			_ = s.fs.rename(backupPath, objPath)
		} else {
			_ = s.fs.remove(objPath)
		}
		return err
	}
	if objExisted {
		_ = s.fs.remove(backupPath)
	}
	return nil
}

func (s *LocalStore) createConfinedTemp(key, dstPath, tmpPattern string) (*os.File, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.verifyPathConfinement(key); err != nil {
		return nil, err
	}
	parentDir := filepath.Dir(dstPath)
	if err := s.fs.mkdirAll(parentDir, s.dirPerm); err != nil {
		return nil, err
	}
	return s.fs.createTemp(parentDir, tmpPattern)
}

func (s *LocalStore) stageTempStream(key, dstPath, tmpPattern string, maxBytes int64, body io.Reader) (tmpPath string, sizeBytes int64, digestHex string, err error) {
	tmp, err := s.createConfinedTemp(key, dstPath, tmpPattern)
	if err != nil {
		return "", 0, "", err
	}
	tmpPath = tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = s.fs.closeFile(tmp)
			_ = s.fs.remove(tmpPath)
		}
	}()

	if err := s.fs.chmodFile(tmp, s.filePerm); err != nil {
		return "", 0, "", err
	}

	hasher := sha256.New()
	if body != nil {
		limited := io.LimitReader(body, maxBytes+1)
		n, copyErr := io.Copy(io.MultiWriter(tmp, hasher), limited)
		if copyErr != nil {
			return "", 0, "", copyErr
		}
		if n > maxBytes {
			return "", 0, "", ErrObjectTooLarge
		}
		sizeBytes = n
	}

	if err := s.fs.syncFile(tmp); err != nil {
		return "", 0, "", err
	}
	if err := s.fs.closeFile(tmp); err != nil {
		return "", 0, "", err
	}
	cleanup = false
	return tmpPath, sizeBytes, hex.EncodeToString(hasher.Sum(nil)), nil
}
