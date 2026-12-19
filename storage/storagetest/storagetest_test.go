// SPDX-License-Identifier: MIT

package storagetest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/storage"
)

type fakeReporter struct {
	fatals  []string
	skipped bool
}

func (f *fakeReporter) Helper() {}
func (f *fakeReporter) Fatalf(format string, args ...any) {
	f.fatals = append(f.fatals, fmt.Sprintf(format, args...))
}
func (f *fakeReporter) Skip(...any) { f.skipped = true }

type stubStore struct {
	putFn        func(context.Context, storage.PutInput) (storage.ObjectMeta, error)
	getFn        func(context.Context, string) (io.ReadCloser, storage.ObjectMeta, error)
	headFn       func(context.Context, string) (storage.ObjectMeta, error)
	deleteFn     func(context.Context, string) error
	presignGetFn func(context.Context, string, time.Duration) (storage.PresignedURL, error)
	presignPutFn func(context.Context, string, string, time.Duration) (storage.PresignedURL, error)
}

func (s stubStore) Put(ctx context.Context, in storage.PutInput) (storage.ObjectMeta, error) {
	return s.putFn(ctx, in)
}
func (s stubStore) Get(ctx context.Context, key string) (io.ReadCloser, storage.ObjectMeta, error) {
	return s.getFn(ctx, key)
}
func (s stubStore) Head(ctx context.Context, key string) (storage.ObjectMeta, error) {
	return s.headFn(ctx, key)
}
func (s stubStore) Delete(ctx context.Context, key string) error {
	return s.deleteFn(ctx, key)
}
func (s stubStore) PresignGet(ctx context.Context, key string, ttl time.Duration) (storage.PresignedURL, error) {
	return s.presignGetFn(ctx, key, ttl)
}
func (s stubStore) PresignPut(ctx context.Context, key, ct string, ttl time.Duration) (storage.PresignedURL, error) {
	return s.presignPutFn(ctx, key, ct, ttl)
}

type stubCopierStore struct {
	stubStore
	copyFn func(context.Context, string, string) error
}

func (s stubCopierStore) Copy(ctx context.Context, src, dst string) error {
	return s.copyFn(ctx, src, dst)
}

type stubLimitedStore struct {
	stubStore
	limit int64
}

func (s stubLimitedStore) MaxObjectBytes() int64 { return s.limit }

type errReadCloser struct {
	err error
}

func (e errReadCloser) Read([]byte) (int, error) { return 0, e.err }
func (e errReadCloser) Close() error             { return nil }

func TestRunStoreSuite_MemoryAndLocalStores(t *testing.T) {
	t.Parallel()

	t.Run("MemoryStore", func(t *testing.T) {
		t.Parallel()
		RunStoreSuite(t, func(t *testing.T) storage.Store {
			t.Helper()
			s, err := storage.NewMemoryStore(
				storage.WithSigningSecret([]byte("contract-secret-key")),
				storage.WithMaxObjectBytes(1024),
			)
			if err != nil {
				t.Fatalf("NewMemoryStore: %v", err)
			}
			return s
		})
	})

	t.Run("LocalStore", func(t *testing.T) {
		t.Parallel()
		RunStoreSuite(t, func(t *testing.T) storage.Store {
			t.Helper()
			s, err := storage.NewLocalStore(
				t.TempDir(),
				storage.WithLocalSigningSecret([]byte("contract-secret-key")),
				storage.WithLocalMaxObjectBytes(1024),
			)
			if err != nil {
				t.Fatalf("NewLocalStore: %v", err)
			}
			return s
		})
	})
}

func TestContractChecks_SkipAndFailureBranches(t *testing.T) {
	t.Parallel()
	boom := errors.New("boom")

	// Skip branches: non-copier, non-MaxObjectBytesProvider, large MaxObjectBytes.
	rep := &fakeReporter{}
	checkCopierIfSupported(rep, stubStore{})
	if !rep.skipped {
		t.Fatalf("expected skip when store lacks Copier")
	}
	rep = &fakeReporter{}
	checkMaxObjectBytes(rep, stubStore{})
	if !rep.skipped {
		t.Fatalf("expected skip when store lacks MaxObjectBytes")
	}
	rep = &fakeReporter{}
	checkMaxObjectBytes(rep, stubLimitedStore{limit: 2 << 20})
	if !rep.skipped {
		t.Fatalf("expected skip when MaxObjectBytes exceeds probe cap")
	}

	mem := func() *storage.MemoryStore {
		s, _ := storage.NewMemoryStore(storage.WithSigningSecret([]byte("secret")))
		return s
	}

	assertFails := func(name string, fn func(*fakeReporter)) {
		t.Helper()
		r := &fakeReporter{}
		fn(r)
		if len(r.fatals) == 0 {
			t.Fatalf("%s: expected failure report", name)
		}
	}

	// PutGetHeadDelete failure branches
	assertFails("put err", func(r *fakeReporter) {
		checkPutGetHeadDelete(r, stubStore{putFn: func(context.Context, storage.PutInput) (storage.ObjectMeta, error) { return storage.ObjectMeta{}, boom }})
	})
	assertFails("put bad meta", func(r *fakeReporter) {
		checkPutGetHeadDelete(r, stubStore{putFn: func(context.Context, storage.PutInput) (storage.ObjectMeta, error) {
			return storage.ObjectMeta{Key: "wrong"}, nil
		}})
	})
	assertFails("head err", func(r *fakeReporter) {
		m := mem()
		checkPutGetHeadDelete(r, stubStore{
			putFn:  m.Put,
			headFn: func(context.Context, string) (storage.ObjectMeta, error) { return storage.ObjectMeta{}, boom },
		})
	})
	assertFails("head bad meta", func(r *fakeReporter) {
		m := mem()
		checkPutGetHeadDelete(r, stubStore{
			putFn:  m.Put,
			headFn: func(context.Context, string) (storage.ObjectMeta, error) { return storage.ObjectMeta{}, nil },
		})
	})
	assertFails("get err", func(r *fakeReporter) {
		m := mem()
		checkPutGetHeadDelete(r, stubStore{
			putFn:  m.Put,
			headFn: m.Head,
			getFn: func(context.Context, string) (io.ReadCloser, storage.ObjectMeta, error) {
				return nil, storage.ObjectMeta{}, boom
			},
		})
	})
	assertFails("get bad body", func(r *fakeReporter) {
		m := mem()
		checkPutGetHeadDelete(r, stubStore{
			putFn:  m.Put,
			headFn: m.Head,
			getFn: func(context.Context, string) (io.ReadCloser, storage.ObjectMeta, error) {
				return io.NopCloser(strings.NewReader("bad")), storage.ObjectMeta{}, nil
			},
		})
	})
	assertFails("delete err", func(r *fakeReporter) {
		m := mem()
		checkPutGetHeadDelete(r, stubStore{
			putFn:    m.Put,
			headFn:   m.Head,
			getFn:    m.Get,
			deleteFn: func(context.Context, string) error { return boom },
		})
	})
	assertFails("head after delete ok", func(r *fakeReporter) {
		m := mem()
		checkPutGetHeadDelete(r, stubStore{
			putFn:    m.Put,
			headFn:   m.Head,
			getFn:    m.Get,
			deleteFn: func(context.Context, string) error { return nil },
		})
	})
	assertFails("second delete ok", func(r *fakeReporter) {
		m := mem()
		calls := 0
		checkPutGetHeadDelete(r, stubStore{
			putFn:  m.Put,
			headFn: m.Head,
			getFn:  m.Get,
			deleteFn: func(ctx context.Context, k string) error {
				calls++
				if calls == 1 {
					return m.Delete(ctx, k)
				}
				return nil
			},
		})
	})

	// SpecialCharacterKey failure branches
	assertFails("special key put err", func(r *fakeReporter) {
		checkSpecialCharacterKey(r, stubStore{
			putFn: func(context.Context, storage.PutInput) (storage.ObjectMeta, error) { return storage.ObjectMeta{}, boom },
		})
	})
	assertFails("special key get err", func(r *fakeReporter) {
		m := mem()
		checkSpecialCharacterKey(r, stubStore{
			putFn: m.Put,
			getFn: func(context.Context, string) (io.ReadCloser, storage.ObjectMeta, error) {
				return nil, storage.ObjectMeta{}, boom
			},
		})
	})
	assertFails("special key get read err", func(r *fakeReporter) {
		m := mem()
		checkSpecialCharacterKey(r, stubStore{
			putFn: m.Put,
			getFn: func(context.Context, string) (io.ReadCloser, storage.ObjectMeta, error) {
				return errReadCloser{err: boom}, storage.ObjectMeta{}, nil
			},
		})
	})
	assertFails("special key delete err", func(r *fakeReporter) {
		m := mem()
		checkSpecialCharacterKey(r, stubStore{
			putFn:    m.Put,
			getFn:    m.Get,
			deleteFn: func(context.Context, string) error { return boom },
		})
	})

	// ValidationAndMissing failure branches
	assertFails("validation failures", func(r *fakeReporter) {
		checkValidationAndMissing(r, stubStore{
			putFn: func(context.Context, storage.PutInput) (storage.ObjectMeta, error) { return storage.ObjectMeta{}, nil },
			getFn: func(context.Context, string) (io.ReadCloser, storage.ObjectMeta, error) {
				return nil, storage.ObjectMeta{}, nil
			},
			headFn: func(context.Context, string) (storage.ObjectMeta, error) { return storage.ObjectMeta{}, nil },
		})
	})

	// MaxObjectBytes failure branch
	assertFails("max object bytes not enforced", func(r *fakeReporter) {
		checkMaxObjectBytes(r, stubLimitedStore{
			stubStore: stubStore{
				putFn: func(context.Context, storage.PutInput) (storage.ObjectMeta, error) { return storage.ObjectMeta{}, nil },
			},
			limit: 32,
		})
	})

	// PresignGetAndPut failure branches
	assertFails("presign get err", func(r *fakeReporter) {
		checkPresignGetAndPut(r, stubStore{
			presignGetFn: func(context.Context, string, time.Duration) (storage.PresignedURL, error) {
				return storage.PresignedURL{}, boom
			},
		})
	})
	assertFails("presign get bad", func(r *fakeReporter) {
		checkPresignGetAndPut(r, stubStore{
			presignGetFn: func(context.Context, string, time.Duration) (storage.PresignedURL, error) {
				return storage.PresignedURL{}, nil
			},
		})
	})
	assertFails("presign put err", func(r *fakeReporter) {
		m := mem()
		checkPresignGetAndPut(r, stubStore{
			presignGetFn: m.PresignGet,
			presignPutFn: func(context.Context, string, string, time.Duration) (storage.PresignedURL, error) {
				return storage.PresignedURL{}, boom
			},
		})
	})
	assertFails("presign put bad", func(r *fakeReporter) {
		m := mem()
		checkPresignGetAndPut(r, stubStore{
			presignGetFn: m.PresignGet,
			presignPutFn: func(context.Context, string, string, time.Duration) (storage.PresignedURL, error) {
				return storage.PresignedURL{}, nil
			},
		})
	})

	// Copier failure branches (including readErr from io.ReadAll!)
	assertFails("copier put err", func(r *fakeReporter) {
		checkCopierIfSupported(r, stubCopierStore{
			stubStore: stubStore{putFn: func(context.Context, storage.PutInput) (storage.ObjectMeta, error) { return storage.ObjectMeta{}, boom }},
		})
	})
	assertFails("copier copy err", func(r *fakeReporter) {
		m := mem()
		checkCopierIfSupported(r, stubCopierStore{
			stubStore: stubStore{putFn: m.Put},
			copyFn:    func(context.Context, string, string) error { return boom },
		})
	})
	assertFails("copier get err", func(r *fakeReporter) {
		m := mem()
		checkCopierIfSupported(r, stubCopierStore{
			stubStore: stubStore{
				putFn: m.Put,
				getFn: func(context.Context, string) (io.ReadCloser, storage.ObjectMeta, error) {
					return nil, storage.ObjectMeta{}, boom
				},
			},
			copyFn: m.Copy,
		})
	})
	assertFails("copier get read err", func(r *fakeReporter) {
		m := mem()
		checkCopierIfSupported(r, stubCopierStore{
			stubStore: stubStore{
				putFn: m.Put,
				getFn: func(context.Context, string) (io.ReadCloser, storage.ObjectMeta, error) {
					return errReadCloser{err: boom}, storage.ObjectMeta{}, nil
				},
			},
			copyFn: m.Copy,
		})
	})
	assertFails("copier self-copy ok", func(r *fakeReporter) {
		m := mem()
		calls := 0
		checkCopierIfSupported(r, stubCopierStore{
			stubStore: stubStore{putFn: m.Put, getFn: m.Get},
			copyFn: func(ctx context.Context, src, dst string) error {
				calls++
				if calls == 1 {
					return m.Copy(ctx, src, dst)
				}
				return nil
			},
		})
	})
	assertFails("copier missing src ok", func(r *fakeReporter) {
		m := mem()
		calls := 0
		checkCopierIfSupported(r, stubCopierStore{
			stubStore: stubStore{putFn: m.Put, getFn: m.Get},
			copyFn: func(ctx context.Context, src, dst string) error {
				calls++
				if calls <= 2 {
					return m.Copy(ctx, src, dst)
				}
				return nil
			},
		})
	})
}
