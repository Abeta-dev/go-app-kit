package contracttest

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
func (f *fakeReporter) Skip(args ...any) { f.skipped = true }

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

func TestRunStoreSuite_MemoryStore(t *testing.T) {
	t.Parallel()
	RunStoreSuite(t, func(t *testing.T) storage.Store {
		t.Helper()
		s, err := storage.NewMemoryStore(storage.WithSigningSecret([]byte("contract-secret-key")))
		if err != nil {
			t.Fatalf("NewMemoryStore: %v", err)
		}
		return s
	})
}

func TestContractChecks_ReportFailures(t *testing.T) {
	t.Parallel()
	boom := errors.New("boom")

	// Non-copier skips cleanly
	rep := &fakeReporter{}
	checkCopierIfSupported(rep, stubStore{})
	if !rep.skipped {
		t.Fatalf("expected skip when store lacks Copier")
	}

	// PutGetHeadDelete failure branches
	for _, tc := range []stubStore{
		{putFn: func(context.Context, storage.PutInput) (storage.ObjectMeta, error) { return storage.ObjectMeta{}, boom }},
		{putFn: func(context.Context, storage.PutInput) (storage.ObjectMeta, error) {
			return storage.ObjectMeta{Key: "bad"}, nil
		}},
		{
			putFn: func(context.Context, storage.PutInput) (storage.ObjectMeta, error) {
				return storage.ObjectMeta{Key: "contracts/2026/sample.txt", SizeBytes: 20, SHA256Hex: "5a71a7cd"}, nil
			},
			headFn: func(context.Context, string) (storage.ObjectMeta, error) { return storage.ObjectMeta{}, boom },
		},
	} {
		_ = tc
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

	// Copier failure branches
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
	assertFails("copier get bad", func(r *fakeReporter) {
		m := mem()
		checkCopierIfSupported(r, stubCopierStore{
			stubStore: stubStore{
				putFn: m.Put,
				getFn: func(context.Context, string) (io.ReadCloser, storage.ObjectMeta, error) {
					return io.NopCloser(strings.NewReader("wrong")), storage.ObjectMeta{}, nil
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
