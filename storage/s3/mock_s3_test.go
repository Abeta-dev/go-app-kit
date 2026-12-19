package s3

import (
	"crypto/md5" //nolint:gosec // S3 ETag simulation uses MD5 per S3 API contract
	"encoding/hex"
	"encoding/xml"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"time"
)

type mockObject struct {
	data         []byte
	contentType  string
	userMetadata map[string]string
	etag         string
	lastModified time.Time
}

type mockS3Server struct {
	mu      sync.RWMutex
	objects map[string]mockObject
	server  *httptest.Server
}

func newMockS3Server() *mockS3Server {
	m := &mockS3Server{
		objects: make(map[string]mockObject),
	}
	m.server = httptest.NewServer(http.HandlerFunc(m.handle))
	return m
}

func (m *mockS3Server) endpoint() string {
	return strings.TrimPrefix(m.server.URL, "http://")
}

func (m *mockS3Server) close() {
	m.server.Close()
}

func writeS3Error(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, xml.Header+`<Error><Code>`+code+`</Code><Message>`+msg+`</Message></Error>`)
}

func decodeAWSChunked(raw []byte) []byte {
	var out []byte
	rest := raw
	for len(rest) > 0 {
		lineEnd := strings.Index(string(rest), "\r\n")
		if lineEnd < 0 {
			return raw
		}
		header := string(rest[:lineEnd])
		sizeStr, _, _ := strings.Cut(header, ";")
		n, err := strconv.ParseInt(sizeStr, 16, 64)
		if err != nil {
			return raw
		}
		rest = rest[lineEnd+2:]
		if n == 0 {
			break
		}
		if int64(len(rest)) < n+2 {
			return raw
		}
		out = append(out, rest[:n]...)
		rest = rest[n+2:]
	}
	return out
}

func (m *mockS3Server) handle(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/")
	if r.URL.Query().Has("location") {
		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, xml.Header+`<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">us-east-1</LocationConstraint>`)
		return
	}

	bucket, key, _ := strings.Cut(path, "/")
	full := bucket + "/" + key

	switch r.Method {
	case http.MethodPut:
		if copySrc := r.Header.Get("X-Amz-Copy-Source"); copySrc != "" {
			src := strings.TrimPrefix(copySrc, "/")
			m.mu.Lock()
			obj, ok := m.objects[src]
			if !ok {
				m.mu.Unlock()
				writeS3Error(w, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.")
				return
			}
			cp := mockObject{
				data:         append([]byte(nil), obj.data...),
				contentType:  obj.contentType,
				userMetadata: maps.Clone(obj.userMetadata),
				etag:         obj.etag,
				lastModified: time.Now().UTC(),
			}
			m.objects[full] = cp
			m.mu.Unlock()

			w.Header().Set("Content-Type", "application/xml")
			_, _ = io.WriteString(w, xml.Header+`<CopyObjectResult><LastModified>`+cp.lastModified.Format(time.RFC3339)+`</LastModified><ETag>"`+cp.etag+`"</ETag></CopyObjectResult>`)
			return
		}

		data, _ := io.ReadAll(r.Body)
		if strings.HasPrefix(r.Header.Get("X-Amz-Content-Sha256"), "STREAMING-") ||
			strings.Contains(r.Header.Get("Content-Encoding"), "aws-chunked") {
			data = decodeAWSChunked(data)
		}
		sum := md5.Sum(data) //nolint:gosec // S3 ETag format
		etag := hex.EncodeToString(sum[:])
		userMeta := make(map[string]string)
		for k, vals := range r.Header {
			lk := strings.ToLower(k)
			if strings.HasPrefix(lk, "x-amz-meta-") && len(vals) > 0 {
				userMeta[strings.TrimPrefix(lk, "x-amz-meta-")] = vals[0]
			}
		}
		m.mu.Lock()
		m.objects[full] = mockObject{
			data:         data,
			contentType:  r.Header.Get("Content-Type"),
			userMetadata: userMeta,
			etag:         etag,
			lastModified: time.Now().UTC(),
		}
		m.mu.Unlock()
		w.Header().Set("ETag", `"`+etag+`"`)
		w.WriteHeader(http.StatusOK)

	case http.MethodHead, http.MethodGet:
		m.mu.RLock()
		obj, ok := m.objects[full]
		m.mu.RUnlock()
		if !ok {
			writeS3Error(w, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.")
			return
		}
		w.Header().Set("Content-Type", obj.contentType)
		w.Header().Set("Content-Length", strconv.Itoa(len(obj.data)))
		w.Header().Set("ETag", `"`+obj.etag+`"`)
		w.Header().Set("Last-Modified", obj.lastModified.Format(http.TimeFormat))
		for k, v := range obj.userMetadata {
			w.Header().Set("X-Amz-Meta-"+k, v)
		}
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(obj.data)
		}

	case http.MethodDelete:
		m.mu.Lock()
		delete(m.objects, full)
		m.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)

	default:
		writeS3Error(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Unsupported method")
	}
}
