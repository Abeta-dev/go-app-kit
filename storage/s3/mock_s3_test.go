// SPDX-License-Identifier: MIT

package s3

import (
	"crypto/md5" //nolint:gosec // S3 ETag simulation uses MD5 per S3 API contract
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

type mockObject struct {
	data           []byte
	contentType    string
	cacheControl   string
	userMetadata   map[string]string
	checksumSHA256 string
	etag           string
	lastModified   time.Time
}

type mockMultipartUpload struct {
	bucket       string
	key          string
	contentType  string
	cacheControl string
	userMetadata map[string]string
	parts        map[int][]byte
}

type mockS3Server struct {
	mu                 sync.RWMutex
	objects            map[string]mockObject
	uploads            map[string]*mockMultipartUpload
	missingBuckets     map[string]bool
	autoChecksumSHA256 bool
	nextUploadID       int
	multipartCount     int
	getCount           int
	headCount          int
	deleteCount        int
	copyCount          int
	lastPutHeaders     http.Header
	server             *httptest.Server
}

func newMockS3Server() *mockS3Server {
	m := &mockS3Server{
		objects:        make(map[string]mockObject),
		uploads:        make(map[string]*mockMultipartUpload),
		missingBuckets: make(map[string]bool),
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

func (m *mockS3Server) setMissingBucket(bucket string) {
	m.mu.Lock()
	m.missingBuckets[bucket] = true
	m.mu.Unlock()
}

func (m *mockS3Server) putRawObject(bucket, key, contentType string, data []byte, userMeta map[string]string, checksumSHA256 string) {
	sum := md5.Sum(data) //nolint:gosec // S3 ETag format
	m.mu.Lock()
	m.objects[bucket+"/"+key] = mockObject{
		data:           append([]byte(nil), data...),
		contentType:    contentType,
		userMetadata:   maps.Clone(userMeta),
		checksumSHA256: checksumSHA256,
		etag:           hex.EncodeToString(sum[:]),
		lastModified:   time.Now().UTC(),
	}
	m.mu.Unlock()
}

func writeS3Error(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/xml")
	if code != "" {
		w.Header().Set("X-Minio-Error-Code", code)
	}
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

func extractRequestUserMeta(h http.Header) map[string]string {
	userMeta := make(map[string]string)
	for k, vals := range h {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-amz-meta-") && len(vals) > 0 {
			userMeta[strings.TrimPrefix(lk, "x-amz-meta-")] = vals[0]
		}
	}
	return userMeta
}

func readBodyPayload(r *http.Request) []byte {
	data, _ := io.ReadAll(r.Body)
	if strings.HasPrefix(r.Header.Get("X-Amz-Content-Sha256"), "STREAMING-") ||
		strings.Contains(r.Header.Get("Content-Encoding"), "aws-chunked") {
		data = decodeAWSChunked(data)
	}
	return data
}

func (m *mockS3Server) handle(w http.ResponseWriter, r *http.Request) {
	reqPath := strings.TrimPrefix(r.URL.Path, "/")
	if r.URL.Query().Has("location") {
		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, xml.Header+`<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">us-east-1</LocationConstraint>`)
		return
	}

	bucket, key, _ := strings.Cut(reqPath, "/")
	if key == "" && r.Method == http.MethodPut {
		m.mu.Lock()
		wasMissing := m.missingBuckets[bucket]
		delete(m.missingBuckets, bucket)
		m.mu.Unlock()
		if !wasMissing {
			writeS3Error(w, http.StatusConflict, "BucketAlreadyOwnedByYou", "Your previous request to create the named bucket succeeded and you already own it.")
			return
		}
		w.WriteHeader(http.StatusOK)
		return
	}

	m.mu.RLock()
	isMissingBucket := m.missingBuckets[bucket]
	m.mu.RUnlock()
	if isMissingBucket {
		writeS3Error(w, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist.")
		return
	}
	if key == "" && r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}

	full := bucket + "/" + key
	q := r.URL.Query()

	switch r.Method {
	case http.MethodPost:
		m.handlePost(w, r, bucket, key, full, q)
	case http.MethodPut:
		m.handlePut(w, r, full, q)
	case http.MethodHead, http.MethodGet:
		m.handleGetOrHead(w, r, full)
	case http.MethodDelete:
		m.handleDelete(w, full, q)
	default:
		writeS3Error(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Unsupported method")
	}
}

func (m *mockS3Server) handlePost(w http.ResponseWriter, r *http.Request, bucket, key, full string, q url.Values) {
	if q.Has("uploads") {
		m.mu.Lock()
		m.nextUploadID++
		uploadID := fmt.Sprintf("upload-%d", m.nextUploadID)
		m.uploads[uploadID] = &mockMultipartUpload{
			bucket:       bucket,
			key:          key,
			contentType:  r.Header.Get("Content-Type"),
			cacheControl: r.Header.Get("Cache-Control"),
			userMetadata: extractRequestUserMeta(r.Header),
			parts:        make(map[int][]byte),
		}
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, xml.Header+`<InitiateMultipartUploadResult><Bucket>`+bucket+`</Bucket><Key>`+key+`</Key><UploadId>`+uploadID+`</UploadId></InitiateMultipartUploadResult>`)
		return
	}

	uploadID := q.Get("uploadId")
	if uploadID == "" {
		writeS3Error(w, http.StatusBadRequest, "InvalidRequest", "Missing uploadId")
		return
	}
	var req struct {
		Parts []struct {
			PartNumber int    `xml:"PartNumber"`
			ETag       string `xml:"ETag"`
		} `xml:"Part"`
	}
	bodyBytes, _ := io.ReadAll(r.Body)
	_ = xml.Unmarshal(bodyBytes, &req)

	m.mu.Lock()
	up, ok := m.uploads[uploadID]
	if !ok {
		m.mu.Unlock()
		writeS3Error(w, http.StatusNotFound, "NoSuchUpload", "The specified upload does not exist.")
		return
	}
	var assembled []byte
	for _, p := range req.Parts {
		assembled = append(assembled, up.parts[p.PartNumber]...)
	}
	sum := md5.Sum(assembled) //nolint:gosec // S3 ETag format
	etag := hex.EncodeToString(sum[:]) + fmt.Sprintf("-%d", len(req.Parts))
	m.objects[full] = mockObject{
		data:         assembled,
		contentType:  up.contentType,
		cacheControl: up.cacheControl,
		userMetadata: up.userMetadata,
		etag:         etag,
		lastModified: time.Now().UTC(),
	}
	delete(m.uploads, uploadID)
	m.multipartCount++
	m.mu.Unlock()

	w.Header().Set("Content-Type", "application/xml")
	_, _ = io.WriteString(w, xml.Header+`<CompleteMultipartUploadResult><Bucket>`+bucket+`</Bucket><Key>`+key+`</Key><ETag>"`+etag+`"</ETag></CompleteMultipartUploadResult>`)
}

func (m *mockS3Server) handlePut(w http.ResponseWriter, r *http.Request, full string, q url.Values) {
	if copySrc := r.Header.Get("X-Amz-Copy-Source"); copySrc != "" {
		decodedSrc, err := url.PathUnescape(strings.TrimPrefix(copySrc, "/"))
		if err != nil {
			writeS3Error(w, http.StatusBadRequest, "InvalidArgument", "Invalid copy source encoding")
			return
		}
		m.mu.Lock()
		obj, ok := m.objects[decodedSrc]
		if !ok {
			m.mu.Unlock()
			writeS3Error(w, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.")
			return
		}
		cp := mockObject{
			data:           append([]byte(nil), obj.data...),
			contentType:    obj.contentType,
			cacheControl:   obj.cacheControl,
			userMetadata:   maps.Clone(obj.userMetadata),
			checksumSHA256: obj.checksumSHA256,
			etag:           obj.etag,
			lastModified:   time.Now().UTC(),
		}
		if strings.EqualFold(r.Header.Get("X-Amz-Metadata-Directive"), "REPLACE") {
			cp.contentType = r.Header.Get("Content-Type")
			cp.cacheControl = r.Header.Get("Cache-Control")
			cp.userMetadata = extractRequestUserMeta(r.Header)
		}
		m.copyCount++
		m.lastPutHeaders = r.Header.Clone()
		m.objects[full] = cp
		m.mu.Unlock()

		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, xml.Header+`<CopyObjectResult><LastModified>`+cp.lastModified.Format(time.RFC3339)+`</LastModified><ETag>"`+cp.etag+`"</ETag></CopyObjectResult>`)
		return
	}

	if uploadID := q.Get("uploadId"); uploadID != "" {
		partNum, _ := strconv.Atoi(q.Get("partNumber"))
		data := readBodyPayload(r)
		sum := md5.Sum(data) //nolint:gosec // S3 ETag format
		etag := hex.EncodeToString(sum[:])
		m.mu.Lock()
		up, ok := m.uploads[uploadID]
		if !ok {
			m.mu.Unlock()
			writeS3Error(w, http.StatusNotFound, "NoSuchUpload", "The specified upload does not exist.")
			return
		}
		up.parts[partNum] = data
		m.mu.Unlock()
		w.Header().Set("ETag", `"`+etag+`"`)
		w.WriteHeader(http.StatusOK)
		return
	}

	data := readBodyPayload(r)
	sum := md5.Sum(data) //nolint:gosec // S3 ETag format
	etag := hex.EncodeToString(sum[:])
	userMeta := extractRequestUserMeta(r.Header)
	m.mu.Lock()
	m.lastPutHeaders = r.Header.Clone()
	checksumSHA256 := ""
	if m.autoChecksumSHA256 {
		s256 := sha256.Sum256(data)
		checksumSHA256 = base64.StdEncoding.EncodeToString(s256[:])
	}
	m.objects[full] = mockObject{
		data:           data,
		contentType:    r.Header.Get("Content-Type"),
		cacheControl:   r.Header.Get("Cache-Control"),
		userMetadata:   userMeta,
		checksumSHA256: checksumSHA256,
		etag:           etag,
		lastModified:   time.Now().UTC(),
	}
	m.mu.Unlock()
	w.Header().Set("ETag", `"`+etag+`"`)
	w.WriteHeader(http.StatusOK)
}

func (m *mockS3Server) handleGetOrHead(w http.ResponseWriter, r *http.Request, full string) {
	m.mu.Lock()
	if r.Method == http.MethodGet {
		m.getCount++
	} else {
		m.headCount++
	}
	obj, ok := m.objects[full]
	m.mu.Unlock()
	if !ok {
		writeS3Error(w, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.")
		return
	}
	w.Header().Set("Content-Type", obj.contentType)
	if obj.cacheControl != "" {
		w.Header().Set("Cache-Control", obj.cacheControl)
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(obj.data)))
	w.Header().Set("ETag", `"`+obj.etag+`"`)
	w.Header().Set("Last-Modified", obj.lastModified.Format(http.TimeFormat))
	if obj.checksumSHA256 != "" {
		w.Header().Set("X-Amz-Checksum-Sha256", obj.checksumSHA256)
	}
	for k, v := range obj.userMetadata {
		w.Header().Set("X-Amz-Meta-"+k, v)
	}
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(obj.data)
	}
}

func (m *mockS3Server) handleDelete(w http.ResponseWriter, full string, q url.Values) {
	m.mu.Lock()
	m.deleteCount++
	if uploadID := q.Get("uploadId"); uploadID != "" {
		delete(m.uploads, uploadID)
	} else {
		delete(m.objects, full)
	}
	m.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}
