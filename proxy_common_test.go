package proxy

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestBuildUpstreamURL(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		query    string
		expected string
	}{
		{
			name:     "simple path",
			path:     "/_api/version",
			query:    "",
			expected: "http://arangodb/_api/version",
		},
		{
			name:     "path with query",
			path:     "/_api/cursor",
			query:    "batchSize=100",
			expected: "http://arangodb/_api/cursor?batchSize=100",
		},
		{
			name:     "database-prefixed path",
			path:     "/_db/mydb/_api/document/collection",
			query:    "",
			expected: "http://arangodb/_db/mydb/_api/document/collection",
		},
		{
			name:     "path with complex query",
			path:     "/_api/cursor/12345",
			query:    "waitForSync=true&returnNew=true",
			expected: "http://arangodb/_api/cursor/12345?waitForSync=true&returnNew=true",
		},
		// The client's escaping is kept: decoding and re-parsing would turn
		// %25XX into %XX, a second decode ArangoDB then performs.
		{
			name:     "escaped percent kept",
			path:     "/_db/x/_api/document/c/k%2541",
			expected: "http://arangodb/_db/x/_api/document/c/k%2541",
		},
		{
			name:     "escaped colon kept",
			path:     "/_db/x/_api/document/c/a%3Ab",
			expected: "http://arangodb/_db/x/_api/document/c/a%3Ab",
		},
		{
			name:     "lowercase escape kept",
			path:     "/_db/x/_api/document/c/a%3ab",
			expected: "http://arangodb/_db/x/_api/document/c/a%3ab",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://localhost"+tt.path, nil)
			req.URL.RawQuery = tt.query
			result := buildUpstreamURL(req).String()
			if result != tt.expected {
				t.Errorf("buildUpstreamURL() = %q, want %q", result, tt.expected)
			}
		})
	}
}

func TestStripHopHeaders(t *testing.T) {
	tests := []struct {
		name            string
		headers         http.Header
		expectRemoved   []string
		expectPreserved []string
	}{
		{
			name: "removes standard hop-by-hop headers",
			headers: http.Header{
				"Connection":        []string{"keep-alive"},
				"Keep-Alive":        []string{"timeout=5"},
				"Transfer-Encoding": []string{"chunked"},
				"Content-Type":      []string{"application/json"},
			},
			expectRemoved:   []string{"Connection", "Keep-Alive", "Transfer-Encoding"},
			expectPreserved: []string{"Content-Type"},
		},
		{
			name: "removes headers listed in Connection",
			headers: http.Header{
				"Connection":      []string{"X-Custom-Header, X-Another"},
				"X-Custom-Header": []string{"value1"},
				"X-Another":       []string{"value2"},
				"X-Preserved":     []string{"value3"},
			},
			expectRemoved:   []string{"Connection", "X-Custom-Header", "X-Another"},
			expectPreserved: []string{"X-Preserved"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stripHopHeaders(tt.headers)

			for _, h := range tt.expectRemoved {
				if tt.headers.Get(h) != "" {
					t.Errorf("header %q should have been removed", h)
				}
			}

			for _, h := range tt.expectPreserved {
				if tt.headers.Get(h) == "" {
					t.Errorf("header %q should have been preserved", h)
				}
			}
		})
	}
}

func TestCopyHeaders(t *testing.T) {
	src := http.Header{
		"Content-Type":      []string{"application/json"},
		"X-Custom":          []string{"value1", "value2"},
		"Connection":        []string{"keep-alive"},
		"Transfer-Encoding": []string{"chunked"},
	}

	dst := http.Header{
		"X-Old-Header": []string{"old-value"},
	}

	copyHeaders(dst, src)

	// Should copy non-hop-by-hop headers
	if dst.Get("Content-Type") != "application/json" {
		t.Error("Content-Type should be copied")
	}

	// Should copy multiple values
	xCustom := dst.Values("X-Custom")
	if len(xCustom) != 2 {
		t.Errorf("X-Custom should have 2 values, got %d", len(xCustom))
	}

	// Should not copy hop-by-hop headers
	if dst.Get("Connection") != "" {
		t.Error("Connection header should not be copied")
	}
	if dst.Get("Transfer-Encoding") != "" {
		t.Error("Transfer-Encoding header should not be copied")
	}

	// Should clear old headers from dst
	if dst.Get("X-Old-Header") != "" {
		t.Error("X-Old-Header should have been cleared")
	}
}

func TestIsCursorPath(t *testing.T) {
	tests := []struct {
		path     string
		expected bool
	}{
		// Valid cursor paths
		{"/_api/cursor", true},
		{"/_api/cursor/12345", true},
		{"/_db/mydb/_api/cursor", true},
		{"/_db/mydb/_api/cursor/12345", true},
		{"/_db/test_db/_api/cursor", true},
		{"/_db/my-db/_api/cursor/999", true},

		// Invalid cursor paths
		{"/_api/cursor/", false},          // trailing slash
		{"/_api/cursor/abc", false},       // non-numeric cursor ID
		{"/_api/cursorx", false},          // suffix
		{"/_api/document", false},         // different API
		{"/_db/../_api/cursor", false},    // path traversal attempt
		{"/_db/my.db/_api/cursor", false}, // invalid db name character
		{"/_db/my/db/_api/cursor", false}, // slash in db name
		{"/prefix/_api/cursor", false},    // invalid prefix
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			result := IsCursorPath(tt.path)
			if result != tt.expected {
				t.Errorf("IsCursorPath(%q) = %v, want %v", tt.path, result, tt.expected)
			}
		})
	}
}

func TestHasAPIPathPrefix(t *testing.T) {
	tests := []struct {
		name     string
		fullPath string
		apiPath  string
		expected bool
	}{
		// Direct API paths
		{"direct document path", "/_api/document/collection/key", "/_api/document", true},
		{"direct collection path", "/_api/collection", "/_api/collection", true},
		{"direct index path", "/_api/index/collection/12345", "/_api/index", true},
		{"direct import path", "/_api/import", "/_api/import", true},

		// Database-prefixed paths
		{"db-prefixed document", "/_db/mydb/_api/document/coll", "/_api/document", true},
		{"db-prefixed collection", "/_db/test_db/_api/collection", "/_api/collection", true},
		{"db-prefixed with hyphen", "/_db/my-db/_api/index", "/_api/index", true},

		// Rejection cases
		{"wrong API path", "/_api/version", "/_api/document", false},
		{"partial match", "/_api/documentx", "/_api/document", false},
		{"path traversal attempt", "/_db/../_api/document", "/_api/document", false},
		{"embedded in path", "/foo/_api/document", "/_api/document", false},
		{"contains but not prefix", "/foo/_api/document/bar", "/_api/document", false},
		{"invalid db char dot", "/_db/my.db/_api/document", "/_api/document", false},
		{"invalid db char slash", "/_db/my/db/_api/document", "/_api/document", false},
		{"empty db name", "/_db//_api/document", "/_api/document", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := HasAPIPathPrefix(tt.fullPath, tt.apiPath)
			if result != tt.expected {
				t.Errorf("HasAPIPathPrefix(%q, %q) = %v, want %v",
					tt.fullPath, tt.apiPath, result, tt.expected)
			}
		})
	}
}

func TestGetEnv(t *testing.T) {
	// Test with set variable
	os.Setenv("TEST_VAR_SET", "custom_value")
	defer os.Unsetenv("TEST_VAR_SET")

	if got := GetEnv("TEST_VAR_SET", "default"); got != "custom_value" {
		t.Errorf("GetEnv() = %q, want %q", got, "custom_value")
	}

	// Test with unset variable
	if got := GetEnv("TEST_VAR_UNSET", "default"); got != "default" {
		t.Errorf("GetEnv() = %q, want %q", got, "default")
	}

	// Test with empty variable (should return fallback)
	os.Setenv("TEST_VAR_EMPTY", "")
	defer os.Unsetenv("TEST_VAR_EMPTY")

	if got := GetEnv("TEST_VAR_EMPTY", "fallback"); got != "fallback" {
		t.Errorf("GetEnv() with empty var = %q, want %q", got, "fallback")
	}
}

func TestBodyPeeker(t *testing.T) {
	// Create a mock request with body
	body := `{"query": "FOR doc IN collection RETURN doc"}`
	req := httptest.NewRequest(http.MethodPost, "/_api/cursor", strings.NewReader(body))

	// Create the proxy's internal body reader simulation
	var cachedBody []byte
	bodyConsumed := false

	bodyReader := func(limit int64) ([]byte, error) {
		if bodyConsumed {
			return cachedBody, nil
		}
		if req.Body == nil {
			bodyConsumed = true
			return nil, nil
		}
		defer func() {
			bodyConsumed = true
		}()

		effectiveLimit := limit
		if effectiveLimit <= 0 || effectiveLimit > MaxBodyPeekSize {
			effectiveLimit = MaxBodyPeekSize
		}

		var buf bytes.Buffer
		lr := &io.LimitedReader{R: req.Body, N: effectiveLimit + 1}
		if _, err := buf.ReadFrom(lr); err != nil {
			return nil, err
		}
		if lr.N <= 0 {
			return nil, io.ErrUnexpectedEOF
		}

		cachedBody = buf.Bytes()
		return cachedBody, nil
	}

	// First read
	data, err := bodyReader(1024)
	if err != nil {
		t.Fatalf("bodyReader() error = %v", err)
	}
	if string(data) != body {
		t.Errorf("bodyReader() = %q, want %q", string(data), body)
	}

	// Second read should return cached data
	data2, err := bodyReader(1024)
	if err != nil {
		t.Fatalf("second bodyReader() error = %v", err)
	}
	if string(data2) != body {
		t.Errorf("second bodyReader() = %q, want %q", string(data2), body)
	}
}

func TestBodyPeekerExceedsLimit(t *testing.T) {
	// Create a request with body larger than limit
	largeBody := strings.Repeat("x", 1000)
	req := httptest.NewRequest(http.MethodPost, "/_api/cursor", strings.NewReader(largeBody))

	var cachedBody []byte
	bodyConsumed := false

	bodyReader := func(limit int64) ([]byte, error) {
		if bodyConsumed {
			return cachedBody, nil
		}
		if req.Body == nil {
			bodyConsumed = true
			return nil, nil
		}
		defer func() {
			bodyConsumed = true
		}()

		effectiveLimit := limit
		if effectiveLimit <= 0 || effectiveLimit > MaxBodyPeekSize {
			effectiveLimit = MaxBodyPeekSize
		}

		var buf bytes.Buffer
		lr := &io.LimitedReader{R: req.Body, N: effectiveLimit + 1}
		if _, err := buf.ReadFrom(lr); err != nil {
			return nil, err
		}
		if lr.N <= 0 {
			return nil, io.ErrUnexpectedEOF
		}

		cachedBody = buf.Bytes()
		return cachedBody, nil
	}

	// Should fail with small limit
	_, err := bodyReader(100)
	if err == nil {
		t.Error("bodyReader() should have failed with small limit")
	}
}

func TestCloneHeader(t *testing.T) {
	original := http.Header{
		"Content-Type": []string{"application/json"},
		"X-Multi":      []string{"value1", "value2"},
	}

	cloned := cloneHeader(original)

	// Verify values are copied
	if cloned.Get("Content-Type") != "application/json" {
		t.Error("Content-Type not cloned correctly")
	}

	// Verify it's a deep copy
	original.Set("Content-Type", "text/plain")
	if cloned.Get("Content-Type") != "application/json" {
		t.Error("Clone is not independent of original")
	}

	// Verify multiple values
	if len(cloned.Values("X-Multi")) != 2 {
		t.Error("Multiple values not cloned correctly")
	}
}

func TestNewServerWithTimeouts(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	server := NewServerWithTimeouts(handler)

	if server.ReadTimeout != DefaultReadTimeout {
		t.Errorf("ReadTimeout = %v, want %v", server.ReadTimeout, DefaultReadTimeout)
	}
	if server.WriteTimeout != DefaultWriteTimeout {
		t.Errorf("WriteTimeout = %v, want %v", server.WriteTimeout, DefaultWriteTimeout)
	}
	if server.IdleTimeout != DefaultIdleTimeout {
		t.Errorf("IdleTimeout = %v, want %v", server.IdleTimeout, DefaultIdleTimeout)
	}
}

// capturedRequest is what the fake upstream saw of one request.
type capturedRequest struct {
	Method           string
	Path             string
	RequestURI       string // the raw request target, as sent on the wire
	Header           http.Header
	ContentLength    int64
	TransferEncoding []string
	Body             []byte
}

// newTestUpstream serves on a Unix socket in t.TempDir() and records every
// request it receives. The channel is buffered so a handler never blocks.
func newTestUpstream(t *testing.T) (string, <-chan capturedRequest) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "up.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ch := make(chan capturedRequest, 16)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ch <- capturedRequest{
			Method:           r.Method,
			Path:             r.URL.Path,
			RequestURI:       r.RequestURI,
			Header:           r.Header.Clone(),
			ContentLength:    r.ContentLength,
			TransferEncoding: append([]string(nil), r.TransferEncoding...),
			Body:             body,
		}
		w.WriteHeader(http.StatusOK)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock, ch
}

func recvCaptured(t *testing.T, ch <-chan capturedRequest) capturedRequest {
	t.Helper()
	select {
	case c := <-ch:
		return c
	case <-time.After(2 * time.Second):
		t.Fatal("upstream received nothing")
		return capturedRequest{}
	}
}

func TestServeHTTP_LargeCursorBodyArrivesWhole(t *testing.T) {
	sock, ch := newTestUpstream(t)
	p := NewUnixReverseProxy(sock, AllowReadWrite)

	// 200 KiB of valid JSON, past the 128 KiB peek AllowReadOnly makes. It
	// arrives whole because rwproxy does not read non-_system cursor bodies
	// at all.
	body := []byte(`{"query":"FOR d IN c RETURN d","bindVars":{"pad":"` +
		strings.Repeat("x", 200*1024) + `"}}`)
	req := httptest.NewRequest(http.MethodPost, "/_db/x/_api/cursor", bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
	got := recvCaptured(t, ch)
	if !bytes.Equal(got.Body, body) {
		t.Errorf("upstream body cut: got %d bytes, want %d", len(got.Body), len(body))
	}
	if got.ContentLength != int64(len(body)) {
		t.Errorf("upstream ContentLength = %d, want %d", got.ContentLength, len(body))
	}
	if len(got.TransferEncoding) != 0 {
		t.Errorf("upstream saw transfer encoding %v, want none", got.TransferEncoding)
	}
}

func TestServeHTTP_UnreadBodyKeepsLength(t *testing.T) {
	sock, ch := newTestUpstream(t)
	p := NewUnixReverseProxy(sock, AllowReadWrite)
	payload := `{"_key":"k","v":1}`

	// The document write goes to a non-_system database: rwproxy refuses
	// writes on _system, and an unprefixed path addresses _system.
	req := httptest.NewRequest(http.MethodPost, "/_db/x/_api/document/c", strings.NewReader(payload))
	req.ContentLength = int64(len(payload))
	p.ServeHTTP(httptest.NewRecorder(), req)
	got := recvCaptured(t, ch)
	if got.ContentLength != int64(len(payload)) {
		t.Errorf("upstream ContentLength = %d, want %d", got.ContentLength, len(payload))
	}
	if string(got.Body) != payload {
		t.Errorf("upstream body = %q, want %q", got.Body, payload)
	}

	// A body of unknown length must stay chunked.
	req = httptest.NewRequest(http.MethodPost, "/_db/x/_api/document/c", strings.NewReader(payload))
	req.ContentLength = -1
	req.TransferEncoding = []string{"chunked"}
	p.ServeHTTP(httptest.NewRecorder(), req)
	got = recvCaptured(t, ch)
	if got.ContentLength != -1 || len(got.TransferEncoding) == 0 || got.TransferEncoding[0] != "chunked" {
		t.Errorf("chunked request: ContentLength=%d TransferEncoding=%v, want -1 and [chunked]",
			got.ContentLength, got.TransferEncoding)
	}
	if string(got.Body) != payload {
		t.Errorf("chunked body = %q, want %q", got.Body, payload)
	}

	// The same write unprefixed addresses _system and is refused unforwarded.
	req = httptest.NewRequest(http.MethodPost, "/_api/document/c", strings.NewReader(payload))
	req.ContentLength = int64(len(payload))
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("unprefixed document write: status = %d, want 403", rec.Code)
	}
	select {
	case got := <-ch:
		t.Errorf("upstream received a refused request: %s %s", got.Method, got.Path)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestServeHTTP_FailedBodyReadIs413(t *testing.T) {
	sock, ch := newTestUpstream(t)
	// Peeks past the limit, ignores the error, then allows the request.
	allow := func(r *http.Request, peek BodyPeeker) error {
		_, _ = peek(10)
		return nil
	}
	p := NewUnixReverseProxy(sock, allow)

	body := strings.Repeat("a", 100)
	req := httptest.NewRequest(http.MethodPost, "/_api/document/c", strings.NewReader(body))
	req.ContentLength = int64(len(body))
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("status = %d, want 413", rec.Code)
	}
	select {
	case got := <-ch:
		t.Errorf("upstream received a request: %+v", got)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestServeHTTP_RefusalHeader(t *testing.T) {
	sock, ch := newTestUpstream(t)
	p := NewUnixReverseProxy(sock, AllowReadOnly)

	req := httptest.NewRequest(http.MethodDelete, "/_db/x/_api/document/c/k", nil)
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if got := rec.Header().Get("X-Arango-Proxy"); got != "refused" {
		t.Errorf("X-Arango-Proxy = %q, want %q", got, "refused")
	}
	// The body text is unchanged: the allow function's error, as before.
	wantErr := AllowReadOnly(httptest.NewRequest(http.MethodDelete, "/_db/x/_api/document/c/k", nil), nil)
	if wantErr == nil || strings.TrimSpace(rec.Body.String()) != wantErr.Error() {
		t.Errorf("body = %q, want %v", rec.Body.String(), wantErr)
	}
	select {
	case got := <-ch:
		t.Errorf("upstream received a refused request: %+v", got)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestServeHTTP_UpstreamUnavailableHeader(t *testing.T) {
	// Nothing listens on this path.
	sock := filepath.Join(t.TempDir(), "none.sock")
	p := NewUnixReverseProxy(sock, AllowReadOnly)

	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/_api/version", nil))

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
	if got := rec.Header().Get("X-Arango-Proxy"); got != "upstream-unavailable" {
		t.Errorf("X-Arango-Proxy = %q, want %q", got, "upstream-unavailable")
	}
}

func TestApplySocketSettings(t *testing.T) {
	cur, err := user.Current()
	if err != nil {
		t.Skipf("no current user: %v", err)
	}
	grp, err := user.LookupGroupId(cur.Gid)
	if err != nil {
		t.Skipf("no group for gid %s: %v", cur.Gid, err)
	}
	newFile := func(t *testing.T) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "s.sock")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	t.Run("mode and group", func(t *testing.T) {
		path := newFile(t)
		t.Setenv("LISTEN_SOCKET_MODE", "0660")
		t.Setenv("LISTEN_SOCKET_GROUP", grp.Name)
		if err := ApplySocketSettings(path, 0o600); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o660 {
			t.Errorf("mode = %o, want 660", fi.Mode().Perm())
		}
		if gid := fmt.Sprint(fi.Sys().(*syscall.Stat_t).Gid); gid != cur.Gid {
			t.Errorf("gid = %s, want %s", gid, cur.Gid)
		}
	})

	t.Run("default mode when unset", func(t *testing.T) {
		path := newFile(t)
		t.Setenv("LISTEN_SOCKET_MODE", "")
		t.Setenv("LISTEN_SOCKET_GROUP", "")
		if err := ApplySocketSettings(path, 0o640); err != nil {
			t.Fatal(err)
		}
		fi, _ := os.Stat(path)
		if fi.Mode().Perm() != 0o640 {
			t.Errorf("mode = %o, want 640", fi.Mode().Perm())
		}
	})

	t.Run("bad mode names the value", func(t *testing.T) {
		for _, bad := range []string{"rw", "0999", "1777", "-1"} {
			path := newFile(t)
			t.Setenv("LISTEN_SOCKET_MODE", bad)
			t.Setenv("LISTEN_SOCKET_GROUP", "")
			err := ApplySocketSettings(path, 0o600)
			if err == nil || !strings.Contains(err.Error(), bad) {
				t.Errorf("mode %q: err = %v, want one naming the value", bad, err)
			}
		}
	})

	t.Run("unknown group names the value", func(t *testing.T) {
		path := newFile(t)
		t.Setenv("LISTEN_SOCKET_MODE", "")
		t.Setenv("LISTEN_SOCKET_GROUP", "no-such-group-a4")
		err := ApplySocketSettings(path, 0o600)
		if err == nil || !strings.Contains(err.Error(), "no-such-group-a4") {
			t.Errorf("err = %v, want one naming the group", err)
		}
	})
}

// An upstream 403 that carries the marker must reach the client without it,
// or ArangoDB's own refusal would pass for the proxy's.
func TestServeHTTP_UpstreamMarkerNotRelayed(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "up.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Arango-Proxy", "refused")
		w.WriteHeader(http.StatusForbidden)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	for name, tc := range map[string]struct {
		allow AllowFunc
		path  string
	}{
		"roproxy": {AllowReadOnly, "/_api/version"},
		"rwproxy": {AllowReadWrite, "/_db/x/_api/version"},
	} {
		rec := httptest.NewRecorder()
		NewUnixReverseProxy(sock, tc.allow).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s: status = %d, want upstream's 403", name, rec.Code)
		}
		if got := rec.Header().Get("X-Arango-Proxy"); got != "" {
			t.Errorf("%s: relayed X-Arango-Proxy = %q, want none", name, got)
		}
	}
}

func TestServeHTTP_MarkerOnlyWhenDialFailed(t *testing.T) {
	// Accepts, reads the request, then closes without answering.
	sock := filepath.Join(t.TempDir(), "cut.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 4096)
			_, _ = c.Read(buf)
			_ = c.Close()
		}
	}()
	rec := httptest.NewRecorder()
	NewUnixReverseProxy(sock, AllowReadOnly).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/_api/version", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
	if got := rec.Header().Get("X-Arango-Proxy"); got != "" {
		t.Errorf("marker = %q after a post-dial failure, want none", got)
	}
}
