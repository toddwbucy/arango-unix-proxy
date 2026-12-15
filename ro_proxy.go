package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
)

// ForbiddenAQLKeywords are AQL keywords that indicate write operations.
// These are blocked in read-only mode. It is the single source of truth for
// the blocklist that scanReadOnlyCursor checks the query's tokens against.
var ForbiddenAQLKeywords = map[string]struct{}{
	"INSERT":   {},
	"UPDATE":   {},
	"UPSERT":   {},
	"REMOVE":   {},
	"REPLACE":  {},
	"TRUNCATE": {},
	"DROP":     {},
}

// RunReadOnlyProxy starts the read-only proxy server.
// It blocks until the server stops or encounters a fatal error.
func RunReadOnlyProxy() error {
	listenSocket := GetEnv("LISTEN_SOCKET", DefaultROListenSocket)
	upstreamSocket := GetEnv("UPSTREAM_SOCKET", DefaultUpstreamSocket)

	if err := EnsureParentDir(listenSocket); err != nil {
		return fmt.Errorf("failed to prepare directory for %s: %w", listenSocket, err)
	}
	RemoveIfExists(listenSocket)

	proxy := NewUnixReverseProxy(upstreamSocket, AllowReadOnly)

	listener, err := net.Listen("unix", listenSocket)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", listenSocket, err)
	}
	if err := ApplySocketSettings(listenSocket, ROSocketPermissions); err != nil {
		_ = listener.Close()
		return err
	}

	server := NewServerWithTimeouts(LogRequests(proxy))

	log.Printf("Read-only proxy listening on %s -> %s", listenSocket, upstreamSocket)
	if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
		return fmt.Errorf("proxy server error: %w", err)
	}
	return nil
}

// AllowReadOnly is an AllowFunc that permits only read operations.
// It allows GET, HEAD, OPTIONS unconditionally, and POST requests to
// the cursor API only if they don't contain write-operation keywords.
// DELETE is allowed on cursor paths to permit cursor cleanup. A path that
// fails parseAPIPath is refused, and so is every method on /_api/user and
// /_admin; otherwise a stray slash or an encoded character could reach the
// user list past refuseUserAndAdmin.
func AllowReadOnly(r *http.Request, peek BodyPeeker) error {
	if err := refuseMethodOverride(r); err != nil {
		return err
	}
	if err := refuseContentEncoding(r); err != nil {
		return err
	}
	p, err := parseAPIPath(r)
	if err != nil {
		return err
	}
	if err := refuseUserAndAdmin(p); err != nil {
		return err
	}
	return allowReadOnlyParsed(r, p, peek, readOnlyCursorPeekLimit)
}

// allowReadOnlyParsed is the read-only policy on an already parsed path, with
// the cursor body read up to cursorPeekLimit.
func allowReadOnlyParsed(r *http.Request, p parsedPath, peek BodyPeeker, cursorPeekLimit int64) error {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return nil
	case http.MethodPost:
		if p.isCursor() {
			if err := refuseNonJSONBody(r); err != nil {
				return err
			}
			body, err := peek(cursorPeekLimit)
			if err != nil {
				return err
			}
			// Reading the next batch needs no body; creating a cursor does.
			if len(bytes.TrimSpace(body)) == 0 && p.isCursorContinuation() {
				return nil
			}
			return scanReadOnlyCursor(body)
		}
	case http.MethodDelete:
		// DELETE on cursor paths is allowed for cursor cleanup
		if p.isCursor() {
			return nil
		}
	}
	return fmt.Errorf("method %s not permitted on %s", r.Method, r.URL.Path)
}

// countTopLevelQueryKeys reports how many top-level keys of the JSON object in
// body fold to "query" (case-insensitively), and whether body is a JSON object
// at all. The match is case-insensitive on purpose: Go's encoding/json resolves
// struct tags case-insensitively (last value wins), so {"query":...,"Query":...}
// would feed the scanner one value while a case-sensitive upstream parser
// executes the other — the same differential a plain duplicate would cause. It
// walks the token stream so that nested "query" keys (e.g. inside bindVars or
// options) are not counted. ok is false when body is not a JSON object;
// scanReadOnlyCursor has already refused such a body, since it fails closed.
func countTopLevelQueryKeys(body []byte) (count int, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return 0, false
	}
	if delim, isDelim := tok.(json.Delim); !isDelim || delim != '{' {
		return 0, false
	}

	depth := 1        // we have consumed the opening '{'
	expectKey := true // first token inside the object is a key
	for depth > 0 {
		t, err := dec.Token()
		if err != nil {
			// Malformed/truncated JSON: don't claim a definitive count.
			// scanReadOnlyCursor refuses such a body before it gets here.
			return 0, false
		}
		if delim, isDelim := t.(json.Delim); isDelim {
			switch delim {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 1 {
					// A nested value just closed; next top-level token is a key.
					expectKey = true
				}
			}
			continue
		}
		if depth == 1 {
			if expectKey {
				if s, isStr := t.(string); isStr && strings.EqualFold(s, "query") {
					count++
				}
			}
			expectKey = !expectKey
		}
	}
	return count, true
}
