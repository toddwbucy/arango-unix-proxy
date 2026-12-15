package proxy

import (
	"fmt"
	"log"
	"net"
	"net/http"
)

// AllowedRWAPIPaths are the API paths that the read-write proxy allows
// for write operations (POST, PUT, PATCH, DELETE).
var AllowedRWAPIPaths = []string{
	"/_api/document",
	"/_api/collection",
	"/_api/index",
	"/_api/import",
}

// RunReadWriteProxy starts the read-write proxy server.
// It blocks until the server stops or encounters a fatal error.
func RunReadWriteProxy() error {
	listenSocket := GetEnv("LISTEN_SOCKET", DefaultRWListenSocket)
	upstreamSocket := GetEnv("UPSTREAM_SOCKET", DefaultUpstreamSocket)

	if err := EnsureParentDir(listenSocket); err != nil {
		return fmt.Errorf("failed to prepare directory for %s: %w", listenSocket, err)
	}
	RemoveIfExists(listenSocket)

	proxy := NewUnixReverseProxy(upstreamSocket, AllowReadWrite)

	listener, err := net.Listen("unix", listenSocket)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", listenSocket, err)
	}
	if err := ApplySocketSettings(listenSocket, RWSocketPermissions); err != nil {
		_ = listener.Close()
		return err
	}

	server := NewServerWithTimeouts(LogRequests(proxy))

	log.Printf("Read-write proxy listening on %s -> %s", listenSocket, upstreamSocket)
	if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
		return fmt.Errorf("proxy server error: %w", err)
	}
	return nil
}

// AllowReadWrite is an AllowFunc that permits read and write operations.
//
// The order matters:
//  1. A Content-Encoding other than identity is refused, then a path that
//     fails parseAPIPath, then every method on /_api/user and /_admin.
//  2. The exact routes in rwRoutes (graphs, stream transactions, database
//     creation) are tried.
//  3. On _system nothing else is written (owner approved spec open question
//     2): a cursor POST gets the read-only keyword scan with a 1 MiB peek,
//     and everything else goes through the read-only policy.
//  4. Elsewhere, a cursor POST is allowed by method and path without reading
//     the body, then the read-only policy, then the AllowedRWAPIPaths
//     prefixes.
func AllowReadWrite(r *http.Request, peek BodyPeeker) error {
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

	if rt, ok := matchRWRoute(r.Method, p); ok {
		if rt.Body == nil {
			return nil
		}
		if err := refuseNonJSONBody(r); err != nil {
			return err
		}
		body, err := peek(createDatabaseBodyLimit)
		if err != nil {
			return err
		}
		return rt.Body(body)
	}

	if p.IsSystem() {
		return allowReadOnlyParsed(r, p, peek, systemCursorPeekLimit)
	}

	// Cursor POSTs off _system are allowed by method and path alone. The body
	// is never read, so a large query cannot be cut by a peek.
	if r.Method == http.MethodPost && p.isCursor() {
		return nil
	}

	if err := allowReadOnlyParsed(r, p, peek, readOnlyCursorPeekLimit); err == nil {
		return nil
	}

	path := r.URL.Path

	switch r.Method {
	case http.MethodPost:
		// POST is allowed on document/collection/index/import paths
		for _, apiPath := range AllowedRWAPIPaths {
			if HasAPIPathPrefix(path, apiPath) {
				return nil
			}
		}
	case http.MethodPut, http.MethodPatch, http.MethodDelete:
		// PUT/PATCH/DELETE are allowed on document/collection/index paths
		for _, apiPath := range []string{"/_api/document", "/_api/collection", "/_api/index"} {
			if HasAPIPathPrefix(path, apiPath) {
				return nil
			}
		}
	}

	return fmt.Errorf("method %s not permitted on %s", r.Method, path)
}
