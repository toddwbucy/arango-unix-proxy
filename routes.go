package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	// readOnlyCursorPeekLimit bounds the cursor body roproxy reads for its
	// keyword scan.
	readOnlyCursorPeekLimit = 128 * 1024

	// systemCursorPeekLimit bounds the cursor body rwproxy reads on _system.
	// HADES sends all AQL through the writer when reader and writer are split,
	// so a legitimate read with --db _system arrives here; 1 MiB leaves room
	// for large bind variables. A larger body is answered 413 by ServeHTTP.
	systemCursorPeekLimit = 1 << 20

	// createDatabaseBodyLimit bounds the POST /_api/database body. The only
	// body allowed is {"name": "..."}, so 64 KiB is far more than needed.
	createDatabaseBodyLimit = 64 * 1024
)

// parsedPath is a request path split once, so that every decision about it is
// made from the same reading. Segments includes the root (_api, _admin, ...);
// routes match the segments after _api.
type parsedPath struct {
	DB       string
	HasDB    bool
	Segments []string
}

// IsSystem reports whether the path addresses _system. A path with no /_db/
// prefix is served by ArangoDB from _system, so it counts.
func (p parsedPath) IsSystem() bool {
	return !p.HasDB || p.DB == "_system"
}

// apiSegments returns the segments after _api, and false when the path is not
// under /_api.
func (p parsedPath) apiSegments() ([]string, bool) {
	if len(p.Segments) == 0 || p.Segments[0] != "_api" {
		return nil, false
	}
	return p.Segments[1:], true
}

// isCursor matches /_api/cursor and /_api/cursor/{digits}.
func (p parsedPath) isCursor() bool {
	s, ok := p.apiSegments()
	if !ok || len(s) == 0 || s[0] != "cursor" {
		return false
	}
	return len(s) == 1 || (len(s) == 2 && allDigits(s[1]))
}

// isCursorContinuation matches /_api/cursor/{digits}, which reads the next
// batch of an existing cursor and runs no query.
func (p parsedPath) isCursorContinuation() bool {
	s, ok := p.apiSegments()
	return ok && len(s) == 2 && s[0] == "cursor" && allDigits(s[1])
}

// parseAPIPath splits the request path into an optional database and its
// segments. See parsePath.
func parseAPIPath(r *http.Request) (parsedPath, error) {
	return parsePath(r.URL)
}

// parsePath reads u.Path, the path decoded once. ArangoDB does not read a
// path that way throughout: it routes the /_db/ root, the database name, the
// API root and the handler name on the raw path (3.12.14 answers 404 for
// /%5Fdb/..., /_db/x/%5Fapi/... and /_db/x/_api/%63ursor), and decodes only
// the route parameters after them, once. The proxy forwards the client's own
// escaping (buildUpstreamURL), so the two agree only when those structural
// segments carry no escapes. It refuses any path whose reading could differ:
//   - an escape (%) in a structural segment: /_db, the database name, the
//     root (_api, _admin, ...) and, under _api, the handler name (ruling
//     S10). Escapes from the first route parameter onward, such as %3A in a
//     document key, are fine (ruling S8);
//   - an encoded / (%2F) or NUL (%00) anywhere, in any letter case, which
//     would turn one decoded segment into two, or end a string early;
//   - an empty segment (// or a trailing /), or a . or .. segment, checked on
//     the decoded path so %2E%2E is caught too;
//   - a database name outside letters, digits, _ and -, or a second /_db/
//     root inside the first.
//
// Routes are matched by exact segments, so these are refused before any
// route is tried rather than normalised.
func parsePath(u *url.URL) (parsedPath, error) {
	for _, escaped := range []string{u.RawPath, u.EscapedPath()} {
		upper := strings.ToUpper(escaped)
		if strings.Contains(upper, "%2F") || strings.Contains(upper, "%00") {
			return parsedPath{}, fmt.Errorf("encoded / or NUL not permitted in path %s", escaped)
		}
	}
	path := u.Path
	if strings.ContainsRune(path, 0) {
		return parsedPath{}, fmt.Errorf("NUL not permitted in path")
	}
	if !strings.HasPrefix(path, "/") {
		return parsedPath{}, fmt.Errorf("path %q is not absolute", path)
	}
	segs := strings.Split(path[1:], "/")
	for _, s := range segs {
		switch s {
		case "":
			return parsedPath{}, fmt.Errorf("empty segment (// or trailing /) not permitted in path %s", path)
		case ".", "..":
			return parsedPath{}, fmt.Errorf("dot segment not permitted in path %s", path)
		}
	}
	if err := refuseStructuralEscapes(u.EscapedPath(), segs); err != nil {
		return parsedPath{}, err
	}

	var p parsedPath
	if segs[0] == "_db" {
		if len(segs) < 2 {
			return parsedPath{}, fmt.Errorf("missing database name in path %s", path)
		}
		if !validDatabaseName(segs[1]) {
			return parsedPath{}, fmt.Errorf("invalid database name in path %s", path)
		}
		p.DB, p.HasDB = segs[1], true
		segs = segs[2:]
		if len(segs) > 0 && segs[0] == "_db" {
			return parsedPath{}, fmt.Errorf("nested database prefix not permitted in path %s", path)
		}
	}
	p.Segments = segs
	return p, nil
}

// refuseStructuralEscapes refuses an escape in any segment ArangoDB routes on
// the raw path: /_db and the database name, the root, and under _api the
// handler name. escaped is the path as it goes upstream; segs is its decoded
// split, which has the same length because %2F is already refused.
func refuseStructuralEscapes(escaped string, segs []string) error {
	esc := strings.Split(strings.TrimPrefix(escaped, "/"), "/")
	if len(esc) != len(segs) {
		return fmt.Errorf("path segments could not be read consistently")
	}
	root := 0
	if segs[0] == "_db" {
		root = 2
	}
	structural := root + 1
	if root < len(segs) && segs[root] == "_api" {
		structural++ // the handler name: cursor, document, gharial, ...
	}
	for i := 0; i < structural && i < len(esc); i++ {
		if strings.Contains(esc[i], "%") {
			return fmt.Errorf("escaped character not permitted in path segment %q", esc[i])
		}
	}
	return nil
}

func validDatabaseName(name string) bool {
	if name == "" {
		return false
	}
	for _, c := range name {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// refusedAPIRoots are the /_api/ roots refused for every method, with /_admin
// and /_api/user: replication and wal expose every database (the global WAL
// tail answers 200 for a user with rw on _system, checked live on 3.12.14;
// ruling S15), dump copies data, and tasks, aqlfunction, foxx and job run or
// register server-side code. No proxy client uses them.
var refusedAPIRoots = []string{"user", "replication", "wal", "dump", "tasks", "aqlfunction", "foxx", "job"}

// refuseUserAndAdmin refuses every method on /_admin and on the roots in
// refusedAPIRoots, GET included (owner approved spec open question 4). /_admin
// and /_api/user expose users, grants, logs and server statistics, and with
// the hades user's rw grant on _system their writes would manage users.
func refuseUserAndAdmin(p parsedPath) error {
	if len(p.Segments) > 0 && p.Segments[0] == "_admin" {
		return fmt.Errorf("/_admin is not permitted through this proxy")
	}
	if s, ok := p.apiSegments(); ok && len(s) > 0 && slices.Contains(refusedAPIRoots, s[0]) {
		return fmt.Errorf("/_api/%s is not permitted through this proxy", s[0])
	}
	return nil
}

// route is one exact rwproxy write route: a method, a match on the segments
// after /_api/, and an optional body check.
type route struct {
	Method string
	Match  func([]string) bool
	// Body, when set, is given the request body (read up to
	// createDatabaseBodyLimit) and refuses the request by returning an error.
	Body func([]byte) error
	// SystemOnly routes apply only on _system, and every other route only off
	// it: on _system the one write allowed is database creation (owner
	// approved spec open question 2).
	SystemOnly bool
}

// rwRoutes are the writes rwproxy allows beyond AllowedRWAPIPaths, one per
// row of spec 1.1. They are matched by method and exact segments, never by
// prefix: a prefix on /_api/transaction would let a JavaScript transaction
// (POST /_api/transaction) through, which runs arbitrary code on the server.
var rwRoutes = []route{
	{ // create a named graph
		Method: http.MethodPost,
		Match:  func(s []string) bool { return len(s) == 1 && s[0] == "gharial" },
	},
	{ // delete a named graph; dropCollections adds nothing DELETE /_api/collection lacks
		Method: http.MethodDelete,
		Match:  func(s []string) bool { return len(s) == 2 && s[0] == "gharial" },
	},
	{ // begin a stream transaction
		Method: http.MethodPost,
		Match:  func(s []string) bool { return len(s) == 2 && s[0] == "transaction" && s[1] == "begin" },
	},
	{ // commit a stream transaction
		Method: http.MethodPut,
		Match:  func(s []string) bool { return len(s) == 2 && s[0] == "transaction" && allDigits(s[1]) },
	},
	{ // abort a stream transaction
		Method: http.MethodDelete,
		Match:  func(s []string) bool { return len(s) == 2 && s[0] == "transaction" && allDigits(s[1]) },
	},
	{ // create a database, by name only
		Method:     http.MethodPost,
		Match:      func(s []string) bool { return len(s) == 1 && s[0] == "database" },
		Body:       checkCreateDatabaseBody,
		SystemOnly: true,
	},
}

// matchRWRoute returns the route for method and p, if one applies.
func matchRWRoute(method string, p parsedPath) (route, bool) {
	segs, ok := p.apiSegments()
	if !ok {
		return route{}, false
	}
	for _, rt := range rwRoutes {
		if rt.Method == method && rt.SystemOnly == p.IsSystem() && rt.Match(segs) {
			return rt, true
		}
	}
	return route{}, false
}

// checkCreateDatabaseBody allows a POST /_api/database body only when it is
// one JSON object whose only top-level key is "name" with a string value. The
// users field would create ArangoDB users with passwords and grants, and
// options matters only on a cluster; HADES sends neither. A key repeated
// case-insensitively is refused for the same reason as the duplicate "query"
// check: the proxy and ArangoDB must not read different values.
func checkCreateDatabaseBody(body []byte) error {
	if !json.Valid(body) {
		return fmt.Errorf("database creation body is not valid JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("database creation body is not valid JSON")
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return fmt.Errorf("database creation body must be a JSON object")
	}
	var seen []string
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("database creation body is not valid JSON")
		}
		key, _ := keyTok.(string)
		for _, s := range seen {
			if strings.EqualFold(s, key) {
				return fmt.Errorf("ambiguous request: key %q repeated in database creation body", key)
			}
		}
		seen = append(seen, key)
		if key != "name" {
			return fmt.Errorf("database creation body may contain only %q, found %q", "name", key)
		}
		val, err := dec.Token()
		if err != nil {
			return fmt.Errorf("database creation body is not valid JSON")
		}
		if _, ok := val.(string); !ok {
			return fmt.Errorf("database creation %q must be a string", "name")
		}
	}
	if len(seen) == 0 {
		return fmt.Errorf("database creation body must contain %q", "name")
	}
	// json.Valid above guarantees the object closes and nothing follows it.
	return nil
}

// refuseContentEncoding refuses a request whose Content-Encoding is anything
// but identity. ArangoDB decompresses request bodies, so a compressed cursor
// body would be scanned as opaque bytes while ArangoDB ran the query inside
// it. It runs before any body is read, on both proxies.
func refuseContentEncoding(r *http.Request) error {
	for _, value := range r.Header.Values("Content-Encoding") {
		for _, token := range strings.Split(value, ",") {
			if !strings.EqualFold(strings.TrimSpace(token), "identity") {
				return fmt.Errorf("Content-Encoding %q not permitted through this proxy", value)
			}
		}
	}
	return nil
}

// scanReadOnlyCursor refuses a cursor body whose query contains a write
// keyword, or that is ambiguous about which query it carries. It is the one
// scanner for roproxy's cursor POSTs and rwproxy's cursor POSTs on _system.
//
// It fails closed: a body that is not one valid UTF-8 JSON object is refused,
// not scanned as raw bytes, because ArangoDB may read such a body differently
// from the proxy. An object with no "query" (such as the {} HADES sends to
// read the next batch) runs nothing and passes.
func scanReadOnlyCursor(body []byte) error {
	if !utf8.Valid(body) || !json.Valid(body) {
		return fmt.Errorf("cursor body is not valid JSON")
	}
	if trimmed := bytes.TrimSpace(body); len(trimmed) == 0 || trimmed[0] != '{' {
		return fmt.Errorf("cursor body must be a JSON object")
	}
	// Reject ambiguous bodies with more than one top-level "query"
	// field. Go's encoding/json keeps the last duplicate key, but
	// ArangoDB may resolve duplicates differently; inspecting one
	// value while the upstream executes the other would bypass the
	// keyword scan below. Refuse rather than guess.
	if count, ok := countTopLevelQueryKeys(body); ok && count > 1 {
		return fmt.Errorf("ambiguous request: multiple %q fields in cursor body", "query")
	}
	var payload struct {
		Query string `json:"query"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return fmt.Errorf("cursor body could not be read: %v", err)
	}
	upper := strings.ToUpper(payload.Query)
	tokens := strings.FieldsFunc(upper, func(r rune) bool {
		return r < 'A' || r > 'Z'
	})
	for _, token := range tokens {
		if _, forbidden := ForbiddenAQLKeywords[token]; forbidden {
			return fmt.Errorf("forbidden keyword %q detected in AQL", token)
		}
	}
	return nil
}

// refuseMethodOverride refuses a request carrying a method-override header.
// ArangoDB honours them when --http.allow-method-override is on, so a GET
// could otherwise arrive upstream as a DELETE (ruling S16). Header names are
// case-insensitive; a map key set directly is folded here too.
func refuseMethodOverride(r *http.Request) error {
	for name := range r.Header {
		switch strings.ToLower(name) {
		case "x-http-method-override", "x-http-method", "x-method-override":
			return fmt.Errorf("method override header %s not permitted through this proxy", name)
		}
	}
	return nil
}

// refuseNonJSONBody refuses a request whose Content-Type is present and not
// application/json, for bodies the proxy inspects: the scan reads JSON, so a
// velocypack body would be read by ArangoDB differently from how it was
// scanned. A missing header is allowed (S17/M4).
func refuseNonJSONBody(r *http.Request) error {
	for _, v := range r.Header.Values("Content-Type") {
		mt, _, err := mime.ParseMediaType(v)
		if err != nil || mt != "application/json" {
			return fmt.Errorf("Content-Type %q not permitted for this request", v)
		}
	}
	return nil
}
