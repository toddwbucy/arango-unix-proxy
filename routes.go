package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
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

// isCursor matches /_api/cursor and /_api/cursor/{digits}, the same paths as
// cursorPathRegexp.
func (p parsedPath) isCursor() bool {
	s, ok := p.apiSegments()
	if !ok || len(s) == 0 || s[0] != "cursor" {
		return false
	}
	return len(s) == 1 || (len(s) == 2 && allDigits(s[1]))
}

// parseAPIPath splits r.URL.Path into an optional database and its segments,
// refusing any path whose reading could differ between the proxy and
// ArangoDB: an encoded character (RawPath set, e.g. %2F), an empty segment
// (// or a trailing /), a . or .. segment, or a database name outside
// letters, digits, _ and -. Routes are matched by exact segments, so these
// must be refused before any route is tried rather than normalised.
func parseAPIPath(r *http.Request) (parsedPath, error) {
	if r.URL.RawPath != "" {
		return parsedPath{}, fmt.Errorf("encoded characters are not permitted in path %s", r.URL.RawPath)
	}
	path := r.URL.Path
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
	}
	p.Segments = segs
	return p, nil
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

// refuseUserAndAdmin refuses every method on /_api/user and /_admin, GET
// included (owner approved spec open question 4). They expose users, grants,
// logs and server statistics, and with the hades user's rw grant on _system
// their writes would manage users. No proxy client needs them.
func refuseUserAndAdmin(p parsedPath) error {
	if len(p.Segments) > 0 && p.Segments[0] == "_admin" {
		return fmt.Errorf("/_admin is not permitted through this proxy")
	}
	if s, ok := p.apiSegments(); ok && len(s) > 0 && s[0] == "user" {
		return fmt.Errorf("/_api/user is not permitted through this proxy")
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

// scanReadOnlyCursor refuses a cursor body whose query contains a write
// keyword, or that is ambiguous about which query it carries. It is the one
// scanner for roproxy's cursor POSTs and rwproxy's cursor POSTs on _system.
func scanReadOnlyCursor(body []byte) error {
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
	if err := json.Unmarshal(body, &payload); err == nil && payload.Query != "" {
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
	// Fallback: conservative scan of raw body
	upper := strings.ToUpper(string(body))
	for keyword := range ForbiddenAQLKeywords {
		if strings.Contains(upper, keyword) {
			return fmt.Errorf("forbidden keyword %q detected in request body", keyword)
		}
	}
	return nil
}
