package proxy

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// Tests for the spec 4.1 table (docs/specs/proxy-only-arango.md in HADES).
//
// Owner ruling on the conflict between 4.1 and spec 1.4: on _system (a
// /_db/_system/ prefix or no /_db/ prefix at all) the only write rwproxy
// allows is POST /_api/database. So 4.1's unprefixed allowed cases for graphs
// and stream transactions are asserted here under /_db/x/, and their
// unprefixed and /_db/_system/ forms are asserted refused.

// limitPeeker behaves like ServeHTTP's peeker: a body longer than the limit
// asked for is an error, never a cut body.
func limitPeeker(body string) BodyPeeker {
	return func(limit int64) ([]byte, error) {
		if int64(len(body)) > limit {
			return nil, fmt.Errorf("request body exceeds inspection limit (%d bytes)", limit)
		}
		return []byte(body), nil
	}
}

// noReadPeeker fails the test if the allow function reads the body.
func noReadPeeker(t *testing.T) BodyPeeker {
	t.Helper()
	return func(limit int64) ([]byte, error) {
		t.Errorf("body was read (limit %d); this request must be decided without reading it", limit)
		return nil, fmt.Errorf("unexpected read")
	}
}

type routeCase struct {
	method string
	path   string
	body   string
}

func (c routeCase) name() string {
	n := c.method + " " + c.path
	if c.body != "" && len(c.body) <= 80 {
		n += " " + c.body
	} else if c.body != "" {
		n += fmt.Sprintf(" <%d byte body>", len(c.body))
	}
	return n
}

func runAllow(allow AllowFunc, c routeCase) error {
	req := httptest.NewRequest(c.method, c.path, nil)
	return allow(req, limitPeeker(c.body))
}

func assertAllowed(t *testing.T, allow AllowFunc, cases []routeCase) {
	t.Helper()
	for _, c := range cases {
		t.Run("allow "+c.name(), func(t *testing.T) {
			if err := runAllow(allow, c); err != nil {
				t.Errorf("%s should be allowed, got: %v", c.name(), err)
			}
		})
	}
}

func assertRefused(t *testing.T, allow AllowFunc, cases []routeCase) {
	t.Helper()
	for _, c := range cases {
		t.Run("refuse "+c.name(), func(t *testing.T) {
			if err := runAllow(allow, c); err == nil {
				t.Errorf("%s should be refused", c.name())
			}
		})
	}
}

// onSystem returns the unprefixed and /_db/_system/ forms of an /_api path.
func onSystem(method, apiPath, body string) []routeCase {
	return []routeCase{
		{method, apiPath, body},
		{method, "/_db/_system" + apiPath, body},
	}
}

// --- graph create ---

var graphCreateAllowed = []routeCase{
	{http.MethodPost, "/_db/x/_api/gharial", `{"name":"g"}`},
}

func TestRoutes_GraphCreate(t *testing.T) {
	assertAllowed(t, AllowReadWrite, graphCreateAllowed)

	refused := onSystem(http.MethodPost, "/_api/gharial", `{"name":"g"}`)
	for _, db := range []string{"", "/_db/x"} {
		refused = append(refused,
			routeCase{http.MethodPost, db + "/_api/gharial/g/edge", ""},
			routeCase{http.MethodPost, db + "/_api/gharial/g/vertex", ""},
			routeCase{http.MethodPost, db + "/_api/gharial/g/vertex/c", ""},
			routeCase{http.MethodPut, db + "/_api/gharial/g/edge/e", ""},
			routeCase{http.MethodPatch, db + "/_api/gharial/g", ""},
		)
	}
	assertRefused(t, AllowReadWrite, refused)
}

// --- graph delete (owner approved question 1) ---

var graphDeleteAllowed = []routeCase{
	{http.MethodDelete, "/_db/x/_api/gharial/g", ""},
	{http.MethodDelete, "/_db/x/_api/gharial/g?dropCollections=true", ""},
}

func TestRoutes_GraphDelete(t *testing.T) {
	assertAllowed(t, AllowReadWrite, graphDeleteAllowed)

	refused := append(onSystem(http.MethodDelete, "/_api/gharial/g", ""),
		onSystem(http.MethodDelete, "/_api/gharial/g?dropCollections=true", "")...)
	for _, db := range []string{"", "/_db/x"} {
		refused = append(refused,
			routeCase{http.MethodDelete, db + "/_api/gharial", ""},
			routeCase{http.MethodDelete, db + "/_api/gharial/g/vertex/c", ""},
			routeCase{http.MethodDelete, db + "/_api/gharial/g/edge/e", ""},
		)
	}
	assertRefused(t, AllowReadWrite, refused)
}

// --- stream transaction begin ---

var transactionBeginAllowed = []routeCase{
	{http.MethodPost, "/_db/x/_api/transaction/begin", `{"collections":{"write":["c"]}}`},
}

func TestRoutes_TransactionBegin(t *testing.T) {
	assertAllowed(t, AllowReadWrite, transactionBeginAllowed)

	action := `{"collections":{},"action":"function () { return 1; }"}`
	refused := onSystem(http.MethodPost, "/_api/transaction/begin", "")
	for _, db := range []string{"", "/_db/x"} {
		refused = append(refused,
			// JavaScript transactions, with and without a body.
			routeCase{http.MethodPost, db + "/_api/transaction", action},
			routeCase{http.MethodPost, db + "/_api/transaction", ""},
			routeCase{http.MethodPost, db + "/_api/transaction/", ""},
			routeCase{http.MethodPost, db + "/_api/transaction/begin/x", ""},
			routeCase{http.MethodPut, db + "/_api/transaction/begin", ""},
		)
	}
	assertRefused(t, AllowReadWrite, refused)
}

// --- stream transaction commit and abort ---

var transactionCommitAbortAllowed = []routeCase{
	{http.MethodPut, "/_db/x/_api/transaction/123", ""},
	{http.MethodDelete, "/_db/x/_api/transaction/123", ""},
}

func TestRoutes_TransactionCommitAbort(t *testing.T) {
	assertAllowed(t, AllowReadWrite, transactionCommitAbortAllowed)

	refused := append(onSystem(http.MethodPut, "/_api/transaction/123", ""),
		onSystem(http.MethodDelete, "/_api/transaction/123", "")...)
	for _, db := range []string{"", "/_db/x"} {
		for _, m := range []string{http.MethodPut, http.MethodDelete} {
			refused = append(refused,
				routeCase{m, db + "/_api/transaction/abc", ""},
				routeCase{m, db + "/_api/transaction/12a", ""},
				routeCase{m, db + "/_api/transaction/123/x", ""},
			)
		}
		refused = append(refused, routeCase{http.MethodPatch, db + "/_api/transaction/123", ""})
	}
	assertRefused(t, AllowReadWrite, refused)
}

// --- database create ---

const goodCreateDatabaseBody = `{"name":"x"}`

var databaseCreateAllowed = []routeCase{
	{http.MethodPost, "/_db/_system/_api/database", goodCreateDatabaseBody},
	{http.MethodPost, "/_api/database", goodCreateDatabaseBody},
}

func TestRoutes_DatabaseCreate(t *testing.T) {
	assertAllowed(t, AllowReadWrite, databaseCreateAllowed)

	overLimit := `{"name":"` + strings.Repeat("x", 64*1024) + `"}`
	badBodies := []string{
		`{"name":"x","users":[{"username":"u","passwd":"p"}]}`,
		`{"name":"x","options":{"sharding":"single"}}`,
		`{"name":"x","name":"y"}`,
		`{"Name":"x","name":"y"}`,
		`{"name":"y","NAME":"x"}`,
		`{"name":1}`,
		`{"name":null}`,
		`{"name":{"x":1}}`,
		`{"Name":"x"}`,
		`{}`,
		`not json`,
		`[{"name":"x"}]`,
		`{"name":"x"}{"users":[]}`,
		`{"name":"x"`,
		overLimit,
		"",
	}
	var refused []routeCase
	for _, b := range badBodies {
		refused = append(refused, onSystem(http.MethodPost, "/_api/database", b)...)
	}
	refused = append(refused,
		routeCase{http.MethodPost, "/_db/other/_api/database", goodCreateDatabaseBody},
		routeCase{http.MethodPost, "/_api/database/x", goodCreateDatabaseBody},
		routeCase{http.MethodPost, "/_db/_system/_api/database/x", goodCreateDatabaseBody},
	)
	assertRefused(t, AllowReadWrite, refused)
}

// The 64 KiB bound is enforced by ServeHTTP's peeker: a larger body is
// answered 413 and never reaches ArangoDB.
func TestRoutes_DatabaseCreateOverLimitIs413(t *testing.T) {
	sock, ch := newTestUpstream(t)
	p := NewUnixReverseProxy(sock, AllowReadWrite)

	body := `{"name":"` + strings.Repeat("x", 64*1024) + `"}`
	req := httptest.NewRequest(http.MethodPost, "/_api/database", strings.NewReader(body))
	req.ContentLength = int64(len(body))
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("status = %d, want 413", rec.Code)
	}
	assertNothingUpstream(t, ch)
}

// --- database delete and other methods ---

func TestRoutes_DatabaseDelete(t *testing.T) {
	refused := []routeCase{
		{http.MethodDelete, "/_api/database/x", ""},
		{http.MethodDelete, "/_db/_system/_api/database/x", ""},
		{http.MethodDelete, "/_db/x/_api/database/x", ""},
		{http.MethodDelete, "/_api/database", ""},
		{http.MethodPut, "/_api/database", goodCreateDatabaseBody},
		{http.MethodPatch, "/_api/database", goodCreateDatabaseBody},
		{http.MethodPut, "/_db/_system/_api/database", goodCreateDatabaseBody},
		{http.MethodPatch, "/_db/_system/_api/database", goodCreateDatabaseBody},
	}
	assertRefused(t, AllowReadWrite, refused)
}

// --- _system writes (owner approved question 2) ---

const (
	readQuery  = `{"query":"FOR d IN c RETURN d"}`
	writeQuery = `{"query":"INSERT {a:1} INTO c"}`
	dupQuery   = `{"query":"INSERT {a:1} INTO c","query":"RETURN 1"}`
)

func TestRoutes_SystemWrites(t *testing.T) {
	assertAllowed(t, AllowReadWrite, []routeCase{
		{http.MethodGet, "/_db/_system/_api/collection", ""},
		{http.MethodGet, "/_api/collection", ""},
		{http.MethodHead, "/_api/version", ""},
		{http.MethodOptions, "/_api/version", ""},
		{http.MethodPost, "/_db/_system/_api/cursor", readQuery},
		{http.MethodPost, "/_api/cursor", readQuery},
		// Cursor continuation and cleanup are reads, as on roproxy.
		{http.MethodPost, "/_db/_system/_api/cursor/123", ""},
		{http.MethodDelete, "/_db/_system/_api/cursor/123", ""},
		{http.MethodDelete, "/_api/cursor/123", ""},
	})

	refused := []routeCase{
		{http.MethodPost, "/_api/document/c", `{"a":1}`},
		{http.MethodDelete, "/_api/collection/c", ""},
		{http.MethodPut, "/_api/cursor/123", ""},
	}
	refused = append(refused, onSystem(http.MethodPost, "/_api/document/c", `{"a":1}`)...)
	refused = append(refused, onSystem(http.MethodPost, "/_api/collection", `{"name":"c"}`)...)
	refused = append(refused, onSystem(http.MethodPut, "/_api/collection/c/truncate", "")...)
	refused = append(refused, onSystem(http.MethodPost, "/_api/index", "")...)
	refused = append(refused, onSystem(http.MethodPost, "/_api/import", "")...)
	refused = append(refused, onSystem(http.MethodPost, "/_api/cursor", writeQuery)...)
	refused = append(refused, onSystem(http.MethodPost, "/_api/cursor", dupQuery)...)
	assertRefused(t, AllowReadWrite, refused)
}

// Off _system a cursor POST is decided by method and path: the body is never
// read, so a write query passes without a scan.
func TestRoutes_NonSystemCursorNotRead(t *testing.T) {
	for _, path := range []string{"/_db/other/_api/cursor", "/_db/other/_api/cursor/123"} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(writeQuery))
		if err := AllowReadWrite(req, noReadPeeker(t)); err != nil {
			t.Errorf("POST %s with a write query should be allowed unread, got: %v", path, err)
		}
	}
}

// --- _system cursor bound (owner approved question 2) ---

// paddedReadQuery returns a read-query cursor body of exactly n bytes.
func paddedReadQuery(n int) []byte {
	head := `{"query":"FOR d IN c RETURN d","bindVars":{"pad":"`
	tail := `"}}`
	return []byte(head + strings.Repeat("x", n-len(head)-len(tail)) + tail)
}

func TestRoutes_SystemCursorBound(t *testing.T) {
	const mib = 1 << 20
	sock, ch := newTestUpstream(t)
	p := NewUnixReverseProxy(sock, AllowReadWrite)

	for _, path := range []string{"/_api/cursor", "/_db/_system/_api/cursor"} {
		t.Run("just under 1 MiB "+path, func(t *testing.T) {
			body := paddedReadQuery(mib - 16)
			req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
			req.ContentLength = int64(len(body))
			rec := httptest.NewRecorder()
			p.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d (%s), want 200", rec.Code, rec.Body.String())
			}
			got := recvCaptured(t, ch)
			if !bytes.Equal(got.Body, body) {
				t.Errorf("upstream body: got %d bytes, want %d", len(got.Body), len(body))
			}
		})
		t.Run("over 1 MiB "+path, func(t *testing.T) {
			body := paddedReadQuery(mib + 1)
			req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
			req.ContentLength = int64(len(body))
			rec := httptest.NewRecorder()
			p.ServeHTTP(rec, req)
			if rec.Code != http.StatusRequestEntityTooLarge {
				t.Errorf("status = %d, want 413", rec.Code)
			}
			assertNothingUpstream(t, ch)
		})
	}
}

// assertNothingUpstream needs no wait: ServeHTTP returns only after the
// upstream has answered, and the test upstream records a request before
// answering, so anything forwarded is already on ch.
func assertNothingUpstream(t *testing.T, ch <-chan capturedRequest) {
	t.Helper()
	select {
	case got := <-ch:
		t.Errorf("upstream received a request: %s %s (%d bytes)", got.Method, got.RequestURI, len(got.Body))
	default:
	}
}

// --- users and grants (owner approved question 4) ---

func TestRoutes_UsersAndAdmin(t *testing.T) {
	// Writes, refused on rwproxy.
	writes := []routeCase{
		{http.MethodPost, "/_api/user", `{"user":"u","passwd":"p"}`},
		{http.MethodPut, "/_api/user/hades/database/x", `{"grant":"rw"}`},
		{http.MethodPatch, "/_api/user/hades", `{"active":true}`},
		{http.MethodDelete, "/_api/user/x", ""},
		{http.MethodPost, "/_admin/execute", `require("@arangodb/users")`},
		{http.MethodPut, "/_admin/log/level", `{"general":"debug"}`},
		{http.MethodPost, "/_db/x/_api/user", ""},
		{http.MethodPost, "/_db/x/_admin/execute", ""},
	}
	assertRefused(t, AllowReadWrite, writes)
	assertRefused(t, AllowReadOnly, writes)

	// Reads, refused on both proxies.
	reads := []routeCase{
		{http.MethodGet, "/_api/user", ""},
		{http.MethodGet, "/_api/user/hades/database", ""},
		{http.MethodGet, "/_admin/log", ""},
		{http.MethodHead, "/_api/user", ""},
		{http.MethodOptions, "/_admin/log", ""},
		{http.MethodGet, "/_db/x/_api/user", ""},
		{http.MethodGet, "/_db/_system/_api/user/hades", ""},
		{http.MethodGet, "/_db/x/_admin/log", ""},
		{http.MethodGet, "/_admin/statistics", ""},
	}
	t.Run("rwproxy", func(t *testing.T) { assertRefused(t, AllowReadWrite, reads) })
	t.Run("roproxy", func(t *testing.T) { assertRefused(t, AllowReadOnly, reads) })
}

// --- path hygiene ---

func TestRoutes_PathHygiene(t *testing.T) {
	var refused []routeCase
	for _, db := range []string{"", "/_db/x"} {
		refused = append(refused,
			routeCase{http.MethodPost, db + "//_api/transaction/begin", ""},
			routeCase{http.MethodPost, db + "/_api/./transaction/begin", ""},
			routeCase{http.MethodPost, db + "/_api/../_api/transaction/begin", ""},
			routeCase{http.MethodPost, db + "/_api/transaction/begin/", ""},
			routeCase{http.MethodPost, db + "/_api/transaction%2Fbegin", ""},
			routeCase{http.MethodPost, db + "/_api/gharial/", ""},
		)
	}
	refused = append(refused,
		routeCase{http.MethodPost, "/_db/a.b/_api/gharial", ""},
		routeCase{http.MethodPost, "/_db//_api/gharial", ""},
		routeCase{http.MethodPost, "/_db/a%2Fb/_api/gharial", ""},
	)
	t.Run("rwproxy", func(t *testing.T) { assertRefused(t, AllowReadWrite, refused) })

	// Behaviour change for roproxy: it refuses a path that fails the parse,
	// so a stray slash or an encoded character cannot reach /_api/user.
	roRefused := []routeCase{
		{http.MethodGet, "/_api/user/", ""},
		{http.MethodGet, "//_api/user", ""},
		{http.MethodGet, "/_api/./user", ""},
		{http.MethodGet, "/_api%2Fuser", ""},
		{http.MethodGet, "/_db/a.b/_api/collection", ""},
		{http.MethodGet, "/_api/collection/", ""},
	}
	t.Run("roproxy", func(t *testing.T) { assertRefused(t, AllowReadOnly, roRefused) })
}

// --- every new route is refused on roproxy ---

func TestRoutes_NewRoutesRefusedOnROProxy(t *testing.T) {
	var all []routeCase
	for _, set := range [][]routeCase{
		graphCreateAllowed,
		graphDeleteAllowed,
		transactionBeginAllowed,
		transactionCommitAbortAllowed,
		databaseCreateAllowed,
	} {
		all = append(all, set...)
	}
	assertRefused(t, AllowReadOnly, all)
}

// --- unit tests for the parser and body checks ---

func TestParseAPIPath(t *testing.T) {
	good := []struct {
		path  string
		db    string
		hasDB bool
		segs  []string
		sys   bool
	}{
		{"/_api/gharial", "", false, []string{"_api", "gharial"}, true},
		{"/_db/x/_api/gharial/g?dropCollections=true", "x", true, []string{"_api", "gharial", "g"}, false},
		{"/_db/_system/_api/database", "_system", true, []string{"_api", "database"}, true},
		{"/_db/my-db_2/_admin/log", "my-db_2", true, []string{"_admin", "log"}, false},
		{"/_db/x", "x", true, []string{}, false},
		// An escaped key character is fine; segments are the decoded path.
		{"/_db/x/_api/document/c/a%3Ab", "x", true, []string{"_api", "document", "c", "a:b"}, false},
		{"/_db/x/_api/document/c/k%2541", "x", true, []string{"_api", "document", "c", "k%41"}, false},
	}
	for _, c := range good {
		t.Run(c.path, func(t *testing.T) {
			p, err := parseAPIPath(httptest.NewRequest(http.MethodGet, c.path, nil))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if p.DB != c.db || p.HasDB != c.hasDB || !slices.Equal(p.Segments, c.segs) {
				t.Errorf("got %+v, want DB=%q HasDB=%v Segments=%q", p, c.db, c.hasDB, c.segs)
			}
			if p.IsSystem() != c.sys {
				t.Errorf("IsSystem() = %v, want %v", p.IsSystem(), c.sys)
			}
		})
	}

	bad := []string{
		"/",
		"//_api/transaction/begin",
		"/_api//transaction",
		"/_api/./transaction/begin",
		"/_api/../_api/gharial",
		"/_api/transaction/begin/",
		"/_api/transaction%2Fbegin",
		"/_api/transaction%2fbegin",
		"/_api/document/c/k%00",
		"/_db/x/_db/y/_api/gharial",
		"/_db/a.b/_api/gharial",
		"/_db//_api/gharial",
		"/_db/",
		"/_db",
		"/_db/a%20b/_api/gharial",
	}
	for _, path := range bad {
		t.Run("refuse "+path, func(t *testing.T) {
			if p, err := parseAPIPath(httptest.NewRequest(http.MethodGet, path, nil)); err == nil {
				t.Errorf("parseAPIPath(%q) = %+v, want an error", path, p)
			}
		})
	}
}

func TestRefuseUserAndAdmin(t *testing.T) {
	refused := [][]string{
		{"_api", "user"},
		{"_api", "user", "hades", "database", "x"},
		{"_admin"},
		{"_admin", "execute"},
	}
	for _, segs := range refused {
		if err := refuseUserAndAdmin(parsedPath{Segments: segs}); err == nil {
			t.Errorf("segments %q should be refused", segs)
		}
		if err := refuseUserAndAdmin(parsedPath{DB: "x", HasDB: true, Segments: segs}); err == nil {
			t.Errorf("segments %q under /_db/x should be refused", segs)
		}
	}
	passed := [][]string{
		{"_api", "users"},
		{"_api", "database", "user"},
		{"_api", "collection", "user"},
		{"_open", "auth"},
		{},
	}
	for _, segs := range passed {
		if err := refuseUserAndAdmin(parsedPath{Segments: segs}); err != nil {
			t.Errorf("segments %q should pass, got: %v", segs, err)
		}
	}
}

func TestCheckCreateDatabaseBody(t *testing.T) {
	for _, ok := range []string{`{"name":"x"}`, ` { "name" : "hades_s12b" } `, `{"name":""}`} {
		if err := checkCreateDatabaseBody([]byte(ok)); err != nil {
			t.Errorf("%s should pass, got: %v", ok, err)
		}
	}
	for _, bad := range []string{
		``, `{}`, `[]`, `"x"`, `null`, `not json`,
		`{"name":"x","users":[]}`,
		`{"name":"x","options":{}}`,
		`{"users":[],"name":"x"}`,
		`{"name":"x","name":"x"}`,
		`{"Name":"x","name":"x"}`,
		`{"name":"x","nAmE":"x"}`,
		`{"Name":"x"}`,
		`{"name":1}`, `{"name":true}`, `{"name":null}`, `{"name":[]}`, `{"name":{}}`,
		`{"name":"x"} {"users":[]}`,
		`{"name":"x"`,
	} {
		if err := checkCreateDatabaseBody([]byte(bad)); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
}

func TestScanReadOnlyCursor(t *testing.T) {
	if err := scanReadOnlyCursor([]byte(readQuery)); err != nil {
		t.Errorf("read query refused: %v", err)
	}
	for _, bad := range []string{writeQuery, dupQuery, `{"query": "REMOVE`} {
		if err := scanReadOnlyCursor([]byte(bad)); err == nil {
			t.Errorf("%s should be refused", bad)
		}
	}
}

func TestRWRoutes_ExactSet(t *testing.T) {
	// One route per row of spec 1.1; a seventh entry needs a spec change.
	if len(rwRoutes) != 6 {
		t.Errorf("rwRoutes has %d entries, want 6", len(rwRoutes))
	}
	system := 0
	for _, rt := range rwRoutes {
		if rt.SystemOnly {
			system++
			if rt.Method != http.MethodPost || !rt.Match([]string{"database"}) || rt.Body == nil {
				t.Errorf("the only _system route must be POST /_api/database with a body check")
			}
		}
	}
	if system != 1 {
		t.Errorf("%d SystemOnly routes, want 1 (database creation)", system)
	}
}

// --- fix round 1: escaped paths, content encoding, fail-closed scan ---

// Each path must reach the upstream byte for byte as the client sent it. The
// proxy decides on the once-decoded path and ArangoDB decodes once, so the
// two read the same segments only if the proxy forwards the client's escaping.
func TestServeHTTP_ForwardsEscapedPathExactly(t *testing.T) {
	sock, ch := newTestUpstream(t)
	cases := []struct {
		name   string
		allow  AllowFunc
		method string
		target string
	}{
		{"ro", AllowReadOnly, http.MethodGet, "/_db/x/_api/document/c/k%2541"},
		// In a handler position %2575ser is refused (a structural escape,
		// ruling S10); as a key it must arrive unchanged, not as %75ser.
		{"ro", AllowReadOnly, http.MethodGet, "/_db/x/_api/document/c/%2575ser"},
		{"ro", AllowReadOnly, http.MethodGet, "/_db/x/_api/document/c/a%3Ab"},
		{"ro", AllowReadOnly, http.MethodGet, "/_db/x/_api/document/c/a%3ab?rev=1"},
		{"ro", AllowReadOnly, http.MethodGet, "/_db/x/_api/document/c/k%25zz"},
		{"ro", AllowReadOnly, http.MethodGet, "/_db/x/_api/document/c/k%40%2B%2C%3D%3B%24"},
		{"rw", AllowReadWrite, http.MethodGet, "/_db/x/_api/document/c/%2575ser"},
		{"rw", AllowReadWrite, http.MethodGet, "/_db/x/_api/document/c/a%3Ab"},
		{"rw", AllowReadWrite, http.MethodPatch, "/_db/x/_api/document/c/k%2541"},
		// %252F decodes once to a literal "%2F" inside one segment, so it
		// matches the graph-delete route as a graph named with that text and
		// is forwarded unchanged; ArangoDB decodes it to the same literal.
		{"rw", AllowReadWrite, http.MethodDelete, "/_db/x/_api/gharial/g%252F..%252F..%252Fuser%252Fhades"},
	}
	for _, c := range cases {
		t.Run(c.name+" "+c.method+" "+c.target, func(t *testing.T) {
			p := NewUnixReverseProxy(sock, c.allow)
			req := httptest.NewRequest(c.method, c.target, nil)
			rec := httptest.NewRecorder()
			p.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d (%s), want 200", rec.Code, strings.TrimSpace(rec.Body.String()))
			}
			if got := recvCaptured(t, ch); got.RequestURI != c.target {
				t.Errorf("upstream request target = %q, want %q", got.RequestURI, c.target)
			}
		})
	}
}

// An encoded slash or NUL could make a segment the proxy reads as one into two
// for ArangoDB, or end a string early; both are refused in any letter case.
func TestServeHTTP_RefusesEncodedSlashAndNUL(t *testing.T) {
	sock, ch := newTestUpstream(t)
	targets := []string{
		"/_db/x/_api/gharial/g%2F..%2F..%2Fuser%2Fhades",
		"/_db/x/_api/gharial/g%2f..%2f..%2fuser%2fhades",
		"/_db/x/_api/document/c/k%00",
		"/_db/x/_api/transaction%2Fbegin",
		"/_api%2fuser",
	}
	for _, name := range []string{"ro", "rw"} {
		allow := AllowFunc(AllowReadOnly)
		if name == "rw" {
			allow = AllowReadWrite
		}
		p := NewUnixReverseProxy(sock, allow)
		for _, target := range targets {
			for _, method := range []string{http.MethodGet, http.MethodDelete} {
				t.Run(name+" "+method+" "+target, func(t *testing.T) {
					rec := httptest.NewRecorder()
					p.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
					if rec.Code != http.StatusForbidden {
						t.Errorf("status = %d, want 403", rec.Code)
					}
					assertNothingUpstream(t, ch)
				})
			}
		}
	}
}

func TestRoutes_NestedDatabaseRefused(t *testing.T) {
	cases := []routeCase{
		{http.MethodGet, "/_db/x/_db/y/_api/collection", ""},
		{http.MethodGet, "/_db/x/_db/_system/_api/user", ""},
		{http.MethodPost, "/_db/x/_db/y/_api/gharial", `{"name":"g"}`},
		{http.MethodPost, "/_db/x/_db/_system/_api/database", goodCreateDatabaseBody},
	}
	t.Run("rwproxy", func(t *testing.T) { assertRefused(t, AllowReadWrite, cases) })
	t.Run("roproxy", func(t *testing.T) { assertRefused(t, AllowReadOnly, cases) })
}

func withEncoding(method, path, body, encoding string) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.ContentLength = int64(len(body))
	if encoding != "" {
		req.Header.Set("Content-Encoding", encoding)
	}
	return req
}

// ArangoDB decompresses request bodies, so a compressed cursor body would be
// scanned as opaque bytes while ArangoDB runs the query inside. Any encoding
// but identity is refused before a body is read.
func TestRoutes_ContentEncodingRefused(t *testing.T) {
	for _, enc := range []string{"gzip", "deflate", "br", "GZIP", "identity, gzip", "x-gzip"} {
		for _, c := range []routeCase{
			{http.MethodPost, "/_api/cursor", readQuery},
			{http.MethodPost, "/_db/x/_api/cursor", readQuery},
			{http.MethodGet, "/_db/x/_api/collection", ""},
			{http.MethodPost, "/_db/x/_api/document/c", `{"a":1}`},
			{http.MethodPost, "/_api/database", goodCreateDatabaseBody},
		} {
			for _, name := range []string{"ro", "rw"} {
				allow := AllowFunc(AllowReadOnly)
				if name == "rw" {
					allow = AllowReadWrite
				}
				t.Run(name+" "+enc+" "+c.name(), func(t *testing.T) {
					if err := allow(withEncoding(c.method, c.path, c.body, enc), noReadPeeker(t)); err == nil {
						t.Errorf("Content-Encoding %q should be refused", enc)
					}
				})
			}
		}
	}
	for _, enc := range []string{"identity", "Identity", " identity "} {
		t.Run("identity allowed "+enc, func(t *testing.T) {
			if err := AllowReadOnly(withEncoding(http.MethodPost, "/_api/cursor", readQuery, enc), limitPeeker(readQuery)); err != nil {
				t.Errorf("roproxy: %v", err)
			}
			if err := AllowReadWrite(withEncoding(http.MethodPost, "/_api/cursor", readQuery, enc), limitPeeker(readQuery)); err != nil {
				t.Errorf("rwproxy: %v", err)
			}
		})
	}
}

func TestServeHTTP_GzipSystemCursorRefused(t *testing.T) {
	sock, ch := newTestUpstream(t)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte(writeQuery))
	_ = zw.Close()
	for _, allow := range []AllowFunc{AllowReadOnly, AllowReadWrite} {
		p := NewUnixReverseProxy(sock, allow)
		req := withEncoding(http.MethodPost, "/_api/cursor", buf.String(), "gzip")
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("status = %d, want 403", rec.Code)
		}
		assertNothingUpstream(t, ch)
	}
}

// A cursor body the proxy cannot read as one JSON object is refused, rather
// than scanned as raw bytes that ArangoDB might read differently.
func TestRoutes_CursorScanFailsClosed(t *testing.T) {
	bad := []string{
		`not json`,
		`[{"query":"RETURN 1"}]`,
		`"RETURN 1"`,
		`{"query":"RETURN 1"} {"query":"INSERT {} INTO c"}`,
		`{"query":"RETURN 1"`,
		`{"query":1}`,
		"{\"query\":\"RETURN 1\",\"x\":\"\xff\"}",
	}
	var refused []routeCase
	for _, b := range bad {
		refused = append(refused,
			routeCase{http.MethodPost, "/_api/cursor", b},
			routeCase{http.MethodPost, "/_db/_system/_api/cursor", b},
		)
	}
	// Creating a cursor needs a body.
	refused = append(refused, onSystem(http.MethodPost, "/_api/cursor", "")...)
	t.Run("rwproxy", func(t *testing.T) { assertRefused(t, AllowReadWrite, refused) })
	t.Run("roproxy", func(t *testing.T) { assertRefused(t, AllowReadOnly, refused) })

	// Continuations: HADES sends {} and other clients may send nothing.
	allowed := []routeCase{
		{http.MethodPost, "/_api/cursor/123", `{}`},
		{http.MethodPost, "/_api/cursor/123", ""},
		{http.MethodPost, "/_db/_system/_api/cursor/123", ""},
		{http.MethodPost, "/_api/cursor", `{"query":"RETURN 1","bindVars":{"q":"INSERT"}}`},
	}
	t.Run("rwproxy allowed", func(t *testing.T) { assertAllowed(t, AllowReadWrite, allowed) })
	t.Run("roproxy allowed", func(t *testing.T) { assertAllowed(t, AllowReadOnly, allowed) })
}

// --- fix round 2: no escapes in structural segments (ruling S10) ---

// ArangoDB routes the /_db/ root, the database name, the API root and the
// handler name on the raw path, and decodes only route parameters. An escape
// in one of those segments would make the proxy (which decodes) and ArangoDB
// (which does not) read different databases or handlers, so it is refused.
func TestServeHTTP_StructuralEscapesRefused(t *testing.T) {
	sock, ch := newTestUpstream(t)
	targets := []string{
		"/%5Fdb/x/_api/cursor",
		"/%5fdb/x/_api/cursor",
		"/%5Fdb/_system/_api/cursor",
		"/_db/%5Fsystem/_api/cursor",
		"/_db/%5Fsystem/_api/version",
		"/_db/%78/_api/cursor",
		"/_db/x/%5Fapi/cursor",
		"/_db/x/%5fapi/cursor",
		"/%5Fapi/cursor",
		"/_db/x/_api/%63ursor",
		"/_db/x/_api/%64ocument/c",
		"/_api/%63ursor",
		"/_db/x/%5Fadmin/log",
		"/_db/x/_api/%75ser",
		"/_db/x/_api/%2575ser",
	}
	for _, name := range []string{"ro", "rw"} {
		allow := AllowFunc(AllowReadOnly)
		if name == "rw" {
			allow = AllowReadWrite
		}
		p := NewUnixReverseProxy(sock, allow)
		for _, target := range targets {
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				t.Run(name+" "+method+" "+target, func(t *testing.T) {
					req := withEncoding(method, target, writeQuery, "")
					rec := httptest.NewRecorder()
					p.ServeHTTP(rec, req)
					if rec.Code != http.StatusForbidden {
						t.Errorf("status = %d, want 403", rec.Code)
					}
					assertNothingUpstream(t, ch)
				})
			}
		}
	}
}

// Escapes from the first route parameter onward are decoded once by ArangoDB
// too, so they stay allowed and go upstream unchanged.
func TestServeHTTP_ParameterEscapesForwarded(t *testing.T) {
	sock, ch := newTestUpstream(t)
	cases := []struct {
		allow  AllowFunc
		method string
		target string
	}{
		{AllowReadOnly, http.MethodGet, "/_db/x/_api/document/c/a%3Ab"},
		{AllowReadWrite, http.MethodGet, "/_db/x/_api/document/c/a%3Ab"},
		{AllowReadOnly, http.MethodGet, "/_db/x/_api/document/%63/k"},
		{AllowReadWrite, http.MethodPost, "/_db/x/_api/document/%63"},
		{AllowReadWrite, http.MethodDelete, "/_db/x/_api/gharial/g%41"},
		{AllowReadOnly, http.MethodDelete, "/_db/x/_api/cursor/%31%32"},
	}
	for _, c := range cases {
		t.Run(c.method+" "+c.target, func(t *testing.T) {
			p := NewUnixReverseProxy(sock, c.allow)
			rec := httptest.NewRecorder()
			p.ServeHTTP(rec, httptest.NewRequest(c.method, c.target, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d (%s), want 200", rec.Code, strings.TrimSpace(rec.Body.String()))
			}
			if got := recvCaptured(t, ch); got.RequestURI != c.target {
				t.Errorf("upstream request target = %q, want %q", got.RequestURI, c.target)
			}
		})
	}
}

func TestParsePath_StructuralEscapes(t *testing.T) {
	for _, path := range []string{
		"/%5Fdb/x/_api/cursor",
		"/_db/%5Fsystem/_api/version",
		"/_db/x/%5Fapi/cursor",
		"/_db/x/_api/%63ursor",
		"/%5Fapi/version",
		"/_api/%76ersion",
		"/%66oxx/route",
	} {
		if p, err := parseAPIPath(httptest.NewRequest(http.MethodGet, path, nil)); err == nil {
			t.Errorf("parseAPIPath(%q) = %+v, want an error", path, p)
		}
	}
	for _, path := range []string{
		"/_db/x/_api/document/c/a%3Ab",
		"/_api/document/%63/k",
		"/_db/x/_admin",
		"/_db/x/mount/%41",
	} {
		if _, err := parseAPIPath(httptest.NewRequest(http.MethodGet, path, nil)); err != nil {
			t.Errorf("parseAPIPath(%q): %v", path, err)
		}
	}
}

func bothProxies() map[string]AllowFunc {
	return map[string]AllowFunc{"roproxy": AllowReadOnly, "rwproxy": AllowReadWrite}
}

// Ruling S15: replication, WAL, dump, tasks, aqlfunction, foxx and job are
// refused for every method, under any prefix or none, on both proxies.
func TestRoutes_ReplicationAndFriendsRefused(t *testing.T) {
	roots := []string{"replication", "wal", "dump", "tasks", "aqlfunction", "foxx", "job"}
	suffixes := []string{"", "/tail", "/inventory", "/x/y"}
	prefixes := []string{"", "/_db/x", "/_db/_system"}
	methods := []string{http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodPost,
		http.MethodPut, http.MethodDelete}
	for name, allow := range bothProxies() {
		for _, root := range roots {
			for _, suf := range suffixes {
				for _, pre := range prefixes {
					for _, m := range methods {
						path := pre + "/_api/" + root + suf
						req := httptest.NewRequest(m, path, nil)
						if err := allow(req, limitPeeker("")); err == nil {
							t.Errorf("%s: %s %s should be refused", name, m, path)
						}
					}
				}
			}
		}
	}
	// A neighbour with a similar name is not caught.
	req := httptest.NewRequest(http.MethodGet, "/_db/x/_api/wallet", nil)
	if err := AllowReadOnly(req, limitPeeker("")); err != nil {
		t.Errorf("GET /_api/wallet refused: %v", err)
	}
}

// Ruling S16.
func TestRoutes_MethodOverrideHeadersRefused(t *testing.T) {
	for name, allow := range bothProxies() {
		for _, h := range []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override", "x-method-override"} {
			req := httptest.NewRequest(http.MethodGet, "/_db/x/_api/collection/c", nil)
			req.Header[h] = []string{"DELETE"}
			if err := allow(req, limitPeeker("")); err == nil {
				t.Errorf("%s: header %s should be refused", name, h)
			}
		}
	}
}

// Content-Type of an inspected body must be JSON when present (S17/M4).
func TestRoutes_InspectedBodyContentType(t *testing.T) {
	cursor := `{"query":"RETURN 1"}`
	cases := []struct {
		name  string
		allow AllowFunc
		path  string
		body  string
	}{
		{"ro cursor", AllowReadOnly, "/_db/x/_api/cursor", cursor},
		{"rw _system cursor", AllowReadWrite, "/_db/_system/_api/cursor", cursor},
		{"rw create database", AllowReadWrite, "/_api/database", `{"name":"d1"}`},
	}
	for _, c := range cases {
		for ct, ok := range map[string]bool{
			"":                                true,
			"application/json":                true,
			"application/json; charset=utf-8": true,
			"Application/JSON":                true,
			"application/x-velocypack":        false,
			"text/plain":                      false,
			"application/jsonx":               false,
		} {
			req := httptest.NewRequest(http.MethodPost, c.path, nil)
			if ct != "" {
				req.Header.Set("Content-Type", ct)
			}
			err := c.allow(req, limitPeeker(c.body))
			if ok && err != nil {
				t.Errorf("%s with %q refused: %v", c.name, ct, err)
			}
			if !ok && err == nil {
				t.Errorf("%s with %q should be refused", c.name, ct)
			}
		}
	}
	// Not inspected, so not checked: a rw cursor POST off _system.
	req := httptest.NewRequest(http.MethodPost, "/_db/x/_api/cursor", nil)
	req.Header.Set("Content-Type", "application/x-velocypack")
	if err := AllowReadWrite(req, noReadPeeker(t)); err != nil {
		t.Errorf("uninspected cursor refused: %v", err)
	}
}
