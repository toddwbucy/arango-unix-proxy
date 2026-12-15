package proxy

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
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

func assertNothingUpstream(t *testing.T, ch <-chan capturedRequest) {
	t.Helper()
	select {
	case got := <-ch:
		t.Errorf("upstream received a request: %s %s (%d bytes)", got.Method, got.Path, len(got.Body))
	case <-time.After(200 * time.Millisecond):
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
		"/_api/document/c/a%3Ab",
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
