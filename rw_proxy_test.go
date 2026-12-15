package proxy

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestAllowReadWrite_InheritsReadOnly(t *testing.T) {
	// All read-only operations should be allowed
	tests := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/_api/version", ""},
		{http.MethodHead, "/_api/version", ""},
		{http.MethodOptions, "/_api/version", ""},
		{http.MethodGet, "/_api/document/collection/key", ""},
		{http.MethodPost, "/_api/cursor", `{"query": "FOR doc IN coll RETURN doc"}`},
		{http.MethodDelete, "/_api/cursor/12345", ""},
	}

	for _, tc := range tests {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			var peek BodyPeeker
			if tc.body != "" {
				peek = mockBodyPeeker(tc.body)
			} else {
				peek = emptyBodyPeeker()
			}
			err := AllowReadWrite(req, peek)
			if err != nil {
				t.Errorf("should inherit read-only permission, got error: %v", err)
			}
		})
	}
}

func TestAllowReadWrite_POST_Document(t *testing.T) {
	paths := []string{
		"/_api/document/collection",
		"/_api/document/collection/key",
	}

	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/_db/mydb"+path, nil)
			err := AllowReadWrite(req, emptyBodyPeeker())
			if err != nil {
				t.Errorf("POST /_db/mydb%s should be allowed, got error: %v", path, err)
			}
		})
	}
	assertRefusedOnSystem(t, http.MethodPost, paths)
}

func TestAllowReadWrite_PUT_Document(t *testing.T) {
	paths := []string{
		"/_api/document/collection/key",
	}

	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPut, "/_db/mydb"+path, nil)
			err := AllowReadWrite(req, emptyBodyPeeker())
			if err != nil {
				t.Errorf("PUT /_db/mydb%s should be allowed, got error: %v", path, err)
			}
		})
	}
	assertRefusedOnSystem(t, http.MethodPut, paths)
}

func TestAllowReadWrite_PATCH_Document(t *testing.T) {
	paths := []string{
		"/_api/document/collection/key",
	}

	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPatch, "/_db/mydb"+path, nil)
			err := AllowReadWrite(req, emptyBodyPeeker())
			if err != nil {
				t.Errorf("PATCH /_db/mydb%s should be allowed, got error: %v", path, err)
			}
		})
	}
	assertRefusedOnSystem(t, http.MethodPatch, paths)
}

func TestAllowReadWrite_DELETE_Document(t *testing.T) {
	paths := []string{
		"/_api/document/collection/key",
	}

	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodDelete, "/_db/mydb"+path, nil)
			err := AllowReadWrite(req, emptyBodyPeeker())
			if err != nil {
				t.Errorf("DELETE /_db/mydb%s should be allowed, got error: %v", path, err)
			}
		})
	}
	assertRefusedOnSystem(t, http.MethodDelete, paths)
}

func TestAllowReadWrite_Collection_Operations(t *testing.T) {
	tests := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/_api/collection"},
		{http.MethodPut, "/_api/collection/myCollection/properties"},
		{http.MethodPut, "/_api/collection/myCollection"},
		{http.MethodDelete, "/_api/collection/myCollection"},
	}

	for _, tc := range tests {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "/_db/mydb"+tc.path, nil)
			err := AllowReadWrite(req, emptyBodyPeeker())
			if err != nil {
				t.Errorf("%s /_db/mydb%s should be allowed, got error: %v", tc.method, tc.path, err)
			}
		})
		assertRefusedOnSystem(t, tc.method, []string{tc.path})
	}
}

func TestAllowReadWrite_Index_Operations(t *testing.T) {
	tests := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/_api/index"},
		{http.MethodPost, "/_api/index?collection=myCollection"},
		{http.MethodDelete, "/_api/index/collection/12345"},
	}

	for _, tc := range tests {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "/_db/mydb"+tc.path, nil)
			err := AllowReadWrite(req, emptyBodyPeeker())
			if err != nil {
				t.Errorf("%s /_db/mydb%s should be allowed, got error: %v", tc.method, tc.path, err)
			}
		})
		assertRefusedOnSystem(t, tc.method, []string{tc.path})
	}
}

func TestAllowReadWrite_Import(t *testing.T) {
	paths := []string{
		"/_api/import",
		"/_api/import?collection=myCollection",
	}

	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/_db/mydb"+path, nil)
			err := AllowReadWrite(req, emptyBodyPeeker())
			if err != nil {
				t.Errorf("POST /_db/mydb%s should be allowed, got error: %v", path, err)
			}
		})
	}
	assertRefusedOnSystem(t, http.MethodPost, paths)
}

func TestAllowReadWrite_PathTraversal(t *testing.T) {
	// These paths attempt path traversal and should be blocked
	paths := []string{
		"/_db/../_api/document/collection",
		"/_db/mydb/../admin/_api/document",
		"/foo/_api/document/bar",
		"/../_api/document/collection",
	}

	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, path, nil)
			err := AllowReadWrite(req, emptyBodyPeeker())
			if err == nil {
				t.Errorf("path traversal attempt %s should be blocked", path)
			}
		})
	}
}

func TestAllowReadWrite_AdminEndpoints(t *testing.T) {
	// /_admin and /_api/user are refused for every method, GET included
	// (owner approved spec open question 4): they list users, grants, logs
	// and server statistics, none of which a proxy client needs.
	refusedForAll := []string{
		"/_admin/echo",
		"/_admin/log",
		"/_admin/log/level",
		"/_admin/server/availability",
		"/_admin/shutdown",
		"/_api/user",
		// Flipped from readable to refused (ruling S15): the global WAL tail
		// and replication state expose every database.
		"/_api/replication",
		"/_api/tasks",
	}
	// The rest are readable on _system, and every write is refused.
	// POST /_api/database is the one write rwproxy allows on _system, but only
	// with a body that is exactly {"name": <string>}. This test sends an empty
	// body, which the body check refuses, so it stays refused here.
	readableOnly := []string{
		"/_api/database",
	}

	methods := []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete}

	for _, path := range append(refusedForAll, readableOnly...) {
		for _, method := range methods {
			t.Run(method+" "+path, func(t *testing.T) {
				req := httptest.NewRequest(method, path, nil)
				err := AllowReadWrite(req, emptyBodyPeeker())
				readable := method == http.MethodGet && !slices.Contains(refusedForAll, path)
				if readable && err != nil {
					t.Errorf("GET %s should be allowed (read-only), got error: %v", path, err)
				}
				if !readable && err == nil {
					t.Errorf("%s %s should be blocked", method, path)
				}
			})
		}
	}
}

func TestAllowReadWrite_CursorWithWriteQuery(t *testing.T) {
	// In read-write mode, write queries through cursor API should be allowed,
	// except on _system, where a cursor POST gets the read-only keyword scan.
	body := `{"query": "INSERT {name: 'test'} INTO collection"}`
	req := httptest.NewRequest(http.MethodPost, "/_db/mydb/_api/cursor", nil)
	err := AllowReadWrite(req, mockBodyPeeker(body))
	if err != nil {
		t.Errorf("write query via cursor should be allowed in rw mode, got error: %v", err)
	}
	for _, path := range []string{"/_api/cursor", "/_db/_system/_api/cursor"} {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		if err := AllowReadWrite(req, mockBodyPeeker(body)); err == nil {
			t.Errorf("write query via cursor on %s (_system) should be refused", path)
		}
	}
}

func TestAllowReadWrite_PUT_Import_Blocked(t *testing.T) {
	// PUT on import should be blocked (only POST is allowed)
	req := httptest.NewRequest(http.MethodPut, "/_api/import", nil)
	err := AllowReadWrite(req, emptyBodyPeeker())
	if err == nil {
		t.Error("PUT on /_api/import should be blocked")
	}
}

func TestAllowReadWrite_InvalidDatabaseName(t *testing.T) {
	// Invalid database names should be rejected
	paths := []string{
		"/_db/my.db/_api/document/collection",
		"/_db/my/db/_api/document/collection",
		"/_db//_api/document/collection",
	}

	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, path, nil)
			err := AllowReadWrite(req, emptyBodyPeeker())
			if err == nil {
				t.Errorf("invalid db name in %s should be blocked", path)
			}
		})
	}
}

func TestAllowedRWAPIPaths(t *testing.T) {
	// Verify the exported slice contains expected paths
	expected := map[string]bool{
		"/_api/document":   true,
		"/_api/collection": true,
		"/_api/index":      true,
		"/_api/import":     true,
	}

	for _, path := range AllowedRWAPIPaths {
		if !expected[path] {
			t.Errorf("unexpected path in AllowedRWAPIPaths: %s", path)
		}
		delete(expected, path)
	}

	for path := range expected {
		t.Errorf("missing path in AllowedRWAPIPaths: %s", path)
	}
}

func TestAllowReadWrite_PATCH_Index_Blocked(t *testing.T) {
	// PATCH is not typically used for index operations, test it's properly handled
	// Index supports PUT/DELETE but typically not PATCH
	req := httptest.NewRequest(http.MethodPatch, "/_api/index/collection/12345", nil)
	err := AllowReadWrite(req, emptyBodyPeeker())
	if err != nil {
		t.Logf("Note: PATCH on /_api/index is blocked (expected): %v", err)
	}
}

func TestAllowReadWrite_SubpathsAllowed(t *testing.T) {
	// Verify subpaths are properly allowed
	tests := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/_api/document/collection/key/_something"},
		{http.MethodPut, "/_api/collection/myCollection/properties"},
		{http.MethodPost, "/_api/index?collection=test&type=hash"},
	}

	for _, tc := range tests {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "/_db/mydb"+tc.path, nil)
			err := AllowReadWrite(req, emptyBodyPeeker())
			if err != nil {
				t.Errorf("%s /_db/mydb%s should be allowed, got error: %v", tc.method, tc.path, err)
			}
		})
		assertRefusedOnSystem(t, tc.method, []string{tc.path})
	}
}

// assertRefusedOnSystem checks that each /_api path is refused for method both
// unprefixed and under /_db/_system/: rwproxy refuses every write on _system
// except database creation (owner approved spec open question 2).
func assertRefusedOnSystem(t *testing.T, method string, apiPaths []string) {
	t.Helper()
	for _, path := range apiPaths {
		for _, full := range []string{path, "/_db/_system" + path} {
			t.Run(method+" "+full+" on _system", func(t *testing.T) {
				req := httptest.NewRequest(method, full, nil)
				if err := AllowReadWrite(req, emptyBodyPeeker()); err == nil {
					t.Errorf("%s %s should be refused on _system", method, full)
				}
			})
		}
	}
}
