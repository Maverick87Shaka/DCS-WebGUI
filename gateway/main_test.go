package main

import (
	"database/sql"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

func TestServeStaticServesRequestedAssetsWithoutFallback(t *testing.T) {
	webgui := fstest.MapFS{
		"index.html":       {Data: []byte("<!DOCTYPE html><html><body>WebGUI</body></html>")},
		"js/app.js":        {Data: []byte("window.webguiLoaded = true;")},
		"styles.css":       {Data: []byte("body { color: white; }")},
		"js/nested/app.js": {Data: []byte("window.nestedLoaded = true;")},
	}
	h := &handler{webguiFS: webgui}

	for _, tt := range []struct {
		requestPath string
		wantBody    string
		wantType    string
	}{
		{requestPath: "/js/app.js", wantBody: "window.webguiLoaded = true;", wantType: "application/javascript; charset=utf-8"},
		{requestPath: "/webgui/js/app.js", wantBody: "window.webguiLoaded = true;", wantType: "application/javascript; charset=utf-8"},
		{requestPath: "/styles.css", wantBody: "body { color: white; }", wantType: "text/css; charset=utf-8"},
		{requestPath: "/js/nested/app.js", wantBody: "window.nestedLoaded = true;", wantType: "application/javascript; charset=utf-8"},
	} {
		req := httptest.NewRequest(http.MethodGet, tt.requestPath, nil)
		res := httptest.NewRecorder()
		h.serveStatic(res, req)
		if res.Code != http.StatusOK || res.Body.String() != tt.wantBody || res.Header().Get("Content-Type") != tt.wantType {
			t.Errorf("%s: status=%d body=%q type=%q", tt.requestPath, res.Code, res.Body.String(), res.Header().Get("Content-Type"))
		}
	}
}

func TestNormalizeWebGUIUsesRelayURLAndValidDiscoveryQuery(t *testing.T) {
	original := []byte(`Gd=window.location.protocol+"//"+window.location.host+window.location.pathname+window.location.search; url:Gd+"&ACTION=GetJSONData"; r.store.commit("server/setDynamicUrl",{address:Gd,port:null})`)
	normalized := string(normalizeWebGUI(original))
	for _, want := range []string{
		`Gd=window.location.protocol+"//"+window.location.host+"/encryptedRequest"`,
		`url:Gd+"?ACTION=GetJSONData"`,
		`address:window.location.protocol+"//"+window.location.host+"/encryptedRequest"`,
	} {
		if !strings.Contains(normalized, want) {
			t.Errorf("normalized bundle does not contain %q", want)
		}
	}
	if strings.Contains(normalized, `url:Gd+"&ACTION=GetJSONData"`) {
		t.Error("discovery URL was not normalized")
	}
}

func TestNormalizeWebGUIIncludesGatewayCredentials(t *testing.T) {
	original := []byte(`e.url.includes("127.0.0.1")||e.url.includes("localhost")?(e.mode="cors",e.credentials="omit"):(e.mode="same-origin",e.credentials="include")`)
	normalized := string(normalizeWebGUI(original))
	if strings.Contains(normalized, `credentials="omit"`) || strings.Contains(normalized, `e.url.includes("127.0.0.1")`) {
		t.Errorf("loopback credential branch was not normalized: %s", normalized)
	}
	if !strings.Contains(normalized, `e.mode="same-origin",e.credentials="include"`) {
		t.Errorf("same-origin credentials were not preserved: %s", normalized)
	}
}

func TestGetJSONDataAcceptsAmpersandPath(t *testing.T) {
	oldDB := db
	t.Cleanup(func() { db = oldDB })
	var err error
	db, err = sqlOpenForTest(t)
	if err != nil {
		t.Fatal(err)
	}
	if err := addInstance("Test server", "127.0.0.1", 8088); err != nil {
		t.Fatal(err)
	}
	db.Exec("INSERT INTO users (id, username, password_hash, role, disabled, created_at) VALUES (1, 'test', 'unused', 'admin', 0, 'now')")
	token := createSession(1)
	h := &handler{}
	req := httptest.NewRequest(http.MethodGet, "/encryptedRequest&ACTION=GetJSONData", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	res := httptest.NewRecorder()
	h.get(res, req)
	if res.Code != http.StatusOK || res.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("status=%d type=%q body=%s", res.Code, res.Header().Get("Content-Type"), res.Body.String())
	}
}

func TestServeStaticServesEncryptedRequestI18nFiles(t *testing.T) {
	webgui := fstest.MapFS{
		"i18n/en/translation.json": {Data: []byte(`{"server":{"name":"Server"}}`)},
	}
	h := &handler{webguiFS: webgui}
	req := httptest.NewRequest(http.MethodGet, "/encryptedRequest/i18n/en/translation.json", nil)
	res := httptest.NewRecorder()
	h.get(res, req)
	if res.Code != http.StatusOK || res.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("status=%d type=%q body=%s", res.Code, res.Header().Get("Content-Type"), res.Body.String())
	}
	if !strings.Contains(res.Body.String(), `"server"`) {
		t.Errorf("unexpected i18n response: %s", res.Body.String())
	}
}

func TestGetJSONDataAcceptsBundledWebGUIURL(t *testing.T) {
	oldDB := db
	t.Cleanup(func() { db = oldDB })
	var err error
	db, err = sqlOpenForTest(t)
	if err != nil {
		t.Fatal(err)
	}
	if err := addInstance("Test server", "127.0.0.1", 8088); err != nil {
		t.Fatal(err)
	}
	db.Exec("INSERT INTO users (id, username, password_hash, role, disabled, created_at) VALUES (1, 'test', 'unused', 'admin', 0, 'now')")
	token := createSession(1)
	h := &handler{}
	req := httptest.NewRequest(http.MethodGet, "/encryptedRequest?ACTION=GetJSONData", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	res := httptest.NewRecorder()
	h.get(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body: %s", res.Code, http.StatusOK, res.Body.String())
	}
	var payload struct {
		Address string `json:"address"`
		WebPort *int   `json:"webPort"`
		WebKey  string `json:"webKey"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &payload); err != nil {
		t.Fatalf("response is not JSON: %v; body: %s", err, res.Body.String())
	}
	if payload.Address != "gateway" || payload.WebPort != nil || payload.WebKey == "" {
		t.Errorf("unexpected discovery payload: %+v", payload)
	}
}

func TestResolveInstanceDecodesCookieName(t *testing.T) {
	oldDB := db
	t.Cleanup(func() { db = oldDB })

	var err error
	db, err = sqlOpenForTest(t)
	if err != nil {
		t.Fatal(err)
	}
	if err := addInstance("Test server", "127.0.0.1", 8088); err != nil {
		t.Fatal(err)
	}
	if err := addInstance("Other server", "127.0.0.1", 8089); err != nil {
		t.Fatal(err)
	}

	h := &handler{}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: instanceCookie, Value: "Test%20server"})
	instance := h.resolveInstance(req)
	if instance == nil || instance.Name != "Test server" {
		t.Fatalf("resolved instance = %+v, want Test server", instance)
	}
}

func TestSetupRedirectsForEmptyInstanceDatabase(t *testing.T) {
	oldDB := db
	t.Cleanup(func() { db = oldDB })
	var err error
	db, err = sqlOpenForTest(t)
	if err != nil {
		t.Fatal(err)
	}
	db.Exec("INSERT INTO users (id, username, password_hash, role, disabled, created_at) VALUES (1, 'admin', ?, 'admin', 0, 'now')", hashPassword("admin"))
	h := &handler{}

	if got := h.setupRedirect(&User{ID: 1, Username: "admin", Role: "admin"}); got != "/admin/users" {
		t.Errorf("default admin destination = %q, want /admin/users", got)
	}
	db.Exec("UPDATE users SET password_hash=? WHERE id=1", hashPassword("changed"))
	if got := h.setupRedirect(&User{ID: 1, Username: "admin", Role: "admin"}); got != "/admin/instances" {
		t.Errorf("changed admin destination = %q, want /admin/instances", got)
	}
	if err := addInstance("Test server", "127.0.0.1", 8088); err != nil {
		t.Fatal(err)
	}
	if got := h.postLoginDestination(&User{ID: 1, Username: "admin", Role: "admin"}); got != "/encryptedRequest" {
		t.Errorf("destination with one instance = %q, want /encryptedRequest", got)
	}
}

func TestPasswordChangeRedirectsToInstanceSetup(t *testing.T) {
	oldDB := db
	t.Cleanup(func() { db = oldDB })
	var err error
	db, err = sqlOpenForTest(t)
	if err != nil {
		t.Fatal(err)
	}
	db.Exec("INSERT INTO users (id, username, password_hash, role, disabled, created_at) VALUES (1, 'admin', ?, 'admin', 0, 'now')", hashPassword("admin"))
	token := createSession(1)
	h := &handler{}
	req := httptest.NewRequest(http.MethodPost, "/admin/password", strings.NewReader("current=admin&new=changed"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	res := httptest.NewRecorder()
	h.handleAdminChangePassword(res, req)

	if res.Code != http.StatusSeeOther || res.Header().Get("Location") != "/admin/instances" {
		t.Fatalf("status=%d location=%q, want redirect to /admin/instances", res.Code, res.Header().Get("Location"))
	}
}

func TestEmptyWebGUIDirectoryReturnsCopyInstructions(t *testing.T) {
	h := &handler{}
	res := httptest.NewRecorder()
	h.serveStatic(res, httptest.NewRequest(http.MethodGet, "/webgui/index.html", nil))

	if res.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusNotFound)
	}
	if !strings.Contains(res.Body.String(), "put the WebGUI files in ./webgui") {
		t.Errorf("response does not explain how to populate webgui/: %s", res.Body.String())
	}
}

func TestMissingAssetsDoNotReturnHTML(t *testing.T) {
	webgui := fstest.MapFS{"index.html": {Data: []byte("<!DOCTYPE html><html></html>")}}
	h := &handler{webguiFS: fs.FS(webgui)}
	for _, requestPath := range []string{"/js/app.js", "/webgui/js/app.js", "/en/settings.js"} {
		res := httptest.NewRecorder()
		h.serveStatic(res, httptest.NewRequest(http.MethodGet, requestPath, nil))
		if res.Code != http.StatusNotFound || res.Header().Get("Content-Type") == "text/html; charset=utf-8" {
			t.Errorf("%s: status=%d type=%q", requestPath, res.Code, res.Header().Get("Content-Type"))
		}
	}
}

func TestSharedNavigationAndStartWebGUI(t *testing.T) {
	bar := navigationBar(&User{Username: "admin", Role: "admin"}, "home")
	for _, want := range []string{"<nav class='navbar'", "href='/'", "href='/admin/instances'", "href='/admin/users'", "Logout (admin)"} {
		if !strings.Contains(bar, want) {
			t.Errorf("navigation bar does not contain %q: %s", want, bar)
		}
	}
	operatorBar := navigationBar(&User{Username: "operator", Role: "operator"}, "home")
	if strings.Contains(operatorBar, "/admin/") {
		t.Errorf("operator navigation exposes admin links: %s", operatorBar)
	}
}

func TestAdminPagesCloseTopbarAndWrapTables(t *testing.T) {
	users := adminUsersPageForTest(t)
	if !strings.Contains(users, "</div></div>") {
		t.Errorf("user page topbar is not closed: %s", users)
	}
	if !strings.Contains(users, "class='table-wrap'") {
		t.Errorf("user page table is not wrapped: %s", users)
	}
	instances := adminInstancesPageForTest(t)
	if !strings.Contains(instances, "</div></div>") {
		t.Errorf("instance page topbar is not closed: %s", instances)
	}
	if !strings.Contains(instances, "class='table-wrap'") {
		t.Errorf("instance page table is not wrapped: %s", instances)
	}
}

func adminUsersPageForTest(t *testing.T) string {
	t.Helper()
	oldDB := db
	t.Cleanup(func() { db = oldDB })
	var err error
	db, err = sqlOpenForTest(t)
	if err != nil {
		t.Fatal(err)
	}
	db.Exec("INSERT INTO users (id, username, password_hash, role, disabled, created_at) VALUES (1, 'admin', ?, 'admin', 0, 'now')", hashPassword("admin"))
	token := createSession(1)
	req := httptest.NewRequest(http.MethodGet, "/admin/users", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	res := httptest.NewRecorder()
	(&handler{}).handleAdminUsers(res, req)
	return res.Body.String()
}

func adminInstancesPageForTest(t *testing.T) string {
	t.Helper()
	oldDB := db
	t.Cleanup(func() { db = oldDB })
	var err error
	db, err = sqlOpenForTest(t)
	if err != nil {
		t.Fatal(err)
	}
	db.Exec("INSERT INTO users (id, username, password_hash, role, disabled, created_at) VALUES (1, 'admin', ?, 'admin', 0, 'now')", hashPassword("admin"))
	token := createSession(1)
	req := httptest.NewRequest(http.MethodGet, "/admin/instances", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	res := httptest.NewRecorder()
	(&handler{}).handleAdminInstances(res, req)
	return res.Body.String()
}

func TestPageLayoutUsesColumnAndSingleLogout(t *testing.T) {
	wrapped := pageWrap("content")
	if !strings.Contains(wrapped, "flex-direction:column") || !strings.Contains(wrapped, "class='page-content'") {
		t.Errorf("page wrapper does not use a column layout: %s", wrapped)
	}
	bar := navigationBar(&User{Username: "admin", Role: "admin"}, "users")
	if strings.Count(bar, "action='/logout'") != 1 {
		t.Errorf("navigation bar should contain one logout form: %s", bar)
	}
}

func TestGatewayLogLevelsAndConfig(t *testing.T) {
	oldLevel := currentLogLevel
	t.Cleanup(func() { currentLogLevel = oldLevel })
	configPath := filepath.Join(t.TempDir(), "gateway.json")

	loadGatewayConfig(configPath)
	if currentLogLevel != logInfo {
		t.Fatalf("missing config level = %d, want info", currentLogLevel)
	}
	if err := os.WriteFile(configPath, []byte(`{"logLevel":"debug"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	loadGatewayConfig(configPath)
	if currentLogLevel != logDebug {
		t.Fatalf("debug config level = %d, want debug", currentLogLevel)
	}
	if err := os.WriteFile(configPath, []byte(`{"logLevel":"off"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	loadGatewayConfig(configPath)
	if currentLogLevel != logOff {
		t.Fatalf("off config level = %d, want off", currentLogLevel)
	}
	if err := os.WriteFile(configPath, []byte(`not json`), 0o600); err != nil {
		t.Fatal(err)
	}
	loadGatewayConfig(configPath)
	if currentLogLevel != logInfo {
		t.Fatalf("invalid config level = %d, want info", currentLogLevel)
	}
}

func TestMain(m *testing.M) {
	os.Exit(m.Run())
}

func sqlOpenForTest(t *testing.T) (*sql.DB, error) {
	t.Helper()
	database, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "gateway.db"))
	if err != nil {
		return nil, err
	}
	database.SetMaxOpenConns(1)
	if _, err := database.Exec(`
		CREATE TABLE users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT UNIQUE NOT NULL,
			password_hash TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT 'operator',
			disabled INTEGER NOT NULL DEFAULT 0,
			created_at TEXT NOT NULL
		);
		CREATE TABLE sessions (
			token_hash TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL,
			expires_at REAL NOT NULL
		);
		CREATE TABLE instances (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT UNIQUE NOT NULL,
			host TEXT NOT NULL DEFAULT '127.0.0.1',
			port INTEGER NOT NULL,
			created_at TEXT NOT NULL
		);`); err != nil {
		database.Close()
		return nil, err
	}
	return database, nil
}
