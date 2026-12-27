// DCS WebGUI Gateway - single-binary version (Go, no runtime dependencies).
//
// browser (LAN/WAN) --HTTP(S)--> nginx --127.0.0.1:8770--> gateway.exe
//
//	                |
//	                v
//	DCS_server.exe (127.0.0.1:8088)
//
// Features:
//   - login / sessions / user management (SQLite via glebarez/go-sqlite,
//     pure-Go driver: the binary is fully self-contained)
//   - DCS instance management (multiple servers on one machine)
//   - serves the static WebGUI files (from ./webgui next to the exe)
//   - authenticated relay of /encryptedRequest + /screenshots/ to the DCS
//     server; payloads stay AES-encrypted end-to-end, never decrypted here
//
// Build:  go build -ldflags "-s -w" -o gateway.exe .
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "github.com/glebarez/go-sqlite"
	"golang.org/x/crypto/pbkdf2"
)

const (
	sessionCookie  = "dcsgw_session"
	instanceCookie = "dcs_inst"
	sessionTTL     = 12 * time.Hour
	loginMaxTry    = 10
	loginWindow    = 5 * time.Minute
	pbkdf2Rounds   = 200000
)

var (
	safeNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _.\-]{0,63}$`)
	hostRe     = regexp.MustCompile(`^[A-Za-z0-9.\-]+$`)
	userRe     = regexp.MustCompile(`^[A-Za-z0-9_.\-]{3,32}$`)
)

// Log levels are ordered from most to least verbose. Info is the default because
// it keeps startup messages visible without logging every WebGUI request.
const (
	logOff = iota
	logError
	logWarn
	logInfo
	logDebug
)

var currentLogLevel = logInfo

type gatewayConfig struct {
	LogLevel string `json:"logLevel"`
}

func loadGatewayConfig(path string) {
	currentLogLevel = logInfo
	contents, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		log.Printf("[gateway] cannot read config %q: %v; using logLevel=info", path, err)
		return
	}
	var config gatewayConfig
	if err := json.Unmarshal(contents, &config); err != nil {
		log.Printf("[gateway] invalid config %q: %v; using logLevel=info", path, err)
		return
	}
	switch strings.ToLower(config.LogLevel) {
	case "":
		currentLogLevel = logInfo
	case "off":
		currentLogLevel = logOff
	case "error":
		currentLogLevel = logError
	case "warn":
		currentLogLevel = logWarn
	case "info":
		currentLogLevel = logInfo
	case "debug":
		currentLogLevel = logDebug
	default:
		log.Printf("[gateway] unknown logLevel %q in %q; using info", config.LogLevel, path)
	}
}

func gatewayLog(level int, format string, args ...any) {
	if currentLogLevel >= level {
		log.Printf(format, args...)
	}
}

// ---------------------------------------------------------------------------
// database
// ---------------------------------------------------------------------------

var (
	db   *sql.DB
	dbMu sync.Mutex
)

func dbInit(path string) {
	var err error
	db, err = sql.Open("sqlite", path)
	if err != nil {
		log.Fatalf("cannot open database: %v", err)
	}
	db.SetMaxOpenConns(1) // sqlite: serialize access
	schema := `
	CREATE TABLE IF NOT EXISTS users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		username TEXT UNIQUE NOT NULL,
		password_hash TEXT NOT NULL,
		role TEXT NOT NULL DEFAULT 'operator',
		disabled INTEGER NOT NULL DEFAULT 0,
		created_at TEXT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS sessions (
		token_hash TEXT PRIMARY KEY,
		user_id INTEGER NOT NULL,
		expires_at REAL NOT NULL
	);
	CREATE TABLE IF NOT EXISTS instances (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT UNIQUE NOT NULL,
		host TEXT NOT NULL DEFAULT '127.0.0.1',
		port INTEGER NOT NULL,
		created_at TEXT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS login_attempts (
		ip TEXT NOT NULL,
		ts REAL NOT NULL
	);`
	if _, err := db.Exec(schema); err != nil {
		log.Fatalf("cannot init database: %v", err)
	}
}

// ---------------------------------------------------------------------------
// users / sessions
// ---------------------------------------------------------------------------

type User struct {
	ID       int
	Username string
	Role     string
}

func hashPassword(password string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	digest := pbkdf2.Key([]byte(password), salt, pbkdf2Rounds, sha256.Size, sha256.New)
	return "pbkdf2$" + hex.EncodeToString(salt) + "$" + hex.EncodeToString(digest)
}

func verifyPassword(password, stored string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 3 {
		return false
	}
	salt, err := hex.DecodeString(parts[1])
	if err != nil {
		return false
	}
	want, err := hex.DecodeString(parts[2])
	if err != nil {
		return false
	}
	digest := pbkdf2.Key([]byte(password), salt, pbkdf2Rounds, sha256.Size, sha256.New)
	return hmac.Equal(digest, want)
}

func userByCredentials(username, password string) *User {
	dbMu.Lock()
	defer dbMu.Unlock()
	var u User
	var disabled int
	var stored string
	err := db.QueryRow(`
		SELECT id, username, role, disabled, password_hash
		FROM users WHERE username = ? COLLATE NOCASE`, username).
		Scan(&u.ID, &u.Username, &u.Role, &disabled, &stored)
	if err != nil || disabled != 0 || !verifyPassword(password, stored) {
		return nil
	}
	return &u
}

func createSession(userID int) string {
	token := make([]byte, 32)
	rand.Read(token)
	tokenStr := base64URL(token)
	h := sha256.Sum256([]byte(tokenStr))
	dbMu.Lock()
	defer dbMu.Unlock()
	db.Exec("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?,?,?)",
		hex.EncodeToString(h[:]), userID, float64(time.Now().Add(sessionTTL).Unix()))
	return tokenStr
}

func getSessionUser(token string) *User {
	if token == "" {
		return nil
	}
	h := sha256.Sum256([]byte(token))
	dbMu.Lock()
	defer dbMu.Unlock()
	var u User
	var expiresAt float64
	var disabled int
	err := db.QueryRow(`
		SELECT u.id, u.username, u.role, u.disabled, s.expires_at
		FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = ?`, hex.EncodeToString(h[:])).
		Scan(&u.ID, &u.Username, &u.Role, &disabled, &expiresAt)
	if err != nil || disabled != 0 || expiresAt < float64(time.Now().Unix()) {
		return nil
	}
	return &u
}

func deleteSession(token string) {
	h := sha256.Sum256([]byte(token))
	dbMu.Lock()
	defer dbMu.Unlock()
	db.Exec("DELETE FROM sessions WHERE token_hash = ?", hex.EncodeToString(h[:]))
}

func loginThrottled(ip string) bool {
	now := float64(time.Now().Unix())
	dbMu.Lock()
	defer dbMu.Unlock()
	db.Exec("DELETE FROM login_attempts WHERE ts < ?", now-float64(int(loginWindow.Seconds())))
	var count int
	db.QueryRow("SELECT COUNT(*) FROM login_attempts WHERE ip = ?", ip).Scan(&count)
	db.Exec("INSERT INTO login_attempts (ip, ts) VALUES (?,?)", ip, now)
	return count >= loginMaxTry
}

func ensureAdminUser() {
	dbMu.Lock()
	defer dbMu.Unlock()
	var n int
	db.QueryRow("SELECT COUNT(*) FROM users").Scan(&n)
	if n > 0 {
		return
	}
	db.Exec("INSERT INTO users (username, password_hash, role, created_at) VALUES (?,?,?,?)",
		"admin", hashPassword("admin"), "admin", time.Now().Format("2006-01-02 15:04:05"))
	log.Println("[gateway] no users found -> created default account: admin / admin")
	log.Println("[gateway] CHANGE THE PASSWORD IMMEDIATELY from /admin/users !")
}

// ---------------------------------------------------------------------------
// instances
// ---------------------------------------------------------------------------

type Instance struct {
	ID   int
	Name string
	Host string
	Port int
}

func listInstances() []Instance {
	dbMu.Lock()
	defer dbMu.Unlock()
	rows, err := db.Query("SELECT id, name, host, port FROM instances ORDER BY name COLLATE NOCASE")
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []Instance
	for rows.Next() {
		var i Instance
		rows.Scan(&i.ID, &i.Name, &i.Host, &i.Port)
		out = append(out, i)
	}
	return out
}

func addInstance(name, host string, port int) error {
	if !safeNameRe.MatchString(name) {
		return errors.New("invalid instance name")
	}
	if !hostRe.MatchString(host) {
		return errors.New("invalid host")
	}
	if port < 1 || port > 65535 {
		return errors.New("invalid port")
	}
	dbMu.Lock()
	defer dbMu.Unlock()
	_, err := db.Exec("INSERT INTO instances (name, host, port, created_at) VALUES (?,?,?,?)",
		name, host, port, time.Now().Format("2006-01-02 15:04:05"))
	return err
}

func deleteInstance(id int) {
	dbMu.Lock()
	defer dbMu.Unlock()
	db.Exec("DELETE FROM instances WHERE id = ?", id)
}

func probeInstance(host string, port int) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 1500*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// ---------------------------------------------------------------------------
// relay to DCS_server.exe
// ---------------------------------------------------------------------------

func relayToDCS(inst Instance, method, path, contentType string, body []byte) (int, string, []byte) {
	target := fmt.Sprintf("http://%s:%d%s", inst.Host, inst.Port, path)
	gatewayLog(logDebug, "[gateway] relay %s to instance %q at %s (path %s)", method, inst.Name, net.JoinHostPort(inst.Host, strconv.Itoa(inst.Port)), path)
	req, err := http.NewRequest(method, target, bytes.NewReader(body))
	if err != nil {
		gatewayLog(logError, "[gateway] relay request creation failed for instance %q: %v", inst.Name, err)
		return 502, "application/json", []byte(`{"error":"relay_error"}`)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Close = true
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		gatewayLog(logError, "[gateway] relay failed for instance %q at %s: %v", inst.Name, net.JoinHostPort(inst.Host, strconv.Itoa(inst.Port)), err)
		return 502, "application/json",
			[]byte(fmt.Sprintf(`{"error":"relay_error","detail":%q}`, err.Error()))
	}
	gatewayLog(logDebug, "[gateway] relay response for instance %q: HTTP %d", inst.Name, resp.StatusCode)
	defer resp.Body.Close()
	payload, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}
	return resp.StatusCode, ct, payload
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

func base64URL(b []byte) string {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	var sb strings.Builder
	for i := 0; i < len(b); i += 3 {
		switch {
		case i+2 < len(b):
			n := int(b[i])<<16 | int(b[i+1])<<8 | int(b[i+2])
			sb.WriteByte(alpha[n>>18&63])
			sb.WriteByte(alpha[n>>12&63])
			sb.WriteByte(alpha[n>>6&63])
			sb.WriteByte(alpha[n&63])
		case i+1 < len(b):
			n := int(b[i])<<16 | int(b[i+1])<<8
			sb.WriteByte(alpha[n>>18&63])
			sb.WriteByte(alpha[n>>12&63])
			sb.WriteByte(alpha[n>>6&63])
		default:
			n := int(b[i]) << 16
			sb.WriteByte(alpha[n>>18&63])
			sb.WriteByte(alpha[n>>12&63])
		}
	}
	return sb.String()
}

func clientIP(r *http.Request) string {
	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
		return strings.TrimSpace(strings.Split(fwd, ",")[0])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func currentUser(r *http.Request) *User {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	return getSessionUser(c.Value)
}

func redirect(w http.ResponseWriter, location string, headers ...string) {
	w.Header().Set("Location", location)
	for i := 0; i+1 < len(headers); i += 2 {
		w.Header().Add(headers[i], headers[i+1])
	}
	w.WriteHeader(http.StatusSeeOther)
}

func sendJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	io.WriteString(w, body)
}

func sendError(w http.ResponseWriter, message string) {
	w.WriteHeader(400)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	io.WriteString(w, pageWrap("<div class='card'><div class='error'>"+message+"</div>"+
		"<p><a href='/'>Back</a></p></div>"))
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func querySuffix(u *url.URL) string {
	if u.RawQuery == "" {
		return ""
	}
	return "?" + u.RawQuery
}

// ---------------------------------------------------------------------------
// page rendering
// ---------------------------------------------------------------------------

const pageStyle = `
:root{color-scheme:dark}
*{box-sizing:border-box}
body{font-family:'Segoe UI',system-ui,sans-serif;background:#15181c;color:#dfe3e8;
     margin:0;min-height:100vh;display:flex;flex-direction:column;align-items:stretch;justify-content:flex-start;padding:20px}
.page-content{width:100%;max-width:920px;margin:0 auto;display:flex;flex-direction:column;align-items:stretch;justify-content:flex-start;flex:1}
.card{background:#1e2329;border:1px solid #2c333b;border-radius:10px;padding:32px;
      width:100%;max-width:920px;min-width:0;box-shadow:0 10px 40px rgba(0,0,0,.5)}
.login-card{max-width:560px;margin:0 auto}
h1{font-size:1.2em;margin:0 0 4px;letter-spacing:1px;text-transform:uppercase;color:#c3c3c3}
h2{font-size:1em;color:#8b95a1;font-weight:normal;margin:0 0 24px}
label{display:block;font-size:.8em;color:#8b95a1;margin:14px 0 4px;text-transform:uppercase;letter-spacing:.5px}
input,select{width:100%;min-width:0;padding:10px 12px;background:#14171b;border:1px solid #333b44;
      border-radius:6px;color:#e8ecf1;font-size:.95em}
input:focus,select:focus{outline:none;border-color:#4a90d9}
button{margin-top:20px;width:100%;padding:11px;background:#2e6da4;border:none;border-radius:6px;
      color:#fff;font-size:1em;cursor:pointer}
button:hover{background:#3a80b8}
button.danger{background:#8a2f2f}
button.danger:hover{background:#a53a3a}
button.small{width:auto;padding:6px 14px;font-size:.85em;margin:0}
.error{background:#3a1f24;border:1px solid #6e2b35;color:#e89aa4;padding:10px 14px;
      border-radius:6px;margin-bottom:18px;font-size:.9em}
.ok{background:#1f3324;border:1px solid #2b6e3d;color:#9ae8aa;padding:10px 14px;
      border-radius:6px;margin-bottom:18px;font-size:.9em}
.table-wrap{width:100%;overflow-x:auto}
table{width:100%;border-collapse:collapse;margin-top:10px}
th{font-size:.75em;text-transform:uppercase;color:#8b95a1;text-align:left;
   padding:8px 6px;border-bottom:1px solid #2c333b}
td{padding:8px 6px;border-bottom:1px solid #232930;font-size:.9em}
.row{display:flex;gap:10px;flex-wrap:wrap}.row>*{flex:1;min-width:180px}
.topbar{display:flex;justify-content:space-between;align-items:center;margin-bottom:20px;flex-wrap:wrap}
.navbar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:24px;padding-bottom:16px;border-bottom:1px solid #2c333b;width:100%;max-width:920px}
.navbar a,.navbar button.navlink{display:inline-block;padding:7px 12px;border-radius:6px;color:#9fb4c8;background:#252d36;text-decoration:none;font-size:.85em}
.navbar a:hover,.navbar button.navlink:hover{background:#35424f;color:#e8ecf1}
.navbar .spacer{flex:1}
.navbar form{margin:0}
.navbar button.navlink{width:auto;margin:0;padding:7px 12px;font-size:.85em}
.badge{font-size:.7em;padding:3px 8px;border-radius:10px;background:#2c333b;color:#8b95a1}
a{color:#6aa9e0}
`

func pageWrap(body string) string {
	return "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>" +
		"<meta name='viewport' content='width=device-width,initial-scale=1'>" +
		"<title>DCS WebGUI Gateway</title><style>" + pageStyle +
		"</style></head><body><main class='page-content'>" + body + "</main></body></html>"
}

func renderPage(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	io.WriteString(w, pageWrap(body))
}

func navigationBar(user *User, active string) string {
	link := func(path, label, key string) string {
		class := ""
		if active == key {
			class = " style='background:#3a6fa5;color:#fff'"
		}
		return "<a href='" + path + "'" + class + ">" + label + "</a>"
	}
	var bar strings.Builder
	bar.WriteString("<nav class='navbar' aria-label='Main navigation'>")
	bar.WriteString(link("/", "Home", "home"))
	if user != nil && user.Role == "admin" {
		bar.WriteString(link("/admin/instances", "DCS instances", "instances"))
		bar.WriteString(link("/admin/users", "Users", "users"))
	}
	bar.WriteString("<span class='spacer'></span>")
	if user != nil {
		bar.WriteString("<form method='POST' action='/logout'><button class='navlink danger' type='submit'>Logout (" + user.Username + ")</button></form>")
	}
	bar.WriteString("</nav>")
	return bar.String()
}

func logoutForm(username string) string {
	return "<div style='margin-top:24px'><form method='POST' action='/logout'>" +
		"<button class='danger' type='submit'>Logout (" + username + ")</button></form></div>"
}

// ---------------------------------------------------------------------------
// HTTP handler
// ---------------------------------------------------------------------------

type handler struct {
	webguiFS fs.FS // nil when no webgui files are available
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	gatewayLog(logDebug, "[gateway] request %s %s", r.Method, r.URL.RequestURI())
	switch r.Method {
	case http.MethodGet:
		h.get(w, r)
	case http.MethodPost:
		h.post(w, r)
	default:
		http.Error(w, "method not allowed", 405)
	}
}

func (h *handler) get(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/encryptedRequest&ACTION=GetJSONData" || r.URL.Path == "/webgui/index.html&ACTION=GetJSONData" {
		h.handleGetJSONData(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/encryptedRequest/i18n/") {
		r.URL.Path = strings.TrimPrefix(r.URL.Path, "/encryptedRequest")
		h.serveStatic(w, r)
		return
	}
	if r.URL.Query().Get("ACTION") == "GetJSONData" &&
		(r.URL.Path == "/encryptedRequest" || r.URL.Path == "/webgui/index.html") {
		h.handleGetJSONData(w, r)
		return
	}
	switch r.URL.Path {
	case "/", "":
		h.handleIndex(w, r)
	case "/login":
		h.handleLoginPage(w, r)
	case "/logout":
		h.handleLogout(w, r)
	case "/admin/users":
		h.handleAdminUsers(w, r)
	case "/admin/instances":
		h.handleAdminInstances(w, r)
	case "/api/instances":
		h.handleAPIInstances(w, r)
	case "/encryptedRequest":
		h.serveWebGUI(w, r)
	case "/screenshots/":
		h.handleRelay(w, r, http.MethodGet)
	default:
		h.serveStatic(w, r)
	}
}

func (h *handler) post(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/login":
		h.handleLogin(w, r)
	case "/admin/users":
		h.handleAdminCreateUser(w, r)
	case "/admin/password":
		h.handleAdminChangePassword(w, r)
	case "/admin/users/disable":
		h.handleAdminToggleUser(w, r, true)
	case "/admin/users/enable":
		h.handleAdminToggleUser(w, r, false)
	case "/admin/users/delete":
		h.handleAdminDeleteUser(w, r)
	case "/admin/instances":
		h.handleAdminAddInstance(w, r)
	case "/admin/instances/delete":
		h.handleAdminDeleteInstance(w, r)
	case "/encryptedRequest":
		h.handleRelay(w, r, http.MethodPost)
	default:
		sendJSON(w, 404, `{"error":"not_found"}`)
	}
}

// -- auth --------------------------------------------------------------------

func (h *handler) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if currentUser(r) != nil {
		h.redirectAfterLogin(w, r)
		return
	}
	renderPage(w, loginBody(""))
}

func loginBody(message string) string {
	return "<div class='card login-card'><h1>DCS WebGUI Gateway</h1>" +
		"<h2>Sign in to continue</h2>" + message +
		"<form method='POST' action='/login'>" +
		"<label>Username</label><input name='username' autofocus required autocomplete='username'>" +
		"<label>Password</label><input name='password' type='password' required autocomplete='current-password'>" +
		"<button type='submit'>Login</button></form></div>"
}

func (h *handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	if loginThrottled(clientIP(r)) {
		w.WriteHeader(429)
		renderPage(w, loginBody("<div class='error'>Too many login attempts, wait a few minutes.</div>"))
		return
	}
	u := userByCredentials(r.FormValue("username"), r.FormValue("password"))
	if u == nil {
		w.WriteHeader(401)
		renderPage(w, loginBody("<div class='error'>Invalid username or password.</div>"))
		return
	}
	token := createSession(u.ID)
	redirect(w, h.postLoginDestination(u),
		"Set-Cookie", fmt.Sprintf("%s=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d",
			sessionCookie, token, int(sessionTTL.Seconds())))
}

// setupRedirect returns the first configuration page for an administrator when
// no DCS instances exist. Other roles remain on the home page, which explains
// that an administrator must configure an instance.
func (h *handler) setupRedirect(u *User) string {
	if u == nil {
		return "/login"
	}
	if len(listInstances()) > 0 {
		return ""
	}
	if u.Role != "admin" {
		return "/"
	}
	dbMu.Lock()
	var stored string
	err := db.QueryRow("SELECT password_hash FROM users WHERE id=?", u.ID).Scan(&stored)
	dbMu.Unlock()
	if err == nil && verifyPassword("admin", stored) {
		return "/admin/users"
	}
	return "/admin/instances"
}

func (h *handler) postLoginDestination(u *User) string {
	if destination := h.setupRedirect(u); destination != "" {
		return destination
	}
	if len(listInstances()) > 1 {
		return "/"
	}
	return "/encryptedRequest"
}

func (h *handler) redirectAfterLogin(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if u == nil {
		redirect(w, "/login")
		return
	}
	redirect(w, h.postLoginDestination(u))
}

func (h *handler) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		deleteSession(c.Value)
	}
	redirect(w, "/login", "Set-Cookie", sessionCookie+"=; Path=/; HttpOnly; Max-Age=0")
}

// -- index / instance picker -----------------------------------------------------

func (h *handler) handleIndex(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if u == nil {
		redirect(w, "/login")
		return
	}
	instances := listInstances()
	if len(instances) == 0 {
		redirect(w, h.setupRedirect(u))
		return
	}
	var btns strings.Builder
	for _, inst := range instances {
		btns.WriteString(fmt.Sprintf(
			"<div style='margin-top:12px'><button onclick=\"connect('%s')\">%s "+
				"<span class='badge'>%s:%d</span></button></div>",
			inst.Name, inst.Name, inst.Host, inst.Port))
	}
	body := btns.String()
	if len(instances) == 0 {
		body = "<div class='error'>No DCS instances configured yet.</div>" +
			"<div style='margin-top:12px'><a href='/admin/instances'>Configure instances &rarr;</a></div>"
	}
	var startLink string
	if len(instances) == 1 {
		startLink = "<div style='margin-top:20px'><a href='/encryptedRequest'>Start WebGUI &rarr;</a></div>"
	}
	body = navigationBar(u, "home") + "<div class='card'><h1>DCS WebGUI Gateway</h1>" +
		"<h2>Select a DCS instance</h2>" + body + startLink +
		"</div><script>function connect(inst){" +
		"document.cookie='dcs_inst='+encodeURIComponent(inst)+'; path=/; max-age=43200';" +
		"window.location='/encryptedRequest';}</script>"
	renderPage(w, body)
}

func (h *handler) handleAPIInstances(w http.ResponseWriter, r *http.Request) {
	if currentUser(r) == nil {
		redirect(w, "/login")
		return
	}
	var sb strings.Builder
	sb.WriteString(`{"instances":[`)
	for i, inst := range listInstances() {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(fmt.Sprintf(`{"id":%d,"name":%q,"host":%q,"port":%d}`,
			inst.ID, inst.Name, inst.Host, inst.Port))
	}
	sb.WriteString(`]}`)
	sendJSON(w, 200, sb.String())
}

// -- admin: users -----------------------------------------------------------------

func (h *handler) usersTable(current *User) string {
	dbMu.Lock()
	rows, err := db.Query("SELECT id, username, role, disabled FROM users ORDER BY username COLLATE NOCASE")
	dbMu.Unlock()
	if err != nil {
		return ""
	}
	defer rows.Close()
	var sb strings.Builder
	for rows.Next() {
		var id, disabled int
		var username, role string
		rows.Scan(&id, &username, &role, &disabled)
		state := "active"
		toggle, label := "disable", "Disable"
		if disabled != 0 {
			state, toggle, label = "disabled", "enable", "Enable"
		}
		del := ""
		if id != current.ID {
			del = fmt.Sprintf(
				"<form method='POST' action='/admin/users/delete' style='display:inline' "+
					"onsubmit=\"return confirm('Delete user %s?')\">"+
					"<input type='hidden' name='id' value='%d'>"+
					"<button class='danger small' type='submit'>Delete</button></form>", username, id)
		}
		sb.WriteString(fmt.Sprintf(
			"<tr><td>%s</td><td><span class='badge'>%s</span></td><td>%s</td>"+
				"<td style='text-align:right'>"+
				"<form method='POST' action='/admin/users/%s' style='display:inline'>"+
				"<input type='hidden' name='id' value='%d'>"+
				"<button class='small' type='submit'>%s</button></form> %s</td></tr>",
			username, role, state, toggle, id, label, del))
	}
	return sb.String()
}

func (h *handler) adminUsersPage(w http.ResponseWriter, u *User, message string) {
	body := navigationBar(u, "users") + "<div class='card'><div class='topbar'><div><h1>DCS WebGUI Gateway</h1>" +
		"<h2>User management</h2></div></div>" +
		message +
		"<div class='table-wrap'><table><tr><th>User</th><th>Role</th><th>State</th><th></th></tr>" +
		h.usersTable(u) + "</table></div>" +
		"<h2 style='margin-top:28px'>Add user</h2>" +
		"<form method='POST' action='/admin/users'><div class='row'>" +
		"<div><label>Username</label><input name='username' required></div>" +
		"<div><label>Password</label><input name='password' type='password' required minlength='6'></div>" +
		"<div><label>Role</label><select name='role'>" +
		"<option value='admin'>admin</option>" +
		"<option value='operator' selected>operator</option>" +
		"<option value='viewer'>viewer</option></select></div></div>" +
		"<button type='submit'>Create user</button></form>" +
		"<h2 style='margin-top:28px'>Change your password</h2>" +
		"<form method='POST' action='/admin/password'><div class='row'>" +
		"<div><label>Current password</label><input name='current' type='password' required></div>" +
		"<div><label>New password</label><input name='new' type='password' required minlength='6'></div>" +
		"</div><button type='submit'>Change password</button></form>" +
		"</div>"
	renderPage(w, body)
}

func (h *handler) requireAdmin(w http.ResponseWriter, r *http.Request) *User {
	u := currentUser(r)
	if u == nil {
		redirect(w, "/login")
		return nil
	}
	if u.Role != "admin" {
		sendError(w, "Administrators only.")
		return nil
	}
	return u
}

func (h *handler) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	u := h.requireAdmin(w, r)
	if u == nil {
		return
	}
	h.adminUsersPage(w, u, "")
}

func (h *handler) handleAdminCreateUser(w http.ResponseWriter, r *http.Request) {
	u := h.requireAdmin(w, r)
	if u == nil {
		return
	}
	r.ParseForm()
	username, password, role := r.FormValue("username"), r.FormValue("password"), r.FormValue("role")
	switch {
	case !userRe.MatchString(username):
		h.adminUsersPage(w, u, "<div class='error'>Invalid username (3-32 chars: letters, digits, . _ -).</div>")
	case len(password) < 6:
		h.adminUsersPage(w, u, "<div class='error'>Password must be at least 6 characters.</div>")
	case role != "admin" && role != "operator" && role != "viewer":
		h.adminUsersPage(w, u, "<div class='error'>Invalid role.</div>")
	default:
		dbMu.Lock()
		_, err := db.Exec("INSERT INTO users (username, password_hash, role, created_at) VALUES (?,?,?,?)",
			username, hashPassword(password), role, time.Now().Format("2006-01-02 15:04:05"))
		dbMu.Unlock()
		if err != nil {
			h.adminUsersPage(w, u, "<div class='error'>Username already exists.</div>")
			return
		}
		redirect(w, "/admin/users")
	}
}

func (h *handler) formID(r *http.Request) int {
	r.ParseForm()
	id, _ := strconv.Atoi(r.FormValue("id"))
	return id
}

func (h *handler) handleAdminToggleUser(w http.ResponseWriter, r *http.Request, disable bool) {
	u := h.requireAdmin(w, r)
	if u == nil {
		return
	}
	id := h.formID(r)
	if id != 0 && id != u.ID {
		dbMu.Lock()
		db.Exec("UPDATE users SET disabled=? WHERE id=?", boolToInt(disable), id)
		if disable {
			db.Exec("DELETE FROM sessions WHERE user_id=?", id)
		}
		dbMu.Unlock()
	}
	redirect(w, "/admin/users")
}

func (h *handler) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request) {
	u := h.requireAdmin(w, r)
	if u == nil {
		return
	}
	id := h.formID(r)
	if id != 0 && id != u.ID {
		dbMu.Lock()
		db.Exec("DELETE FROM users WHERE id=?", id)
		db.Exec("DELETE FROM sessions WHERE user_id=?", id)
		dbMu.Unlock()
	}
	redirect(w, "/admin/users")
}

func (h *handler) handleAdminChangePassword(w http.ResponseWriter, r *http.Request) {
	u := h.requireAdmin(w, r)
	if u == nil {
		return
	}
	r.ParseForm()
	current, newPass := r.FormValue("current"), r.FormValue("new")
	var stored string
	dbMu.Lock()
	err := db.QueryRow("SELECT password_hash FROM users WHERE id=?", u.ID).Scan(&stored)
	dbMu.Unlock()
	if err != nil || !verifyPassword(current, stored) {
		h.adminUsersPage(w, u, "<div class='error'>Current password is wrong.</div>")
		return
	}
	if len(newPass) < 6 {
		h.adminUsersPage(w, u, "<div class='error'>New password must be at least 6 characters.</div>")
		return
	}
	dbMu.Lock()
	db.Exec("UPDATE users SET password_hash=? WHERE id=?", hashPassword(newPass), u.ID)
	dbMu.Unlock()
	if destination := h.setupRedirect(u); destination != "" {
		redirect(w, destination)
		return
	}
	h.adminUsersPage(w, u, "<div class='ok'>Password changed.</div>")
}

// -- admin: instances ----------------------------------------------------------------

func (h *handler) instancesTable() string {
	var sb strings.Builder
	for _, inst := range listInstances() {
		status := "<span style='color:#bf6f6f'>&#9679; unreachable</span>"
		if probeInstance(inst.Host, inst.Port) {
			status = "<span style='color:#6fbf73'>&#9679; online</span>"
		}
		sb.WriteString(fmt.Sprintf(
			"<tr><td>%s</td><td>%s:%d</td><td>%s</td>"+
				"<td style='text-align:right'>"+
				"<form method='POST' action='/admin/instances/delete' style='display:inline' "+
				"onsubmit=\"return confirm('Delete instance %s?')\">"+
				"<input type='hidden' name='id' value='%d'>"+
				"<button class='danger small' type='submit'>Delete</button></form></td></tr>",
			inst.Name, inst.Host, inst.Port, status, inst.Name, inst.ID))
	}
	return sb.String()
}

func (h *handler) adminInstancesPage(w http.ResponseWriter, u *User, message string) {
	body := navigationBar(u, "instances") + "<div class='card'><div class='topbar'><div><h1>DCS WebGUI Gateway</h1>" +
		"<h2>DCS instances (webgui ports on this machine)</h2></div></div>" + message +
		"<div class='table-wrap'><table><tr><th>Name</th><th>Address</th><th>Status</th><th></th></tr>" +
		h.instancesTable() + "</table></div>" +
		"<h2 style='margin-top:28px'>Add instance</h2>" +
		"<form method='POST' action='/admin/instances'><div class='row'>" +
		"<div><label>Name (shown in WebGUI)</label>" +
		"<input name='name' required pattern='[A-Za-z0-9][A-Za-z0-9 _.\\-]{0,63}' " +
		"title='letters, digits, space, dot, underscore, dash'></div>" +
		"<div><label>Host</label><input name='host' value='127.0.0.1' required></div>" +
		"<div><label>WebGUI port</label><input name='port' type='number' value='8088' " +
		"min='1' max='65535' required></div></div>" +
		"<button type='submit'>Add instance</button></form>" +
		"<p style='font-size:.8em;color:#8b95a1;margin-top:14px'>" +
		"The port is the <b>webgui_port</b> of the DCS dedicated server (default 8088, " +
		"configured in autoexec.cfg). Add one instance per DCS server: with several " +
		"instances the WebGUI asks which one to control.</p>" +
		"</div>"
	renderPage(w, body)
}

func (h *handler) handleAdminInstances(w http.ResponseWriter, r *http.Request) {
	u := h.requireAdmin(w, r)
	if u == nil {
		return
	}
	h.adminInstancesPage(w, u, "")
}

func (h *handler) handleAdminAddInstance(w http.ResponseWriter, r *http.Request) {
	u := h.requireAdmin(w, r)
	if u == nil {
		return
	}
	r.ParseForm()
	port, _ := strconv.Atoi(r.FormValue("port"))
	err := addInstance(r.FormValue("name"), r.FormValue("host"), port)
	if err != nil {
		h.adminInstancesPage(w, u, "<div class='error'>"+err.Error()+"</div>")
		return
	}
	redirect(w, "/admin/instances")
}

func (h *handler) handleAdminDeleteInstance(w http.ResponseWriter, r *http.Request) {
	u := h.requireAdmin(w, r)
	if u == nil {
		return
	}
	deleteInstance(h.formID(r))
	redirect(w, "/admin/instances")
}

// -- WebGUI compatibility -------------------------------------------------------------

// The bundled WebGUI is designed for a relay URL rather than a static page URL.
// Normalize only the response served by the gateway; the original files remain untouched.
func normalizeWebGUI(contents []byte) []byte {
	replacements := []struct{ old, new string }{
		{
			`url:Gd+"&ACTION=GetJSONData"`,
			`url:Gd+"?ACTION=GetJSONData"`,
		},
		{
			`Gd=window.location.protocol+"//"+window.location.host+window.location.pathname+window.location.search`,
			`Gd=window.location.protocol+"//"+window.location.host+"/encryptedRequest"`,
		},
		{
			`r.store.commit("server/setDynamicUrl",{address:Gd,port:null})`,
			`r.store.commit("server/setDynamicUrl",{address:window.location.protocol+"//"+window.location.host+"/encryptedRequest",port:null})`,
		},
		{
			`e.url.includes("127.0.0.1")||e.url.includes("localhost")?(e.mode="cors",e.credentials="omit"):(e.mode="same-origin",e.credentials="include")`,
			`e.mode="same-origin",e.credentials="include"`,
		},
		{
			`r.store.state.server.dynamicUrl.includes("encryptedRequest")?(e.url=r.store.state.server.dynamicUrl.replace("encryptedRequest","screenshots/"+e.key),e.mode="cors",e.credentials="omit"):(e.url=r.store.state.server.dynamicUrl+"/screenshots/"+e.key,e.mode="same-origin",e.credentials="include")`,
			`e.url=r.store.state.server.dynamicUrl.replace("encryptedRequest","screenshots/"+e.key),e.mode="same-origin",e.credentials="include"`,
		},
	}
	for i, replacement := range replacements {
		before := bytes.Clone(contents)
		contents = bytes.Replace(contents, []byte(replacement.old), []byte(replacement.new), 1)
		gatewayLog(logDebug, "[gateway] WebGUI normalization replacement %d changed=%t", i+1, !bytes.Equal(before, contents))
	}
	return contents
}

// -- WebGUI discovery ------------------------------------------------------------------

func (h *handler) handleGetJSONData(w http.ResponseWriter, r *http.Request) {
	if currentUser(r) == nil {
		sendJSON(w, http.StatusUnauthorized, `{"error":"unauthorized"}`)
		return
	}
	if h.resolveInstance(r) == nil {
		sendJSON(w, http.StatusBadRequest, `{"error":"instance_required","detail":"select a DCS instance before opening the WebGUI"}`)
		return
	}
	sendJSON(w, http.StatusOK, `{"address":"gateway","webPort":null,"webKey":"DigitalCombatSimulator.com"}`)
}

// -- static files ---------------------------------------------------------------------

func (h *handler) serveWebGUI(w http.ResponseWriter, r *http.Request) {
	if currentUser(r) == nil {
		redirect(w, "/login")
		return
	}
	if h.resolveInstance(r) == nil {
		redirect(w, "/")
		return
	}
	r.URL.Path = "/webgui/index.html"
	h.serveStatic(w, r)
}

// fs.FS paths always use slashes, including on Windows. Using filepath.Clean
// here would open "js\\app.js" through DirFS and incorrectly trigger the SPA fallback.
func staticAssetName(requestPath string) string {
	name := strings.TrimPrefix(requestPath, "/webgui")
	name = strings.TrimPrefix(name, "/")
	if name == "" {
		return "index.html"
	}
	name = path.Clean("/" + name)[1:]
	if name == ".." || strings.HasPrefix(name, "../") {
		return ""
	}
	return name
}

func (h *handler) serveStatic(w http.ResponseWriter, r *http.Request) {
	if h.webguiFS == nil {
		sendJSON(w, 404, `{"error":"webgui files not found","detail":"put the WebGUI files in ./webgui next to the gateway executable"}`)
		return
	}
	name := staticAssetName(r.URL.Path)
	if name == "" {
		sendJSON(w, 403, `{"error":"forbidden"}`)
		return
	}
	f, err := h.webguiFS.Open(name)
	if err != nil {
		// Vue Router uses hash mode, so missing assets must not fall back to HTML.
		sendJSON(w, 404, fmt.Sprintf(`{"error":"webgui file not found","path":%q}`, name))
		return
	}
	defer f.Close()
	if name == "js/app.js" {
		contents, err := io.ReadAll(f)
		if err != nil {
			sendJSON(w, 500, `{"error":"cannot read WebGUI file"}`)
			return
		}
		contents = normalizeWebGUI(contents)
		w.Header().Set("Content-Type", mimeByExt(path.Ext(name)))
		w.Write(contents)
		return
	}
	ctype := mimeByExt(strings.ToLower(path.Ext(name)))
	w.Header().Set("Content-Type", ctype)
	if strings.HasPrefix(ctype, "image/") || strings.HasPrefix(ctype, "font/") ||
		strings.HasPrefix(ctype, "text/css") || strings.HasPrefix(ctype, "application/javascript") {
		w.Header().Set("Cache-Control", "public, max-age=3600")
	}
	io.Copy(w, f)
}

func mimeByExt(ext string) string {
	switch ext {
	case ".html":
		return "text/html; charset=utf-8"
	case ".js":
		return "application/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".json":
		return "application/json; charset=utf-8"
	case ".png":
		return "image/png"
	case ".svg":
		return "image/svg+xml"
	case ".gif":
		return "image/gif"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".ico":
		return "image/x-icon"
	case ".ttf":
		return "font/ttf"
	case ".woff":
		return "font/woff"
	case ".woff2":
		return "font/woff2"
	}
	return "application/octet-stream"
}

// -- relay ------------------------------------------------------------------------------

func (h *handler) resolveInstance(r *http.Request) *Instance {
	instances := listInstances()
	if c, err := r.Cookie(instanceCookie); err == nil {
		name, decodeErr := url.QueryUnescape(c.Value)
		if decodeErr != nil {
			name = c.Value
		}
		for i := range instances {
			if instances[i].Name == name {
				gatewayLog(logDebug, "[gateway] selected instance %q at %s", instances[i].Name, net.JoinHostPort(instances[i].Host, strconv.Itoa(instances[i].Port)))
				return &instances[i]
			}
		}
		gatewayLog(logWarn, "[gateway] instance selection failed: cookie %q did not match any configured instance", name)
	}
	if len(instances) == 1 {
		gatewayLog(logDebug, "[gateway] selected sole instance %q at %s", instances[0].Name, net.JoinHostPort(instances[0].Host, strconv.Itoa(instances[0].Port)))
		return &instances[0]
	}
	gatewayLog(logWarn, "[gateway] no instance selected; %d instances configured", len(instances))
	return nil
}

func (h *handler) handleRelay(w http.ResponseWriter, r *http.Request, method string) {
	if currentUser(r) == nil {
		if method == http.MethodPost {
			sendJSON(w, 401, `{"error":"unauthorized"}`)
			return
		}
		redirect(w, "/login")
		return
	}
	inst := h.resolveInstance(r)
	if inst == nil {
		sendJSON(w, 400, `{"error":"no_instance","detail":"no instance selected or several instances configured"}`)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	status, ctype, payload := relayToDCS(*inst, method, r.URL.Path+querySuffix(r.URL),
		r.Header.Get("Content-Type"), body)
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	w.Write(payload)
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

func main() {
	listen := flag.String("listen", "127.0.0.1:8770", "bind address (keep localhost behind nginx)")
	webgui := flag.String("webgui", "", "path to the static WebGUI folder (default: ./webgui next to the executable)")
	dbPath := flag.String("db", "", "path to the SQLite database (default: gateway.db next to the executable)")
	configPath := flag.String("config", "", "path to gateway.json (default: next to the executable)")
	flag.Parse()

	exe, _ := os.Executable()
	exeDir := filepath.Dir(exe)
	if *configPath == "" {
		*configPath = filepath.Join(exeDir, "gateway.json")
	}
	loadGatewayConfig(*configPath)

	if *dbPath == "" {
		*dbPath = filepath.Join(exeDir, "gateway.db")
	}
	dbInit(*dbPath)
	ensureAdminUser()

	dir := *webgui
	if dir == "" {
		dir = filepath.Join(exeDir, "webgui")
	}
	var webguiFS fs.FS
	if fi, err := os.Stat(filepath.Join(dir, "index.html")); err == nil && !fi.IsDir() {
		webguiFS = os.DirFS(dir)
	} else {
		gatewayLog(logWarn, "[gateway] WARNING: no webgui files found in %q", dir)
	}

	h := &handler{webguiFS: webguiFS}
	srv := &http.Server{
		Addr:         *listen,
		Handler:      h,
		ReadTimeout:  120 * time.Second,
		WriteTimeout: 120 * time.Second,
	}
	gatewayLog(logInfo, "[gateway] listening on http://%s", *listen)
	gatewayLog(logInfo, "[gateway] database: %s", *dbPath)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}
