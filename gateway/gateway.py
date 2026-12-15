#!/usr/bin/env python3
"""
DCS WebGUI Gateway
==================

Autonomous local gateway for the DCS World Dedicated Server WebGUI.

Sits between the browser (LAN/WAN) and DCS_server.exe on the same machine:

  browser  --HTTP(S)-->  nginx (reverse proxy: TLS, access log)
                          |
                          v
                   gateway.py  (this file)
                     * login / sessions / user management (SQLite)
                     * configuration pages: manage DCS instances
                     * serves the static WebGUI files
                     * /encryptedRequest + /screenshots/ relay
                          |
                          v
                   DCS_server.exe  http://127.0.0.1:<webgui_port>

The payloads of /encryptedRequest are AES-128-CBC encrypted end-to-end
between the WebGUI page and DCS_server.exe (the key is public in app.js);
the gateway never decrypts them: it only relays and authenticates.

No third-party dependencies: Python standard library only.

Usage:
    python gateway.py [--port 8770] [--host 127.0.0.1]
"""

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.request
from http import cookies as http_cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

# ----------------------------------------------------------------------------
# constants
# ----------------------------------------------------------------------------

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WEBGUI_DIR = os.path.join(BASE_DIR, "webgui")
DB_PATH = os.path.join(BASE_DIR, "gateway.db")

SESSION_COOKIE = "dcsgw_session"
INSTANCE_COOKIE = "dcs_inst"
SESSION_TTL = 12 * 3600          # seconds
LOGIN_MAX_ATTEMPTS = 10
LOGIN_WINDOW = 300               # seconds

MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".gif": "image/gif",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".ico": "image/x-icon",
    ".ttf": "font/ttf",
    ".woff": "font/woff",
    ".woff2": "font/woff2",
}

SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.\-]{0,63}$")

# ----------------------------------------------------------------------------
# database
# ----------------------------------------------------------------------------

_db_lock = threading.Lock()


def db_connect():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def db_init():
    with _db_lock, db_connect() as db:
        db.executescript(
            """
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
            );
            """
        )


# ----------------------------------------------------------------------------
# users / sessions
# ----------------------------------------------------------------------------

def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return "pbkdf2$%s$%s" % (salt.hex(), digest.hex())


def verify_password(password, stored):
    try:
        _, salt_hex, digest_hex = stored.split("$")
    except ValueError:
        return False
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 200_000
    )
    return hmac.compare_digest(digest.hex(), digest_hex)


def ensure_admin_user():
    """Create the default admin/admin account on first start."""
    with _db_lock, db_connect() as db:
        row = db.execute("SELECT id FROM users LIMIT 1").fetchone()
        if row:
            return
        db.execute(
            "INSERT INTO users (username, password_hash, role, created_at) VALUES (?,?,?,?)",
            ("admin", hash_password("admin"), "admin", time.strftime("%Y-%m-%d %H:%M:%S")),
        )
        print("[gateway] no users found -> created default account: admin / admin")
        print("[gateway] CHANGE THE PASSWORD IMMEDIATELY from /admin/users !")


def user_by_credentials(username, password):
    with _db_lock, db_connect() as db:
        row = db.execute(
            "SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username,)
        ).fetchone()
    if not row or row["disabled"]:
        return None
    if verify_password(password, row["password_hash"]):
        return dict(row)
    return None


def create_session(user_id):
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with _db_lock, db_connect() as db:
        db.execute(
            "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?,?,?)",
            (token_hash, user_id, time.time() + SESSION_TTL),
        )
    return token


def get_session_user(token):
    if not token:
        return None
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with _db_lock, db_connect() as db:
        row = db.execute(
            """SELECT u.*, s.expires_at FROM sessions s
               JOIN users u ON u.id = s.user_id
               WHERE s.token_hash = ?""",
            (token_hash,),
        ).fetchone()
    if not row or row["expires_at"] < time.time() or row["disabled"]:
        return None
    return {"id": row["id"], "username": row["username"], "role": row["role"]}


def delete_session(token):
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with _db_lock, db_connect() as db:
        db.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))


def login_throttled(ip):
    now = time.time()
    with _db_lock, db_connect() as db:
        db.execute("DELETE FROM login_attempts WHERE ts < ?", (now - LOGIN_WINDOW,))
        count = db.execute(
            "SELECT COUNT(*) AS c FROM login_attempts WHERE ip = ?", (ip,)
        ).fetchone()["c"]
        db.execute("INSERT INTO login_attempts (ip, ts) VALUES (?,?)", (ip, now))
    return count >= LOGIN_MAX_ATTEMPTS


# ----------------------------------------------------------------------------
# instances
# ----------------------------------------------------------------------------

def list_instances():
    with _db_lock, db_connect() as db:
        rows = db.execute(
            "SELECT * FROM instances ORDER BY name COLLATE NOCASE").fetchall()
    return [dict(r) for r in rows]


def add_instance(name, host, port):
    if not SAFE_NAME_RE.match(name):
        raise ValueError("invalid instance name")
    if not re.match(r"^[A-Za-z0-9.\-]+$", host):
        raise ValueError("invalid host")
    if not (1 <= port <= 65535):
        raise ValueError("invalid port")
    with _db_lock, db_connect() as db:
        db.execute(
            "INSERT INTO instances (name, host, port, created_at) VALUES (?,?,?,?)",
            (name, host, port, time.strftime("%Y-%m-%d %H:%M:%S")),
        )


def delete_instance(instance_id):
    with _db_lock, db_connect() as db:
        db.execute("DELETE FROM instances WHERE id = ?", (instance_id,))


def probe_instance(host, port, timeout=1.5):
    """Reachability check: DCS answers 4xx to a bare request when its webgui
    server is listening; a connection error means it is not."""
    try:
        req = urllib.request.Request(
            "http://%s:%d/encryptedRequest" % (host, port), method="GET")
        with urllib.request.urlopen(req, timeout=timeout):
            return True
    except urllib.error.HTTPError:
        return True
    except Exception:
        return False


# ----------------------------------------------------------------------------
# relay towards DCS_server.exe
# ----------------------------------------------------------------------------

def relay_to_dcs(host, port, method, path, headers, body):
    """Forward a request to the DCS webgui server.
    Returns (status, content_type, payload)."""
    url = "http://%s:%d%s" % (host, port, path)
    req = urllib.request.Request(url, data=body if body else None, method=method)
    if "content-type" in headers:
        req.add_header("Content-Type", headers["content-type"])
    req.add_header("Connection", "close")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            ctype = resp.headers.get("Content-Type", "application/octet-stream")
            return resp.status, ctype, resp.read()
    except urllib.error.HTTPError as e:
        ctype = e.headers.get("Content-Type", "application/octet-stream")
        return e.code, ctype, e.read()
    except Exception as e:
        return 502, "application/json", json.dumps(
            {"error": "relay_error", "detail": str(e)}).encode()


# ----------------------------------------------------------------------------
# embedded login / admin pages
# ----------------------------------------------------------------------------

PAGE_STYLE = """
:root{color-scheme:dark}
*{box-sizing:border-box}
body{font-family:'Segoe UI',system-ui,sans-serif;background:#15181c;color:#dfe3e8;
     margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}
.card{background:#1e2329;border:1px solid #2c333b;border-radius:10px;padding:32px;
      width:100%;max-width:560px;box-shadow:0 10px 40px rgba(0,0,0,.5)}
h1{font-size:1.2em;margin:0 0 4px;letter-spacing:1px;text-transform:uppercase;color:#c3c3c3}
h2{font-size:1em;color:#8b95a1;font-weight:normal;margin:0 0 24px}
label{display:block;font-size:.8em;color:#8b95a1;margin:14px 0 4px;text-transform:uppercase;letter-spacing:.5px}
input,select{width:100%;padding:10px 12px;background:#14171b;border:1px solid #333b44;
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
table{width:100%;border-collapse:collapse;margin-top:10px}
th{font-size:.75em;text-transform:uppercase;color:#8b95a1;text-align:left;
   padding:8px 6px;border-bottom:1px solid #2c333b}
td{padding:8px 6px;border-bottom:1px solid #232930;font-size:.9em}
.row{display:flex;gap:10px}.row>*{flex:1}
.topbar{display:flex;justify-content:space-between;align-items:center;margin-bottom:20px}
.badge{font-size:.7em;padding:3px 8px;border-radius:10px;background:#2c333b;color:#8b95a1}
a{color:#6aa9e0}
"""


def page_html(title, body):
    return (
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>%s</title><style>%s</style></head><body>%s</body></html>"
        % (title, PAGE_STYLE, body)
    )


LOGIN_PAGE = """
<div class='card'>
  <h1>DCS WebGUI Gateway</h1>
  <h2>Sign in to continue</h2>
  %(error)s
  <form method='POST' action='/login'>
    <label>Username</label>
    <input name='username' autofocus required autocomplete='username'>
    <label>Password</label>
    <input name='password' type='password' required autocomplete='current-password'>
    <button type='submit'>Login</button>
  </form>
</div>
"""

ADMIN_USERS_PAGE = """
<div class='card' style='max-width:720px'>
  <div class='topbar'>
    <div><h1>DCS WebGUI Gateway</h1><h2>User management</h2></div>
    <a href='/admin/instances'>DCS instances &rarr;</a>
  </div>
  %(message)s
  <table>
    <tr><th>User</th><th>Role</th><th>State</th><th></th></tr>
    %(rows)s
  </table>
  <h2 style='margin-top:28px'>Add user</h2>
  <form method='POST' action='/admin/users'>
    <div class='row'>
      <div><label>Username</label><input name='username' required></div>
      <div><label>Password</label><input name='password' type='password' required minlength='6'></div>
      <div><label>Role</label>
        <select name='role'>
          <option value='admin'>admin</option>
          <option value='operator' selected>operator</option>
          <option value='viewer'>viewer</option>
        </select>
      </div>
    </div>
    <button type='submit'>Create user</button>
  </form>
  <h2 style='margin-top:28px'>Change your password</h2>
  <form method='POST' action='/admin/password'>
    <div class='row'>
      <div><label>Current password</label><input name='current' type='password' required></div>
      <div><label>New password</label><input name='new' type='password' required minlength='6'></div>
    </div>
    <button type='submit'>Change password</button>
  </form>
  <div style='margin-top:24px'>
    <form method='POST' action='/logout'><button class='danger' type='submit'>Logout (%(user)s)</button></form>
  </div>
</div>
"""

ADMIN_INSTANCES_PAGE = """
<div class='card' style='max-width:720px'>
  <div class='topbar'>
    <div><h1>DCS WebGUI Gateway</h1><h2>DCS instances (webgui ports on this machine)</h2></div>
    <a href='/admin/users'>&larr; Users</a>
  </div>
  %(message)s
  <table>
    <tr><th>Name</th><th>Address</th><th>Status</th><th></th></tr>
    %(rows)s
  </table>
  <h2 style='margin-top:28px'>Add instance</h2>
  <form method='POST' action='/admin/instances'>
    <div class='row'>
      <div><label>Name (shown in WebGUI)</label>
        <input name='name' required pattern='[A-Za-z0-9][A-Za-z0-9 _.\\-]{0,63}'
               title='letters, digits, space, dot, underscore, dash'></div>
      <div><label>Host</label><input name='host' value='127.0.0.1' required></div>
      <div><label>WebGUI port</label><input name='port' type='number' value='8088'
           min='1' max='65535' required></div>
    </div>
    <button type='submit'>Add instance</button>
  </form>
  <p style='font-size:.8em;color:#8b95a1;margin-top:14px'>
  The port is the <b>webgui_port</b> of the DCS dedicated server (default 8088,
  configured in autoexec.cfg). Add one instance per DCS server: with several
  instances the WebGUI asks which one to control.</p>
  <div style='margin-top:24px'>
    <form method='POST' action='/logout'><button class='danger' type='submit'>Logout (%(user)s)</button></form>
  </div>
</div>
"""

LAUNCHER_PAGE = """
<div class='card'>
  <h1>DCS WebGUI Gateway</h1>
  <h2>Select a DCS instance</h2>
  %(message)s
  %(instances)s
  <div style='margin-top:24px'>
    <form method='POST' action='/logout'><button class='danger' type='submit'>Logout (%(user)s)</button></form>
  </div>
</div>
<script>
function connect(inst){
  document.cookie = 'dcs_inst=' + encodeURIComponent(inst) + '; path=/; max-age=43200';
  window.location = '/webgui/index.html';
}
</script>
"""


def instance_row(inst):
    status = ("<span style='color:#6fbf73'>&#9679; online</span>"
              if probe_instance(inst["host"], inst["port"])
              else "<span style='color:#bf6f6f'>&#9679; unreachable</span>")
    return (
        "<tr><td>%s</td><td>%s:%s</td><td>%s</td>"
        "<td style='text-align:right'>"
        "<form method='POST' action='/admin/instances/delete' style='display:inline' "
        "onsubmit=\"return confirm('Delete instance %s?')\">"
        "<input type='hidden' name='id' value='%d'>"
        "<button class='danger small' type='submit'>Delete</button></form></td></tr>"
        % (inst["name"], inst["host"], inst["port"], status, inst["name"], inst["id"])
    )


def users_rows(rows, current_user):
    html = ""
    for r in rows:
        state = "disabled" if r["disabled"] else "active"
        toggle = "enable" if r["disabled"] else "disable"
        label = "Enable" if r["disabled"] else "Disable"
        del_btn = ""
        if r["id"] != current_user["id"]:
            del_btn = (
                "<form method='POST' action='/admin/users/delete' style='display:inline' "
                "onsubmit=\"return confirm('Delete user %s?')\">"
                "<input type='hidden' name='id' value='%d'>"
                "<button class='danger small' type='submit'>Delete</button></form>"
                % (r["username"], r["id"])
            )
        html += (
            "<tr><td>%s</td><td><span class='badge'>%s</span></td><td>%s</td>"
            "<td style='text-align:right'>"
            "<form method='POST' action='/admin/users/%s' style='display:inline'>"
            "<input type='hidden' name='id' value='%d'>"
            "<button class='small' type='submit'>%s</button></form> %s</td></tr>"
            % (r["username"], r["role"], state, toggle, r["id"], label, del_btn)
        )
    return html


# ----------------------------------------------------------------------------
# HTTP handler
# ----------------------------------------------------------------------------

class GatewayHandler(BaseHTTPRequestHandler):
    server_version = "DCSGateway/1.0"
    protocol_version = "HTTP/1.1"

    # -- helpers ----------------------------------------------------------

    def client_ip(self):
        # X-Forwarded-For is trusted only because nginx (our front proxy)
        # sets it; the gateway listens on 127.0.0.1 only.
        fwd = self.headers.get("X-Forwarded-For")
        if fwd:
            return fwd.split(",")[0].strip()
        return self.client_address[0]

    def parse_cookies(self):
        jar = http_cookies.SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie", ""))
        except Exception:
            pass
        return {k: v.value for k, v in jar.items()}

    def current_user(self):
        return get_session_user(self.parse_cookies().get(SESSION_COOKIE))

    def send_page(self, html, status=200):
        data = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, obj, status=200):
        data = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, location, extra_headers=None):
        self.send_response(303)
        self.send_header("Location", location)
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def read_form(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length > 1 << 20:
            return {}
        body = self.rfile.read(length).decode("utf-8", "replace")
        return {k: v[0] for k, v in parse_qs(body, keep_blank_values=True).items()}

    def require_login(self):
        user = self.current_user()
        if not user:
            self.redirect("/login")
            return None
        return user

    def require_admin(self):
        user = self.require_login()
        if not user:
            return None
        if user["role"] != "admin":
            self.send_page(page_html(
                "Forbidden",
                "<div class='card'><div class='error'>Administrators only.</div>"
                "<a href='/'>Back</a></div>"), 403)
            return None
        return user

    # -- routing ------------------------------------------------------------

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", ""):
            return self.handle_index()
        if path == "/login":
            return self.handle_login_page()
        if path == "/logout":
            return self.handle_logout()
        if path == "/admin/users":
            return self.handle_admin_users()
        if path == "/admin/instances":
            return self.handle_admin_instances()
        if path == "/api/instances":
            return self.handle_api_instances()
        if path.startswith("/screenshots/"):
            return self.handle_relay("GET")
        if path.startswith("/webgui"):
            return self.handle_static(path)
        # SPA fallback: serve webgui for anything else
        return self.handle_static("/webgui" + path)

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/login":
            return self.handle_login()
        if path == "/admin/users":
            return self.handle_admin_create_user()
        if path == "/admin/password":
            return self.handle_admin_change_password()
        if path == "/admin/users/disable":
            return self.handle_admin_toggle_user(True)
        if path == "/admin/users/enable":
            return self.handle_admin_toggle_user(False)
        if path == "/admin/users/delete":
            return self.handle_admin_delete_user()
        if path == "/admin/instances":
            return self.handle_admin_add_instance()
        if path == "/admin/instances/delete":
            return self.handle_admin_delete_instance()
        if path == "/encryptedRequest":
            return self.handle_relay("POST")
        return self.send_json({"error": "not_found"}, 404)

    # -- auth -----------------------------------------------------------------

    def handle_login_page(self):
        if self.current_user():
            return self.redirect("/instances" if self._multi_instance() else "/webgui/index.html")
        self.send_page(page_html("Login", LOGIN_PAGE % {"error": ""}))

    def handle_login(self):
        form = self.read_form()
        if login_throttled(self.client_ip()):
            self.send_page(page_html(
                "Login", LOGIN_PAGE % {"error": "<div class='error'>Too many login "
                "attempts, wait a few minutes.</div>"}), 429)
            return
        user = user_by_credentials(form.get("username", ""), form.get("password", ""))
        if not user:
            self.send_page(page_html(
                "Login", LOGIN_PAGE % {"error": "<div class='error'>Invalid username "
                "or password.</div>"}), 401)
            return
        token = create_session(user["id"])
        self.redirect(
            "/webgui/index.html" if not self._multi_instance() else "/",
            {"Set-Cookie": "%s=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d"
             % (SESSION_COOKIE, token, SESSION_TTL)},
        )

    def handle_logout(self):
        token = self.parse_cookies().get(SESSION_COOKIE)
        if token:
            delete_session(token)
        self.redirect(
            "/login",
            {"Set-Cookie": "%s=; Path=/; HttpOnly; Max-Age=0" % SESSION_COOKIE},
        )

    def _multi_instance(self):
        return len(list_instances()) > 1

    # -- index / instance picker ------------------------------------------------

    def handle_index(self):
        user = self.current_user()
        if not user:
            return self.redirect("/login")
        instances = list_instances()
        if len(instances) <= 1:
            return self.redirect("/webgui/index.html")
        buttons = ""
        for inst in instances:
            buttons += (
                "<div style='margin-top:12px'>"
                "<button onclick=\"connect('%s')\">%s "
                "<span class='badge'>%s:%s</span></button></div>"
                % (inst["name"], inst["name"], inst["host"], inst["port"])
            )
        if not instances:
            buttons = ("<div class='error'>No DCS instances configured yet.</div>"
                       "<div style='margin-top:12px'><a href='/admin/instances'>"
                       "Configure instances &rarr;</a></div>")
        self.send_page(page_html("DCS Gateway", LAUNCHER_PAGE % {
            "message": "", "instances": buttons, "user": user["username"]}))

    def handle_api_instances(self):
        user = self.require_login()
        if not user:
            return
        self.send_json({"instances": list_instances()})

    # -- admin: users -----------------------------------------------------------

    def handle_admin_users(self):
        user = self.require_admin()
        if not user:
            return
        with _db_lock, db_connect() as db:
            rows = db.execute(
                "SELECT * FROM users ORDER BY username COLLATE NOCASE").fetchall()
        self.send_page(page_html("Users", ADMIN_USERS_PAGE % {
            "message": "", "rows": users_rows(rows, user), "user": user["username"]}))

    def handle_admin_create_user(self):
        user = self.require_admin()
        if not user:
            return
        form = self.read_form()
        username = form.get("username", "").strip()
        password = form.get("password", "")
        role = form.get("role", "operator")
        message = ""
        if not re.match(r"^[A-Za-z0-9_.\-]{3,32}$", username):
            message = "<div class='error'>Invalid username (3-32 chars: letters, digits, . _ -).</div>"
        elif len(password) < 6:
            message = "<div class='error'>Password must be at least 6 characters.</div>"
        elif role not in ("admin", "operator", "viewer"):
            message = "<div class='error'>Invalid role.</div>"
        else:
            try:
                with _db_lock, db_connect() as db:
                    db.execute(
                        "INSERT INTO users (username, password_hash, role, created_at) "
                        "VALUES (?,?,?,?)",
                        (username, hash_password(password), role,
                         time.strftime("%Y-%m-%d %H:%M:%S")))
                self.redirect("/admin/users")
                return
            except sqlite3.IntegrityError:
                message = "<div class='error'>Username already exists.</div>"
        self._render_users_with_message(message, 400)

    def _render_users_with_message(self, message, status):
        user = self.current_user()
        with _db_lock, db_connect() as db:
            rows = db.execute(
                "SELECT * FROM users ORDER BY username COLLATE NOCASE").fetchall()
        self.send_page(page_html("Users", ADMIN_USERS_PAGE % {
            "message": message, "rows": users_rows(rows, user),
            "user": user["username"]}), status)

    def handle_admin_toggle_user(self, disable):
        user = self.require_admin()
        if not user:
            return
        form = self.read_form()
        try:
            uid = int(form.get("id", "0"))
        except ValueError:
            uid = 0
        if uid and uid != user["id"]:
            with _db_lock, db_connect() as db:
                db.execute("UPDATE users SET disabled=? WHERE id=?",
                           (1 if disable else 0, uid))
                if disable:
                    db.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
        self.redirect("/admin/users")

    def handle_admin_delete_user(self):
        user = self.require_admin()
        if not user:
            return
        form = self.read_form()
        try:
            uid = int(form.get("id", "0"))
        except ValueError:
            uid = 0
        if uid and uid != user["id"]:
            with _db_lock, db_connect() as db:
                db.execute("DELETE FROM users WHERE id=?", (uid,))
                db.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
        self.redirect("/admin/users")

    def handle_admin_change_password(self):
        user = self.require_admin()
        if not user:
            return
        form = self.read_form()
        with _db_lock, db_connect() as db:
            row = db.execute("SELECT * FROM users WHERE id=?", (user["id"],)).fetchone()
        message = ""
        status = 200
        if not row or not verify_password(form.get("current", ""), row["password_hash"]):
            message = "<div class='error'>Current password is wrong.</div>"
            status = 400
        elif len(form.get("new", "")) < 6:
            message = "<div class='error'>New password must be at least 6 characters.</div>"
            status = 400
        else:
            with _db_lock, db_connect() as db:
                db.execute("UPDATE users SET password_hash=? WHERE id=?",
                           (hash_password(form["new"]), user["id"]))
            message = "<div class='ok'>Password changed.</div>"
        self._render_users_with_message(message, status)

    # -- admin: instances ---------------------------------------------------------

    def _render_instances_with_message(self, message, status, user):
        rows = "".join(instance_row(i) for i in list_instances())
        self.send_page(page_html("Instances", ADMIN_INSTANCES_PAGE % {
            "message": message, "rows": rows, "user": user["username"]}), status)

    def handle_admin_instances(self):
        user = self.require_admin()
        if not user:
            return
        self._render_instances_with_message("", 200, user)

    def handle_admin_add_instance(self):
        user = self.require_admin()
        if not user:
            return
        form = self.read_form()
        try:
            add_instance(form.get("name", "").strip(),
                         form.get("host", "127.0.0.1").strip(),
                         int(form.get("port", "0")))
            self.redirect("/admin/instances")
            return
        except (ValueError, sqlite3.IntegrityError) as e:
            self._render_instances_with_message(
                "<div class='error'>%s</div>" % e, 400, user)

    def handle_admin_delete_instance(self):
        user = self.require_admin()
        if not user:
            return
        form = self.read_form()
        try:
            delete_instance(int(form.get("id", "0")))
        except ValueError:
            pass
        self.redirect("/admin/instances")

    # -- static files ----------------------------------------------------------

    def handle_static(self, path):
        rel = path[len("/webgui"):] if path.startswith("/webgui") else path
        rel = rel.lstrip("/")
        if rel in ("", "index.html"):
            rel = "index.html"
        webgui_root = os.path.normpath(WEBGUI_DIR)
        full = os.path.normpath(os.path.join(WEBGUI_DIR, rel))
        if not (full == webgui_root or full.startswith(webgui_root + os.sep)):
            return self.send_json({"error": "forbidden"}, 403)
        if not os.path.isfile(full):
            full = os.path.join(WEBGUI_DIR, "index.html")
            if not os.path.isfile(full):
                return self.send_json(
                    {"error": "webgui files not found",
                     "detail": "copy the static WebGUI folder into 'webgui/' "
                               "next to gateway.py"}, 404)
        ext = os.path.splitext(full)[1].lower()
        ctype = MIME_TYPES.get(ext, "application/octet-stream")
        with open(full, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if ctype.startswith(("image/", "font/", "text/css", "application/javascript")):
            self.send_header("Cache-Control", "public, max-age=3600")
        self.end_headers()
        self.wfile.write(data)

    # -- relay to DCS -------------------------------------------------------------

    def resolve_instance(self):
        """Which DCS instance to relay to?
        1. the 'dcs_inst' cookie (set by the instance picker)
        2. the single configured instance
        3. None -> error"""
        name = self.parse_cookies().get(INSTANCE_COOKIE)
        instances = list_instances()
        if name:
            for inst in instances:
                if inst["name"] == name:
                    return inst
        if len(instances) == 1:
            return instances[0]
        return None

    def handle_relay(self, method):
        user = self.current_user()
        if not user:
            if method == "POST":
                return self.send_json({"error": "unauthorized"}, 401)
            return self.redirect("/login")

        inst = self.resolve_instance()
        if not inst:
            return self.send_json(
                {"error": "no_instance",
                 "detail": "no instance selected or several instances configured: "
                           "pick one from the gateway home page"}, 400)

        length = int(self.headers.get("Content-Length", 0) or 0)
        if length > 32 << 20:
            return self.send_json({"error": "too_large"}, 413)
        body = self.rfile.read(length) if length else b""
        headers = {}
        for name, value in self.headers.items():
            if name.lower() == "content-type":
                headers["content-type"] = value

        status, ctype, payload = relay_to_dcs(
            inst["host"], inst["port"], method, self.path, headers, body)

        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt, *args):
        sys.stderr.write("[gateway] %s %s\n" % (self.client_ip(), fmt % args))


# ----------------------------------------------------------------------------
# main
# ----------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="DCS WebGUI Gateway")
    parser.add_argument("--host", default="127.0.0.1",
                        help="bind address (keep 127.0.0.1 behind nginx)")
    parser.add_argument("--port", type=int, default=8770, help="listen port")
    args = parser.parse_args()

    if not os.path.isdir(WEBGUI_DIR):
        print("[gateway] WARNING: '%s' not found." % WEBGUI_DIR)
        print("[gateway]          copy the static WebGUI folder there (as 'webgui/').")

    db_init()
    ensure_admin_user()

    server = ThreadingHTTPServer((args.host, args.port), GatewayHandler)
    print("[gateway] listening on http://%s:%d" % (args.host, args.port))
    print("[gateway] webgui files: %s" % WEBGUI_DIR)
    print("[gateway] database:    %s" % DB_PATH)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[gateway] bye")


if __name__ == "__main__":
    main()