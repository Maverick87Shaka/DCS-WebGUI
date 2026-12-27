# DCS WebGUI Gateway

An autonomous wrapper for the **DCS World Dedicated Server WebGUI**. It exposes the control panel (missions, players, chat, log, and start/stop/pause) over LAN or WAN with **authentication, user management, and support for multiple DCS instances** on the same machine.

```
browser (LAN/WAN) --HTTP/HTTPS--> nginx (reverse proxy, TLS)
                                        |
                                        v
                                 gateway.exe  (auth + static WebGUI + relay)
                                        |
                                        v
                                 DCS_server.exe (127.0.0.1:8088 ...)
```

## How it works

- The official WebGUI communicates with the DCS server through **AES-128-CBC** requests (`POST /encryptedRequest`). Encryption is end-to-end between the browser and `DCS_server.exe`: **the gateway never decrypts it**; it only performs an authenticated relay. Copy the static files from your own DCS installation into `webgui/`; they are not included in this repository.
- The webgui built into `DCS_server.exe` rejects requests that do not originate from localhost (HTTP 422). For this reason, the gateway **must run on the same machine as the DCS server** and forward requests to `127.0.0.1:<webgui_port>`.
- Logins, sessions, and users are stored in **SQLite** (`gateway.db`, created on first startup). Passwords are hashed with PBKDF2-SHA256.
- **DCS instances** (name + host + webgui port) are managed from the web configuration page. Add one entry for each DCS server. When multiple instances are configured, the sign-in page asks which server to control.

## Requirements

- **No runtime to install**: the gateway is a **single Go binary** (`gateway.exe` for Windows, `gateway-linux` for Linux) with embedded SQLite (pure-Go driver, no CGO). Just copy and run it.
- **Portable nginx** (zip from [nginx.org](https://nginx.org/download/) — extract and run on Windows without installation)

## Copy the WebGUI files from your DCS installation

The `webgui/` directory is intentionally empty in the repository and release package. The static WebGUI files are third-party Eagle Dynamics assets and are not redistributed here.

On the machine where DCS is installed, locate the dedicated server's WebGUI static files (commonly in the dedicated server installation's `WebGUI` directory). Copy their contents into the gateway's `webgui/` directory next to the executable. The required entry point is `webgui/index.html`; its relative references also require `js/app.js`, `styles.css`, and the relevant `images/`, `fonts/`, and `lang/` assets from the same installation.

Do not copy files from an unknown or unverified source, and do not upload your DCS installation or `gateway.db` to a public repository. You are responsible for complying with Eagle Dynamics' license terms; the gateway's MIT license does not apply to those third-party assets.

## Installation (5 minutes)

1. Copy this `gateway/` directory wherever you prefer, on the DCS server machine. It should contain:
   - `gateway.exe` (Windows) or `gateway-linux` (Linux) — the binary; alternatively, build it from `main.go` with `go build -ldflags "-s -w"`
   - `webgui/` — populated with the static WebGUI files copied from your own DCS installation as described above
   - `nginx/nginx.conf`
2. Download the nginx zip: <https://nginx.org/download/nginx-1.31.11.zip> and extract it (for example, to `C:\nginx`).
3. Copy `gateway\nginx\nginx.conf` **over** `C:\nginx\conf\nginx.conf` (the file is commented and identifies the only two settings you need to change: HTTP/HTTPS ports).
4. Start the gateway:
   ```
   gateway.exe
   ```
   On first startup it creates `gateway.db` (next to the executable) and the **admin / admin** user → **change the password immediately** at `http://127.0.0.1:8770/admin/users`.
5. Start nginx from its directory: `nginx.exe` (Windows) or `./nginx` (Linux). Reload the configuration with `nginx.exe -s reload`.
6. Open `http://<dcs-machine-ip>:8080` in your browser → log in → configure DCS instances under **DCS instances** (port = server's `webgui_port`, default 8088; see `autoexec.cfg`) → connect.

## Navigation

Administrator pages share a navigation bar with **Home**, **DCS instances**, and **Users**. The home page lists configured DCS instances and provides a **Start WebGUI** link when one instance is available. Non-administrator users see only Home and Logout.

The first-time setup redirects are preserved: an administrator with the default password and no instances is sent to **Users** to change the password, then to **DCS instances** to add servers.

## Logging configuration

The gateway reads `gateway.json` next to the executable by default. The file is optional; if it is missing or invalid, the gateway uses `info`.

```json
{
  "logLevel": "info"
}
```

Available levels:

- `off`: disable gateway log messages
- `error`: show relay and connection errors
- `warn`: show errors, warnings, and missing-instance diagnostics
- `info` (default): show startup information and warnings
- `debug`: show all diagnostics, including HTTP requests, relay destinations, instance selection, and bundle normalization

To use another file, start the gateway with `gateway.exe --config /path/to/gateway.json`. Logs are written to the console/stderr. No cookies or encrypted payloads are logged.

## Reference ports

| Component | Default port | Where to change it |
|---|---|---|
| nginx HTTP | 8080 | `nginx/nginx.conf` (`listen`) |
| nginx HTTPS | 8443 | `nginx/nginx.conf` (commented block) |
| gateway | 8770 | `gateway.exe --listen 127.0.0.1:PORT` |
| DCS webgui | 8088 | `autoexec.cfg` (`webgui_port`) + "DCS instances" page |

## HTTPS (recommended for WAN)

The `nginx.conf` file contains a ready-to-use but commented HTTPS server block, with instructions for generating a self-signed certificate using OpenSSL (two command lines). In short:

```powershell
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 ^
    -keyout certs\gateway.key -out certs\gateway.crt -subj "/CN=DCS-WebGUI-Gateway"
```

Then uncomment the `listen 8443 ssl` block and, optionally, comment out the plain HTTP block.

## Users and roles

- **admin**: manages users and DCS instances (`/admin/users`, `/admin/instances`)
- **operator**: uses the WebGUI (full server control)
- **viewer**: can open the WebGUI; relay access may be restricted in the future

Everything can be managed from `/admin/users` (creation, disable/enable, password changes, deletion). Login includes brute-force throttling (10 attempts / 5 minutes per IP).

## Security notes

- Keep `gateway.exe` listening only on `127.0.0.1` (default) and let nginx expose it: nginx acts as the front proxy.
- For WAN access, use HTTPS and/or restrict allowed IP addresses in `nginx.conf` (`allow`/`deny`).
- DCS command encryption uses a public key embedded in the WebGUI itself: it is not a secret. This simply clarifies that the gateway does not touch the payloads. The actual security boundary is the gateway login.
- `gateway.db` contains users and sessions: do not share it; back it up if needed.
- The WebGUI files are not included in this repository or release. Copy them only from your own licensed DCS installation and follow Eagle Dynamics' redistribution terms.

## Building (for custom builds)

Only [Go](https://go.dev/dl/) (1.25+) is required:

```
# Windows (build for the Windows DCS machine)
go build -ldflags "-s -w" -o gateway.exe .

# Linux
GOOS=linux GOARCH=amd64 go build -ldflags "-s -w" -o gateway-linux .
```

Dependencies (`go-sqlite`, a pure-Go driver, and `golang.org/x/crypto`) are downloaded automatically by `go mod tidy` and **statically linked**: the resulting executable needs nothing else — no Python, no Visual C++ runtime, and no CGO.

## Running as a service (optional)

- **Windows**: Task Scheduler → "At log on" with `C:\path\to\gateway\gateway.exe`, or use [nssm](https://nssm.cc/) to turn it into a service.
- **Linux**: minimal systemd unit:
  ```
  ExecStart=/opt/dcs-gateway/gateway-linux
  ```
