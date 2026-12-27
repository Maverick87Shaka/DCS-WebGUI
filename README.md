# DCS-WebGUI

[![Release](https://img.shields.io/github/v/release/Maverick87Shaka/DCS-WebGUI)](https://github.com/Maverick87Shaka/DCS-WebGUI/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Control panel for the DCS World Digital Combat Simulator dedicated server**, with an **autonomous gateway** that exposes it on LAN/WAN with authentication, user management, and multi-instance support — without installing any runtime: two zip archives (nginx + gateway), and you're ready to go.

## Overview

The static control panel for the **DCS World Dedicated Server** (missions, players, chat, log, start/stop/pause, and settings) communicates with `DCS_server.exe` through **AES-128-CBC-encrypted** requests to `POST /encryptedRequest` (webgui port, default **8088**). The webgui built into `DCS_server.exe` **rejects requests that do not originate from localhost** (HTTP 422).

The [`WebGUI/`](WebGUI/) and [`gateway/webgui/`](gateway/webgui/) directories are intentionally empty placeholders. Copy the static WebGUI files from your own DCS installation into them as described below; these third-party files are not included in this repository.

The [`gateway/`](gateway/) directory solves this problem with a small program that runs **on the same machine as the DCS server** and acts as an authenticated bridge between the browser (LAN/WAN) and the server.

```
browser (LAN/WAN) --HTTP/HTTPS--> nginx (reverse proxy, TLS)
                                         |
                                         v
                                  gateway  (login + SQLite users + relay)
                                         |
                                         v
                                  DCS_server.exe  127.0.0.1:8088 ...
```

The gateway **never decrypts commands**: AES encryption remains end-to-end between the WebGUI page and `DCS_server.exe`. The gateway only authenticates the user and relays the encrypted payload.

## Features

- 🔐 **Authentication** with login, sessions, and users stored in **SQLite** (PBKDF2-SHA256 password hashes), plus brute-force throttling
- 👥 **Web-based user management** (create, disable/enable, delete, and `admin` / `operator` / `viewer` roles)
- 🖥 **Multiple DCS instances on the same machine**: each server has a name, host, and webgui port configured from the administration page, with an instance picker when signing in
- 🌐 **LAN/WAN exposure** through portable nginx (official zip, no installation), with a ready-to-use HTTPS block (self-signed certificate in two commands)
- 📦 **No runtime dependencies**: the gateway is a **single binary** (Go, embedded SQLite, no runtime or DLLs) for Windows, Linux, and macOS
- 🕶 **Original WebGUI files remain on your DCS installation**: copy them into the placeholder directories; the gateway normalizes only its served responses

## Quick installation (release package)

1. Download the latest release: **[DCS-WebGUI-Gateway-v1.0.0-windows.zip](https://github.com/Maverick87Shaka/DCS-WebGUI/releases/latest)** and extract it (for example, to `C:\dcs-gateway`). Copy the static WebGUI files from your DCS installation into the release's empty `webgui/` directory, as described in [`gateway/README.md`](gateway/README.md#copy-the-webgui-files-from-your-dcs-installation).
2. Download portable nginx: <https://nginx.org/download/nginx-1.31.11.zip>, extract it to `C:\nginx`, and **overwrite** `C:\nginx\conf\nginx.conf` with the release's `nginx\nginx.conf`. The file is commented: it identifies the settings you need to change (HTTP/HTTPS ports).
3. Start the gateway: double-click `gateway.exe` (or run `gateway.exe` from a command prompt).
4. Open `http://127.0.0.1:8770/admin/users` and **change the initial `admin / admin` password**.
5. Start nginx (`cd C:\nginx` → `start nginx`) and open `http://<dcs-server-ip>:8080`.
6. Log in → **DCS instances** → add your instance (Host `127.0.0.1`, Port = the server's `webgui_port`, default 8088) → return to the home page, select the instance, and control the server.

Full instructions are in [`gateway/README.md`](gateway/README.md) and the release's `INSTALL.txt`.

## Logging configuration

The gateway reads an optional `gateway.json` file next to the executable. If the file is missing or invalid, it uses `info`.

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
- `debug`: show HTTP requests, relay destinations, instance selection, and WebGUI bundle normalization

To use another file, start the gateway with `gateway.exe --config /path/to/gateway.json`. Logs are written to the console/stderr. Cookies and encrypted payloads are not logged.

The gateway pages share a **Home**, **DCS instances**, and **Users** navigation bar for administrators. The home page also provides a **Start WebGUI** link when an instance is available.

## Building from source

Only [Go 1.25+](https://go.dev/dl/) is required:

```bash
cd gateway
go mod tidy
go build -ldflags "-s -w" -o gateway.exe .                      # Windows
GOOS=linux GOARCH=amd64 go build -ldflags "-s -w" -o gateway-linux .  # Linux
```

Dependencies (`glebarez/go-sqlite`, a pure-Go driver, and `golang.org/x/crypto`) are statically linked, producing a self-contained executable.

## Repository layout

```
├── WebGUI/                  empty placeholder; copy your local DCS WebGUI files here
├── gateway/
│   ├── main.go              gateway source (Go)
│   ├── main_test.go         gateway regression tests
│   ├── go.mod, go.sum       Go module metadata
│   ├── webgui/              empty placeholder for your local DCS WebGUI files
│   ├── nginx/nginx.conf     commented reverse-proxy configuration (HTTP ready, optional HTTPS)
│   └── README.md            complete gateway documentation
├── LICENSE                  MIT license
└── README.md                this file
```

## Security notes

- The gateway listens **only on `127.0.0.1`**: nginx exposes it on the LAN/WAN. Do not open port 8770 on the router.
- For WAN access use **HTTPS** (the block is already prepared in `nginx.conf`) and/or restrict IP addresses with `allow`/`deny`.
- DCS command encryption uses a public key embedded in the WebGUI itself: it is not a secret. The actual security boundary is the **gateway login**.
- `gateway.db` (users and sessions) is created next to the executable on first start: do not share it.

## Roadmap (ideas)

- [ ] GitHub Action to compile and attach binaries to each release tag
- [ ] `viewer` role with read-only relay access
- [ ] Administrative/access logging in the gateway
- [ ] Notifications (for example, Telegram/Discord) for server start/stop events

## License

The gateway source is distributed under the MIT license in [LICENSE](LICENSE). The DCS WebGUI files are third-party Eagle Dynamics assets and are **not included** in this repository or its release package. You are responsible for obtaining them from your own licensed DCS installation and for complying with Eagle Dynamics' terms. The MIT license does not apply to those third-party files.
