# DCS-WebGUI

[![Release](https://img.shields.io/github/v/release/Maverick87Shaka/DCS-WebGUI)](https://github.com/Maverick87Shaka/DCS-WebGUI/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**WebGUI per il Dedicated Server di DCS World Digital Combat Simulator**, con un **gateway autonomo** che la espone in LAN/WAN con autenticazione, gestione utenti e supporto a più istanze — il tutto senza installare nulla: due zip (nginx + gateway) e si parte.

> 🇮🇹 La documentazione principale è in italiano; in fondo alla pagina trovi la [English summary](#english-summary).

---

## Cos'è

La cartella [`WebGUI/`](WebGUI/) contiene la pagina di controllo statica per il **DCS World Dedicated Server** (missions, players, chat, log, start/stop/pause, settings). Di per sé è una SPA che si apre localmente, ma parla con `DCS_server.exe` tramite richieste **AES-128-CBC** verso `POST /encryptedRequest` (porta webgui, default **8088**) — e il webgui di `DCS_server.exe` **rifiuta le richieste che non arrivano da localhost** (HTTP 422).

Questo repository risolve il problema con la cartella [`gateway/`](gateway/): un piccolo programa che gira **sulla stessa macchina del server DCS** e fa da ponte autenticato tra il browser (LAN/WAN) e il server.

```
browser (LAN/WAN) ──HTTP/HTTPS──▶  nginx (reverse proxy, TLS)
                                         │
                                         ▼
                                  gateway  (login + utenti SQLite + relay)
                                         │
                                         ▼
                                  DCS_server.exe  127.0.0.1:8088 ...
```

Il gateway **non decifra mai** i comandi: la cifratura AES resta end-to-end tra la pagina WebGUI e `DCS_server.exe`. Il gateway si limita ad autenticare l'utente e a relayare il payload cifrato.

## Funzionalità

- 🔐 **Autenticazione** con login, sessioni e utenti salvati in **SQLite** (password PBKDF2-SHA256), throttle anti-brute-force
- 👥 **Gestione utenti** via web (creazione, disable/enable, cancellazione, ruoli `admin` / `operator` / `viewer`)
- 🖥 **Supporto a più istanze DCS** sulla stessa macchina: ogni server ha nome + host + porta webgui configurabili dalla pagina di configurazione, con selettore all'ingresso
- 🌐 **Esposizione LAN/WAN** tramite nginx portable (zip ufficiale, zero installazione), con blocco HTTPS pronto (certificato self-signed in 2 comandi)
- 📦 **Nessuna dipendenza da installare**: il gateway è un **singolo binario** (Go, SQLite incorporato, no runtime, no DLL) — Windows, Linux e macOS
- 🕶 **WebGUI ufficiale intatta**: i file statici non vengono modificati, il gateway li serve così come sono

## Installazione (versione pronta)

1. Scarica l'ultima release: **[DCS-WebGUI-Gateway-v1.0.0-windows.zip](https://github.com/Maverick87Shaka/DCS-WebGUI/releases/latest)** e estraila (es. `C:\dcs-gateway`)
2. Scarica la zip portable di nginx (<https://nginx.org/download/nginx-1.31.11.zip>), estraila in `C:\nginx` e **sovrascrivi** `C:\nginx\conf\nginx.conf` con `nginx\nginx.conf` della release (il file è commentato: indica le uniche cose da cambiare, porte HTTP/HTTPS)
3. Avvia il gateway: doppio click su `gateway.exe` (o da prompt: `gateway.exe`)
4. Apri `http://127.0.0.1:8770/admin/users` e **cambia la password** dell'utente iniziale `admin / admin`
5. Avvia nginx (`cd C:\nginx` → `start nginx`) e apri `http://<ip-del-server-DCS>:8080`
6. Login → **DCS instances** → aggiungi la tua istanza (Host `127.0.0.1`, Port = `webgui_port` del server, default 8088) → torna alla home, seleziona l'istanza e controlla il server

Dettagli completi in [`gateway/README.md`](gateway/README.md) e nell'`INSTALL.txt` della release.

## Compilatione dal sorgente

Serve solo [Go 1.25+](https://go.dev/dl/):

```bash
cd gateway
go mod tidy
go build -ldflags "-s -w" -o gateway.exe .        # Windows
GOOS=linux GOARCH=amd64 go build -ldflags "-s -w" -o gateway-linux .   # Linux
```

Le dipendenze (`glebarez/go-sqlite` pure-Go, `golang.org/x/crypto`) sono staticamente linkate: l'eseguibile risultante è autonomo.

## Struttura del repository

```
├── WebGUI/              pagina statica originale (index.html, js/app.js, styles.css, ...)
├── gateway/
│   ├── main.go          sorgente del gateway (Go, ~900 righe, una pagina)
│   ├── go.mod, go.sum
│   ├── webgui/          copia della WebGUI servita dal gateway
│   ├── nginx/nginx.conf config reverse proxy commentata (HTTP pronta, HTTPS opzionale)
│   └── README.md        documentazione completa del gateway
└── README.md            questo file
```

## Note di sicurezza

- Il gateway ascolta **solo su `127.0.0.1`**: è nginx a esporlo in LAN/WAN. Non aprire la porta 8770 sul router.
- Per l'accesso da WAN usa **HTTPS** (blocco già pronto nel `nginx.conf`) e/o restringi gli IP con `allow/deny`.
- La cifratura dei comandi DCS usa una chiave pubblica (embedded nella WebGUI stessa): non è un segreto — la sicurezza reale è il **login del gateway**.
- `gateway.db` (utenti e sessioni) viene creato accanto all'eseguibile al primo avvio: non condividerlo.

## Roadmap (idee)

- [ ] GitHub Action per compilare e allegare i binari a ogni tag
- [ ] Ruolo `viewer` con relay in sola lettura
- [ ] Log degli accessi/amminstrazioni nel gateway
- [ ] Notifiche (es. Telegram/Discord) per start/stop del server

## English summary

**DCS-WebGUI** is the static control panel for the DCS World Dedicated Server plus an **autonomous gateway** that exposes it on LAN/WAN with authentication, SQLite-backed user management, and multi-instance support — no installation needed: two zips (portable nginx + a single self-contained Go binary) and you're done.

The gateway runs **on the same machine as `DCS_server.exe`** (whose built-in webgui only accepts localhost requests), authenticates browsers via login/session cookies, and relays the AES-encrypted control payloads **end-to-end without ever decrypting them**. Each DCS server instance gets a name + host + webgui port configured from the web admin page; multiple instances on one machine are supported with an instance picker at login.

Download the latest release zip (contains `gateway.exe` for Windows plus Linux/macOS binaries, the static WebGUI files, and a commented nginx reverse-proxy config with optional HTTPS), follow `INSTALL.txt`, and you're live. Full docs in [`gateway/README.md`](gateway/README.md).

## Licenza

MIT — vedi [LICENSE](LICENSE). La WebGUI originale è opera di Eagle Dynamics; i file statici in `WebGUI/` sono distribuiti come forniti.