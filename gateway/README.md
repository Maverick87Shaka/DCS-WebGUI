# DCS WebGUI Gateway

Wrapper autonomo per la WebGUI del **DCS World Dedicated Server**: espone il
pannello di controllo (missions, players, chat, log, start/stop/pause) su LAN o
WAN, con **autenticazione, gestione utenti e supporto a più istanze DCS**
sulla stessa macchina.

```
browser (LAN/WAN) --HTTP/HTTPS--> nginx (reverse proxy, TLS)
                                        |
                                        v
                                 gateway.exe  (auth + webgui statica + relay)
                                        |
                                        v
                                 DCS_server.exe (127.0.0.1:8088 ...)
```

## Come funziona

- La WebGUI ufficiale (cartella `webgui/`, file statici di Eagle Dynamics)
  communicate col server DCS tramite richieste **AES-128-CBC**
  (`POST /encryptedRequest`). La cifratura è end-to-end tra browser e
  `DCS_server.exe`: **il gateway non la decifra mai**, fa solo da relay
  autenticato.
- Il webgui di `DCS_server.exe` rifiuta le richieste che non arrivano da
  localhost (HTTP 422): per questo il gateway **deve girare sulla stessa
  macchina del server DCS** e inoltrare in `127.0.0.1:<webgui_port>`.
- Login, sessioni e utenti sono salvati in **SQLite** (`gateway.db`,
  creato al primo avvio). Le password sono hashate con PBKDF2-SHA256.
- Le **istanze DCS** (nome + host + porta webgui) si gestiscono dalla pagina
  di configurazione web: aggiungi una voce per ogni server DCS. Con più
  istanze configurate, all'ingresso la pagina chiede quale controllare.

## Requisiti

- **Nessun runtime da installare**: il gateway è un **singolo binario Go**
  (`gateway.exe` per Windows, `gateway-linux` per Linux) con SQLite
  incorporated (driver pure-Go, no CGO). Basta copiarlo ed eseguirlo.
- **nginx portable** (zip di [nginx.org](https://nginx.org/download/) —
  su Windows si scompatta ed esegue, senza installazione)

## Installazione (5 minuti)

1. Copia questa cartella `gateway/` dove preferisci, sulla macchina del
   server DCS. Dentro devonoerci:
   - `gateway.exe` (Windows) o `gateway-linux` (Linux) — il binario; in
     alternativa compila da `main.go` con `go build -ldflags "-s -w"`
   - `webgui/`  ← i file statici della WebGUI (index.html, js/, styles.css,
     images/, fonts/, lang/) — la cartella `WebGUI/` della repo rinominata `webgui`
   - `nginx/nginx.conf`
2. Scarica la zip di nginx: <https://nginx.org/download/nginx-1.31.11.zip>
   e scompattala (es. in `C:\nginx`).
3. Copia `gateway\nginx\nginx.conf` **sopra** `C:\nginx\conf\nginx.conf`
   (il file è commentato: indica le uniche due cose da cambiare, porte
   HTTP/HTTPS).
4. Avvia il gateway:
   ```
   gateway.exe
   ```
   Al primo avvio crea `gateway.db` (accanto all'eseguibile) e l'utente
   **admin / admin** → **cambia subito la password** da
   `http://127.0.0.1:8770/admin/users`.
5. Avvia nginx dalla sua cartella: `nginx.exe` (Windows) oppure `./nginx`
   (Linux). Ricarica la config con `nginx.exe -s reload`.
6. Apri nel browser: `http://<ip-macchina-dcs>:8080` → login → configura le
   istanze DCS in **DCS instances** (porta = `webgui_port` del server,
   default 8088, vedi `autoexec.cfg`) → connect.

## Porte di riferimento

| Componente | Porta default | Dove si cambia |
|---|---|---|
| nginx HTTP | 8080 | `nginx/nginx.conf` (`listen`) |
| nginx HTTPS | 8443 | `nginx/nginx.conf` (blocco commentato) |
| gateway | 8770 | `gateway.exe --listen 127.0.0.1:PORT` |
| DCS webgui | 8088 | `autoexec.cfg` (`webgui_port`) + pagina "DCS instances" |

## HTTPS (consigliato per la WAN)

Nel `nginx.conf` trovi il blocco server HTTPS già pronto ma commentato, con
le istruzioni per generare un certificato self-signed con openssl
(2 righe di comando). In breve:

```
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 ^
    -keyout certs\gateway.key -out certs\gateway.crt -subj "/CN=DCS-WebGUI-Gateway"
```

poi decommenta il blocco `listen 8443 ssl` e (opzionale) commenta il blocco
HTTP in chiaro.

## Utenti e ruoli

- **admin**: gestisce utenti e istanze DCS (`/admin/users`, `/admin/instances`)
- **operator**: usa la WebGUI (controllo completo del server DCS)
- **viewer**: può aprire la WebGUI ma il relay può essere limitato in futuro

Tutto gestibile dalla pagina `/admin/users` (creazione, disable/enable,
cambio password, cancellazione). Il login ha throttle anti-brute-force
(10 tentativi / 5 minuti per IP).

## Note di sicurezza

- Tieni `gateway.exe` in ascolto solo su `127.0.0.1` (default) e lascia che
  sia nginx a esporlo: è lui a fare da front-proxy.
- Per la WAN usa HTTPS e/o restringi gli IP consentiti nel `nginx.conf`
  (`allow/deny`).
- La cifratura dei comandi DCS usa una chiave pubblica (embedded nella
  WebGUI stessa): non è un segreto, serve solo a capire che il gateway non
  tocca i payload. La sicurezza vera è il login del gateway.
- `gateway.db` contiene utenti e sessioni: non condividerlo, fare backup
  se serve.

## Compilazione (per chi preferisce builds proprie)

Serve solo [Go](https://go.dev/dl/) (1.25+):

```
# Windows (da usare sulla macchina DCS Windows)
go build -ldflags "-s -w" -o gateway.exe .

# Linux
GOOS=linux GOARCH=amd64 go build -ldflags "-s -w" -o gateway-linux .
```

Le dipendenze (`go-sqlite` pure-Go e `golang.org/x/crypto`) vengono
scaricate automaticamente da `go mod tidy` e sono **staticamente linkate**:
l'eseguibile risultante non ha bisogno di nulla, non serve Python, non
serve il Visual C++ runtime, non serve CGO.

## Avvio come servizio (opzionale)

- **Windows**: Task Scheduler → "Avvia all'avvio" con
  `C:\percorso\gateway\gateway.exe`, oppure [nssm](https://nssm.cc/)
  per trasformarlo in servizio.
- **Linux**: unit systemd minima:
  ```
  ExecStart=/opt/dcs-gateway/gateway-linux
  ```