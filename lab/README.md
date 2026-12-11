# Camio VM Test Lab

Self-contained Alpine Linux QEMU/KVM virtual machine hosting the multi-vulnerability **AcmeLab** web & WebSocket target (`lab/app.py`) for real end-to-end testing of Camio.

## Included Target Surfaces

- **Active & Passive Web Vulns**: Error SQLi (`/item?id=1`), Reflected XSS (`/search?q=camio`), SSTI (`/greet?name={{7*7}}`), Path Traversal (`/download?file=readme.txt`), Open Redirect (`/redirect?next=/account`), CRLF Injection (`/lang?set=en`), Host Header Injection (`/reset`), CORS Misconfiguration (`/api/profile`), HTTP Methods / TRACE / PUT (`/admin`), and Blind SSRF (`/fetch?url=...` calling host OAST over `10.0.2.2`).
- **Clickjacking**: Vulnerable `/account` (no framing protection) vs `/protected` (`X-Frame-Options: DENY` + `CSP frame-ancestors 'none'`).
- **Passive Info & API Leaks**: `/api/debug/user` (PII/keys), `/static/app.js` (JS secrets + endpoints), `/.env`, `/.git/config`, `/openapi.json`, `/graphql`, weak JWT (`/api/token`), low-entropy session tokens (`/tokens`), missing security headers, banner disclosure.
- **Sessions & WebSockets**: Cookie login (`/login` -> `/me`), WebSocket upgrade (`/ws`).

## Usage

```bash
# 1. Start the Alpine QEMU VM (forwards VM :8080 -> 127.0.0.1:8880)
./lab/start-vm.sh

# 2. Run the automated Camio VM benchmark suite
./lab/run-benchmark.sh

# 3. Explore interactively in the Web UI (port 777) or Native GUI
camio ui --addr 127.0.0.1:777 --db /tmp/camio-vm.db --allow-private --allow-active --scope-include 'req.host.eq:"127.0.0.1"'
camio-app --db /tmp/camio-vm.db --allow-private --allow-active --scope-include 'req.host.eq:"127.0.0.1"'

# 4. Stop the VM
./lab/stop-vm.sh
```
