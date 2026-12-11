# One UI & Native Parity

Camio exposes its complete workbench across two graphical interfaces powered by the exact same core crates, SQLite store, scope rules, and policy gates:

1. **Local Web Workbench (`camio-web`)** — embedded `ui.html`, `ui.css`, `ui.js` (compiled into `camio` via `include_bytes!`).
2. **Native Desktop Workbench (`camio-app`)** — pure-Rust egui/eframe desktop app (`camio native` or standalone `camio-app`).

## Entry points

| Command | What it does |
|---|---|
| `camio ui` | Serves the browser workbench on **`http://127.0.0.1:777`** by default (override with `--addr` or `--port`). |
| `camio app` | Starts the web workbench on an ephemeral loopback port and opens it in a toolbar-less browser window (`Camoufox::find_or_system` when installed, otherwise prints the URL). |
| `camio native` (or `camio-app`) | Launches the standalone native egui/eframe desktop workbench with full CLI / `camio.toml` workspace support, filterable left tools rail, tabbed Repeater, Inspector Quick Decode, Session Cookie Jar, and in-process Match & Replace proxy rules. |

> **Port 777 on Linux:** Binding ports `< 1024` requires `CAP_NET_BIND_SERVICE` (or root). Either grant the capability once (`sudo setcap cap_net_bind_service=+ep $(which camio)`), lower the unprivileged port floor (`sudo sysctl -w net.ipv4.ip_unprivileged_port_start=777`), or pass `--addr 127.0.0.1:8787` / `--port 8787`.

## Checking which UI you are looking at

`/api/meta` reports digests of the *embedded* assets, so a mismatch between what you see and what is on disk is answerable:

```bash
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:777/api/meta | jq .ui
```

Compare against `sha256sum crates/camio-web/src/ui.{css,js,html}` (the digest is
FNV-1a/64, not SHA-256 — it is an identity check, not a security hash).
A stale `target/release/camio` is the usual cause of a mismatch: rebuild with
`cargo build --release`.

## Surfaces

Every capability is a web endpoint. The panes are in `ui.js`; the routes are in
`crates/camio-web/src/lib.rs`, one `fn` per surface so each is unit-testable
without a socket.

| Surface | Endpoints |
|---|---|
| Recon (attack surface & Clickjacking) | `POST /api/recon`, `POST /api/attack_surface`, `POST /api/clickjack_poc` |
| Repeater & Snippets | `POST /api/send`, `POST /api/snippet`, `GET\|POST /api/session` |
| Discover & Fuzz | `POST /api/discover`, `POST /api/ws_discover`, `POST /api/fuzz_plan`, `POST /api/fuzz_run` |
| Analyze JS | `POST /api/analyzejs` |
| Auth macros | `POST /api/macros`, `POST /api/macro_run` |
| Library | `POST /api/library/saved`, `/queries`, `/save`, `/unsave`, `/query`, `/query/delete` |
| Browser / profiles | `GET /api/browser/status`, `GET /api/browser/profiles`, `POST /api/browser/launch` |
| Plugins | `GET /api/plugins`, `POST /api/plugins/run` |
| Team (camio-pro) | `GET /api/team`, `POST /api/team/discover`, `/api/team_sync` |
| Intercepting proxy | `GET /api/proxy`, `POST /api/proxy` (`start`/`stop`/`intercept`), `GET|POST /api/proxy/queue`, `POST /api/proxy/ca` |
| OAST collector | `GET /api/oast`, `POST /api/oast` (`start`/`stop`/`mint`), `GET|POST /api/oast/interactions`, `GET /api/oast/persisted` |
| Projects (registry) | `GET /api/projects`, `POST /api/projects` (`create`/`open`/`rename`/`delete`) |
| Scope rules (live) | `GET /api/scope_rules`, `POST /api/scope_rules` (`list`/`add`/`add_target`/`remove`) |
| Full assessment (target sweep) | `POST /api/assessment` |
| Execution policy | `GET /api/policy`, `POST /api/policy` (`get`/`set`) |
| Backup & verify | `POST /api/backup` (`backup`/`open`), `POST /api/verify_bundle` |
| Durable tasks | `GET /api/tasks` |
| Fingerprint policy | `POST /api/fingerprint` (`show`/`random`; `user-js`/`camoufox`/`json`) |
| User-Agent pool | `POST /api/useragent` (`family` filter, per-entry metadata) |
| Payload database | `POST /api/payloads` (packs + categories, and `category`/`limit` for a category's full contents) |
| AI assistant | `POST /api/copilot` (`copilot`/`attack-plan`/`payload-mutations`/`triage`/`waf-bypass`/`camioql`/`chat`, with `provider`/`model`) |

### Notes on the risky ones

- **Plugins run an arbitrary command with the operator's privileges.** That is
  the documented trust model: a plugin runs only when the operator names one and
  confirms, discovered solely from the configured plugins directory (never a
  caller-supplied path), and the UI shows the exact command before running it.
  The session token is the only thing standing in front of that call, which is
  why `camio ui` stays loopback-only.
- **Starting the proxy or the OAST collector opens a listening socket**, which
  the CLI does implicitly (running the command *is* the decision). Over HTTP it
  is explicit: both require `confirm:true`, and the refusal names what sending
  that back will actually do.
- **A sealed backup never names a file.** `POST /api/backup` returns the bytes
  base64-encoded for the browser to download, and the passphrase comes from
  `$CAMIO_BACKUP_PASSPHRASE` — never the request body, where it would land in
  logs. The plaintext only ever exists inside the process.
- **A retest that gets no answer refuses to mark a finding fixed.** "Nothing
  fired" and "nothing was asked" are different answers, and only one of them is
  evidence.
- **`/api/browser/launch` runs the same scope/SSRF guard as `camio send`.** A
  blocked or out-of-scope URL is refused before the browser starts. The profile
  name is validated with `Path::file_name()` — `.`/`..` and any separator are
  refused before the browser is even located — so a profile cannot escape the
  profiles root.
- **Saved-query names are plain labels.** The store rejects separators and
  control characters; the name is bound as a parameter, never concatenated.
- **Macros require an explicit confirm**, and every step is scope + policy
  gated before the first request is sent, exactly as on the CLI.

## Putting a target in scope tests it

Both front ends treat *adding a target* as the start of a test, not as a
configuration step that ends at a saved rule. The Scope surface's primary field
takes a host as an operator has it — `golecloud.co.za`, or a full URL, wildcard,
IP, or CIDR block — and the **same** normalizer
(`camio_core::normalize_target_input`) compiles it into a boundary-safe CamioQL
include rule on both ends, so `example.com` cannot mean "match this host" on the
desktop and "match any host containing this string" in the browser.

Adding an include rule then starts a **full assessment** of that target
immediately: recon, every active check, a bounded same-origin crawl with those
checks on each page, and the optional stack-recommended fuzz. It is the same
chain as `camio autopilot --crawl --fuzz`, over HTTP or on the desktop, and the
authorization it runs under is the one the operator just gave — the host is in
scope, and the workspace's active-testing posture is still checked:

- every probe is re-decided against the **live** scope, so removing the rule
  mid-sweep stops the sweep;
- a workspace with active testing off gets a refusal that *offers the toggle*
  (`POST /api/policy`) rather than one that names a launch flag it cannot press;
- a target the guard blocks (loopback, private, link-local, metadata) is not
  made sendable by an include rule — the guard runs first and always wins.

## One scope, read the same way

The launch flags build a *seed* scope (`WebConfig::scope`). Every request decides
against the **live** scope (`ScopeLive`), which the durable rules in
`scope_rules.json` fill and the Scope surface edits while the server runs. Both
halves of an action — the gate *and* the send — read the same live handle, so a
rule the operator removes cannot be visible to the gate and invisible to the
socket. `camio-web/src/tests::active_handlers_answer_to_the_live_scope_not_the_launch_seed`
is the regression for that invariant, and it fails if any handler reverts to the
seed.

The native desktop app (`crates/camio-app`, invoked via `camio-app` or `camio native`) shares `camio_store::ScopeLive`, `camio-request::session::SessionJar`, `camio_automate::cluster_results`, `camio_scan::browser_audit`, and all 62 parity surfaces so both UIs stay feature-aligned.
