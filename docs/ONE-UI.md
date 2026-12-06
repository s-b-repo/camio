# One UI

Camio has **one** front end: the web workbench in `crates/camio-web`
(`ui.html`, `ui.css`, `ui.js`, embedded into the binary with `include_bytes!`).

There are two ways to open it:

| Command | What it does |
|---|---|
| `camio ui --addr 127.0.0.1:8787` | Serves it on a stable address for your own browser. |
| `camio app` | Same server on an ephemeral loopback port, opened in a native app window (managed Camoufox kiosk window when installed, otherwise it prints the URL). |

Both go through `camio_web::serve_with_url`. `camio app` exists because a
toolbar-less window feels like a desktop app; it is *not* a second UI to keep in
sync. There is exactly one thing to edit.

## Why

Two front ends drift. Every capability had to be written twice, and each half
rotted in a different way: the native app had `_ => unreachable!()` dispatch
arms and silently-dropped store writes, while the web side had its own store
paths. One UI removes the class of bug where a feature exists in one place and
not the other — which is also why `crates/camio-web/src/ui.js` and the Rust API
surface are the only place UI work belongs now.

## Checking which UI you are looking at

`/api/meta` reports digests of the *embedded* assets, so a mismatch between what
you see and what is on disk is answerable:

```bash
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8787/api/meta | jq .ui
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
| Recon (attack surface) | `POST /api/recon` |
| Analyze JS | `POST /api/analyzejs` |
| Auth macros | `POST /api/macros`, `POST /api/macro_run` |
| Library | `POST /api/library/saved`, `/queries`, `/save`, `/unsave`, `/query`, `/query/delete` |
| Browser / profiles | `GET /api/browser/status`, `GET /api/browser/profiles`, `POST /api/browser/launch` |
| Plugins | `GET /api/plugins`, `POST /api/plugins/run` |
| Team (camio-pro) | `GET /api/team`, `POST /api/team/discover`, `/api/team_sync` |
| Scope rules (live) | `GET /api/scope_rules`, `POST /api/scope_rules` (`list`/`add`/`remove`) |
| Intercepting proxy | `GET /api/proxy`, `POST /api/proxy` (`start`/`stop`/`intercept`), `GET|POST /api/proxy/queue`, `POST /api/proxy/ca` |
| OAST collector | `GET /api/oast`, `POST /api/oast` (`start`/`stop`/`mint`), `GET|POST /api/oast/interactions`, `GET /api/oast/persisted` |
| Projects (registry) | `GET /api/projects`, `POST /api/projects` (`create`/`open`/`rename`/`delete`) |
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

## One scope, read the same way

The launch flags build a *seed* scope (`WebConfig::scope`). Every request decides
against the **live** scope (`ScopeLive`), which the durable rules in
`scope_rules.json` fill and the Scope surface edits while the server runs. Both
halves of an action — the gate *and* the send — read the same live handle, so a
rule the operator removes cannot be visible to the gate and invisible to the
socket. `camio-web/src/tests::active_handlers_answer_to_the_live_scope_not_the_launch_seed`
is the regression for that invariant, and it fails if any handler reverts to the
seed.

`camio-app` (egui) is kept as a workspace member so its tests keep running, but
`camio app` no longer launches it and `camio-cli` no longer depends on it. It is
a reference implementation for these surfaces, not a second UI.
