# Camio feature reference

Every capability Camio ships today, grouped by workflow. Each entry names the
**crate** that implements it, the **CLI command**, and the **native-app surface**
where present. All tool traffic goes through the fingerprint-matched engine, is
scope-decided and policy-gated, and is captured to one SQLite store.

> Authorized use only. Reads are free; sends require in-scope + `--confirm`;
> active/destructive checks are off by default.

---

## 1. Identity: engine, fingerprint & stealth

| Capability | Crate | CLI | App surface |
|---|---|---|---|
| **Managed Camoufox engine** — download, unpack, locate, launch a Firefox-fork browser; no Node/Playwright server | `camio-engine` | `camio launch` | Open-browser |
| **Fingerprint policy** — a Chameleon-inspired anti-detection policy rendered to Firefox `about:config` **and** Camoufox engine-level overrides, with consistent **OS personas** (`--os windows\|macos\|linux`) | `camio-core` | `camio fingerprint`, `--os` on traffic cmds | Fingerprint view |
| **Matched request engine** — tool traffic sent through a BoringSSL impersonating client (`wreq`) whose TLS/JA3/JA4 + HTTP/2 fingerprint is pinned to the browser profile; header order/casing preserved on the wire; **parity is measured, not asserted** | `camio-request` | used by every send | Fingerprint view |
| **`stealth` preset** — every anti-detect toggle on (RFP, letterboxing, first-party isolation, canvas/audio/font randomization, WebRTC off, tracking protection, DNT, trimmed referrers, tab-history limits, cookie-banner handling off, tracking-param stripping, speculative fetches off). One definition in `camio_core::fingerprint::Preset`, shared by CLI, web, app, MCP and workflows | `camio-core` | `camio fingerprint --preset stealth` | Profiles & personas |
| **Camio brand & phone-home lockdown** — ~135 stock-Firefox prefs applied to *every* profile (including `off`): no teleping/Normandy/crash-report/first-run/What's-New, a local home page, and every `camoufox.*` build flag off, so the managed browser presents as a stock install rather than a fork. Inspect with `--format brand`; a test keeps the fork baseline in sync | `camio-core` | `camio fingerprint show --format brand` | Profiles & personas |
| **Themed browser chrome** — the app theme's palette is written into the managed browser's `userChrome.css`, so the browser an operator launches wears the GUI's colours (a light theme also flips the browser's form controls) | `camio-app` | — | Profiles & personas |
| **Profiles & personas** — pick the preset, the OS persona or a reproducible seeded-random identity, preview the exact profile it produces, and launch *that* one. The browser and the matched engine share it | `camio-core`, `camio-app`, `camio-web` | `fingerprint`, `launch` | **Profiles** (native + web) |

See [STEALTH.md](./STEALTH.md) for the full Camoufox-feature coverage map and the
honest pref-level vs C++-level limits.

## 2. Intercepting proxy

| Capability | Crate | CLI | App surface |
|---|---|---|---|
| **Scope-gated capture** — a Burp-style HTTP/HTTPS proxy; every request runs the *same* `Scope`/`Policy` path; out-of-scope / SSRF-guarded destinations are refused and recorded | `camio-proxy` | `camio proxy` | Proxy |
| **Match & Replace in-flight** — request rules before the send, response rules after; no header reordering/recasing | `camio-core` + `camio-proxy` | `camio proxy` (+ rules) | Match & Replace |
| **HTTPS two ways** — default **blind-relay** (browser TLS stays end-to-end, fingerprint-true, only host recorded) or `--tls-intercept` **terminate** with Camio's operator-trusted CA (`--export-ca`, neutral `--ca-name`) — honestly tagged fingerprint-changing | `camio-proxy` | `camio proxy --tls-intercept` / `--export-ca` | Proxy (TLS toggle, CA export) |
| **Interactive intercept queue** — pause/edit/drop requests and responses (`QueueInterceptor`) | `camio-proxy` | — | Proxy (Forward/Drop) |
| **WebSocket** — `ws://` upgrades scope-gated, recorded, raw-relayed; `wss://` rides the blind-relay | `camio-proxy` | `camio proxy` | Proxy |
| **Auto-scan** — run the passive scanner on in-scope captures automatically | `camio-proxy` + `camio-scan` | `camio proxy --auto-scan` | Proxy (auto-scan) |

## 3. Scanning

| Capability | Crate | CLI | App surface |
|---|---|---|---|
| **Passive scanner (17 checks)** — security headers, insecure cookies, banner/version disclosure, directory listing, verbose errors, reflected input, CORS, secrets-in-URL, basic-auth-over-HTTP, mixed content, **plus API/JS/web-domain testing**: hard-coded secret leaks (redacted), JS endpoint discovery, exposed Swagger/OpenAPI, GraphQL introspection, source maps, sensitive JSON fields, sensitive path exposure (`.git`/`.env`/…) | `camio-scan` | `camio scan` | Scanner |
| **`analyze_js` helper** — extract secrets + endpoints from any JS blob | `camio-scan` | (via scan / MCP) | Analyze JS |
| **Active scanner (opt-in)** — reflected-XSS, error-based SQLi, open-redirect probes via the matched engine; pure (caller injects a scope/policy-gated sender) | `camio-active` | `camio activescan` | Active scan |
| **Full assessment (`run_sweep`)** — one target, everything: baseline → attack surface → every active check on the seed → bounded same-origin crawl → the same checks on each crawled page → stack-recommended bounded fuzz shared across the seed and every page. Pure (the injected sender is the only network touch), bounded by `max_pages` and the fuzz budget, and reports *why* nothing was found (no baseline ⇒ no synthesized stack; a missing payload pack is named). This is what the Scope surface runs when a target is added, on both GUIs | `camio-active` | `camio autopilot --crawl --fuzz` | Full assessment |
| **Runtime execution policy (web workbench)** — `allow_active` is a live posture behind a lock every handler gates against (seeded from `--allow-active`/`camio.toml`), toggleable from the Scope surface without a restart; every toggle is written to the audit log | `camio-web` (`policy_api`) | `GET /api/policy`, `POST /api/policy` | Scope |
| **CVSS v3.1 scoring** — rank any finding from a CVSS vector (`Finding::apply_cvss`); pure base-metric calculator → score + `Severity` | `camio-core` (`cvss`) | (library / findings) | Findings |

## 4. Attack & fuzzing

| Capability | Crate | CLI | App surface |
|---|---|---|---|
| **Automate / Intruder + Anomaly Clustering** — `§…§` insertion points, four attack types (Sniper, Battering Ram, Pitchfork, Cluster Bomb), built-in payload packs + file imports, **bounded campaigns**, CamioQL result classification, structural **Anomaly Clustering** (`status × len-bucket × flags`), and regex **Grep-Extract** | `camio-automate` | `camio fuzz [--grep --cluster]` | Intruder (native + web) |
| **Input discovery (HTTP + WebSocket)** — enumerate injectable HTTP inputs (query/body/cookies/headers/JSON/XML/multipart) and **WebSocket frame paths** (JSON/token/query/raw payloads) | `camio-automate` | `camio discover` | Discover (native + web `/api/ws_discover`) |
| **Session Cookie Jar & Exploit Snippets** — domain/path/`Secure`-matched session jar (`Set-Cookie` capture/injection across sends & redirects) + one-click `curl` / Python `requests` / raw HTTP snippet export | `camio-request` | `camio send --cookie-jar --export` | Repeater & Auth Macros (native + web) |
| **Browser DOM inspection & Clickjacking PoC** — BiDi `script.evaluate` live DOM surface audit (`forms`, scripts, `eval` sinks, storage keys) + `X-Frame-Options` / CSP `frame-ancestors` framing check with downloadable HTML PoC artifact | `camio-engine`, `camio-scan` | `camio browser dom`, `camio browser clickjack` | Attack surface & Recon (native + web) |
| **Payload database** — a pre-built catalog of payload sets | `camio-automate` | (payload packs) | Payloads |
| **Attack-chain runner** — executes a multi-step chain end-to-end: `${var}` substitution, `Extractor`s (cookie/header/regex/JSONPath/Location/status/body), `Condition` gating, and **state carried from one step into the next**. A skipped step is reported with its predicate, an unresolved `${var}` aborts instead of sending a placeholder, and every request is scope-re-checked. 5,000-request ceiling | `camio-automate` | `camio chains --run`; web `/api/chain_run`; MCP `chain_run` | Attack chains |
| **Findings → executable chains** — composes stored findings into runnable chains (XSS sink confirmation, SQLi→auth-bypass, open-redirect→callback, CSRF→mutate, traversal→disclosure, SSTI→escalation), each gated on the rules that produced them and pre-planned with a projected request count | `camio-automate` | `camio chains --run --url …` | Attack chains |
| **Wider active input surface** — active checks probe query params, urlencoded/multipart bodies, JSON fields, XML text/attributes and cookies (not just query/body). Framing and routing headers (`Host`, `Content-Length`, `Connection`) are deliberately excluded; input-shaped headers are opt-in per check | `camio-active` | `camio activescan` | Active scan |
| **OAST polling** — the blind-SSRF check polls the collector until every token has been hit or the settle window elapses, instead of one sleep that misses a late callback; findings name how the callback arrived (method, Host, peer) | `camio-active` | `camio activescan --oast-listen` | Active scan |

See [PAYLOAD-DB.md](./PAYLOAD-DB.md).

## 5. Reconnaissance & out-of-band

| Capability | Crate | CLI | App surface |
|---|---|---|---|
| **Bounded crawler** — same-origin, budgeted crawl through the matched engine, feeding the site map | `camio-active` | `camio crawl` | (Target) |
| **Self-hosted OAST collector** — a local, free Burp-Collaborator analog; mints correlation tokens, records out-of-band callbacks (SSRF, blind XXE, webhooks, DNS-style exfil), ties each hit to its token | `camio-oast` | `camio oast` | (Findings) |
| **Subdomain enumeration** — passive OSINT via `subfinder` | `camio-integrations` | `camio subfinder` | — |
| **Nuclei** — run the external scanner against an authorized target; normalize into findings/assets | `camio-integrations` | `camio nuclei` | — |
| **httpx probing** — ProjectDiscovery's prober for reachability, titles, servers, TLS and technology observations; JSONL parser + bounded runner + `--import` for existing exports; results stored as `httpx` observations, never promoted to findings; a differently-named `httpx` binary is rejected instead of silently probing nothing | `camio-integrations` | `camio probe` | — |
| **Integrations status** — list external tools and whether each is installed | `camio-integrations` | `camio integrations` | Extensions |

## 6. Data, evidence & tooling

| Capability | Crate | CLI | App surface |
|---|---|---|---|
| **Storage** — indexed SQLite history with content-addressed, deduplicated body blobs; metadata queries never load body bytes | `camio-store` | `camio review`, `camio query` | HTTP history |
| **CamioQL** — an HTTPQL-compatible query language for search, filtering, scope | `camio-core` | `camio query` | CamioQL |
| **Scope + SSRF guard** — one scope-decision path; private/loopback blocked unless a lab profile opts in; **link-local and the cloud-metadata address need their own explicit opt-in** (`--allow-metadata`) even in lab mode | `camio-core` | `camio scope` | Scope |
| **Explicit targets for automation** — discovery/scan/fuzz/campaigns refuse to run when the project defines no include rule; an empty scope is never read as permission | `camio-core` | (all active cmds) | — |
| **Approval binding** — an approval is a sha-256 plan hash over targets, action class, tool version, session, request/time/rate limits and policy revision; any drift refuses reuse | `camio-core` | `camio fuzz --approve <hash>` | — |
| **Durable background tasks** — full task lifecycle with validated transitions and distinct outcomes (success/timeout/cancel/scope-denied/parser/tool/storage), persisted per state change; interrupted runs are reconciled at startup | `camio-core` + `camio-tasks` + `camio-store` | `camio tasks [--reconcile]` | Tasks |
| **Site map** — host→path tree built from history | `camio-core` | (via review) | Target |
| **Labels** — organize exchanges (add/remove/list/show) | `camio-store` | `camio label` | — |
| **Diff** — byte/line Comparer, and unified diff between two stored exchanges | `camio-convert` / `camio-core` | `camio diff` | Comparer |
| **Findings triage** — list findings, set status | `camio-store` | `camio findings` | Findings |
| **Workspace backup** — consistent DB backup to a new file | `camio-store` | `camio backup` | — |
| **Importers** — Burp item XML, HAR (browsers, Caido) into the one canonical model (header order/casing preserved) | `camio-import` | `camio import` | Import |
| **Convert / Decoder** — base64/base64url, URL, HTML, hex, gzip/deflate; md5/sha1/sha256/sha512; JWT decode (unverified) | `camio-convert` | `camio convert` | Decoder / JWT |
| **Sequencer** — Shannon-entropy / per-position randomness of tokens (a statistical estimate, honestly labelled) | `camio-sequencer` | `camio sequencer` | Sequencer |

## 7. AI & automation

| Capability | Crate | CLI | App surface |
|---|---|---|---|
| **AI assistant (optional, BYO key)** — OpenAI-compatible client for NVIDIA NIM / OpenAI / local Ollama; explain an exchange, suggest tests, NL→CamioQL; off by default, no telemetry, key never logged/persisted | `camio-ai` | `camio ai` | AI assistant |
| **AI-mediation guard** — bind a session, verify a binding, authorize an action chain, integrity manifest | `camio-core` | `camio aiguard` | — |
| **MCP server** — local stdio JSON-RPC exposing Camio's data + tools (query, scope, policy-gated send, convert, scan, sequencer, input discovery, site map, fuzz planning, import, payloads, `active_scan`, `analyze_js`, OAST `oast_new_token`/`oast_interactions`, `subfinder_enum`) under the same policy | `camio-mcp` | `camio mcp stdio` | — |

See [AI-SAFETY.md](./AI-SAFETY.md).

## 8. Interfaces

| Capability | Crate | CLI | Notes |
|---|---|---|---|
| **CLI** — every capability scriptably | `camio-cli` | `camio` | `camio --help` |
| **Native desktop app** — pure-Rust egui/eframe window (`camio-app` / `camio native`) with filterable left tools rail, core workflow quick bar, Inspector Quick Decode, tabbed Repeater (`Pretty`/`Headers`/`Raw`/`Hex`), Session Cookie Jar, Anomaly Clustering, live Policy/Scope bar, and active Proxy Match & Replace rules | `camio-app` | `camio native` / `camio-app` | Deep-link `CAMIO_SURFACE=`, theme `CAMIO_THEME=` |
| **Themes** — Sentinel Blue default (black canvas, blue accents, Reduce-motion), custom colours + background; plus Sentinel Blue browser chrome (`userChrome.css`) and internal pages (`userContent.css` for `about:*`); persists to `~/.config/camio/theme.json` | `camio-app`, `camio-engine` | `camio browser rebrand <dir>` | Settings / Browser |
| **Local web workbench (port 777)** — loopback-only browser UI (`http://127.0.0.1:777`, session-token protected) with `camio ui` or app-mode window via `camio app` | `camio-web` | `camio ui` (`--port`/`--addr`), `camio app` | [ONE-UI.md](./ONE-UI.md) |
| **Plugin system** — process-based plugins from `plugins/` (any language; stdin→stdout) | `camio-app` | — | [plugins/README.md](../plugins/README.md) |
| **MCP server** — local stdio MCP over Camio's capabilities and data; **policy parity**: mutating/active tools (`active_scan`, `autopilot`, `fuzz_plan`, `chain_run`, `send_request`) report their scope decision and require `confirm:true` before anything is sent. Includes `clickjack_poc`, `request_snippet`, and `ws_discover`; `attack_chains` (narratives) and `chain_run` (executable) both exposed; long tasks return IDs with status/cancel | `camio-mcp` | `camio mcp` | loopback/stdio |
| **Camio-browser fork** — a rebranded LibreWolf with Sentinel Blue chrome + `userContent.css` + hardening baked in, shipped as `.tar.xz` + `.deb`, plus `camio browser rebrand <dir>` pure-Rust rebrander | `browser/`, `camio-engine` | `camio browser rebrand` | [browser/README.md](../browser/README.md) |

---

For the command-level detail of any CLI entry, run `camio <command> --help`.
