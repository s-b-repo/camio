# Changelog

All notable changes to Camio are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/), and the project uses semantic
versioning once it reaches 1.0.

## [Unreleased]

### Added

- **"Add a target → it tests itself" is now the default flow**, on both
  graphical front ends. The Scope surface's primary field takes a *host as an
  operator has it* (`golecloud.co.za`, or a full URL, wildcard, IP, CIDR block),
  normalizes it server-side through the same `camio_core::normalize_target_input`
  the desktop app already used, writes the matching CamioQL include rule, and
  **immediately runs a full assessment of that target** — recon, every active
  check, a bounded crawl of the site with those checks on each page, and the
  optional stack-recommended fuzz. Previously the web workbench required an
  operator to author a CamioQL expression by hand *and* then click through three
  further surfaces to get a first result; the expression box is still there,
  behind a "Write the rule as CamioQL instead" disclosure.
- **Full assessment** (`camio_active::run_sweep`, `/api/assessment`, and a
  matching native surface). One target, everything Camio can say about it, in
  the order the pieces imply: baseline → attack surface → active checks on the
  seed → bounded same-origin crawl → the same checks on each crawled page →
  stack-recommended bounded fuzz shared across the seed and every page. Pure
  like the crates it composes (an injected `Sender` is the only thing that
  touches the network), bounded by both `max_pages` and a fuzz budget, and it
  reports *why* it found nothing — no baseline means no synthesized stack, a
  payload category the DB lacks is named rather than silently skipped. Findings
  are stored so they land in triage with their evidence.
- **Runtime execution policy on the web workbench** (`GET`/`POST /api/policy`,
  `PolicyLive`). A GUI launched without `--allow-active` could previously only
  ever refuse active work, with no way out short of restarting the process, and
  its refusal named a flag the operator could not press from where they were
  standing. The posture is now shared behind a lock exactly as scope is, so the
  Scope surface's toggle and the launch flag cannot disagree, and every toggle
  is written to the audit log (`policy.allow_active`).

### Changed

- **Scanner surfaces are named for what they do** rather than by internal
  jargon: "Autopilot" is **Quick check** (one URL, one shot) and "Headless DAST"
  is **CI scan** (a machine-readable contract for a pipeline), each pointing at
  the other for the case it does not cover; "Passive review" is **Passive
  scan**; the overview's traffic panel leads with **Assess a target**. Buttons
  now name the action ("Run full assessment", "Run passive scan") instead of the
  mechanism ("Run autopilot", "Run one-shot scan").
- **`POST /api/scope_rules` accepts a plain target** (`op:"add_target"`) alongside
  the existing CamioQL `expression`, and returns the **seed URLs** the new rule
  covers so a caller can go straight on to testing without re-deriving a URL
  from an expression.

### Fixed

- **A full assessment is not reported as a clean target when nothing was
  reachable.** The web UI's summary distinguishes "checks that ran did not fire"
  from "no request was answered", and the sweep's report carries
  `exchanges`/`crawled_pages`/`swept_pages` rather than only a findings count.

## [0.7.0] — 2026-12-06

Camio can now **chain attacks end to end** — step 2 is built from step 1's
response, not from the state the chain started in — and the managed browser
presents as a stock install instead of a fork. Underneath, a full security audit
of every crate, with the findings that need design changes recorded rather than
silently dropped. All four front ends (CLI, web workbench, desktop app, MCP) run
the same chains behind the same gate.

### Added

- **Attack-chain runner** (`camio-automate::chain_run`). The chain compiler
  (`chain.rs`) could already substitute `${var}` tokens, gate steps on
  `Condition`s and pull values out of responses with `Extractor`s — but nothing
  executed them, so *step 2 always saw the initial state*, not what step 1
  actually returned. `run_chain` is the missing runtime: it threads `ChainState`
  forward per payload branch, re-evaluates conditions between steps, records a
  skipped step with the predicate that excluded it, aborts (rather than sends)
  on an unresolved `${var}`, offers every extractor-produced URL to an optional
  authorization guard, and derives operator-facing **signals** (a session-shaped
  cookie issued, a redirect leaving the origin, a status transition). Bounded by
  `MAX_CHAIN_REQUESTS` (5,000) and exposed as JSON for reports/MCP. Runs on a
  worker thread in the desktop app so the window keeps painting.
- **Findings → executable chains** (`camio_automate::chain_blueprints`).
  `suggest_attack_chains` composed findings into *prose* narratives that nothing
  could run. Six blueprints now compile a narrative into a real `Chain`, gated on
  the rule ids that produced them: reflected-XSS sink confirmation,
  SQLi→boolean-bypass, open-redirect→callback, CSRF-token→mutate,
  traversal→disclosure, and SSTI→escalation. Each is pre-planned with a
  projected request count, and a test asserts every blueprint passes the chain
  compiler's dependency check (it caught a step using `${payload}` with no set).
- **`camio chains --run`** executes the compiled chains (ACTIVE class, scope
  re-checked on every step, `--confirm` required, `--dry-run` plan by default),
  passively reviews the chain's own traffic, and stores the findings.
- **`stealth` fingerprint preset** — every anti-detect toggle on (RFP,
  letterboxing, first-party isolation, canvas/audio/font randomization, WebRTC
  off, tracking protection, DNT, trimmed referrers, tab-history limits, plus the
  new cookie-banner-handling-off, tracking-param stripping and no-speculative-
  fetch toggles). One definition in `camio_core::fingerprint::Preset`, shared by
  the CLI, web UI, desktop app, MCP and the workflow builder.
- **Camio brand & phone-home lockdown** (`FingerprintProfile::brand_prefs`,
  ~135 prefs) applied to *every* profile including `off`: the managed browser now
  presents as a stock install rather than a fork — no telemetry ping carrying a
  client id, no Normandy rollout channel, no crash report with a build id, no
  first-run welcome or "What's New", a local `about:blank` home/new-tab page, and
  every `camoufox.*` build flag (pocket, onboarding, experiments, telemetry,
  remote settings, sponsored topsites, …) switched off. URL-based phone-home is
  disabled by *emptying the endpoint*, because a flag cannot stop a caller that
  dereferences a URL. Inspect with `camio fingerprint show --format brand`; a
  test keeps `browser/branding/camio-user.js` in sync with the renderer.
- **Profiles & personas surface** (native app **Profiles**, web **Profiles &
  personas**): pick the preset, the OS persona or a reproducible seeded-random
  identity, preview the exact profile it produces, and launch *that* one. The
  browser and the matched engine share it.
- **Themed browser chrome**: the app theme's palette is written into the managed
  browser's `userChrome.css` (`browser::themed_userchrome`), so the browser an
  operator launches wears the GUI's colours; a light theme also flips the
  browser's form controls. The "LibreWolf" theme preset is renamed **Camio
  Ember** — it described a browser the app drives, not a Camio colour scheme.
- **Chain running across all four front ends** — `camio chains --run` (CLI),
  `/api/chain_run` (web workbench, plan-then-confirm with a projected request
  count), the desktop **Attack chains** surface (worker thread + live spinner),
  and MCP `chain_run` + `attack_chains` tools. The gate is identical everywhere:
  the policy decides the action class, and the sender re-decides scope on *every
  step*, because a step's URL can be built from the previous step's response.
- **Web UI loading states**: skeleton blocks with a gradient sweep (the shape of
  what is arriving, not just a spinner), a pulsing live-state dot, and a busy
  shimmer on buttons mid-flight — all disabled under `prefers-reduced-motion`.

### Security / dependencies

- **`sha2` 0.10.9 was yanked on crates.io** and is a *direct* Camio dependency,
  so it failed `cargo deny check` — the one case `deny.toml` explicitly refuses
  to paper over. Bumped the whole digest family to the current line rather than
  ignoring it: `sha2` 0.11.3, `pbkdf2` 0.13.0, `hmac` 0.13.0, `md-5`/`sha1` 0.11,
  `digest`/`crypto-common`/`block-buffer` 0.11/0.12. Also `pin-project-lite`
  0.2.18 → 0.2.19 (also yanked). `cargo deny check` now reports
  *advisories ok, bans ok, licenses ok, sources ok*.
- **A forged `Host` header bypassed the SSRF guard.** `Scope::decide` read the
  host from the URL only, so a request whose URL named a public host but whose
  `Host` header named `localhost`/`127.0.0.1`/`169.254.169.254`/an internal name
  was decided **in-scope** and sent — the header is what the server actually
  routes on. This is exactly the shape a target-controlled value produces when
  it reaches a header through chain/workflow/macro substitution, and it closed
  the plan §16 "DNS rebinding, SSRF" test for the header case. The guard now
  covers the request's `Host` header (port and IPv6 brackets stripped). The fix
  is **additive**: a request is newly blocked only when its `Host` header itself
  names a guarded destination, so the `host-header-injection` check (which
  poisons `X-Forwarded-Host`/`X-Host`, not `Host`) and a lab profile's
  `--allow-private` opt-in are both unaffected.
- **The SSRF name guard missed the reserved and corporate suffixes.** Added
  `.home.arpa`, `.lan`, `.corp`, `.intranet`, `.localdomain`, `ip6-localhost`
  and `ip6-loopback`, so a target's DNS cannot hand back an internal address
  through a name the guard did not know.
- **Clippy clean across the workspace** — including under the CI's
  `-D warnings` gate. The last four were pre-existing: a `pub` item after a test
  module in `projects_api.rs` (moved above it, so the next thing appended to the
  file does not land inside it), a needless borrow and a `let`-and-return in
  `proxy_api.rs`'s tests.

### Security

Audited the workspace for bugs, vulnerabilities and design gaps and fixed what
was found. Nothing was removed; every fix adds a guard or a bound.

**Critical / High**

- **`chains --run` could never execute.** Its gate used `Policy::safe()`, whose
  `allow_active` is `false`, so `gate_action_with(Active, …)` always returned
  `Deny` — the feature was dead code while still looking gated. It also passed a
  literal `true` for `confirmed` instead of `args.confirm`, the only call site in
  the tree that did. It now uses the identical policy literal `activescan` uses.
- **`camio workflow` had no policy gate at all.** Only `--confirm`. An
  `active_scan` step ran with `allow_active` never consulted and no
  `has_explicit_targets()` check, on the path where the operator is least likely
  to notice. It now gates the first network step exactly like `macro_cmd` does
  per step.
- **A forged `Host` header bypassed the SSRF guard.** `Scope::decide` read the host
  from the URL only, so `Host: localhost` on a public URL was decided in-scope
  and sent — and the header is what the server routes on. This is the shape a
  target-controlled value takes when it reaches a header via chain/workflow/macro
  substitution. The guard now covers the request's `Host` header.
- **The blind-relay's server→client copy died after 250 ms of origin silence.**
  `relay_streams` set a 250 ms read timeout to poll its idle deadline, but treated
  the resulting `WouldBlock`/`TimedOut` as "peer closed" — tearing down the
  *default* HTTPS tunnel on any TLS handshake gap, think-time or long-poll, then
  blocking forever in `c2u.join()` with the tunnel half-open. A read timeout now
  continues, as `pump_frames` already did.
- **`Content-Length` silently won over `Transfer-Encoding`.** RFC 9112 §6.1 says
  chunked framing overrides the length; the proxy let the length win, leaving the
  whole chunked stream in `Conn::buf` where it was parsed as the next pipelined
  request — request-splitting inside the proxy, and a captured body that was not
  what the client sent. Chunked now wins.
- **`relay_streams`' truncation flag was inverted** and **the AI integrity lock
  was checked on an unauthenticated binding.** The first made every successful
  `camio-pro` call fail while a *truncated* JSON document was silently parsed;
  the second let a rogue AI re-pin `integrity_hash` and have `check-integrity`
  print "ok integrity matches". `verify_binding` now runs before `verify_integrity`.
- **The AI session key had a guessable fallback.** If `/dev/urandom` could not be
  read it derived from `SHA-256(nanos ‖ pid ‖ constant)` — recomputable by anyone
  who can observe a process start, and silent. A session key is the root of the
  signed-capability design, so a weak one does not weaken it, it removes it:
  `getrandom` is now the fallback and failure is a panic, not a secret.

**Medium**

- **`camio.proxy`'s CONNECT path bypassed `Policy::gate`.** `process_request` and
  `handle_ws_upgrade` both gate; CONNECT only ran the scope decision, so under
  `require_confirmation: true` every plain-HTTP request got a 403 while a CONNECT
  tunnel — the path that carries intercepted HTTPS plaintext — was still
  established and blind-relayed. It now gates, and captures the refusal.
- **WebSocket frames were re-masked with a fixed key.** Every client→server frame
  left with the constant mask `12 34 56 78`, and an *unmasked* client frame was
  corrupted into masked garbage. Unedited frames are now forwarded byte-identically
  (mask key included); only an edited payload is re-framed.
- **`html_decode` was O(N²)** — an `&` with no `;` scanned to the end of the buffer,
  so N unterminated `&`s cost N full scans. A 1 MiB hostile payload took minutes.
  The entity scan is now bounded.
- **The LCS diff table could reach 3.2 GB.** The guard bounded the table's
  *dimensions* rather than its size, so 19 999 × 19 999 passed it. The middle is
  now aligned with Hirschberg's divide-and-conquer — the same minimal diff in
  O(min(n,m)) memory — with 400 randomized cases asserting the two agree on LCS
  length and that either reconstructs `b` from `a` exactly.
- **A placeholder body was sized from an unvalidated stored length.** A corrupt
  `camio.db` with `req_len = 2^40` turned one query into a 1-TB allocation.
  Clamped, like every sibling path in the crate already was.
- **`oast_interactions(limit)` did not clamp a negative limit.** SQLite reads
  `LIMIT -1` as *no limit*, so one call materialised the whole table.
- **`handle_connect`'s `Take::limit()` semantics were inverted**, which also
  stalled the paid features for the full 120 s because the pipe was never drained.
- **The managed browser inherited the whole parent environment**, so an AI provider
  key or `HTTPS_PROXY` credential reached the process that renders untrusted pages.
- **IPv6 forms embedding a guarded IPv4 were not unwrapped.** Only `::ffff:a.b.c.d`
  was. Added NAT64 `64:ff9b::/96`, 6to4 `2002::/16`, Teredo `2001::/32` and the
  deprecated IPv4-compatible `::a.b.c.d`.
- **`SessionKey`, `secretbox`, plugins and rate limiting** — the entropy fallback,
  the KDF iteration ceiling, plugin symlink escapes and the limiter's
  uncanonicalised key (so `example.com` and `example.com.` no longer each get a
  full burst) were all tightened.
- **`import_har`/`import_burp_xml` had no size cap** while their OpenAPI/GraphQL
  siblings did, so a direct caller could allocate unboundedly before the entry check.

**Low**

- An empty `ScopeRule::include("")` compiled to `Expr::True` and satisfied the
  explicit-targets requirement, silently disabling the protection.
- `foo:///x`-style URLs produced an empty host, which failed *open* past the guard.
- The SSRF name list missed `.home.arpa`, `.lan`, `.corp`, `.intranet`,
  `.localdomain`, `ip6-localhost`, `ip6-loopback`.
- Web UI: the OAST collector defaulted to `0.0.0.0:8888` — an unauthenticated
  listener on every interface from an unconfigured start — and neither its bind
  address nor its callback `base` was validated. Both are now checked: `loopback`
  for the bind, and a `host[:port]` shape for the base, since that text ends up
  inside a URL the operator is handed to plant in a payload.

### Documented, found but not fixed (tracked)

The audit surfaced these; they are recorded with their impact so the next pass
does not rediscover them. None is a regression from this work.

- **DNS rebinding.** `Scope::decide` checks the hostname the operator typed; it
  does not resolve it, so a name with a short-TTL A record pointing at `127.0.0.1`
  or `169.254.169.254` passes. Closing it properly means resolving before the
  connect and *pinning* the vetted IP, which is a change to the connection path in
  `camio-request` — deliberately not done inside a hardening pass.
- **The AI binding does not commit to `allow_private` / `allow_metadata`.** Those
  two switches widen the SSRF guard but are not inputs to the binding hash, so
  flipping them mid-session keeps an existing binding valid.
- **`authorize_findings` never verifies the binding.** It compares target hashes
  only, unlike `verify_and_authorize_target`, so anything that can write the
  binding file can append a host hash and widen the read path.
- **Network-touching MCP tools are classified `ActionClass::Read`**
  (`subfinder_enum`, the OAST mint/dial tools), which `Policy::gate` lets through
  before any scope or confirmation check.
- **`camio-pro`'s team-sync merge is unauthenticated** (`merge_snapshots` unions a
  peer's scope rules straight into the local workspace), and `camio-pro` is
  located by scanning `$PATH` with its secrets passed in argv.
- **Plugin execution has no authorization hook**: `PluginManifest::kind` and
  `permissions.network` are parsed and displayed but never enforced.
- The CLI's `capture` command neither scope-decides nor stamps the exchanges it
  stores, and `proxy` writes no audit row; `dast`, `crawl` and `retest` have no
  rate limiter; `fuzz`'s approval hash does not cover `--attack` or the payload
  sets; `--json` sends and `jwt --analyze`'s cracked secret go to stdout;
  `team host/sync` accept `--team-secret` in argv.
- The proxy's `write_response` does not validate CR/LF in a reason phrase or
  header (reachable only from Match&Replace or a custom interceptor), its accept
  queue is unbounded, and `read_chunked` caps neither chunk count nor trailer
  bytes.
- The OAST **DNS responder answers any `<8-hex>.<anything>` name** without
  verifying it is under the collector's base, which makes it an open resolver on
  whatever address it is bound to.
- `pro_bridge`'s readers and `capture`'s BiDi exchanges are unbounded;
  `sitemap`'s breadth and `config`'s lexical-only containment; `encoding`'s
  unbounded chain amplification; the captcha-OCR temp file's predictable name;
  the older `run_ai_task` prompt builders' missing `redact_untrusted` framing; the
  API key reaching error bodies from a hostile provider endpoint; and
  `upstream_proxy` being unvalidated in the web UI.

### Attack quality

Audited the testing engines for false negatives and probe-construction bugs —
the class of defect that makes a tester conclude "clean" for a live target.

- **A partially-encoding XSS sink was reported as clean.** The reflected-XSS check
  matched the *exact* probe sequence, so a target that encodes `<` and `>` but
  leaves `'` raw — extremely common, and enough to break out of a single-quoted
  attribute — produced no finding at all. It now reports those as a
  partial-encoding sink naming *which* metacharacters survived, gated on the
  marker appearing in the reflected **span** (not the page's own markup). The raw
  probe is no longer interpolated into the stored finding.
- **A dead transport read as a clean target.** Every per-probe path `continue`d
  on a refused send, so a run where nothing was answered returned an empty
  finding list indistinguishable from "checked, nothing found". `ProbeStats`
  (`run_active_with_stats`) now records attempts/responses/refused and produces
  the sentence a front end should show next to a zero-finding result; the CLI
  prints it and the web API returns it, and no check's behaviour changed.
- **A missing baseline response collapsed the SQLi differential.** An exchange
  that was sent but never answered produced an empty signature set, so every
  probe's error looked "new" — a target that 500s on the plain request was
  reported High/Firm SQLi. It now bails, as the refused-baseline case already did.
- **TRACE/OPTIONS/HEAD/write probes inherited a stale `Content-Length`.** A
  body-less probe built from a POST base declared bytes it did not send — a
  framing desync a strict target answers with a 400, which then reads as "TRACE
  disabled". `clear_body_framing` drops the framing headers (and the
  `Content-Type`) with the body.
- **An appended query pair could be swallowed whole.** The separator was
  guessed as `;` whenever the query contained one and no `&`, so a value holding
  a `;` (`?q=a;b`) made the appended probe join with `;` — which most servers
  read as part of the preceding value. The probe was sent, stored and counted
  while testing nothing. `&` is now always used for an *appended* pair; a `;`
  that was actually observed for a replaced pair is still preserved.
- **Deduplication promoted severity without confidence.** Two findings sharing a
  title collapsed to "High / Tentative", so a reviewer filtering on `Firm` missed
  a finding the run had confirmed. Confidence is now promoted alongside
  severity (which needed `Ord` on `Confidence`).
- **The crawler's refused seed** is counted in `skipped` (verified, and now
  locked in by a test — the audit's premise was wrong here, and the test says so).

Verified-and-not-changed, for the record: no check follows a redirect; no check
rewrites a framing or routing header; no probe URL is built from
attacker-controlled data; regexes are all `OnceLock`-cached with bounded
patterns and Rust's `regex` is DFA-based, so catastrophic backtracking is
structurally impossible; response bodies are bounded at every read.

### Fixed

- **Fix the build.** `camio-web` called `camio_core::profile_for_os` /
  `profile_for` / `parse_preset` / `parse_persona_os`, which lived in
  `camio-cli`'s binary. The preset/profile builders now live in `camio-core`
  (with a pinned `PINNED_CAMOUFOX_VERSION` the engine aliases), so the CLI, the
  web UI, the desktop app, MCP and workflows build the *same* profile from the
  same inputs.
- **`Extractor::Regex` was not a regex.** It did a literal `body.find(pattern)`
  and returned the following non-whitespace run, so a real pattern
  (`csrf=([a-f0-9]+)`) silently produced a confident wrong value. It is now a
  real `regex::Regex` capture (group 1, falling back to the whole match), and an
  uncompilable pattern yields `None` so the runner reports it instead of
  inventing one.
- **Active checks now cover the whole input surface.** `discovered_params`
  filtered to `QueryParam | BodyParam`, so JSON fields, XML text/attributes and
  cookies were enumerated but never probed. `with_param` implements those
  rewrites (and refuses framing/routing headers), widening every active check.
- **Duplicate prefs in `user.js`.** The policy's telemetry block and the brand
  lockdown both wrote e.g. `toolkit.telemetry.enabled`; `to_prefs` now collapses
  duplicates with last-wins at the first position, so the resolution is in the
  code rather than in whichever line the parser happened to read last.
- **Chain planning could report a conditional step as skipped.** `plan_chain`
  seeded placeholder values for extracted variables, so a `when: VarEquals` over
  a status code that only exists at run time was decided as false. Steps whose
  fate depends on a runtime value are now reported as `conditional`.
- **The blind-SSRF check slept once.** A callback arriving just after the window
  was missed, and a fast one still cost the full wait. It now polls until every
  token has been hit or the window closes, and names how the callback arrived.

## [0.5.0] — 2026-12-02

### Added

- **Expanded active-check matrix (4 → 9).** New marker-confirmed active checks in
  `camio-active`: server-side template injection (`ssti`), path traversal / local
  file inclusion (`path-traversal`), CRLF injection / HTTP response splitting
  (`crlf-injection`), CORS misconfiguration (`cors-misconfig`), and Host-header
  injection (`host-header-injection`). Each confirms by a distinctive computed/
  decoded marker so a merely reflected payload never produces a false positive.
  All auto-register in `default_active_checks`, so they run through `activescan`,
  `dast`, `autopilot`, and `retest` on both the CLI and the web workbench.
- **Payload chaining.** `camio encode --chain "url>url"` composes encodings *in
  sequence* (e.g. double-URL-encoding) for WAF evasion, distinct from the existing
  alternative-encoding expansion.
- **Attack-vector chaining.** `camio chains` composes the stored findings into
  multi-step exploitation paths (e.g. SSTI → RCE, path traversal → secret
  disclosure, reflected XSS + CORS → cross-origin exfiltration), each with ordered
  steps, a rationale, and an escalated severity.
- **AI-assist tasks** (`camio ai --task …`): `attack-plan` (next-step test vectors
  from a surface/findings summary), `payload-mutations` (WAF-evasion variants of a
  payload), and `triage` (impact prioritization) — each with an authorized-security
  system prompt and an untrusted-input redactor applied before prompting.
- **Durable, append-only audit log** of every gated action (`camio audit`;
  actor/class/action/target/decision), recorded at the policy-decision point.
- **Encrypted workspace export** (`camio backup --encrypt` / `--decrypt`):
  XChaCha20-Poly1305 with a PBKDF2-HMAC-SHA256 key; passphrase read from
  `$CAMIO_BACKUP_PASSPHRASE`, container and temp written `0600`.
- **Compare-to-baseline** (`camio baseline set|list|diff|rm`): pin a stored
  exchange and diff later ones against it.
- **Finding retest** (`camio retest <id>`): replay a finding's evidence request,
  re-run the checks, report still-present vs fixed, and optionally update status —
  fully scope/confirm gated.
- **Collections** (`camio collection`): named groups spanning exchanges, findings,
  and tasks.
- **XML input discovery and injection** for `application/xml`/`text/xml` bodies
  (nested element text and attributes), wired into the fuzzing path.
- **CycloneDX SBOM** (`camio sbom`) of the build's dependency graph, with package
  URLs and SHA-256 hashes, parsed from the embedded `Cargo.lock`.
- **Headless DAST** (`camio dast`): a non-interactive baseline + active + passive
  sweep emitting a stable machine-readable result contract and documented exit
  codes for CI gating.
- **Typed, versioned workflow documents** (`camio workflow`): a validated,
  forward-only request → scan → transform pipeline, plus a web "Workflow builder"
  backed by the real engine validator.
- **Browser-native capture over WebDriver BiDi** (`camio capture`) with a full
  RFC 6455 WebSocket client and interception command set.
- **Web workbench GUI parity.** Browser panels + endpoints for nearly every CLI
  capability: audit log, collections, baselines, labels, exchange diff, combo,
  encode, encode-chain, favicon hash, user-agent, CAPTCHA/PoW detection, SBOM,
  retest, headless DAST, active scan, crawl, and attack chains.

### Changed

- Passive check set expanded (now 25), including a present-but-weak CSP check.
- Store schema migrated through v12 (audit-log, collections, and baseline tables),
  additive and backward-compatible.
- Plugin host now enforces an environment-variable permission model (the child
  runs with a scrubbed environment plus only manifest-declared names) and the
  declared network/filesystem permissions are surfaced before a plugin is run.

### Fixed

- Plugin runner no longer deadlocks when a large input is piped to a streaming
  plugin (stdin is fed on its own thread after the output drains start).
- **Proxy & OAST hardening**: removed the SSRF fallback in `guarded_connect`
  when all resolved addresses are guarded; primed `mitm_tunnel` for HTTP/2
  prior-knowledge detection; applied Match & Replace before scope on WebSocket
  upgrades and sent the rewritten handshake; preserved `FIN`/`RSV` bits and
  streamed `>1 MiB` WebSocket frames without framing corruption; enforced
  `RELAY_IDLE_TIMEOUT` on `ws://` relays; checked chunked-size addition for
  overflow; fixed IPv6 upstream parsing and rejected unsupported `https://`
  upstream schemes; guarded OAST `inflight` counter decrements with a `Drop`
  guard.
- **Engine & AI fixes**: reassembled fragmented BiDi WebSocket messages,
  answered `Ping` with `Pong`, bounded frame/handshake reads, required
  `network.responseCompleted` method matching, continued on `WouldBlock` in
  `capture_session`, enforced `.take()` caps during engine `unpack`, bounded
  PNG IDAT zlib inflation, drained `tesseract` stdout/stderr concurrently, and
  decoded streamed AI responses after full-byte buffering.
- **Active, Scan & Automate fixes**: replaced existing headers instead of
  duplicating them in `CorsMisconfig`/`HostHeaderInjection`; dispatched all OAST
  SSRF parameter probes before settling; added `multipart/form-data` and
  `;`-delimited parameter rewriting; handled XML `GeneralRef` text and escaped
  attribute injection; rejected overflowing PoW difficulties; required
  `request` targets for workflow `passive_scan`; matched prefix tech cookies
  (`wordpress_`, `_shopify_`, `wp-settings`); and detected reCAPTCHA v3 `render=`
  after other query parameters.
- **Web, CLI, MCP, App & Script fixes**: wired fuzz `plan_hash` approval in the
  web UI, synced `/api/retest` marks to `finding_reviews`, sanitized
  `GET /api/tasks` errors, fixed `camio probe` target/scope wiring and `camio
  dast` zero-probe failure exit, validated `session_id` in `load_key`, bounded
  MCP `serve_stdio` oversized-line draining and aligned `subfinder_enum`,
  `active_scan`, and `import_file` schemas/defaults, rendered `Surface::Recon`
  and `Surface::Report` in `camio-app`, reaped launched browser children, and
  fixed `browser/build.sh`, `browser/rebrand.sh`, and `audit-bad-patterns.sh`.

## [0.4.0] — 2026-11-27

### Added

- **Security hardening pass 3 (all deferred findings closed):**
  - **Upstream chaining for raw relays** (`camio-proxy::upstream`): blind CONNECT
    tunnels and `ws://` relays now dial through an upstream HTTP (`CONNECT`) or
    SOCKS5 proxy instead of always going direct, mirroring the engine-forwarded
    path. Unknown schemes are refused rather than silently downgraded to a direct
    connection.
  - **WebSocket frame decoding and in-flight editing** (`camio-proxy::ws`): RFC
    6455 frames are decoded in both directions, a `FrameEditor` can rewrite text
    payloads in flight, partial frames are held correctly, and non-frame bytes
    after the upgrade are relayed verbatim.
  - **HTTP/2 prior-knowledge is refused honestly**: the connection preface is
    detected in both the plain and TLS-intercepted paths and answered with an
    explicit 501 + capture record, instead of being dropped as a malformed
    HTTP/1.1 request.
  - **Bounded connection worker pools** (`camio-proxy`, `camio-web`): the proxy
    serves at most `max_connections` (default 64) and the web API runs an
    `available_parallelism`-bounded pool, so one slow or hostile client no longer
    blocks everyone else.
  - **`ws://` rate limiting**: the configured `--rate-limit` now paces WebSocket
    handshakes too (bounded wait, then 429), not just HTTP requests.
  - **CA rotation/removal** (`camio-proxy`: `CertAuthority::rotate`/`remove`;
    CLI `camio proxy --rotate-ca` / `--remove-ca`), verified end-to-end.
  - **Bounded TLS leaf cache**: per-host leaf configs are a bounded LRU (256), so
    a client cannot force unbounded keygen + map growth.
  - **DNS TOCTOU closed**: relays resolve the host and re-check every candidate
    address against the SSRF guard before connecting.
  - **Durable OAST storage + retention** (`camio-oast::durable`, store schema v9,
    `camio oast --db --retain --retain-for`): interactions survive a restart and
    are pruned by count and age.
  - **DNS responder for pure-DNS exfiltration** (`camio-oast::dns`,
    `camio oast --dns-listen`): answers `A` queries for `<token>.<base>` with the
    collector's address and records the lookup as a correlated interaction —
    verified end-to-end over a real UDP socket.
  - **Resumable campaigns** (`camio-automate::generate_from`,
    `camio fuzz --resume-from N`): an interrupted campaign executes only its
    unexecuted remainder, never replaying sent work, still bound to the plan's
    approval hash.
  - **Approval surface beyond the CLI**: `/api/fuzz_run` returns and verifies
    `plan_hash`/`approval`; MCP `fuzz_plan` returns the plan hash and
    `active_scan` binds to it — the same binding semantics as
    `camio fuzz --approve`.
  - **Probe target seeding and caps** (`camio probe --from-sitemap`,
    `--from-saved`, `--max-probes`, `--max-response-bytes`): targets come from the
    project's own inventory or a saved CamioQL search, and both the run and each
    observation are bounded.
  - **Measured transport status** (native app overview, `/api/meta`): the
    transport panel reports *matched* vs *not matched* with the parity note,
    instead of a hardcoded "unverified" claim; the proxy also appears as a
    durable task whose stop is its cancellation.

- **httpx integration** (`camio-integrations::httpx`, `camio probe`, plan §6/F16):
  ProjectDiscovery's HTTP prober now has a real adapter — a tolerant JSONL parser
  (both `status-code` and `status_code` spellings, `cdn: false|string`, Go-style
  durations, TLS subject CN/SANs), a bounded runner (rate, concurrency,
  per-probe timeout, wall-clock kill, 16 MiB stdout cap, cooperative
  cancellation), and defaults that never follow redirects or expand hosts
  unless the operator opts in. Results are stored as `source=httpx`
  observations (raw artifact kept separately), never promoted to findings;
  unreachable targets stay visible as outcomes. `camio probe --import
  <file.jsonl>` is the import-only path. The adapter also refuses to run
  against a differently-named `httpx` binary (it checks ProjectDiscovery's
  `Current Version` marker first) instead of silently producing no results —
  and `camio integrations` now reports compatibility the same way.
- **Durable background tasks** (`camio-core`, `camio-tasks`, `camio-store`,
  `camio tasks`, plan §4.2/F03): the full persisted task lifecycle
  (queued / awaiting_approval / running / paused / cancelling / cancelled /
  completed / failed / interrupted) with validated transitions
  (`TaskState::can_transition_to`), distinct terminal outcomes
  (`TaskOutcome`: success, timeout, cancelled, scope_denied, parser_failure,
  tool_failure, storage_failure), a `task_record` table (schema migration
  v7→v8) that mirrors every lifecycle change through a `TaskSink`, restart
  reconciliation (non-terminal records become `interrupted`, never replayed),
  and `camio tasks [--reconcile]`. The native app spawns its background tasks
  through the sink and surfaces interrupted runs on the Tasks surface.
- **Approval binding** (`camio_core::Approval`, `camio fuzz --approve`,
  plan §4.3): an approval is bound to a sha-256 plan hash over the exact
  target set, action class, tool version, session reference, request/time/rate
  limits, and policy revision; reuse is refused on any drift, on a new target,
  on larger limits, or after expiry. `camio fuzz` prints the plan hash in its
  preview and refuses a stale `--approve <hash>`.
- **Security hardening pass 1** (external review of 20 crates):
  - **Request-smuggling / body corruption fixed** (`camio-proxy`): the proxy
    re-frames bodies, so the client's `Content-Length`/`Transfer-Encoding` are
    no longer forwarded verbatim; a Match & Replace body rewrite could
    otherwise desynchronize the origin (truncated bodies, hanging requests).
  - **Intercept-queue re-gate** (`camio-proxy`): an operator *edit* to a queued
    request is a new destination, so it is re-decided through the shared
    scope/policy path before forwarding — the queue no longer bypasses the
    SSRF guard (metadata/loopback targets are refused).
  - **Intercept-queue timeouts + cap** (`camio-proxy::QueueInterceptor`): a
    parked request/response now resolves after `set_park_timeout` (default
    5 minutes, forwarded unchanged) and at most 512 items may be parked, so a
    forgotten front-end cannot pin threads/sockets forever.
  - **CA key permissions** (`camio-proxy`): the CA private key is created
    `0600` from the start (no world-readable window) and repaired on load.
  - **Accept-loop backoff** (`camio-proxy`, `camio-oast`): a non-`WouldBlock`
    accept error no longer busy-spins the CPU at 100% under fd exhaustion.
  - **Bounded tool input** (`camio-engine`): engine unpacking caps total
    uncompressed size (1 GiB) and entries (50 000), and drops setuid/setgid
    bits; `locate_binary` no longer aborts its search on one unreadable entry.
  - **Import hardening** (`camio-import`): input size (32 MiB) and entry-count
    (50 000) caps inside the parser, and header names/values carrying
    CR/LF/NUL are refused with a reported warning — an imported archive can no
    longer inject request headers on replay.
  - **Decompression cap** (`camio-convert`): `Transform::apply` decompression
    is bounded (32 MiB), so a gzip bomb cannot OOM the CLI/MCP/app convert path.
  - **Bounded response reads** (`camio-request`, `camio-ai`): response bodies
    are read under a hard cap (64 MiB engine / 8 MiB AI) on top of the timeout,
    so a hostile target cannot OOM the workbench inside the request deadline.
  - **Transport honesty** (`camio-request`, `camio-web`, `camio-app`): the
    impersonating engine only reports `fingerprint_matched` when its preset
    actually matches the pinned browser build, tool-originated POST/PUT now
    send `Content-Length` with the browser's casing instead of a lowercase
    stack default, and a dry-run fallback announces itself (once at startup,
    on every send response) instead of silently swapping transport.
  - **OAST hardening** (`camio-oast`): correlation tokens come from the OS CSPRNG
    (not a hash of the clock/pid/counter), retention is bounded (10 000 most
    recent interactions), concurrent handlers are capped (64), and the
    poisoned-mutex panics are gone.
  - **Web API** (`camio-web`): `/api/fuzz_run` reports sent/failed/out-of-scope/
    unsaved counts instead of collapsing them into `sent: 0`, `/api/send`
    surfaces persistence failures and transport status, `/api/tasks` lists
    durable task records (read-only), `/api/sitemap` bounds its row limit and
    reads metadata without allocating padded bodies, sequencer tokens must be
    strings, the bearer scheme is case-insensitive per RFC 7235, the Host check
    is case-insensitive, and error responses no longer echo the DB path or raw
    SQL.
  - **MCP** (`camio-mcp`): `subfinder_enum` runs the shared scope/policy gate,
    `active_scan` no longer reports `done` when every probe failed,
    `import_file`/`send_request` surface store failures, argument types are
    validated (a numeric `method` is an error, not a silent `GET`), stdio
    messages are size-bounded, and `tasks_list` was added.
- **Security hardening pass 2** (the remaining findings):
  - **Indexed query planning** (`camio-store`, plan §5): `query_metadata` and
    the new `query_for_scan` push the query's required-metadata conjunct
    (host, method, source, status) into SQL, so a filtered query is answered by
    the `exchanges` indexes (`EXPLAIN QUERY PLAN` → `SEARCH … USING INDEX
    idx_exchanges_host`) instead of walking the table in Rust, with a 100
    000-row scan window as a bound. The Rust-side match still applies, so
    results stay exact (regression-tested for exact counts and non-pushable
    free-text queries).
  - **Bounded web scan** (`camio-web`, `camio-store`): `/api/scan` loads bodies
    under a cumulative 64 MiB byte budget as well as a row cap, reports
    `skipped_oversize` instead of silently dropping them, and loads no padded
    placeholder bodies.

### Changed

- **Automated testing requires explicit targets** (plan §4.3):
  `Scope::has_explicit_targets` + `Policy::gate_action`/`gate_action_with`
  are now the gate on every ACTIVE path (native app, CLI fuzz/activescan/
  scan/crawl/nuclei/probe, web, MCP). An empty or exclude-only scope is no
  longer read as permission to discover, scan, or fuzz; manual one-shot Replay
  sends (confirmed, `Mutating`) still work as before.

### Fixed

- **Full indexed query planning** (`camio-store`, plan §5): every *required*
  conjunct is pushed into SQL (`required_metadata_all`) with indexes on
  host/method/source/status, so a multi-predicate query is narrowed by all of
  them instead of only the first — verified by `EXPLAIN QUERY PLAN` and by exact
  result counts.
- **Crawler origin correctness** (`camio-active`): `same_origin` compares scheme,
  host, *and* effective port, so a page seeded on `https://app.test/` no longer
  silently enqueues `http://app.test/` (a downgrade) or `:8443` (another service).
- **Multipart input discovery** (`camio-automate`): `multipart/form-data` bodies
  are parsed by boundary into `(name, value)` inputs (a file part's position is
  its filename), so upload forms no longer yield zero inputs.
- **HAR status validation** (`camio-import`): only 100–599 is a status; 0 means
  "no response" and anything else is reported instead of stored as if real.
- **`input_echo` bound** (`camio-scan`): bodies over 2 MiB are skipped by the
  signature scan (it runs on the proxy's capture hot path).
- **Content-Length casing** (`camio-request`): tool-originated POST/PUT now emits
  `Content-Length` with the browser's casing rather than letting the HTTP stack
  inject a lowercase one.

- **SSRF guard bypass for cloud metadata** (`camio-core::scope`): lab mode
  (`--allow-private`) previously un-blocked link-local and the cloud-metadata
  address (`169.254.169.254`, `fe80::/10`, `metadata.google.internal`), so a
  "lab profile" silently allowed SSRF to the host's own infrastructure. These
  are now a separate, explicit opt-in (`Scope::allow_metadata` /
  `--allow-metadata`), blocked by default even in lab mode. Regression-tested
  against allowed lab targets, blocked metadata, and unapproved destinations.
- **httpx tool-name confusion**: a non-ProjectDiscovery `httpx` on PATH used
  to make `camio probe` print "no probe results" as if nothing answered; the
  adapter now verifies the binary before running and reports an actionable
  incompatibility (and keeps a bounded stderr snippet when a run yields no
  records).
- **Classifier false positives** (`camio-automate`): a 1-2 character payload
  (`'`/`"` and their hex encodings) no longer marks every response as
  `reflected` — the classifier applies the same minimum-length and
  structural-character guard the passive reflected-input check uses.
- **Campaign payload framing** (`camio-automate`): URL-position payloads are
  percent-encoded (a payload's `#`/`&`/`=` cannot truncate or reshape the
  request the URL re-parser sends), header values cannot inject CRLF, a `§`
  marker on a non-UTF-8 body is reported instead of silently dropped, a payload
  containing the marker char is refused, and a budget-less campaign is
  ceilinged at 100 000 requests.
- **Body preservation** (`camio-automate`): a chain substitution on a request
  with no `${…}` in its body no longer rewrites a binary body through the
  lossy text view (multipart/gzip bodies survive byte-for-byte).
- **Encoding correctness** (`camio-automate`): a URL *path* position keeps `/`
  unencoded (traversal probes are not defeated by `%2F`), null prefixes are
  not offered in URL/form contexts, and two encodings that produce identical
  bytes no longer emit the same request twice.
- **Input discovery** (`camio-automate`): JSON arrays of objects and nested
  scalar objects are discovered with `items.0.id`-style paths, every value of
  a repeated header is reported, `;`-separated legacy form bodies are split,
  JSON *string* slots that look numeric are no longer mis-encoded as numbers,
  and a payload starting with `#` (`#<script>`, `#!`) is no longer dropped as
  a comment.
- **Scanner accuracy** (`camio-scan`): "introspection disabled" errors are no
  longer reported as *enabled* introspection; CORS `null`-origin and
  suffix-reflection misconfigurations are detected; exposed-API-doc paths
  require a successful response (a 404 at `/swagger.json` is normal, not a
  finding); reflected-input findings redact credential-shaped values; the
  sensitive-key set covers `JSESSIONID`/`PHPSESSID`/`sid`/`jwt`/`auth`; and the
  bare `odbc` token requires an error context.
- **Panics on ordinary target data** (`camio-automate::chain`,
  `camio-scan::input_echo`): truncating a 1 MiB+ response body (or a long
  needle) at a raw byte offset now floors to a char boundary.
- **Import scoping** (`camio-import`): Burp XML field scoping is derived from
  a stack of open element names rather than a depth counter (defense in depth
  against a desynchronized invariant), and control characters in headers are
  refused with a reported warning rather than stored for replay.
- **Proxy relays and upgrades** (`camio-proxy`): blind relays and `ws://`
  relays now have a 15-minute idle deadline instead of pinning two threads +
  two sockets forever; Match & Replace request rules apply to a WebSocket
  handshake; and a TLS (`wss://`/`https://`) upgrade is refused honestly
  instead of being rebuilt as a cleartext request to port 80.
- **Active checks** (`camio-active`): the OAST blind-SSRF check waits one settle
  window for the whole run instead of `settle` per probe (N× blocking removed).
- **CLI enforcement** (`camio-cli`): `camio subfinder` and `camio launch --url`
  run the shared scope/policy path, `camio crawl` is gated as an ACTIVE action
  (so it requires explicit targets like the scanner), store failures on
  fuzz/activescan/nuclei are propagated instead of printed as "saved 0", and
  observed URLs/hosts after an httpx or Nuclei run are re-decided so a redirect
  or certificate name cannot quietly widen scope.
- **Storage** (`camio-store`): metadata queries have a no-body variant
  (`query_metadata`) that replaces the zero-filled length-sized placeholder
  bodies (the app site map and the CLI summary path use it), batch writes take
  the write lock up front, labels/saved searches are length-bounded, and task
  records saturate their `u64 → i64` casts with a bounded list limit.

## [0.1.0] — 2026-11-12

First tagged release: a working, local-first web-security workbench with
best-in-class fingerprint transparency.
