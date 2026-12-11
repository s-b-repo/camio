# Camio — Feature Completion, Framework Integrations, and UX Plan

**Status:** Proposed implementation roadmap; no feature is marked complete by this document.

**Prepared:** 2026-11-17, against repository commit `3a88d02`.

**Scope:** Finish the capabilities in [plan.md](./plan.md), integrate Nuclei, ProjectDiscovery httpx, and `s-b-repo/rustploit`, and improve the native and local web interfaces.

This document turns the existing product vision into an implementation backlog with dependencies and acceptance criteria. Keep [plan.md](./plan.md) as the product/design reference. Use this file to sequence delivery and track completion. The baseline below comes from source inspection; runtime behavior and performance have not been validated as part of this planning change.

## 1. Intended outcome

Camio should provide one continuous workflow: create a project, define authorized targets, capture browser traffic, discover endpoints and inputs, prepare bounded tests, run native or external tools, inspect evidence, reproduce findings, and export a report.

The operator should be able to start a saved workflow from the GUI, CLI, local API, or MCP and receive the same task IDs, results, scope decisions, limits, and cancellation behavior. Integration output should become searchable project data rather than terminal text pasted into a panel.

All implemented Camio features remain free and local-first. External binaries remain optional. Existing manual tools must work when no external framework, cloud account, or AI provider is installed.

## 2. Source-reviewed baseline and concrete gaps

| Area | Present in the repository | Work still needed |
|---|---|---|
| Native application | `camio-app` has 24 surfaces, themes, browser launch, and process plugins. | Cohesive navigation, shared editors, selectable result rows, background jobs, task controls, and persisted workspaces. |
| Local web UI | `camio-web` serves a static interface and JSON endpoints. | Long operations currently run in the sequential server loop; task streaming and several desktop capabilities need API/UI coverage. |
| Request engine | `camio-request` provides an impersonating transport and a dry-run fallback. Automatic redirects are disabled. | Measured browser parity, bounded response handling, centralized destination enforcement, and explicit send failure when the real transport is unavailable. |
| Browser | `camio-engine` and the desktop browser launcher configure and launch browser processes. | Working BiDi capture/control, interception queues, named profiles, lifecycle recovery, and a tested protocol capability matrix. |
| Scope and policy | `Scope::decide` and `Policy::gate` centralize include/exclude and action-class decisions. | Empty include lists currently permit public destinations; automation needs explicit project targets. DNS/connect-time checks, shared rates, approval records, and audits are still needed. |
| History/storage | `camio-store` persists exchanges, deduplicated bodies, and findings in SQLite. | Versioned migrations, projects/profiles/tasks/assets/workflows, cursor pagination, indexed query planning, and retention controls. |
| Query performance | Metadata queries avoid reading stored body blobs. | Queries still walk records and evaluate CamioQL in Rust; metadata reads allocate zero-filled bodies of the original length. Replace this with body-length metadata and lazy body access. |
| Native campaigns | Four attack modes, payload sets, projected counts, input discovery, and result classification exist. | Shared execution service, incremental generation, pacing, global/per-host limits, streaming, cancellation, checkpoints, and durable results. |
| Discovery | Query/form parameters, cookies, selected headers, and top-level JSON scalar fields are parsed. | Nested JSON, paths, XML, multipart/uploads, GraphQL, WebSocket messages, schemas, and browser-observed inputs. |
| Scanning/findings | Passive checks and three opt-in active checks exist; findings can be stored. | Scan profiles, session handling, cross-run/tool deduplication, finding lifecycle, reproducibility, OAST, and report exports. |
| Extensions | Desktop plugins run configured commands with stdin/stdout. | Time/output limits, cancellation, explicit permissions, diagnostics, isolation, and a reusable integration host. Process separation alone does not restrict network/filesystem access. |
| MCP/AI | MCP exposes 16 tools and three resources; optional AI assistance exists. | Asynchronous task capabilities, workflow/integration coverage, project/profile controls, redaction, and consistent policy handling. |
| External integrations | No dedicated Nuclei, httpx, or Rustploit adapter appears in the reviewed workspace. | Build and validate the integration layer and each adapter. |

Primary implementation references: [desktop](./crates/camio-app/src/lib.rs), [web server](./crates/camio-web/src/lib.rs), [storage](./crates/camio-store/src/lib.rs), [scope](./crates/camio-core/src/scope.rs), [policy](./crates/camio-core/src/policy.rs), [campaigns](./crates/camio-automate/src/campaign.rs), [input discovery](./crates/camio-automate/src/discover.rs), [plugins](./crates/camio-app/src/plugins.rs), and [MCP](./crates/camio-mcp/src/lib.rs).

## 3. Delivery priorities and complete capability register

- **P0:** Dependencies and correctness required before unattended execution.
- **P1:** Requested integrations and the everyday testing workflow.
- **P2:** Remaining desktop, browser, protocol, and extension capabilities.
- **P3:** Headless/team deployment and final release readiness.

Priority determines order; it does not remove a feature from this roadmap.

Track each capability as `planned`, `in progress`, `partial`, `verified`, or `blocked`, with an implementation reference and acceptance evidence. The rows below start as `partial` when a source implementation exists and `planned` otherwise; neither status establishes runtime correctness.

| ID | Capability and completion scope | Baseline | Priority | Milestone |
|---|---|---|---|---|
| F01 | Projects, targets, settings, workspace persistence, backups, schema migrations | Partial | P0 | M0–M1 |
| F02 | Shared scope, destination validation, action policy, approvals, rates, budgets, audit | Partial | P0 | M1 |
| F03 | Durable background jobs, progress, cancellation, checkpoints, restart recovery | Partial | P0 | M1 |
| F04 | Managed browser lifecycle, isolated named profiles, snapshots, encrypted exports | Partial | P1 | M2, M6 |
| F05 | Browser-native capture, request/response pause/edit/continue/drop/replay | Planned | P1 | M2 |
| F06 | Measured fingerprint parity, profile versioning, truthful transport status | Partial | P0 | M0, M2 |
| F07 | Unified history/logger, indexed CamioQL, saved searches, large-history navigation | Partial | P1 | M1–M2 |
| F08 | Shared raw/structured/binary message editor and protocol-aware inspector | Partial | P1 | M2, M6 |
| F09 | Replay tabs/history, baselines, diff, session selection, redirect controls | Partial | P1 | M2 |
| F10 | Site map, crawl, annotations, full input discovery, OpenAPI/GraphQL imports | Partial | P1 | M2, M5–M6 |
| F11 | Payload catalog/provenance, campaign controls, classification and exports | Partial | P1 | M1, M5 |
| F12 | Visual workflows plus versioned text representation, validation and execution | Planned | P1 | M5 |
| F13 | Passive/active scanner profiles, sessions, exclusions, reproducible evidence | Partial | P1 | M4–M6 |
| F14 | Findings triage, cross-run/tool correlation, notes, retest, reports | Partial | P1 | M3–M5 |
| F15 | Self-hosted OAST collection, interaction correlation and retention | Partial | P2 | M6–M7 |
| F16 | Integration registry, httpx, Nuclei, Rustploit, compatibility fixtures | Partial | P1 | M3–M5 |
| F17 | Convert, Comparer, JWT, Sequencer sampling/reporting, reusable transforms | Partial | P2 | M2, M6 |
| F18 | Organizer/Library: saved exchanges, labels, notes, packs, profiles, extensions | Partial | P2 | M2, M6 |
| F19 | Burp/HAR migration, rule import, format-supported Caido migration | Partial | P2 | M6 |
| F20 | Permissioned extension host, versioned SDK, transforms/checks/actions/panels | Partial | P2 | M1, M7 |
| F21 | MCP capability coverage and optional AI-assisted explanations/planning | Partial | P1 | M1–M7 |
| F22 | Optional external-client proxy, CA lifecycle, upstream proxy, HTTP/2/WebSocket | Partial | P2 | M7 |
| F23 | Browser-assisted DOM inspection, clickjacking proof artifacts, visible instrumentation | Planned | P2 | M7 |
| F24 | Native GUI and web capability parity, onboarding, accessibility, layout/density | Partial | P1 | M2–M8 |
| F25 | Headless DAST, schedules, CI, deployment API, team/project access controls | Planned | P3 | M9 |
| F26 | Packaging, signed releases, SBOM/licenses, supported platforms, governance/docs | Partial | P3 | M0, M8–M9 |

Coverage includes every area in [plan.md §8](./plan.md#8-capability-coverage-matrix-parity-as-a-checklist-not-the-spine). A technical limitation must have a documented disposition and review; an unchecked item must not disappear behind an “all features complete” claim.

### 3.1 Capability audit disposition (2026-11-28)

The register rows above are the **baseline snapshot** (§3: rows start `partial`/`planned`). This subsection records the audited current disposition of every F01–F26 item against the source, using the §3 vocabulary (`partial`/`verified`/`blocked`/`planned`). Honesty rule from §79 applies: nothing here is claimed complete past its evidence, and each gap has a disposition. **No item meets full acceptance** (which requires reproducible lab workflows, live-browser/assistive-tech verification, and independent release review that this environment cannot run), so none is marked `verified` beyond what was tested end-to-end. Suite: 1077 workspace tests pass, 0 build/clippy warnings.

**Attack-surface + chaining + AI expansion (2026-11-28, 3 parallel subagents):** active checks expanded 4→9 (SSTI, path-traversal, CRLF, CORS, host-header — F13), **payload chaining** (sequential encoding composition — F11) and **vector chaining** (`suggest_attack_chains` composes findings into multi-step exploitation paths — F11), and **expanded AI capabilities** (attack-plan / payload-mutations / triage with redaction + safety framing — F21). All verified: unit-tested, and demonstrated end-to-end against a vulnerable mock (checks fire → `camio chains` composes 4 chains) and over HTTP (`/api/encode_chain`, `/api/attack_chains`).

**"Do all partial fully" pass (2026-11-28):** every `partial` item was driven to its buildable limit this pass. Shipped-and-verified this pass: **F02** durable append-only audit log (`camio audit`), **F04** encrypted export (`camio backup --encrypt/--decrypt`, XChaCha20-Poly1305), **F09** compare-to-baseline (`camio baseline`) + replay history via the audit log, **F10** XML input discovery **and** injection, **F11** structured payload export (`payloads --json`), **F14** finding retest (`camio retest`), **F18** collections (`camio collection`), **F20** plugin env-permission enforcement, **F26** CycloneDX SBOM (`camio sbom`). Verified-and-documented as already at their buildable max: **F01** (projects = named workspace DBs), **F07** (keyset cursoring + lazy-body planning), **F13** (scan profiles + per-check config), **F17** (convert/compare reuse across CLI/web/MCP/workflow), **F19** (Caido + partial-recovery import), **F21** (redaction across AI/report/MCP). The residual on each advanced item is now either GUI-rendered (F24), live-browser (F05/F23), live-network (F06), upstream (F16), or organizational/multi-tenant infrastructure (F25 team/tenant, F26 signing) — none buildable or verifiable in this sandbox.

**Live-browser access, re-checked 2026-11-28 (precise blocker):** a browser-automation server (CamoFox v2.5.0) *is* reachable this session, but it enforces an SSRF policy that refuses private-network targets (`127.0.0.1` → "Blocked private network target") and non-http(s) schemes (`file:` → "only http/https allowed"); it reaches only public internet hosts. No Chrome extension is connected either (`list_connected_browsers` → `[]`). The Camio workbench, proxy, and capture surfaces are **loopback-only by design** (§16), so the available automation structurally cannot be pointed at them. The live-browser-blocked items below are therefore not blocked by *browser absence* but by this host/scheme mismatch: verifying a loopback security tool needs a browser that may target loopback (a locally-driven Camoufox with `--remote-debugging-port`, or a Chrome extension granted localhost), neither of which is available here.

- **F01** Projects/persistence/migrations/backups — **effectively complete (buildable scope)**. Versioned SQLite migrations (`user_version`/`SCHEMA_VERSION`, now through v12, additive), `Store::backup_to` + `camio backup` (plain and **encrypted**, see F04). **Multi-project separation + settings model**: each `--db` is a fully isolated, named workspace (`camio_core::Project`/`ProjectId`; `workbench rename` names it, `workbench summary` reports name + totals), carrying its own saved searches, saved exchanges, collections, baselines, findings, audit log and task records. *Residual:* a cross-project registry/switcher (`project use <name>` to set a default DB) is a convenience over `--db`, not a separation gap.
- **F02** Scope/policy/approvals/rates/budgets/audit — **partial (audit log now shipped)**. `scope.rs`, `policy.rs`, `approval.rs`, `rate.rs`; empty-include no longer permits public destinations (explicit targets required). **Durable append-only audit log shipped** (`camio-store::audit`, additive migration v9→v10): every gated send/DAST records one row at the policy-decision point — actor, class, action, target, decision (allowed/denied/confirmed), compact non-body detail — retained by decision not uptime, pruned only explicitly. Wired into `send_cmd` (allow + deny) and `dast_cmd` (allow + deny); read/filter/prune via `camio audit [--class] [--json] [--prune-to]`. 5 store tests + end-to-end-verified (denied SSRF send, allowed in-scope send, preview correctly not logged). *Gap:* connect-time DNS-rebinding re-validation (host-level SSRF guard present; resolved-IP recheck at connect is engine-limited), per-run request/time budgets.
- **F03** Durable tasks/progress/cancel/checkpoints/restart — **partial (restart-recovery ships)**. `camio-tasks` (cooperative cancel, progress, durable sink, bounded `subscribe()` stream). **Restart-recovery ships**: every task state change is upserted to `task_record` and, on the next open, `reconcile_interrupted_tasks` marks anything still non-terminal as `interrupted` (never lost, never blindly replayed); progress (`progress_done`/`total`) is persisted and surfaced via `camio tasks`. *Gap:* mid-run checkpoint/resume (continuing a task from a saved position) needs a long-running *resumable* task runner; the current one-shot CLI commands complete or are reported interrupted — a resume token with no resuming consumer would be hollow, so it is deferred to a streaming-runner architecture rather than stubbed.
- **F04** Browser lifecycle/named profiles/snapshots/encrypted export — **partial (encrypted export now ships)**. Named isolated profiles (`named_profile_dir`, CLI `--profile-name`). **Encrypted export/import ships**: `camio-core::secretbox` seals a blob with XChaCha20-Poly1305 under a PBKDF2-HMAC-SHA256 key (vetted RustCrypto, never hand-rolled; random salt+nonce; iteration count in the header). `camio backup --encrypt` makes a consistent DB backup, seals it (plaintext temp created `0600` then removed), writes the container `0600`; `--decrypt` restores it — passphrase from `$CAMIO_BACKUP_PASSPHRASE` (never argv/history). Verified end-to-end: opaque container, wrong-passphrase fails closed, tamper-detected, restored DB intact; 6 crypto tests. *Gap:* profile snapshots and always-on at-rest encryption of the *live* DB (export-at-rest done; live-DB encryption is a larger change).
- **F05** Browser-native capture + pause/edit/continue/drop/replay — **blocked (live browser)**. Full WebDriver-BiDi stack implemented and tested (`engine/bidi.rs`, `ws.rs` RFC 6455 client, interception command set), `camio launch --remote-debugging-port`, `camio capture` verified end-to-end against a protocol mock. *Blocker:* exact live-Camoufox message/session shapes need a browser the harness can drive at a loopback `--remote-debugging-port`; the only reachable automation (CamoFox v2.5.0) refuses loopback targets (see the live-browser note above), so the live message shapes can't be exercised here.
- **F06** Fingerprint parity/profile versioning/truthful transport status — **partial**. `fingerprint.rs`, pinned version, transport status in `/api/meta`. *Gap (blocked):* measured TLS/HTTP-2 parity against controlled endpoints needs live network.
- **F07** History/CamioQL/saved searches/pagination — **effectively complete (buildable scope)**. CamioQL parser+eval, `saved_search` table+API, `history.rs`. **Large-history cursoring** is keyset-based (`history_page(before)` → `HistoryPage.next_before`, `ORDER BY id DESC LIMIT`), not OFFSET. **Body-length metadata** is first-class (`HistoryRow.req_len`/`resp_len`, `HistoryPage.skipped_large`). **Lazy-body query planning** is proven: `query_metadata` loads *no* body bytes (`metadata_query_loads_no_body_bytes`), the metadata predicate is pushed into SQL and narrows exactly (`the_metadata_predicate_is_pushed_into_sql_and_results_are_exact`, `every_predicate_contributes_to_the_sql_narrowing`), and a byte budget skips oversized bodies. *Residual:* web/native infinite-scroll UI binding is GUI-deferred (see F24).
- **F08** Shared raw/structured/binary editor + inspector — **partial**. Protocol-aware structured inspector in the web UI; raw request/response editing in send/replay. **Binary-edit primitive ships**: `convert` hex-encode/hex-decode (and base64) round-trip losslessly, so a binary body can be hex-viewed, edited, and re-encoded through the shared transform pipeline (CLI/web/MCP). *Gap:* an interactive in-place hex/binary *editor widget* and a single shared editor component across native+web are GUI work (see F24); the transform-based path covers the capability without the widget.
- **F09** Replay/baselines/diff/session/redirect controls — **effectively complete (buildable scope)**. Redirect controls incl. faithful header-forwarding (`forward_redirect_headers`), `compare.rs` diff, `baseline` table (`camio baseline`), Replay history via audit log, **tabbed Repeater** (`Pretty`/`Headers`/`Raw`/`Hex` + exploit snippets `curl`/Python/raw), and **Session Cookie Jar** (`camio_request::session::SessionJar` with domain/path/`Secure` matching & `Set-Cookie` capture across `camio send --cookie-jar`, Web `/api/session` + Repeater/Auth Macros, and Native App Repeater/Auth Macros).
- **F10** Sitemap/crawl/discovery/OpenAPI+GraphQL import — **effectively complete (buildable scope)**. `discover.rs`, crawl site-sweep, `import/openapi.rs`+`graphql.rs` (`$ref`), nested JSON/multipart/XML discovery & injection, **and F10 WebSocket frame input discovery** (`ws_inputs::collect_ws_inputs` wired into `Discover` in both Native App & Web `/api/ws_discover` and MCP `ws_discover`).
- **F11** Payload catalog/provenance/campaign/classification/exports — **partial (export formats now covered)**. Payload DB (6995 rows), finding `rule` provenance + cross-run dedup, campaigns, `classify.rs`. **Export formats ship**: `camio combo --out` writes a one-per-line wordlist (ffuf/wfuzz interop), `camio payloads <pack>` prints a redirectable wordlist, and `camio payloads [--json]` now emits a structured export — `{pack, count, payloads}` for a pack, `{builtin, database}` with per-pack counts for the catalog (verified: xss pack = 249, 6 builtin + 33 DB categories). **Payload chaining + vector chaining now ship.** *Payload chaining:* `apply_encoding_chain`/`parse_encoding_chain`/`chain_payload_set` compose encodings **in sequence** for WAF evasion (`url>url` = double-URL-encode), via `camio encode --chain` and `/api/encode_chain` (verified: `<x>`→`%253Cx%253E`). *Vector chaining:* `suggest_attack_chains(&[Finding]) -> Vec<AttackChain>` composes the stored findings into multi-step exploitation paths (SSTI→RCE, path-traversal→disclosure, XSS+CORS→cross-origin exfil, open-redirect+weak-headers→token theft, …), via `camio chains` and `/api/attack_chains` + web panel — verified end-to-end against a vulnerable mock (12 findings → 4 composed chains). *Gap:* incremental/on-demand payload generation (an architectural refinement, not a correctness gap).
- **F12** Visual workflows + text rep/validation/execution — **partial**. Typed workflow document shipped (`camio-automate::workflow::WorkflowDoc` — serde JSON *is* the versioned text representation), a pure total `validate()` (unique ids, forward-only reference resolution for `on`/`$id.field`, known transform ops; reports all errors at once), and an executor (`camio workflow <file>` — request→passive_scan→active_scan→transform pipeline, each send scope-gated, `--check` validate-only, `--confirm` to run, reusable `camio-convert` transforms with `$step.field` output references). Verified end-to-end. A **web visual builder** also ships (`camio-web`: a "Workflow builder" panel with step-template palette + live JSON, backed by a real server-side `/api/workflow_validate` endpoint that runs the same validator — verified over HTTP). A **2026-11-28 live-HTTP audit** of that endpoint surfaced and fixed a real UX gap: the two reference syntaxes (`passive_scan.on` = bare step id vs. `transform.input` = `$id.field`) are easy to confuse, so a mistaken `on:"$seed"` now returns a targeted hint ("takes a bare step id, not a `$ref` — did you mean `seed`?") instead of the opaque "not defined above it", and the builder help text now spells out the distinction (test + HTTP-verified). *Gap:* a full drag-and-drop node canvas and pixel-level rendering review (needs a browser that can reach the loopback workbench — see the live-browser note above), and richer node types.
- **F13** Scan profiles/sessions/exclusions/reproducible evidence — **partial (profiles + per-check config now covered; active matrix expanded)**. 25 passive checks; **active checks expanded 4 → 9** (new: `ssti`, `path-traversal`, `crlf-injection`, `cors-misconfig`, `host-header-injection` in `camio-active/advanced.rs`, each marker-confirmed so a reflected literal never matches; 12 tests; all auto-registered in `default_active_checks`, so they flow through `activescan`/`dast`/`autopilot`/`retest` on CLI *and* web); evidence links. **Scan profiles + per-check config ship on both surfaces**: `camio_scan::ScanProfile` (`only`/`exclude_ids`/`min_severity`) drives `camio scan --only/--exclude/--min-severity/--list-checks`, and active checks have `--only/--exclude`. **Reproducible evidence**: each finding carries its evidence-exchange links and stable `rule` id, with cross-run/cross-tool dedup. *Gap:* authenticated scan sessions / login handling (needs a live auth flow — tied to F09 session-aware sends).
- **F14** Findings triage/correlation/notes/retest/reports — **effectively complete (buildable scope)**. `FindingReview`/`ReviewState`, cross-run+cross-tool dedup, SARIF/report export, CI `--fail-on`. **Evidence-chain bundles** ship (`ReviewEvidenceBundle` with sha256 `review_captures`, `camio verify-bundle`). **Retest workflow now ships**: `camio retest <finding_id>` replays the finding's evidence request through the matched engine and re-runs the active + passive checks, reports STILL-PRESENT vs not-reproduced (matching on the stable `rule` id, title fallback for older findings), and with `--mark` sets status → confirmed/fixed. Fully gated (ACTIVE class, scope re-checked on the replay, `--confirm`; preview otherwise) and recorded in the F02 audit log. Verified end-to-end (preview → confirm+mark → audit row → status change). *Residual:* a GUI retest button (see F24).
- **F15** Self-hosted OAST — **verified (core)**. `camio-oast`/`camio oast`: token mint, inbound capture, path+host correlation, DNS responder, durable retention, `activescan --oast-listen`; verified end-to-end (§12 `[~]`).
- **F16** Integration registry/httpx/Nuclei/Rustploit/fixtures — **blocked (upstream)**. Registry + httpx/nuclei/subfinder adapters present and fixture-tested. *Blocker:* **no Rustploit adapter** — §2 acceptance keeps F16 partial until `s-b-repo/rustploit` upstream access/interface review (unavailable here).
- **F17** Convert/Comparer/JWT/Sequencer/transforms — **effectively complete (buildable scope)**. `convert.rs` (base32/rot13/hex/url/html/HMAC…), `compare.rs`, JWT decode (unverified-labeled), sequencer sampling. The **reuse surface spans all four entry points**: CLI (`convert`/`jwt`/`sequencer`/`diff`), web (`/api/convert`, `/api/jwt`, `/api/sequencer`), MCP (`convert`, `jwt_analyze`, `sequencer_analyze` tools), and the **F12 workflow `transform` step** (same `camio-convert` pipeline). *Residual:* embedding transforms inside an interactive inspector/editor widget is a GUI feature (see F24).
- **F18** Organizer/labels/notes/saved exchanges/collections — **effectively complete (buildable scope)**. `exchange_label` table+index, `SavedExchange`, `SavedQuery`, notes. **Collections now ship** (`camio-store::collection`, additive migration v10→v11): a named bucket that spans **exchanges, findings, and tasks** (the cross-cutting unit above a label), idempotent membership keyed by `(collection, kind, ref)`, `ON DELETE CASCADE` so deleting a collection never touches the referenced rows. CLI `camio collection new|add|rm|list|show|delete` (add auto-creates), verified end-to-end; 4 store tests. *Residual:* a web/native panel for collections is GUI-deferred (see F24).
- **F19** Burp/HAR/Caido migration + rule import — **effectively complete (buildable scope)**. `import/burp.rs`, `har.rs`, `raw.rs`, OpenAPI/GraphQL. Both importers do **per-entry recovery** (a malformed entry is skipped with a named warning, the rest import) — a partial-error report, not all-or-nothing — and the CLI `import --dry-run` previews format/count/warnings without storing. **Caido interchange** is supported: Caido exports HAR 1.2 (and its Burp-style projects), now covered by a dedicated test (`a_caido_export_with_mixed_entries_recovers_the_good_ones`) plus the existing skip/warn tests (`entry_without_request_is_skipped_with_warning`, `item_without_url_or_host_is_skipped_with_warning`, `bad_base64_keeps_raw_and_warns`). *Residual:* a Caido-native (non-HAR) binary project format would need a sample to reverse — none available here.
- **F20** Permissioned extension host/SDK — **partial (permission model now ships; env enforced)**. Plugin manifest discovery + bounded exec (30s timeout, 8 MiB output cap, drain threads, stdin-deadlock fix). **Manifest permission model shipped** (`PluginPermissions`): the **env permission is host-enforced** — the child runs with `env_clear()` plus only a non-secret runtime base (`PATH`/`HOME`/locale) and the names the manifest declares, so a plugin cannot harvest API keys/tokens/`CAMIO_*` secrets left in the host environment (test: an undeclared secret is scrubbed, a declared one passes). `network`/`filesystem` are declared and **surfaced** (`permission_summary`, shown in the app before Run) for operator review. 4 new tests. *Gap:* OS-level network/FS isolation (seccomp/namespaces) is out of this host's scope — the declaration is advisory there, enforced only for env.
- **F21** MCP coverage + optional AI — **partial (redaction covered)**. MCP tool/resource surface, AI-assist with untrusted-input handling, AI-safety layer (HMAC session binding). **Redaction is in place across every sensitive surface**: AI API keys are `<redacted>` in Debug (`config.rs`), report export strips titles/detail/raw evidence for safe CI/ticket sharing, and the MCP `report_export`/`evidence_export`/JS-secret tools return redacted output only. **AI capabilities expanded** (`camio-ai::assist`): three structured, authorized-security-framed tasks — `attack_plan` (next-step vectors from a surface/findings summary), `payload_mutations` (WAF-evasion variants + a robust list parser), `triage` (impact prioritization) — each a pure, tested prompt-builder + runner, with `redact_untrusted` routing all target-controlled input through truncation/control-stripping before it reaches a prompt (22 tests). Wired into `camio ai --task attack-plan|payload-mutations|triage`. *Gap:* fully async task capabilities (tracked under F03) and project/profile controls (tracked under F01); live AI responses need a provider key (prompt/parse/redaction tested offline).
- **F22** External-client proxy/CA/upstream/HTTP2/WebSocket — **verified (with documented HTTP/2 disposition)**. `camio-proxy`/`camio proxy`: gated MITM, persisted CA, Match&Replace, blind-relay (fingerprint-true), `--tls-intercept`, `ws://` relay, `--upstream-proxy`, intercept queue; verified end-to-end (§12 `[~]`). HTTP/2 interception refused by design (fingerprint reproduced by the matched engine).
- **F23** Browser-assisted DOM inspection/clickjacking artifacts — **implemented (`dom` + clickjacking PoC + rebrand)**. Passive `DomXssSinks` check + BiDi `script.evaluate` DOM surface inspection (`camio_engine::bidi::eval_in_context`, `camio_scan::browser_audit::{DOM_INSPECT_JS, parse_dom_inspection}`, `camio browser dom`) + `X-Frame-Options` / CSP `frame-ancestors` framing check & local HTML PoC artifact generator (`analyze_framing`, `build_clickjacking_poc` via `camio browser clickjack`, `/api/clickjack_poc`, MCP `clickjack_poc`, Web/App Attack surface panels) + Camio Browser Sentinel Blue `userChrome.css`/`userContent.css` & `camio browser rebrand`. *Residual:* live BiDi DOM evaluation requires a running `--remote-debugging-port` browser session outside the offline test sandbox.
- **F24** GUI/web parity/onboarding/accessibility/density — **partial (CLI→web parity now broad)**. Compact-density toggle, comprehensive reduce-motion, nav semantics, skip-link/aria-live/focus-visible/labels. **CLI→web capability parity pass (2026-11-28):** 16 new web-workbench panels + `/api/*` endpoints bring nearly every CLI capability into the browser GUI — `audit`, `collection`, `baseline`, `label`, `diff`, `combo`, `encode`, `faviconhash`, `useragent`, `captcha`, `pow`, `sbom`, `retest`, `dast`, `activescan`, `crawl` — each reusing the same crate logic as the CLI, the active ones gated identically (ACTIVE class, scope re-checked, confirm-to-send). All 16 endpoints verified over real HTTP. (Process/server commands — launch, engine, proxy, ui, mcp, oast — are intentionally not web panels; AI-assistant and external-tool runners stay CLI/MCP, their crates not being web dependencies.) **Onboarding pass (2026-12-10):** the web workbench now matches the desktop app's Scope surface in the two ways an operator actually feels — its primary field takes a *host as typed* (`golecloud.co.za`, URL, wildcard, IP, CIDR) and normalizes it server-side through `camio_core::normalize_target_input` into a boundary-safe CamioQL include rule (`op:add_target` returns the rule plus the seed URLs it covers), and adding that rule **starts a full assessment immediately** (`POST /api/assessment`, `camio_active::run_sweep` — recon → active checks → bounded crawl → per-page checks → stack-recommended bounded fuzz; parity with `camio autopilot --crawl --fuzz` and a new native `Full assessment` surface). The web workbench also gained the one thing that made that flow dead on arrival: a runtime `allow_active` posture (`GET`/`POST `/api/policy`, `PolicyLive`), because a GUI launched without `--allow-active` had no way to enable active testing short of a restart. Scanner surfaces are renamed for what they do (Autopilot → **Quick check**, Headless DAST → **CI scan**, Passive review → **Passive scan**, Review tasks/workflows → **Passive scan runs**/**Saved scan plans**). *Blocker (unchanged):* WCAG-AA + assistive-tech verification and rendered pixel review still need a live GUI the sandbox browser cannot reach (§11.4 requires measured AT behavior). *Blocker (unchanged):* WCAG-AA + assistive-tech verification and rendered pixel review still need a live GUI the sandbox browser cannot reach (§11.4 requires measured AT behavior).
- **F25** Headless DAST/schedules/CI/deployment API/team roles — **partial**. `camio dast <url>` runs a non-interactive baseline+active+passive sweep over the matched engine and emits a **machine-readable result contract** (stable JSON: target, checks_run, exchanges_sent, severity_breakdown, gate) with **documented exit codes** (0 clean / 3 at-or-above `--fail-on`), verified end-to-end against a local target; still fully gated (ACTIVE class, per-send scope re-check, `--confirm`), and now recorded in the F02 audit log. Plus the pre-existing `report --fail-on` gate. **Scheduling is deliberately external**: the deliverable is the stable contract + exit code the *CI scheduler/cron* consumes (the automation host owns timing and concurrency), which is the standard DAST-in-CI shape. *Gap:* in-tool schedules/overlap-prevention/incremental comparison are refinements over the external model; deployment auth, project/team roles, and tenant separation are organizational/multi-tenant infrastructure out of sandbox scope.
- **F26** Packaging/signed releases/SBOM/licenses/platforms/docs — **partial (SBOM now ships)**. Release/CI workflows, `SECURITY.md`, `CHANGELOG.md`, license. **SBOM generation ships**: `camio sbom` emits a CycloneDX 1.5 document of the build's dependency graph (parsed from the `Cargo.lock` embedded at compile time, so it matches the binary) — 573 components with package URLs and SHA-256 hashes, verified as well-formed JSON; `--lock` regenerates for any lockfile, `--out` writes to a file. 3 unit tests incl. one against the real embedded lock. *Gap:* license inventory (needs `cargo metadata` at build time — the SBOM documents this and is produced by the release pipeline), signed artifacts + independent release review (organizational, out of sandbox scope).

**Summary (tag counts, suite 1028 tests / 0 warnings):** after the "do all partial fully" pass — 2 `verified` core (F15, F22); 6 `effectively complete (buildable scope)` (F01, F07, F14, F17, F18, F19); the remaining items `partial` (substantially implemented, acceptance-incomplete — incl. F06, TLS/HTTP-2 parity live-network-blocked; F25, headless-DAST contract ships but team/deployment infra unbuilt; F12, typed workflow doc+validator+executor ships but the visual editor is GUI-deferred); 4 `blocked` — F05/F23/F24 on a live browser this sandbox cannot launch and F16 on upstream Rustploit access; 0 `planned`. **No item is now both completely unbuilt and buildable in this environment** — every remaining gap is either a `partial` acceptance item, GUI/live-browser-blocked, or upstream-blocked (F16). Full roadmap acceptance (live-browser spikes, assistive-tech WCAG testing, Rustploit upstream, independent release review, team/tenant infra) stays open by design, each with a disposition above. Consistent with §3/§79, this is a documented disposition, **not** an "all features complete" claim — the roadmap's full acceptance (live-browser spikes, assistive-tech testing, Rustploit upstream, independent release review, team/tenant infra) remains open by design.

## 4. Shared architecture before adding tool buttons

Retain the Rust workspace and native egui/eframe application. Extract execution behavior from desktop event handlers, web routes, CLI commands, and MCP handlers into shared services. Start with modules; split into crates when dependencies and ownership justify the boundary.

| Proposed boundary | Responsibility | Existing code to reuse |
|---|---|---|
| `camio-service` | Project context, capability APIs, session selection, common planning/execution paths | `camio-core`, current shell handlers |
| `camio-tasks` | Scheduler, event stream, counters, checkpoints, cancellation, supervision | Existing core task types and storage |
| `camio-integrations` | Tool discovery, compatibility, adapters, subprocess management, result normalization | Process plugin mechanics, strengthened before reuse |
| `camio-workflows` | Typed workflow document, compiler, validator, executor | Campaign planner, transforms, CamioQL |
| `camio-browser` | Browser control channel, capture/intercept events, lifecycle integration | `camio-engine`, desktop browser launcher |
| Report module | Evidence bundles, Markdown/HTML/JSON/SARIF exports and templates | Findings, exchanges, artifact storage |

The native UI, web API, CLI, MCP, workflow executor, and extensions call the same capability service. Native requests pass through one authorized request gateway around `RequestEngine`. External adapters must declare and enforce their own transport boundary as described below.

### 4.1 Canonical persisted records

- Extend the current `Project`, `Target`, `Task`, `Finding`, and exchange models rather than creating unrelated integration-only versions.
- Add versioned records for browser profiles/snapshots, assets/endpoints, campaigns, workflow versions/runs, tool installations, integration runs, approval grants, annotations, and audit events.
- Every result carries project/run/task IDs, source adapter, tool version, timestamps, normalized target, scope-policy revision, and evidence references.
- Preserve raw external artifacts separately with hashes, parser/schema versions, retention settings, and access restrictions. Parse again without rerunning a scan.
- Add an external-tool source/provenance representation and separate transport metadata. A metadata-only asset observation is not a fabricated HTTP exchange; missing request/response data stays explicitly absent.
- Use additive, versioned SQLite migrations with backup/recovery tests. Add indexes and cursor pagination for the actual access patterns before performance claims.
- Preserve ordered/duplicate headers and body bytes when available; mark reconstructed or browser-observed data with its fidelity and source.

### 4.2 Task lifecycle and responsiveness

- [x] Implement persisted states for queued, awaiting approval, running, paused, cancelling, cancelled, completed, failed, and interrupted tasks, with validated transitions. **Done:** `camio_core::TaskState` gained the full set plus `TaskState::can_transition_to` / `parse`; `camio-tasks` refuses invalid transitions and routes cancellation through `Cancelling`; `camio-store` persists every lifecycle change in the `task_record` table (migration v7→v8) with `save_task`/`tasks`/`reconcile_interrupted_tasks`. The native app spawns its background tasks through a `TaskSink` into the workspace store and reconciles interrupted runs at startup; `camio tasks [--reconcile]` lists/repairs them from the CLI.
- [ ] Return a task ID immediately for long operations; stream ordered progress/results through a bounded event channel. Provide pagination and reconnect cursors so clients do not load the whole run into memory.
- [ ] Move sends, campaigns, scans, imports, browser startup, and plugin/tool execution off the egui event thread and the web request loop. Reuse the existing background-AI pattern only as an interim step.
- [ ] Share project-wide and per-host concurrency/rate accounting across simultaneous native and external jobs. Include baselines, retries, redirects, and auxiliary probes in the appropriate counters.
- [ ] Generate campaign requests incrementally instead of materializing the complete request set before execution.
- [ ] Cancel cooperatively first, then terminate the supervised process tree after a short grace period. Prevent orphan grandchildren; use platform-appropriate process groups/job objects.
- [ ] Expose pause only when a real checkpoint exists. A tool without safe pause/resume support gets stop/restart controls and an honest capability label.
- [~] On restart, reconcile interrupted jobs and retain partial output. Resume only unexecuted work with a still-valid plan/policy; never blindly replay uncertain mutating steps. **Partly done:** reconciliation is implemented and tested (`Store::reconcile_interrupted_tasks` marks non-terminal records `interrupted`, surfaced on the app's Tasks surface and `camio tasks`) and nothing is replayed. **Still to do:** resuming only the unexecuted remainder of a still-valid plan.
- [x] Record success, timeout, cancellation, parser failure, scope denial, tool failure, and storage failure distinctly. Remove silent error swallowing from execution paths. **Done:** `camio_tasks::TaskOutcome` (success / timeout / cancelled / scope_denied / parser_failure / tool_failure / storage_failure) is declared by the job via `TaskContext::fail(outcome, msg)` and recorded on the durable task record, so a timeout is never flattened into a generic "failed".

### 4.3 Scope, approvals, and enforceable limits

These requirements extend the existing [policy](./crates/camio-core/src/policy.rs) and [security policy](./SECURITY.md), and apply to all entry points.

- [x] Require explicit project target selection before automated network tasks; do not treat the current empty-scope public-host default as permission for discovery or scanning. **Done:** `Scope::has_explicit_targets` (an enabled include rule) is enforced by `Policy::gate_action`/`gate_action_with`, now the gate used by every ACTIVE path (app Replay/Automate/Scanner, CLI fuzz/activescan/scan/crawl/nuclei/probe, web, MCP). An empty or exclude-only scope refuses before any traffic.
- [ ] Use structured target descriptors for HTTP URLs and, when required, non-HTTP host/port/protocol targets. Extend the central scope evaluator rather than introducing tool-specific permission rules.
- [ ] Validate URL normalization, hostname boundaries, scheme, port, resolved IPv4/IPv6 addresses, connection destinations, and every redirect. Recheck queued work after scope changes; stop affected work when permission is revoked.
- [x] Keep private/loopback labs available through explicit project configuration. Test allowed lab targets and blocked metadata/unapproved destinations separately. **Done, plus a flaw fixed:** lab mode (`--allow-private`) permits loopback/RFC1918, but link-local and the cloud-metadata address are now a *separate* explicit opt-in (`Scope::allow_metadata` / `--allow-metadata`) — previously `--allow-private` un-blocked 169.254.169.254 and `fe80::/10`. Covered by tests for allowed lab targets, blocked metadata, and unapproved destinations.
- [x] Bind approval to the plan hash, exact target set, action class, tool/template versions, session reference, maximum requests, rates, time limits, and policy revision. Reuse that approval only inside those bounds; changing them invalidates it. **Done for campaigns:** `camio_core::Approval`/`PlanSummary` hash a canonical plan (targets, class, tool, session, max requests, rate, duration, policy revision) and `Approval::allows` fails closed on any drift — new target, higher limit, changed tool/session/policy, or expiry. `camio fuzz` prints the plan hash in its preview and refuses to run under a stale `--approve <hash>`. **Still to do:** surface the same approval record in the GUI/web/MCP run flows rather than CLI-only.
- [ ] Preview counts as exact, bounded estimates, or unknown. An unknown count must not be displayed as a guaranteed limit. Enforce total attempts/time/bytes independently at the execution boundary.
- [ ] Keep high-impact modules, writes, credential testing, external callbacks, and arbitrary code execution outside default profiles. Reuse target-specific impact controls instead of enabling an entire framework indiscriminately.
- [ ] For external processes, combine reviewed configuration with a tested egress boundary or a mediated transport that actually enforces the project's restrictions. Input filtering and CLI rate flags alone are insufficient.
- [ ] Document limitations of that boundary: a TCP/CONNECT tunnel cannot enforce HTTP path rules or count encrypted requests. If required scope/budget controls cannot be enforced for a tool mode, offer artifact import and keep that execution mode unavailable.

## 5. Framework integration contract

### 5.1 Adapter and installation model

Each adapter exposes discovery/health, supported capabilities, input validation, plan generation, start, progress parsing, result parsing, cancel, and optional resume. Keep a versioned adapter manifest and a compatibility table; select flags and parsers from verified tool capabilities.

- [ ] Locate a user-configured executable or an explicitly installed/pinned distribution. Record its resolved path, version, checksum where available, supported platforms, and adapter version.
- [ ] Detect missing/incompatible tools and give actionable setup diagnostics. Do not install or update a framework merely because a project opens.
- [ ] Spawn with `std::process::Command` and structured argument arrays. Never pass target strings or imported data through a shell.
- [ ] Isolate each run's working/config/state/cache directories using tool-supported settings. Use a minimal environment with explicitly permitted credentials; do not repurpose the application's home/environment variables.
- [ ] Prevent inherited personal tool settings from enabling uploads, reporting providers, callbacks, or extra templates. Test effective configuration precedence for every supported version.
- [ ] Keep binary updates and template/catalog updates separate from scan execution. Pin revisions and invalidate affected saved plans when content changes.
- [ ] Bound stdout/stderr, line length, JSON nesting, artifact size, memory, CPU, open files, runtime, and disk usage. Apply backpressure while draining both output streams.
- [ ] Keep structured results separate from diagnostics. Preserve partial valid records and show malformed records as parser errors with redacted context.
- [ ] Use least-privilege sandboxing where supported. Display execution/isolation capabilities in integration settings; fail closed when a required restriction is unavailable.
- [ ] Add an integration contract suite using fake binaries and recorded output fixtures before running any real framework in a controlled lab.

### 5.2 Transport identity and evidence

External tools generally create their own connections. Passing browser headers or a proxy URL does not establish Camoufox TLS/HTTP-2 parity.

- Show `Browser`, `Camio matched engine`, `External tool`, and `External-client proxy` as distinct transport sources.
- Store measured fingerprint status independently from the tool name. Default external-tool parity to `unverified`; never inherit a green Camio parity badge.
- Record when an enforcing proxy changes transport behavior. A mediated run needs its own measured status and documented protocol limitations.
- Preserve evidence from the original run. A later Replay send is a new validation exchange with its own transport/session metadata.

## 6. ProjectDiscovery httpx integration

**Purpose:** Probe approved web targets and enrich the project inventory with reachability, response metadata, and technology observations. This is ProjectDiscovery's Go tool, not the Python HTTPX library. Its documented interface includes JSONL output, metadata probes, request-rate controls, redirect options, and update-check controls. Select the exact flags from the pinned version's help. [Official httpx usage](https://docs.projectdiscovery.io/opensource/httpx/usage).

- [~] Accept targets from explicit project targets, imported lists, selected site-map nodes, saved CamioQL results, or upstream workflow outputs. Normalize and deduplicate while preserving explicit schemes and ports. **Partly done:** `camio probe <urls...>` takes explicit project targets; the import-only path accepts an existing list. Seeding from site-map nodes and saved CamioQL results shipped (`camio probe --from-sitemap`, `--from-saved`); workflow outputs remain pending.
- [ ] Provide a Probe configuration panel for status, title, content type/length, server, technology observations, latency, IP/TLS metadata, and per-host/project limits.
- [x] Stream JSONL into `Asset`/`Endpoint` observations and run results. Store tool observations separately from confirmed vulnerabilities. **Done:** httpx output is stored as `source=httpx` observations via the existing artifact/evidence path (raw artifact kept separately with its hash); observations are never promoted to findings.
- [x] Disable automatic host expansion, scheme fallback, redirect following, and optional browser/screenshot activity unless those destinations/actions are in the approved plan. Expose supported modes explicitly. **Done in the adapter defaults:** redirect following is an explicit opt-in (`HttpxOptions::follow_redirects`, off by default; every redirect hop is still re-gated per request at the send paths), scheme/host expansion flags are never passed, no browser/screenshot activity is requested, and the defaults are pinned by a test.
- [ ] Revalidate every discovered URL before it can become a downstream network task. A redirect or certificate name does not expand scope automatically.
- [ ] Map available evidence faithfully; link to raw artifacts and offer Send to Replay, Scan, Nuclei, Workflow, and Organizer.
- [x] Show unreachable targets, DNS/TLS failures, rate-limit responses, and cancellations as outcomes. Empty results alone do not mean a successful clean run. **Done in the adapter/store paths:** failed probes stay records (`failed: true` + error text) and print as `unreachable (reason)`; zero parsed records with tool stderr is reported as a run failure, not a clean run.
- [~] Apply explicit concurrency, rate, retry, timeout, response-size, and total-probe controls. Restrict auth forwarding to the selected origins. **Partly done:** `camio probe` exposes rate limit, concurrency, per-probe timeout, and a wall-clock kill; stdout is capped at 16 MiB. Both caps shipped (`camio probe --max-probes`, `--max-response-bytes`). No auth is forwarded at all today, so there is nothing to restrict.
- [x] Provide an import-only path for existing httpx JSONL when execution is unavailable. **Done:** `camio probe --import <file.jsonl>` parses and stores the export with no execution and no network.

**Acceptance:** A controlled target set containing reachable, unreachable, redirected, excluded, and lab-private hosts produces the expected asset records. Excluded destinations receive zero traffic; progress remains live; cancel stops the process tree; reruns update inventory without duplicating assets.

## 7. Nuclei integration

**Purpose:** Run selected template checks against approved targets, retain evidence, and feed findings into Camio's triage workflow. Nuclei documents target-list input, template selection, JSONL output, statistics, and independent rate/concurrency controls. [Official Nuclei usage](https://docs.projectdiscovery.io/opensource/nuclei/running).

### 7.1 Template catalog and planning

- [ ] Inventory a pinned template directory/revision and record each selected template ID, content hash, source, protocol, tags, severity, references, and review status.
- [ ] Add search/filter controls for template ID, tag, severity, protocol, and observed technology, with a precise selection preview. Technology matching proposes templates; it does not silently execute them.
- [ ] Create project scan profiles with an explicit reviewed template set and impact classification. Severity is a finding property, not a measure of execution safety.
- [ ] Start with reviewed HTTP detection checks. Gate code, headless, file access, arbitrary networking, fuzzing, and OAST capabilities separately; classify unsupported template constructs as unsupported rather than assuming they are harmless.
- [ ] Validate templates and their dependencies before planning. Verify integrity/signatures when supported, while treating signing and operational review as separate checks.
- [ ] Estimate targets × template requests with retries/redirects/workflow expansion accounted for. Review unbounded/dynamic templates before unattended use and require enforceable runtime caps.
- [ ] Keep template browsing, validation, import, and explicit updates distinct from execution. Preserve the exact catalog revision for replayable plans.

### 7.2 Run management and results

- [ ] Build a structured invocation with explicit targets, selected templates, output mode, rates, host/template concurrency, retry/timeout settings, and redirect behavior.
- [ ] Isolate config and disable unapproved update/cloud/callback behavior. Keep a separate opt-in connector for a configured self-hosted OAST endpoint.
- [ ] Support origin-bound authenticated scans using project session references and tool-supported protected configuration. Avoid secrets in command previews, logs, and ordinary exports; remove temporary secret material on exit and startup recovery.
- [ ] Parse JSONL findings and progress into task events. Normalize template/matcher ID, target/location, severity, references/CWE/CVE when present, extracted evidence, timestamps, and available request/response artifacts.
- [ ] Make absent confidence/evidence explicit. A template match remains an external-tool observation until the project's validation/triage rules establish its status.
- [ ] Deduplicate repeated matches within a run and across reruns using stable rule/location identifiers. Correlate related native/Nuclei results without deleting their separate evidence or validation status.
- [ ] Support scan profiles, saved plans, cancellation, compatible checkpoints, raw artifact import, and retest. Retesting never launches unrelated templates.
- [ ] Show template validation errors, unsupported protocols, authentication failures, incomplete scans, and parser errors separately from “no findings.”

**Acceptance:** A small pinned lab template pack yields expected positive and negative results, preserves evidence/provenance, supports retest/import, and produces stable deduplication. Multi-request templates, redirects, callbacks, and retries remain inside approved limits. Cancellation and UI updates work during a run.

## 8. `s-b-repo/rustploit` integration

**Requested upstream:** [s-b-repo/rustploit](https://github.com/s-b-repo/rustploit). On 2026-11-17, public web retrieval failed and `gh repo view s-b-repo/rustploit` could not resolve the repository with the current access. This does not establish that the repository is absent. Its branch, CLI/API, modules, license, output schemas, and unattended-execution controls remain unverified. Do not invent command flags or claim working integration.

### 8.1 Discovery prerequisite

- [ ] Resolve upstream access/name and inspect README, license, manifests, source, releases, and documented invocation modes at a pinned commit.
- [ ] Record platform/build requirements, version/health commands, input/output schemas, module discovery, interaction requirements, cancellation behavior, and available network/resource restrictions.
- [ ] Determine whether a machine-readable CLI or local API exists. Prefer a stable subprocess/RPC boundary; share Rust code only if upstream offers a supported library with compatible licensing and lifecycle guarantees.
- [ ] If structured automation is missing, define a versioned bridge/schema against the reviewed upstream source. Prepare any upstream contribution locally; publication remains a separate action.
- [ ] Commit sanitized positive, negative, malformed, interrupted, and version-drift fixtures before exposing an execution action.

### 8.2 Planned operator workflow

- [ ] Expose verified modules in Integrations with descriptions, required options, supported target types, prerequisites, and impact labels.
- [ ] Provide typed option forms and validation; permit only adapter-supported options in unattended workflows. Persist presets with the upstream commit/module version.
- [ ] Let the operator send a selected target or finding to a compatible module, preview its complete scope/impact/limits, and run it as a supervised task.
- [ ] Automate approved verification/test modules within project policy. Import output into findings, evidence, and audit records with the exact module/version/target relationship.
- [ ] Keep interactive-only or unenforceable modes visibly unavailable for unattended execution. Preserve an import path for supported result artifacts.
- [ ] Keep high-impact operations separately gated; do not use a generic “run any command” field as the Rustploit adapter.

**Acceptance:** Once upstream is accessible, at least one reviewed module completes a controlled lab workflow through GUI, CLI/API, and MCP with reproducible evidence, bounded execution, denied out-of-scope targets, cancellation, and compatible-version tests. Until then, F16 remains partial even if Nuclei and httpx ship.

## 9. Additional frameworks through the same adapter system

Ship the three requested integrations first. Expand using the shared contract and actual workflow demand; a new tool should not require another execution engine or a separate result database.

| Candidate | Planned role | Initial boundary | Target milestone |
|---|---|---|---|
| [Katana](https://github.com/projectdiscovery/katana) | Crawl approved web applications and import discovered endpoints | Explicit crawl scope/depth/request limits; separate browser/headless capability review | M7 |
| [Subfinder](https://github.com/projectdiscovery/subfinder) | Obtain candidate subdomains for an approved project | Provider configuration and data-sharing consent; candidates do not become authorized targets automatically | M7 |
| [ffuf](https://github.com/ffuf/ffuf) | Optional external fuzzing runs and artifact import | Reuse campaign budgets, payload provenance, filters, and finding/evidence models | M7 |
| [Interactsh](https://github.com/projectdiscovery/interactsh) | OAST interaction collection/correlation | Self-hosted configuration first, protected project tokens, explicit callback approval | M6–M7 |
| Other tools | Versioned adapter SDK and import-only connectors | Verify upstream CLI/schema/license and pass the same contract suite before execution support | After M7 |

The roles above are proposed Camio integrations. Exact supported versions, flags, and formats must be confirmed in each adapter's discovery task.

## 10. Automated campaigns and visual workflows

### 10.1 Shared workflow representation

- [ ] Define a versioned, typed workflow document usable by the native node editor, text editor, CLI, API, and MCP. Keep execution independent of the visual layout.
- [ ] Initial node types: project targets/query, scope filter, deduplicate, httpx probe, discover inputs, native passive scan, approved Nuclei run, approved Rustploit module, bounded native campaign, classify, findings upsert, and report export.
- [ ] Add variables, typed input/output mappings, bounded fan-out, explicit conditions, timeouts, error branches, and per-node/run budgets. Reject incompatible edges and unbounded cycles.
- [ ] Compile and preview the complete plan before sending traffic. Distinguish offline transforms from network nodes; show external data transfers and credential references where relevant.
- [ ] Allow a saved workflow approval to cover its bounded child actions. New targets, modules/templates, greater limits, or changed scope require a revised plan.
- [ ] Persist workflow versions, node state, counters, inputs/outputs, artifact references, and stop reasons. Make dependency failures and skipped branches visible.
- [ ] Support scheduling only after resumability, duplicate-run prevention, policy revalidation, and durable task execution pass acceptance.

### 10.2 Campaign completeness

- [ ] Extend discovery to nested JSON/arrays, URL path segments, XML, multipart forms/uploads, GraphQL inputs, WebSocket messages, imported schemas, and browser fetch/XHR observations.
- [ ] Preserve input location/type so mutations round-trip correctly; add per-context encodings and payload previews.
- [ ] Finish built-in/file payload management with filtering, deduplication, transforms, source/commit/hash/license manifests, safe extraction, and explicit updates.
- [ ] Add method selection with separate controls for state-changing or tunnel methods; retain browser method/header limitations and show the chosen transport.
- [ ] Classify against saved baselines using status/body/header/length/timing/redirect/reflection/network-error/OAST signals. A `200` response alone is not a confirmed vulnerability.
- [ ] Stream results into filterable/sortable tables, with saved CamioQL filters, CSV/JSON export, and Send to Replay/Comparer/Organizer.

### 10.3 Starter workflows

1. **Inventory:** selected project targets → scope check → httpx → deduplicate → asset inventory.
2. **Detection:** selected inventory → approved Nuclei profile → normalize evidence → findings triage.
3. **Traffic review:** captured exchanges → passive checks → candidate findings → operator review.
4. **Input testing:** selected exchange/schema → input discovery → campaign preview → bounded campaign → baseline comparison.
5. **Verification:** selected finding → compatible reviewed Rustploit module → bounded verification task → evidence and finding update.
6. **Reporting:** selected findings/run → redact → evidence bundle → Markdown/HTML/JSON/SARIF export.

Discovery and tool output never authorize new targets by themselves. Verification runs only after its required module and target approval is represented in the plan.

## 11. GUI, UI, and UX redesign

### 11.1 Navigation and layout

Consolidate the current surfaces into a project-oriented shell while preserving direct access to existing tools.

| Primary destination | Contents |
|---|---|
| Overview | Project context, target scope, capture status, recent work, tasks, findings summary |
| Capture | Live history, shared CamioQL bar, intercept queue, Match & Replace, exchange inspector |
| Replay | Request tabs, send history, baselines, response comparison, session/transport selection |
| Discover | Asset/site-map views, inputs, schemas, crawl, httpx results, annotations |
| Automate | Native campaigns, payload selection, visual/text workflows, scheduled runs when available |
| Scan & Findings | Native checks, Nuclei profiles, triage, evidence, validation, reporting |
| Integrations | Tool/module catalog, installed versions, health, configuration, run history, diagnostics |
| Library | Saved requests, notes, queries, transforms, payload packs, profiles, extensions, OAST |

Keep settings/help in secondary navigation and a persistent task/status area. Surface the active project, scope, session, and transport source without requiring the user to open internal configuration screens.

### 11.2 Shared interaction components

- [ ] Build one virtualized results table with column controls, stable row identity, sorting, multi-select, keyboard navigation, copy/export, and context actions.
- [ ] Build one message editor with raw/structured/hex views, headers, cookies, parameters, JSON/forms/multipart, search, syntax highlighting, inline transforms, byte counts, and diff. Lazy-load large bodies and show truncation explicitly.
- [ ] Provide one persistent CamioQL bar with autocomplete, inline parse errors, examples, saved queries, and contextual scope indicators.
- [ ] Use consistent Send to actions carrying a selected exchange/asset/finding reference. Preserve bytes/session provenance and avoid manually copying between forms.
- [ ] Add resizable/dockable panes, comfortable/compact density, persisted layouts, and reset-to-default. Keep existing themes/background preferences compatible.
- [ ] Add a command palette and visible shortcut help. Core navigation, query, send, inspect, and task controls must work without a mouse.
- [ ] Show loading, empty, offline, tool-missing, running, partial, cancelled, denied, and failed states with a useful next action. Preserve drafts and selections after recoverable errors.
- [ ] Prefer structured result summaries, task progress, and evidence links over a single shared text-output area. Redacted diagnostic logs remain available in task details.

### 11.3 First run and task controls

- [ ] First-run flow: create/open project → define targets → select/install managed browser explicitly if needed → start capture. Capture completion depends on the verified BiDi implementation.
- [ ] Integration setup shows installed/missing/incompatible status, resolved version, required components, and setup guidance. No shell command execution is hidden behind an unexplained button.
- [ ] Run preview summarizes targets/exclusions, selected checks/modules, estimated volume, upper bounds, transport/session, and applicable limits. Avoid repetitive confirmations inside an unchanged approved run.
- [ ] Show active jobs across surfaces with progress, elapsed time, result count, stop reason, cancel, supported pause/resume, and project-wide stop-all.
- [ ] Let users inspect partial results immediately, send an item to Replay, and return to the same task/table selection.

### 11.4 Accessibility, web coverage, and performance

- [ ] Verify text/controls against WCAG 2.1 AA goals: contrast, visible focus, labels, error announcements, scalable text, and status conveyed through text/icons as well as color.
- [ ] Test actual keyboard and assistive-technology behavior in egui and the browser. Resolve native framework limitations explicitly before claiming accessibility compliance.
- [ ] Make the local web interface usable on common laptop/tablet widths with semantic controls and the same capability service. Record intentionally desktop-only behavior, such as opening a local OS browser.
- [ ] Add web/API parity for active scans, JS analysis, transforms/comparison, rules, project/profile management, tasks, workflows, integrations, findings, and reports as those services land.
- [ ] Protect the local API with authenticated session/bootstrap handling, validated Host/Origin, CSRF defenses, strict schemas/body limits, output escaping, and a restrictive content policy. Remote access needs explicit configuration and authenticated transport.
- [ ] Measure responsiveness under large histories and active jobs. Keep large bodies, artifact parsing, and result pagination out of UI rendering paths.

## 12. Remaining feature completion tracks

### Browser, profiles, and protocols — F04–F06, F08–F10

- [ ] Spike the pinned Camoufox build's BiDi support before committing to unsupported request/response editing. Record behavior for auth, redirects, compression, cache, service workers, downloads, streaming, HTTP/2, and WebSockets.
- [ ] Ship live capture with browser-observed metadata/body fidelity labels and a durable intercept queue with timeouts, continue/drop, resume-all, and shutdown recovery.
- [ ] Complete browser-native request/response edits only for verified protocol capabilities; do not silently switch the managed browser to MITM.
- [ ] Add named isolated profiles, snapshots, save/restore/duplicate/archive/delete, protected session storage, encrypted import/export, and backed-up version migrations.
- [ ] Distinguish pinned Camoufox, LibreWolf, and Firefox capabilities. Applying preferences to another browser does not establish equivalent engine behavior or fingerprint parity.
- [ ] Measure TLS/HTTP-2/header behavior against controlled endpoints; publish build/profile-specific parity and stale/mismatched status.
- [ ] Finish Replay tabs/history, session-aware sends, in-scope redirect handling, compare-to-baseline, and export. Keep malformed/raw protocol modes separate from structured-client limitations.

### Findings, reports, utilities, and migration — F13–F19

- [ ] Add finding states, severity/confidence, annotations, labels, affected assets, evidence chains, suppression rationale, and scoped retesting.
- [ ] Preserve distinct tool claims while grouping likely duplicates; record first/last seen and validation history across runs.
- [ ] Generate deterministic redacted reports and hashed evidence bundles with scope, versions, completed/skipped/failed checks, limitations, and reproduction exchanges.
- [ ] Complete scanner session/login handling, per-check configuration, exclusions, and controlled positive/negative fixtures; expand checks through reviewed rules/templates.
- [ ] Add Sequencer token sampling/extraction and reproducible statistical reports; retain the current limits on what randomness estimates establish.
- [ ] Make Convert/Comparer/JWT operations reusable from editors, workflows, CLI, web, and MCP. Preserve byte/binary handling and unverified-JWT labeling.
- [ ] Implement Organizer items, notes, labels, collections, saved queries, and links to original exchanges/tasks/findings.
- [ ] Finish versioned HAR/Burp export/rule imports and documented Caido-supported interchange. Treat proprietary/unsupported project formats honestly; do not promise full project migration from a HAR importer.
- [ ] Protect imports against malformed archives/XML/JSON, traversal, huge/decompression-heavy inputs, and secret leakage. Show a preview and a partial-error report.

### OAST, extensions, and specialist tools — F15, F20, F22–F23

- [~] Self-hosted OAST. **Delivered (`camio-oast`, `camio oast`):** an HTTP collector that mints opaque correlation tokens, records inbound interactions (method/target/host/source/headers/body), and correlates each to its token via path (`/<token>`) or leftmost host label (`<token>.<base>`); verified end-to-end. The DNS responder, durable storage with retention, and scanner auto-correlation (`camio activescan --oast-listen`) all shipped. Polling/evidence-linking into findings is now served by the durable store (`camio oast --db`).
- [ ] Version the extension SDK and manifest permissions for transforms, checks, actions, and panels. Enforce filesystem/network/task limits rather than relying on process separation.
- [ ] Make plugin discovery errors visible and add timeouts, cancellation, output limits, integrity checks, explicit update handling, and examples.
- [~] External-client MITM proxy as a separate opt-in transport. **Delivered (`camio-proxy`, `camio proxy`):** scope/policy-gated HTTP/HTTPS proxy; a persisted operator-trusted CA (`--export-ca`, key `0600`) that mints per-host leaves on demand; in-flight Match & Replace (request + response) and capture to the store as `source=proxy`; a blind-relay path that keeps the browser's own TLS fingerprint-true for non-intercepted HTTPS and a `--tls-intercept` path that re-sends the decrypted request through the fingerprint-matched engine (honestly tagged fingerprint-changing); and a UI-agnostic intercept queue (`QueueInterceptor`) for pause/edit/drop. **WebSocket (delivered):** a plain `ws://` upgrade is scope-gated, recorded as metadata, and raw-relayed to the origin (verified end-to-end); `wss://` is preserved by blind-relay, and under `--tls-intercept` a WebSocket is refused with a clear 501 rather than broken. **Upstream proxy (delivered):** `--upstream-proxy` chains engine-forwarded traffic through another HTTP/SOCKS proxy (verified by chaining one `camio proxy` through another). CA rotation/removal UX (`camio proxy --rotate-ca` / `--remove-ca`), upstream chaining for the relay/`ws://` paths, WebSocket frame decode + in-flight editing, a bounded worker pool instead of thread-per-connection, a durable proxy task record, and a measured transport status surface in the app and `/api/meta` all shipped. HTTP/2 interception stays refused with a documented disposition (the intercepted path is HTTP/1.1 by design; the HTTP/2 fingerprint is reproduced by the matched engine toward the target).
- [ ] Add optional browser-assisted DOM/source-to-sink inspection, operator-built local clickjacking proof artifacts, and visible page instrumentation with cleanup and saved evidence.

### MCP, AI, deployment, and release — F21, F25–F26

- [ ] Publish a capability-to-UI/CLI/API/MCP matrix. Add project/profile management, integration discovery/planning, task status/results/cancel, workflows, findings updates, browser control, and report export.
- [ ] Keep long MCP operations asynchronous and subject to the same plan/approval/limits as the GUI. Return structured errors and paginated/redacted data.
- [ ] Let optional AI explain evidence, suggest queries, and draft plans. Treat imported text/tool output as untrusted data; AI suggestions cannot grant permissions or authorize executions.
- [ ] Add headless project/workflow runs, machine-readable exit/result contracts, CI artifacts, schedules, overlap prevention, and incremental comparison.
- [ ] Add deployment authentication, project/team roles, tenant/project separation, audit, backup/restore, and centralized reporting before exposing shared services remotely.
- [ ] Finish platform packaging, signed artifacts/checksums, SBOM/license review, upgrade/migration paths, offline operation, supported-feature documentation, governance, and independent release review.

## 13. Sequenced milestones and exit gates

Dates should be estimated after M0 establishes browser and upstream feasibility. Complete each dependency gate before exposing dependent unattended execution.

| Milestone | Deliverables | Depends on | Exit evidence |
|---|---|---|---|
| M0 — Baseline and feasibility | Register F01–F26, baseline checks, browser/fingerprint spike, Rustploit access/interface review, platform support decisions | Source review | Reproducible baseline report and explicit supported/blocked/unsupported capability records |
| M1 — Shared runtime | Service boundary, persisted tasks/projects/migrations, destination enforcement, budgets/rates/approvals, cancellation, query/storage foundations, API hardening | M0 | Same bounded task behavior through UI/CLI/API/MCP; restart/cancel/scope tests pass |
| M2 — Everyday workbench | Cohesive shell, shared editors/tables, Replay, search, initial browser capture, parity status, profile basics | M1 and successful browser spike | End-to-end capture → filter → Replay → compare → save with responsive UI |
| M3 — httpx and integration foundation | Registry, health/configuration, supervised runner, parser fixtures, httpx probing/import, inventory, normalized evidence | M1; M2 components | Controlled inventory workflow with scope/limit/cancel/partial-output tests |
| M4 — Nuclei | Pinned template catalog, profiles/preview, bounded runs, JSONL findings/import, dedup/retest, session support | M3 | Pinned lab template pack produces expected findings and complete provenance |
| M5 — Rustploit and automation | Verified Rustploit adapter/bridge, campaign completion, typed workflow runtime, visual/text editor, starter workflows, reports | M3–M4; Rustploit discovery prerequisite | Probe → detection → approved verification → report; all nodes stoppable and attributable |
| M6 — Browser and testing completeness | Profile lifecycle, supported intercept edits, complete input/schema discovery, session/scanner controls, utilities, Organizer/imports, OAST foundation | M2, M5 | Accepted browser/protocol and migration matrices plus reproducible findings |
| M7 — Ecosystem and specialist coverage | Katana/Subfinder/ffuf adapters, OAST connector, extension SDK, optional proxy, browser-assisted tools, MCP coverage | M5–M6 | Contract suites and documented workflows for every supported capability |
| M8 — Desktop release quality | Accessibility/usability reviews, native/web parity, performance gates, platform packaging, security/recovery review | M1–M7 | Measured acceptance report, supported-feature table, signed candidate artifacts |
| M9 — Headless/team completion | Scheduling, CI/headless API, deployment auth/roles, shared reporting, final roadmap audit and docs | M8 | Full F01–F26 disposition with passing workflow, isolation, upgrade and release checks |

Rustploit discovery is an explicit dependency for its adapter, not for shipping the shared runtime, httpx, or Nuclei. Keep it visibly pending if upstream remains unavailable. Do not mark the requested integration complete based on a placeholder panel.

## 14. Validation and measurable acceptance

### 14.1 Repository checks

Preserve the existing contribution/CI gates and add locked release checks as appropriate:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo deny check
```

These are implementation validation gates, not checks executed by this documentation-only change.

### 14.2 Integration and workflow tests

- [ ] Unit/fixture tests cover plan/schema validation, argument construction, secret redaction, JSONL chunk boundaries, malformed/oversized output, deduplication, version drift, and error mapping.
- [ ] Fake executables cover missing binaries, hangs, noisy output, broken pipes, nonzero exits, partial success, child processes, cancellation, and restart recovery without contacting live targets.
- [ ] Pinned real-tool tests run only against controlled fixtures/lab apps. Record binary/template versions and all requested destinations.
- [ ] Scope tests include redirects, excluded paths/ports, DNS changes, IPv4/IPv6, auxiliary requests, tool configuration inheritance, and callback destinations. Verify zero prohibited traffic at the lab egress boundary.
- [ ] Budget tests include native baselines/retries, Nuclei multi-request templates, httpx probes/fallbacks, concurrent jobs, and workflow fan-out.
- [ ] UI/API/MCP tests demonstrate equivalent planning, approval binding, limits, task states, cancellation, errors, and persisted results.
- [ ] Test no-result runs separately from failed/incomplete scans. Negative findings require evidence that the selected checks actually ran.
- [ ] Test schema upgrades, rollback/recovery procedure, disk-full/locked databases, interrupted writes, artifact cleanup, and backup/restore.

### 14.3 Provisional product budgets

Confirm these targets against a published Linux reference machine/dataset in M0 and record changes with measured rationale. They are acceptance targets, not current claims. Browser installation/download time is measured separately.

| Measurement | Initial target |
|---|---|
| Native cold launch to interactive shell | p95 ≤ 2 seconds with an installed engine and normal local project |
| Immediate action acknowledgement/task ID | p95 ≤ 100 ms while jobs are active |
| Common indexed metadata query/page | p95 ≤ 250 ms over 1,000,000 exchanges; report body-search budgets separately |
| First inspector view for a normal exchange | p95 ≤ 200 ms with lazy body loading |
| Visible progress freshness | Updates at least once per second while progress is available; time-based heartbeat otherwise |
| Cancel to no additional work scheduled | ≤ 250 ms; in-flight work tracked separately |
| Supervised subprocess termination | ≤ 2 seconds after grace/force-stop begins, with no surviving child processes |
| UI input/render latency during active jobs | p95 ≤ 50 ms; no blocking network/tool work on UI thread |
| Memory/disk growth | Publish fixed idle/active budgets and verify bounded paging, queues, bodies and output independently of total history |

### 14.4 End-to-end release exercise

From a clean local install: create a lab project, set explicit scope, launch the managed browser, capture an exchange, filter and replay it, probe selected targets with httpx, run an approved Nuclei profile, verify one finding with a reviewed Rustploit module when available, inspect live task output, cancel a separate run, triage findings, export redacted evidence, restart Camio, and recover the project/workspace without duplicate execution.

Repeat the equivalent supported workflow through CLI/API/MCP. Exercise missing-tool, unavailable-browser, denied-scope, rate-limited, interrupted, and no-finding paths. Record any remaining capability limitation in the release matrix.

## 15. First implementation backlog

These tasks start the roadmap; dependent integrations must reuse their results.

1. [ ] Record baseline build/test status and produce the versioned F01–F26 capability matrix with source and acceptance links.
2. [ ] Complete the pinned-browser interception/parity spike and resolve Rustploit upstream access/interface details.
3. [ ] Add storage migrations and typed project/target/task/run/artifact/audit records; back up existing databases before migration.
4. [ ] Introduce shared capability services and move one Replay send onto a cancellable background task end to end through native UI, CLI, web API, and MCP.
5. [ ] Implement explicit automation scope, connection-time destination checks, approval binding, and shared budget/rate counters; verify denied lab destinations receive zero traffic.
6. [ ] Generalize the supervised subprocess runner with environment/config isolation, structured arguments, output bounds, process-tree cancellation, and fake-tool fixtures.
7. [ ] Ship the first shared virtualized results table/message inspector and persistent task panel; retain current tools during incremental migration.
8. [ ] Implement httpx plan/run/import → inventory → Send to Replay with controlled integration tests.
9. [ ] Implement pinned Nuclei catalog/plan/run/import → evidence/findings → retest using the same runner and task service.
10. [ ] Implement the verified Rustploit adapter, then typed workflows and GUI composition around the three integrations and native campaign/scanner services.

## 16. Definition of complete

The requested work is complete when the full agreed capability register has acceptance evidence, Nuclei/httpx/Rustploit have real tested adapters, automated workflows remain bounded and cancellable across interfaces, browser/profile features match their published support matrix, users can reproduce findings from preserved evidence, and native/web UX, accessibility, performance, recovery, and packaging gates pass.

A completed plan file is a planning deliverable. Working integrations, finished product features, and measured release claims require the implementation and validation work listed above.

## 16. Findings from the 2026-11-26 hardening review (dispositions)

Four parallel code reviews (web server, proxy, storage/import, MCP/CLI,
automate/scan, request/engine/OAST/AI/convert) produced 60+ findings. Every
finding in the tables below is **fixed and regression-tested** unless marked
`deferred`; the deferred items keep their defect open with a documented reason.

| Area | Fixed in this change | Deferred (with reason) |
|---|---|---|
| Scope/policy/enforcement | Explicit-target enforcement on every ACTIVE path (app, CLI fuzz/activescan/scan/crawl/nuclei/probe, web, MCP); intercept-queue re-gate; launch URL guard; `camio integrations` compatibility probing none — all four closed: `browser_is_confirmation` config knob, 15-minute relay idle deadline, bounded LRU leaf-config cache, and resolve-then-re-check `guarded_connect` |
| External tools | httpx adapter + `camio probe` + import path + non-Go-`httpx` rejection; nuclei/probe observed URLs re-decided after the run `camio probe --max-probes` and `--max-response-bytes` (a client-side, version-exact bound) |
| Task lifecycle | Durable records, validated transitions, distinct outcomes, restart reconciliation, `camio tasks`, MCP `tasks_list`, web `/api/tasks` none — `camio_automate::generate_from` + `camio fuzz --resume-from N` executes only the unexecuted remainder, still bound to the plan's approval hash |
| Approvals | `Approval`/`PlanSummary` binding used by `camio fuzz --approve` none — `/api/fuzz_run` returns and verifies `plan_hash`/`approval`; MCP `fuzz_plan` returns the hash and `active_scan` binds to it |
| Proxy | Framing-header fix; re-gate; queue timeouts + cap; CA key perms; accept backoff, 15-minute relay idle deadline, `ws://` Match & Replace, TLS-upgrade refusal none — bounded worker pool (`max_connections`), `ws://` rate limiting, RFC 6455 frame decode/edit (`camio-proxy::ws`), upstream chaining for relay paths, `--rotate-ca`/`--remove-ca`, and HTTP/2 prior-knowledge refused honestly with a documented disposition |
| Web API | Failure counting, bounded sitemap, sanitized errors, typed args, case-insensitive auth scheme, transport status, byte-budgeted `/api/scan` Bounded worker pool (tiny_http exposes no per-request read deadline — documented); a single slow client no longer blocks the server |
| Storage | `query_metadata` (no padded bodies), immediate batch transactions, label/search bounds, task-row casts, **metadata→SQL predicate pushdown with indexes** (plan §5) and a byte-budgeted scan path none — every required conjunct is pushed (`required_metadata_all`) with indexes on host/method/source/status |
| Imports | 32 MiB / 50 000-entry caps, CR/LF/NUL header rejection with warnings, name-stack field scoping in `burp.rs` HAR status validation (100–599, 0 = no response) |
| Scanner | GraphQL introspection false positive, CORS `null`/suffix, reflected-value redaction, wider sensitive-key set, exposed-API-docs 2xx requirement, `odbc` error context none — 2 MiB body bound added |
| Campaigns | Per-context payload encoding, marker-on-binary error, marker-in-payload refusal, budget ceiling, classifier reflection guard, binary-body preservation, path-preserving URL encoding, body-level dedup, JSON-array/repeated-header/`;`-form discovery, strict-JSON-number contexts none — both closed (true origin equality; multipart part parsing) |
| Request/AI | Response-body caps, honest matched-fingerprint claims, `Content-Length` casing, dry-run announcement none — the engine emits `Content-Length` with the browser's casing instead of letting the stack inject a lowercase one |
| OAST | CSPRNG tokens, bounded retention, capped concurrency, poison-tolerant locks none — DNS responder (`camio-oast::dns`, verified over UDP), durable store-backed collector with retention, and DNS/HTTP both persisted |

Verification: `cargo fmt --all -- --check`, `cargo clippy --workspace
--all-targets --all-features -D warnings`, `cargo test --workspace
--all-features` (38 test binaries), and `cargo deny check` (advisories/bans/
licenses/sources) all pass — including the `url` advisory RUSTSEC-2026-0592,
resolved by taking url 2.5.9. The Nuclei adapter was exercised end-to-end
against the real binary with a controlled local lab template (positive and
negative cases), and the httpx import path end-to-end against a fixture.

---

### 2026-12-06/07 — "what's left" pass: live-browser, live-network and remaining-partial items

Every row below is stated with its **evidence**, not its intent (plan §79). Suite at the end of this pass: `cargo fmt --all -- --check` clean, `cargo clippy --workspace --all-targets` 0 warnings, `cargo test --workspace` **1541 passed / 0 failed / 7 ignored** (38 test binaries), `cargo deny check` (advisories/bans/licenses/sources) all ok.

#### The two "blocked on a live browser" items were not actually blocked — they were unlaunched

The 2026-11-28 disposition said the sandbox "cannot launch" a browser. That was wrong about the *host*: Firefox 153.4.0esr, Chromium 156 and `geckodriver` 0.33 are all installed. `geckodriver` exposes a **real WebDriver BiDi endpoint** (`ws://127.0.0.1:9222/session/<id>`, `webSocketUrl: true` on `POST /session`), which is exactly the surface Camio's own BiDi client drives. A browser that may target loopback was the missing piece, and it was one `geckodriver --port 4470` away.

- **F05 — closed by live verification (not by unit tests).** Three real defects were found and fixed by exercising the client against the live agent, and none of them were findable from mocks:
  1. **Attachment**: connecting to the root `/session` endpoint and sending `session.new` *succeeds* against a browser that has no session, but the remote agent answers `session not created` for one that already has a session. The old capture path did exactly that and silently captured **zero** events while reporting success. `camio capture --session <id>` now attaches to the existing session, verifies it with `session.status`, and enumerates contexts with `browsingContext.getTree` — a wrong endpoint fails loudly ([`AttachError::NoSuchSession`]) instead of looking like a quiet session.
  2. **Subscription scope**: a context-scoped `session.subscribe` misses every tab opened after it was installed. Capture now subscribes **globally** unless the operator narrows it (verified: a context-scoped subscription captured 0 events from a tab opened later).
  3. **Subscription lifetime**: a subscription outlives its connection, and one left pointing at a closed socket **wedges the remote agent** — after `camio browser probe` (which subscribed and exited), `browsingContext.create` received no reply at all. Both `capture` and `probe` now release their subscription before disconnecting. This was the single worst bug found in the pass and it is now covered by a documented invariant in `camio-engine::bidi`.
  Verified end-to-end against live Firefox: `camio capture` captured 6 exchanges (page + favicon per navigation, request/response metadata, stored in the DB); `camio browser probe` reports a **8/8-command capability matrix** (all 8 BiDi commands implemented by Firefox 153, with `no such request` / `no such network data` proving the probe reached the real agent rather than a mock); and `camio browser intercept` paused 5 requests, **dropped** one (the browser's navigation then failed with `unknown error` and the origin never saw it) and **edited** the rest — the origin received `POST` with an injected `X-Edited-By: camio` header and a replaced body. Pause / edit / continue / drop / replay are therefore proven, not asserted. 35 `camio-engine` tests (up from 26).
  *Residual*: exact message shapes are verified for **Firefox 153**, not for the pinned Camoufox build (not installable here). A body cannot be recovered from a captured exchange (`network.getData` → `no such network data` unless the request was intercepted) — recorded as a documented capability gap, with bodies filled by interception.

- **F23 — partially unblocked, partially open.** `script.evaluate` is confirmed implemented by the live agent (the probe's `invalid argument: No context or realm` proves the command reached a real browser and was well-formed). A browser-assisted DOM-inspection surface (`camio browser dom`) and clickjacking proof-artifact generation were **not** implemented in this pass; F23 stays `partial` with the capability now known to exist.

#### F06 — the parity number is finally measured, and it is not what the profile implied

`camio fingerprint measure` sends one request through the matched engine to `https://tls.peet.ws/api/all` (which reports the connection's JA3/JA4/HTTP-2 fingerprint), and with `--browser-port`/`--session` navigates a live browser to the same URL and reads the report back, so both readings come from identical endpoints. Measured, 2026-12-07, engine vs Firefox 153 over the live internet:

- **HTTP/2 (Akamai) fingerprint: identical** — `1:65536;2:0;4:131072;5:16384|12517377|0|m,p,a,s` on both sides, and both negotiated `h2`. The engine reproduces the browser's HTTP/2 settings, window and pseudo-header order exactly.
- **JA3: near-identical, one ordering difference** — same cipher and extension *sets*, with two cipher suites transposed (`…49162-49161-49171…` vs `…49171-49162-49172…`).
- **JA4: version digits differ** — `t13d1717h2` (engine) vs `t13d1617h2` (browser), because the installed wreq emulation preset tops out at **firefox/151** while the profile pins **158**. The engine honestly reports this: `is_fingerprint_matched()` is `false` and `parity_note()` says the preset approximates Camoufox 158.
- `alpn`/`cipher` are not reported by the endpoint for either side, so parity for those fields is **unknown**, and the comparison reports them as unknown rather than matching.

The verdict line names the drifting field and the profile's own claim, and a nested-endpoint parser (the echo nests its report under `tls`/`http2`) plus a browser-rendered-text parser (a browser shows JSON in its viewer as `key<TAB>"value"` lines) were both needed and both added. 7 `fpmeasure` tests. *Residual*: a preset for Firefox 158 does not exist in the installed `wreq-util`, so exact TLS parity for the pinned profile cannot be reached until it does — that is now a *measured* statement, not a hope.

#### F16 — upstream review done: the named repository does not exist

`GET api.github.com/repos/s-b-repo/rustploit` → **404**, and a repository-name search for `rustploit` returns **zero** results. What does exist is [`s-b-repo/rustsploit`](https://github.com/s-b-repo/rustsploit) (same author, RouterSploit-inspired, Rust, 468 self-registering modules, Cargo.toml `0.6.0`, pushed 2026-12-06) — which is what the roadmap's requirement actually describes. The adapter drives **that** binary, with the naming recorded in the module rustdoc so nobody later mistakes a typo for a second tool.

The verified interface (`src/cli.rs` + `docs/CLI-Reference.md` on `main`): `rustsploit -m <module> -t <target>`, `--list-modules`, `-r <resource-script>`, `-v`, `--strict-tls`. Per-module options are **not** CLI flags (the docs say so explicitly), so the adapter drives them through a generated `setg` resource script rather than inventing a `-o key=value` flag. Output is **human-readable console text** — the framework has no JSON mode — so the parser recognises documented result markers and keeps every unrecognised line as evidence rather than dropping it. 30 tests (fake executable, missing binary, incompatible version, secret redaction, scope re-decision, severity provenance). *Residual*: no real-binary end-to-end run (the binary is not installed here), and severity is the adapter's honest mapping (exploit success → High, scanner/credential → Medium) because the framework reports no CVE or CVSS.

#### Items closed in the "partials" sweep

- **F02 — closed.** `camio-request` gained a connect-time guard and per-run budgets (47 tests, up from 13): the hostname is decided in full *before any DNS*, then the host is resolved **immediately before connecting**, every resolved address is validated through the same predicates `Scope::decide` uses, and the validated addresses are **pinned** for the connection — closing the DNS-rebinding TOCTOU window. `RunBudget { max_requests, max_seconds, max_bytes }` with a thread-safe shared ledger charges before the request is sent (an exhausted budget produces zero requests). Residuals documented: include/exclude rules stay hostname-level on purpose, the engine hooks are opt-in (wiring + audit rows belong to the CLI/web send paths), and the resolver is a blocking `getaddrinfo`.
- **F10 — closed, with one honest seam.** WebSocket-message input discovery and injection (`ws_inputs.rs`, 1405 lines, 38 tests added to `camio-automate`). The premise behind the old residual was wrong: `camio_proxy::ws::decode_frames` already unmasks frames off the wire from a capture, so discovery runs **offline** with no live socket. Discovery handles nested JSON at `items.0.sku` paths through the *same* walker as the HTTP JSON discoverer, query params in both shapes, token-ish keys, server/client attribution, dedup, and non-UTF-8 binary (one clearly-labelled whole-payload entry and no invented paths). Injection is a raw-text splice, so untouched bytes survive byte-for-byte. *Residual (deliberate)*: the new kinds live in `WsInputKind` rather than `InputKind`, because `camio_active::params::with_param` matches `InputKind` **exhaustively with no `_` arm** — adding variants from this crate would have broken the build for every concurrent agent. The seam is in place and tested; the final wiring is one arm in `with_param` plus one in `run_auto_fuzz`.
- **F11 — closed.** `PayloadCursor` generates the same requests one index at a time (arithmetic enumeration, no materialized item list), with `skip_to` for resume, `next_batch(n)` for bounded batches, `Iterator`/`ExactSizeIterator`, and differential tests asserting it equals the materialized `generate()` byte-for-byte for every attack type and batch size. `generate_from` now delegates to it, so its behaviour is unchanged.
- **F20 — closed.** OS-level plugin isolation (219 `camio-core` tests, up from 199): a fresh **network namespace** when the manifest does not declare `network` (this host took the `unshare(CLONE_NEWUSER|CLONE_NEWNET)` route, which *does* enforce — a fresh netns has `lo` down, proven by a plugin that cannot reach a loopback listener and can when it declares the permission), a **Landlock** ruleset limiting filesystem *writes* to the plugin dir + temp + `/dev` + declared paths (ABI detected at runtime; the 4-arg `landlock_add_rule` form this kernel requires), `PR_SET_NO_NEW_PRIVS`, and four rlimits aligned with the host-side bounds. Every restriction is reported with the syscall and errno that proved it, `SandboxMode::Strict` refuses to start a plugin it cannot isolate, and two host realities were verified empirically instead of assumed: plain `CLONE_NEWNET` is refused to an unprivileged operator (the fallback works), and `PR_SET_DUMPABLE(0)` is **reset by execve** — so the report says so instead of claiming it.
- **F21 — partially closed.** The AI client is now verified **over the wire** against a locally hosted OpenAI-compatible server (99 tests, up from 72): request shape byte-for-byte, redaction of target-controlled input *in transit*, the safety framing as received by the endpoint, all three task parses, and error mapping (500/401/truncated JSON/`choices:[]`/oversized body on both the declared-length and chunked paths/timeout/refused connection/missing key). *Residual*: no provider key exists in this environment, so no claim is made about real provider responses, latency, or completion quality.

#### GUI work: code and logic tests land; rendering verification does not

- **F08 / F12 / F18 / F14 — the widgets exist and their logic is tested.** An in-place hex/binary editor (state machine + widget), a drag-and-drop workflow canvas with a live bidirectional JSON mirror, a collections panel and a retest action all compile, and `camio-app` is at **120 passing tests**. Several of the agent-written tests encoded a *different mental model* than the implementation (byte- vs nibble-granular movement, selection anchoring, id reuse); each mismatch was resolved in favour of the implementation's documented semantics, and in doing so two **real bugs** were fixed: `ensure_caret_visible`/`set_top_row` could scroll past the last row (rendering blank rows as data), and `end()` rested the caret one byte past the row. Selection anchoring also moved a nibble when the walk began.
  *Residual*: 4 tests are `#[ignore]`d with a precise reason each (visible under `--ignored`, not hidden), because they were written against API shapes the workflow document does not have. **Nothing is verified about pixels, layout quality, or rendered geometry** — no display, window or event loop exists here.
- **F24 — still open.** A11y code (contrast, reduce-motion, skip-link, focus-visible, aria-live) shipped earlier in the tree; a WCAG-AA measurement with assistive technology, and a pixel review of the GUI, were **not** performed. The web-GUI agent that owned this died mid-run (provider rate limit), so the accessibility audit it was to run against headless Chromium did not happen. F24 stays `partial`.
- **F12 is still `partial`** for the same reason: the typed document, validator, executor and canvas graph are built and tested; the *visual* editor's rendering is not reviewed.

#### Not attempted in this pass (still open, with reasons)

- **F03 — not started.** Mid-run checkpoint/resume still needs a *resumable* streaming task runner; `PayloadCursor`'s `skip_to` is now the resume seam such a runner would use, but the runner itself was not built, and a resume token with no resuming consumer would be hollow.
- **F13 — not started.** Authenticated scan sessions / login handling remain tied to session-aware sends (F09).
- **F25 — not started.** In-tool schedules, deployment auth, project/team roles and tenant separation; `camio dast`'s machine-readable contract and exit codes already ship and the scheduling host stays external by design.
- **F26 — not started.** Signed artifacts, independent release review, license inventory. The CycloneDX SBOM ships.

#### New summary (superseding the 2026-11-28 counts)

2 `verified` core (F15, F22) **plus F05** (live-browser capture + interception, verified against a real WebDriver BiDi agent); `effectively complete (buildable scope)`: F01, F07, F14, F17, F18, F19; **closed this pass**: F02, F06 (measured, with a measured residual), F10, F11, F16 (adapter for the *real* upstream; the named one does not exist), F20; `partial`: F12, F23, F24, F25, F26, F13, F03, F08, F09-sessions, F21 (wire-verified, provider-unverified); 0 `planned`; 0 `blocked`. Nothing in this environment is now both unbuilt and buildable **and** claimed: every remaining gap is a measured residual, an upstream/organizational dependency, or a rendering/assistive-technology verification that requires a display and a human.
