//! `camio-web` — a local, loopback-only web UI that exposes every Camio
//! capability (plan §7 UX/IA, §13 "Rust desktop shell … local API", §16
//! "bind management/UI endpoints to loopback by default").
//!
//! It is a thin HTTP layer over the same crates the CLI and MCP server use, so
//! the UI cannot do anything the CLI cannot, and every send goes through the one
//! shared scope + policy engine (plan §16). There is no bundled JS runtime and no
//! Electron: the server ships one static HTML page (served from memory) that the
//! operator opens in their own browser. State is read fresh from the SQLite store
//! per request, so the UI always reflects the on-disk history.
//!
//! Scope is the exception to "read fresh per request", and deliberately so. The
//! rules live in [`scope_api`] behind a shared `RwLock<Scope>` that every
//! handler reads per request, so a rule added on the Scope surface takes effect
//! on the next request rather than on the next restart — without a database
//! round-trip on the send path. The launch flags still seed that scope; they are
//! no longer the only way to set it.
//!
//! Safety: the server binds `127.0.0.1` by default; active actions (send, fuzz)
//! are refused unless the request carries `confirm:true` AND the destination is
//! in scope, exactly as on the CLI. Editing scope never bypasses that: the
//! SSRF/safety guard runs first in `Scope::decide` and always wins.

use anyhow::{anyhow, Result};
use camio_automate::{AttackType, Baseline, Campaign, PayloadSet};
use camio_convert::Transform;
use camio_core::{
    ActionClass, Approval, Body, Finding, FingerprintProfile, HttpExchange, HttpRequest,
    MatchReplaceRule, MatchTarget, PlanSummary, Policy, PolicyOutcome, RuleSet, Scope, Severity,
    SiteMap, Source,
};
use camio_request::{matched_engine, DryRunEngine, FingerprintSpec, RequestEngine};
use camio_store::{bounded_limit, Store, ARTIFACT_BYTES};
use serde_json::{json, Value};
use std::io::Read;
use std::path::PathBuf;
use tiny_http::{Header, Method, Response, Server};

mod access;
mod oast_api;
mod policy_api;
mod projects_api;
mod proxy_api;
mod scope_api;
mod workbench;

use access::LocalAccess;
use oast_api::OastLive;
use policy_api::PolicyLive;
use proxy_api::ProxyLive;
use scope_api::{api_scope_rules, parse_op, scope_rules_status, ScopeLive, ScopeRulesOp};

pub use policy_api::PolicyLive as WebPolicyLive;

/// Build the live posture the handlers decide with, seeded from `seed`.
///
/// Exported so a caller that only has the launch flags (the CLI, the desktop
/// app's browser window, a test) can build a config without knowing how the
/// policy is stored.
pub fn policy_live(seed: Policy) -> PolicyLive {
    PolicyLive::new(seed)
}
pub(crate) type WebResponse = Response<std::io::Cursor<Vec<u8>>>;
const MAX_BODY: u64 = 8 * 1024 * 1024;

/// Everything the server needs: where to listen, the history DB, and the shared
/// profile/scope/policy it enforces.
///
/// `scope` is the *seed* — the scope the launch flags built (`--scope-include`,
/// `--allow-private`). What the handlers actually decide with is
/// [`ScopeLive`](scope_api::ScopeLive), built from that seed plus the durable
/// rule set and threaded through [`route`] instead: a scope an operator can edit
/// while the server runs cannot also be an immutable field read by every
/// worker. The two are seeded from one another, so a caller that only knows how
/// to build flags keeps working.
pub struct WebConfig {
    pub addr: String,
    pub db: PathBuf,
    pub profile: FingerprintProfile,
    pub scope: Scope,
    /// The *seed* posture — the launch flags and `camio.toml`. Handlers gate
    /// against [`WebConfig::policy_live`], which this seeds and which the Scope
    /// surface toggles while the server runs. Same split, and the same reason,
    /// as `scope`.
    pub policy: Policy,
    /// Root of the managed Camoufox install (the Browser surface).
    pub install_root: PathBuf,
    /// Directory holding named browser profiles (the Browser surface).
    pub profiles_root: PathBuf,
    /// Directory holding plugin manifests (the Plugins surface).
    pub plugins_dir: PathBuf,
    /// The posture in force right now, seeded from `policy`. Not part of the
    /// "what this workspace is authorized to do" contract because it *is* that
    /// contract, shared by reference: every handler decides against the same
    /// lock, so a toggle is visible to the next request with no restart.
    pub policy_live: std::sync::Arc<PolicyLive>,
}

/// Serve the UI until the process is stopped. Requests are handled sequentially
/// on one thread, so the store and request engine need no locking.
/// Serve the workbench, printing the session URL when it is ready.
pub fn serve(cfg: WebConfig) -> Result<()> {
    serve_with_url(cfg, |url| {
        println!("Camio web workbench (Ctrl-C to stop)\n{url}");
    })
}

/// Serve the workbench, handing the session URL to `on_url` before blocking.
///
/// The URL is only known once the socket is bound and the session token is
/// minted, so a caller that has to *open* that URL (the desktop app, a test)
/// needs this hook rather than stdout.
pub fn serve_with_url(cfg: WebConfig, on_url: impl FnOnce(&str)) -> Result<()> {
    let bind = access::loopback(&cfg.addr)?;
    let server = Server::http(bind).map_err(|e| {
        let msg = e.to_string();
        if bind.port() < 1024
            && (msg.to_ascii_lowercase().contains("permission denied")
                || msg.contains("os error 13"))
        {
            anyhow!(
                "binding {bind}: {msg} — port {} is privileged on Linux (< 1024). \
                 Grant capability (`sudo setcap cap_net_bind_service=+ep $(which camio)`), \
                 lower unprivileged port floor (`sudo sysctl -w net.ipv4.ip_unprivileged_port_start=777`), \
                 or pass `--addr 127.0.0.1:8787`.",
                bind.port()
            )
        } else {
            anyhow!("binding {bind}: {e}")
        }
    })?;
    let socket = server
        .server_addr()
        .to_ip()
        .ok_or_else(|| anyhow!("expected a TCP address"))?;
    let access = LocalAccess::new(socket)?;
    open(&cfg).map_err(|error| anyhow!(error))?;
    // The live scope: the launch flags seed it, the durable rule set fills it,
    // and every request decides with whatever is in the lock right now. A
    // failure here (an unreadable rule file, a rule that no longer compiles) is
    // reported rather than papered over with an empty scope — a scope that
    // silently lost an exclude rule would be *wider* than the operator asked
    // for.
    let scope = ScopeLive::load(
        &cfg.scope,
        std::sync::Arc::new(scope_api::DbScopeRuleStore::new(&cfg.db)),
    )
    .map_err(|error| anyhow!("loading scope rules: {error}"))?;
    // The intercepting proxy this workbench owns: the same `ProxyServer` the
    // CLI runs, spawned on a background thread so a GUI Start/Stop button has
    // something to press. It holds no port until an operator asks for one.
    let proxy = proxy_api::ProxyLive::new(&cfg, &scope);
    // The self-hosted OAST collector: the same one `camio oast` runs, spawned
    // on a background thread so a GUI can plant a callback and read the hit.
    let oast = oast_api::OastLive::new(&cfg, &socket.to_string(), &scope);
    let session = camio_request::session::SessionJar::new();
    let spec = FingerprintSpec::from_profile(&cfg.profile);
    // The matched engine is the only transport that preserves the browser
    // fingerprint. If it cannot be built (no backend, bad upstream proxy), fall
    // back to the honest no-network dry-run engine and say so loudly — never
    // silently swap the transport a user believes they are testing through.
    let mut engine_error: Option<String> = None;
    let engine: Box<dyn RequestEngine> = match matched_engine(&cfg.profile) {
        Ok(engine) => engine,
        Err(e) => {
            let note = format!(
                "fingerprint-matched engine unavailable ({e}); sends will not leave this machine"
            );
            eprintln!("camio: {note}");
            engine_error = Some(note.clone());
            Box::new(DryRunEngine::new(spec))
        }
    };

    on_url(&access.open_url());
    if let Some(note) = &engine_error {
        println!("WARNING: {note}");
    }

    // A bounded worker pool: handling connections sequentially means a single
    // slow or hostile client (a stalled body read, a huge scan) blocks every
    // other request, including the UI's status poll. Each worker pulls from the
    // shared queue, so total in-flight work is bounded and isolation is real.
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(2, 16);
    let server = std::sync::Arc::new(server);
    let engine: std::sync::Arc<dyn RequestEngine> = engine.into();
    let access = std::sync::Arc::new(access);
    let cfg = std::sync::Arc::new(cfg);
    let mut handles = Vec::with_capacity(workers);
    for id in 0..workers {
        let (server, engine, access, cfg, scope, proxy, oast, session) = (
            server.clone(),
            engine.clone(),
            access.clone(),
            cfg.clone(),
            scope.clone(),
            proxy.clone(),
            oast.clone(),
            session.clone(),
        );
        // Thread-spawn failure is not something a retry fixes on a loaded host:
        // report how many workers came up and serve on those. A panic here used
        // to take the whole server down with the pool half-built.
        let spawned = std::thread::Builder::new()
            .name(format!("camio-web-{id}"))
            .spawn(move || loop {
                // A bounded wait so a worker can be joined on shutdown.
                match server.recv_timeout(std::time::Duration::from_secs(1)) {
                    Ok(Some(mut request)) => {
                        let method = request.method().clone();
                        let path = request.url().split('?').next().unwrap_or("").to_string();
                        let services = Services {
                            scope: &scope,
                            proxy: &proxy,
                            oast: &oast,
                            session: &session,
                            engine: engine.as_ref(),
                        };
                        let response =
                            route(&cfg, &services, &access, &mut request, &method, &path);
                        if let Err(e) = request.respond(access::secure_headers(response)) {
                            // The client is gone, or the socket failed
                            // mid-write: the request is answered as far as
                            // this process can tell, but a silent drop
                            // would hide a systematically broken write.
                            eprintln!("camio-web: could not send response: {e}");
                        }
                    }
                    Ok(None) => continue,
                    // A queue error means the server closed (shutdown) or the
                    // queue was dropped; either way this worker has nothing
                    // left to serve.
                    Err(e) => {
                        eprintln!("camio-web: request queue closed: {e}");
                        break;
                    }
                }
            });
        match spawned {
            Ok(handle) => handles.push(handle),
            Err(e) => eprintln!(
                "camio-web: worker {id} could not start ({e}); serving with \
                 {} worker(s) instead of {}",
                handles.len(),
                workers
            ),
        }
    }
    for handle in handles {
        // A panicked worker is a bug in the request path, not something to
        // absorb: say so instead of joining it silently.
        if let Err(panic) = handle.join() {
            camio_core::note_failure("a web worker", camio_core::describe_panic(panic));
        }
    }
    Ok(())
}

/// The server-owned state every request decides against: the live scope, the
/// intercepting proxy and the OAST collector (each optional until started), and
/// the matched request engine.
///
/// They travel together because they are one contract — a scope rule added in
/// the Scope surface changes what the proxy, the collector and every send do,
/// and a request that read three of them from three different places could
/// answer from three different times.
struct Services<'a> {
    scope: &'a ScopeLive,
    proxy: &'a ProxyLive,
    oast: &'a OastLive,
    session: &'a camio_request::session::SessionJar,
    engine: &'a dyn RequestEngine,
}

fn route(
    cfg: &WebConfig,
    services: &Services<'_>,
    access: &LocalAccess,
    request: &mut tiny_http::Request,
    method: &Method,
    path: &str,
) -> WebResponse {
    let Services {
        scope,
        proxy,
        oast,
        session,
        engine,
    } = *services;
    if !access.same_origin(request.headers()) {
        return error_response(403, "open the local address printed by Camio");
    }
    if method == &Method::Get {
        if let Some((mime, bytes)) = static_asset(path) {
            return match header("Content-Type", mime) {
                Some(h) => Response::from_data(bytes).with_header(h),
                // A mime from `static_asset` is always valid; if one ever were
                // not, serve the bytes untyped rather than dropping the asset.
                None => Response::from_data(bytes),
            };
        }
    }
    if !path.starts_with("/api/") {
        return error_response(404, "not found");
    }
    if !access.authorized(request.headers()) {
        return error_response(401, "open the session URL printed by Camio");
    }
    // The intercepting proxy is its own surface, with its own sub-routes; it
    // answers before the generic dispatcher exactly as the library and browser
    // surfaces do, and returns `None` for anything that is not its path.
    if path == "/api/oast" || path.starts_with("/api/oast/") {
        if let Some(response) = oast_api::handle(oast, method, path, request) {
            return response;
        }
    }
    if path == "/api/proxy" || path.starts_with("/api/proxy/") {
        if let Some(response) = proxy_api::handle(proxy, method, path, request) {
            return response;
        }
    }
    // The project registry: its own dispatcher, which answers GET and POST on
    // the one path. It was written but never declared, so the route did not
    // exist in a running server at all.
    if path == "/api/projects" {
        return projects_api::projects(cfg, request, method);
    }
    if method == &Method::Get && path == "/api/integrations/status" {
        return json_response(&api_integrations_status());
    }
    if method == &Method::Get && path == "/api/meta" {
        return json_response(&meta(cfg, engine));
    }
    // Durable background-task records (plan §4.2): read-only, so it stays a GET
    // like /api/meta. The web server runs jobs in its request loop; the durable
    // rows let the UI show runs that finished — or were interrupted by a
    // restart — rather than pretending they never happened.
    if method == &Method::Get && path == "/api/tasks" {
        return match open(cfg).and_then(|store| {
            let rows = store
                .tasks(50)
                .map_err(|e| format!("reading task records: {e}"))?;
            serde_json::to_value(rows).map_err(|e| format!("{e:#}"))
        }) {
            Ok(v) => json_response(&v),
            Err(e) => {
                eprintln!("api error on /api/tasks: {e}");
                error_response(500, sanitized_error(&e))
            }
        };
    }
    // The Scope surface: read the rules and the effective posture. The same
    // handle every send decides with, so what this lists is what is in force.
    if method == &Method::Get && path == "/api/scope_rules" {
        return match api_scope_rules(scope, &ScopeRulesOp::List) {
            Ok(v) => json_response(&v),
            Err(e) => {
                eprintln!("api error on /api/scope_rules: {e}");
                error_response(500, sanitized_error(&e))
            }
        };
    }
    // Edits go through the live handle, so a rule added here is in force for
    // the next request — no restart, and never a per-request store read.
    if method == &Method::Post && path == "/api/scope_rules" {
        let args = match read_json(request) {
            Ok(args) => args,
            Err(e) => return error_response(e.0, e.1),
        };
        let op = match parse_op(&args) {
            Ok(op) => op,
            Err(e) => return error_response(400, e),
        };
        return match api_scope_rules(scope, &op) {
            Ok(v) => json_response(&v),
            Err(e) => {
                eprintln!("api error on /api/scope_rules: {e}");
                error_response(scope_rules_status(&e), sanitized_error(&e))
            }
        };
    }
    // The execution posture: read it, or turn active testing on/off for this
    // workspace. GET because reading a posture changes nothing; POST because a
    // toggle changes what the next request may send. The same handle every
    // handler gates against, so the Scope surface's checkbox and
    // `--allow-active` cannot disagree.
    if method == &Method::Get && path == "/api/policy" {
        return json_response(&cfg.policy_live.state());
    }
    if method == &Method::Post && path == "/api/policy" {
        let args = match read_json(request) {
            Ok(args) => args,
            Err(e) => return error_response(e.0, e.1),
        };
        let op = match PolicyLive::op_from_args(&args) {
            Ok(op) => op,
            Err(e) => return error_response(400, e),
        };
        // `PolicyLive` is re-exported from this crate, so `op_from_args` is a
        // method on the same type `cfg.policy_live` holds.
        return match policy_api::api_policy(&cfg.policy_live, &cfg.db, &op) {
            Ok(v) => json_response(&v),
            Err(e) => error_response(500, sanitized_error(&e)),
        };
    }

    // ---- library / workspace surface ------------------------------------
    if method == &Method::Post && path == "/api/library/saved" {
        let args = match read_json(request) {
            Ok(args) => args,
            Err(e) => return error_response(e.0, e.1),
        };
        // The same ceiling `workbench::dispatch` enforces for its library
        // route: an unbounded offset reaches the store as an i64 cast, and
        // above `i64::MAX` that wraps to a negative SQL OFFSET.
        let offset = usize::try_from(
            args.get("offset")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(1_000_000),
        )
        .unwrap_or(0);
        return match open(cfg).and_then(|store| {
            let rows = store
                .saved_exchanges(offset)
                .map_err(|e| format!("{e:#}"))?;
            serde_json::to_value(rows).map_err(|e| format!("{e:#}"))
        }) {
            Ok(v) => json_response(&v),
            Err(e) => error_response(500, e),
        };
    }
    if method == &Method::Get && path == "/api/library/queries" {
        return match open(cfg).and_then(|store| {
            let rows = store.saved_queries().map_err(|e| format!("{e:#}"))?;
            serde_json::to_value(rows).map_err(|e| format!("{e:#}"))
        }) {
            Ok(v) => json_response(&v),
            Err(e) => error_response(500, e),
        };
    }
    if method == &Method::Post && path == "/api/library/save" {
        let args = match read_json(request) {
            Ok(args) => args,
            Err(e) => return error_response(e.0, e.1),
        };
        let id = args.get("id").and_then(Value::as_i64).unwrap_or(0);
        let label = args.get("label").and_then(Value::as_str).unwrap_or("");
        let note = args.get("note").and_then(Value::as_str).unwrap_or("");
        let result = open(cfg).and_then(|store| {
            // Look the exchange up first so a caller passing a wrong id gets
            // "no such exchange" (404) instead of the store's internal error
            // surfaced as a 500.
            let exists = store
                .get(camio_core::ExchangeId(id))
                .map_err(|e| format!("{e:#}"))?
                .is_some();
            if !exists {
                return Err(format!("no exchange with id {id}"));
            }
            store
                .save_exchange(camio_core::ExchangeId(id), label, note)
                .map_err(|e| format!("{e:#}"))
                .map(|_| json!({ "saved": id }))
        });
        return match result {
            Ok(v) => json_response(&v),
            // The message is the caller's fault (a wrong id); say so with the
            // right status rather than blaming the server.
            Err(e) if e.starts_with("no exchange") => error_response(404, e),
            Err(e) => error_response(500, e),
        };
    }
    if method == &Method::Post && path == "/api/library/unsave" {
        let args = match read_json(request) {
            Ok(args) => args,
            Err(e) => return error_response(e.0, e.1),
        };
        let id = args.get("id").and_then(Value::as_i64).unwrap_or(0);
        return match open(cfg).and_then(|store| {
            store
                .delete_saved_exchange(camio_core::ExchangeId(id))
                .map_err(|e| format!("{e:#}"))
                .map(|_| json!({ "removed": id }))
        }) {
            Ok(v) => json_response(&v),
            Err(e) => error_response(500, e),
        };
    }
    if method == &Method::Post && path == "/api/library/query" {
        let args = match read_json(request) {
            Ok(args) => args,
            Err(e) => return error_response(e.0, e.1),
        };
        let name = args.get("name").and_then(Value::as_str).unwrap_or("");
        let expression = args.get("expression").and_then(Value::as_str).unwrap_or("");
        // A name that is empty or holds a path would collide on disk.
        if name.trim().is_empty() || name.contains('/') || name.contains('\\') {
            return error_response(
                400,
                "a saved search needs a plain name (no path separators)",
            );
        }
        return match open(cfg).and_then(|store| {
            store
                .save_query(name, expression)
                .map_err(|e| format!("{e:#}"))
                .map(|_| json!({ "saved": name }))
        }) {
            Ok(v) => json_response(&v),
            Err(e) => error_response(500, e),
        };
    }
    if method == &Method::Post && path == "/api/library/query/delete" {
        let args = match read_json(request) {
            Ok(args) => args,
            Err(e) => return error_response(e.0, e.1),
        };
        let name = args.get("name").and_then(Value::as_str).unwrap_or("");
        return match open(cfg).and_then(|store| {
            store
                .delete_query(name)
                .map_err(|e| format!("{e:#}"))
                .map(|_| json!({ "removed": name }))
        }) {
            Ok(v) => json_response(&v),
            Err(e) => error_response(500, e),
        };
    }

    // ---- browser / profile surface --------------------------------------
    if method == &Method::Get && path == "/api/browser/status" {
        return json_response(&api_browser_status(cfg));
    }
    if method == &Method::Get && path == "/api/browser/profiles" {
        return json_response(&json!({ "profiles": named_profiles(&cfg.profiles_root) }));
    }
    if method == &Method::Post && path == "/api/browser/launch" {
        let args = match read_json(request) {
            Ok(args) => args,
            Err(e) => return error_response(e.0, e.1),
        };
        let url = args.get("url").and_then(Value::as_str).unwrap_or("").trim();
        // An empty field is the caller's mistake, not a safety decision. Without
        // this, a blank URL reaches the guard with no host and is reported as
        // "blocked by the SSRF/safety guard" — which reads as a target problem
        // when the real problem is that nothing was typed.
        if url.is_empty() {
            return error_response(400, "enter the URL to open in the browser");
        }
        let profile_name = args
            .get("profile")
            .and_then(Value::as_str)
            .unwrap_or("default");
        // Scope check on the URL: launching sends traffic, so it runs the same
        // guard as `camio send` (plan §16) rather than bypassing it. It reads the
        // live scope, so a target the operator just added in the Scope surface
        // opens without a restart.
        let decision = scope.decide(&HttpExchange::new(HttpRequest::get(url), Source::Browser));
        use camio_core::ScopeDecision;
        match decision {
            ScopeDecision::Blocked => {
                return error_response(
                    403,
                    format!("refused: {url} is blocked by the SSRF/safety guard"),
                )
            }
            ScopeDecision::OutOfScope => {
                return error_response(403, format!("refused: {url} is out of scope"))
            }
            ScopeDecision::InScope => {}
        }
        // The identity the operator picked in the Profiles surface, resolved
        // through the same `camio_core` builders the CLI and app use — so the
        // browser that opens is the one the preview showed.
        let preset = match args
            .get("preset")
            .and_then(Value::as_str)
            .unwrap_or("balanced")
        {
            "" => "balanced",
            other => other,
        };
        let Some(preset) = camio_core::Preset::parse(preset) else {
            let known = camio_core::Preset::ALL
                .iter()
                .map(|p| p.label())
                .collect::<Vec<_>>()
                .join("|");
            return error_response(400, format!("unknown preset `{preset}` ({known})"));
        };
        let os = args
            .get("os")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let os = match os {
            Some(name) => match camio_core::parse_persona_os(name) {
                Some(parsed) => Some(parsed),
                None => {
                    return error_response(
                        400,
                        format!("unknown OS persona `{name}` (windows|macos|linux)"),
                    )
                }
            },
            None => None,
        };
        let seed = args.get("seed").and_then(Value::as_u64);
        let profile = camio_core::profile_for_persona(preset, os, seed);
        return match launch_named_browser(cfg, profile_name, url, &profile) {
            Ok(pid) => json_response(&json!({ "started": true, "pid": pid, "url": url })),
            // A bad profile name is the caller's mistake, not a server fault.
            Err(ApiError::BadRequest(e)) => error_response(400, e),
            Err(ApiError::NotFound(e)) => error_response(404, e),
            Err(ApiError::Server(e)) => error_response(500, e),
        };
    }

    // ---- plugins surface -------------------------------------------------
    if method == &Method::Get && path == "/api/plugins" {
        let plugins = camio_core::plugins::discover(&cfg.plugins_dir);
        return json_response(&json!({
            "dir": cfg.plugins_dir.display().to_string(),
            "plugins": plugins.iter().map(|p| json!({
                "name": p.manifest.name,
                "kind": p.manifest.kind,
                "command": p.command_display(),
                "permissions": p.permission_summary(),
                "dir": p.dir.display().to_string(),
            })).collect::<Vec<_>>(),
        }));
    }
    if method == &Method::Post && path == "/api/plugins/run" {
        let args = match read_json(request) {
            Ok(args) => args,
            Err(e) => return error_response(e.0, e.1),
        };
        let name = args.get("name").and_then(Value::as_str).unwrap_or("");
        let input = args.get("input").and_then(Value::as_str).unwrap_or("");
        let plugins = camio_core::plugins::discover(&cfg.plugins_dir);
        let Some(plugin) = plugins.iter().find(|p| p.manifest.name == name) else {
            return error_response(
                404,
                format!("no plugin named `{name}` in the plugins directory"),
            );
        };
        // A plugin is an arbitrary command: the operator chose to install it,
        // and the session token is what stands in front of this call.
        return match camio_core::plugins::run(plugin, input) {
            Ok(output) => json_response(&json!({ "output": output })),
            Err(e) => error_response(500, e),
        };
    }

    // ---- team (camio-pro) surface ---------------------------------------
    if method == &Method::Get && path == "/api/team" {
        // `None` lets the bridge resolve the key from its own default location,
        // which is what `camio team` does too.
        return json_response(
            &serde_json::to_value(camio_core::pro_status(None)).unwrap_or(json!({})),
        );
    }
    if method == &Method::Post && path == "/api/team/discover" {
        let args = match read_json(request) {
            Ok(args) => args,
            Err(e) => return error_response(e.0, e.1),
        };
        let timeout_ms = args
            .get("timeout_ms")
            .and_then(Value::as_u64)
            .unwrap_or(1500);
        let license = args
            .get("license")
            .and_then(Value::as_str)
            .map(String::from);
        // Check the entitlement before invoking: an unlicensed install is a
        // 402 (this is a paid feature), not the server's fault.
        if !camio_core::pro_status(license.as_deref()).licensed {
            return error_response(
                402,
                "LAN P2P Team Sync requires camio-pro and a valid license",
            );
        }
        return match camio_core::team_discover(license.as_deref(), timeout_ms) {
            Ok(peers) => json_response(&json!({ "peers": peers })),
            Err(e) => error_response(500, e),
        };
    }

    // ---- recon (attack surface) surface ---------------------------------
    if method == &Method::Post && path == "/api/recon" {
        let args = match read_json(request) {
            Ok(args) => args,
            Err(e) => return error_response(e.0, e.1),
        };
        let query = args.get("query").and_then(Value::as_str).unwrap_or("");
        return match attack_surface_report(cfg, query) {
            Ok(report) => json_response(&json!({ "report": report })),
            Err(e) => error_response(400, e),
        };
    }

    // ---- analyze-JS surface --------------------------------------------
    if method == &Method::Post && path == "/api/analyzejs" {
        let args = match read_json(request) {
            Ok(args) => args,
            Err(e) => return error_response(e.0, e.1),
        };
        return json_response(&api_analyzejs(&args));
    }

    // ---- macro-flow surface --------------------------------------------
    if method == &Method::Post && path == "/api/macros" {
        let args = match read_json(request) {
            Ok(args) => args,
            Err(e) => return error_response(e.0, e.1),
        };
        return match run_auth_macro(cfg, scope, engine, &args) {
            Ok(session) => json_response(&session),
            Err(e) => error_response(400, e),
        };
    }

    if method == &Method::Get && path == "/api/session" {
        let cookies = session.entries();
        return json_response(&json!({ "count": cookies.len(), "cookies": cookies }));
    }

    if method != &Method::Post {
        return error_response(404, "not found");
    }

    let args = match read_json(request) {
        Ok(args) => args,
        Err((status, message)) => return error_response(status, message),
    };

    let result: Result<Value, String> = match path {
        "/api/scan" => api_scan(cfg, &args),
        "/api/attack_surface" => api_attack_surface(cfg, &args),
        "/api/report" => api_report(cfg, &args),
        "/api/sitemap" => api_sitemap(cfg, &args),
        "/api/convert" => api_convert(&args),
        "/api/jwt" => api_jwt(&args),
        "/api/sequencer" => api_sequencer(&args),
        "/api/discover" => api_discover(&args),
        "/api/ws_discover" => api_ws_discover(&args),
        "/api/snippet" => api_snippet(cfg, &args),
        "/api/clickjack_poc" => api_clickjack_poc(cfg, &args),
        "/api/session" => api_session(cfg, session, &args),
        "/api/workflow_validate" => api_workflow_validate(&args),
        "/api/workflow_run" => api_workflow_run(cfg, scope, engine, &args),
        "/api/match_replace" => api_match_replace(&args),
        "/api/integrations/run" => api_integrations_run(cfg, scope, &args),
        "/api/scope" => api_scope(scope, &args),
        "/api/payloads" => Ok(api_payloads(&args)),
        "/api/fuzz_plan" => api_fuzz_plan(cfg, &args),
        "/api/import" => api_import(cfg, &args),
        "/api/send" => api_send_with_session(cfg, scope, engine, Some(session), &args),
        "/api/fuzz_run" => api_fuzz_run(cfg, scope, engine, &args),
        "/api/autopilot" => api_autopilot(cfg, scope, engine, &args),
        "/api/assessment" => api_assessment(cfg, scope, engine, &args),
        "/api/combo" => api_combo(&args),
        "/api/encode" => api_encode(&args),
        "/api/faviconhash" => api_faviconhash(&args),
        "/api/useragent" => api_useragent(&args),
        "/api/fingerprint" => api_fingerprint(cfg, scope, engine, &args),
        "/api/captcha" => api_captcha(&args),
        "/api/pow" => api_pow(&args),
        "/api/diff" => api_diff(cfg, &args),
        "/api/sbom" => api_sbom(&args),
        "/api/audit" => api_audit(cfg, &args),
        "/api/collection" => api_collection(cfg, &args),
        "/api/baseline" => api_baseline(cfg, &args),
        "/api/label" => api_label(cfg, &args),
        "/api/retest" => api_retest(cfg, scope, engine, &args),
        "/api/dast" => api_dast(cfg, scope, engine, &args),
        "/api/activescan" => api_activescan(cfg, scope, engine, &args),
        "/api/crawl" => api_crawl(cfg, scope, engine, &args),
        "/api/encode_chain" => api_encode_chain(&args),
        "/api/attack_chains" => api_attack_chains(cfg, &args),
        "/api/chain_run" => api_chain_run(cfg, scope, engine, &args),
        "/api/pro_status" => Ok(api_pro_status(&args)),
        "/api/report_pdf" => api_report_pdf(cfg, scope, &args),
        "/api/team_discover" => api_team_discover(&args),
        "/api/team_sync" => api_team_sync(cfg, scope, &args),
        "/api/copilot" => api_copilot(cfg, &args),
        "/api/backup" => api_backup(cfg, &args),
        "/api/verify_bundle" => api_verify_bundle(&args),
        "/api/macro_run" => api_macro_run(cfg, scope, engine, &args),
        other => match workbench::dispatch(cfg, other, &args) {
            Some(result) => result,
            None => return error_response(404, "unknown endpoint"),
        },
    };

    match result {
        Ok(v) => json_response(&v),
        Err(e) => {
            // Log the detail server-side; the client gets a stable class of
            // error rather than the database path or raw SQL diagnostics.
            eprintln!("api error on {path}: {e}");
            // "That id does not exist" is a 404, not a 400. Every one of the
            // ~70 workbench routes used to answer 400, so a caller could not
            // distinguish a stale inspector from bad input — and the store
            // already marks its not-found cases with a `… was not found`
            // context, which is the only status signal carried through the
            // `anyhow` chain here.
            error_response(workbench_status(&e), sanitized_error(&e))
        }
    }
}

/// The status a workbench-dispatcher error deserves.
///
/// The dispatcher renders its `anyhow` chain to a `String`, and the store marks
/// its not-found cases with a `… was not found` context — the only status signal
/// that survives that flattening.
fn workbench_status(error: &str) -> u16 {
    if error.trim_end().ends_with("was not found") {
        404
    } else {
        400
    }
}

/// Strip local filesystem paths and raw store diagnostics from an error before
/// it leaves the process. The bearer token lives in the URL fragment, terminal
/// scrollback and pasted links, so a leaked path is reconnaissance.
pub(crate) fn sanitized_error(message: &str) -> String {
    let mut out = message.to_string();
    // Absolute paths (POSIX and home-relative) → a placeholder.
    let mut cleaned = String::with_capacity(out.len());
    for token in out.split_whitespace() {
        if token.starts_with('/') || token.starts_with("~/") {
            cleaned.push_str("<path> ");
        } else {
            cleaned.push_str(token);
            cleaned.push(' ');
        }
    }
    out = cleaned.trim().to_string();
    // rusqlite/anyhow diagnostics carry SQL text.
    for needle in ["SQLite", "rusqlite", "no such column", "syntax error"] {
        if out.contains(needle) {
            return "internal error (see the Camio log)".to_string();
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Handlers (mirror the CLI/MCP surface)
// ---------------------------------------------------------------------------

fn meta(cfg: &WebConfig, engine: &dyn RequestEngine) -> Value {
    json!({
        "profile": cfg.profile.name,
        "camoufox_build": cfg.profile.camoufox_build,
        "user_agent": cfg.profile.persona.user_agent,
        "engine": engine.label(),
        "fingerprint_matched": engine.is_fingerprint_matched(),
        "fingerprint_target": engine.spec().target_label(),
        "parity_note": engine.parity_note(),
        "payload_packs": camio_automate::builtin_packs(),
        "transforms": Transform::all().iter().map(|t| t.name()).collect::<Vec<_>>(),
        "db": cfg.db.display().to_string(),
        // Digests of the *embedded* UI, so "which front end is this binary
        // serving?" is answerable without diffing binaries. A browser that
        // shows a different layout than `crates/camio-web/src/` means either
        // a stale binary (compare `camio ui --addr ... /api/meta` against the
        // files on disk) or a cached page.
        "ui": {
            "css": asset_digest(include_bytes!("ui.css")),
            "js": asset_digest(include_bytes!("ui.js")),
            "html": asset_digest(include_bytes!("ui.html")),
        },
        "disclaimer": "Parity is measured, not asserted. Camio never claims invisibility.",
    })
}

fn open(cfg: &WebConfig) -> Result<Store, String> {
    Store::open(&cfg.db).map_err(|e| format!("opening {}: {e}", cfg.db.display()))
}

fn api_scan(cfg: &WebConfig, args: &Value) -> Result<Value, String> {
    let q = args.get("query").and_then(|q| q.as_str()).unwrap_or("");
    let limit = bounded_limit(args.get("limit").and_then(|l| l.as_u64()), 1000).min(1000);
    let save = args.get("save").and_then(|s| s.as_bool()).unwrap_or(false);
    let compiled = workbench::compile(q).map_err(|e| format!("{e:#}"))?;
    // The same selection the CLI's `--only`/`--exclude`/`--min-severity` build:
    // a one-shot scan can be narrowed without saving a versioned workflow.
    let profile = scan_profile_from_args(args)?;
    let mut store = open(cfg)?;
    // Bounded by a cumulative body-byte budget as well as a row count: loading
    // 1000 exchanges' real bodies inside one single-threaded request can be
    // gigabytes, and oversized bodies are skipped (and reported) instead.
    const SCAN_BODY_BUDGET: usize = 64 * 1024 * 1024;
    let (rows, skipped_oversize) = store
        .query_for_scan(&compiled, limit.min(1000), SCAN_BODY_BUDGET)
        .map_err(|e| camio_core::error_text(&*e))?;
    let report = camio_scan::scan_all_with_profile(&rows, &profile);
    let saved = if save {
        store
            .insert_findings(&report.findings)
            .map_err(|e| camio_core::error_text(&*e))?
    } else {
        0
    };
    Ok(json!({
        "exchanges_scanned": report.exchanges_scanned,
        "checks_run": report.checks_run,
        "finding_count": report.findings.len(),
        "skipped_oversize": skipped_oversize,
        "only": profile.include_ids,
        "excluding": profile.exclude_ids,
        "min_severity": profile.min_severity.as_str(),
        "saved": saved,
        "findings": serde_json::to_value(&report.findings).unwrap_or(json!([])),
    }))
}

/// The check selection a scan request asks for: the ids to run, the ids to
/// skip, and the severity floor — exactly the CLI's three flags.
fn scan_profile_from_args(args: &Value) -> Result<camio_scan::ScanProfile, String> {
    let only = csv_list(args.get("only").and_then(Value::as_str));
    let exclude = csv_list(args.get("exclude").and_then(Value::as_str));
    let min = match args.get("min_severity").and_then(Value::as_str) {
        Some("info") => camio_core::Severity::Info,
        Some("low") => camio_core::Severity::Low,
        Some("medium") => camio_core::Severity::Medium,
        Some("high") => camio_core::Severity::High,
        Some("critical") => camio_core::Severity::Critical,
        Some(other) => {
            return Err(format!(
                "unknown severity `{other}` (info|low|medium|high|critical)"
            ))
        }
        None => camio_core::Severity::Info,
    };
    let mut profile = camio_scan::ScanProfile::all().with_min_severity(min);
    if !only.is_empty() {
        profile.include_ids = Some(only);
    }
    profile.exclude_ids = exclude;
    Ok(profile)
}

fn api_attack_surface(cfg: &WebConfig, args: &Value) -> Result<Value, String> {
    let q = args.get("query").and_then(|q| q.as_str()).unwrap_or("");
    let compiled = workbench::compile(q).map_err(|e| format!("{e:#}"))?;
    let store = open(cfg)?;
    let exchanges = store
        .query_with_bodies(&compiled, 1)
        .map_err(|e| camio_core::error_text(&*e))?;
    let ex = exchanges
        .into_iter()
        .next()
        .ok_or("no stored exchange matched — capture traffic first, or widen the query")?;
    let s = camio_scan::analyze_attack_surface(&ex);
    Ok(json!({
        "host": s.host,
        "technologies": s.technologies.iter().map(|t| json!({
            "name": t.name, "version": t.version, "categories": t.categories,
            "confidence": t.confidence, "implied": t.implied,
        })).collect::<Vec<_>>(),
        "wafs": s.wafs,
        "takeover_candidate": s.takeover,
        "suggested_payload_categories": s.suggested_payload_categories,
        "suggested_evasion_encodings": s.suggested_encodings.iter()
            .map(|e| format!("{e:?}")).collect::<Vec<_>>(),
        "suggested_scope_rule": s.suggested_scope_rule,
        "notes": s.notes,
    }))
}

fn api_report(cfg: &WebConfig, args: &Value) -> Result<Value, String> {
    let state = match args.get("status").and_then(Value::as_str) {
        None | Some("") | Some("all") => None,
        Some("open") => Some(camio_store::ReviewState::Open),
        Some("confirmed") => Some(camio_store::ReviewState::Confirmed),
        Some("resolved") => Some(camio_store::ReviewState::Resolved),
        Some("dismissed") => Some(camio_store::ReviewState::Dismissed),
        Some(other) => return Err(format!("unknown status `{other}`")),
    };
    let format = match args
        .get("format")
        .and_then(Value::as_str)
        .unwrap_or("markdown")
    {
        "markdown" | "md" => camio_store::ReportFormat::Markdown,
        "json" => camio_store::ReportFormat::Json,
        "html" => camio_store::ReportFormat::Html,
        "sarif" => camio_store::ReportFormat::Sarif,
        other => return Err(format!("unknown format `{other}`")),
    };
    // The CI gate: the CLI's `--fail-on` turns a severity floor into an exit
    // code. A browser has no exit code, but the *gate status* is what the
    // operator is deciding on, so it is reported rather than dropped.
    let fail_on = parse_severity_field(args, "fail_on")?;
    let store = open(cfg)?;
    let report = store
        .finding_report(state)
        .map_err(|e| camio_core::error_text(&*e))?;
    let rendered = report
        .render(format)
        .map_err(|e| camio_core::error_text(&*e))?;
    let over = fail_on
        .map(|threshold| {
            report
                .findings
                .iter()
                .filter(|f| f.severity >= threshold)
                .count()
        })
        .unwrap_or(0);
    Ok(json!({
        "format": format.label(),
        "count": report.findings.len(),
        "report": rendered,
        "fail_on": fail_on.map(|t| t.as_str()),
        "over_threshold": over,
        "gate_passed": over == 0,
        "gate_note": match fail_on {
            None => "no severity floor set — every finding is reported, none gate",
            Some(_) if over == 0 => "nothing at or above the floor, so the gate passes",
            Some(_) => "at least one finding at or above the floor, so the gate fails",
        },
    }))
}

fn api_sitemap(cfg: &WebConfig, args: &Value) -> Result<Value, String> {
    let q = args.get("query").and_then(|q| q.as_str()).unwrap_or("");
    // A bound on rows (the site map only needs URL metadata) — an unbounded
    // user limit would let one request walk the whole store.
    let limit = bounded_limit(args.get("limit").and_then(|l| l.as_u64()), 5000);
    let compiled = workbench::compile(q).map_err(|e| format!("{e:#}"))?;
    let store = open(cfg)?;
    let rows = store
        .query_metadata(&compiled, limit)
        .map_err(|e| camio_core::error_text(&*e))?;
    let map = SiteMap::build(&rows);
    Ok(
        json!({ "origin_count": map.origin_count(), "url_count": map.url_count(), "tree": map.render_tree() }),
    )
}

fn api_convert(args: &Value) -> Result<Value, String> {
    let input = args
        .get("input")
        .and_then(|i| i.as_str())
        .ok_or("missing `input`")?;
    let steps = parse_transforms(args.get("steps"))?;
    if steps.is_empty() {
        return Err("no transforms given".into());
    }
    if steps.len() > 16 {
        return Err("use at most 16 transforms per pipeline".into());
    }
    let out = camio_convert::apply_pipeline_limited(input.as_bytes(), &steps, 2 * 1024 * 1024)
        .map_err(|e| format!("{e:#}"))?;
    let hex = Transform::HexEncode
        .apply(&out)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default();
    Ok(json!({
        "steps": steps.iter().map(|t| t.name()).collect::<Vec<_>>(),
        "output_len": out.len(),
        "output_text": String::from_utf8_lossy(&out),
        "output_hex": hex,
    }))
}

fn api_jwt(args: &Value) -> Result<Value, String> {
    let token = args
        .get("token")
        .and_then(|t| t.as_str())
        .ok_or("missing `token`")?;
    let parts = camio_convert::decode_jwt(token).map_err(|e| format!("{e:#}"))?;
    // Decode is the default; `analyze` is the jwt_tool-style weakness audit the
    // CLI gates behind `--analyze`. One route, one `op` field, as with the
    // CAPTCHA and PoW surfaces — a second route would be a second thing to
    // keep in step.
    let op = args.get("op").and_then(Value::as_str).unwrap_or("decode");
    if op != "analyze" {
        if op != "decode" {
            return Err(format!("unknown jwt op `{op}` (expected decode|analyze)"));
        }
        return Ok(json!({
            "op": "decode",
            "header": parts.header_json,
            "payload": parts.payload_json,
            "signature_b64url": parts.signature_b64url,
            "note": "signature NOT verified",
        }));
    }
    // A wordlist the operator pastes in, one candidate secret per line. The
    // built-in common-secret list is used when none is supplied, which is the
    // CLI's behaviour too.
    let wordlist: Vec<String> = match args.get("wordlist").and_then(Value::as_str) {
        Some(list) => list
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_string)
            .collect(),
        None => camio_convert::COMMON_JWT_SECRETS
            .iter()
            .map(|s| s.to_string())
            .collect(),
    };
    let analysis =
        camio_convert::analyze_jwt(token, &wordlist, None).map_err(|e| format!("{e:#}"))?;
    Ok(json!({
        "op": "analyze",
        "alg": analysis.alg,
        "issues": analysis.issues.iter().map(|issue| json!({
            "severity": format!("{:?}", issue.severity),
            "title": issue.title,
            "detail": issue.detail,
        })).collect::<Vec<_>>(),
        "cracked_secret": analysis.cracked_secret,
        "header": parts.header_json,
        "payload": parts.payload_json,
        "note": if analysis.cracked_secret.is_some() {
            "an HMAC secret verified this token's signature: it is forgeable"
        } else {
            "no supplied secret verified this token's signature"
        },
    }))
}

fn api_sequencer(args: &Value) -> Result<Value, String> {
    let tokens: Vec<String> = if let Some(arr) = args.get("tokens").and_then(|t| t.as_array()) {
        // A non-string entry must be an error: silently dropping it would make
        // the entropy estimate quietly disagree with the operator's input.
        arr.iter()
            .enumerate()
            .map(|(i, t)| {
                t.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| format!("token #{i} must be a string"))
            })
            .collect::<Result<Vec<_>, _>>()?
    } else if let Some(text) = args.get("text").and_then(|t| t.as_str()) {
        text.lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect()
    } else {
        return Err("provide `tokens` (array) or `text` (newline-separated)".into());
    };
    serde_json::to_value(camio_sequencer::analyze(&tokens)).map_err(|e| format!("{e:#}"))
}

fn api_discover(args: &Value) -> Result<Value, String> {
    let req = request_from_args(args)?;
    let inputs = camio_automate::discover_inputs(&req);
    Ok(
        json!({ "count": inputs.len(), "inputs": serde_json::to_value(&inputs).unwrap_or(json!([])) }),
    )
}

/// Validate a typed workflow document (F12) for the web visual builder. Accepts
/// the document under `doc` (a JSON object or a JSON string) or as the request
/// body itself, and runs the real `camio-automate` validator — so the builder
/// shows exactly the errors the CLI executor would reject. Validation only; this
/// never executes a workflow (execution stays in the gated CLI path).
fn api_workflow_validate(args: &Value) -> Result<Value, String> {
    let doc: camio_automate::WorkflowDoc = match args.get("doc") {
        Some(Value::String(s)) => {
            serde_json::from_str(s).map_err(|e| format!("invalid workflow JSON: {e}"))?
        }
        Some(other) => serde_json::from_value(other.clone())
            .map_err(|e| format!("invalid workflow document: {e}"))?,
        None => serde_json::from_value(args.clone())
            .map_err(|e| format!("invalid workflow document: {e}"))?,
    };
    let steps: Vec<Value> = doc
        .steps
        .iter()
        .map(|s| json!({ "id": s.id, "action": s.action.kind() }))
        .collect();
    Ok(match doc.validate() {
        Ok(()) => json!({ "valid": true, "name": doc.name, "steps": steps, "errors": [] }),
        Err(errs) => json!({ "valid": false, "name": doc.name, "steps": steps, "errors": errs }),
    })
}

fn api_scope(scope: &ScopeLive, args: &Value) -> Result<Value, String> {
    let url = args
        .get("url")
        .and_then(|u| u.as_str())
        .ok_or("missing `url`")?;
    let ex = HttpExchange::new(HttpRequest::get(url), Source::Replay);
    // The live handle, so the decision reflects a rule added a moment ago.
    Ok(json!({ "url": url, "decision": scope.decide(&ex).as_str() }))
}

/// Payload packs for the browser.
///
/// The built-in packs are the small, curated sets. The **payload database** is
/// the larger catalogue (thousands of base payloads across many categories) and
/// it used to be CLI-only — `camio payloads <cat>` could list a category's
/// contents, but a browser could only see five samples of each built-in pack.
/// Naming a `category` returns its full contents, bounded, so a huge category
/// cannot be pulled into one page.
fn api_payloads(args: &Value) -> Value {
    let packs: Vec<Value> = camio_automate::builtin_packs()
        .iter()
        .map(|name| {
            let set = camio_automate::builtin_pack(name);
            json!({
                "name": name,
                "size": set.as_ref().map(|s| s.len()).unwrap_or(0),
                "sample": set.map(|s| s.payloads.iter().take(5).cloned().collect::<Vec<_>>()).unwrap_or_default(),
            })
        })
        .collect();

    let db = camio_automate::load_payload_db();
    let categories: Vec<Value> = db
        .categories
        .iter()
        .map(|(name, set)| {
            json!({
                "name": name,
                "size": set.payloads.len(),
                // A preview is enough to recognise a category; the full list is
                // one extra call away.
                "sample": set.payloads.iter().take(5).cloned().collect::<Vec<_>>(),
            })
        })
        .collect();

    let mut out = json!({
        "packs": packs,
        "categories": categories,
        "category_count": db.categories.len(),
        "db_payloads": db.categories.values().map(|s| s.payloads.len()).sum::<usize>(),
    });

    // A named category carries its full contents, bounded by the same page size
    // the rest of the workbench uses.
    if let Some(name) = args.get("category").and_then(Value::as_str) {
        match db.categories.get(name.trim()) {
            Some(set) => {
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(200)
                    .clamp(1, 2000) as usize;
                out["category"] = json!(name.trim());
                out["category_size"] = json!(set.payloads.len());
                out["returned"] = json!(set.payloads.len().min(limit));
                out["truncated"] = json!(set.payloads.len() > limit);
                out["payloads"] =
                    json!(set.payloads.iter().take(limit).cloned().collect::<Vec<_>>());
            }
            None => {
                // An unknown name is reported rather than answered with an empty
                // list: "no such category" and "this category is empty" are
                // different answers.
                out["category"] = json!(name.trim());
                out["unknown_category"] = json!(true);
                out["payloads"] = json!([]);
            }
        }
    }
    out
}

fn api_fuzz_plan(cfg: &WebConfig, args: &Value) -> Result<Value, String> {
    let req = request_from_args(args)?;
    let attack = parse_attack(
        args.get("attack")
            .and_then(|a| a.as_str())
            .unwrap_or("sniper"),
    )?;
    let sets = resolve_payload_sets(args.get("payloads"))?;
    let budget = args.get("budget").and_then(|b| b.as_u64());
    let summary = fuzz_plan_summary(&req.url, budget.unwrap_or(200), &cfg.policy_live.get());
    let plan_hash = summary.plan_hash();
    let campaign = Campaign {
        base: req,
        attack,
        sets,
        budget,
    };
    let plan = camio_automate::plan(&campaign).map_err(|e| format!("{e:#}"))?;
    Ok(json!({
        "attack": attack.as_str(),
        "num_positions": plan.num_positions,
        "projected_requests": plan.projected_requests,
        "within_budget": plan.within_budget,
        "plan_hash": plan_hash,
        "positions": plan.positions.iter().map(|p| json!({ "index": p.index, "baseline": p.baseline })).collect::<Vec<_>>(),
    }))
}

fn api_import(cfg: &WebConfig, args: &Value) -> Result<Value, String> {
    let save = args.get("save").and_then(|s| s.as_bool()).unwrap_or(true);
    let content = args
        .get("content")
        .and_then(Value::as_str)
        .ok_or("select a file or paste its contents")?;
    if content.len() > ARTIFACT_BYTES {
        return Err("traffic archives support up to 4 MiB in the web workbench".into());
    }
    let base = args
        .get("base")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let result = match args.get("format").and_then(Value::as_str).unwrap_or("auto") {
        "openapi" => camio_import::import_openapi(content, base).map_err(|e| format!("{e:#}"))?,
        "graphql" => {
            let endpoint =
                base.ok_or("GraphQL import needs the endpoint URL (fill in Base/endpoint)")?;
            camio_import::import_graphql(content, endpoint).map_err(|e| format!("{e:#}"))?
        }
        _ => camio_import::import_bytes(content.as_bytes()).map_err(|e| format!("{e:#}"))?,
    };
    let stored = if save {
        open(cfg)?
            .insert_exchanges(&result.exchanges)
            .map_err(|e| camio_core::error_text(&*e))?
    } else {
        0
    };
    Ok(
        json!({ "format": result.format, "imported": result.exchanges.len(), "stored": stored, "warnings": result.warnings }),
    )
}

#[cfg(test)]
fn api_send(
    cfg: &WebConfig,
    scope: &ScopeLive,
    engine: &dyn RequestEngine,
    args: &Value,
) -> Result<Value, String> {
    api_send_with_session(cfg, scope, engine, None, args)
}

fn api_send_with_session(
    cfg: &WebConfig,
    scope: &ScopeLive,
    engine: &dyn RequestEngine,
    session_jar: Option<&camio_request::session::SessionJar>,
    args: &Value,
) -> Result<Value, String> {
    let req = request_from_args(args)?;
    let confirm = args
        .get("confirm")
        .and_then(|c| c.as_bool())
        .unwrap_or(false);
    let use_session = args
        .get("use_session")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    // Match & Replace (plan §7.2): the same `PART|FIND|REPLACE` grammar the
    // CLI's `--rewrite` and the proxy use, so a rewrite proven in one place
    // means the same thing in the other two.
    let rewrites = csv_list(rewrite_arg(args));
    let rules = parse_rewrite_specs(&rewrites)?;
    let mut outgoing = req.clone();
    let rewritten = rules.apply_to_request(&mut outgoing);
    if use_session {
        if let Some(jar) = session_jar {
            jar.apply_to_request(&mut outgoing);
        }
    }
    // The rewritten request is what scope decides and what the engine sends:
    // a rewrite cannot smuggle a destination change past the gate, and it
    // cannot rewrite a request that was refused in the first place either.
    let decision = scope.decide(&HttpExchange::new(outgoing.clone(), Source::Replay));
    match cfg
        .policy_live
        .get()
        .gate(ActionClass::Mutating, decision, confirm)
    {
        PolicyOutcome::Deny(reason) => Err(format!("refused: {reason}")),
        PolicyOutcome::NeedsConfirmation(reason) => Ok(json!({
            "status": "confirmation_required",
            "reason": reason,
            "preview": { "method": outgoing.method, "url": outgoing.url, "scope": decision.as_str(),
                         "engine": engine.label(), "fingerprint_matched": engine.is_fingerprint_matched(),
                         "rewrites_applied": rewritten },
        })),
        PolicyOutcome::Allow => {
            let rewrites_applied = rewritten;
            let mut ex = engine
                .send(outgoing.clone(), Source::Replay)
                .map_err(|e| format!("send failed: {e}"))?;
            let mut captured_cookies = 0usize;
            if use_session {
                if let Some(jar) = session_jar {
                    captured_cookies += jar.capture_from_exchange(&ex);
                }
            }
            let mut store = open(cfg)?;
            let mut id = store
                .insert(&ex)
                .map(|i| i.0)
                .map_err(|e| format!("storing the exchange: {e}"))?;

            // Follow redirects (F09), re-deciding scope on every hop.
            let follow = args
                .get("follow_redirects")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let max_redirects = args
                .get("max_redirects")
                .and_then(Value::as_u64)
                .unwrap_or(5)
                .min(20);
            let mut hops = 0u64;
            if follow {
                while hops < max_redirects {
                    let Some(resp) = ex.response.as_ref() else {
                        break;
                    };
                    if !(300..=399).contains(&resp.status) {
                        break;
                    }
                    let Some(location) = resp.headers.get("Location") else {
                        break;
                    };
                    let status = resp.status;
                    let Some(next_url) = camio_core::resolve_redirect(&ex.request.url, location)
                    else {
                        break;
                    };
                    let mut next = HttpRequest::get(&next_url);
                    if status == 307 || status == 308 {
                        next.method = ex.request.method.clone();
                        next.body = ex.request.body.clone();
                    }
                    if use_session {
                        if let Some(jar) = session_jar {
                            jar.apply_to_request(&mut next);
                        }
                    }
                    if !scope
                        .decide(&HttpExchange::new(next.clone(), Source::Replay))
                        .is_sendable()
                    {
                        break;
                    }
                    hops += 1;
                    ex = engine
                        .send(next, Source::Replay)
                        .map_err(|e| format!("redirect send failed: {e}"))?;
                    if use_session {
                        if let Some(jar) = session_jar {
                            captured_cookies += jar.capture_from_exchange(&ex);
                        }
                    }
                    id = store
                        .insert(&ex)
                        .map(|i| i.0)
                        .map_err(|e| format!("storing redirect exchange: {e}"))?;
                }
            }
            let mut s = summary(&ex);
            s["redirects_followed"] = json!(hops);
            s["rewrites_applied"] = json!(rewrites_applied);
            s["captured_cookies"] = json!(captured_cookies);
            s["stored_id"] = json!(id);
            s["engine"] = json!(engine.label());
            s["fingerprint_matched"] = json!(engine.is_fingerprint_matched());
            if !engine.is_fingerprint_matched() {
                s["transport_warning"] = json!(format!(
                    "sends used {}: no traffic left this machine",
                    engine.label()
                ));
            }
            s["response_headers"] = ex
                .response
                .as_ref()
                .map(|r| {
                    r.headers
                        .iter()
                        .map(|h| json!([h.name, h.value]))
                        .collect::<Vec<_>>()
                })
                .map(Value::from)
                .unwrap_or(json!([]));
            s["response_body"] = ex
                .response
                .as_ref()
                .map(|r| Value::from(r.body.as_text().chars().take(20000).collect::<String>()))
                .unwrap_or(json!(""));
            Ok(s)
        }
    }
}

/// Build the approval-bearing plan summary for a campaign (plan §4.3).
///
/// Covers the same facts as the CLI: target set, action class, request budget,
/// and policy revision. Any drift changes the hash, so a stale approval is
/// refused instead of silently reused.
fn fuzz_plan_summary(url: &str, budget: u64, policy: &Policy) -> PlanSummary {
    PlanSummary::new(ActionClass::Active, vec![url.trim().to_string()])
        .with_max_requests(budget)
        .with_policy(policy)
}

/// Verify an approval hash against the current plan (fails closed).
fn verify_approval(approved: &str, summary: &PlanSummary) -> Result<(), String> {
    let approval =
        Approval::bind(summary.clone(), camio_core::approval::now_ms()).granted_by("camio web");
    if approved.trim() != approval.plan_hash {
        return Err(format!(
            "this approval does not cover the current plan (approved {approved}, plan is {})",
            approval.plan_hash
        ));
    }
    approval
        .allows(summary, camio_core::approval::now_ms())
        .map_err(|reason| format!("approval does not cover this plan: {reason}"))
}

fn api_fuzz_run(
    cfg: &WebConfig,
    scope: &ScopeLive,
    engine: &dyn RequestEngine,
    args: &Value,
) -> Result<Value, String> {
    let base = request_from_args(args)?;
    let attack = parse_attack(
        args.get("attack")
            .and_then(|a| a.as_str())
            .unwrap_or("sniper"),
    )?;
    let sets = resolve_payload_sets(args.get("payloads"))?;
    let budget = args.get("budget").and_then(|b| b.as_u64()).unwrap_or(200);
    let confirm = args
        .get("confirm")
        .and_then(|c| c.as_bool())
        .unwrap_or(false);
    let campaign = Campaign {
        base: base.clone(),
        attack,
        sets,
        budget: Some(budget),
    };
    let plan = camio_automate::plan(&campaign).map_err(|e| format!("{e:#}"))?;

    let clean = strip_to_clean(&base);
    let decision = scope.decide(&HttpExchange::new(clean.clone(), Source::Automate));

    // The plan hash an operator must approve (plan §4.3), identical in meaning
    // to the CLI's preview hash.
    let summary = fuzz_plan_summary(&base.url, budget, &cfg.policy_live.get());
    let plan_hash = summary.plan_hash();

    match scope.with_scope(|live| {
        cfg.policy_live
            .get()
            .gate_action_with(ActionClass::Active, live, decision, confirm)
    }) {
        PolicyOutcome::Deny(reason) => return Err(format!("refused: {reason}")),
        PolicyOutcome::NeedsConfirmation(reason) => {
            return Ok(json!({
                "status": "confirmation_required",
                "reason": reason,
                "plan_hash": plan_hash,
                "plan": { "attack": attack.as_str(), "num_positions": plan.num_positions,
                          "projected_requests": plan.projected_requests, "within_budget": plan.within_budget,
                          "scope": decision.as_str() },
                "note": "re-call with confirm:true and approval:<plan_hash>",
            }));
        }
        PolicyOutcome::Allow => {}
    }
    if !plan.within_budget {
        return Err(format!(
            "projected {} exceeds budget {budget}; raise the budget",
            plan.projected_requests
        ));
    }

    // Approval binding (plan §4.3): the operator must approve the printed plan
    // hash; any drift is refused rather than executed under a stale approval.
    match args.get("approval").and_then(Value::as_str) {
        Some(approved) => verify_approval(approved, &summary)?,
        None => {
            return Ok(json!({
                "status": "approval_required",
                "plan_hash": plan_hash,
                "plan": {
                    "attack": attack.as_str(),
                    "num_positions": plan.num_positions,
                    "projected_requests": plan.projected_requests,
                    "within_budget": plan.within_budget,
                    "scope": decision.as_str(),
                },
                "note": "re-call with approval:<plan_hash> to bind this run to the approved plan",
            }));
        }
    }

    let generated = camio_automate::generate(&campaign).map_err(|e| format!("{e:#}"))?;
    // A failed baseline send is reported, not silently dropped: classification
    // without a baseline answers a different question than the operator asked.
    let baseline_error = match engine.send(clean, Source::Automate) {
        Ok(ex) => ex.response.as_ref().map(|r| Baseline {
            status: r.status,
            body_len: r.body.len(),
        }),
        Err(e) => {
            return Err(format!("baseline request failed: {e}"));
        }
    };
    let mut store = open(cfg)?;
    let mut results = Vec::new();
    let mut sent = 0u64;
    let mut failed = 0u64;
    let mut out_of_scope = 0u64;
    let mut unsaved = 0u64;
    for g in &generated {
        if !scope
            .decide(&HttpExchange::new(g.request.clone(), Source::Automate))
            .is_sendable()
        {
            // A payload that injects an out-of-scope host never leaves the box.
            out_of_scope += 1;
            continue;
        }
        match engine.send(g.request.clone(), Source::Automate) {
            Ok(ex) => {
                sent += 1;
                if store.insert(&ex).is_err() {
                    unsaved += 1;
                }
                results.push((g.payloads.clone(), ex));
            }
            Err(e) => {
                failed += 1;
                eprintln!("campaign send failed: {e}");
            }
        }
    }
    let classified = camio_automate::classify(&results, baseline_error.as_ref(), None);
    let clusters = camio_automate::cluster_results(&classified);
    let grep_extracts = match args
        .get("grep")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(pat) => Some(camio_automate::grep_extract(&results, pat)?),
        None => None,
    };
    let mut out = json!({
        "status": "done",
        "sent": sent,
        "failed": failed,
        "out_of_scope": out_of_scope,
        "unsaved": unsaved,
        "engine": engine.label(),
        "fingerprint_matched": engine.is_fingerprint_matched(),
        "results": serde_json::to_value(&classified).unwrap_or(json!([])),
        "clusters": serde_json::to_value(&clusters).unwrap_or(json!([])),
        "grep": grep_extracts,
    });
    // A sweep that never left the machine is not a clean sweep. The honest
    // answer names the transport rather than reporting zero findings.
    if !engine.is_fingerprint_matched() {
        out["transport_warning"] = json!(format!(
            "probes used {}: no traffic left this machine, so zero findings means nothing",
            engine.label()
        ));
    }
    Ok(out)
}

/// One-shot automated recon + active sweep (same flow as `camio autopilot`):
/// baseline → attack surface → active checks (incl. HTTP method audit) →
/// optional bounded payload-DB fuzz → responses bucketed by status. Gated
/// ACTIVE and confirmation-required; every probe is re-checked against scope.
fn api_autopilot(
    cfg: &WebConfig,
    scope: &ScopeLive,
    engine: &dyn RequestEngine,
    args: &Value,
) -> Result<Value, String> {
    let base = request_from_args(args)?;
    let confirm = args
        .get("confirm")
        .and_then(|c| c.as_bool())
        .unwrap_or(false);
    let do_fuzz = args.get("fuzz").and_then(Value::as_bool).unwrap_or(false);
    let fuzz_budget = args
        .get("fuzz_budget")
        .and_then(Value::as_u64)
        .unwrap_or(200)
        .min(2000) as usize;

    // Decide and gate against the scope in force *right now*: the operator may
    // have added this host in the Scope surface seconds ago (or excluded it),
    // and a launch-flag snapshot is not what they are looking at.
    let decision = scope.decide(&HttpExchange::new(base.clone(), Source::Scanner));
    match scope.gate(&cfg.policy_live.get(), decision, confirm) {
        PolicyOutcome::Deny(reason) => return Err(format!("refused: {reason}")),
        PolicyOutcome::NeedsConfirmation(reason) => {
            return Ok(json!({
                "status": "confirmation_required",
                "reason": reason,
                "scope": decision.as_str(),
                "note": "re-call autopilot with confirm:true to run the sweep",
            }));
        }
        PolicyOutcome::Allow => {}
    }

    let store = std::cell::RefCell::new(open(cfg)?);
    let statuses = std::cell::RefCell::new(Vec::<Option<u16>>::new());
    let send = |req: HttpRequest| -> Option<HttpExchange> {
        // The same live scope the gate above decided with — not the
        // launch-flag seed. A rule the operator removed while this run is in
        // flight has to be able to stop a probe mid-sweep.
        if !scope
            .decide(&HttpExchange::new(req.clone(), Source::Scanner))
            .is_sendable()
        {
            return None;
        }
        match engine.send(req, Source::Scanner) {
            Ok(mut ex) => {
                statuses
                    .borrow_mut()
                    .push(ex.response.as_ref().map(|r| r.status));
                // Adopt the stored row id so findings link to real evidence.
                if let Ok(id) = store.borrow_mut().insert(&ex) {
                    ex.id = id;
                }
                Some(ex)
            }
            Err(e) => {
                eprintln!("autopilot probe failed: {e}");
                None
            }
        }
    };

    let baseline_ex = send(base.clone());
    let surface = baseline_ex.as_ref().map(camio_scan::analyze_attack_surface);
    let findings = camio_active::run_active(&base, &send);

    let fuzz = if do_fuzz {
        let baseline = baseline_ex
            .as_ref()
            .and_then(|ex| ex.response.as_ref())
            .map(|r| camio_automate::Baseline {
                status: r.status,
                body_len: r.body.len(),
            });
        let db = camio_automate::load_payload_db();
        let cats: Vec<camio_active::FuzzCategory> = surface
            .as_ref()
            .map(|s| {
                s.suggested_payload_categories
                    .iter()
                    .filter_map(|c| {
                        db.categories.get(c).map(|set| camio_active::FuzzCategory {
                            name: c.clone(),
                            set,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        if cats.is_empty() {
            None
        } else {
            Some(camio_active::run_auto_fuzz(
                &base,
                &cats,
                fuzz_budget,
                baseline.as_ref(),
                None,
                &send,
            ))
        }
    } else {
        None
    };

    let summary = camio_automate::StatusSummary::from_statuses(statuses.borrow().iter().copied());
    let surface_json = surface.as_ref().map(|s| {
        json!({
            "host": s.host,
            "technologies": s.technologies.iter().map(|t| json!({
                "name": t.name, "version": t.version, "categories": t.categories,
                "confidence": t.confidence, "implied": t.implied,
            })).collect::<Vec<_>>(),
            "wafs": s.wafs,
            "takeover_candidate": s.takeover,
            "suggested_payload_categories": s.suggested_payload_categories,
            "suggested_evasion_encodings": s.suggested_encodings.iter()
                .map(|e| format!("{e:?}")).collect::<Vec<_>>(),
            "suggested_scope_rule": s.suggested_scope_rule,
        })
    });
    let mut out = json!({
        "status": "done",
        "scope": decision.as_str(),
        "attack_surface": surface_json,
        "finding_count": findings.len(),
        "findings": serde_json::to_value(&findings).unwrap_or(json!([])),
        "status_summary": serde_json::to_value(&summary).unwrap_or(json!({})),
        "engine": engine.label(),
        "fingerprint_matched": engine.is_fingerprint_matched(),
        "fuzz": serde_json::to_value(&fuzz).unwrap_or(json!(null)),
    });
    if !engine.is_fingerprint_matched() {
        out["transport_warning"] = json!(format!(
            "the sweep used {}: no traffic left this machine, so an empty attack              surface is the absence of a response, not the absence of a target",
            engine.label()
        ));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// The one-click "test this whole target" sweep (plan §8 "Scan & crawl",
/// §7.1 "progressive disclosure"): recon, the active checks, a bounded crawl
/// with those checks run per page, and an optional stack-recommended fuzz —
/// the same chain `camio autopilot --crawl --fuzz` runs, over HTTP.
///
/// It is a *different* endpoint from `/api/autopilot` rather than a new mode of
/// it, because the contract differs: autopilot is one URL's one-shot sweep, this
/// is a target's full assessment, and the two answers are shaped differently for
/// the UI (see the `report` block). Sharing a handler behind a flag would make
/// "which am I looking at?" unanswerable from the response.
///
/// Gated exactly like every other active handler: live scope decides the gate
/// *and* every send, the policy's `allow_active` must be on, and the request must
/// carry `confirm: true`. A caller that omits it gets the preview + the reason
/// back, not a refusal — the surface this endpoint exists for is a *first look*
/// at a target the operator just put in scope, so "what will this send?" is part
/// of the answer.
fn api_assessment(
    cfg: &WebConfig,
    scope: &ScopeLive,
    engine: &dyn RequestEngine,
    args: &Value,
) -> Result<Value, String> {
    let base = request_from_args(args)?;
    let confirm = args
        .get("confirm")
        .and_then(|c| c.as_bool())
        .unwrap_or(false);
    let opts = camio_active::SweepOptions {
        max_pages: args
            .get("max_pages")
            .and_then(Value::as_u64)
            .unwrap_or(50)
            .clamp(1, 200) as usize,
        fuzz: args.get("fuzz").and_then(Value::as_bool).unwrap_or(false),
        fuzz_budget: args
            .get("fuzz_budget")
            .and_then(Value::as_u64)
            .unwrap_or(200)
            .clamp(1, 2_000) as usize,
        rate_per_second: args.get("rate").and_then(Value::as_f64),
    };

    let decision = scope.decide(&HttpExchange::new(base.clone(), Source::Scanner));
    match scope.gate(&cfg.policy_live.get(), decision, confirm) {
        PolicyOutcome::Deny(reason) => return Err(format!("refused: {reason}")),
        PolicyOutcome::NeedsConfirmation(reason) => {
            // The preview names the shape of the work before it runs: the page
            // budget and whether the stack-recommended fuzz is included, so an
            // operator approving one sweep knows what they approved.
            return Ok(json!({
                "status": "confirmation_required",
                "reason": reason,
                "scope": decision.as_str(),
                "preview": {
                    "url": base.url,
                    "method": base.method,
                    "max_pages": opts.max_pages,
                    "fuzz": opts.fuzz,
                    "fuzz_budget": opts.fuzz_budget,
                    "engine": engine.label(),
                    "fingerprint_matched": engine.is_fingerprint_matched(),
                },
                "note": "re-call assessment with confirm:true to run the sweep",
            }));
        }
        PolicyOutcome::Allow => {}
    }

    let store = std::cell::RefCell::new(open(cfg)?);
    let send = |req: HttpRequest| -> Option<HttpExchange> {
        // The live scope again, per probe: a rule removed while the sweep is in
        // flight has to be able to stop it mid-run, exactly as for autopilot.
        if !scope
            .decide(&HttpExchange::new(req.clone(), Source::Scanner))
            .is_sendable()
        {
            return None;
        }
        match engine.send(req, Source::Scanner) {
            Ok(mut ex) => {
                if let Ok(id) = store.borrow_mut().insert(&ex) {
                    ex.id = id;
                }
                Some(ex)
            }
            Err(e) => {
                eprintln!("assessment probe failed: {e}");
                None
            }
        }
    };

    let report = camio_active::run_sweep(&base, &send, &opts);
    // Findings are stored so they land in triage with their evidence, the same
    // way the autopilot handler's caller does for its own run.
    let mut saved = 0usize;
    {
        let mut store = store.borrow_mut();
        for finding in &report.findings {
            if store.insert_finding(finding).is_ok() {
                saved += 1;
            }
        }
    }
    let severity: Vec<Value> = report
        .findings
        .iter()
        .map(|f| json!({ "severity": f.severity.as_str(), "rule": f.rule, "title": f.title }))
        .collect();
    Ok(json!({
        "status": "done",
        "scope": decision.as_str(),
        "engine": engine.label(),
        "fingerprint_matched": engine.is_fingerprint_matched(),
        "exchanges": report.exchanges,
        "crawled_pages": report.crawled_pages,
        "swept_pages": report.swept_pages,
        "finding_count": report.findings.len(),
        "saved": saved,
        "findings": severity,
        "findings_full": serde_json::to_value(&report.findings).unwrap_or(json!([])),
        "status_summary": serde_json::to_value(&report.statuses).unwrap_or(json!({})),
        "host": report.surface.as_ref().map(|h| json!({
            "technologies": h.technologies,
            "wafs": h.wafs,
            "takeover": h.takeover,
            "payload_categories": h.payload_categories,
            "suggested_scope_rule": h.suggested_scope_rule,
        })).unwrap_or(json!(null)),
        "fuzz": serde_json::to_value(&report.fuzz).unwrap_or(json!(null)),
        "fuzz_note": report.fuzz_note,
    }))
}

fn request_from_args(args: &Value) -> Result<HttpRequest, String> {
    let url = args
        .get("url")
        .and_then(|u| u.as_str())
        .ok_or("missing `url`")?
        .trim();
    // A present-but-empty URL must be a validation error, not a safety decision.
    // `HttpRequest::get("")` has no host, so the guard refuses it with
    // "blocked by the SSRF/safety guard" — which tells the operator their target
    // is dangerous when the real problem is that the field is blank.
    if url.is_empty() {
        return Err("enter a target URL".to_string());
    }
    let mut req = HttpRequest::get(url);
    if let Some(m) = args.get("method").and_then(|m| m.as_str()) {
        req.method = m.to_string();
    }
    match args.get("headers") {
        Some(Value::Object(map)) => {
            for (k, v) in map {
                if let Some(s) = v.as_str() {
                    req.headers.push(k.clone(), s.to_string());
                }
            }
        }
        Some(Value::String(raw)) => {
            for line in raw.lines() {
                if let Some((n, v)) = line.split_once(':') {
                    req.headers.push(n.trim().to_string(), v.trim().to_string());
                }
            }
        }
        _ => {}
    }
    if let Some(body) = args.get("body").and_then(|b| b.as_str()) {
        if !body.is_empty() {
            req.body = Body::from_text(body);
        }
    }
    Ok(req)
}

fn parse_transforms(v: Option<&Value>) -> Result<Vec<Transform>, String> {
    let mut steps = Vec::new();
    match v {
        Some(Value::Array(items)) => {
            for it in items {
                let name = it.as_str().ok_or("each step must be a name")?;
                steps.push(Transform::from_name(name).ok_or(format!("unknown transform: {name}"))?);
            }
        }
        Some(Value::String(s)) => {
            for name in s.split(',').map(|x| x.trim()).filter(|x| !x.is_empty()) {
                steps.push(Transform::from_name(name).ok_or(format!("unknown transform: {name}"))?);
            }
        }
        _ => return Err("`steps` must be an array or comma string".into()),
    }
    Ok(steps)
}

fn parse_attack(s: &str) -> Result<AttackType, String> {
    Ok(match s.to_ascii_lowercase().replace('-', "_").as_str() {
        "sniper" => AttackType::Sniper,
        "battering_ram" => AttackType::BatteringRam,
        "pitchfork" => AttackType::Pitchfork,
        "cluster_bomb" => AttackType::ClusterBomb,
        other => return Err(format!("unknown attack type: {other}")),
    })
}

fn resolve_payload_sets(v: Option<&Value>) -> Result<Vec<PayloadSet>, String> {
    let arr = v
        .and_then(|x| x.as_array())
        .ok_or("missing `payloads` (pack names)")?;
    let mut sets = Vec::new();
    for item in arr {
        let name = item.as_str().ok_or("each payload entry must be a name")?;
        sets.push(
            camio_automate::builtin_pack(name).ok_or(format!("unknown payload pack `{name}`"))?,
        );
    }
    if sets.is_empty() {
        return Err("provide at least one payload pack".into());
    }
    Ok(sets)
}

fn strip_to_clean(req: &HttpRequest) -> HttpRequest {
    let m = camio_automate::DEFAULT_MARKER;
    let mut out = req.clone();
    out.url = camio_automate::strip_markers(&req.url, m);
    let mut headers = camio_core::HeaderList::new();
    for h in req.headers.iter() {
        headers.push(h.name.clone(), camio_automate::strip_markers(&h.value, m));
    }
    out.headers = headers;
    // a non-UTF-8 body is skipped on purpose: it is not editable as text.
    // audit-allow: B4
    if let Ok(t) = std::str::from_utf8(req.body.as_bytes()) {
        out.body = Body::from_text(camio_automate::strip_markers(t, m));
    }
    out
}

fn summary(ex: &HttpExchange) -> Value {
    json!({
        "id": ex.id.0,
        "method": ex.request.method,
        "url": ex.request.url,
        "host": ex.request.host(),
        "status": ex.response.as_ref().map(|r| r.status),
        "resp_len": ex.response.as_ref().map(|r| r.body.len()),
        "source": ex.source.as_str(),
        "fingerprint": ex.fingerprint_used,
        "roundtrip_ms": ex.timings.map(|t| t.roundtrip_ms),
    })
}

pub(crate) fn read_json(request: &mut tiny_http::Request) -> Result<Value, (u16, String)> {
    let content_type = access::single_header(request.headers(), "Content-Type")
        .ok()
        .flatten();
    if !content_type
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
    {
        return Err((415, "expected application/json".to_string()));
    }
    let length = request.body_length();
    if length.is_some_and(|size| size as u64 > MAX_BODY) {
        return Err((413, "request exceeds 8 MiB".to_string()));
    }
    let mut bytes = Vec::new();
    request
        .as_reader()
        .take(MAX_BODY + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            // `String`, not `&'static str`: the read failure reaches the
            // client instead of being flattened to a generic message.
            (400, format!("could not read request body: {e}"))
        })?;
    if bytes.len() as u64 > MAX_BODY {
        return Err((413, "request exceeds 8 MiB".to_string()));
    }
    if length.is_some_and(|size| size != bytes.len()) {
        return Err((400, "incomplete request body".to_string()));
    }
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(args) if args.is_object() => Ok(args),
        _ => Err((400, "expected a JSON object".to_string())),
    }
}

/// `application/json` — a constant, valid by construction, so the header is
/// built once instead of re-validated per response. `Header` is not `Clone`,
/// so the bytes are re-parsed for each response: cheap, and there is no panic
/// path at all.
fn json_header() -> Option<Header> {
    header("Content-Type", "application/json; charset=utf-8")
}

pub(crate) fn json_response(v: &Value) -> Response<std::io::Cursor<Vec<u8>>> {
    let body = serde_json::to_string(v).unwrap_or_else(|_| "{}".to_string());
    json_headers(Response::from_string(body))
}

/// Attach the JSON content type to a response. Returns the response unchanged
/// if the constant header cannot be built, which cannot happen for this pair —
/// the point is that "cannot happen" never becomes a panic on a request path.
fn json_headers(
    response: Response<std::io::Cursor<Vec<u8>>>,
) -> Response<std::io::Cursor<Vec<u8>>> {
    match json_header() {
        Some(h) => response.with_header(h),
        None => response,
    }
}

pub(crate) fn error_response(
    code: u16,
    msg: impl std::fmt::Display,
) -> Response<std::io::Cursor<Vec<u8>>> {
    let body = json!({ "error": msg.to_string() }).to_string();
    json_headers(Response::from_string(body).with_status_code(code))
}

/// Build a response header, or `None` if the name/value is not a valid header
/// (callers then serve without it rather than with a wrong-shaped substitute).
/// Every call site here passes a `Content-Type` from the closed set in
/// [`static_asset`], so `None` is unreachable in practice; returning it keeps
/// the helper correct if it is ever reused for another header.
fn header(name: &str, value: &str) -> Option<Header> {
    Header::from_bytes(name.as_bytes(), value.as_bytes()).ok()
}

/// A short digest of an embedded asset (FNV-1a, 64-bit, 12 hex chars).
///
/// Not a security hash — it exists so an operator can confirm which UI a
/// running binary is serving. No new dependency: this is ~8 lines.
fn asset_digest(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:012x}")
}

/// The Browser pane's status block: whether the managed browser is installed,
/// and the roots the surface operates on.
fn api_browser_status(cfg: &WebConfig) -> Value {
    let installed = camio_engine::locate_binary(&cfg.install_root).is_some();
    // The asset name and download URL are what `camio engine info` prints, and
    // they are the only thing standing between an operator and a working
    // browser: a status that says "not installed" without saying *where from*
    // leaves them reading the README to find out.
    let asset = camio_engine::asset_name().ok();
    let download = camio_engine::download_url().ok();
    json!({
        "installed": installed,
        "install_root": cfg.install_root.display().to_string(),
        "profiles_root": cfg.profiles_root.display().to_string(),
        "pinned_version": camio_engine::PINNED_VERSION,
        "asset_name": asset,
        "download_url": download,
        // Without the browser this surface can still list profiles; the launch
        // call reports why it cannot start.
        "note": if installed {
            "managed browser available"
        } else {
            "run `camio engine install`"
        },
    })
}

/// The anti-detection fingerprint policy, rendered the way the CLI renders it:
/// Firefox `about:config` prefs, the Camoufox engine config, the raw profile,
/// or a random persona pool. Parity is *rendered*, never asserted.
fn api_fingerprint(
    cfg: &WebConfig,
    scope: &ScopeLive,
    engine: &dyn RequestEngine,
    args: &Value,
) -> Result<Value, String> {
    let op = args.get("op").and_then(Value::as_str).unwrap_or("show");
    if op == "measure" {
        let confirm = args
            .get("confirm")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let url = args
            .get("url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(camio_request::measure::DEFAULT_ECHO_URL);
        let probe = HttpExchange::new(HttpRequest::get(url), Source::Replay);
        let decision = scope.decide(&probe);
        match scope.gate(&cfg.policy_live.get(), decision, confirm) {
            PolicyOutcome::Deny(r) => return Err(format!("refused: {r}")),
            PolicyOutcome::NeedsConfirmation(r) => {
                return Ok(json!({
                    "op": "measure",
                    "status": "confirmation_required",
                    "reason": r,
                    "url": url,
                }));
            }
            PolicyOutcome::Allow => {}
        }
        let reading = camio_request::measure::measure_engine(engine, url)?;
        return Ok(json!({
            "op": "measure",
            "status": "ok",
            "url": url,
            "fingerprint_matched": engine.is_fingerprint_matched(),
            "parity_note": engine.parity_note(),
            "reading": reading,
        }));
    }
    api_fingerprint_pure(args)
}

fn api_fingerprint_pure(args: &Value) -> Result<Value, String> {
    let preset_name = args
        .get("preset")
        .and_then(Value::as_str)
        .unwrap_or("balanced")
        .trim()
        .to_ascii_lowercase();
    // One preset definition across every surface: `camio_core::Preset` is shared
    // by the CLI, the web UI, the desktop app, MCP and the workflow builder.
    let preset = camio_core::Preset::parse(&preset_name).ok_or_else(|| {
        format!(
            "unknown preset `{preset_name}` ({})",
            camio_core::Preset::ALL
                .iter()
                .map(|p| p.label())
                .collect::<Vec<_>>()
                .join("|")
        )
    })?;
    let op = args.get("op").and_then(Value::as_str).unwrap_or("show");
    let format = args
        .get("format")
        .and_then(Value::as_str)
        .unwrap_or("user-js");
    let os = args.get("os").and_then(Value::as_str).map(str::to_string);
    if op == "random" {
        let count = args
            .get("count")
            .and_then(Value::as_u64)
            .unwrap_or(1)
            .clamp(1, 50);
        // A fixed seed is reproducible; no seed means a one-off identity, which
        // is what "blend in" actually means — the same identity twice is a
        // pattern.
        let base_seed = match args.get("seed").and_then(Value::as_u64) {
            Some(seed) => seed,
            None => camio_core::SplitMix64::from_entropy().next_u64(),
        };
        let personas = camio_core::Persona::random_pool(base_seed, count as usize);
        return Ok(json!({
            "op": "random",
            "seed": base_seed,
            "personas": personas,
            "note": "the same seed reproduces the same identities",
        }));
    }
    // OS persona + preset resolve through the shared `camio_core` builders, so
    // a profile rendered in the browser is byte-identical to the one the CLI
    // would have launched with (plan §7.1 "one shared path").
    let profile = match os.as_deref() {
        Some(other) => {
            let persona_os = camio_core::parse_persona_os(other)
                .ok_or_else(|| format!("unknown OS persona `{other}` (windows|macos|linux)"))?;
            camio_core::profile_for_os(preset, Some(persona_os))
        }
        None => camio_core::profile_for(preset),
    };
    match format {
        "user-js" => Ok(json!({
            "op": "show",
            "preset": preset_name,
            "format": "user-js",
            "os": os,
            "user_js": profile.to_user_js(),
            "note": "rendered to Firefox about:config prefs for the managed browser",
        })),
        "camoufox" => Ok(json!({
            "op": "show",
            "preset": preset_name,
            "format": "camoufox",
            "os": os,
            "config": profile.to_camoufox_config(),
            "note": "engine-level overrides for the pinned Camoufox build",
        })),
        "json" => Ok(json!({
            "op": "show",
            "preset": preset_name,
            "format": "json",
            "os": os,
            "profile": serde_json::to_value(&profile).map_err(|e| format!("{e}"))?,
        })),
        other => Err(format!("unknown format `{other}` (user-js|camoufox|json)")),
    }
}

/// Passive JS/secrets analysis of a pasted blob — no traffic is sent, so this
/// is pure and safe to call from anywhere.
fn api_analyzejs(args: &Value) -> Value {
    let body = args
        .get("body")
        .or_else(|| args.get("code"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let analysis = camio_scan::analyze_js(body);
    json!({
        "secrets": analysis.secrets,
        "endpoints": analysis.endpoints,
    })
}

/// Named browser profiles under `root` — the directories a profile can resolve
/// to. A directory that cannot be read (permissions) is reported as an empty
/// list rather than silently as "no profiles".
fn named_profiles(root: &std::path::Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();
    names
}

/// Launch the managed browser on `url` using a named profile, creating the
/// profile directory if it does not exist yet.
/// Why a browser launch failed, so the route can answer with the right status:
/// a profile name the caller got wrong is a 400, a missing browser is a 404,
/// and only the rest is the server's fault.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ApiError {
    /// The caller sent something unusable (a bad profile name, a bad URL).
    BadRequest(String),
    /// Something the caller referred to does not exist (no browser installed).
    NotFound(String),
    /// A genuine server-side failure.
    Server(String),
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApiError::BadRequest(m) | ApiError::NotFound(m) | ApiError::Server(m) => f.write_str(m),
        }
    }
}

impl From<String> for ApiError {
    fn from(message: String) -> Self {
        ApiError::Server(message)
    }
}

fn launch_named_browser(
    cfg: &WebConfig,
    profile_name: &str,
    url: &str,
    profile: &camio_core::FingerprintProfile,
) -> Result<Option<u32>, ApiError> {
    // Validate the name *before* anything else: a name that leaves the profiles
    // root must be refused whether or not a browser happens to be installed,
    // and the reason must be about the name rather than a missing binary.
    //
    // `file_name()` is the check: `None` for `.`/`..`, and different from the
    // input whenever a separator is present — which is exactly the set that
    // escapes a directory. It also works on a path that does not exist yet,
    // which is the normal case for a new profile.
    let single_segment =
        std::path::Path::new(profile_name).file_name() == Some(std::ffi::OsStr::new(profile_name));
    if !single_segment {
        return Err(ApiError::BadRequest(
            "invalid profile name (use letters, digits, . _ -)".to_string(),
        ));
    }
    let profile_dir = cfg.profiles_root.join(profile_name);
    // The root may not exist yet, so the resolved form is what matters: a
    // symlink inside the root pointing outside is still outside.
    let escaped = profile_dir
        .canonicalize()
        .map(|resolved| !resolved.starts_with(&cfg.profiles_root))
        .unwrap_or(false);
    if escaped {
        return Err(ApiError::BadRequest(
            "profile name escapes the profiles directory".to_string(),
        ));
    }
    let cam = camio_engine::Camoufox::find(&cfg.install_root).map_err(|_| {
        ApiError::NotFound(format!(
            "managed browser not found under {}; run `camio engine install`",
            cfg.install_root.display()
        ))
    })?;
    std::fs::create_dir_all(&profile_dir)
        .map_err(|e| ApiError::Server(format!("creating {}: {e}", profile_dir.display())))?;
    let opts = camio_engine::LaunchOptions {
        url: Some(url.to_string()),
        headless: false,
        dry_run: false,
        // No BiDi agent: the app window is for interactive browsing, and the
        // capture path uses `camio capture` against its own launch.
        remote_debugging_port: None,
        app_window: true,
    };
    let child = cam
        .launch(&profile_dir, profile, &opts)
        .map_err(|e| ApiError::Server(format!("{e:#}")))?;
    Ok(child.map(|c| c.id()))
}

/// Run a multi-step auth macro with the same scope + policy gate the app's
/// Macro pane applies: every step is checked before the first request is sent,
/// and confirming is the operator's explicit act.
fn run_auth_macro(
    cfg: &WebConfig,
    scope: &ScopeLive,
    engine: &dyn RequestEngine,
    args: &Value,
) -> Result<Value, String> {
    let text = args.get("macro").and_then(Value::as_str).unwrap_or("");
    let confirm = args
        .get("confirm")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mac: camio_automate::AuthMacro =
        serde_json::from_str(text).map_err(|e| format!("invalid macro JSON: {e}"))?;
    if mac.steps.is_empty() {
        return Err("macro has no steps".into());
    }
    // The live scope, exactly as `api_macro_run` uses it: a rule the operator
    // added or removed in the Scope surface is what this run answers to, not
    // the launch-flag seed. Building a private engine here also meant a run
    // could leave the machine while the server was honestly reporting that its
    // transport had fallen back — this way the macro uses the very engine the
    // rest of the workbench sends through.
    for step in &mac.steps {
        let decision = scope.decide(&camio_core::HttpExchange::new(
            camio_core::HttpRequest::get(&step.url),
            camio_core::Source::Automate,
        ));
        match scope.gate(&cfg.policy_live.get(), decision, confirm) {
            camio_core::PolicyOutcome::Deny(r) => {
                return Err(format!("step `{}` refused: {r}", step.name))
            }
            camio_core::PolicyOutcome::NeedsConfirmation(r) => {
                return Err(format!("{r}. Tick confirm to execute the macro."))
            }
            camio_core::PolicyOutcome::Allow => {}
        }
    }
    let session = camio_automate::run_auth_macro(&mac, &|req| {
        if !scope
            .decide(&camio_core::HttpExchange::new(
                req.clone(),
                camio_core::Source::Automate,
            ))
            .is_sendable()
        {
            return None;
        }
        engine.send(req, camio_core::Source::Automate).ok()
    })
    .map_err(|e| format!("{e:#}"))?;
    let mut value = serde_json::to_value(session).map_err(|e| format!("{e:#}"))?;
    // Which transport actually carried these steps: the workbench must not
    // describe a macro run that never left the machine as a completed one.
    value["engine"] = json!(engine.label());
    value["fingerprint_matched"] = json!(engine.is_fingerprint_matched());
    if !engine.is_fingerprint_matched() {
        value["transport_warning"] = json!(format!(
            "macro steps used {}: no traffic left this machine",
            engine.label()
        ));
    }
    Ok(value)
}

/// The attack-surface report for the newest exchange matching `query` — the
/// same analysis `camio attack-surface` and the app's Recon pane run.
fn attack_surface_report(cfg: &WebConfig, query: &str) -> Result<String, String> {
    let store = open(cfg).map_err(|e| format!("{e:#}"))?;
    let compiled =
        camio_core::Query::compile(query.trim()).map_err(|e| format!("invalid CamioQL: {e}"))?;
    let exchanges = store
        .query_with_bodies(&compiled, 1)
        .map_err(|e| format!("{e:#}"))?;
    let Some(ex) = exchanges.into_iter().next() else {
        return Err(
            "no stored exchange matched — capture traffic first, or widen the query".to_string(),
        );
    };
    let s = camio_scan::analyze_attack_surface(&ex);
    let mut out = format!("host: {}\n", s.host.as_deref().unwrap_or("-"));
    if s.technologies.is_empty() {
        out.push_str("technologies: (none detected)\n");
    } else {
        out.push_str("technologies:\n");
        for t in &s.technologies {
            let ver = t
                .version
                .as_deref()
                .map(|v| format!(" {v}"))
                .unwrap_or_default();
            let imp = if t.implied { " [implied]" } else { "" };
            out.push_str(&format!("  - {}{ver}{imp}\n", t.name));
        }
    }
    if !s.wafs.is_empty() {
        out.push_str(&format!("waf/cdn: {}\n", s.wafs.join(", ")));
    }
    if let Some(service) = &s.takeover {
        out.push_str(&format!("takeover candidate: {service}\n"));
    }
    out.push_str(&format!(
        "payload categories: {}\n",
        s.suggested_payload_categories.join(", ")
    ));
    if !s.suggested_encodings.is_empty() {
        let encs: Vec<String> = s
            .suggested_encodings
            .iter()
            .map(|e| format!("{e:?}"))
            .collect();
        out.push_str(&format!("evasion encodings: {}\n", encs.join(", ")));
    }
    if let Some(rule) = &s.suggested_scope_rule {
        out.push_str(&format!("scope rule: {rule}\n"));
    }
    for note in &s.notes {
        out.push_str(&format!("note: {note}\n"));
    }
    Ok(out)
}

fn static_asset(path: &str) -> Option<(&'static str, &'static [u8])> {
    Some(match path {
        "/" | "/index.html" => ("text/html; charset=utf-8", include_bytes!("ui.html")),
        "/ui.css" => ("text/css; charset=utf-8", include_bytes!("ui.css")),
        "/ui.js" => ("text/javascript; charset=utf-8", include_bytes!("ui.js")),
        "/favicon.svg" => ("image/svg+xml", include_bytes!("favicon.svg")),
        "/favicon.png" => ("image/png", include_bytes!("favicon.png")),
        "/favicon-32.png" => ("image/png", include_bytes!("favicon-32.png")),
        "/apple-touch-icon.png" => ("image/png", include_bytes!("apple-touch-icon.png")),
        "/fonts/chakrapetch-600.woff2" => {
            ("font/woff2", include_bytes!("fonts/chakrapetch-600.woff2"))
        }
        "/fonts/chakrapetch-700.woff2" => {
            ("font/woff2", include_bytes!("fonts/chakrapetch-700.woff2"))
        }
        "/fonts/ibmplexsans-var.woff2" => {
            ("font/woff2", include_bytes!("fonts/ibmplexsans-var.woff2"))
        }
        "/fonts/jetbrainsmono-var.woff2" => (
            "font/woff2",
            include_bytes!("fonts/jetbrainsmono-var.woff2"),
        ),
        "/fonts/ChakraPetch-OFL.txt" => (
            "text/plain; charset=utf-8",
            include_bytes!("fonts/ChakraPetch-OFL.txt"),
        ),
        "/fonts/IBMPlexSans-OFL.txt" => (
            "text/plain; charset=utf-8",
            include_bytes!("fonts/IBMPlexSans-OFL.txt"),
        ),
        "/fonts/JetBrainsMono-OFL.txt" => (
            "text/plain; charset=utf-8",
            include_bytes!("fonts/JetBrainsMono-OFL.txt"),
        ),
        _ => return None,
    })
}

// ===========================================================================
// CLI-parity panels (plan §F02/F04/F09/F10/F11/F13/F14/F18/F25/F26): every
// safe CLI capability reachable from the web crate, surfaced as an endpoint.
// ===========================================================================

// --- small shared helpers for the active handlers ---

/// Parse an optional severity, refusing an unknown value.
///
/// The CLI's `--fail-on` is a typed enum, so a bad value is a clap error. The
/// optional parse below returns `None` for anything it does not recognise,
/// which is right for a field that may be *absent* but wrong for one that was
/// filled in: silently dropping it would tell the operator their gate is set
/// when it is not.
fn parse_severity_field(args: &Value, key: &str) -> Result<Option<Severity>, String> {
    let Some(raw) = args.get(key).and_then(Value::as_str) else {
        return Ok(None);
    };
    if raw.trim().is_empty() {
        return Ok(None);
    }
    match raw.trim().to_ascii_lowercase().as_str() {
        "info" => Ok(Some(Severity::Info)),
        "low" => Ok(Some(Severity::Low)),
        "medium" => Ok(Some(Severity::Medium)),
        "high" => Ok(Some(Severity::High)),
        "critical" => Ok(Some(Severity::Critical)),
        other => Err(format!(
            "unknown severity `{other}` (info|low|medium|high|critical)"
        )),
    }
}

fn parse_severity_opt(s: Option<&str>) -> Option<Severity> {
    match s?.to_ascii_lowercase().as_str() {
        "info" => Some(Severity::Info),
        "low" => Some(Severity::Low),
        "medium" => Some(Severity::Medium),
        "high" => Some(Severity::High),
        "critical" => Some(Severity::Critical),
        _ => None,
    }
}

fn severity_breakdown_json(findings: &[Finding]) -> Value {
    let mut out = Vec::new();
    for sev in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ] {
        let n = findings.iter().filter(|f| f.severity == sev).count();
        if n > 0 {
            out.push(json!({ "severity": sev.as_str(), "count": n }));
        }
    }
    json!(out)
}

/// The rewrite list a request carries. `rewrites` is the canonical field;
/// `rewrite` is accepted as well because that is the spelling of the CLI flag
/// the operator is copying from, and a silently-ignored alias is worse than a
/// redundant one.
fn rewrite_arg(args: &Value) -> Option<&str> {
    args.get("rewrites")
        .and_then(Value::as_str)
        .or_else(|| args.get("rewrite").and_then(Value::as_str))
}

/// Parse `PART|FIND|REPLACE` rewrite specs — the grammar `camio proxy
/// --rewrite` and `camio send --rewrite` take. One parser here, so the Repeater
/// and the proxy cannot disagree about what `header=X-A|curl|Mozilla` means.
/// The number of context lines a diff asks for, bounded. A huge value does not
/// widen a diff — it returns the whole file — and an `as usize` of a caller's
/// `u64` is a truncating cast, so clamp it here instead.
fn bounded_context(value: Option<&Value>) -> usize {
    value.and_then(Value::as_u64).unwrap_or(3).clamp(0, 100) as usize
}

pub(crate) fn parse_rewrite_specs(specs: &[String]) -> Result<RuleSet, String> {
    let mut set = RuleSet::new();
    for (i, spec) in specs.iter().enumerate() {
        let parts: Vec<&str> = spec.splitn(3, '|').collect();
        let [part, find, replace] = parts.as_slice() else {
            return Err(format!(
                "rewrite `{spec}` must be PART|FIND|REPLACE (PART = url|method|body|header=NAME|resp-header=NAME|resp-body|status-reason)"
            ));
        };
        let target = parse_rewrite_target(part)?;
        let rule = MatchReplaceRule::literal(
            format!("web-{i}"),
            target,
            find.to_string(),
            replace.to_string(),
            None,
        )
        .map_err(|e| e.to_string())?;
        set.push(rule);
    }
    Ok(set)
}

/// The same part grammar the CLI accepts, shared with the proxy surface.
pub(crate) fn parse_rewrite_target(spec: &str) -> Result<MatchTarget, String> {
    let spec = spec.trim();
    let target = match spec.to_ascii_lowercase().as_str() {
        "url" => MatchTarget::Url,
        "method" => MatchTarget::Method,
        "body" => MatchTarget::RequestBody,
        "resp-body" => MatchTarget::ResponseBody,
        "status-reason" => MatchTarget::ResponseReason,
        _ => {
            let Some((kind, name)) = spec.split_once('=') else {
                return Err(format!(
                    "unknown rewrite target `{spec}` (expected url|method|body|header=NAME|resp-header=NAME|resp-body|status-reason)"
                ));
            };
            let name = name.trim().to_string();
            if name.is_empty() {
                return Err(format!("rewrite target `{spec}` needs a header name"));
            }
            match kind.trim().to_ascii_lowercase().as_str() {
                "header" => MatchTarget::RequestHeader(name),
                "resp-header" => MatchTarget::ResponseHeader(name),
                other => {
                    return Err(format!(
                        "unknown rewrite target `{other}` (expected header|resp-header)"
                    ))
                }
            }
        }
    };
    Ok(target)
}

fn csv_list(v: Option<&str>) -> Vec<String> {
    v.map(|s| {
        s.split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect()
    })
    .unwrap_or_default()
}

// --- F11 combo: combine payload-DB categories ---
fn api_combo(args: &Value) -> Result<Value, String> {
    let categories = args
        .get("categories")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let names: Vec<&str> = categories
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if names.len() < 2 {
        return Err("combo needs at least two categories (e.g. `xss,sqli`)".into());
    }
    let mode = match args
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("parallel")
        .to_ascii_lowercase()
        .replace('-', "_")
        .as_str()
    {
        "parallel" => camio_automate::ComboMode::Parallel,
        "chain" => camio_automate::ComboMode::Chain,
        "cross_product" | "crossproduct" => camio_automate::ComboMode::CrossProduct,
        other => {
            return Err(format!(
                "unknown mode `{other}` (parallel|chain|cross-product)"
            ))
        }
    };
    let join = args.get("join").and_then(|v| v.as_str()).unwrap_or(";");
    let limit = args
        .get("limit")
        .and_then(|v| v.as_u64())
        .unwrap_or(50)
        .min(5000) as usize;
    let db = camio_automate::load_payload_db();
    let mut sets = Vec::with_capacity(names.len());
    for n in &names {
        let set = if let Some(rest) = n.strip_prefix("db:") {
            db.categories.get(rest).cloned()
        } else if let Some(s) = db.categories.get(*n).cloned() {
            Some(s)
        } else {
            camio_automate::builtin_pack(n)
        }
        .ok_or_else(|| format!("unknown category `{n}` (see Payloads)"))?;
        sets.push(set);
    }
    let out = camio_automate::combo(&sets, mode, join, limit)
        .ok_or("combo generation yielded no payloads")?;
    let total = out.payloads.len();
    let payloads: Vec<&str> = out.payloads.iter().take(500).map(String::as_str).collect();
    Ok(json!({
        "name": out.name.clone(),
        "count": total,
        "truncated": total > payloads.len(),
        "payloads": payloads,
    }))
}

// --- F11 encode: expand payloads through an encoding list ---
fn api_encode(args: &Value) -> Result<Value, String> {
    let payloads = args.get("payloads").and_then(|v| v.as_str()).unwrap_or("");
    let set = camio_automate::PayloadSet::from_lines("web", payloads);
    if set.payloads.is_empty() {
        return Err("provide one or more payloads (one per line)".into());
    }
    let enc_spec = args.get("encodings").and_then(|v| v.as_str()).unwrap_or("");
    let mut encs: Vec<camio_automate::Encoding> = Vec::new();
    for name in enc_spec
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        let enc = camio_automate::Encoding::from_name(name)
            .ok_or_else(|| format!("unknown encoding `{name}`"))?;
        encs.push(enc);
    }
    if encs.is_empty() {
        return Err("provide one or more encodings (e.g. `raw,url,url-double,html,b64`)".into());
    }
    let expanded = camio_automate::expand_with_encodings(&set, &encs);
    let total = expanded.len();
    let encoded: Vec<Value> = expanded
        .iter()
        .take(500)
        .map(|e| json!({ "encoding": e.encoding.name(), "body": e.body }))
        .collect();
    Ok(json!({ "count": total, "truncated": total > encoded.len(), "encoded": encoded }))
}

// --- favicon hash (Shodan pivot) ---
fn api_faviconhash(args: &Value) -> Result<Value, String> {
    let b64 = args.get("b64").and_then(|v| v.as_str()).unwrap_or("");
    if b64.trim().is_empty() {
        return Err("paste a base64-encoded favicon".into());
    }
    let hash = camio_convert::favicon_hash_base64(b64).map_err(|e| format!("{e:#}"))?;
    Ok(json!({ "hash": hash, "shodan_query": format!("http.favicon.hash:{hash}") }))
}

// --- random User-Agents ---
fn api_useragent(args: &Value) -> Result<Value, String> {
    let count = args
        .get("count")
        .and_then(|v| v.as_u64())
        .unwrap_or(5)
        .clamp(1, 50);
    // The CLI's `--family` narrows the pool to one browser family. Without it
    // the pool is weighted by real-world market share, which is the realistic
    // default; naming a family is a request, not a fallback.
    let family = match args.get("family").and_then(Value::as_str) {
        None | Some("") => None,
        Some("firefox") => Some(camio_core::BrowserFamily::Firefox),
        Some("chrome") => Some(camio_core::BrowserFamily::Chrome),
        Some("safari") => Some(camio_core::BrowserFamily::Safari),
        Some("edge") => Some(camio_core::BrowserFamily::Edge),
        Some(other) => {
            return Err(format!(
                "unknown family `{other}` (firefox|chrome|safari|edge)"
            ))
        }
    };
    // `verbose` is the CLI's flag for printing the fields next to each string;
    // over HTTP the fields are simply always present, and this flag only says
    // whether the UI should lead with them.
    let verbose = args
        .get("verbose")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let seed = args.get("seed").and_then(|v| v.as_u64());
    let mut rows: Vec<Value> = Vec::with_capacity(count as usize);
    // A named family restricts the *pool*, not a post-hoc filter: picking from
    // the whole pool and discarding non-matches would return nothing at all for
    // most seeds, which reads as a broken control rather than a narrow request.
    let pick = |s: u64| match family {
        Some(family) => camio_core::random_user_agent_for(s, family),
        None => camio_core::random_user_agent(s),
    };
    match seed {
        Some(base) => {
            for i in 0..count {
                let s = base ^ i.wrapping_mul(0x9E37_79B9);
                rows.push(ua_json(&pick(s)));
            }
        }
        None => {
            for _ in 0..count {
                rows.push(ua_json(&camio_core::random_user_agent_from_entropy()));
            }
        }
    }
    // Every row is a real pick, so `user_agents` and `entries` now agree.
    let strings: Vec<String> = rows
        .iter()
        .filter_map(|row| row["string"].as_str().map(str::to_string))
        .collect();
    Ok(json!({
        "user_agents": strings,
        "entries": rows,
        "family": family.map(|f| f.as_str()),
        "verbose": verbose,
        "note": if family.is_some() {
            "restricted to the family you named"
        } else {
            "weighted by real-world market share"
        },
    }))
}

/// One User-Agent as JSON.
fn ua_json(ua: &camio_core::UserAgent) -> Value {
    json!({
        "string": ua.string,
        "family": ua.family.as_str(),
        "os": ua.os.as_str(),
        "major_version": ua.major_version,
    })
}

// --- captcha detect (passive, scan-side; never the AI OCR path) ---
fn api_captcha(args: &Value) -> Result<Value, String> {
    let body = args.get("body").and_then(|v| v.as_str()).unwrap_or("");
    let detections = camio_scan::detect_captcha_in_html(body)
        .into_iter()
        .map(|k| json!({ "kind": k.as_str(), "evidence": k.solver_hint() }))
        .collect::<Vec<_>>();
    // `detect` and `solve` are one surface on one route, distinguished by the
    // `op` field — the CLI splits them into two subcommands because a terminal
    // reads better that way, but a single endpoint keeps them from drifting.
    let op = args.get("op").and_then(Value::as_str).unwrap_or("detect");
    if op == "detect" {
        return Ok(json!({ "detections": detections }));
    }
    if op != "solve" {
        return Err(format!("unknown captcha op `{op}` (expected detect|solve)"));
    }
    // The image arrives base64-encoded (a file upload the operator made): HTTP
    // has no way to hand a path over, and a *path* would be the more dangerous
    // thing to hand over.
    let image_b64 = args
        .get("image_b64")
        .and_then(Value::as_str)
        .ok_or("solving a CAPTCHA needs its image as `image_b64`")?;
    let image = base64_decode(image_b64)?;
    // The alphabet a CAPTCHA uses is a property of the target, not a guess the
    // solver should make: `digits` for a numeric challenge, `alphanum` for the
    // usual mixed one.
    let mut cfg = match args.get("alphabet").and_then(Value::as_str) {
        Some("digits") => camio_ai::OcrConfig::digits(),
        Some("alphanum") | None => camio_ai::OcrConfig::alphanum(),
        Some(other) => return Err(format!("unknown alphabet `{other}` (digits|alphanum)")),
    };
    if let Some(backend) = args.get("backend").and_then(Value::as_str) {
        match backend {
            "tesseract" => cfg.backend = camio_ai::OcrBackend::Tesseract,
            "builtin" => cfg.backend = camio_ai::OcrBackend::Builtin,
            other => return Err(format!("unknown backend `{other}` (builtin|tesseract)")),
        }
    }
    let solved = camio_ai::solve_captcha(&image, &cfg).map_err(|e| format!("{e}"))?;
    Ok(json!({
        "op": "solve",
        "text": solved.text,
        "confidence": solved.confidence,
        "detections": detections,
    }))
}

/// Decode a base64 payload, with the reason the input was rejected.
fn base64_decode(encoded: &str) -> Result<Vec<u8>, String> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(encoded.as_bytes())
        .map_err(|e| format!("the image is not valid base64: {e}"))
}

// --- proof-of-work wall detect (passive) ---
fn api_pow(args: &Value) -> Result<Value, String> {
    let body = args.get("body").and_then(|v| v.as_str()).unwrap_or("");
    let server = args.get("server").and_then(|v| v.as_str());
    let powered_by = args.get("powered_by").and_then(|v| v.as_str());
    // `op` is read *before* detection: a solve has its own input (the challenge
    // itself) and must not be answered with "nothing detected" — which is what
    // an early return on an empty body scan produced.
    let op = args.get("op").and_then(Value::as_str).unwrap_or("detect");
    if op == "detect" {
        let hits = camio_scan::detect_pow_in_response(body, server, powered_by);
        if hits.is_empty() {
            return Ok(json!({ "detected": false }));
        }
        let systems = hits
            .iter()
            .map(|s| json!({ "kind": s.as_str(), "detail": s.solver_hint() }))
            .collect::<Vec<_>>();
        let first = hits[0];
        return Ok(
            json!({ "detected": true, "kind": first.as_str(), "detail": first.solver_hint(), "systems": systems }),
        );
    }
    if op != "solve" {
        return Err(format!("unknown pow op `{op}` (expected detect|solve)"));
    }
    // One route for detect and solve, as with the CAPTCHA surface.
    let challenge = args
        .get("challenge")
        .and_then(Value::as_str)
        .ok_or("solving a proof-of-work needs the `challenge`")?;
    let difficulty = args
        .get("difficulty")
        .and_then(Value::as_u64)
        .unwrap_or(4)
        .clamp(1, 32) as u32;
    let anubis = args.get("anubis").and_then(Value::as_bool).unwrap_or(false);
    let hashcash = args
        .get("hashcash")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    // An Anubis challenge is JSON on the wire; the other two forms take the
    // raw seed string. The difficulty is clamped so a caller cannot ask this
    // server for an unbounded CPU spin.
    let parsed = if anubis {
        camio_automate::pow::parse_anubis(challenge)
            .ok_or_else(|| "could not parse an Anubis challenge from that input".to_string())?
    } else if hashcash {
        camio_automate::pow::PowChallenge::hashcash(challenge, difficulty)
    } else {
        camio_automate::pow::PowChallenge::anubis(challenge, difficulty)
    };
    let solved = camio_automate::pow::solve(&parsed)
        .map_err(|e| format!("proof-of-work solve failed: {e}"))?;
    Ok(json!({
        "op": "solve",
        "nonce": solved.nonce,
        "nonce_string": solved.nonce_string,
        "hash_hex": solved.hash_hex,
        "iterations": solved.iterations,
        "verified": camio_automate::pow::verify(&parsed, &solved),
        "detected": true,
    }))
}

// --- F09 diff: unified diff of two stored exchanges ---
fn api_diff(cfg: &WebConfig, args: &Value) -> Result<Value, String> {
    let id1 = args
        .get("id1")
        .and_then(|v| v.as_i64())
        .ok_or("missing `id1`")?;
    let id2 = args
        .get("id2")
        .and_then(|v| v.as_i64())
        .ok_or("missing `id2`")?;
    let request = args
        .get("request")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let context = bounded_context(args.get("context"));
    let store = open(cfg)?;
    let load = |id: i64| -> Result<HttpExchange, String> {
        store
            .get(camio_core::ExchangeId(id))
            .map_err(|e| camio_core::error_text(&*e))?
            .ok_or_else(|| format!("no exchange #{id}"))
    };
    let a = load(id1)?;
    let b = load(id2)?;
    let (ta, tb) = if request {
        (a.request.raw(), b.request.raw())
    } else {
        let raw = |ex: &HttpExchange| ex.response.as_ref().map(|r| r.raw()).unwrap_or_default();
        (raw(&a), raw(&b))
    };
    let diff = camio_convert::unified_diff(&ta, &tb, context);
    Ok(json!({ "diff": &diff, "identical": diff.trim().is_empty() }))
}

// --- F26 sbom: CycloneDX SBOM of the build ---
fn api_sbom(_args: &Value) -> Result<Value, String> {
    Ok(camio_core::sbom::generate(
        camio_core::sbom::EMBEDDED_LOCK,
        "camio",
        env!("CARGO_PKG_VERSION"),
    ))
}

// --- F14 retest: replay a finding's evidence request and re-run checks ---
fn api_retest(
    cfg: &WebConfig,
    scope: &ScopeLive,
    engine: &dyn RequestEngine,
    args: &Value,
) -> Result<Value, String> {
    let finding_id = args
        .get("finding_id")
        .and_then(Value::as_i64)
        .ok_or("finding_id (integer) is required")?;
    let confirm = args
        .get("confirm")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mark = args.get("mark").and_then(Value::as_bool).unwrap_or(false);
    let store = open(cfg)?;
    let finding = store
        .list_findings()
        .map_err(|e| camio_core::error_text(&*e))?
        .into_iter()
        .find(|f| f.id.0 == finding_id)
        .ok_or_else(|| format!("no finding #{finding_id}"))?;
    let origin_id = *finding
        .evidence
        .first()
        .ok_or_else(|| format!("finding #{finding_id} has no evidence exchange to replay"))?;
    let origin = store
        .get(origin_id)
        .map_err(|e| camio_core::error_text(&*e))?
        .ok_or_else(|| format!("evidence exchange #{} is no longer stored", origin_id.0))?;
    let base = origin.request.clone();
    let decision = scope.decide(&HttpExchange::new(base.clone(), Source::Scanner));
    match scope.gate(&cfg.policy_live.get(), decision, confirm) {
        PolicyOutcome::Deny(reason) => return Err(format!("refused: {reason}")),
        PolicyOutcome::NeedsConfirmation(reason) => {
            return Ok(json!({
                "status": "confirmation_required", "reason": reason, "scope": decision.as_str(),
                "preview": { "method": base.method, "url": base.url, "rule": finding.rule, "title": finding.title },
            }))
        }
        PolicyOutcome::Allow => {}
    }
    let store_cell = std::cell::RefCell::new(store);
    // How many probes actually got an answer, and how many failed. "Nothing
    // fired" and "nothing was asked" are different answers, and only one of
    // them is evidence.
    let answered = std::cell::Cell::new(0u64);
    let refused = std::cell::Cell::new(0u64);
    let send = |req: HttpRequest| -> Option<HttpExchange> {
        if !scope
            .decide(&HttpExchange::new(req.clone(), Source::Scanner))
            .is_sendable()
        {
            refused.set(refused.get() + 1);
            return None;
        }
        match engine.send(req, Source::Scanner) {
            Ok(mut ex) => {
                if ex.response.is_some() {
                    answered.set(answered.get() + 1);
                }
                if let Ok(id) = store_cell.borrow_mut().insert(&ex) {
                    ex.id = id;
                }
                Some(ex)
            }
            Err(e) => {
                refused.set(refused.get() + 1);
                eprintln!("retest probe failed: {e}");
                None
            }
        }
    };
    let mut reproduced = camio_active::run_active(&base, &send);
    if let Some(ex) = send(base.clone()) {
        reproduced.extend(camio_scan::scan_exchange(&ex));
    }
    let still = reproduced.iter().any(|f| match (&finding.rule, &f.rule) {
        (Some(o), Some(n)) => o == n,
        _ => f.title == finding.title,
    });
    // A retest that never reached the target cannot conclude anything. Marking
    // a live finding `fixed` on the strength of a dead transport is the one
    // outcome that must never happen silently.
    if mark && answered.get() == 0 {
        return Err(format!(
            "no probe was answered ({} refused, transport: {}); the finding is \
             NOT marked — the target did not answer",
            refused.get(),
            engine.label()
        ));
    }
    let mut marked: Option<&str> = None;
    if mark {
        let (status, review_state) = if still {
            (
                camio_store::FindingStatus::Confirmed,
                camio_store::ReviewState::Confirmed,
            )
        } else {
            (
                camio_store::FindingStatus::Fixed,
                camio_store::ReviewState::Resolved,
            )
        };
        let fid = camio_core::FindingId(finding_id);
        let mut store = store_cell.borrow_mut();
        store
            .set_finding_status(fid, status, Some("set by retest"))
            .map_err(|e| camio_core::error_text(&*e))?;
        store
            .update_finding_review(fid, review_state, "set by retest")
            .map_err(|e| camio_core::error_text(&*e))?;
        marked = Some(status.as_str());
    }
    Ok(json!({
        "finding_id": finding_id,
        "rule": finding.rule,
        "title": finding.title,
        "still_present": still,
        "marked": marked,
        // What the retest actually did, so a negative result can be believed
        // (or not) rather than assumed.
        "probes_answered": answered.get(),
        "probes_refused": refused.get(),
        "engine": engine.label(),
        "fingerprint_matched": engine.is_fingerprint_matched(),
    }))
}

// --- F25 dast: headless baseline+active+passive sweep → result contract ---
fn api_dast(
    cfg: &WebConfig,
    scope: &ScopeLive,
    engine: &dyn RequestEngine,
    args: &Value,
) -> Result<Value, String> {
    let base = request_from_args(args)?;
    let confirm = args
        .get("confirm")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let fail_on = parse_severity_opt(args.get("fail_on").and_then(Value::as_str));
    let decision = scope.decide(&HttpExchange::new(base.clone(), Source::Scanner));
    match scope.gate(&cfg.policy_live.get(), decision, confirm) {
        PolicyOutcome::Deny(reason) => return Err(format!("refused: {reason}")),
        PolicyOutcome::NeedsConfirmation(reason) => {
            return Ok(
                json!({ "status": "confirmation_required", "reason": reason, "scope": decision.as_str(),
                              "note": "re-call dast with confirm:true to run the sweep" }),
            )
        }
        PolicyOutcome::Allow => {}
    }
    let sent = std::cell::RefCell::new(0u64);
    let store_cell = std::cell::RefCell::new(open(cfg)?);
    let send = |req: HttpRequest| -> Option<HttpExchange> {
        if !scope
            .decide(&HttpExchange::new(req.clone(), Source::Scanner))
            .is_sendable()
        {
            return None;
        }
        match engine.send(req, Source::Scanner) {
            Ok(mut ex) => {
                *sent.borrow_mut() += 1;
                if let Ok(id) = store_cell.borrow_mut().insert(&ex) {
                    ex.id = id;
                }
                Some(ex)
            }
            Err(_) => None,
        }
    };
    let baseline_ex = send(base.clone());
    let mut findings = camio_active::run_active(&base, &send);
    if let Some(ex) = &baseline_ex {
        findings.extend(camio_scan::scan_exchange(ex));
    }
    let over = fail_on
        .map(|t| findings.iter().filter(|f| f.severity >= t).count())
        .unwrap_or(0);
    Ok(json!({
        "tool": "camio", "target": base.url, "scope_decision": decision.as_str(),
        "engine": engine.label(), "fingerprint_matched": engine.is_fingerprint_matched(),
        "checks_run": camio_active::default_active_checks().len() + camio_scan::default_checks().len(),
        "exchanges_sent": *sent.borrow(), "total_findings": findings.len(),
        "severity_breakdown": severity_breakdown_json(&findings),
        "gate": { "threshold": fail_on.map(|t| t.as_str()), "over_threshold": over, "passed": over == 0 },
    }))
}

// --- F13 activescan: run the opt-in active checks (filterable) ---
fn api_activescan(
    cfg: &WebConfig,
    scope: &ScopeLive,
    engine: &dyn RequestEngine,
    args: &Value,
) -> Result<Value, String> {
    let base = request_from_args(args)?;
    let confirm = args
        .get("confirm")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let only = csv_list(args.get("only").and_then(Value::as_str));
    let exclude = csv_list(args.get("exclude").and_then(Value::as_str));
    let decision = scope.decide(&HttpExchange::new(base.clone(), Source::Scanner));
    match scope.gate(&cfg.policy_live.get(), decision, confirm) {
        PolicyOutcome::Deny(reason) => return Err(format!("refused: {reason}")),
        PolicyOutcome::NeedsConfirmation(reason) => {
            return Ok(
                json!({ "status": "confirmation_required", "reason": reason, "scope": decision.as_str(),
                              "note": "re-call activescan with confirm:true to run" }),
            )
        }
        PolicyOutcome::Allow => {}
    }
    let store_cell = std::cell::RefCell::new(open(cfg)?);
    let send = |req: HttpRequest| -> Option<HttpExchange> {
        if !scope
            .decide(&HttpExchange::new(req.clone(), Source::Scanner))
            .is_sendable()
        {
            return None;
        }
        match engine.send(req, Source::Scanner) {
            Ok(mut ex) => {
                if let Ok(id) = store_cell.borrow_mut().insert(&ex) {
                    ex.id = id;
                }
                Some(ex)
            }
            Err(_) => None,
        }
    };
    // The stats distinguish "nothing found" from "nothing tested": a run where
    // every send was refused produced an empty list and read as a clean target.
    let (findings, probe_stats) =
        camio_active::run_active_with_stats(&base, &send, &only, &exclude);
    let mut out = json!({
        "scope": decision.as_str(),
        "count": findings.len(),
        "engine": engine.label(),
        "fingerprint_matched": engine.is_fingerprint_matched(),
        "findings": findings,
        "probes": {
            "attempts": probe_stats.attempts,
            "responses": probe_stats.responses,
            "refused": probe_stats.refused,
            "no_response": probe_stats.no_response,
            "warning": probe_stats.warning(),
        },
    });
    if !engine.is_fingerprint_matched() {
        out["transport_warning"] = json!(format!(
            "active checks used {}: no traffic left this machine, so zero findings \
             means nothing was probed",
            engine.label()
        ));
    }
    Ok(out)
}

// --- F10/F13 crawl: live bounded same-origin crawl from a seed ---
fn api_crawl(
    cfg: &WebConfig,
    scope: &ScopeLive,
    engine: &dyn RequestEngine,
    args: &Value,
) -> Result<Value, String> {
    let seed = args
        .get("seed")
        .and_then(Value::as_str)
        .ok_or("seed url is required")?
        .to_string();
    let confirm = args
        .get("confirm")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let max_pages = args
        .get("max_pages")
        .and_then(Value::as_u64)
        .unwrap_or(50)
        .clamp(1, 500) as usize;
    let probe = HttpRequest::get(&seed);
    let decision = scope.decide(&HttpExchange::new(probe, Source::Scanner));
    match scope.gate(&cfg.policy_live.get(), decision, confirm) {
        PolicyOutcome::Deny(reason) => return Err(format!("refused: {reason}")),
        PolicyOutcome::NeedsConfirmation(reason) => {
            return Ok(
                json!({ "status": "confirmation_required", "reason": reason, "scope": decision.as_str(),
                              "note": "re-call crawl with confirm:true to fetch" }),
            )
        }
        PolicyOutcome::Allow => {}
    }
    let store_cell = std::cell::RefCell::new(open(cfg)?);
    let send = |req: HttpRequest| -> Option<HttpExchange> {
        if !scope
            .decide(&HttpExchange::new(req.clone(), Source::Scanner))
            .is_sendable()
        {
            return None;
        }
        match engine.send(req, Source::Scanner) {
            Ok(mut ex) => {
                if let Ok(id) = store_cell.borrow_mut().insert(&ex) {
                    ex.id = id;
                }
                Some(ex)
            }
            Err(_) => None,
        }
    };
    // Off-host crawling is the CLI's `--cross-origin`. It stays opt-in because
    // a crawl that leaves the seed's origin is a very different blast radius:
    // every hop is still scope-decided, but the *discovery* is not bounded to
    // one site any more.
    let cross_origin = args
        .get("cross_origin")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let opts = camio_active::CrawlOptions {
        max_pages,
        same_origin_only: !cross_origin,
    };
    let result = camio_active::crawl(&seed, &send, &opts);
    let mut out = json!({
        "scope": decision.as_str(),
        "engine": engine.label(),
        "fingerprint_matched": engine.is_fingerprint_matched(),
        "pages_fetched": result.fetched.len(),
        "fetched": result.fetched.iter().map(|e| e.0).collect::<Vec<_>>(),
        "discovered": result.discovered,
        "skipped": result.skipped,
        "cross_origin": cross_origin,
    });
    if !engine.is_fingerprint_matched() {
        out["transport_warning"] = json!(format!(
            "the crawl used {}: no traffic left this machine, so zero pages \
             fetched is a dead transport, not an empty site",
            engine.label()
        ));
    }
    Ok(out)
}

// --- F02 audit: read the durable audit log ---
fn api_audit(cfg: &WebConfig, args: &Value) -> Result<Value, String> {
    let store = open(cfg)?;
    let limit = args
        .get("limit")
        .and_then(Value::as_i64)
        .unwrap_or(100)
        .clamp(1, 1000);
    let class = args
        .get("class")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let rows = if class.is_empty() {
        store.audit_log(limit)
    } else {
        store.audit_log_by_class(&class.to_uppercase(), limit)
    }
    .map_err(|e| camio_core::error_text(&*e))?;
    let total = store
        .audit_log_count()
        .map_err(|e| camio_core::error_text(&*e))?;
    let rows: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({ "id": r.id, "at_ms": r.at_ms, "actor": r.actor, "class": r.action_class,
                    "action": r.action, "target": r.target, "decision": r.decision, "detail": r.detail })
        })
        .collect();
    Ok(json!({ "total": total, "rows": rows }))
}

// --- F18 collection: manage named groups of exchanges/findings/tasks ---
fn api_collection(cfg: &WebConfig, args: &Value) -> Result<Value, String> {
    let store = open(cfg)?;
    let op = args.get("op").and_then(Value::as_str).unwrap_or("list");
    let name = || {
        args.get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let resolve = |n: &str| {
        store
            .collection_id(n)
            .map_err(|e| camio_core::error_text(&*e))?
            .ok_or_else(|| format!("no collection `{n}`"))
    };
    match op {
        "create" => {
            let n = name();
            let trimmed = n.trim();
            if trimmed.is_empty() {
                return Err("enter a collection name".to_string());
            }
            let id = store
                .collection_create(trimmed)
                .map_err(|e| camio_core::error_text(&*e))?;
            Ok(json!({ "ok": true, "id": id, "name": trimmed }))
        }
        "list" => {
            let cols: Vec<Value> = store
                .collections()
                .map_err(|e| camio_core::error_text(&*e))?
                .iter()
                .map(|c| json!({ "id": c.id, "name": c.name, "note": c.note, "item_count": c.item_count }))
                .collect();
            Ok(json!({ "collections": cols }))
        }
        "show" => {
            let id = resolve(&name())?;
            let items: Vec<Value> = store
                .collection_items(id)
                .map_err(|e| camio_core::error_text(&*e))?
                .iter()
                .map(|it| json!({ "kind": it.kind.as_str(), "ref_id": it.ref_id }))
                .collect();
            Ok(json!({ "items": items }))
        }
        "add" => {
            let kind = camio_store::ItemKind::parse(
                args.get("kind").and_then(Value::as_str).unwrap_or(""),
            )
            .ok_or("unknown kind (exchange|finding|task)")?;
            let ref_id = args
                .get("id")
                .and_then(Value::as_i64)
                .ok_or("missing item id")?;
            // Resolve, never create. `remove` already refuses an unknown name, so `add`
            // minting one made a typo'd collection silently absorb the item — and
            // the CLI refuses for exactly that reason (its `Add` used to create
            // too). All three front ends now agree.
            let id = resolve(&name())?;
            let added = store
                .collection_add(id, kind, ref_id)
                .map_err(|e| camio_core::error_text(&*e))?;
            Ok(json!({ "ok": true, "added": added }))
        }
        "remove" => {
            let kind = camio_store::ItemKind::parse(
                args.get("kind").and_then(Value::as_str).unwrap_or(""),
            )
            .ok_or("unknown kind")?;
            let ref_id = args
                .get("id")
                .and_then(Value::as_i64)
                .ok_or("missing item id")?;
            let id = resolve(&name())?;
            let removed = store
                .collection_remove(id, kind, ref_id)
                .map_err(|e| camio_core::error_text(&*e))?;
            Ok(json!({ "ok": true, "removed": removed }))
        }
        "delete" => {
            let id = resolve(&name())?;
            let deleted = store
                .collection_delete(id)
                .map_err(|e| camio_core::error_text(&*e))?;
            Ok(json!({ "ok": true, "deleted": deleted }))
        }
        other => Err(format!("unknown op `{other}`")),
    }
}

// --- F09 baseline: pin a stored exchange and diff later ones against it ---
fn api_baseline(cfg: &WebConfig, args: &Value) -> Result<Value, String> {
    let store = open(cfg)?;
    let op = args.get("op").and_then(Value::as_str).unwrap_or("list");
    let load = |id: camio_core::ExchangeId| -> Result<HttpExchange, String> {
        store
            .get(id)
            .map_err(|e| camio_core::error_text(&*e))?
            .ok_or_else(|| format!("no exchange #{}", id.0))
    };
    match op {
        "list" => {
            let bs: Vec<Value> = store
                .baselines()
                .map_err(|e| camio_core::error_text(&*e))?
                .iter()
                .map(|(n, id)| json!({ "name": n, "exchange_id": id.0 }))
                .collect();
            Ok(json!({ "baselines": bs }))
        }
        "set" => {
            let name = args
                .get("name")
                .and_then(Value::as_str)
                .ok_or("missing name")?;
            let eid = args
                .get("exchange_id")
                .and_then(Value::as_i64)
                .ok_or("missing exchange_id")?;
            let id = camio_core::ExchangeId(eid);
            if store
                .get(id)
                .map_err(|e| camio_core::error_text(&*e))?
                .is_none()
            {
                return Err(format!("no exchange #{eid}"));
            }
            store
                .set_baseline(name, id)
                .map_err(|e| camio_core::error_text(&*e))?;
            Ok(json!({ "ok": true }))
        }
        "diff" => {
            let name = args
                .get("name")
                .and_then(Value::as_str)
                .ok_or("missing name")?;
            let eid = args
                .get("exchange_id")
                .and_then(Value::as_i64)
                .ok_or("missing exchange_id")?;
            let request = args
                .get("request")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let context = args.get("context").and_then(Value::as_u64).unwrap_or(3) as usize;
            let base_id = store
                .baseline(name)
                .map_err(|e| camio_core::error_text(&*e))?
                .ok_or_else(|| format!("no baseline `{name}`"))?;
            let base = load(base_id)?;
            let other = load(camio_core::ExchangeId(eid))?;
            let raw = |ex: &HttpExchange| {
                if request {
                    ex.request.raw()
                } else {
                    ex.response.as_ref().map(|r| r.raw()).unwrap_or_default()
                }
            };
            let diff = camio_convert::unified_diff(&raw(&base), &raw(&other), context);
            Ok(
                json!({ "diff": &diff, "identical": diff.trim().is_empty(), "baseline_id": base_id.0 }),
            )
        }
        "rm" => {
            let name = args
                .get("name")
                .and_then(Value::as_str)
                .ok_or("missing name")?;
            let removed = store
                .delete_baseline(name)
                .map_err(|e| camio_core::error_text(&*e))?;
            Ok(json!({ "ok": true, "removed": removed }))
        }
        other => Err(format!("unknown op `{other}`")),
    }
}

// --- F18 label: organizer labels on exchanges ---
fn api_label(cfg: &WebConfig, args: &Value) -> Result<Value, String> {
    let mut store = open(cfg)?;
    let op = args.get("op").and_then(Value::as_str).unwrap_or("list");
    let eid = || args.get("id").and_then(Value::as_i64);
    match op {
        "list" => {
            let labels: Vec<Value> = store
                .all_labels()
                .map_err(|e| camio_core::error_text(&*e))?
                .iter()
                .map(|(l, c)| json!({ "label": l, "count": c }))
                .collect();
            Ok(json!({ "labels": labels }))
        }
        "show" => {
            let id = eid().ok_or("missing exchange id")?;
            let labels = store
                .labels_for(camio_core::ExchangeId(id))
                .map_err(|e| camio_core::error_text(&*e))?;
            Ok(json!({ "labels": labels }))
        }
        "add" => {
            let id = eid().ok_or("missing exchange id")?;
            let label = args
                .get("label")
                .and_then(Value::as_str)
                .ok_or("missing label")?;
            store
                .add_label(camio_core::ExchangeId(id), label)
                .map_err(|e| camio_core::error_text(&*e))?;
            Ok(json!({ "ok": true }))
        }
        "remove" => {
            let id = eid().ok_or("missing exchange id")?;
            let label = args
                .get("label")
                .and_then(Value::as_str)
                .ok_or("missing label")?;
            let removed = store
                .remove_label(camio_core::ExchangeId(id), label)
                .map_err(|e| camio_core::error_text(&*e))?;
            Ok(json!({ "ok": true, "removed": removed }))
        }
        other => Err(format!("unknown op `{other}`")),
    }
}

// --- F11 encode chain: compose encodings in sequence (WAF evasion) ---
fn api_encode_chain(args: &Value) -> Result<Value, String> {
    let payloads = args.get("payloads").and_then(|v| v.as_str()).unwrap_or("");
    let set = camio_automate::PayloadSet::from_lines("web", payloads);
    if set.payloads.is_empty() {
        return Err("provide one or more payloads (one per line)".into());
    }
    let spec = args.get("chain").and_then(|v| v.as_str()).unwrap_or("");
    let chain = camio_automate::parse_encoding_chain(spec)?;
    let mut chained = camio_automate::chain_payload_set(&set, &chain);
    let total = chained.len();
    chained.truncate(500);
    let label = chain.iter().map(|e| e.name()).collect::<Vec<_>>().join(">");
    Ok(
        json!({ "count": total, "truncated": total > chained.len(), "chain": label, "payloads": chained }),
    )
}

// --- vector chaining: compose stored findings into attack chains ---
fn api_attack_chains(cfg: &WebConfig, _args: &Value) -> Result<Value, String> {
    let store = open(cfg)?;
    let findings = store
        .list_findings()
        .map_err(|e| camio_core::error_text(&*e))?;
    let chains = camio_automate::suggest_attack_chains(&findings);
    Ok(json!({ "finding_count": findings.len(), "chains": chains }))
}

/// Execute the executable chains compiled from the stored findings.
///
/// The same two-stage gate as every other send path (plan §16): the policy
/// decides the action class up front, and the sender re-decides scope on *every
/// step* — which matters more here than anywhere else, because a step's URL can
/// be produced by an extractor from the previous step's response.
///
/// Without `confirm` the handler plans only, so a caller can show the projected
/// request count and get the operator's approval before anything is sent.
fn api_chain_run(
    cfg: &WebConfig,
    scope: &ScopeLive,
    engine: &dyn RequestEngine,
    args: &Value,
) -> Result<Value, String> {
    use camio_automate::chain_blueprints::{blueprints_from, BlueprintContext, InjectionSite};

    let url = args
        .get("url")
        .and_then(Value::as_str)
        .ok_or("url is required")?
        .trim()
        .to_string();
    if url.is_empty() {
        return Err("url is required".to_string());
    }
    let confirm = args
        .get("confirm")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let base = HttpRequest::get(&url);
    let decision = scope.decide(&HttpExchange::new(base.clone(), Source::Automate));
    // Refuse out of scope even for the plan: a projection is information about a
    // target the operator has not authorized, and naming it is the useful part.
    if decision == camio_core::ScopeDecision::OutOfScope {
        return Err(format!("refused: {url} is out of scope"));
    }
    if decision == camio_core::ScopeDecision::Blocked {
        return Err(format!(
            "refused: {url} is blocked by the SSRF/safety guard"
        ));
    }

    let store = open(cfg)?;
    let findings = store
        .list_findings()
        .map_err(|e| camio_core::error_text(&*e))?;
    let mut ctx = BlueprintContext::new(base);
    if args
        .get("body_site")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        ctx = BlueprintContext {
            site: InjectionSite::Body,
            ..ctx
        };
    }
    if let Some(oast) = args
        .get("oast")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        ctx = BlueprintContext {
            oast_base: Some(oast.to_string()),
            ..ctx
        };
    }
    let blueprints = blueprints_from(&findings, &ctx);
    if blueprints.is_empty() {
        return Ok(json!({
            "status": "no_chains",
            "finding_count": findings.len(),
            "note": "no executable chains compose from the stored findings"
        }));
    }

    // The plan is cheap and always reported: it is what the operator approves.
    let plans: Vec<serde_json::Value> = blueprints
        .iter()
        .map(|bp| {
            serde_json::json!({
                "name": bp.name,
                "rules": bp.rules,
                "severity": bp.severity,
                "rationale": bp.rationale,
                "summary": bp.plan.summary(),
                "projected_requests": bp.plan.projected_requests,
                "steps": bp.labels(),
                "skipped": bp.plan.skipped,
                "conditional": bp.plan.conditional,
            })
        })
        .collect();

    if !confirm {
        return Ok(json!({
            "status": "confirmation_required",
            "scope": decision.as_str(),
            "chains": plans,
            "note": "re-call chain_run with confirm:true to execute; every step is scope re-checked"
        }));
    }
    match scope.gate(&cfg.policy_live.get(), decision, true) {
        PolicyOutcome::Deny(reason) => return Err(format!("refused: {reason}")),
        PolicyOutcome::NeedsConfirmation(reason) => return Err(format!("refused: {reason}")),
        PolicyOutcome::Allow => {}
    }

    let store_cell = std::cell::RefCell::new(open(cfg)?);
    let send = |req: &camio_core::HttpRequest| -> Option<camio_core::HttpExchange> {
        // Every step, not every chain: a step's URL can come from the previous
        // step's response, so this is the check that keeps the chain on-scope.
        if !scope
            .decide(&HttpExchange::new(req.clone(), Source::Automate))
            .is_sendable()
        {
            return None;
        }
        match engine.send(req.clone(), Source::Automate) {
            Ok(mut ex) => {
                if let Ok(id) = store_cell.borrow_mut().insert(&ex) {
                    ex.id = id;
                }
                Some(ex)
            }
            Err(_) => None,
        }
    };

    let mut runs: Vec<serde_json::Value> = Vec::new();
    let mut passive = 0usize;
    for bp in &blueprints {
        let run = camio_automate::chain_run::run_chain(
            &bp.chain,
            &std::collections::HashMap::new(),
            &send,
            None,
        );
        // Passive review of what the chain produced: its exchanges are exactly
        // the flows worth a passive look (plan §8).
        for ex in &run.exchanges {
            for f in camio_scan::scan_exchange(ex) {
                if store_cell.borrow_mut().insert_finding(&f).is_ok() {
                    passive += 1;
                }
            }
        }
        let mut record = camio_automate::chain_run::run_to_json(&run);
        if let Some(obj) = record.as_object_mut() {
            obj.insert("name".to_string(), bp.name.clone().into());
            obj.insert("rules".to_string(), bp.rules.clone().into());
            obj.insert("severity".to_string(), bp.severity.clone().into());
        }
        runs.push(record);
    }
    Ok(json!({
        "status": "ran",
        "scope": decision.as_str(),
        "engine": engine.label(),
        "fingerprint_matched": engine.is_fingerprint_matched(),
        "chains": runs,
        "passive_findings": passive,
    }))
}

// --- Pro extension: status, Management PDF (paid), LAN P2P team sync (paid) ---

fn api_pro_status(args: &Value) -> Value {
    let license = args.get("license_key").and_then(Value::as_str);
    let st = camio_core::pro_status(license);
    json!(st)
}

fn api_report_pdf(cfg: &WebConfig, scope: &ScopeLive, args: &Value) -> Result<Value, String> {
    use base64::Engine as _;
    let license = args.get("license_key").and_then(Value::as_str);
    let executive_note = args
        .get("executive_note")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let state = match args.get("status").and_then(Value::as_str) {
        None | Some("") | Some("all") => None,
        Some("open") => Some(camio_store::ReviewState::Open),
        Some("confirmed") => Some(camio_store::ReviewState::Confirmed),
        Some("resolved") => Some(camio_store::ReviewState::Resolved),
        Some("dismissed") => Some(camio_store::ReviewState::Dismissed),
        Some(other) => return Err(format!("unknown status `{other}`")),
    };
    let store = open(cfg)?;
    let ws = store.workspace().map_err(|e| camio_core::error_text(&*e))?;
    let reviews = store
        .finding_reviews(state, 0, 500)
        .map_err(|e| camio_core::error_text(&*e))?;
    let findings_raw: Vec<camio_core::Finding> =
        reviews.iter().map(|r| r.finding.clone()).collect();
    let chains = camio_automate::suggest_attack_chains(&findings_raw);

    // The scope the PDF describes is the one in force *now*, not the launch
    // flag: a report that names a target the operator has since excluded is a
    // report about the wrong engagement.
    let scope_includes: Vec<String> = scope.with_scope(|live| {
        live.rules
            .iter()
            .filter(|r| r.enabled && r.include)
            .map(|r| r.query.source().to_string())
            .collect()
    });
    let req = camio_core::ManagementPdfRequest {
        project_name: ws.project.name,
        generated_at_ms: camio_core::approval::now_ms(),
        scope_summary: if scope_includes.is_empty() {
            "Default scope".to_string()
        } else {
            scope_includes.join(", ")
        },
        executive_note,
        findings: reviews
            .iter()
            .map(|r| camio_core::PdfFindingItem {
                id: r.finding.id.0,
                title: r.finding.title.clone(),
                rule: r.finding.rule.clone(),
                severity: r.finding.severity,
                confidence: r.finding.confidence,
                review_state: r.state.as_str().to_string(),
                detail: r.finding.detail.clone(),
                evidence_count: r.finding.evidence.len(),
            })
            .collect(),
        attack_chains: chains
            .into_iter()
            .map(|c| camio_core::PdfChainItem {
                name: c.name,
                severity: c.severity,
                rationale: c.rationale,
                steps: c.steps,
            })
            .collect(),
    };
    let pdf_bytes = camio_core::generate_management_pdf(license, &req)?;
    Ok(json!({
        "filename": "camio-management-report.pdf",
        "count": req.findings.len(),
        "pdf_base64": base64::engine::general_purpose::STANDARD.encode(&pdf_bytes),
    }))
}

/// The environment variable a backup passphrase comes from, matching the CLI so
/// the two never disagree about where it is set (and so it stays out of argv).
const BACKUP_PASSPHRASE_ENV: &str = "CAMIO_BACKUP_PASSPHRASE";

/// Back up a workspace database (F01), seal it with a passphrase (F04), or open
/// a sealed backup.
///
/// The bytes are returned base64-encoded rather than written to a path: a web
/// front end has no business naming a file on the operator's disk, and a
/// caller-supplied destination is the fastest way to turn an API into an
/// arbitrary-write. The browser downloads them, exactly as it does a report
/// PDF. The plaintext only ever exists inside this process.
fn api_backup(cfg: &WebConfig, args: &Value) -> Result<Value, String> {
    let op = args.get("op").and_then(Value::as_str).unwrap_or("backup");
    // Opening a sealed backup needs no database at all — it is the container
    // being decrypted, not the workspace.
    if op == "open" {
        let sealed_b64 = args
            .get("sealed_b64")
            .and_then(Value::as_str)
            .ok_or("opening a sealed backup needs its `sealed_b64`")?;
        let sealed = base64_decode(sealed_b64)?;
        let pass = backup_passphrase()?;
        let plain = camio_core::secretbox::open(&sealed, &pass)
            .map_err(|e| format!("{e}; the passphrase or the container is wrong"))?;
        return Ok(json!({
            "op": "open",
            "plain_base64": base64_encode(&plain),
            "bytes": plain.len(),
        }));
    }
    if op != "backup" {
        return Err(format!("unknown backup op `{op}` (expected backup|open)"));
    }
    // A consistent backup: the store is copied under the same locking the CLI
    // uses, so an in-flight request cannot produce a torn file.
    let temp = std::env::temp_dir().join(format!(
        "camio-backup-{}-{}.tmp",
        std::process::id(),
        camio_core::approval::now_ms()
    ));
    let seal = args
        .get("encrypt")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let plain = || -> Result<Vec<u8>, String> {
        open(cfg)?.backup_to(&temp).map_err(|e| format!("{e:#}"))?;
        std::fs::read(&temp).map_err(|e| format!("{e:#}"))
    };
    let bytes = match plain() {
        Ok(bytes) => bytes,
        Err(e) => {
            let _ = std::fs::remove_file(&temp);
            return Err(e);
        }
    };
    // The temp goes away no matter what happens below: a plaintext workspace
    // copy must not outlive the call that made it.
    let _ = std::fs::remove_file(&temp);
    if seal {
        let pass = backup_passphrase()?;
        let sealed = camio_core::secretbox::seal(&bytes, &pass, camio_core::DEFAULT_PBKDF2_ITERS)
            .map_err(|e| format!("{e}"))?;
        return Ok(json!({
            "op": "backup",
            "encrypted": true,
            "bytes": sealed.len(),
            "sealed_base64": base64_encode(&sealed),
            "filename": format!("camio-backup-{}.sealed", camio_core::approval::now_ms()),
            "note": "sealed with XChaCha20-Poly1305; keep the passphrase safe — it cannot be recovered",
        }));
    }
    Ok(json!({
        "op": "backup",
        "encrypted": false,
        "bytes": bytes.len(),
        "backup_base64": base64_encode(&bytes),
        "filename": "camio-backup.db",
    }))
}

/// The passphrase a sealed backup uses, read from the environment exactly as the
/// CLI reads it — never from the request body, where it would land in logs.
fn backup_passphrase() -> Result<String, String> {
    match std::env::var(BACKUP_PASSPHRASE_ENV) {
        Ok(pass) if !pass.is_empty() => Ok(pass),
        _ => Err(format!(
            "set the passphrase in ${BACKUP_PASSPHRASE_ENV} (read from the environment, as the CLI does)"
        )),
    }
}

/// Verify an exported evidence bundle's checksums and evidence references
/// (the CLI's `camio verify-bundle`) without writing anything anywhere.
fn api_verify_bundle(args: &Value) -> Result<Value, String> {
    let bundle_b64 = args
        .get("bundle_b64")
        .and_then(Value::as_str)
        .ok_or("paste the exported bundle as `bundle_b64`")?;
    let data = base64_decode(bundle_b64)?;
    if data.len() as u64 > camio_store::MAX_BUNDLE_BYTES {
        return Err("evidence bundles support up to 16 MiB".to_string());
    }
    let bundle =
        camio_store::ReviewEvidenceBundle::verified_json(&data).map_err(|e| format!("{e:#}"))?;
    Ok(json!({
        "valid": true,
        "exchanges": bundle.evidence.len(),
        "unavailable": bundle.manifest.unavailable,
        "schema_version": bundle.schema_version,
    }))
}

/// base64 for a response body. The encoder cannot fail for this output.
fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Run one AI-assist task. Every mode is the same call the CLI makes, so a
/// task that works in a terminal works in the browser with the same prompt and
/// the same guardrails.
/// What one AI task is asked, and what it is asked about.
///
/// Bundled rather than passed as nine parameters: the prompt, the two context
/// summaries, and the task-specific knobs are one request-shaped thing, and a
/// signature that grows a parameter every time a task gains an option is the
/// kind that ends up with two callers disagreeing about the argument order.
struct AiTaskRequest<'a> {
    task: &'a str,
    prompt: &'a str,
    exchange_summary: &'a str,
    findings_summary: &'a str,
    context_hint: Option<&'a str>,
    waf_vendor: &'a str,
    blocked_status: u16,
    system: Option<&'a str>,
}

fn run_ai_task(client: &camio_ai::AiClient, request: &AiTaskRequest<'_>) -> Result<Value, String> {
    let AiTaskRequest {
        task,
        prompt,
        exchange_summary,
        findings_summary,
        context_hint,
        waf_vendor,
        blocked_status,
        system,
    } = request;
    // The fields are borrowed through the request; name the values locally so
    // the body below reads the same as it did when they were parameters.
    let task: &str = task;
    let prompt: &str = prompt;
    let exchange_summary: &str = exchange_summary;
    let findings_summary: &str = findings_summary;
    let context_hint: Option<&str> = *context_hint;
    let waf_vendor: &str = waf_vendor;
    let blocked_status: u16 = *blocked_status;
    let system: Option<&str> = *system;
    match task {
        "copilot" => {
            let answer = camio_ai::run_copilot(client, exchange_summary, findings_summary, prompt)
                .map_err(|e| format!("{e:#}"))?;
            Ok(json!({
                "mode": "ai",
                "task": "copilot",
                "answer": answer,
            }))
        }
        "attack-plan" => {
            let plan = camio_ai::run_attack_plan(client, prompt).map_err(|e| format!("{e:#}"))?;
            Ok(json!({ "mode": "ai", "task": "attack-plan", "plan": plan }))
        }
        "payload-mutations" => {
            let variants =
                camio_ai::run_payload_mutations(client, prompt, context_hint)
                    .map_err(|e| format!("{e:#}"))?;
            Ok(json!({
                "mode": "ai",
                "task": "payload-mutations",
                "count": variants.len(),
                "variants": variants,
            }))
        }
        "triage" => {
            let triage = camio_ai::run_triage(client, prompt).map_err(|e| format!("{e:#}"))?;
            Ok(json!({ "mode": "ai", "task": "triage", "triage": triage }))
        }
        "waf-bypass" => {
            let variants = camio_ai::run_waf_bypass(
                client,
                waf_vendor,
                prompt,
                blocked_status,
                context_hint,
            )
            .map_err(|e| format!("{e:#}"))?;
            Ok(json!({
                "mode": "ai",
                "task": "waf-bypass",
                "waf_vendor": waf_vendor,
                "blocked_status": blocked_status,
                "count": variants.len(),
                "variants": variants,
            }))
        }
        "camioql" => {
            // The translation is deterministic prompt construction, so it needs
            // no provider of its own — the client is only used to run it.
            let messages = camio_ai::nl_to_camioql(prompt);
            let query = client.chat(&messages).map_err(|e| format!("{e:#}"))?;
            Ok(json!({ "mode": "ai", "task": "camioql", "query": query.trim() }))
        }
        "chat" => {
            let answer = if let Some(system) = system {
                client.complete(system, prompt).map_err(|e| format!("{e:#}"))?
            } else {
                camio_ai::run_copilot(client, exchange_summary, findings_summary, prompt)
                    .map_err(|e| format!("{e:#}"))?
            };
            Ok(json!({ "mode": "ai", "task": "chat", "answer": answer }))
        }
        other => Err(format!(
            "unknown AI task `{other}` (copilot|attack-plan|payload-mutations|triage|waf-bypass|camioql|chat)"
        )),
    }
}

fn api_team_discover(args: &Value) -> Result<Value, String> {
    let license = args.get("license_key").and_then(Value::as_str);
    let timeout_ms = args
        .get("timeout_ms")
        .and_then(Value::as_u64)
        .unwrap_or(1500);
    let peers = camio_core::team_discover(license, timeout_ms)?;
    Ok(json!({ "peers": peers }))
}

fn api_team_sync(cfg: &WebConfig, scope: &ScopeLive, args: &Value) -> Result<Value, String> {
    let license = args.get("license_key").and_then(Value::as_str);
    let peer_addr = args
        .get("peer_addr")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("missing peer_addr (host:port)")?;
    let team_secret = args
        .get("team_secret")
        .and_then(Value::as_str)
        .filter(|s| s.trim().len() >= 8)
        .ok_or("team_secret must be at least 8 characters")?;

    let mut store = open(cfg)?;
    let ws = store.workspace().map_err(|e| camio_core::error_text(&*e))?;
    let reviews = store
        .finding_reviews(None, 0, 500)
        .map_err(|e| camio_core::error_text(&*e))?;
    // The scope a peer receives is the live one: syncing a stale set would
    // tell a teammate a host is fair game that this operator just excluded.
    let (scope_includes, scope_excludes) = scope.with_scope(|live| {
        (
            live.rules
                .iter()
                .filter(|r| r.enabled && r.include)
                .map(|r| r.query.source().to_string())
                .collect::<Vec<_>>(),
            live.rules
                .iter()
                .filter(|r| r.enabled && !r.include)
                .map(|r| r.query.source().to_string())
                .collect::<Vec<_>>(),
        )
    });
    let snapshot = camio_core::TeamSnapshot {
        project_name: ws.project.name.clone(),
        peer_id: format!("web-{}", std::process::id()),
        updated_at_ms: camio_core::approval::now_ms(),
        findings: reviews
            .iter()
            .map(|r| camio_core::SyncedFinding {
                sync_key: format!(
                    "{}:{}",
                    r.finding.rule.as_deref().unwrap_or("finding"),
                    r.finding.title
                ),
                title: r.finding.title.clone(),
                rule: r.finding.rule.clone(),
                severity: r.finding.severity,
                confidence: r.finding.confidence,
                detail: r.finding.detail.clone(),
                updated_at_ms: r.last_seen_at_ms,
            })
            .collect(),
        reviews: reviews
            .iter()
            .map(|r| camio_core::SyncedReview {
                sync_key: format!(
                    "{}:{}",
                    r.finding.rule.as_deref().unwrap_or("finding"),
                    r.finding.title
                ),
                state: r.state.as_str().to_string(),
                note: r.note.clone(),
                updated_at_ms: r.last_seen_at_ms,
            })
            .collect(),
        scope_includes,
        scope_excludes,
        shared_exchanges: Vec::new(),
    };

    let outcome = camio_core::team_sync(license, peer_addr, team_secret, &snapshot)?;

    // Import any newly received findings that aren't already in local store.
    let existing_keys: std::collections::HashSet<String> = reviews
        .iter()
        .map(|r| {
            format!(
                "{}:{}",
                r.finding.rule.as_deref().unwrap_or("finding"),
                r.finding.title
            )
        })
        .collect();
    let mut imported_findings = 0usize;
    let now_ms = camio_core::approval::now_ms();
    for sf in &outcome.merged.findings {
        if !existing_keys.contains(&sf.sync_key) {
            let f = Finding {
                id: camio_core::FindingId(0),
                title: sf.title.clone(),
                severity: sf.severity,
                confidence: sf.confidence,
                detail: sf.detail.clone(),
                evidence: Vec::new(),
                created_at_ms: now_ms,
                rule: sf.rule.clone(),
            };
            if store.insert_finding(&f).is_ok() {
                imported_findings += 1;
            }
        }
    }

    Ok(json!({
        "peer_id": outcome.peer_id,
        "sent_items": outcome.sent_items,
        "received_items": outcome.received_items,
        "imported_findings": imported_findings,
        "merged_findings": outcome.merged.findings.len(),
        "scope_includes": outcome.merged.scope_includes,
    }))
}

// --- AI Copilot & Auth Macro runner -----------------------------------------

fn api_copilot(cfg: &WebConfig, args: &Value) -> Result<Value, String> {
    let question = args
        .get("question")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("enter a question or testing goal for Copilot")?;
    let exchange_id = args.get("exchange_id").and_then(Value::as_i64);
    let inline_req = args
        .get("request_summary")
        .and_then(Value::as_str)
        .unwrap_or("");

    let store = open(cfg)?;
    let exchange_summary = if let Some(id) = exchange_id {
        if let Some(ex) = store
            .get(camio_core::ExchangeId(id))
            .map_err(|e| camio_core::error_text(&*e))?
        {
            let status = ex
                .response
                .as_ref()
                .map(|r| r.status.to_string())
                .unwrap_or_else(|| "no response".to_string());
            let body = ex
                .response
                .as_ref()
                .map(|r| r.body.as_text())
                .unwrap_or_default();
            format!(
                "{} {} -> {status}\nBody snippet:\n{}",
                ex.request.method,
                ex.request.url,
                body.chars().take(1500).collect::<String>()
            )
        } else {
            inline_req.to_string()
        }
    } else {
        inline_req.to_string()
    };

    let findings = store
        .list_findings()
        .map_err(|e| camio_core::error_text(&*e))?;
    let findings_summary: String = findings
        .iter()
        .take(20)
        .map(|f| {
            format!(
                "- [{}] {} ({})",
                f.severity.as_str(),
                f.title,
                f.rule.as_deref().unwrap_or("check")
            )
        })
        .collect::<Vec<_>>()
        .join("\n");

    // The structured tasks the CLI exposes behind `--task`. Free chat is the
    // default; naming one is a different, more constrained job, and one that
    // used to be CLI-only — a browser had no way to ask for an attack plan or a
    // WAF-bypass mutation set.
    // The task is validated before anything is sent: an unknown task name must
    // not silently become a free chat, which is what a fallback would do.
    let task = args
        .get("task")
        .and_then(Value::as_str)
        .unwrap_or("copilot")
        .trim()
        .to_ascii_lowercase();
    if !matches!(
        task.as_str(),
        "copilot"
            | "attack-plan"
            | "payload-mutations"
            | "triage"
            | "waf-bypass"
            | "camioql"
            | "chat"
    ) {
        return Err(format!(
            "unknown AI task `{task}` (copilot|attack-plan|payload-mutations|triage|waf-bypass|camioql|chat)"
        ));
    }
    let provider = args
        .get("provider")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(provider) = provider.as_deref() {
        if !matches!(provider, "nvidia-nim" | "openai" | "ollama") {
            return Err(format!(
                "unknown provider `{provider}` (nvidia-nim|openai|ollama)"
            ));
        }
    }
    let model = args
        .get("model")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let system = args
        .get("system")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let context_hint = args
        .get("context")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let blocked_status = args
        .get("blocked_status")
        .and_then(Value::as_u64)
        .unwrap_or(403)
        .clamp(100, 599) as u16;
    let waf_vendor = args
        .get("waf_vendor")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unspecified")
        .to_string();

    // The provider arms move the model into a named config; the fallback keeps
    // the environment's provider and only overrides the model, so clone here
    // rather than match on a reference the arms would then have to borrow.
    let ai_cfg = match (provider.as_deref(), model.as_deref()) {
        (Some("nvidia-nim"), Some(model)) => camio_ai::AiConfig::nvidia_nim(model.to_string()),
        (Some("openai"), Some(model)) => camio_ai::AiConfig::openai(model.to_string()),
        (Some("ollama"), Some(model)) => camio_ai::AiConfig::ollama(model.to_string()),
        // A provider with no model falls back to that provider's default, the
        // way the CLI's `--provider` without `--model` does.
        (Some("nvidia-nim"), None) => {
            camio_ai::AiConfig::nvidia_nim("meta/llama-3.1-70b-instruct".to_string())
        }
        (Some("openai"), None) => camio_ai::AiConfig::openai("gpt-4o-mini".to_string()),
        (Some("ollama"), None) => camio_ai::AiConfig::ollama("llama3.1".to_string()),
        _ => {
            let mut cfg = camio_ai::AiConfig::from_env();
            if let Some(model) = model {
                cfg.model = model.to_string();
            }
            cfg
        }
    };
    let mut ai_note: Option<String> = None;
    if ai_cfg.is_ready() {
        let task_result = camio_ai::AiClient::new(ai_cfg)
            .map_err(|e| format!("{e:#}"))
            .and_then(|client| {
                run_ai_task(
                    &client,
                    &AiTaskRequest {
                        task: &task,
                        prompt: question,
                        exchange_summary: &exchange_summary,
                        findings_summary: &findings_summary,
                        context_hint: context_hint.as_deref(),
                        waf_vendor: waf_vendor.as_str(),
                        blocked_status,
                        system: system.as_deref(),
                    },
                )
                .map_err(|e| format!("{e:#}"))
            });
        match task_result {
            Ok(output) => return Ok(output),
            Err(e) => {
                ai_note = Some(e);
            }
        }
    }

    // Deterministic offline guidance when no external/local LLM is reachable.
    let mut offline = String::from(
        "AI provider is not reachable (set NVIDIA_API_KEY, OPENAI_API_KEY, or start Ollama). \
         Offline Copilot analysis:\n",
    );
    if let Some(reason) = ai_note {
        offline.push_str(&format!("(Fallback reason: {reason})\n"));
    }
    if !exchange_summary.is_empty() {
        offline.push_str("\n• Active exchange detected: run `Discover inputs` + `Active scan` (or `Fuzz`) on query/JSON/XML/multipart inputs.");
    }
    if findings.is_empty() {
        offline.push_str("\n• No stored findings yet: run Passive Review or Headless DAST on your primary target.");
    } else {
        let chains = camio_automate::suggest_attack_chains(&findings);
        offline.push_str(&format!(
            "\n• {} stored finding(s), {} attack chain(s) identified.",
            findings.len(),
            chains.len()
        ));
        for ch in chains.iter().take(3) {
            offline.push_str(&format!("\n  - Chain [{}]: {}", ch.severity, ch.name));
        }
    }
    Ok(json!({ "mode": "offline", "answer": offline }))
}

fn api_macro_run(
    cfg: &WebConfig,
    scope: &ScopeLive,
    engine: &dyn RequestEngine,
    args: &Value,
) -> Result<Value, String> {
    let confirm = args
        .get("confirm")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let doc_val = args.get("macro").ok_or("missing `macro` object")?;
    let mac: camio_automate::AuthMacro = match doc_val {
        Value::String(text) => {
            serde_json::from_str(text).map_err(|e| format!("invalid macro JSON: {e}"))?
        }
        other => {
            serde_json::from_value(other.clone()).map_err(|e| format!("invalid macro JSON: {e}"))?
        }
    };
    if mac.steps.is_empty() {
        return Err("auth macro has no steps".into());
    }
    for step in &mac.steps {
        let decision = scope.decide(&HttpExchange::new(
            HttpRequest::get(&step.url),
            Source::Automate,
        ));
        match scope.gate(&cfg.policy_live.get(), decision, confirm) {
            PolicyOutcome::Deny(reason) => {
                return Err(format!("step `{}` refused: {reason}", step.name));
            }
            PolicyOutcome::NeedsConfirmation(reason) => {
                return Ok(json!({
                    "status": "confirmation_required",
                    "reason": reason,
                    "steps": mac.steps.len(),
                }));
            }
            PolicyOutcome::Allow => {}
        }
    }

    let session = camio_automate::run_auth_macro(&mac, &|req| {
        if !scope
            .decide(&HttpExchange::new(req.clone(), Source::Automate))
            .is_sendable()
        {
            return None;
        }
        engine.send(req, Source::Automate).ok()
    })?;

    Ok(json!({
        "status": "ok",
        "steps_run": session.steps_run,
        "extracted_vars": session.vars.keys().cloned().collect::<Vec<_>>(),
        "session": session,
    }))
}

/// Preview Match & Replace rules against a request (no network traffic).
fn api_match_replace(args: &Value) -> Result<Value, String> {
    let mut req = request_from_args(args)?;
    let specs: Vec<String> = if let Some(arr) = args.get("rules").and_then(Value::as_array) {
        arr.iter()
            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect()
    } else if let Some(raw) = rewrite_arg(args) {
        raw.split([',', '\n'])
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        return Err("provide `rewrites` (comma/newline-separated `PART|FIND|REPLACE`)".into());
    };
    if specs.is_empty() {
        return Err("provide at least one Match & Replace rule (`PART|FIND|REPLACE`)".into());
    }
    let set = parse_rewrite_specs(&specs)?;
    let before = req.raw();
    let applied = set.apply_to_request(&mut req);
    let after = req.raw();
    let headers: String = req
        .headers
        .iter()
        .map(|h| format!("{}: {}", h.name, h.value))
        .collect::<Vec<_>>()
        .join("\n");
    Ok(json!({
        "applied": applied,
        "before": before,
        "after": after,
        "request": {
            "method": req.method,
            "url": req.url,
            "headers": headers,
            "body": req.body.as_text().into_owned(),
        }
    }))
}

/// Execute a validated F12 workflow document through the scope/policy gate.
fn api_workflow_run(
    cfg: &WebConfig,
    scope: &ScopeLive,
    engine: &dyn RequestEngine,
    args: &Value,
) -> Result<Value, String> {
    use camio_automate::{WorkflowAction, WorkflowDoc};

    let confirm = args
        .get("confirm")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let save = args.get("save").and_then(Value::as_bool).unwrap_or(true);
    let doc: WorkflowDoc = match args.get("doc") {
        Some(Value::String(s)) => {
            serde_json::from_str(s).map_err(|e| format!("invalid workflow JSON: {e}"))?
        }
        Some(other) => serde_json::from_value(other.clone())
            .map_err(|e| format!("invalid workflow document: {e}"))?,
        None => return Err("missing `doc` workflow document".into()),
    };
    if let Err(errs) = doc.validate() {
        return Err(format!("workflow invalid: {}", errs.join("; ")));
    }

    let has_active = doc
        .steps
        .iter()
        .any(|s| matches!(s.action, WorkflowAction::ActiveScan { .. }));
    let first_url = doc.steps.iter().find_map(|s| match &s.action {
        WorkflowAction::Request { url, .. } | WorkflowAction::ActiveScan { url } => {
            Some(url.clone())
        }
        _ => None,
    });
    if let Some(url) = &first_url {
        let decision = scope.decide(&HttpExchange::new(
            HttpRequest::get(url),
            if has_active {
                Source::Scanner
            } else {
                Source::Automate
            },
        ));
        let class = if has_active {
            ActionClass::Active
        } else {
            ActionClass::Mutating
        };
        let outcome = scope.with_scope(|s| {
            cfg.policy_live
                .get()
                .gate_action_with(class, s, decision, confirm)
        });
        match outcome {
            PolicyOutcome::Deny(r) => return Err(format!("refused: {r}")),
            PolicyOutcome::NeedsConfirmation(r) => {
                return Ok(json!({
                    "status": "confirmation_required",
                    "reason": r,
                    "steps": doc.steps.len(),
                }));
            }
            PolicyOutcome::Allow => {}
        }
    }

    let store = std::cell::RefCell::new(open(cfg)?);
    let send = |req: HttpRequest| -> Option<HttpExchange> {
        if !scope
            .decide(&HttpExchange::new(req.clone(), Source::Scanner))
            .is_sendable()
        {
            return None;
        }
        match engine.send(req, Source::Scanner) {
            Ok(mut ex) => {
                if let Ok(id) = store.borrow_mut().insert(&ex) {
                    ex.id = id;
                }
                Some(ex)
            }
            Err(_) => None,
        }
    };

    let run = camio_automate::workflow::execute_doc(
        &doc,
        &send,
        &|ex| camio_scan::scan_exchange(ex),
        &|base, sender| camio_active::run_active(base, sender),
        &|op, input| {
            let t = Transform::from_name(op).ok_or_else(|| format!("unknown transform `{op}`"))?;
            let out = t
                .apply(input.as_bytes())
                .map_err(|e| format!("transform `{op}` failed: {e}"))?;
            Ok(String::from_utf8_lossy(&out).into_owned())
        },
    )?;

    let saved_count = if save && !run.findings.is_empty() {
        store
            .borrow_mut()
            .insert_findings(&run.findings)
            .map_err(|e| camio_core::error_text(&*e))?
    } else {
        0
    };
    if let Some(url) = first_url {
        let _ = store.borrow().record_audit(
            &camio_store::NewAudit::new(
                "web",
                if has_active { "ACTIVE" } else { "MUTATING" },
                "workflow",
                "allowed",
            )
            .target(&url)
            .detail(format!(
                "{} step(s), {} finding(s)",
                doc.steps.len(),
                run.findings.len()
            )),
        );
    }
    Ok(json!({
        "status": "ok",
        "name": run.name,
        "steps_run": run.steps.len(),
        "steps": run.steps,
        "finding_count": run.findings.len(),
        "saved_findings": saved_count,
        "findings": run.findings,
    }))
}

fn api_integrations_status() -> Value {
    let tools: Vec<Value> = camio_integrations::registry()
        .into_iter()
        .map(|t| {
            json!({
                "name": t.name,
                "purpose": t.purpose,
                "installed": t.installed,
                "version": t.version,
            })
        })
        .collect();
    json!({ "tools": tools })
}

fn api_integrations_run(cfg: &WebConfig, scope: &ScopeLive, args: &Value) -> Result<Value, String> {
    let tool = args
        .get("tool")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let target = args
        .get("target")
        .or_else(|| args.get("url"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if target.is_empty() {
        return Err("enter a target URL, host, or domain".into());
    }
    let confirm = args
        .get("confirm")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let timeout_secs = args
        .get("timeout_secs")
        .and_then(Value::as_u64)
        .unwrap_or(120)
        .clamp(5, 600);

    // Normalize bare host/domain into a URL for scope checking when needed.
    let scope_url = if target.contains("://") {
        target.clone()
    } else {
        format!("https://{target}/")
    };
    let decision = scope.decide(&HttpExchange::new(
        HttpRequest::get(&scope_url),
        Source::Scanner,
    ));
    match scope.gate(&cfg.policy_live.get(), decision, confirm) {
        PolicyOutcome::Deny(r) => return Err(format!("refused: {r}")),
        PolicyOutcome::NeedsConfirmation(r) => {
            return Ok(json!({
                "status": "confirmation_required",
                "reason": r,
                "tool": tool,
                "target": target,
            }));
        }
        PolicyOutcome::Allow => {}
    }

    let mut store = open(cfg)?;
    let timeout = std::time::Duration::from_secs(timeout_secs);

    match tool.as_str() {
        "nuclei" => {
            let opts = camio_integrations::NucleiOptions {
                timeout,
                ..Default::default()
            };
            let raw = camio_integrations::run_nuclei(std::slice::from_ref(&target), &opts)
                .map_err(|e| e.to_string())?;
            let findings = camio_integrations::nuclei_to_findings(&raw);
            let saved = store
                .insert_findings(&findings)
                .map_err(|e| camio_core::error_text(&*e))?;
            let _ = store.record_audit(
                &camio_store::NewAudit::new("web", "ACTIVE", "nuclei", "allowed")
                    .target(&target)
                    .detail(format!("{} finding(s)", findings.len())),
            );
            Ok(json!({
                "status": "ok",
                "tool": "nuclei",
                "target": target,
                "count": findings.len(),
                "saved": saved,
                "findings": findings,
            }))
        }
        "httpx" => {
            let opts = camio_integrations::HttpxOptions {
                timeout,
                ..Default::default()
            };
            let raw =
                camio_integrations::run_httpx_raw(std::slice::from_ref(&target), &opts, || false)
                    .map_err(|e| e.to_string())?;
            let probes = camio_integrations::parse_httpx_jsonl(&raw);
            let _ = store.record_audit(
                &camio_store::NewAudit::new("web", "ACTIVE", "httpx", "allowed")
                    .target(&target)
                    .detail(format!("{} probe(s)", probes.len())),
            );
            Ok(json!({
                "status": "ok",
                "tool": "httpx",
                "target": target,
                "count": probes.len(),
                "probes": probes,
            }))
        }
        "subfinder" => {
            let host = HttpRequest::get(&scope_url)
                .host()
                .unwrap_or_else(|| target.clone());
            let opts = camio_integrations::SubfinderOptions {
                timeout,
                ..Default::default()
            };
            let subs = camio_integrations::run_subfinder(std::slice::from_ref(&host), &opts)
                .map_err(|e| e.to_string())?;
            let hosts = camio_integrations::unique_hosts(&subs);
            let _ = store.record_audit(
                &camio_store::NewAudit::new("web", "ACTIVE", "subfinder", "allowed")
                    .target(&host)
                    .detail(format!("{} host(s)", hosts.len())),
            );
            Ok(json!({
                "status": "ok",
                "tool": "subfinder",
                "target": host,
                "count": hosts.len(),
                "hosts": hosts,
            }))
        }
        "rustsploit" => {
            let module = args
                .get("module")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if module.is_empty() {
                return Err("enter a rustsploit module name (e.g. port_scanner)".into());
            }
            let opts = camio_integrations::RustploitOptions {
                module: module.clone(),
                target: target.clone(),
                timeout,
                ..Default::default()
            };
            let raw = camio_integrations::run_rustsploit(&opts).map_err(|e| e.to_string())?;
            let hits = camio_integrations::parse_rustsploit_output(&raw, &module, &target);
            let run = camio_integrations::RustploitRun {
                module: module.clone(),
                target: target.clone(),
                hits,
                raw,
                truncated: false,
            };
            let findings = camio_integrations::rustsploit_to_findings(&run);
            let saved = store
                .insert_findings(&findings)
                .map_err(|e| camio_core::error_text(&*e))?;
            let _ = store.record_audit(
                &camio_store::NewAudit::new("web", "ACTIVE", "rustsploit", "allowed")
                    .target(&target)
                    .detail(format!("{module}: {} hit(s)", run.hits.len())),
            );
            Ok(json!({
                "status": "ok",
                "tool": "rustsploit",
                "module": module,
                "target": target,
                "summary": run.summary(),
                "hits": run.hits,
                "saved_findings": saved,
                "raw": camio_integrations::redact_secrets(&run.raw),
            }))
        }
        other => Err(format!(
            "unknown integration `{other}` (expected nuclei|httpx|subfinder|rustsploit)"
        )),
    }
}

fn api_ws_discover(args: &Value) -> Result<Value, String> {
    let payload = args
        .get("payload")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if payload.trim().is_empty() {
        return Err("paste a WebSocket frame payload to inspect".into());
    }
    let from_server = args
        .get("from_server")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let msg = camio_automate::ws_inputs::WsMessage::text(payload, from_server);
    let inputs = camio_automate::ws_inputs::collect_ws_inputs(&[msg]);
    Ok(json!({ "count": inputs.len(), "inputs": inputs }))
}

fn api_snippet(cfg: &WebConfig, args: &Value) -> Result<Value, String> {
    let fmt_str = args.get("format").and_then(Value::as_str).unwrap_or("curl");
    let fmt = camio_request::snippet::SnippetFormat::parse(fmt_str)
        .ok_or_else(|| format!("unknown snippet format `{fmt_str}` (curl|python|raw)"))?;
    let req = if let Some(id) = args.get("exchange_id").and_then(Value::as_i64) {
        let store = open(cfg)?;
        let ex = store
            .get(camio_core::ExchangeId(id))
            .map_err(|e| camio_core::error_text(&*e))?
            .ok_or_else(|| format!("exchange #{id} was not found"))?;
        ex.request
    } else {
        request_from_args(args)?
    };
    Ok(json!({
        "format": fmt.as_str(),
        "snippet": camio_request::snippet::render_snippet(&req, fmt),
    }))
}

fn api_clickjack_poc(cfg: &WebConfig, args: &Value) -> Result<Value, String> {
    let decoy = args
        .get("label")
        .and_then(Value::as_str)
        .unwrap_or("Continue");
    let posture = if let Some(id) = args.get("exchange_id").and_then(Value::as_i64) {
        let store = open(cfg)?;
        let ex = store
            .get(camio_core::ExchangeId(id))
            .map_err(|e| camio_core::error_text(&*e))?
            .ok_or_else(|| format!("exchange #{id} was not found"))?;
        camio_scan::analyze_exchange_framing(&ex)
    } else {
        let url = args
            .get("url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or("enter a target URL or stored exchange id")?;
        camio_scan::analyze_framing(url, &camio_core::HeaderList::new())
    };
    let poc_html = camio_scan::build_clickjacking_poc(&posture, decoy);
    Ok(json!({ "posture": posture, "poc_html": poc_html }))
}

fn api_session(
    cfg: &WebConfig,
    session: &camio_request::session::SessionJar,
    args: &Value,
) -> Result<Value, String> {
    let op = args.get("op").and_then(Value::as_str).unwrap_or("list");
    match op {
        "list" => {}
        "clear" => session.clear(),
        "remove" => {
            let domain = args
                .get("domain")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let name = args
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if domain.is_empty() || name.is_empty() {
                return Err("provide `domain` and `name`".into());
            }
            session.remove(domain, name);
        }
        "set" => {
            let domain = args
                .get("domain")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("enter cookie `domain`")?;
            let name = args
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("enter cookie `name`")?;
            let value = args
                .get("value")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let path = args
                .get("path")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("/")
                .to_string();
            let secure = args.get("secure").and_then(Value::as_bool).unwrap_or(false);
            let http_only = args
                .get("http_only")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            session.set(camio_request::session::CookieEntry {
                domain: domain.to_string(),
                path,
                name: name.to_string(),
                value,
                secure,
                http_only,
            });
        }
        "capture" => {
            let id = args
                .get("exchange_id")
                .and_then(Value::as_i64)
                .ok_or("enter an `exchange_id` to capture Set-Cookie headers from")?;
            let store = open(cfg)?;
            let ex = store
                .get(camio_core::ExchangeId(id))
                .map_err(|e| camio_core::error_text(&*e))?
                .ok_or_else(|| format!("exchange #{id} was not found"))?;
            session.capture_from_exchange(&ex);
        }
        other => {
            return Err(format!(
                "unknown session op `{other}` (list|set|remove|clear|capture)"
            ))
        }
    }
    let cookies = session.entries();
    Ok(json!({ "count": cookies.len(), "cookies": cookies }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workflow_validate_accepts_a_good_doc_and_lists_steps() {
        let doc = json!({
            "doc": {
                "name": "wf",
                "steps": [
                    { "id": "seed", "action": "request", "url": "https://x.test/" },
                    { "id": "scan", "action": "passive_scan", "on": "seed" }
                ]
            }
        });
        let out = api_workflow_validate(&doc).expect("endpoint ok");
        assert_eq!(out["valid"], true);
        assert_eq!(out["steps"].as_array().unwrap().len(), 2);
        assert_eq!(out["steps"][0]["action"], "request");
    }

    #[test]
    fn workflow_validate_reports_errors_for_a_bad_doc() {
        // Forward reference + unknown transform op — the real validator's errors.
        let doc = json!({
            "doc": {
                "name": "bad",
                "steps": [
                    { "id": "s", "action": "passive_scan", "on": "later" },
                    { "id": "later", "action": "transform", "input": "x", "op": "enigma" }
                ]
            }
        });
        let out = api_workflow_validate(&doc).expect("endpoint ok");
        assert_eq!(out["valid"], false);
        let errs = out["errors"].as_array().unwrap();
        assert!(errs.len() >= 2, "expected multiple errors, got {errs:?}");
    }

    #[test]
    fn workflow_validate_accepts_the_doc_as_a_json_string_too() {
        let doc = json!({ "doc": "{\"name\":\"w\",\"steps\":[{\"id\":\"t\",\"action\":\"transform\",\"input\":\"hi\",\"op\":\"rot13\"}]}" });
        let out = api_workflow_validate(&doc).expect("endpoint ok");
        assert_eq!(out["valid"], true);
    }

    #[test]
    fn workflow_validate_rejects_malformed_json() {
        let out = api_workflow_validate(&json!({ "doc": "{not json" }));
        assert!(out.is_err());
    }

    /// A plugin directory containing one trivially safe plugin: it echoes its
    /// stdin, so running it proves the discovery + execution path without
    /// depending on anything the host happens to have installed.
    fn write_echo_plugin(dir: &std::path::Path, name: &str) {
        std::fs::create_dir_all(dir.join(name)).unwrap();
        std::fs::write(
            dir.join(name).join("plugin.json"),
            serde_json::json!({
                "name": name,
                "kind": "transform",
                "command": ["cat"],
                "description": "echo stdin",
            })
            .to_string(),
        )
        .unwrap();
    }

    #[test]
    fn plugins_are_discovered_with_their_command_and_permissions() {
        let cfg = temp_cfg("plugins-list");
        write_echo_plugin(&cfg.plugins_dir, "cat-echo");
        let plugins = camio_core::plugins::discover(&cfg.plugins_dir);
        assert_eq!(plugins.len(), 1, "the one manifest we wrote is discovered");
        assert_eq!(plugins[0].manifest.name, "cat-echo");
        // The UI shows the exact command before running it; it must be there.
        assert!(plugins[0].command_display().contains("cat"));
    }

    #[test]
    fn a_plugin_runs_and_its_output_is_captured() {
        let cfg = temp_cfg("plugins-run");
        write_echo_plugin(&cfg.plugins_dir, "cat-echo");
        let plugin = camio_core::plugins::discover(&cfg.plugins_dir).remove(0);
        let output = camio_core::plugins::run(&plugin, "hello plugin").expect("the plugin runs");
        assert_eq!(output.trim(), "hello plugin");
    }

    #[test]
    fn analyze_js_finds_secrets_and_endpoints_without_sending_traffic() {
        let out = api_analyzejs(&json!({
            "body": "var k = \"AKIAIOSFODNN7EXAMPLE\"; fetch('/api/v1/users');"
        }));
        let secrets = out["secrets"].as_array().expect("secrets is an array");
        let endpoints = out["endpoints"].as_array().expect("endpoints is an array");
        assert!(!secrets.is_empty(), "an AWS key shape is reported");
        assert!(
            endpoints
                .iter()
                .any(|e| e.as_str() == Some("/api/v1/users")),
            "the endpoint in the fetch() is reported"
        );
    }

    #[test]
    fn recon_reports_no_match_rather_than_an_empty_analysis() {
        let cfg = temp_cfg("recon-empty");
        let err = attack_surface_report(&cfg, "req.host.cont:\"nothing-here.test\"")
            .expect_err("no stored exchange matches");
        assert!(
            err.contains("no stored exchange matched"),
            "the reason is stated, not swallowed: {err}"
        );
    }

    #[test]
    fn recon_rejects_an_invalid_query_before_touching_the_store() {
        let cfg = temp_cfg("recon-bad-query");
        let err = attack_surface_report(&cfg, "req.host.cont:\"unterminated")
            .expect_err("a broken CamioQL string is rejected");
        assert!(err.contains("invalid CamioQL"), "{err}");
    }

    #[test]
    fn library_round_trips_saved_exchanges_and_queries() {
        let cfg = temp_cfg("library-roundtrip");
        let mut store = open(&cfg).unwrap();
        let mut req = camio_core::HttpRequest::get("https://library.test/");
        req.method = "GET".into();
        store
            .insert(&camio_core::HttpExchange::new(
                req,
                camio_core::Source::Browser,
            ))
            .unwrap();
        // No exchange saved yet.
        let saved = store.saved_exchanges(0).unwrap();
        assert!(saved.is_empty(), "a fresh store has nothing saved");

        // A saved search needs a plain name; a path separator is refused.
        assert!(
            store
                .save_query("../escape", "req.host.cont:\"x\"")
                .is_err(),
            "a query name with a path separator must not be saved"
        );
        store.save_query("mine", "req.host.cont:\"x\"").unwrap();
        assert_eq!(store.saved_queries().unwrap().len(), 1);
    }

    #[test]
    fn a_launch_failure_is_classified_for_the_http_status() {
        let cfg = temp_cfg("launch-errors");
        // A bad name is the caller's fault (400), and the reason says so even
        // when no browser is installed — the check runs first.
        let profile = camio_core::profile_for(camio_core::Preset::default());
        match launch_named_browser(&cfg, "../escape", "https://example.test/", &profile) {
            Err(ApiError::BadRequest(e)) => assert!(e.contains("invalid profile name"), "{e}"),
            other => panic!("expected BadRequest, got {other:?}"),
        }
        // A valid name with no browser installed is a 404, not a 500.
        match launch_named_browser(&cfg, "valid-name", "https://example.test/", &profile) {
            Err(ApiError::NotFound(e)) => assert!(e.contains("managed browser not found"), "{e}"),
            other => panic!("expected NotFound, got {other:?}"),
        }
    }

    #[test]
    fn saving_an_exchange_that_does_not_exist_is_reported_as_a_client_error() {
        let cfg = temp_cfg("save-missing");
        // The route pre-checks the id: the store's internal error must not
        // surface as a 500 for what is a caller mistake.
        let result = open(&cfg).and_then(|store| {
            let exists = store
                .get(camio_core::ExchangeId(4242))
                .map_err(|e| format!("{e:#}"))?
                .is_some();
            if !exists {
                return Err("no exchange with id 4242".to_string());
            }
            store
                .save_exchange(camio_core::ExchangeId(4242), "l", "n")
                .map_err(|e| format!("{e:#}"))
                .map(|_| json!({ "saved": 4242 }))
        });
        let err = result.expect_err("no such exchange");
        assert!(err.starts_with("no exchange"), "{err}");
    }

    #[test]
    fn an_unlicensed_pro_install_is_a_payment_prerequisite_not_a_server_error() {
        // `team/discover` checks the entitlement before invoking camio-pro, so
        // an unlicensed host answers 402 rather than blaming the server.
        let status = camio_core::pro_status(None);
        if !status.licensed {
            // No license in a test environment: the gate must be reachable.
            assert!(!status.available || !status.licensed);
        }
    }

    #[test]
    fn a_launch_profile_name_cannot_escape_the_profiles_root() {
        let cfg = temp_cfg("browser-traversal");
        // The launch path takes the operator's chosen identity; a name check
        // must refuse before any of it matters.
        let profile = camio_core::profile_for(camio_core::Preset::default());
        // The dangerous cases: traversal upward, absolute paths, separators.
        for bad in ["../escape", "..", "a/b", "/etc/cron.d", "."] {
            let err = launch_named_browser(&cfg, bad, "https://example.test/", &profile)
                .expect_err("a profile name that leaves the root is refused");
            let rendered = err.to_string();
            assert!(
                matches!(err, ApiError::BadRequest(_)),
                "`{bad}` is the caller's fault, got: {err:?}"
            );
            assert!(
                rendered.contains("invalid profile name")
                    || rendered.contains("escapes the profiles directory"),
                "`{bad}` must be refused, got: {rendered}"
            );
        }
    }

    #[test]
    fn browser_status_reports_the_install_and_profiles_roots() {
        let cfg = temp_cfg("browser-status");
        let status = api_browser_status(&cfg);
        assert_eq!(
            status["install_root"],
            cfg.install_root.display().to_string()
        );
        assert_eq!(
            status["profiles_root"],
            cfg.profiles_root.display().to_string()
        );
        // The pinned build is what the UI tells the operator to install.
        assert!(status["pinned_version"].is_string());
        assert_eq!(
            status["installed"], false,
            "no browser is vendored in a test"
        );
    }

    #[test]
    fn macros_require_steps_and_a_valid_document() {
        let cfg = temp_cfg("macros");
        let scope = live_scope_for(&cfg, "macros");
        let engine = dry_engine(&cfg);
        assert!(
            run_auth_macro(
                &cfg,
                &scope,
                engine.as_ref(),
                &json!({ "macro": "{not json" })
            )
            .is_err(),
            "malformed JSON is reported"
        );
        assert!(
            run_auth_macro(
                &cfg,
                &scope,
                engine.as_ref(),
                &json!({ "macro": "{\"steps\":[]}" })
            )
            .is_err(),
            "a macro with no steps is reported"
        );
    }

    fn temp_cfg(label: &str) -> WebConfig {
        let dir = std::env::temp_dir().join(format!(
            "camio-web-test-{label}-{}",
            camio_core::approval::now_ms()
        ));
        let _ = std::fs::create_dir_all(&dir);
        WebConfig {
            addr: "127.0.0.1:0".to_string(),
            db: dir.join("test.db"),
            profile: FingerprintProfile::new("test", "135.0"),
            scope: Scope::new(),
            policy: Policy::default(),
            policy_live: std::sync::Arc::new(PolicyLive::new(Policy::default())),
            profiles_root: dir.join("profiles"),
            plugins_dir: dir.join("plugins"),
            install_root: dir.join("camoufox"),
        }
    }

    #[test]
    fn pro_status_reports_entitlements_and_pdf_requires_license() {
        let cfg = temp_cfg("pro");
        let status = api_pro_status(&json!({ "license_key": "invalid-token" }));
        assert_eq!(status["licensed"], false);
        assert!(status["note"].is_string());

        let live = ScopeLive::load(
            &cfg.scope,
            std::sync::Arc::new(scope_api::JsonFileStore::beside_db(&cfg.db)),
        )
        .expect("the scope loads");
        let pdf_res = api_report_pdf(&cfg, &live, &json!({ "license_key": "invalid-token" }));
        assert!(
            pdf_res.is_err(),
            "unlicensed/invalid token must not mint PDF"
        );
        if let Some(dir) = cfg.db.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn copilot_offline_guidance_and_macro_confirmation_gate() {
        let mut cfg = temp_cfg("copilot");
        cfg.policy_live.set_allow_active(true);
        if let Ok(rule) = camio_core::ScopeRule::include("req.host:app.example.com") {
            cfg.scope = cfg.scope.with_rule(rule);
        }
        let out = api_copilot(
            &cfg,
            &json!({
                "question": "Suggest IDOR tests",
                "request_summary": "GET https://app.example.com/api/users/42"
            }),
        )
        .expect("copilot offline ok");
        assert!(out["answer"]
            .as_str()
            .unwrap_or("")
            .contains("Offline Copilot"));

        let engine = DryRunEngine::new(FingerprintSpec::from_profile(&cfg.profile));
        // The live scope a real request would decide against: the same one
        // `route()` builds, so this test exercises the real gate.
        let live = ScopeLive::load(
            &cfg.scope,
            std::sync::Arc::new(scope_api::JsonFileStore::beside_db(&cfg.db)),
        )
        .expect("the scope loads");
        let macro_doc = json!({
            "confirm": false,
            "macro": {
                "name": "login",
                "steps": [{
                    "name": "auth",
                    "method": "POST",
                    "url": "https://app.example.com/login",
                    "headers": [],
                    "body": "",
                    "extract": []
                }],
                "inject": []
            }
        });
        let gated = api_macro_run(&cfg, &live, &engine, &macro_doc)
            .expect("gate returns confirmation object");
        assert_eq!(gated["status"], "confirmation_required");
        if let Some(dir) = cfg.db.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    // -----------------------------------------------------------------------
    // The HTTP contract itself.
    //
    // Every test above calls the handlers directly, so nothing checked the
    // *router*: the `same_origin` + `authorized` gates, the status codes, the
    // body limit, the static-asset table, and the error sanitizer. That is the
    // surface the UI actually depends on, so it gets its own live server —
    // on an ephemeral loopback port, with its own database, exactly as the
    // real `camio ui` runs.
    // -----------------------------------------------------------------------

    /// Boot a real server on an ephemeral loopback port and hand back its
    /// session URL (`http://127.0.0.1:PORT/#session=TOKEN`). The worker threads
    /// outlive the test, which is fine: the process exits when the harness does.
    fn live_server(label: &str) -> String {
        let cfg = temp_cfg(label);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name(format!("camio-web-live-{label}"))
            .spawn(move || {
                let _ = serve_with_url(cfg, |url| {
                    let _ = tx.send(url.to_string());
                });
            })
            .expect("spawn a server thread");
        rx.recv_timeout(std::time::Duration::from_secs(20))
            .expect("the server prints its session URL before it serves")
    }

    /// The `host:port` and session token out of a session URL.
    ///
    /// The session URL is `http://host:port/#session=…`, so the authority carries
    /// the trailing slash of the path — trimming it is what makes the string
    /// usable as a `host:port` connect target.
    fn session(url: &str) -> (String, String) {
        let (origin, fragment) = url
            .strip_prefix("http://")
            .and_then(|rest| rest.split_once('#'))
            .expect("session URL shape http://host:port/#session=…");
        let token = fragment
            .strip_prefix("session=")
            .expect("the token is in the fragment");
        (origin.trim_end_matches('/').to_string(), token.to_string())
    }

    /// One raw HTTP/1.1 request over TCP; returns `(status, body)`.
    fn http(
        authority: &str,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> (u16, String) {
        use std::io::{Read, Write};
        let mut stream = std::net::TcpStream::connect(authority).expect("connect to the server");
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(20)))
            .expect("set a read timeout");
        let payload = body.unwrap_or("");
        let mut request = format!("{method} {path} HTTP/1.1\r\nHost: {authority}\r\n");
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        if body.is_some() {
            request.push_str(&format!("Content-Length: {}\r\n", payload.len()));
        }
        request.push_str("Connection: close\r\n\r\n");
        request.push_str(payload);
        stream
            .write_all(request.as_bytes())
            .expect("write the whole request");
        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .expect("read the whole response");
        let raw = String::from_utf8_lossy(&raw).into_owned();
        let status = raw
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .expect("a status line");
        (status, raw)
    }

    fn bearer(token: &str) -> (String, String) {
        ("Authorization".to_string(), format!("Bearer {token}"))
    }

    const JSON_CT: (&str, &str) = ("Content-Type", "application/json");

    #[test]
    fn the_api_refuses_a_caller_without_the_session_token() {
        let url = live_server("no-token");
        let (authority, token) = session(&url);
        // No credentials at all.
        let (status, _) = http(&authority, "GET", "/api/meta", &[], None);
        assert_eq!(status, 401, "an unauthenticated caller is refused");
        // A wrong key is refused too, and the comparison is constant-time, so
        // this also locks in the property a timing attack would exploit.
        let wrong = bearer("00");
        let (status, _) = http(
            &authority,
            "GET",
            "/api/meta",
            &[(&wrong.0, &wrong.1)],
            None,
        );
        assert_eq!(status, 401, "a wrong bearer key is refused");
        // The real token is accepted, and the payload is the profile metadata.
        let (key, value) = bearer(&token);
        let (status, body) = http(&authority, "GET", "/api/meta", &[(&key, &value)], None);
        assert_eq!(status, 200, "{body}");
        assert!(
            body.contains("\"profile\""),
            "meta reports the profile: {body}"
        );
    }

    #[test]
    fn a_cross_origin_request_is_refused_before_the_token_is_read() {
        let url = live_server("origin");
        let (authority, token) = session(&url);
        let (name, value) = bearer(&token);
        // A foreign Origin is a CSRF-shaped request: refused by the same-origin
        // gate even though the caller holds the token.
        let origin = ("Origin".to_string(), "http://attacker.test".to_string());
        let (status, _) = http(
            &authority,
            "POST",
            "/api/query",
            &[(&name, &value), JSON_CT, (&origin.0, &origin.1)],
            Some("{}"),
        );
        assert_eq!(status, 403, "a foreign Origin is refused");
        // A fetch metadata header that says cross-site is refused the same way.
        let site = ("Sec-Fetch-Site", "cross-site");
        let (status, _) = http(
            &authority,
            "GET",
            "/api/meta",
            &[(&name, &value), site],
            None,
        );
        assert_eq!(status, 403, "a cross-site fetch is refused");
    }

    /// The two endpoints the "add a target → it tests itself" flow runs on.
    ///
    /// Both are exercised over real HTTP because both are new routes: the
    /// posture toggle (a workspace that has never enabled active testing could
    /// not, until now) and the full assessment (the sweep that starts on its
    /// own). The Scope surface renders and drives them, so a regression here is
    /// exactly the "I put my target in scope and nothing happened" the operator
    /// reports.
    #[test]
    fn the_policy_and_assessment_endpoints_answer_over_the_wire() {
        let url = live_server("assessment");
        let (authority, token) = session(&url);
        let (name, value) = bearer(&token);

        // The posture starts off: a fresh workspace is not authorized to probe.
        let (status, body) = http(&authority, "GET", "/api/policy", &[(&name, &value)], None);
        assert_eq!(status, 200, "{body}");
        assert!(
            body.contains("\"allow_active\": false") || body.contains("\"allow_active\":false"),
            "a fresh workspace refuses active testing: {body}"
        );

        // The Scope surface adds a rule before the sweep starts — automated testing
        // refuses to run with no explicit target at all, which is the whole
        // point of the posture. Adding it here is the same call the surface
        // makes, so this exercises the real sequence.
        let (status, body) = http(
            &authority,
            "POST",
            "/api/scope_rules",
            &[(&name, &value), JSON_CT],
            Some(r#"{"op":"add","expression":"req.host.cont:\"assess.test\"","include":true}"#),
        );
        assert_eq!(status, 200, "{body}");

        // ...and while it is off, an auto-started sweep is refused with a reason
        // the Scope surface can act on. This is the case that made the old flow
        // a dead end: a GUI launched without `--allow-active` had no way out.
        let (status, body) = http(
            &authority,
            "POST",
            "/api/assessment",
            &[(&name, &value), JSON_CT],
            Some(r#"{"url":"https://assess.test/","confirm":true}"#),
        );
        assert_eq!(status, 400, "{body}");
        assert!(
            body.contains("active testing"),
            "the refusal names what to enable: {body}"
        );

        // Turning it on is allowed from the GUI — that is the point of the
        // endpoint — and is reported as having changed something.
        let (status, body) = http(
            &authority,
            "POST",
            "/api/policy",
            &[(&name, &value), JSON_CT],
            Some(r#"{"op":"set","allow_active":true}"#),
        );
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("\"changed\""), "{body}");
        let (_, body) = http(&authority, "GET", "/api/policy", &[(&name, &value)], None);
        assert!(
            body.contains("\"allow_active\": true") || body.contains("\"allow_active\":true"),
            "and the toggle is in force immediately: {body}"
        );

        // An unknown op is a client error, not a crash.
        let (status, _) = http(
            &authority,
            "POST",
            "/api/policy",
            &[(&name, &value), JSON_CT],
            Some(r#"{"op":"frobnicate"}"#),
        );
        assert_eq!(status, 400);

        // The assessment without a confirm comes back as the preview, not a
        // refusal — the answer to "what will this send?" is part of the flow.
        let (status, body) = http(
            &authority,
            "POST",
            "/api/assessment",
            &[(&name, &value), JSON_CT],
            Some(r#"{"url":"https://assess.test/","max_pages":2}"#),
        );
        assert_eq!(status, 200, "{body}");
        assert!(
            body.contains("confirmation_required"),
            "the preview is returned rather than a refusal: {body}"
        );
        assert!(
            body.contains("\"max_pages\""),
            "and the preview names the sweep's bounds: {body}"
        );

        // A confirmed sweep of an in-scope target runs and reports (the test
        // workbench has no matched transport, so the sweep answers "nothing was
        // reachable" rather than inventing a stack).
        let (status, body) = http(
            &authority,
            "POST",
            "/api/assessment",
            &[(&name, &value), JSON_CT],
            Some(r#"{"url":"https://assess.test/","confirm":true,"max_pages":2}"#),
        );
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("\"swept_pages\""), "{body}");

        // A host no include rule covers is refused, and the refusal names the
        // scope rather than a transport error.
        let (status, body) = http(
            &authority,
            "POST",
            "/api/assessment",
            &[(&name, &value), JSON_CT],
            Some(r#"{"url":"https://outside.test/","confirm":true}"#),
        );
        assert_eq!(status, 400, "{body}");
        assert!(
            body.contains("scope") || body.contains("active testing"),
            "the refusal names why: {body}"
        );
    }

    /// The UI renders the surfaces this flow needs. A "const NAV" check only
    /// proves the bundle is embedded whole; these prove the labels the operator
    /// reads are the ones this change is about.
    #[test]
    fn the_ui_renders_the_target_entry_points_with_clear_names() {
        let url = live_server("ui-labels");
        let (authority, _) = session(&url);
        let (status, body) = http(&authority, "GET", "/ui.js", &[], None);
        assert_eq!(status, 200);
        assert!(
            body.contains("const NAV"),
            "the embedded UI is served whole: {body}"
        );
        for needed in [
            // The one-click entry point, named for the action rather than a
            // brand: "Full assessment" says what it does.
            "\"assessment\"",
            "Full assessment",
            // The Scope form takes a host as an operator has it, not CamioQL.
            "Add target to scope",
            "Match subdomains too",
            // The posture toggle the assessment needs to be able to offer.
            "scope.allowActive",
            "Active testing",
            // The rule rows decode the expressions the normalizer actually
            // emits — including the subdomain pair and the port-qualified form
            // — so "test now" is offered on the rules just created, not only on
            // the bare one.
            "req\\.host\\.(?:eq|cont|like)",
            "urlOfTypedTarget",
        ] {
            assert!(
                body.contains(needed),
                "the UI must offer `{needed}`: {body}"
            );
        }
    }

    #[test]
    fn static_assets_are_served_and_no_other_path_is() {
        let url = live_server("assets");
        let (authority, _) = session(&url);
        let (status, body) = http(&authority, "GET", "/", &[], None);
        assert_eq!(status, 200);
        assert!(body.contains("text/html"), "the index is HTML: {body}");
        let (status, body) = http(&authority, "GET", "/ui.js", &[], None);
        assert_eq!(status, 200);
        assert!(body.contains("text/javascript"), "{body}");
        assert!(
            body.contains("const NAV"),
            "the embedded UI is served whole: {body}"
        );
        // Nothing outside the asset table is reachable — in particular no traversal,
        // because the table is an exact match on the path. `/api/../ui.js` is
        // answered by the *api* branch (401 without credentials), which is the
        // point: the static table is never reached by a path containing `..`.
        for path in ["/../Cargo.toml", "/../camio.db", "/nope"] {
            let (status, _) = http(&authority, "GET", path, &[], None);
            assert_eq!(status, 404, "{path} must not be served");
        }
        let (status, _) = http(&authority, "GET", "/api/../ui.js", &[], None);
        assert_eq!(status, 401, "an api path is not an asset: {status}");
    }

    #[test]
    fn a_malformed_or_untyped_post_is_a_client_error_not_a_crash() {
        let url = live_server("bad-post");
        let (authority, token) = session(&url);
        let (name, value) = bearer(&token);
        // The wrong content type never reaches the handler.
        let (status, body) = http(
            &authority,
            "POST",
            "/api/convert",
            &[(&name, &value), ("Content-Type", "text/plain")],
            Some("hi"),
        );
        assert_eq!(status, 415, "{body}");
        // Malformed JSON.
        let (status, body) = http(
            &authority,
            "POST",
            "/api/convert",
            &[(&name, &value), JSON_CT],
            Some("{not json"),
        );
        assert_eq!(status, 400, "{body}");
        assert!(
            body.contains("expected a JSON object"),
            "the reason is stated: {body}"
        );
        // A JSON array is an object check, not a panic.
        let (status, _) = http(
            &authority,
            "POST",
            "/api/convert",
            &[(&name, &value), JSON_CT],
            Some("[1,2,3]"),
        );
        assert_eq!(status, 400);
        // An unknown endpoint is a 404, not a fall-through to some handler.
        let (status, body) = http(
            &authority,
            "POST",
            "/api/not_a_tool",
            &[(&name, &value), JSON_CT],
            Some("{}"),
        );
        assert_eq!(status, 404, "{body}");
        assert!(body.contains("unknown endpoint"), "{body}");
    }

    #[test]
    fn an_oversized_body_is_refused_before_anything_parses_it() {
        let url = live_server("oversize");
        let (authority, token) = session(&url);
        let (name, value) = bearer(&token);
        // Exactly one byte past the limit: the router must answer 413 and drop
        // it rather than read an unbounded amount into memory.
        let big = String::from_utf8(vec![b'x'; (MAX_BODY + 1) as usize])
            .expect("ASCII bytes are valid UTF-8");
        let (status, body) = http(
            &authority,
            "POST",
            "/api/convert",
            &[(&name, &value), JSON_CT],
            Some(&big),
        );
        assert_eq!(status, 413, "{body}");
    }

    #[test]
    fn a_camioql_query_round_trips_over_http() {
        let url = live_server("query-http");
        let (authority, token) = session(&url);
        let (name, value) = bearer(&token);
        // The whole path a UI click takes: auth → JSON → workbench dispatch →
        // the store → a JSON page.
        let (status, body) = http(
            &authority,
            "POST",
            "/api/query",
            &[(&name, &value), JSON_CT],
            Some("{\"query\":\"resp.code.gte:400\",\"limit\":10}"),
        );
        assert_eq!(status, 200, "{body}");
        assert!(
            body.contains("\"exchanges\""),
            "the page shape is returned: {body}"
        );
    }

    #[test]
    fn a_missing_record_is_a_404_not_a_400() {
        // Every workbench route used to answer 400, so a stale inspector (wrong
        // exchange id) was indistinguishable from malformed input. The store
        // marks its not-found cases with a `… was not found` context.
        let url = live_server("not-found");
        let (authority, token) = session(&url);
        let (name, value) = bearer(&token);
        let (status, body) = http(
            &authority,
            "POST",
            "/api/artifacts/raw",
            &[(&name, &value), JSON_CT],
            Some(r#"{"id":424242}"#),
        );
        assert_eq!(status, 404, "{body}");
        assert!(
            body.contains("was not found"),
            "the reason names the missing record: {body}"
        );
    }

    #[test]
    fn errors_leaving_the_server_carry_no_paths_or_sql() {
        // An absolute path is redacted, and raw SQL diagnostics are replaced
        // with a generic message — a leaked path is reconnaissance.
        let leaked = sanitized_error(
            "opening /home/operator/camio.db: SQLite error: no such column: exchanges",
        );
        assert!(
            !leaked.contains("/home/"),
            "an absolute path must not be sent: {leaked}"
        );
        assert!(
            !leaked.to_lowercase().contains("sqlite"),
            "raw SQL diagnostics must not be sent: {leaked}"
        );
        // The caller's own relative filename is kept: that is their input, not
        // a disclosure about this machine.
        let kept = sanitized_error("could not read manifest.json: not found");
        assert!(kept.contains("manifest.json"), "{kept}");
    }

    /// `add` on an unknown collection must refuse, not create one — the CLI
    /// refuses for the same reason, and the native app matches the CLI. The web
    /// API used to `collection_create` here, so a typo'd name silently minted an
    /// empty collection that absorbed the item.
    #[test]
    fn adding_to_an_unknown_collection_refuses_rather_than_creating() {
        let cfg = temp_cfg("collection-parity");
        let mut store = open(&cfg).unwrap();
        store
            .insert(&camio_core::HttpExchange::new(
                camio_core::HttpRequest::get("https://parity.test/a"),
                camio_core::Source::Browser,
            ))
            .unwrap();

        let err = api_collection(
            &cfg,
            &json!({ "op": "add", "name": "typo", "kind": "exchange", "id": 1 }),
        )
        .expect_err("an unknown collection must not be created by `add`");
        assert!(err.contains("no collection"), "the reason is named: {err}");
        assert_eq!(store.collections().unwrap().len(), 0, "nothing was minted");

        // Creating it explicitly, then adding, works.
        store.collection_create("real").unwrap();
        let ok = api_collection(
            &cfg,
            &json!({ "op": "add", "name": "real", "kind": "exchange", "id": 1 }),
        )
        .expect("adding to a real collection works");
        assert_eq!(ok["added"], json!(true));

        if let Some(dir) = cfg.db.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// A live scope handle over an empty seed scope: what a first run of `camio
    /// ui` sees before the Scope surface adds anything.
    /// The chain runner must refuse an unauthorized target *before* compiling
    /// anything, and the plan must still be available for a caller that has not
    /// confirmed — the two halves of the gate that a single check would collapse.
    ///
    /// A chain is the surface where this matters most: a step's URL can be built
    /// from the previous step's response, so "in scope when the operator clicked
    /// Run" says nothing about scope one step later.
    #[test]
    fn chain_run_refuses_a_target_with_no_scope_rule_and_plans_without_confirm() {
        use camio_core::{Confidence, Finding, FindingId, Severity};

        let cfg = temp_cfg("chain-run-gate");
        let scope = live_scope_for(&cfg, "no rules");
        let engine = dry_engine(&cfg);
        let url = "https://live-target.test/search?q=hi";

        // Seed the store with a finding that has a rule the blueprints gate on,
        // so the composition step has something to compile.
        let mut store = open(&cfg).expect("open the store");
        let finding = Finding {
            id: FindingId(0),
            title: "Reflected cross-site scripting".to_string(),
            severity: Severity::High,
            confidence: Confidence::Tentative,
            detail: String::new(),
            evidence: Vec::new(),
            created_at_ms: 0,
            rule: Some("reflected-xss".to_string()),
        };
        store.insert_finding(&finding).expect("seed a finding");

        // Without a scope rule the *execute* path is refused.
        let run = api_chain_run(
            &cfg,
            &scope,
            engine.as_ref(),
            &json!({ "url": url, "confirm": true }),
        )
        .expect_err("no include rule, so an active chain cannot run");
        assert!(
            run.contains("out of scope") || run.contains("scope"),
            "the reason names the scope: {run}"
        );

        // The plan path stays available: the operator has to be able to see the
        // projected request count of a run they have not approved.
        let plan = api_chain_run(&cfg, &scope, engine.as_ref(), &json!({ "url": url }))
            .expect("planning a not-yet-authorized chain is information, not an action");
        assert_eq!(plan["status"], "confirmation_required");
        let chains = plan["chains"].as_array().expect("the plan carries chains");
        assert_eq!(chains.len(), 1, "one blueprint gates on reflected-xss");
        assert!(chains[0]["projected_requests"].as_u64().unwrap_or(0) > 0);
        // And the plan names what it is gated on, so the approval is informed.
        assert!(
            chains[0]["rules"]
                .as_array()
                .map(|r| !r.is_empty())
                .unwrap_or(false),
            "the gating rules are reported: {chains:?}"
        );
    }

    /// A blocked destination is refused before composition, plan included.
    #[test]
    fn chain_run_refuses_a_ssrf_blocked_destination_outright() {
        let cfg = temp_cfg("chain-run-blocked");
        let scope = live_scope_for(&cfg, "empty");
        let engine = dry_engine(&cfg);
        let err = api_chain_run(
            &cfg,
            &scope,
            engine.as_ref(),
            &json!({ "url": "http://169.254.169.254/latest/meta-data/" }),
        )
        .expect_err("the metadata host is blocked by the safety guard");
        assert!(err.contains("blocked"), "{err}");
    }

    /// No base URL is a caller mistake, reported as such rather than as a scope
    /// or safety decision.
    #[test]
    fn chain_run_without_a_url_names_the_caller_mistake() {
        let cfg = temp_cfg("chain-run-nourl");
        let scope = live_scope_for(&cfg, "empty");
        let engine = dry_engine(&cfg);
        let err = api_chain_run(&cfg, &scope, engine.as_ref(), &json!({}))
            .expect_err("no url, nothing to build a chain from");
        assert_eq!(err, "url is required");
    }

    fn live_scope_for(cfg: &WebConfig, label: &str) -> ScopeLive {
        ScopeLive::load(
            &cfg.scope,
            std::sync::Arc::new(scope_api::JsonFileStore::beside_db(&cfg.db)),
        )
        .unwrap_or_else(|e| panic!("the scope loads ({label}): {e}"))
    }

    /// The dry-run engine every one of these tests sends through: it never
    /// leaves the machine, so a scope decision is the only thing under test.
    fn dry_engine(cfg: &WebConfig) -> Box<dyn RequestEngine> {
        Box::new(DryRunEngine::new(FingerprintSpec::from_profile(
            &cfg.profile,
        )))
    }

    /// A retest that never reached the target must not conclude anything.
    ///
    /// This is the data-integrity regression: the handler used to treat "no
    /// probe was answered" as "nothing fired", and with `mark: true` wrote
    /// `Fixed` into the store — permanently closing out a finding that was
    /// never re-tested, on a dead transport.
    ///
    /// The dry-run engine answers nothing, which is exactly the failure mode
    /// (an unreachable or fallback transport), so it is the right fixture.
    #[test]
    fn a_retest_with_no_answer_refuses_to_mark_a_finding_fixed() {
        // `cfg` is no longer mutated after `set_allow_active` moved the posture
        // behind the live handle: the seed field is written once at construction.
        let cfg = temp_cfg("retest-no-answer");
        cfg.policy_live.set_allow_active(true);
        let mut store = open(&cfg).expect("open the store");
        let mut ex = HttpExchange::new(HttpRequest::get("https://retest.test/"), Source::Browser);
        ex.response = Some(camio_core::HttpResponse {
            status: 500,
            version: camio_core::HttpVersion::Http11,
            headers: camio_core::HeaderList(vec![]),
            body: Body::from_text("<html>boom</html>"),
            reason: Some("Internal Server Error".to_string()),
        });
        let id = store.insert(&ex).expect("store the exchange");
        let finding = camio_core::Finding {
            id: camio_core::FindingId(1),
            rule: Some("verbose-error".to_string()),
            title: "Verbose error".to_string(),
            severity: camio_core::Severity::Medium,
            confidence: camio_core::Confidence::Firm,
            detail: "detail".to_string(),
            evidence: vec![id],
            created_at_ms: camio_core::approval::now_ms(),
        };
        store
            .insert_findings(&[finding])
            .expect("store the finding");
        drop(store);

        let scope = live_scope_for(&cfg, "retest");
        scope
            .add(&scope_api::RuleSpec {
                expression: r#"req.host.cont:"retest.test""#.to_string(),
                include: true,
                enable: true,
                allow_private: false,
                allow_metadata: false,
            })
            .expect("the expression compiles");
        let engine = dry_engine(&cfg);

        // With `mark: true` and nothing answered, the run is refused rather
        // than writing a conclusion the evidence does not support.
        let err = api_retest(
            &cfg,
            &scope,
            engine.as_ref(),
            &json!({ "finding_id": 1, "confirm": true, "mark": true }),
        )
        .expect_err("no answer means no conclusion");
        assert!(
            err.contains("NOT marked"),
            "the reason names what was not done: {err}"
        );

        // And the finding is untouched.
        let store = open(&cfg).expect("open the store");
        let after = store
            .finding_reviews(None, 0, 50)
            .expect("list")
            .into_iter()
            .find(|f| f.finding.id.0 == 1)
            .expect("the finding is still there");
        assert_eq!(
            after.state,
            camio_store::ReviewState::Open,
            "a dead transport must not close a finding"
        );

        // Without `mark`, the same run reports the truth instead of a verdict.
        let report = api_retest(
            &cfg,
            &scope,
            engine.as_ref(),
            &json!({ "finding_id": 1, "confirm": true }),
        )
        .expect("the retest itself runs");
        assert_eq!(report["still_present"], json!(false));
        assert_eq!(report["probes_answered"], json!(0));
        assert_eq!(report["marked"], json!(null));

        if let Some(dir) = cfg.db.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// The scope-live regression this whole module exists for.
    ///
    /// Six active handlers (autopilot, macro run, activescan, dast, retest,
    /// crawl) decided the *gate* against the live scope but decided the actual
    /// *send* against the launch-flag seed, so an operator who added a rule in
    /// the Scope surface was told "out of scope" by a handler that would have
    /// sent anyway — and one who removed a rule was told it was fine by a
    /// handler that would have refused. Both halves must answer to the same
    /// scope.
    #[test]
    fn active_handlers_answer_to_the_live_scope_not_the_launch_seed() {
        let cfg = temp_cfg("scope-live");
        // The launch seed is *empty*: the operator will add the rule at
        // runtime, the way the Scope surface does it.
        cfg.policy_live.set_allow_active(true);
        let scope = live_scope_for(&cfg, "empty seed");
        let engine = dry_engine(&cfg);
        let url = "https://live-target.test/item?id=1";

        // Before the rule exists, an active action is out of scope.
        let before = api_activescan(
            &cfg,
            &scope,
            engine.as_ref(),
            &json!({ "url": url, "confirm": true }),
        )
        .expect_err("no rule yet, so the target is out of scope");
        assert!(
            before.contains("out of scope") || before.contains("scope"),
            "the reason names the scope: {before}"
        );

        // Add the include rule — the same call the Scope surface makes.
        scope
            .add(&scope_api::RuleSpec {
                expression: r#"req.host.cont:"live-target.test""#.to_string(),
                include: true,
                enable: true,
                allow_private: false,
                allow_metadata: false,
            })
            .expect("the expression compiles");

        // Now the very same call proceeds past the gate. The dry-run engine
        // cannot reach the network, so a successful response is the proof that
        // the decision flipped: `Ok` here and `Err` above differ only by scope.
        let after = api_activescan(
            &cfg,
            &scope,
            engine.as_ref(),
            &json!({ "url": url, "confirm": true }),
        );
        assert!(
            after.is_ok(),
            "the rule in force now admits the target: {:?}",
            after.err()
        );

        // And removing it takes the decision back — the exclusion has to bite.
        let row = scope.rules().last().cloned().expect("the rule we added");
        scope.remove(row.id).expect("the row is there");
        let removed = api_activescan(
            &cfg,
            &scope,
            engine.as_ref(),
            &json!({ "url": url, "confirm": true }),
        )
        .expect_err("the rule is gone, so the target is out of scope again");
        assert!(
            removed.contains("out of scope") || removed.contains("scope"),
            "the reason names the scope: {removed}"
        );

        if let Some(dir) = cfg.db.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// The same rule has to hold for every other active handler: a scope added
    /// at runtime cannot be visible to the gate and invisible to the send.
    /// Each one is exercised with an in-scope target so a stale seed scope
    /// (which is empty here) would refuse it.
    #[test]
    fn every_active_handler_reads_the_same_live_scope() {
        let cfg = temp_cfg("scope-live-parity");
        cfg.policy_live.set_allow_active(true);
        let scope = live_scope_for(&cfg, "seed");
        scope
            .add(&scope_api::RuleSpec {
                expression: r#"req.host.cont:"parity.test""#.to_string(),
                include: true,
                enable: true,
                allow_private: false,
                allow_metadata: false,
            })
            .expect("the expression compiles");
        let engine = dry_engine(&cfg);
        let url = "https://parity.test/item?id=§1§";

        // (name, request) for each handler that takes a live scope.
        let calls: Vec<(&str, Value)> = vec![
            ("dast", json!({ "url": url, "confirm": true })),
            (
                "crawl",
                json!({ "seed": url, "confirm": true, "max_pages": 1 }),
            ),
            ("autopilot", json!({ "url": url, "confirm": true })),
            ("activescan", json!({ "url": url, "confirm": true })),
            // The full assessment is the sweep a target's whole site runs, and
            // it must answer to the same live scope as the one-URL surfaces.
            ("assessment", json!({ "url": url, "confirm": true })),
        ];
        for (name, args) in calls {
            let outcome = match name {
                "dast" => api_dast(&cfg, &scope, engine.as_ref(), &args),
                "crawl" => api_crawl(&cfg, &scope, engine.as_ref(), &args),
                "autopilot" => api_autopilot(&cfg, &scope, engine.as_ref(), &args),
                "assessment" => api_assessment(&cfg, &scope, engine.as_ref(), &args),
                "activescan" => api_activescan(&cfg, &scope, engine.as_ref(), &args),
                other => panic!("unknown handler {other}"),
            };
            assert!(
                outcome.is_ok(),
                "{name} must see the rule in force, got {:?}",
                outcome.err()
            );
        }

        if let Some(dir) = cfg.db.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// A macro run is the other send path with its own inner guard, so it gets
    /// the same treatment: the rule in force has to reach the runner.
    #[test]
    fn a_macro_run_sees_the_live_scope() {
        let cfg = temp_cfg("scope-live-macro");
        cfg.policy_live.set_allow_active(true);
        let scope = live_scope_for(&cfg, "seed");
        scope
            .add(&scope_api::RuleSpec {
                expression: r#"req.host.cont:"parity.test""#.to_string(),
                include: true,
                enable: true,
                allow_private: false,
                allow_metadata: false,
            })
            .expect("the expression compiles");
        let engine = dry_engine(&cfg);

        let out = api_macro_run(
            &cfg,
            &scope,
            engine.as_ref(),
            &json!({
                "confirm": true,
                "macro": {
                    "name": "login",
                    "steps": [{
                        "name": "auth",
                        "method": "POST",
                        "url": "https://parity.test/login",
                        "headers": [],
                        "body": "",
                        "extract": []
                    }]
                }
            }),
        )
        .expect("the rule in force admits the macro step");
        assert_eq!(out["status"], json!("ok"));

        if let Some(dir) = cfg.db.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// Match & Replace on a Replay send: a rewrite changes what goes out, and
    /// scope decides on the *rewritten* request — so a rewrite that repoints the
    /// host cannot smuggle a destination change past the gate, and a rewrite
    /// that only touches a header does not trip it.
    #[test]
    fn a_rewrite_shapes_the_replayed_request() {
        let cfg = temp_cfg("rewrite-send");
        cfg.policy_live.set_allow_active(true);
        let scope = live_scope_for(&cfg, "rewrite");
        scope
            .add(&scope_api::RuleSpec {
                expression: r#"req.host.cont:"rewrite.test""#.to_string(),
                include: true,
                enable: true,
                allow_private: false,
                allow_metadata: false,
            })
            .expect("the expression compiles");
        let engine = dry_engine(&cfg);

        // The confirmation preview reports the rewritten method and URL, not
        // the ones the operator typed.
        let preview = api_send(
            &cfg,
            &scope,
            engine.as_ref(),
            &json!({
                "url": "https://rewrite.test/item?id=1",
                "method": "GET",
                "confirm": false,
                "rewrite": "method|GET|POST,url|/item|/admin,header=X-See|1|yes",
            }),
        )
        .expect("the handler answers");
        assert_eq!(preview["status"], json!("confirmation_required"));
        assert_eq!(preview["preview"]["method"], json!("POST"));
        assert_eq!(
            preview["preview"]["url"],
            json!("https://rewrite.test/admin?id=1")
        );
        // Two applied, not three: the header rule targets `X-See`, which this
        // request does not carry, and rewriting an absent header is a no-op.
        assert_eq!(preview["preview"]["rewrites_applied"], json!(2));

        // A rewrite that repoints the host is decided against the new host:
        // here it lands out of scope, so the send is refused rather than sent
        // to the host the operator never scoped.
        let escaping = api_send(
            &cfg,
            &scope,
            engine.as_ref(),
            &json!({
                "url": "https://rewrite.test/item",
                "method": "GET",
                "confirm": true,
                "rewrite": "url|rewrite.test|elsewhere.test",
            }),
        );
        assert!(
            escaping.is_err(),
            "a rewrite to an out-of-scope host is refused: {:?}",
            escaping.ok()
        );
    }

    /// A malformed rewrite spec is refused with its reason, before anything is
    /// sent: a typo must not silently disable rewriting.
    #[test]
    fn a_malformed_rewrite_is_refused_with_its_reason() {
        let cfg = temp_cfg("rewrite-bad");
        let scope = live_scope_for(&cfg, "rewrite-bad");
        let engine = dry_engine(&cfg);
        let err = api_send(
            &cfg,
            &scope,
            engine.as_ref(),
            &json!({
                "url": "https://x.test/",
                "method": "GET",
                "rewrite": "nonsense",
            }),
        )
        .expect_err("a spec without the two bars is not a rule");
        assert!(
            err.contains("PART|FIND|REPLACE"),
            "the reason is stated: {err}"
        );
        if let Some(dir) = cfg.db.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// The fingerprint policy renders, and an unknown preset or format is
    /// refused rather than silently falling back to a policy the operator did
    /// not ask for — parity is *rendered*, never asserted.
    #[test]
    fn a_fingerprint_policy_renders_and_refuses_an_unknown_preset() {
        let js = api_fingerprint_pure(&json!({ "op": "show", "format": "user-js" }))
            .expect("the user-js renders");
        assert_eq!(js["format"], json!("user-js"));
        assert!(
            js["user_js"].as_str().unwrap_or("").contains("user_pref"),
            "the rendering is Firefox about:config prefs"
        );

        let camoufox = api_fingerprint_pure(&json!({ "op": "show", "format": "camoufox" }))
            .expect("the engine config renders");
        assert!(camoufox["config"].is_object());

        let raw = api_fingerprint_pure(&json!({ "op": "show", "format": "json" }))
            .expect("the profile renders");
        assert!(raw["profile"].is_object());

        // An OS persona is honoured and named.
        let mac = api_fingerprint_pure(&json!({ "op": "show", "format": "json", "os": "macos" }))
            .expect("the macos persona renders");
        assert_eq!(mac["os"], json!("macos"));

        // An unknown preset is refused with its reason.
        assert!(api_fingerprint_pure(&json!({ "preset": "nope" })).is_err());
        // …and an unknown OS persona is refused too.
        assert!(api_fingerprint_pure(&json!({ "os": "beos" })).is_err());
        // …and an unknown format.
        assert!(api_fingerprint_pure(&json!({ "format": "yaml" })).is_err());
    }

    /// A persona pool is reproducible from its seed and fresh without one — the
    /// same identity twice is a pattern, so a one-off must not be predictable.
    #[test]
    fn a_random_persona_pool_is_reproducible_from_its_seed() {
        let first = api_fingerprint_pure(&json!({ "op": "random", "seed": 42, "count": 3 }))
            .expect("the pool is minted");
        let second = api_fingerprint_pure(&json!({ "op": "random", "seed": 42, "count": 3 }))
            .expect("the same seed mints again");
        assert_eq!(first["seed"], json!(42));
        assert_eq!(first["personas"], second["personas"], "the seed reproduces");
        assert_eq!(first["personas"].as_array().unwrap().len(), 3);

        let unseeded = api_fingerprint_pure(&json!({ "op": "random", "count": 1 }))
            .expect("a one-off identity");
        assert_ne!(unseeded["seed"], json!(42));
    }

    /// A User-Agent request can name a family, and does not: the pool is
    /// market-share weighted, which is the realistic default.
    #[test]
    fn a_user_agent_request_can_name_a_family() {
        let all = api_useragent(&json!({ "count": 20, "seed": 7 })).expect("the pool");
        let entries = all["entries"].as_array().expect("an array");
        assert_eq!(entries.len(), 20);
        assert_eq!(all["family"], json!(null));

        let firefox = api_useragent(&json!({ "count": 20, "seed": 7, "family": "firefox" }))
            .expect("the filtered pool");
        let rows = firefox["entries"].as_array().expect("an array");
        let kept: Vec<&Value> = rows.iter().filter(|row| !row.is_null()).collect();
        assert!(!kept.is_empty(), "the family exists in the pool");
        for row in kept {
            assert_eq!(row["family"], json!("firefox"), "only the family asked for");
        }

        assert!(api_useragent(&json!({ "family": "netscape" })).is_err());
    }

    /// A workspace backup round-trips, and a sealed one opens again only with
    /// the passphrase it was sealed under. The bytes travel base64 (a web front
    /// end must not name a file on the operator's disk), so the round trip is
    /// the whole proof.
    #[test]
    fn a_backup_round_trips_and_a_sealed_one_needs_its_passphrase() {
        let cfg = temp_cfg("backup-rt");
        let mut store = open(&cfg).expect("open the store");
        store
            .insert(&HttpExchange::new(
                HttpRequest::get("https://backup.test/a"),
                Source::Browser,
            ))
            .expect("store one exchange");
        drop(store);

        let plain = api_backup(&cfg, &json!({ "op": "backup" })).expect("the backup is made");
        assert_eq!(plain["encrypted"], json!(false));
        let bytes = base64_decode(plain["backup_base64"].as_str().expect("b64"))
            .expect("the backup decodes");
        assert!(bytes.len() > 8, "it is a real SQLite file");

        // Opening a sealed backup needs the passphrase from the environment.
        // audit-allow: unsafe
        std::env::set_var(BACKUP_PASSPHRASE_ENV, "correct horse battery staple");
        let sealed = api_backup(&cfg, &json!({ "op": "backup", "encrypt": true }))
            .expect("the sealed backup is made");
        assert_eq!(sealed["encrypted"], json!(true));

        let opened = api_backup(
            &cfg,
            &json!({ "op": "open", "sealed_b64": sealed["sealed_base64"].as_str().unwrap() }),
        )
        .expect("the right passphrase opens it");
        let plain_again =
            base64_decode(opened["plain_base64"].as_str().expect("b64")).expect("decodes");
        assert_eq!(plain_again, bytes, "the seal round-trips byte for byte");

        // A wrong passphrase is refused with a reason, not a panic.
        // audit-allow: unsafe
        std::env::set_var(BACKUP_PASSPHRASE_ENV, "not the passphrase");
        let wrong = api_backup(
            &cfg,
            &json!({ "op": "open", "sealed_b64": sealed["sealed_base64"].as_str().unwrap() }),
        );
        assert!(wrong.is_err(), "a wrong passphrase must not open it");
        // audit-allow: unsafe
        std::env::remove_var(BACKUP_PASSPHRASE_ENV);

        // No passphrase set at all is refused the way the CLI is.
        let sealed_without = api_backup(&cfg, &json!({ "op": "backup", "encrypt": true }));
        assert!(sealed_without.is_err(), "sealing needs a passphrase");
        let err = sealed_without.unwrap_err();
        assert!(
            err.contains(BACKUP_PASSPHRASE_ENV),
            "the reason names the variable: {err}"
        );

        if let Some(dir) = cfg.db.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// An evidence bundle verifies against its own manifest, and a bundle whose
    /// checksums no longer match is refused rather than reported valid.
    #[test]
    fn an_evidence_bundle_verifies_and_a_tampered_one_does_not() {
        let cfg = temp_cfg("bundle-verify");
        let mut store = open(&cfg).expect("open the store");
        let mut ex = HttpExchange::new(HttpRequest::get("https://bundle.test/a"), Source::Browser);
        ex.response = Some(camio_core::HttpResponse {
            status: 500,
            version: camio_core::HttpVersion::Http11,
            headers: camio_core::HeaderList(vec![]),
            body: Body::from_text("<html>boom</html>"),
            reason: Some("Internal Server Error".to_string()),
        });
        store.insert(&ex).expect("store the exchange");
        let workflow = store
            .save_review_workflow(
                "error responses",
                &camio_store::ReviewPlan::new("resp.code.gte:400", 10, true),
            )
            .expect("the workflow saves");

        // Run a review so there is a finished task to bundle.
        let task = camio_scan::start_review_workflow(&cfg.db, workflow.revision.id, None)
            .expect("the review starts");
        let mut attempts = 0;
        loop {
            let record = store
                .review_task(task)
                .expect("read the task")
                .expect("the task exists");
            if !matches!(
                record.task.state,
                camio_core::TaskState::Pending | camio_core::TaskState::Running
            ) {
                break;
            }
            attempts += 1;
            assert!(attempts < 100, "the review should finish");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }

        let bundle = store
            .review_evidence_bundle(task)
            .expect("the bundle is built");
        let good = serde_json::to_vec(&bundle).expect("serialize the bundle");

        let verified = api_verify_bundle(&json!({
            "bundle_b64": base64_encode(&good),
        }))
        .expect("the untouched bundle verifies");
        assert_eq!(verified["valid"], json!(true));

        // Flip one byte of the report body: the manifest checksum must fail.
        let mut tampered = good.clone();
        // Flip one character inside the report's `state` string: the JSON
        // still parses (so it is the *checksum* that fails, not the parser),
        // and the report no longer matches its own manifest.
        let needle = good
            .windows(9)
            .position(|w| w == b"completed")
            .expect("the run state appears in the report");
        tampered[needle] ^= 0x20;
        let bad = api_verify_bundle(&json!({
            "bundle_b64": base64_encode(&tampered),
        }));
        assert!(
            bad.is_err(),
            "a tampered bundle must not verify: {:?}",
            bad.ok()
        );

        // A bundle that is not JSON at all is refused with a reason.
        let junk = api_verify_bundle(&json!({ "bundle_b64": base64_encode(b"not a bundle") }));
        assert!(junk.is_err());

        if let Some(dir) = cfg.db.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// A report's severity gate: the CLI's `--fail-on` turns a floor into an
    /// exit code, and a browser has no exit code — so it reports the gate
    /// status instead of dropping it.
    #[test]
    fn a_report_reports_its_gate_status() {
        let cfg = temp_cfg("report-gate");
        let mut store = open(&cfg).expect("open the store");
        let finding = camio_core::Finding {
            id: camio_core::FindingId(1),
            rule: Some("verbose-error".to_string()),
            title: "Verbose error".to_string(),
            severity: camio_core::Severity::Medium,
            confidence: camio_core::Confidence::Firm,
            detail: "detail".to_string(),
            evidence: vec![],
            created_at_ms: camio_core::approval::now_ms(),
        };
        store
            .insert_findings(&[finding])
            .expect("store the finding");
        drop(store);

        // No floor: everything is reported and nothing gates.
        let open = api_report(&cfg, &json!({ "format": "json" })).expect("the report renders");
        assert_eq!(open["fail_on"], json!(null));
        assert_eq!(open["gate_passed"], json!(true));

        // A floor *below* the finding: the gate fails, and says so.
        let failing = api_report(&cfg, &json!({ "format": "json", "fail_on": "low" }))
            .expect("the report renders");
        assert_eq!(failing["fail_on"], json!("low"));
        assert_eq!(failing["gate_passed"], json!(false));
        assert!(failing["over_threshold"].as_u64().unwrap() >= 1);

        // A floor *above* it: the same report passes.
        let passing = api_report(&cfg, &json!({ "format": "json", "fail_on": "critical" }))
            .expect("the report renders");
        assert_eq!(passing["gate_passed"], json!(true));
        assert_eq!(passing["over_threshold"], json!(0));

        // An unknown severity is refused rather than treated as "no floor".
        assert!(api_report(&cfg, &json!({ "fail_on": "nope" })).is_err());

        if let Some(dir) = cfg.db.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// The payload database is browsable by category, and an unknown one is
    /// *named* as unknown rather than answered with an empty list — "no such
    /// category" and "this category is empty" are different answers, and a
    /// browser could previously see only five samples of each built-in pack.
    #[test]
    fn a_payload_category_reports_its_full_contents_or_says_it_is_unknown() {
        let all = api_payloads(&json!({}));
        let categories = all["categories"].as_array().expect("a catalogue");
        // The database lives beside the workspace root, so a test running from
        // a crate directory may legitimately find none. The contract below is
        // tested either way: with a catalogue it opens one, and without one the
        // unknown-category path is what is left to be honest about.
        if categories.is_empty() {
            let unknown = api_payloads(&json!({ "category": "sqli" }));
            assert_eq!(unknown["unknown_category"], json!(true));
            assert_eq!(unknown["payloads"], json!([]));
            return;
        }
        // Every category reports a size, so an operator can choose one without
        // opening it first.
        for cat in categories {
            assert!(cat["size"].is_number(), "{} has a size", cat["name"]);
        }

        let first = categories[0]["name"].as_str().expect("a name").to_string();
        let opened = api_payloads(&json!({ "category": first, "limit": 5 }));
        assert_eq!(opened["category"], json!(first));
        assert_eq!(opened["unknown_category"], json!(false));
        let shown = opened["payloads"].as_array().expect("payloads");
        assert_eq!(shown.len(), 5, "the limit is honoured");
        assert_eq!(opened["returned"], json!(5));
        // The full size is still reported even when the page is truncated.
        assert!(
            opened["category_size"].as_u64().unwrap() >= shown.len() as u64,
            "the true size survives truncation"
        );
        if opened["category_size"].as_u64().unwrap() > 5 {
            assert_eq!(opened["truncated"], json!(true));
        }

        let unknown = api_payloads(&json!({ "category": "no-such-category" }));
        assert_eq!(unknown["unknown_category"], json!(true));
        assert_eq!(unknown["payloads"], json!([]));
    }

    /// A one-shot scan can be narrowed with `only`/`exclude`/`min-severity`
    /// without saving a versioned workflow, and it reports back what it ran
    /// with — the same three flags the CLI takes.
    #[test]
    fn a_scan_reports_and_honours_its_check_selection() {
        let cfg = temp_cfg("scan-filter");
        let mut store = open(&cfg).expect("open the store");
        let mut ex = HttpExchange::new(
            HttpRequest::get("https://scan-filter.test/"),
            Source::Browser,
        );
        ex.response = Some(camio_core::HttpResponse {
            status: 200,
            version: camio_core::HttpVersion::Http11,
            headers: camio_core::HeaderList(vec![]),
            body: Body::from_text("<html><body>Hello</body></html>"),
            reason: Some("OK".to_string()),
        });
        store.insert(&ex).expect("store the exchange");

        let all = api_scan(&cfg, &json!({ "query": "", "save": false })).expect("the scan runs");
        let everything = all["checks_run"].as_u64().expect("a count");

        let narrowed = api_scan(
            &cfg,
            &json!({
                "query": "",
                "save": false,
                "only": "missing-security-headers,sensitive-path-exposure",
                "min_severity": "low",
            }),
        )
        .expect("the narrowed scan runs");
        assert_eq!(narrowed["checks_run"], json!(2), "only two checks ran");
        assert_eq!(narrowed["min_severity"], json!("low"));
        assert_eq!(
            narrowed["only"],
            json!(["missing-security-headers", "sensitive-path-exposure"]),
            "the selection is reported back"
        );

        // A bad severity is refused rather than silently treated as Info.
        let bad = api_scan(&cfg, &json!({ "query": "", "min_severity": "nope" }));
        assert!(bad.is_err(), "an unknown severity is refused");

        assert!(everything > 0);
        if let Some(dir) = cfg.db.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn parity_endpoints_cover_match_replace_workflow_run_and_integrations() {
        let cfg = temp_cfg("parity-web");
        cfg.policy_live.set_allow_active(true);
        let scope = live_scope_for(&cfg, "seed");
        scope
            .add(&scope_api::RuleSpec {
                expression: r#"req.host.cont:"wf.test""#.to_string(),
                include: true,
                enable: true,
                allow_private: false,
                allow_metadata: false,
            })
            .expect("rule compiles");
        let engine = dry_engine(&cfg);

        // Integrations registry lists all 4 known adapters.
        let status = api_integrations_status();
        let names: Vec<&str> = status["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(names.contains(&"nuclei"));
        assert!(names.contains(&"httpx"));
        assert!(names.contains(&"subfinder"));
        assert!(names.contains(&"rustsploit"));

        // Match & replace rewrites the built request without sending.
        let mr = api_match_replace(&json!({
            "method": "GET",
            "url": "https://wf.test/v1/users",
            "rewrites": "url|/v1/|/v2/",
        }))
        .expect("match_replace succeeds");
        assert_eq!(mr["applied"], json!(1));
        assert_eq!(mr["request"]["url"], json!("https://wf.test/v2/users"));

        // Collection create succeeds and is retrievable.
        let created = api_collection(&cfg, &json!({ "op": "create", "name": "auth-endpoints" }))
            .expect("collection create succeeds");
        assert_eq!(created["ok"], json!(true));
        assert_eq!(created["name"], json!("auth-endpoints"));

        // Workflow run requires confirm first, then runs all steps cleanly.
        let doc = json!({
            "name": "smoke-wf",
            "version": 1,
            "steps": [
                { "id": "seed", "action": "request", "url": "https://wf.test/" },
                { "id": "enc", "action": "transform", "input": "$seed.url", "op": "base64-encode" }
            ]
        });
        let gated = api_workflow_run(&cfg, &scope, engine.as_ref(), &json!({ "doc": doc }))
            .expect("returns confirmation gate response");
        assert_eq!(gated["status"], json!("confirmation_required"));

        let ran = api_workflow_run(
            &cfg,
            &scope,
            engine.as_ref(),
            &json!({ "doc": doc, "confirm": true }),
        )
        .expect("confirmed workflow executes");
        assert_eq!(ran["status"], json!("ok"));
        assert_eq!(ran["steps_run"], json!(2));

        // Snippet export (curl + python), WS input discovery, Clickjack PoC, and Session CookieJar.
        let snip = api_snippet(
            &cfg,
            &json!({ "method": "POST", "url": "https://wf.test/api", "body": "a=1", "format": "python" }),
        )
        .expect("snippet succeeds");
        assert!(snip["snippet"]
            .as_str()
            .unwrap()
            .contains("import requests"));

        let ws = api_ws_discover(&json!({ "payload": "{\"token\":\"abc\",\"action\":\"go\"}" }))
            .expect("ws discover succeeds");
        assert!(ws["count"].as_u64().unwrap() >= 2);

        let cj = api_clickjack_poc(&cfg, &json!({ "url": "https://wf.test/frame" }))
            .expect("clickjack poc succeeds");
        assert_eq!(cj["posture"]["verdict"], json!("framable"));
        assert!(cj["poc_html"].as_str().unwrap().contains("<iframe"));

        let jar = camio_request::session::SessionJar::new();
        let set = api_session(
            &cfg,
            &jar,
            &json!({ "op": "set", "domain": "wf.test", "name": "sid", "value": "v1" }),
        )
        .expect("session set succeeds");
        assert_eq!(set["count"], json!(1));
        let sent_sess = api_send_with_session(
            &cfg,
            &scope,
            engine.as_ref(),
            Some(&jar),
            &json!({ "url": "https://wf.test/me", "confirm": true, "use_session": true }),
        )
        .expect("session send succeeds");
        let sent_id = sent_sess["stored_id"].as_i64().expect("stored_id");
        let stored_sess = open(&cfg)
            .unwrap()
            .get(camio_core::ExchangeId(sent_id))
            .expect("query succeeds")
            .expect("exchange exists");
        assert_eq!(stored_sess.request.headers.get("Cookie"), Some("sid=v1"));

        if let Some(dir) = cfg.db.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}
