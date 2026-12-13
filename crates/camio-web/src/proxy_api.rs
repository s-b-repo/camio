//! The intercepting proxy, driven from the web UI.
//!
//! `camio proxy` on the CLI runs the proxy in the foreground and Ctrl-C stops
//! it. A front end needs Start/Stop *and* a way to act on a held message, so
//! this module owns the same [`ProxyServer`] the CLI builds — engine forwarder,
//! SQLite sink, scope/policy rules — behind four extra endpoints:
//!
//! | Route | What the operator gets |
//! |---|---|
//! | `GET /api/proxy` | Is it running, on what address, with TLS interception and auto-scan how? |
//! | `POST /api/proxy` | `start` / `stop` / `intercept` (turn the held-message queue on or off) |
//! | `GET /api/proxy/queue` | The message currently parked, to look at |
//! | `POST /api/proxy/queue` | Forward it (edited or not) or drop it |
//! | `POST /api/proxy/ca` | `export` (the PEM to import into a trust store), `rotate`, `remove` |
//!
//! Nothing here is a second implementation of the proxy: it is the one
//! `ProxyServer`, spawned on a background thread with [`ProxyServer::spawn`],
//! which is what the handle is *for*. The scope the proxy decides with is the
//! same live scope the rest of this server uses, so a rule added in the Scope
//! surface takes effect on the next proxied request — not on a restart.
//!
//! Starting a proxy opens a *new listening socket* on the operator's machine,
//! which the CLI does implicitly (running the command *is* the decision). Over
//! HTTP that has to be explicit, so `start` requires `confirm: true`; every
//! other operation reflects a state the operator already created.

use crate::scope_api::ScopeLive;
use crate::{error_response, json_response, read_json, sanitized_error, WebConfig, WebResponse};
use camio_core::{Body, Header, HeaderList, HttpExchange, Policy, RuleSet};
use camio_proxy::{
    CertAuthority, EngineForwarder, ExchangeSink, Forwarder, Interceptor, ProxyHandle, ProxyServer,
    QueueInterceptor, RequestDecision, ResponseDecision,
};
use camio_store::Store;
use serde_json::{json, Value};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tiny_http::{Method, Request};

/// Default listen address when the operator does not name one — the same one
/// `camio proxy` uses.
const DEFAULT_LISTEN: &str = "127.0.0.1:8080";

/// One running proxy and the facts the UI shows about it.
struct State {
    handle: Option<ProxyHandle>,
    listen: String,
    tls_intercept: bool,
    auto_scan: bool,
    /// Always a `QueueInterceptor`, even when interception is off: the queue
    /// degrades to auto-forward (`set_active(false)`), so the UI can hold a
    /// message and then let traffic flow again without restarting the proxy.
    interceptor: Arc<QueueInterceptor>,
    intercept_active: bool,
    intercept_responses: bool,
    ca_dir: PathBuf,
    ca_name: String,
    started_at_ms: Option<i64>,
}

/// The proxy this server owns, shared by every worker thread.
///
/// Every field is behind an `Arc`, so cloning the handle is a pointer copy:
/// each of the server's workers carries the same proxy, exactly as it carries
/// the same scope and the same engine.
#[derive(Clone)]
pub struct ProxyLive {
    state: Arc<Mutex<State>>,
    /// The workspace the proxy captures into — the same database the history
    /// and findings surfaces read, so a proxied exchange is one click away.
    db: PathBuf,
    /// The profile the upstream engine impersonates.
    profile: camio_core::FingerprintProfile,
    /// The scope the proxy decides with, read per request like every other
    /// handler (never a snapshot).
    scope: ScopeLive,
}

impl ProxyLive {
    /// Build the handle for a server. Nothing is bound until `start` asks for
    /// it, so a workbench that never touches the Proxy surface holds no port.
    pub fn new(cfg: &WebConfig, scope: &ScopeLive) -> Self {
        ProxyLive {
            state: Arc::new(Mutex::new(State {
                handle: None,
                listen: DEFAULT_LISTEN.to_string(),
                tls_intercept: false,
                auto_scan: false,
                interceptor: Arc::new(QueueInterceptor::new()),
                intercept_active: false,
                intercept_responses: false,
                ca_dir: default_ca_dir(),
                ca_name: default_ca_name(),
                started_at_ms: None,
            })),
            db: cfg.db.clone(),
            profile: cfg.profile.clone(),
            scope: scope.clone(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        match self.state.lock() {
            Ok(g) => g,
            // A poisoned lock means a *previous* start panicked mid-update; the
            // state inside is the last consistent one, so carrying on with it
            // is better than refusing every later request.
            Err(p) => p.into_inner(),
        }
    }

    /// The intercept queue, for a test that needs to drive it exactly as the
    /// proxy's connection threads do. Not part of the HTTP surface.
    #[cfg(test)]
    pub(crate) fn interceptor_for_test(&self) -> Arc<QueueInterceptor> {
        self.lock().interceptor.clone()
    }

    /// Whether the proxy is running, and a handle to stop it if so.
    fn is_running(state: &State) -> bool {
        state
            .handle
            .as_ref()
            .map(|h| h.is_running())
            .unwrap_or(false)
    }

    /// Everything the Proxy surface shows, as JSON.
    pub fn status(&self) -> Value {
        let mut state = self.lock();
        let running = Self::is_running(&state);
        // A handle that has finished on its own (a bind failure, a panic in the
        // accept loop) is not a running proxy: clear it so the next start can
        // bind rather than reporting a stale address.
        if state.handle.is_some() && !running {
            state.handle = None;
            state.interceptor.set_active(false);
            state.intercept_active = false;
            state.started_at_ms = None;
        }
        json!({
            "running": running,
            "listen": state.listen.clone(),
            "tls_intercept": state.tls_intercept,
            "auto_scan": state.auto_scan,
            "intercept_active": state.interceptor.is_active(),
            "intercept_responses": state.intercept_responses,
            "pending": state.interceptor.pending_count(),
            "ca_dir": state.ca_dir.display().to_string(),
            "ca_name": state.ca_name.clone(),
            "ca_present": ca_present(&state.ca_dir),
            "started_at_ms": state.started_at_ms,
            "note": if running {
                "point your browser's HTTP and HTTPS proxy at this address"
            } else {
                "the proxy is stopped"
            },
        })
    }

    /// Start the proxy. Refuses (rather than silently rebinding) when one is
    /// already running.
    pub fn start(&self, args: &Value) -> Result<Value, String> {
        let mut state = self.lock();
        if Self::is_running(&state) {
            return Err(format!(
                "the proxy is already running on {} — stop it first",
                state.listen
            ));
        }
        let listen = args
            .get("listen")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_LISTEN)
            .to_string();
        let confirm = args
            .get("confirm")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !confirm {
            // The exact thing the operator is agreeing to: a new socket is
            // about to be opened on their machine.
            return Err(format!(
                "refused: starting the proxy opens a listening socket on {listen}. \
                 Send the same request with confirm:true to do that."
            ));
        }
        let tls_intercept = args
            .get("tls_intercept")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let auto_scan = args
            .get("auto_scan")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let intercept = args
            .get("intercept")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let intercept_responses = args
            .get("intercept_responses")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let rewrites = csv_list(crate::rewrite_arg(args));
        let upstream = args
            .get("upstream_proxy")
            .and_then(Value::as_str)
            .map(str::to_string)
            .filter(|s| !s.trim().is_empty());
        let rate_limit = args
            .get("rate_limit")
            .and_then(Value::as_f64)
            .filter(|r| *r > 0.0);

        let rules = parse_rewrites(&rewrites)?;
        let limiter = rate_limit.map(|rps| Arc::new(camio_core::RateLimiter::new(Some(rps), None)));

        // The scope and policy the proxy decides with, live: the same one every
        // other send path uses. The CLI's reading is kept here — starting a
        // proxy against an explicit scope is the session-level confirmation,
        // so relayed sends don't each need their own.
        let (scope, policy) = self.scope.with_scope(|live| {
            (
                live.clone(),
                Policy {
                    require_confirmation: false,
                    ..Policy::safe()
                },
            )
        });

        let config = camio_proxy::ProxyConfig {
            scope,
            policy,
            rules,
            tls_intercept,
            ws_rate_limit: limiter.clone(),
            ..camio_proxy::ProxyConfig::default()
        };

        let engine_forwarder = Arc::new(
            EngineForwarder::spawn_with_proxy(self.profile.clone(), upstream.clone())
                .map_err(|e| format!("{e}"))?,
        );
        let forwarder: Arc<dyn Forwarder> = match limiter {
            Some(limiter) => Arc::new(camio_proxy::RateLimitedForwarder::new(
                engine_forwarder,
                limiter,
            )),
            None => engine_forwarder,
        };
        let store =
            Store::open(&self.db).map_err(|e| format!("opening {}: {e}", self.db.display()))?;
        let sink = Arc::new(StoreSink::new(store, auto_scan));

        let listener = TcpListener::bind(&listen).map_err(|e| format!("binding {listen}: {e}"))?;
        let bound = listener
            .local_addr()
            .map_err(|e| format!("reading the bound address: {e}"))?;

        let interceptor = Arc::new(QueueInterceptor::new());
        interceptor.set_active(intercept);
        interceptor.set_intercept_responses(intercept_responses);
        let interceptor_trait: Arc<dyn Interceptor> = interceptor.clone();

        let mut server = ProxyServer::new(config, forwarder, sink, interceptor_trait);
        if tls_intercept {
            let ca = Arc::new(
                CertAuthority::load_or_create_named(&state.ca_dir, &state.ca_name)
                    .map_err(|e| format!("loading/creating the CA: {e}"))?,
            );
            server = server.with_ca(ca);
        }
        let handle = server
            .spawn(listener)
            .map_err(|e| format!("starting the proxy on {bound}: {e}"))?;

        state.handle = Some(handle);
        state.listen = bound.to_string();
        state.tls_intercept = tls_intercept;
        state.auto_scan = auto_scan;
        state.interceptor = interceptor;
        state.intercept_active = intercept;
        state.intercept_responses = intercept_responses;
        state.started_at_ms = Some(camio_core::approval::now_ms());
        Ok(json!({
            "running": true,
            "listen": bound.to_string(),
            "tls_intercept": tls_intercept,
            "auto_scan": auto_scan,
            "intercept_active": intercept,
            "note": "point your browser's HTTP and HTTPS proxy at this address",
        }))
    }

    /// Stop a running proxy. Stopping a stopped proxy is a no-op, not an error.
    pub fn stop(&self) -> Result<Value, String> {
        let mut state = self.lock();
        match state.handle.take() {
            Some(handle) => {
                let parked = state.interceptor.pending_count();
                handle.stop_and_join();
                state.interceptor.set_active(false);
                state.intercept_active = false;
                state.started_at_ms = None;
                Ok(json!({
                    "stopped": true,
                    "pending_at_stop": parked,
                    "note": "messages still parked were released unchanged",
                }))
            }
            None => Ok(json!({ "stopped": true, "already_stopped": true })),
        }
    }

    /// Turn interception on or off without restarting the proxy. The queue
    /// degrades to auto-forward, so a front end can hold traffic for a minute
    /// and then let it flow again.
    pub fn set_intercept(&self, args: &Value) -> Result<Value, String> {
        let mut state = self.lock();
        if !Self::is_running(&state) {
            return Err("the proxy is not running — start it first".to_string());
        }
        let active = args.get("active").and_then(Value::as_bool).unwrap_or(true);
        let responses = args.get("responses").and_then(Value::as_bool);
        state.interceptor.set_active(active);
        if let Some(on) = responses {
            state.interceptor.set_intercept_responses(on);
            state.intercept_responses = on;
        }
        state.intercept_active = active;
        Ok(json!({
            "intercept_active": state.interceptor.is_active(),
            "intercept_responses": state.intercept_responses,
            "pending": state.interceptor.pending_count(),
        }))
    }

    /// The message parked at the head of the queue, for display.
    pub fn queue_peek(&self) -> Result<Value, String> {
        let state = self.lock();
        let count = state.interceptor.pending_count();
        match state.interceptor.next_pending() {
            Some(pending) => Ok(json!({ "pending": pending_json(&pending), "count": count })),
            None => Ok(json!({ "pending": null, "count": count })),
        }
    }

    /// Forward (optionally edited) or drop the parked message.
    pub fn queue_resolve(&self, args: &Value) -> Result<Value, String> {
        let state = self.lock();
        let id = args
            .get("id")
            .and_then(Value::as_u64)
            .ok_or("id (integer) is required")?;
        let drop = args.get("drop").and_then(Value::as_bool).unwrap_or(false);
        let edit = args.get("edit").and_then(Value::as_object);

        // The parked message must still be parked: resolving an id that has
        // already been released (or that a timeout took) is a stale UI, not a
        // silent success.
        let Some(pending) = state.interceptor.next_pending() else {
            return Err("nothing is parked in the intercept queue".to_string());
        };
        if pending.id() != id {
            return Err(format!(
                "message #{id} is not the parked one (that is #{})",
                pending.id()
            ));
        }

        match pending {
            camio_proxy::Pending::Request { request, .. } => {
                if drop {
                    state.interceptor.resolve_request(id, RequestDecision::Drop);
                    return Ok(json!({ "resolved": id, "action": "drop" }));
                }
                let mut outgoing = request;
                apply_edit(&mut outgoing, edit);
                state
                    .interceptor
                    .resolve_request(id, RequestDecision::Forward(outgoing));
                Ok(json!({ "resolved": id, "action": "forward" }))
            }
            camio_proxy::Pending::Response { response, .. } => {
                if drop {
                    state
                        .interceptor
                        .resolve_response(id, ResponseDecision::Drop);
                    return Ok(json!({ "resolved": id, "action": "drop" }));
                }
                state
                    .interceptor
                    .resolve_response(id, ResponseDecision::Forward(response));
                Ok(json!({ "resolved": id, "action": "forward" }))
            }
        }
    }

    /// CA operations: `export` (the PEM to import), `rotate`, `remove`.
    pub fn ca(&self, args: &Value) -> Result<Value, String> {
        let state = self.lock();
        let op = args
            .get("op")
            .and_then(Value::as_str)
            .ok_or("missing `op` (export|rotate|remove)")?;
        match op {
            "export" => {
                let ca = CertAuthority::load_or_create_named(&state.ca_dir, &state.ca_name)
                    .map_err(|e| format!("{e}"))?;
                Ok(json!({
                    "pem": ca.ca_cert_pem(),
                    "ca_dir": state.ca_dir.display().to_string(),
                    "import_hint": "import this into your browser/OS trust store, then enable TLS interception",
                }))
            }
            "rotate" => {
                // A running proxy keeps minting leaves as the identity it was
                // built with, so rotating under it would split the chain.
                if Self::is_running(&state) {
                    return Err(
                        "stop the proxy before rotating the CA: a running proxy keeps minting \
                         leaves as the old identity"
                            .to_string(),
                    );
                }
                CertAuthority::rotate(&state.ca_dir, &state.ca_name).map_err(|e| format!("{e}"))?;
                Ok(json!({
                    "rotated": true,
                    "note": "anything that imported the old CA must import this one",
                }))
            }
            "remove" => {
                if Self::is_running(&state) {
                    return Err(
                        "stop the proxy before removing the CA: a running TLS-intercepting \
                         proxy needs one"
                            .to_string(),
                    );
                }
                let removed = CertAuthority::remove(&state.ca_dir).map_err(|e| format!("{e}"))?;
                Ok(json!({ "removed": removed }))
            }
            other => Err(format!(
                "unknown CA operation `{other}` (expected export|rotate|remove)"
            )),
        }
    }
}

/// One parked message as JSON, for the intercept pane.
fn pending_json(pending: &camio_proxy::Pending) -> Value {
    match pending {
        camio_proxy::Pending::Request { id, request } => json!({
            "id": id,
            "kind": "request",
            "method": request.method,
            "url": request.url,
            "headers": headers_json(&request.headers),
            "body": request.body.as_text(),
        }),
        camio_proxy::Pending::Response {
            id,
            request,
            response,
        } => json!({
            "id": id,
            "kind": "response",
            "for": request.url,
            "status": response.status,
            "headers": headers_json(&response.headers),
            "body": response.body.as_text(),
        }),
    }
}

fn headers_json(headers: &HeaderList) -> Vec<Value> {
    headers
        .0
        .iter()
        .map(|h| json!([h.name, h.value]))
        .collect::<Vec<_>>()
}

/// Apply an operator edit to a parked request. Only the fields present are
/// changed, so a partial edit cannot blank the rest of the request.
fn apply_edit(req: &mut camio_core::HttpRequest, edit: Option<&serde_json::Map<String, Value>>) {
    let Some(edit) = edit else { return };
    if let Some(method) = edit.get("method").and_then(Value::as_str) {
        if !method.trim().is_empty() {
            req.method = method.trim().to_string();
        }
    }
    if let Some(url) = edit.get("url").and_then(Value::as_str) {
        if !url.trim().is_empty() {
            req.url = url.trim().to_string();
        }
    }
    if let Some(body) = edit.get("body").and_then(Value::as_str) {
        req.body = Body::from_text(body);
    }
    if let Some(headers) = edit.get("headers").and_then(Value::as_array) {
        // `"Name: value"` lines, matching the header grammar the rest of Camio
        // parses. A malformed line is skipped rather than poisoning the send.
        let mut parsed: Vec<Header> = Vec::new();
        for h in headers {
            let Some(line) = h.as_str() else { continue };
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let name = name.trim();
            if !name.is_empty() {
                parsed.push(Header::new(name.to_string(), value.trim().to_string()));
            }
        }
        if !parsed.is_empty() {
            req.headers = HeaderList(parsed);
        }
    }
}

/// Parse the rewrite specs for a proxy start. The grammar is shared with the
/// Repeater (`/api/send`) through the one parser in the crate root, so a rule
/// that works in one place means the same thing in the other.
fn parse_rewrites(specs: &[String]) -> Result<RuleSet, String> {
    crate::parse_rewrite_specs(specs)
}

/// Split a comma-separated list, dropping empty entries and trimming each.
fn csv_list(value: Option<&str>) -> Vec<String> {
    value
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// The CA common name the proxy mints with — the same neutral default the CLI
/// uses, so a certificate minted from the UI does not announce itself any
/// differently than one minted from the command line.
fn default_ca_name() -> String {
    camio_proxy::DEFAULT_CA_COMMON_NAME.to_string()
}

/// The XDG config directory the proxy CA lives in — the same one the CLI uses,
/// so a CA exported from either lands in one place.
fn default_ca_dir() -> PathBuf {
    // audit-allow: B4
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        return PathBuf::from(xdg).join("camio");
    }
    // audit-allow: B4
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".config").join("camio");
    }
    PathBuf::from("camio-ca")
}

/// Whether a CA has already been minted in this directory.
fn ca_present(dir: &Path) -> bool {
    dir.join("camio-ca.pem").is_file() && dir.join("camio-ca.key").is_file()
}

/// Capture each proxied exchange into the workspace store, optionally running
/// the passive scanner on in-scope traffic — the same sink the CLI's
/// `camio proxy` builds, minus its chatter (this one runs behind a UI that has
/// its own progress surfaces).
struct StoreSink {
    store: Mutex<Store>,
    auto_scan: bool,
}

impl StoreSink {
    fn new(store: Store, auto_scan: bool) -> Self {
        StoreSink {
            store: Mutex::new(store),
            auto_scan,
        }
    }
}

impl ExchangeSink for StoreSink {
    fn record(&self, exchange: &HttpExchange) {
        let mut store = match self.store.lock() {
            Ok(s) => s,
            // Capture must never abort request handling; a poisoned mutex is
            // reported and this one exchange is dropped.
            Err(_) => {
                eprintln!("camio-web proxy: capture skipped — store mutex poisoned");
                return;
            }
        };
        let id = match store.insert(exchange) {
            Ok(id) => id,
            Err(e) => {
                eprintln!("camio-web proxy: capture store error: {e}");
                return;
            }
        };
        // Only IN-SCOPE traffic is ever tested. Out-of-scope exchanges are
        // recorded above but never scanned.
        if self.auto_scan
            && exchange.scope == Some(camio_core::ScopeDecision::InScope)
            && exchange.response.is_some()
        {
            // Stamp the stored id so a finding links to real evidence.
            let mut scanned = exchange.clone();
            scanned.id = id;
            let found = camio_scan::scan_exchange(&scanned);
            if !found.is_empty() {
                if let Err(e) = store.insert_findings(&found) {
                    eprintln!("camio-web proxy: finding store error: {e}");
                }
            }
        }
    }
}

/// The proxy routes. Returns `None` when the path is not a proxy route, so
/// `route()` falls through to the generic dispatcher exactly as it does for
/// every other surface.
pub fn handle(
    proxy: &ProxyLive,
    method: &Method,
    path: &str,
    request: &mut Request,
) -> Option<WebResponse> {
    let result = match (method, path) {
        (Method::Get, "/api/proxy") => Ok(proxy.status()),
        (Method::Post, "/api/proxy") => {
            let args = match read_json(request) {
                Ok(args) => args,
                Err((status, message)) => return Some(error_response(status, message)),
            };
            let op = args.get("op").and_then(Value::as_str).unwrap_or("");
            match op {
                "start" => proxy.start(&args),
                "stop" => proxy.stop(),
                "intercept" => proxy.set_intercept(&args),
                other => Err(format!(
                    "unknown proxy operation `{other}` (expected start|stop|intercept)"
                )),
            }
        }
        (Method::Get, "/api/proxy/queue") => proxy.queue_peek(),
        (Method::Post, "/api/proxy/queue") => {
            let args = match read_json(request) {
                Ok(args) => args,
                Err((status, message)) => return Some(error_response(status, message)),
            };
            proxy.queue_resolve(&args)
        }
        (Method::Post, "/api/proxy/ca") => {
            let args = match read_json(request) {
                Ok(args) => args,
                Err((status, message)) => return Some(error_response(status, message)),
            };
            proxy.ca(&args)
        }
        _ => return None,
    };
    Some(match result {
        Ok(value) => json_response(&value),
        Err(e) => {
            eprintln!("api error on {path}: {e}");
            error_response(400, sanitized_error(&e))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrite_specs_are_parsed_and_refused_with_a_reason() {
        let set = parse_rewrites(&[
            "header=User-Agent|curl|Mozilla/5.0".to_string(),
            "resp-header=Content-Security-Policy|*|".to_string(),
            "url|http://|https://".to_string(),
        ])
        .expect("three good rules");
        assert_eq!(set.len(), 3);

        let bad = parse_rewrites(&["nonsense".to_string()])
            .expect_err("a spec without the two bars is not a rule");
        assert!(
            bad.contains("PART|FIND|REPLACE"),
            "the reason is stated: {bad}"
        );
    }

    /// A target with no header name is refused: `header=` would otherwise
    /// become a rule that matches a header that cannot exist.
    #[test]
    fn a_rewrite_target_says_which_one_it_meant() {
        use camio_core::MatchTarget;
        assert!(matches!(
            crate::parse_rewrite_target("url").expect("url"),
            MatchTarget::Url
        ));
        assert!(crate::parse_rewrite_target("wat").is_err());
        assert!(crate::parse_rewrite_target("header=").is_err());
        assert!(matches!(
            crate::parse_rewrite_target("HEADER=X-Test").expect("case-insensitive target"),
            MatchTarget::RequestHeader(name) if name == "X-Test"
        ));
    }

    /// The queue's edit is partial by design: naming only the method must not
    /// blank the URL, the headers or the body.
    #[test]
    fn an_edit_changes_only_what_it_names() {
        let mut req = camio_core::HttpRequest::get("https://example.test/a");
        req.headers = HeaderList(vec![Header::new(
            "Accept".to_string(),
            "text/html".to_string(),
        )]);
        let original_headers = req.headers.0.len();

        let edit = json!({ "method": "POST" });
        apply_edit(&mut req, edit.as_object());

        assert_eq!(req.method, "POST");
        assert_eq!(req.url, "https://example.test/a");
        assert_eq!(req.headers.0.len(), original_headers);
    }

    #[test]
    fn an_empty_method_does_not_overwrite_the_real_one() {
        let mut req = camio_core::HttpRequest::get("https://example.test/a");
        let edit = json!({ "method": "   " });
        apply_edit(&mut req, edit.as_object());
        assert_eq!(req.method, "GET", "a blank edit leaves the method alone");
    }

    /// A header list replaces the whole header list — but only when at least
    /// one line parsed, so an all-garbage edit leaves the original intact.
    #[test]
    fn a_header_edit_replaces_only_valid_lines() {
        let mut req = camio_core::HttpRequest::get("https://example.test/a");
        req.headers = HeaderList(vec![Header::new(
            "Accept".to_string(),
            "text/html".to_string(),
        )]);

        let edit = json!({ "headers": ["X-See: 1", "nonsense-without-a-colon"] });
        apply_edit(&mut req, edit.as_object());
        assert_eq!(req.headers.0.len(), 1);
        assert_eq!(req.headers.0[0].name, "X-See");

        let garbage = json!({ "headers": ["nope", "also-nope"] });
        apply_edit(&mut req, garbage.as_object());
        assert_eq!(
            req.headers.0.len(),
            1,
            "an all-garbage edit leaves the headers alone"
        );
    }

    #[test]
    fn a_body_edit_is_optional() {
        let mut req = camio_core::HttpRequest::get("https://example.test/a");
        assert!(req.body.is_empty());
        let edit = json!({ "body": "id=1" });
        apply_edit(&mut req, edit.as_object());
        assert_eq!(req.body.as_text(), "id=1");
    }

    /// The CA directory is derived from the environment, and the probe matches
    /// the filenames the CLI writes.
    #[test]
    fn ca_presence_is_probed_by_the_files_it_writes() {
        let dir = std::env::temp_dir().join(format!(
            "camio-web-ca-{}-{}",
            std::process::id(),
            camio_core::approval::now_ms()
        ));
        std::fs::create_dir_all(&dir).expect("create the temp dir");
        assert!(!ca_present(&dir), "an empty directory has no CA");
        std::fs::write(dir.join("camio-ca.pem"), b"cert").expect("write the cert");
        assert!(
            !ca_present(&dir),
            "a cert alone is not a CA: the private key must be there too"
        );
        std::fs::write(dir.join("camio-ca.key"), b"key").expect("write the key");
        assert!(ca_present(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A proxy that was never started reports stopped, with nothing bound —
    /// a workbench that never opens the Proxy surface holds no port.
    #[test]
    fn a_fresh_proxy_reports_stopped_and_holds_no_port() {
        let dir = std::env::temp_dir().join(format!(
            "camio-web-proxy-{}-{}",
            std::process::id(),
            camio_core::approval::now_ms()
        ));
        std::fs::create_dir_all(&dir).expect("create the temp dir");
        let cfg = WebConfig {
            addr: "127.0.0.1:0".to_string(),
            db: dir.join("ws.db"),
            profile: camio_core::FingerprintProfile::new("test", "135.0"),
            scope: camio_core::Scope::new(),
            policy: camio_core::Policy::default(),
            policy_live: std::sync::Arc::new(crate::PolicyLive::new(camio_core::Policy::default())),
            profiles_root: dir.join("profiles"),
            plugins_dir: dir.join("plugins"),
            install_root: dir.join("camoufox"),
        };
        let scope = ScopeLive::load(
            &cfg.scope,
            Arc::new(crate::scope_api::JsonFileStore::beside_db(&cfg.db)),
        )
        .expect("the scope loads");
        let proxy = ProxyLive::new(&cfg, &scope);

        let status = proxy.status();
        assert_eq!(status["running"], json!(false));
        assert_eq!(status["listen"], json!(DEFAULT_LISTEN));
        assert!(!proxy.status()["ca_present"].as_bool().unwrap());

        // Nothing parked, so a resolve is refused rather than silently dropped.
        assert!(proxy.queue_peek().expect("peek").is_object());
        let err = proxy
            .queue_resolve(&json!({ "id": 1 }))
            .expect_err("an empty queue has nothing to resolve");
        assert!(err.contains("nothing is parked"), "named: {err}");

        // Stopping a stopped proxy is a no-op.
        let stopped = proxy.stop().expect("stop");
        assert_eq!(stopped["already_stopped"], json!(true));

        // `intercept` needs a running proxy.
        let intercept = proxy.set_intercept(&json!({ "active": true }));
        assert!(intercept.is_err(), "intercept needs a running proxy");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A loopback origin server that answers "hello", standing in for the
    /// authorized target a browser would be pointed at.
    fn echo_origin() -> (String, std::thread::JoinHandle<()>) {
        let server = Arc::new(tiny_http::Server::http("127.0.0.1:0").expect("bind the origin"));
        let addr = server.server_addr();
        let handle = std::thread::spawn(move || {
            while let Ok(request) = server.recv() {
                let _ = request.respond(
                    tiny_http::Response::from_string("hello from the origin").with_status_code(200),
                );
            }
        });
        (format!("http://{addr}"), handle)
    }

    /// `start` refuses without a confirm, and a confirm admits the same request.
    /// Starting a proxy opens a *new listening socket*, so "off by default"
    /// here is not politeness — it is the difference between a session that
    /// serves on loopback and one that also serves a proxy port.
    #[test]
    fn start_refuses_without_a_confirm_and_then_starts() {
        let (dir, scope, proxy) = proxy_fixture("start-confirm");

        let refused = proxy
            .start(&json!({ "listen": "127.0.0.1:0" }))
            .expect_err("no confirm, so no socket");
        assert!(
            refused.contains("confirm"),
            "the refusal says what to send back: {refused}"
        );

        let started = proxy
            .start(&json!({ "listen": "127.0.0.1:0", "confirm": true }))
            .expect("a confirmed start binds a port");
        assert_eq!(started["running"], json!(true));
        let listen = started["listen"].as_str().expect("an address").to_string();

        // A second start while one is running is refused rather than rebinding.
        let twice = proxy
            .start(&json!({ "listen": "127.0.0.1:0", "confirm": true }))
            .expect_err("already running");
        assert!(twice.contains("already running"), "named: {twice}");

        // Status agrees, and the port is really bound.
        let status = proxy.status();
        assert_eq!(status["running"], json!(true));
        assert_eq!(status["listen"], json!(listen));
        assert!(status["ca_present"].is_boolean());

        proxy.stop().expect("stop");
        assert_eq!(proxy.status()["running"], json!(false));
        let _ = std::fs::remove_dir_all(&dir);
        drop(scope);
    }

    /// The full path end to end: a browser's plain-HTTP request goes into the
    /// proxy, out through the matched engine, and into the store — which is the
    /// whole reason this surface exists. Loopback needs `allow_private`,
    /// because the SSRF guard blocks it by default.
    #[test]
    fn a_request_through_the_proxy_is_captured_into_the_store() {
        let (origin, origin_thread) = echo_origin();
        let (dir, scope, proxy) = proxy_fixture("proxy-e2e");

        scope
            .add(&crate::scope_api::RuleSpec {
                expression: r#"req.host.cont:"127.0.0.1""#.to_string(),
                include: true,
                enable: true,
                allow_private: true,
                allow_metadata: false,
            })
            .expect("the expression compiles");

        let started = proxy
            .start(&json!({
                "listen": "127.0.0.1:0",
                "confirm": true,
                "auto_scan": false,
            }))
            .expect("the proxy starts");
        let proxy_addr = started["listen"].as_str().expect("an address").to_string();

        // Speak proxy HTTP/1.1 to it, the way a browser does.
        let body = std::net::TcpStream::connect(&proxy_addr)
            .and_then(|mut s| {
                use std::io::{Read, Write};
                write!(
                    s,
                    "GET {origin}/a HTTP/1.1\r\nHost: {origin}\r\nConnection: close\r\n\r\n"
                )?;
                let mut buf = String::new();
                s.read_to_string(&mut buf)?;
                Ok(buf)
            })
            .expect("the proxy answers");
        assert!(body.contains("hello from the origin"), "got: {body}");

        // The exchange is in the store, tagged by the proxy.
        let store = camio_store::Store::open(dir.join("ws.db")).expect("open the store");
        let all = camio_core::Query::compile("").expect("an empty filter matches everything");
        let page = store.history_page(&all, None, 50).expect("read history");
        assert!(
            page.exchanges.iter().any(|row| row.url.contains("/a")),
            "the proxied exchange is captured: {:?}",
            page.exchanges
                .iter()
                .map(|r| r.url.clone())
                .collect::<Vec<_>>()
        );

        proxy.stop().expect("stop");
        let _ = std::fs::remove_dir_all(&dir);
        drop(scope);
        drop(origin_thread);
    }

    /// A parked message is the whole intercept workflow: hold it, look at it,
    /// edit it, forward it. Without this the queue is an endpoint with no
    /// proof it works.
    #[test]
    fn a_parked_message_can_be_inspected_edited_and_forwarded() {
        let (dir, scope, proxy) = proxy_fixture("queue-flow");
        let queue = proxy.interceptor_for_test();

        // Park a request by driving the interceptor the way the proxy does.
        let parked = std::thread::spawn({
            let queue = queue.clone();
            move || {
                let req = camio_core::HttpRequest::get("https://target.test/item?id=1");
                queue.on_request(req)
            }
        });

        // Wait for it to appear, then peek, edit, and resolve.
        let mut seen = None;
        for _ in 0..200 {
            if let Ok(value) = proxy.queue_peek() {
                if value["pending"].is_object() {
                    seen = Some(value);
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let peeked = seen.expect("the parked message shows up");
        assert_eq!(peeked["pending"]["kind"], json!("request"));
        assert_eq!(peeked["count"], json!(1));

        let id = peeked["pending"]["id"].as_u64().expect("an id");
        // Resolving an id that is not the parked one is refused.
        let stale = proxy.queue_resolve(&json!({ "id": id + 99 }));
        assert!(stale.is_err(), "a stale id is refused");

        let resolved = proxy
            .queue_resolve(&json!({ "id": id, "edit": { "method": "POST" } }))
            .expect("the parked message is resolved");
        assert_eq!(resolved["action"], json!("forward"));
        assert_eq!(proxy.queue_peek().expect("peek")["pending"], json!(null));

        // The decision the interceptor returned carries the edit.
        let decision = parked.join().expect("the interceptor returns");
        match decision {
            camio_proxy::RequestDecision::Forward(req) => {
                assert_eq!(req.method, "POST");
                assert_eq!(req.url, "https://target.test/item?id=1");
            }
            camio_proxy::RequestDecision::Drop => panic!("we forwarded, not dropped"),
        }

        let _ = std::fs::remove_dir_all(&dir);
        drop(scope);
    }

    /// A shared fixture: a temp workspace, a live scope over it, and a fresh
    /// proxy that owns it.
    fn proxy_fixture(label: &str) -> (PathBuf, ScopeLive, ProxyLive) {
        let dir = std::env::temp_dir().join(format!(
            "camio-web-proxy-{label}-{}-{}",
            std::process::id(),
            camio_core::approval::now_ms()
        ));
        std::fs::create_dir_all(&dir).expect("create the temp dir");
        let cfg = WebConfig {
            addr: "127.0.0.1:0".to_string(),
            db: dir.join("ws.db"),
            profile: camio_core::FingerprintProfile::new("test", "135.0"),
            scope: camio_core::Scope::new(),
            policy: camio_core::Policy::default(),
            policy_live: std::sync::Arc::new(crate::PolicyLive::new(camio_core::Policy::default())),
            profiles_root: dir.join("profiles"),
            plugins_dir: dir.join("plugins"),
            install_root: dir.join("camoufox"),
        };
        let scope = ScopeLive::load(
            &cfg.scope,
            Arc::new(crate::scope_api::JsonFileStore::beside_db(&cfg.db)),
        )
        .expect("the scope loads");
        let proxy = ProxyLive::new(&cfg, &scope);
        (dir, scope, proxy)
    }
}
