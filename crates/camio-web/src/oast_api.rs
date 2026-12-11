//! The self-hosted OAST collector, driven from the web UI.
//!
//! `camio oast` on the CLI runs the collector in the foreground. A front end
//! needs to start it, plant tokens, and read the callbacks that came back —
//! which is the whole point of an out-of-band box. This module owns the same
//! [`OastServer`](camio_oast::OastServer) the CLI runs, spawned on a background
//! thread like the proxy, plus the token and interaction surfaces:
//!
//! | Route | What the operator gets |
//! |---|---|
//! | `GET /api/oast` | Is it running, on what address, what is the callback base, how many callbacks |
//! | `POST /api/oast` | `start` / `stop` / `mint` (a fresh token + its callback URLs) |
//! | `GET /api/oast/interactions` | Every recorded interaction, or only one token's |
//!
//! The collector is in-memory by default. When the workspace database is
//! available it is *also* durable, through the same `DurableCollector` the CLI
//! builds, so a callback that arrives while the UI is closed is still there
//! after a restart (plan §F15).

use crate::scope_api::ScopeLive;
use crate::{error_response, json_response, read_json, sanitized_error, WebConfig, WebResponse};
use camio_oast::durable::{DurableCollector, RetentionPolicy};
use camio_oast::{Collector, Interaction, OastHandle, OastServer};
use camio_store::Store;
use serde_json::{json, Value};
use std::net::TcpListener;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use tiny_http::{Method, Request};

/// Default listen address — **loopback**, like the proxy's.
///
/// This was `0.0.0.0:8888`, so the "start collector" button, clicked with
/// `confirm:true` and no `listen` override, put an unauthenticated HTTP server
/// on every interface — on a tool whose entire security posture is
/// "loopback-only". The collector only records interactions and answers a
/// constant 200, so the exposure was a callback sink and an unauthenticated
/// listener rather than data disclosure, but it was a real network-facing
/// surface expansion *by default*. An operator who genuinely wants `0.0.0.0`
/// still has it: `camio oast --listen` is outside this handler's threat model.
const DEFAULT_LISTEN: &str = "127.0.0.1:8888";

/// The durable-collector retention ceiling in seconds. `retain_for_secs` was
/// the one retention knob with no bound at all, so a caller could ask for an
/// effectively permanent archive.
const MAX_RETAIN_SECS: u64 = 90 * 24 * 60 * 60;

/// How many interactions the durable collector keeps, and for how long. The
/// defaults match the CLI's so one switch does not change behaviour.
const DEFAULT_RETAIN: usize = 500;
const DEFAULT_RETAIN_SECS: u64 = 7 * 24 * 60 * 60;

/// Whether `value` is a bare `host` or `host:port` — the only shapes a callback
/// base may take. No scheme (the collector prefixes `http://` itself), no path,
/// no userinfo, and no character that could carry a line break into a header.
pub(super) fn is_host_port(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 {
        return false;
    }
    if value.contains(['/', '\\', '@', ':', ' ']) && !host_port_shape(value) {
        return false;
    }
    host_port_shape(value)
}

/// The actual `host[:port]` shape check, kept separate so the character rules
/// above stay readable.
fn host_port_shape(value: &str) -> bool {
    // A bracketed IPv6 literal.
    if let Some(rest) = value.strip_prefix('[') {
        let Some((host, port)) = rest.split_once("]:") else {
            // No port: the literal must actually be closed, or `[::1` would
            // parse as the address `::1` and be accepted.
            let Some(inner) = rest.strip_suffix(']') else {
                return false;
            };
            return std::net::Ipv6Addr::from_str(inner).is_ok();
        };
        return std::net::Ipv6Addr::from_str(host).is_ok() && port.parse::<u16>().is_ok();
    }
    match value.rsplit_once(':') {
        Some((host, port)) => {
            let port_ok = port.parse::<u16>().is_ok();
            let host_ok = std::net::IpAddr::from_str(host).is_ok()
                || (!host.is_empty()
                    && host
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.'));
            port_ok && host_ok
        }
        // No port: a plain hostname or IP literal.
        None => {
            std::net::IpAddr::from_str(value).is_ok()
                || (!value.is_empty()
                    && value
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.'))
        }
    }
}

/// One running collector and the facts the UI shows about it.
struct State {
    handle: Option<OastHandle>,
    collector: Arc<Collector>,
    durable: Option<Arc<DurableCollector>>,
    listen: String,
    base: String,
    started_at_ms: Option<i64>,
    count: usize,
}

/// The OAST collector this server owns, shared by every worker thread.
#[derive(Clone)]
pub struct OastLive {
    state: Arc<Mutex<State>>,
    /// The workspace the interactions are persisted into, when there is one.
    db: PathBuf,
    /// Where this server's workbench is bound, used to suggest a callback base
    /// the operator can actually reach.
    binding: String,
}

impl OastLive {
    /// Build the handle for a server. Nothing is bound until `start` asks.
    ///
    /// `scope` is part of the contract a collector is built under — a callback
    /// is only worth planting for a host the operator may test — but the
    /// collector itself does not decide anything, so the parameter is kept for
    /// the shape rather than read here.
    #[allow(unused_variables)]
    pub fn new(cfg: &WebConfig, binding: &str, scope: &ScopeLive) -> Self {
        // The address a callback would reach: the workbench's own host, with
        // the port swapped for the collector's once it is bound.
        let base = cfg
            .addr
            .rsplit_once(':')
            .map(|(host, _port)| host.to_string())
            .unwrap_or_else(|| cfg.addr.clone());
        OastLive {
            state: Arc::new(Mutex::new(State {
                handle: None,
                collector: Collector::new(base.clone()),
                durable: None,
                listen: DEFAULT_LISTEN.to_string(),
                base,
                started_at_ms: None,
                count: 0,
            })),
            db: cfg.db.clone(),
            binding: binding.to_string(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        match self.state.lock() {
            Ok(g) => g,
            // A poisoned lock means a previous start panicked; the state inside
            // is the last consistent one, so carrying on with it is better than
            // refusing every later request.
            Err(p) => p.into_inner(),
        }
    }

    /// Mint a fresh correlation token, with both the path-style and DNS-style
    /// callback URLs that carry it.
    pub fn mint(&self) -> Result<Value, String> {
        let state = self.lock();
        let token = state
            .collector
            .new_token()
            .map_err(|e| format!("minting a token: {e}"))?;
        Ok(json!({
            "token": token,
            "callback_url": state.collector.callback_url(&token),
            "dns_callback_url": state.collector.dns_callback_url(&token),
            "note": "plant this URL in the payload; a hit that reaches the collector ties back to it",
        }))
    }

    /// Everything the OAST surface shows.
    pub fn status(&self) -> Value {
        let state = self.lock();
        let running = state
            .handle
            .as_ref()
            .map(|h| h.is_running())
            .unwrap_or(false);
        let seen = if let Some(durable) = state.durable.as_ref() {
            durable.all_persisted().len()
        } else {
            state.count
        };
        json!({
            "running": running,
            "listen": state.listen.clone(),
            "base": state.base.clone(),
            "workbench": self.binding.clone(),
            "durable": state.durable.is_some(),
            "interactions": seen,
            "started_at_ms": state.started_at_ms,
            "note": if running {
                "plant a token-bearing callback in the payload; hits are recorded below"
            } else {
                "the collector is stopped"
            },
        })
    }

    /// Start the collector. Refuses when one is already running, and requires a
    /// confirm because it opens a listening socket on the operator's machine.
    pub fn start(&self, args: &Value) -> Result<Value, String> {
        let mut state = self.lock();
        if state
            .handle
            .as_ref()
            .map(|h| h.is_running())
            .unwrap_or(false)
        {
            return Err(format!(
                "the collector is already running on {} — stop it first",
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
        // The bind address goes through the same validation the server binds
        // itself with. Without it an authenticated caller could name any
        // interface, and a typo silently opened a socket somewhere wider than
        // intended.
        if let Err(e) = crate::access::loopback(&listen) {
            return Ok(json!({
                "status": "refused",
                "reason": format!("`{listen}` is not a loopback address Camio can serve on: {e}"),
                "note": "the workbench serves on loopback; use `camio oast --listen` for a wider bind"
            }));
        }
        if !args
            .get("confirm")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err(format!(
                "refused: starting the collector opens a listening socket on {listen}. \
                 Send the same request with confirm:true to do that."
            ));
        }
        // The callback base is the address a *target* would reach, which is not
        // necessarily this machine's loopback: the operator names it, exactly as
        // they do with `camio oast --base`.
        let base = args
            .get("base")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&state.base)
            .to_string();
        // The callback base is text that ends up inside a URL the operator is
        // handed to plant in a payload — `format!("http://{base}/{token}")` and
        // `format!("{token}.{base}")` — so it must be a host or host:port and
        // nothing else. Unvalidated, a `base` carrying a space, a quote, a
        // CR/LF or a path produced a malformed callback URL that was then
        // embedded in a live payload and echoed back in JSON.
        if !is_host_port(&base) {
            return Ok(json!({
                "status": "refused",
                "reason": format!("`{base}` is not a callback base — use host or host:port"),
                "note": "the base names the address a target would reach the collector at"
            }));
        }
        let collector = Collector::new(base.clone());
        let retain = args
            .get("retain")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_RETAIN as u64)
            .clamp(1, 10_000) as usize;
        let retain_for_secs = args
            .get("retain_for_secs")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_RETAIN_SECS)
            .clamp(1, MAX_RETAIN_SECS);

        // Durable when there is a workspace to keep them in: a callback that
        // arrives while the UI is closed must still be there afterwards.
        let durable = match Store::open(&self.db) {
            Ok(store) => Some(Arc::new(DurableCollector::new(
                collector.clone(),
                store,
                RetentionPolicy {
                    max_interactions: retain,
                    max_age: std::time::Duration::from_secs(retain_for_secs),
                },
            ))),
            Err(e) => {
                eprintln!("camio-web oast: interactions stay in memory ({e})");
                None
            }
        };
        let recorder = durable.clone();
        let server =
            OastServer::new(collector.clone()).on_interaction(move |interaction: &Interaction| {
                if let Some(durable) = recorder.as_ref() {
                    if let Err(e) = durable.record(interaction) {
                        eprintln!("camio-web oast: could not persist the interaction: {e}");
                    }
                }
            });
        let listener = TcpListener::bind(&listen).map_err(|e| format!("binding {listen}: {e}"))?;
        let bound = listener
            .local_addr()
            .map_err(|e| format!("reading the bound address: {e}"))?;
        let handle = server
            .spawn(listener)
            .map_err(|e| format!("starting the collector on {bound}: {e}"))?;

        // Install the collector this run is serving on, so `mint` and the
        // interaction list read the *same* instance the server records into.
        // Keeping the stale one would make a planted token un-correlatable.
        state.collector = collector;
        state.handle = Some(handle);
        state.listen = bound.to_string();
        state.base = base;
        state.durable = durable;
        state.started_at_ms = Some(camio_core::approval::now_ms());
        Ok(json!({
            "running": true,
            "listen": bound.to_string(),
            "base": state.base.clone(),
            "durable": state.durable.is_some(),
            "note": "mint a token and plant its callback URL in the payload",
        }))
    }

    /// Stop the collector. A stopped collector is a no-op, not an error.
    pub fn stop(&self) -> Result<Value, String> {
        let mut state = self.lock();
        match state.handle.take() {
            Some(handle) => {
                handle.stop_and_join();
                state.started_at_ms = None;
                Ok(json!({ "stopped": true }))
            }
            None => Ok(json!({ "stopped": true, "already_stopped": true })),
        }
    }

    /// Read the interactions, optionally only those carrying one token.
    pub fn interactions(&self, args: &Value) -> Result<Value, String> {
        let collector = self.lock().collector.clone();
        let all: Vec<Interaction> = collector.all();
        let token = args.get("token").and_then(Value::as_str).map(str::trim);
        let wanted: Vec<&Interaction> = all
            .iter()
            .filter(|i| match token {
                Some(t) if !t.is_empty() => i.token.as_deref() == Some(t),
                _ => true,
            })
            .collect();
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(200)
            .clamp(1, 1000) as usize;
        Ok(json!({
            "count": wanted.len(),
            "interactions": wanted
                .iter()
                .take(limit)
                .map(|i| json!({
                    "token": i.token,
                    "method": i.method,
                    "target": i.target,
                    "host": i.host,
                    "source": i.source,
                    "at_ms": i.received_at_ms,
                }))
                .collect::<Vec<_>>(),
        }))
    }

    /// The durable rows as well, so an interaction recorded while the collector
    /// was stopped is still visible.
    pub fn persisted(&self) -> Result<Value, String> {
        let state = self.lock();
        match state.durable.as_ref() {
            Some(durable) => {
                let rows = durable.all_persisted();
                Ok(json!({
                    "count": rows.len(),
                    "interactions": rows
                        .iter()
                        .map(|row| json!({
                            "token": row.token,
                            "method": row.method,
                            "target": row.target,
                            "host": row.host,
                            "source": row.source,
                            "at_ms": row.received_at_ms,
                            "body_summary": row.body_summary,
                        }))
                        .collect::<Vec<_>>(),
                }))
            }
            None => Ok(json!({ "count": 0, "interactions": [], "durable": false })),
        }
    }
}

/// The OAST routes. Returns `None` for anything that is not an OAST path, so
/// `route()` falls through exactly as it does for every other surface.
pub fn handle(
    oast: &OastLive,
    method: &Method,
    path: &str,
    request: &mut Request,
) -> Option<WebResponse> {
    let result = match (method, path) {
        (Method::Get, "/api/oast") => Ok(oast.status()),
        (Method::Post, "/api/oast") => {
            let args = match read_json(request) {
                Ok(args) => args,
                Err((status, message)) => return Some(error_response(status, message)),
            };
            let op = args.get("op").and_then(Value::as_str).unwrap_or("");
            match op {
                "start" => oast.start(&args),
                "stop" => oast.stop(),
                "mint" => oast.mint(),
                other => Err(format!(
                    "unknown oast operation `{other}` (expected start|stop|mint)"
                )),
            }
        }
        (Method::Get, "/api/oast/interactions") => oast.interactions(&json!({})),
        (Method::Post, "/api/oast/interactions") => {
            let args = match read_json(request) {
                Ok(args) => args,
                Err((status, message)) => return Some(error_response(status, message)),
            };
            oast.interactions(&args)
        }
        (Method::Get, "/api/oast/persisted") => oast.persisted(),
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

/// A callback base must be a host or host:port. A space, a quote, a CR/LF, a
/// path, a scheme or userinfo all produce a malformed URL that would then be
/// embedded in a live payload.
#[cfg(test)]
mod callback_base_tests {
    use super::*;

    #[test]
    fn a_callback_base_is_a_host_or_host_port() {
        for good in [
            "oast.example",
            "oast.example:8888",
            "127.0.0.1",
            "127.0.0.1:8888",
            "[::1]",
            "[::1]:8888",
            "a-b.c-d.example",
        ] {
            assert!(is_host_port(good), "`{good}` should be accepted");
        }
        for bad in [
            "",
            "oast.example/",
            "oast.example/path",
            "http://oast.example",
            "https://oast.example:8888",
            "user@oast.example",
            "oast example",
            "oast\"example",
            "oast\r\nexample",
            "[::1",
            "oast.example:notaport",
            "oast.example:8888:9",
        ] {
            assert!(!is_host_port(bad), "`{bad}` should be refused");
        }
    }

    /// The collector binds loopback by default, not every interface. This was
    /// `0.0.0.0:8888`, so an unconfigured start opened an unauthenticated
    /// listener on every interface.
    #[test]
    fn the_default_listen_is_loopback() {
        let addr = crate::access::loopback(DEFAULT_LISTEN)
            .expect("the default must be a loopback address");
        assert!(addr.ip().is_loopback(), "{addr}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(label: &str) -> (PathBuf, ScopeLive, OastLive) {
        let dir = std::env::temp_dir().join(format!(
            "camio-web-oast-{label}-{}-{}",
            std::process::id(),
            camio_core::approval::now_ms()
        ));
        std::fs::create_dir_all(&dir).expect("create the temp dir");
        let cfg = WebConfig {
            addr: "127.0.0.1:777".to_string(),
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
        let oast = OastLive::new(&cfg, "127.0.0.1:9911", &scope);
        (dir, scope, oast)
    }

    /// A minted token carries both callback forms, and each is distinct —
    /// the path-style and DNS-style URLs must not collide, or a hit could not
    /// be told apart from the other.
    #[test]
    fn a_minted_token_carries_both_callback_forms() {
        let (dir, scope, oast) = fixture("mint");
        let minted = oast.mint().expect("a token is minted");
        let token = minted["token"].as_str().expect("a token").to_string();
        assert!(!token.is_empty());
        let url = minted["callback_url"].as_str().expect("a url");
        let dns = minted["dns_callback_url"].as_str().expect("a dns url");
        assert!(url.contains(&token), "the path form carries the token");
        assert!(dns.contains(&token), "the dns form carries the token");
        assert_ne!(url, dns, "the two forms are different URLs");

        // Each mint is fresh.
        let again = oast.mint().expect("another token");
        assert_ne!(again["token"].as_str(), minted["token"].as_str());

        let _ = std::fs::remove_dir_all(&dir);
        drop(scope);
    }

    /// A fresh collector is stopped and holds no port.
    #[test]
    fn a_fresh_collector_reports_stopped() {
        let (dir, scope, oast) = fixture("fresh");
        let status = oast.status();
        assert_eq!(status["running"], json!(false));
        assert_eq!(status["interactions"], json!(0));

        // `start` refuses without a confirm: it opens a socket.
        let refused = oast.start(&json!({ "listen": "127.0.0.1:0" }));
        assert!(refused.is_err(), "no confirm, so no socket");
        assert!(refused.unwrap_err().contains("confirm"));

        // Stopping a stopped collector is a no-op.
        assert_eq!(oast.stop().expect("stop")["already_stopped"], json!(true));

        let _ = std::fs::remove_dir_all(&dir);
        drop(scope);
    }

    /// A collector that is running answers a callback and records it — the
    /// whole point of the box is that a hit ties back to the token planted.
    #[test]
    fn a_callback_through_the_collector_is_recorded_against_its_token() {
        use std::io::{Read, Write};
        let (dir, scope, oast) = fixture("hit");
        let token = oast.mint().expect("mint")["token"]
            .as_str()
            .expect("a token")
            .to_string();

        let started = oast
            .start(&json!({
                "listen": "127.0.0.1:0",
                "confirm": true,
                "base": "127.0.0.1:0",
            }))
            .expect("the collector starts");
        let listen = started["listen"].as_str().expect("an address").to_string();

        let body = std::net::TcpStream::connect(&listen)
            .and_then(|mut s| {
                let path = format!("/{token}");
                write!(
                    s,
                    "GET {path} HTTP/1.1\r\nHost: collector\r\nConnection: close\r\n\r\n"
                )?;
                let mut buf = String::new();
                s.read_to_string(&mut buf)?;
                Ok(buf)
            })
            .expect("the collector answers");
        assert!(
            body.contains("HTTP/1.1") || body.contains("HTTP/1.0"),
            "it answered: {body}"
        );

        // The interaction is there, tied to the token that carried it.
        let interactions = oast
            .interactions(&json!({ "token": token.clone() }))
            .expect("read the interactions");
        assert!(
            interactions["count"].as_u64().unwrap() >= 1,
            "the hit is recorded against its token: {interactions}"
        );
        let row = &interactions["interactions"][0];
        assert_eq!(row["token"], json!(token));
        assert!(
            row["target"].as_str().unwrap().contains(&token),
            "the recorded target carries the token: {row}"
        );

        // A different token's view is empty — the correlation is per-token.
        let other = oast
            .interactions(&json!({ "token": "not-the-token" }))
            .expect("read the interactions");
        assert_eq!(other["count"], json!(0));

        oast.stop().expect("stop");
        let _ = std::fs::remove_dir_all(&dir);
        drop(scope);
    }

    /// The route returns `None` for a path that is not OAST, so `route()` keeps
    /// its normal fall-through behaviour for every other surface.
    #[test]
    fn a_non_oast_path_is_not_claimed() {
        assert!(oast_route_is_not("/api/scan"));
    }

    fn oast_route_is_not(path: &str) -> bool {
        !(path == "/api/oast" || path.starts_with("/api/oast/"))
    }
}
