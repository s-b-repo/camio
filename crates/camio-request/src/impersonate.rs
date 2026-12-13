//! The real fingerprint-matched backend: a BoringSSL-based HTTP client whose
//! TLS/JA3/JA4 and HTTP/2 fingerprint impersonates the browser (plan §6.2).
//!
//! Built on [`wreq`] (the maintained successor to the `rquest` crate the plan
//! names) with `wreq-util` emulation presets. The emulation preset is chosen
//! from the profile's Firefox major version; Camoufox can be newer than the
//! newest available preset, in which case the newest is used and the gap is
//! surfaced as a parity note (plan §6.3: **stale = detectable**, so we never
//! hide it).
//!
//! Header order and casing are preserved on the wire via `wreq`'s
//! `OrigHeaderMap` (plan §6.1 item 3): we send exactly the headers
//! [`prepare_request`](crate::engine::prepare_request) produced, in order, and
//! disable the client's own default-header injection.
//!
//! Two enforcement hooks are optional fields rather than built-in behaviour,
//! because this engine also serves manual Replay and other paths where neither
//! applies; when a caller attaches one, the send path honours it:
//!
//! * [`ConnectGuard`](crate::connect_guard::ConnectGuard) — the destination is
//!   re-resolved and re-validated at connect time and the connection is
//!   **pinned** to the validated address, so the address checked is the address
//!   connected to (plan §F02: no DNS-rebinding window).
//! * [`BudgetLedger`](crate::budget::BudgetLedger) — one request is charged
//!   **before** it is sent (plan §F02, §4.3: an exhausted budget produces zero
//!   requests, not one more).

/// Hard cap on a buffered response body (64 MiB). A timeout bounds time, not
/// size; without this a hostile or compromised target could stream gigabytes
/// inside the request deadline and OOM the workbench (plan §16: "bounded
/// response handling").
const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

use crate::budget::{BudgetLedger, SharedBudget};
use crate::connect_guard::{ConnectGuard, ValidatedTarget};
use crate::engine::{prepare_request, RequestEngine, RequestError};
use crate::spec::FingerprintSpec;
use camio_core::{
    Body as CoreBody, HeaderList, HttpExchange, HttpRequest, HttpResponse, HttpVersion, Source,
    Timings,
};
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use wreq::header::OrigHeaderMap;
use wreq::redirect::Policy;
use wreq::{Client, Method, Version};
use wreq_util::{Emulation, Profile};

/// The destination a cached pinned client belongs to.
///
/// The addresses are part of the key, so a *changed* answer — which is what a
/// rebinding attempt produces — builds a new client instead of reusing a pin
/// that was validated for the previous answer.
#[derive(Clone, PartialEq, Eq)]
struct PinnedKey {
    host: String,
    port: u16,
    addrs: Vec<IpAddr>,
}

/// A client pinned to one exact set of addresses.
///
/// The cache exists so a campaign does not rebuild a TLS-capable client per
/// request; correctness comes from the key, which is the whole destination.
struct PinnedClient {
    key: PinnedKey,
    client: Client,
}

/// A sending engine that reproduces the browser's fingerprint.
pub struct ImpersonatingEngine {
    spec: FingerprintSpec,
    rt: tokio::runtime::Runtime,
    client: Client,
    /// The emulation preset actually applied (e.g. `firefox/151`), which can lag
    /// the browser's real version.
    preset_label: String,
    /// True when the preset version matches the browser major exactly.
    exact_preset: bool,
    /// The emulation preset to re-apply when a pinned client is built.
    emulation: Profile,
    /// The upstream proxy URL to re-apply when a pinned client is built.
    upstream_proxy: Option<String>,
    /// Optional connect-time destination guard (plan §F02).
    connect_guard: Option<ConnectGuard>,
    /// The client currently pinned to the last validated destination, rebuilt
    /// whenever that destination's addresses change.
    pinned: Mutex<Option<PinnedClient>>,
    /// Optional per-run budget (plan §F02), shared with every other sender of
    /// the same run.
    budget: Option<SharedBudget>,
}

impl ImpersonatingEngine {
    pub fn new(spec: FingerprintSpec) -> Result<Self, RequestError> {
        Self::new_with_proxy(spec, None)
    }

    /// Build the engine, optionally routing all outbound traffic through an
    /// upstream proxy (e.g. `http://127.0.0.1:8080` to chain through Burp/ZAP, or
    /// a `socks5://…` URL with the `socks` feature). The fingerprint is unchanged — the
    /// upstream proxy only changes the egress path.
    pub fn new_with_proxy(
        spec: FingerprintSpec,
        upstream_proxy: Option<&str>,
    ) -> Result<Self, RequestError> {
        let (profile, preset_major) = pick_firefox_emulation(spec.major_version);
        let exact_preset = preset_major == spec.major_version;
        let preset_label = format!("firefox/{preset_major}");

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| RequestError::Unavailable(format!("tokio runtime: {e}")))?;

        let client = build_client(profile, upstream_proxy, None)?;

        Ok(ImpersonatingEngine {
            spec,
            rt,
            client,
            preset_label,
            exact_preset,
            emulation: profile,
            upstream_proxy: upstream_proxy.map(str::to_string),
            // Both hooks are attached afterwards: they are opt-in per run, not
            // per engine, and a manual Replay needs neither.
            connect_guard: None,
            pinned: Mutex::new(None),
            budget: None,
        })
    }

    /// Attach a per-run budget (plan §F02).
    ///
    /// The ledger is **shared**: hand the same [`SharedBudget`] to every engine
    /// and task of a run so one budget bounds the whole run rather than one
    /// engine (plan §4.3: shared rates and limits across simultaneous native and
    /// external jobs).
    pub fn with_budget(mut self, budget: SharedBudget) -> Self {
        self.budget = Some(budget);
        self
    }

    /// Attach a connect-time destination guard (plan §F02).
    ///
    /// From here on, every send re-resolves the destination immediately before
    /// connecting, refuses private/loopback/blocked addresses even when the
    /// hostname was in scope, and pins the connection to the addresses it
    /// validated.
    pub fn with_connect_guard(mut self, guard: ConnectGuard) -> Self {
        self.connect_guard = Some(guard);
        self
    }

    /// The budget this engine charges, if one is attached.
    pub fn budget_ledger(&self) -> Option<&BudgetLedger> {
        self.budget.as_deref()
    }

    /// The connect-time guard this engine enforces, if one is attached.
    pub fn connect_guard(&self) -> Option<&ConnectGuard> {
        self.connect_guard.as_ref()
    }

    /// The client to use for one send: the pinned client when a guard is
    /// attached, otherwise the engine's shared client.
    ///
    /// Pinning is not a caching nicety — it is what makes the guard meaningful.
    /// A transport that re-resolves on its own could pick a different answer
    /// than the one just validated, which re-opens the rebinding window one
    /// layer down (plan §F02). So the client is built with a DNS override for the
    /// validated addresses of *this* destination, and the override is keyed on
    /// the addresses, so a changed answer cannot reuse a stale pin.
    fn client_for(&self, target: &ValidatedTarget) -> Result<Client, RequestError> {
        let key = PinnedKey {
            host: target.host.clone(),
            port: target.port,
            addrs: target.addrs.clone(),
        };
        // Poison recovery is deliberate here: this is a pure cache of clients,
        // not a safety counter, and a panic in one task must not make every
        // later send refuse. A stale entry cannot survive the key comparison.
        let mut slot = self
            .pinned
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(pinned) = &*slot {
            if pinned.key == key {
                return Ok(pinned.client.clone());
            }
        }
        let client = build_client(
            self.emulation,
            self.upstream_proxy.as_deref(),
            Some((key.host.as_str(), target.socket_addrs())),
        )?;
        *slot = Some(PinnedClient {
            key,
            client: client.clone(),
        });
        Ok(client)
    }

    async fn send_async(
        &self,
        req: HttpRequest,
        source: Source,
        prepare: bool,
    ) -> Result<HttpExchange, RequestError> {
        // `prepare` synthesizes/reorders browser-like headers for tool traffic.
        // A faithful (proxy) send skips it so captured browser headers go out
        // exactly as received — the matched TLS/HTTP-2 fingerprint is unchanged.
        let prepared = if prepare {
            prepare_request(req, &self.spec)
        } else {
            req
        };

        // Destination enforcement runs *before* the transport touches the
        // network (plan §F02). The guard resolves now, validates every address
        // against the scope guard, and hands back the pin the client below is
        // built with. A refusal here means no connection was ever attempted.
        let client = match &self.connect_guard {
            Some(guard) => self.client_for(&guard.check(&prepared)?)?,
            // Cloning a `Client` is an Arc bump, not a rebuild.
            None => self.client.clone(),
        };

        let method = Method::from_bytes(prepared.method.as_bytes())
            .map_err(|e| RequestError::Transport(format!("invalid method: {e}")))?;

        let mut rb = client
            .request(method, prepared.url.as_str())
            // We supply the exact header set and order ourselves; don't let the
            // client inject or reorder its own default headers.
            .default_headers(false);

        // Preserve exact order + casing via OrigHeaderMap (plan §6.1 item 3).
        let mut orig = OrigHeaderMap::new();
        for h in prepared.headers.iter() {
            rb = rb.header(h.name.as_str(), h.value.as_str());
            // Pass an owned String (case-preserving) so the wire casing + order
            // are reproduced; &str would require a 'static lifetime here.
            orig.insert(h.name.clone());
        }
        rb = rb.orig_headers(orig);

        if !prepared.body.is_empty() {
            rb = rb.body(prepared.body.0.clone());
        }

        // Charge the budget as late as possible before the wire and never
        // after it (plan §F02): a run that is over its limit must produce zero
        // requests, so the charge cannot wait for the response — and must not
        // happen for a request that already failed on, say, a bad method.
        if let Some(ledger) = &self.budget {
            ledger.try_charge_request(prepared.body.len() as u64)?;
        }

        let started_at_ms = now_ms();
        let t0 = Instant::now();
        let resp = rb
            .send()
            .await
            // `{e:#}` keeps anyhow's context chain.
            .map_err(|e| RequestError::Transport(format!("{e:#}")))?;

        let status = resp.status().as_u16();
        let reason = resp.status().canonical_reason().map(|s| s.to_string());
        let version = map_version(resp.version());

        let mut headers = HeaderList::new();
        for (name, value) in resp.headers().iter() {
            headers.push(
                name.as_str(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            );
        }

        // Bound the body by size as well as time: a hostile or compromised
        // target could otherwise stream gigabytes inside the 30 s window and
        // OOM the workbench (plan §16: "bounded response handling").
        if let Some(len) = resp.content_length() {
            if len > MAX_RESPONSE_BYTES as u64 {
                return Err(RequestError::Transport(format!(
                    "response body of {len} bytes exceeds the {MAX_RESPONSE_BYTES}-byte cap"
                )));
            }
        }
        let mut body = Vec::new();
        let mut stream = resp.bytes_stream();
        use futures_util::StreamExt as _;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| RequestError::Transport(format!("reading body: {e}")))?;
            if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(RequestError::Transport(format!(
                    "response body exceeds the {MAX_RESPONSE_BYTES}-byte cap"
                )));
            }
            body.extend_from_slice(&chunk);
        }
        // The response body's size is only knowable after it arrives, so it is
        // recorded against the byte budget here rather than charged as a request
        // (plan §F02). The next charge sees the real total.
        if let Some(ledger) = &self.budget {
            ledger.record_bytes(body.len() as u64);
        }
        let roundtrip_ms = t0.elapsed().as_millis() as i64;

        let response = HttpResponse {
            status,
            version,
            reason,
            headers,
            body: CoreBody::from_bytes(body),
        };

        let mut ex = HttpExchange::new(prepared, source).with_response(response);
        ex.fingerprint_used = Some(self.spec.profile_name.clone());
        ex.timings = Some(Timings {
            started_at_ms,
            roundtrip_ms,
        });
        ex.created_at_ms = started_at_ms;
        Ok(ex)
    }
}

impl RequestEngine for ImpersonatingEngine {
    fn label(&self) -> String {
        format!("wreq BoringSSL impersonating {}", self.preset_label)
    }

    fn is_fingerprint_matched(&self) -> bool {
        // A preset that only *approximates* the pinned Camoufox build is a
        // different JA3/JA4/H2 fingerprint, so it must not report itself as
        // matched (plan §6.3). `parity_note` carries the measured gap.
        self.exact_preset
    }

    fn spec(&self) -> &FingerprintSpec {
        &self.spec
    }

    fn parity_note(&self) -> Option<String> {
        if self.exact_preset {
            None
        } else {
            Some(format!(
                "impersonation preset {} approximates Camoufox {}; measure JA3/JA4/H2 parity before relying on it (plan §6.3)",
                self.preset_label, self.spec.major_version
            ))
        }
    }

    fn send(&self, req: HttpRequest, source: Source) -> Result<HttpExchange, RequestError> {
        // Bridge the async client into Camio's synchronous call sites.
        self.rt
            .block_on(self.send_async(req, source, /*prepare*/ true))
    }

    fn send_faithful(
        &self,
        req: HttpRequest,
        source: Source,
    ) -> Result<HttpExchange, RequestError> {
        self.rt
            .block_on(self.send_async(req, source, /*prepare*/ false))
    }
}

/// Build the underlying client.
///
/// Synchronous on purpose: this is called both from the constructor *and* from
/// the send path when a pinned client has to be rebuilt, and the send path is
/// already inside the engine's runtime — blocking on it from there would panic
/// with "cannot start a runtime from within a runtime". `ClientBuilder::build`
/// does no I/O, so there is nothing to await.
///
/// `pin` installs a DNS override for one hostname: the client connects to those
/// addresses instead of asking the resolver again, which is what lets the
/// guard's validated addresses be the ones actually used (plan §F02). An
/// explicit port in the request URL takes precedence over the ports in the
/// override, so a pinned non-default port still reaches the intended port.
fn build_client(
    profile: Profile,
    upstream_proxy: Option<&str>,
    pin: Option<(&str, Vec<SocketAddr>)>,
) -> Result<Client, RequestError> {
    let mut builder = Client::builder()
        .emulation(profile)
        // Camio controls redirects (in-scope-only policy lives above
        // the engine, plan §9): capture the 3xx, don't auto-follow.
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(30));

    if let Some(url) = upstream_proxy {
        let proxy = wreq::Proxy::all(url)
            .map_err(|e| RequestError::Unavailable(format!("invalid upstream proxy: {e}")))?;
        builder = builder.proxy(proxy);
    }
    if let Some((host, addrs)) = pin {
        // The address just validated becomes the only address this client will
        // connect to for `host`.
        builder = builder.resolve_to_addrs(host.to_string(), addrs);
    }
    builder
        .build()
        .map_err(|e| RequestError::Transport(format!("building client: {e}")))
}

/// Pick the newest emulation preset not exceeding the browser major version.
/// Returns the preset and its version. A browser newer than every preset (e.g.
/// Camoufox 158 vs. newest preset 151) maps to the newest.
fn pick_firefox_emulation(major: u32) -> (Profile, u32) {
    match major {
        0..=116 => (Emulation::Firefox109, 109),
        117..=127 => (Emulation::Firefox117, 117),
        128..=132 => (Emulation::Firefox128, 128),
        133..=134 => (Emulation::Firefox133, 133),
        135 => (Emulation::Firefox135, 135),
        136..=138 => (Emulation::Firefox136, 136),
        139..=141 => (Emulation::Firefox139, 139),
        142 => (Emulation::Firefox142, 142),
        143 => (Emulation::Firefox143, 143),
        144 => (Emulation::Firefox144, 144),
        145 => (Emulation::Firefox145, 145),
        146 => (Emulation::Firefox146, 146),
        147 => (Emulation::Firefox147, 147),
        148 => (Emulation::Firefox148, 148),
        149 => (Emulation::Firefox149, 149),
        150 => (Emulation::Firefox150, 150),
        _ => (Emulation::Firefox151, 151),
    }
}

fn map_version(v: Version) -> HttpVersion {
    match v {
        Version::HTTP_10 => HttpVersion::Http10,
        Version::HTTP_2 => HttpVersion::H2,
        Version::HTTP_3 => HttpVersion::H3,
        _ => HttpVersion::Http11,
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget::{BudgetDimension, RunBudget};
    use crate::connect_guard::ConnectGuard;
    use camio_core::{FingerprintProfile, Scope, ScopeRule};
    use std::io::{ErrorKind, Read, Write};
    use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    fn spec() -> FingerprintSpec {
        FingerprintSpec::from_profile(&FingerprintProfile::new("p", "158.0.1-beta.41"))
    }

    const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const METADATA: IpAddr = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));

    // -- a loopback HTTP server, so the send path is exercised offline --------
    //
    // No public host is ever contacted: the tests bind 127.0.0.1:0 and record
    // what arrives. `expect_no_requests` / `wait_for` make the difference
    // between "nothing was sent" and "nothing had arrived yet" observable,
    // which is the whole point of "an exhausted budget produces zero requests".

    /// A single-request-per-connection HTTP/1.1 echo server on loopback.
    struct Probe {
        port: u16,
        requests: Arc<Mutex<Vec<String>>>,
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl Probe {
        fn spawn() -> Probe {
            let listener =
                TcpListener::bind("127.0.0.1:0").expect("bind a loopback listener for the probe");
            let port = listener
                .local_addr()
                .expect("the probe listener has an address")
                .port();
            let requests = Arc::new(Mutex::new(Vec::new()));
            let seen = Arc::clone(&requests);
            let stop = Arc::new(AtomicBool::new(false));
            let halted = Arc::clone(&stop);
            let handle = std::thread::spawn(move || {
                // Non-blocking accept is what lets this thread notice the stop
                // flag: a blocking `accept()` waits for a connection that may
                // never come, and the join in `Drop` would hang the test.
                let _ = listener.set_nonblocking(true);
                while !halted.load(Ordering::SeqCst) {
                    let Some(stream) = accept_within(&listener, Duration::from_millis(25)) else {
                        continue;
                    };
                    if let Some(head) = read_head(stream) {
                        seen.lock()
                            .expect("the probe log is not poisoned")
                            .push(head);
                    }
                }
            });
            Probe {
                port,
                requests,
                stop,
                handle: Some(handle),
            }
        }

        fn url(&self, path: &str) -> String {
            format!("http://127.0.0.1:{}{}", self.port, path)
        }

        /// A URL for `host` (not an IP literal) pointing at the probe: the DNS
        /// override installed by the guard is what makes it reach loopback.
        fn host_url(&self, host: &str, path: &str) -> String {
            format!("http://{host}:{}{}", self.port, path)
        }

        fn count(&self) -> usize {
            self.requests
                .lock()
                .expect("the probe log is not poisoned")
                .len()
        }

        fn log(&self) -> Vec<String> {
            self.requests
                .lock()
                .expect("the probe log is not poisoned")
                .clone()
        }

        /// Wait until at least `n` requests have arrived, or the deadline passes.
        fn wait_for(&self, n: usize) -> Vec<String> {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let log = self.log();
                if log.len() >= n || Instant::now() > deadline {
                    return log;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        /// Assert nothing arrived, after a short grace period so the assertion
        /// is about a refusal rather than a race.
        fn expect_no_requests(&self, what: &str) {
            std::thread::sleep(Duration::from_millis(250));
            assert_eq!(
                self.count(),
                0,
                "{what} must put nothing on the wire; the probe saw {:?}",
                self.log()
            );
        }

        /// Assert no request arrived after the ones already logged.
        fn expect_no_more(&self, already: usize, what: &str) {
            std::thread::sleep(Duration::from_millis(250));
            let now = self.count();
            assert_eq!(
                now,
                already,
                "{what} must not send another request; the probe saw {:?}",
                self.log()
            );
        }
    }

    impl Drop for Probe {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    /// Non-blocking accept with a deadline, so the probe never hangs a test.
    fn accept_within(listener: &TcpListener, deadline: Duration) -> Option<TcpStream> {
        let started = Instant::now();
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    return Some(stream);
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                    if started.elapsed() >= deadline {
                        return None;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return None,
            }
        }
    }

    /// Read one request head and answer with a minimal HTTP/1.1 response.
    fn read_head(mut stream: TcpStream) -> Option<String> {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut buf = Vec::new();
        let mut chunk = [0u8; 2048];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(ref e)
                    if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut =>
                {
                    break
                }
                Err(_) => break,
            }
            if buf.len() > 64 * 1024 {
                break;
            }
        }
        if buf.is_empty() {
            return None;
        }
        let text = String::from_utf8_lossy(&buf).into_owned();
        let head = text
            .split("\r\n\r\n")
            .next()
            .unwrap_or_default()
            .to_string();
        let body = "ok";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
        let _ = stream.shutdown(std::net::Shutdown::Write);
        Some(head)
    }

    #[test]
    fn camoufox_158_maps_to_newest_preset() {
        let (_, v) = pick_firefox_emulation(158);
        assert_eq!(v, 151);
    }

    #[test]
    fn exact_preset_when_version_available() {
        let (_, v) = pick_firefox_emulation(135);
        assert_eq!(v, 135);
    }

    #[test]
    fn older_than_all_presets_maps_to_oldest() {
        let (_, v) = pick_firefox_emulation(100);
        assert_eq!(v, 109);
    }

    #[test]
    fn an_exhausted_budget_produces_zero_requests() {
        // The F02 requirement, proven end to end: a run budgeted at zero
        // requests never opens a socket.
        let probe = Probe::spawn();
        let engine = ImpersonatingEngine::new(spec()).unwrap().with_budget(
            crate::budget::BudgetLedger::shared(RunBudget::unlimited().with_max_requests(0)),
        );

        let err = engine
            .send(HttpRequest::get(probe.url("/")), Source::Replay)
            .unwrap_err();
        match err {
            RequestError::BudgetExhausted {
                dimension: BudgetDimension::Requests,
                ..
            } => {}
            other => panic!("expected the requests dimension, got {other:?}"),
        }
        assert!(err.to_string().contains("requests"), "{err}");
        assert_eq!(
            engine.budget_ledger().unwrap().remaining_requests(),
            Some(0)
        );
        probe.expect_no_requests("a budget with zero requests left");
    }

    #[test]
    fn a_shared_budget_stops_the_second_engine() {
        // One run, one budget, however many engines share it (plan §F02).
        let probe = Probe::spawn();
        let ledger =
            crate::budget::BudgetLedger::shared(RunBudget::unlimited().with_max_requests(1));
        let first = ImpersonatingEngine::new(spec())
            .unwrap()
            .with_budget(Arc::clone(&ledger));
        let second = ImpersonatingEngine::new(spec())
            .unwrap()
            .with_budget(Arc::clone(&ledger));

        let ex = first
            .send(HttpRequest::get(probe.url("/shared")), Source::Replay)
            .expect("the first engine's single budgeted request is allowed");
        assert_eq!(ex.response.expect("a response arrived").status, 200);

        // The second engine shares the same exhausted budget.
        let err = second
            .send(HttpRequest::get(probe.url("/shared")), Source::Replay)
            .unwrap_err();
        assert!(matches!(
            err,
            RequestError::BudgetExhausted {
                dimension: BudgetDimension::Requests,
                ..
            }
        ));

        let log = probe.wait_for(1);
        assert_eq!(log.len(), 1, "only the budgeted request reached the wire");
        assert!(log[0].starts_with("GET /shared"), "{}", log[0]);
        probe.expect_no_more(1, "the second engine");
        assert_eq!(ledger.remaining_requests(), Some(0));
        assert_eq!(ledger.usage().requests, 1);
    }

    #[test]
    fn the_byte_budget_is_charged_with_the_request_body() {
        // `try_charge_request(bytes)` charges what the caller declares: here the
        // request body, which is the size known before sending.
        let probe = Probe::spawn();
        let engine = ImpersonatingEngine::new(spec()).unwrap().with_budget(
            crate::budget::BudgetLedger::shared(RunBudget::unlimited().with_max_bytes(8)),
        );
        let mut req = HttpRequest::get(probe.url("/byte-budget"));
        req.method = "POST".to_string();
        req.body = camio_core::Body::from_text("a body longer than the budget");
        let err = engine.send(req, Source::Automate).unwrap_err();
        assert!(matches!(
            err,
            RequestError::BudgetExhausted {
                dimension: BudgetDimension::Bytes,
                ..
            }
        ));
        probe.expect_no_requests("a byte budget with no room for the body");
    }

    #[test]
    fn the_guard_pins_the_validated_address() {
        // The guard's resolution is a fixture: `guard.test` has no DNS, so the
        // only way the request reaches the loopback probe is through the pin.
        // That is the proof that the address checked is the address connected to.
        let probe = Probe::spawn();
        let scope = Scope::new()
            .allowing_private()
            .with_rule(ScopeRule::include(r#"req.host.cont:"guard.test""#).unwrap());
        let guard = ConnectGuard::new(scope, |_host: &str, _port: u16| Ok(vec![LOOPBACK]));
        let engine = ImpersonatingEngine::new(spec())
            .unwrap()
            .with_connect_guard(guard);

        let ex = engine
            .send(
                HttpRequest::get(probe.host_url("guard.test", "/pinned")),
                Source::Replay,
            )
            .expect("the pinned connection must reach the loopback probe");
        assert_eq!(ex.response.expect("a response arrived").status, 200);
        assert!(engine.connect_guard().is_some());

        let log = probe.wait_for(1);
        assert_eq!(log.len(), 1);
        assert!(log[0].starts_with("GET /pinned"), "{}", log[0]);
    }

    #[test]
    fn a_rebinding_destination_is_refused_before_any_connection() {
        // The hostname is public and in scope; the answer is loopback. The
        // address wins, and no socket is opened.
        let probe = Probe::spawn();
        let scope =
            Scope::new().with_rule(ScopeRule::include(r#"req.host.cont:"rebind.test""#).unwrap());
        let guard = ConnectGuard::new(scope, |_host: &str, _port: u16| Ok(vec![LOOPBACK]));
        let engine = ImpersonatingEngine::new(spec())
            .unwrap()
            .with_connect_guard(guard);

        let err = engine
            .send(
                HttpRequest::get(probe.host_url("rebind.test", "/")),
                Source::Replay,
            )
            .unwrap_err();
        assert!(
            err.is_refusal(),
            "a guard refusal is an answer, not a failure: {err:?}"
        );
        assert!(err.to_string().contains("127.0.0.1"), "{err}");
        probe.expect_no_requests("a destination the guard refused");
    }

    #[test]
    fn the_guard_runs_again_on_every_send() {
        // A rebinding answer can appear *between* two sends of one campaign, so
        // the check is not a one-time construction-time gate.
        let probe = Probe::spawn();
        let answer = Arc::new(Mutex::new(vec![LOOPBACK]));
        let scope = Scope::new()
            .allowing_private()
            .with_rule(ScopeRule::include(r#"req.host.cont:"flip.test""#).unwrap());
        let seeded = Arc::clone(&answer);
        let guard = ConnectGuard::new(scope, move |_host: &str, _port: u16| {
            Ok(seeded.lock().expect("the fixture is not poisoned").clone())
        });
        let engine = ImpersonatingEngine::new(spec())
            .unwrap()
            .with_connect_guard(guard);

        // First send: the answer is loopback, which this lab profile allows.
        let ex = engine
            .send(
                HttpRequest::get(probe.host_url("flip.test", "/first")),
                Source::Replay,
            )
            .expect("the first validated answer may be connected to");
        assert_eq!(ex.response.expect("a response arrived").status, 200);
        let log = probe.wait_for(1);
        assert!(log[0].starts_with("GET /first"), "{}", log[0]);

        // The name now resolves to the cloud-metadata address, which needs an
        // explicit opt-in this profile never gave. The send is refused and the
        // earlier request is not followed by another.
        *answer.lock().expect("the fixture is not poisoned") = vec![METADATA];
        let err = engine
            .send(
                HttpRequest::get(probe.host_url("flip.test", "/second")),
                Source::Scanner,
            )
            .unwrap_err();
        assert!(err.is_refusal(), "{err:?}");
        assert!(err.to_string().contains("169.254.169.254"), "{err}");
        probe.expect_no_more(1, "a metadata answer after the guard re-checked");
    }

    #[test]
    fn an_engine_without_hooks_sends_as_before() {
        // Both hooks are opt-in: the ungated path is unchanged for manual Replay.
        let probe = Probe::spawn();
        let engine = ImpersonatingEngine::new(spec()).unwrap();
        assert!(engine.connect_guard().is_none());
        assert!(engine.budget_ledger().is_none());
        let ex = engine
            .send(HttpRequest::get(probe.url("/plain")), Source::Replay)
            .expect("an engine with no hooks sends as before");
        assert_eq!(ex.response.expect("a response arrived").status, 200);
        assert_eq!(ex.fingerprint_used.as_deref(), Some("p"));
        // No budget attached means nothing is charged, so many sends are allowed.
        for i in 0..3 {
            let ex = engine
                .send(
                    HttpRequest::get(probe.url(&format!("/plain{i}"))),
                    Source::Replay,
                )
                .expect("an unbudgeted engine keeps sending");
            assert_eq!(ex.response.expect("a response arrived").status, 200);
        }
        assert_eq!(probe.wait_for(4).len(), 4);
    }
}
