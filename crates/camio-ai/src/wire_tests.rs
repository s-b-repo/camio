//! Wire-level tests for the AI client against a **real** local endpoint
//! (plan §F21: "live AI responses need a provider key (prompt/parse/redaction
//! tested offline)").
//!
//! ## What these tests are
//!
//! The unit tests in [`crate::client`] and [`crate::assist`] pin the *shape* of
//! a request body and the *parse* of a reply, but they do so with no transport
//! at all, so they cannot see whether the client actually labels the path it
//! posts to, attaches the bearer header it documents, sends the prompt it built,
//! or honours its own response cap and timeout.
//!
//! This module closes exactly that gap for everything a machine without a
//! provider key can reach: it binds a real TCP server on `127.0.0.1:0` inside
//! the test (loopback only — never a public host), points the *real*
//! `wreq`-based [`AiClient`] at it through [`AiConfig::with_base_url`] /
//! `CAMIO_AI_BASE_URL`, and asserts on the bytes that actually crossed the
//! socket:
//!
//! * request shape — method, path, `Content-Type`, model, temperature, `stream`,
//!   message roles, and the `Authorization: Bearer …` header;
//! * **redaction in transit** — a target-controlled string carrying control
//!   characters and an over-long tail arrives sanitized and bounded, which is
//!   the [`redact_untrusted`](crate::redact_untrusted) promise measured on the
//!   wire rather than in a prompt builder;
//! * positive paths for all three assist tasks, parsed into their structured
//!   results;
//! * every error mapping — HTTP 500/401, malformed JSON, an error object, an
//!   empty completion, an oversized body (both the declared-length and the
//!   streamed path), a hanging endpoint, and a missing key (which must not send
//!   anything at all).
//!
//! ## What these tests are NOT (honesty, plan §79)
//!
//! The mock is a *local, deterministic stand-in for the transport*, not for a
//! model. Everything asserted here is about Camio's client — its request, its
//! parsing, its bounds, its error mapping — and says nothing about how NVIDIA
//! NIM, OpenAI, or Ollama would answer, nor about the quality of a real
//! completion. A provider key and a live endpoint are required for that layer and
//! are not available in this sandbox, so no claim is made about real provider
//! responses. Likewise the client is request/response only: no `stream: true` /
//! SSE path exists (see [`crate::client`]) and none is tested here.

use std::io::Read;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};
use tiny_http::{Header, Request, Response, Server, StatusCode};

use crate::assist::{
    run_attack_plan, run_copilot, run_payload_mutations, run_triage, UNTRUSTED_MAX,
};
use crate::client::MAX_RESPONSE_BYTES;
use crate::{AiClient, AiConfig, AiError};

/// Distinctive model name so a test can prove the config's model is what was
/// serialized (no provider default is in play).
const MODEL: &str = "mock-model-7b";

/// A stand-in credential. Nothing here is a real key: it exists so the bearer
/// header can be asserted byte for byte and so "the key must not appear
/// anywhere else" is checkable.
const KEY: &str = "test-key-not-a-real-credential";

/// How many request-handler threads the mock runs. A handful, so a hanging or
/// slow reply on one connection never starves another request in the same test.
const WORKERS: usize = 4;

/// Upper bound on a recorded request body. An assist prompt is at most
/// [`UNTRUSTED_MAX`] bytes of untrusted input plus fixed framing, so a request
/// past this is a client bug we want to notice rather than buffer.
const MAX_RECORDED_BODY: u64 = 4 * 1024 * 1024;

/// How long a `Hang` reply holds the socket. It only has to outlast the short
/// client timeout the test configures, not the production one.
const HANG_HOLD: Duration = Duration::from_secs(2);

// ---------------------------------------------------------------------------
// The mock endpoint
// ---------------------------------------------------------------------------

/// One request the mock received, exactly as it came off the wire.
#[derive(Debug, Clone)]
struct Recorded {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Recorded {
    /// A response header, matched case-insensitively (HTTP header names are
    /// case-insensitive, so the client's casing is not something to assert).
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The request body as JSON. An assist request is always JSON, so a parse
    /// failure here is a client bug, not a test tolerance.
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("the request body must be JSON")
    }

    /// One message from the `messages` array, as an owned string (the JSON is
    /// parsed per call, so the text cannot borrow from it).
    fn message(&self, index: usize) -> String {
        self.json()["messages"][index]["content"]
            .as_str()
            .expect("message content")
            .to_string()
    }

    /// The text content of the body, lossily — used only for "this must not be
    /// in there" assertions.
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// What the mock answers for a request.
enum Reply {
    /// Answer immediately with a status and a body.
    Status(u16, String),
    /// Wait, then answer — an endpoint that is merely slow.
    Slow(Duration, u16, String),
    /// Never answer. The connection is held and then dropped, which is what a
    /// hung endpoint looks like from the client.
    Hang,
    /// A body larger than the client's response cap. `declared` chooses the
    /// `Content-Length` path (refused before any body is read); otherwise it is
    /// streamed chunked, so the cap must be enforced while reading.
    Oversized { bytes: usize, declared: bool },
}

/// A real HTTP server on loopback that records what it receives and replies the
/// way a test asks.
///
/// The listener is on `127.0.0.1:0`, so the OS picks a free port and nothing is
/// reachable from outside this machine. Dropping this value drops the last
/// `Arc<Server>`, which closes the listener; `tiny_http`'s accept loop then
/// exits and its `recv` starts returning an error, which is how the handler
/// threads retire — so a test ends the mock simply by letting this value go.
struct MockEndpoint {
    addr: SocketAddr,
    server: Arc<Server>,
    log: Arc<Mutex<Vec<Recorded>>>,
}

impl MockEndpoint {
    /// Bind a fresh loopback server and start answering per `respond`.
    ///
    /// `respond` sees the request the client actually sent, so a test can reply
    /// from what it received rather than from what it expected to receive.
    fn start(respond: impl Fn(&Recorded) -> Reply + Send + Sync + 'static) -> Self {
        let server = Arc::new(Server::http("127.0.0.1:0").expect("bind a loopback mock endpoint"));
        let addr = server
            .server_addr()
            .to_ip()
            .expect("a TCP listener has an IP address");
        let log = Arc::new(Mutex::new(Vec::new()));
        let respond = Arc::new(respond);

        for _ in 0..WORKERS {
            let (server, log, respond) =
                (Arc::clone(&server), Arc::clone(&log), Arc::clone(&respond));
            thread::spawn(move || {
                // An `Err` from `recv` means the listener is gone (the test's
                // `MockEndpoint` was dropped) — that is this thread's exit.
                while let Ok(mut req) = server.recv() {
                    let recorded = read_request(&mut req);
                    {
                        let mut entries = lock(&log);
                        entries.push(recorded.clone());
                    }
                    match respond(&recorded) {
                        Reply::Status(status, body) => {
                            let _ = req.respond(json_reply(status, body));
                        }
                        Reply::Slow(delay, status, body) => {
                            thread::sleep(delay);
                            let _ = req.respond(json_reply(status, body));
                        }
                        Reply::Hang => {
                            // No response at all. Holding the socket (rather than
                            // closing it at once) is what a hung endpoint is.
                            thread::sleep(HANG_HOLD);
                        }
                        Reply::Oversized { bytes, declared } => {
                            let _ = req.respond(oversized_reply(bytes, declared));
                        }
                    }
                }
            });
        }

        MockEndpoint { addr, server, log }
    }

    /// The base URL a client should use to reach this endpoint (`http://host:port`).
    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Every request received so far.
    fn requests(&self) -> Vec<Recorded> {
        lock(&self.log).clone()
    }

    /// How many requests were received — the way "no request was sent" is
    /// asserted for the pre-flight failure paths.
    fn request_count(&self) -> usize {
        lock(&self.log).len()
    }

    /// The single request this mock received, as JSON. Fails loudly if the
    /// client sent more or fewer, which would itself be a finding.
    fn only_request(&self) -> Recorded {
        let requests = self.requests();
        assert_eq!(
            requests.len(),
            1,
            "expected exactly one request, got {}",
            requests.len()
        );
        requests.into_iter().next().expect("one request")
    }

    /// One message from the single request's `messages` array, as text.
    fn only_message(&self, index: usize) -> String {
        self.only_request().message(index)
    }
}

impl Drop for MockEndpoint {
    fn drop(&mut self) {
        // Wake one parked handler immediately instead of leaving it to notice
        // when the (about to be dropped) listener goes away: a test's mock should
        // shut down on intent, not on timing. The rest retire on the listener's
        // own teardown, which `tiny_http` handles once this value — the last
        // `Arc<Server>` holder — is gone.
        self.server.unblock();
    }
}

/// Acquire a mutex, recovering from a poisoned lock: a panicking assertion in
/// one test thread must not turn every later assertion into another panic.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    match m.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Read one request off the wire: method, target, headers, and a bounded body.
fn read_request(req: &mut Request) -> Recorded {
    let mut body = Vec::new();
    // `take` bounds the read: a prompt is small, and an unbounded read would let
    // a bug in the client turn a test into an OOM.
    let _ = req
        .as_reader()
        .take(MAX_RECORDED_BODY)
        .read_to_end(&mut body);
    Recorded {
        method: req.method().as_str().to_string(),
        url: req.url().to_string(),
        headers: req
            .headers()
            .iter()
            .map(|h| {
                (
                    h.field.as_str().as_str().to_string(),
                    h.value.as_str().to_string(),
                )
            })
            .collect(),
        body,
    }
}

/// A JSON reply with the given status.
fn json_reply(status: u16, body: String) -> Response<std::io::Cursor<Vec<u8>>> {
    Response::from_string(body)
        .with_status_code(StatusCode::from(status))
        .with_header(
            Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..])
                .expect("a static header"),
        )
}

/// A body source that yields `bytes` of filler without ever holding them.
///
/// The oversized-body test needs to hand the client more than the cap; letting
/// the *server* stream it (rather than allocating it twice, once per side) is
/// how a hostile endpoint would behave.
struct Filler {
    remaining: usize,
}

impl Read for Filler {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.remaining == 0 {
            return Ok(0);
        }
        let n = buf.len().min(self.remaining);
        for b in buf.iter_mut().take(n) {
            *b = b'x';
        }
        self.remaining -= n;
        Ok(n)
    }
}

/// An oversized response: either with a declared `Content-Length` (the path the
/// client refuses *before* reading) or chunked (the path it must catch while
/// reading).
fn oversized_reply(bytes: usize, declared: bool) -> Response<Filler> {
    if declared {
        // A declared length above the cap: the client should refuse on the
        // header alone, without spending the transfer.
        Response::new(
            StatusCode::from(200),
            vec![
                Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).expect("header"),
            ],
            Filler { remaining: bytes },
            Some(bytes),
            None,
        )
    } else {
        // No declared length, so the framing is chunked: the cap has to be
        // enforced across the stream.
        Response::new(
            StatusCode::from(200),
            vec![
                Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).expect("header"),
            ],
            Filler { remaining: bytes },
            None,
            None,
        )
    }
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/// A well-formed chat-completion reply, including the extra fields a real
/// endpoint sends (so the parser's tolerance is exercised at the boundary).
fn completion(content: &str) -> String {
    json!({
        "id": "cmpl-mock",
        "object": "chat.completion",
        "created": 0,
        "model": MODEL,
        "choices": [{
            "index": 0,
            "finish_reason": "stop",
            "message": {"role": "assistant", "content": content},
        }],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
    })
    .to_string()
}

/// A mock that answers every request with one well-formed completion.
fn endpoint_answering(content: &str) -> MockEndpoint {
    let content = content.to_string();
    MockEndpoint::start(move |_| Reply::Status(200, completion(&content)))
}

/// A client pointing at `mock`, carrying the test key.
fn client_at(mock: &MockEndpoint) -> AiClient {
    AiClient::new(AiConfig::custom(mock.url(), MODEL, Some(KEY.to_string())))
        .expect("a configured client builds without touching the network")
}

/// The API key must appear in exactly one place: its own header. A leak into any
/// other header, the request target, or the body would put a live credential in
/// logs, dumps, or a proxy's view.
fn assert_key_appears_only_in_the_authorization_header(req: &Recorded) {
    for (name, value) in &req.headers {
        if name.eq_ignore_ascii_case("Authorization") {
            continue;
        }
        assert!(
            !value.contains(KEY),
            "the API key leaked into the {name} header"
        );
    }
    assert!(
        !req.url.contains(KEY),
        "the API key leaked into the request target"
    );
    assert!(
        !req.text().contains(KEY),
        "the API key leaked into the request body"
    );
}

/// Remove the AI environment variables on drop, so an assertion failure in a
/// test that sets them cannot contaminate the rest of the run.
struct EnvCleanup;

impl Drop for EnvCleanup {
    fn drop(&mut self) {
        for k in [
            "CAMIO_AI_PROVIDER",
            "CAMIO_AI_MODEL",
            "CAMIO_AI_BASE_URL",
            "NVIDIA_API_KEY",
            "OPENAI_API_KEY",
        ] {
            std::env::remove_var(k);
        }
    }
}

// ---------------------------------------------------------------------------
// Request shape
// ---------------------------------------------------------------------------

/// The outbound request is an OpenAI chat-completions POST: the documented path,
/// the bearer header, and the body the client documented — all measured on the
/// socket, not on a builder.
#[test]
fn the_request_the_endpoint_receives_is_an_openai_chat_completion() {
    let mock = endpoint_answering("acknowledged");
    let client = client_at(&mock);

    let reply = client
        .complete("You are a security analyst.", "Summarize the surface.")
        .expect("the mock answers 200 with a completion");

    // The reply the client hands back is the completion's content, verbatim.
    assert_eq!(reply, "acknowledged");

    let req = mock.only_request();
    assert_eq!(req.method, "POST");
    assert_eq!(
        req.url, "/chat/completions",
        "the client appends the path itself"
    );
    assert_eq!(
        req.header("content-type"),
        Some("application/json"),
        "the body is JSON, and it must say so"
    );

    // The bearer header, asserted for shape. The key's value is a test constant,
    // so this is wire behaviour, not a secret in test output.
    let authorization = req
        .header("authorization")
        .expect("a bearer header when a key is configured");
    assert_eq!(authorization, format!("Bearer {KEY}"));
    assert_key_appears_only_in_the_authorization_header(&req);

    let body = req.json();
    assert_eq!(body["model"], MODEL, "the configured model is what is sent");
    assert_eq!(body["stream"], false, "the client does not do SSE");
    let temperature = body["temperature"].as_f64().expect("a number");
    assert!(
        (temperature - 0.2).abs() < 1e-6,
        "temperature is the low, analytical default: {temperature}"
    );

    let messages = body["messages"].as_array().expect("a messages array");
    assert_eq!(messages.len(), 2, "one system turn, one user turn");
    assert_eq!(messages[0]["role"], "system");
    assert_eq!(messages[0]["content"], "You are a security analyst.");
    assert_eq!(messages[1]["role"], "user");
    assert_eq!(messages[1]["content"], "Summarize the surface.");

    // A keyless endpoint (Ollama) sends no Authorization header at all — the
    // client must not fabricate an empty bearer. Ollama is the provider that is
    // ready without a key, pointed at the mock by the same base-URL override.
    let keyless = MockEndpoint::start(|_| Reply::Status(200, completion("no key needed")));
    let keyless_cfg = AiConfig::ollama(MODEL).with_base_url(keyless.url());
    assert!(
        keyless_cfg.is_ready(),
        "Ollama needs no key, so this config is ready"
    );
    assert!(keyless_cfg.api_key.is_none());
    let keyless_client =
        AiClient::new(keyless_cfg).expect("a keyless endpoint still builds a client");
    let out = keyless_client
        .complete("sys", "user")
        .expect("the keyless endpoint answers");
    assert_eq!(out, "no key needed");
    assert_eq!(
        keyless.only_request().header("authorization"),
        None,
        "no key means no Authorization header"
    );
}

/// A base URL with a trailing slash must not produce `//chat/completions`: the
/// client trims it, and the path the endpoint sees is the canonical one.
#[test]
fn a_base_url_with_a_trailing_slash_still_lands_on_chat_completions() {
    let mock = endpoint_answering("trimmed");
    let client = AiClient::new(AiConfig::custom(
        format!("{}/", mock.url()),
        MODEL,
        Some(KEY.to_string()),
    ))
    .expect("builds");

    let out = client.complete("sys", "user").expect("the mock answers");
    assert_eq!(out, "trimmed");
    assert_eq!(mock.only_request().url, "/chat/completions");
}

// ---------------------------------------------------------------------------
// Redaction in transit
// ---------------------------------------------------------------------------

/// Target-controlled input must reach the endpoint sanitized and bounded.
///
/// The unit tests prove `redact_untrusted` defangs a string; this proves the
/// *runner* really puts that defanged string in the request. The input carries
/// the three things a hostile field would: a printable token that must survive
/// (the model has to see the surface), control characters that must not, and a
/// 40 KB tail that must not.
#[test]
fn target_controlled_input_arrives_at_the_endpoint_redacted_and_bounded() {
    let mock = endpoint_answering("plan goes here");
    let client = client_at(&mock);

    let secret_like_token = "AKIAIOSFODNN7EXAMPLE";
    let mut surface = String::from("nginx/1.24 on /go\nreflected body: \x1b[31m");
    surface.push_str(secret_like_token);
    surface.push_str("\x1b[0m\r\nnul: \x00 trailing:");
    surface.push_str(&"A".repeat(40_000));

    let reply = run_attack_plan(&client, &surface).expect("the mock answers 200");
    assert_eq!(reply, "plan goes here");

    let req = mock.only_request();
    let raw = req.text();
    // The control bytes are gone from the transcript itself, not merely escaped
    // into JSON: ESC, NUL and CR are all stripped before the prompt is built.
    assert!(
        !raw.contains('\x1b'),
        "an escape byte reached the wire: {raw:?}"
    );
    assert!(!raw.contains('\x00'), "a NUL byte reached the wire");
    assert!(!raw.contains('\r'), "a carriage return reached the wire");

    let user = req.message(1);
    // The readable text survives — redaction defangs framing, it does not censor
    // the operator's own surface.
    assert!(user.contains(secret_like_token));
    assert!(user.contains("nginx/1.24 on /go"));
    assert!(user.contains("[truncated]"), "dropped content is marked");
    assert!(
        !user.contains(&"A".repeat(20_000)),
        "the 40 KB tail did not go"
    );

    // Bounded: the untrusted payload is capped at UNTRUSTED_MAX bytes of text.
    // The only slack is the fixed framing the prompt builder wraps around it, so
    // a generous allowance makes this fail if the *bound* ever stops holding
    // rather than if somebody rewords a label.
    assert!(
        user.chars().count() <= UNTRUSTED_MAX + 512,
        "the prompt is {} chars, over the {} byte untrusted bound",
        user.chars().count(),
        UNTRUSTED_MAX
    );

    // The bytes are valid UTF-8, so a multibyte boundary was never split.
    std::str::from_utf8(&req.body).expect("the transcribed request is valid UTF-8");
}

/// The payload-mutations task carries two untrusted inputs (the payload and the
/// context hint); both must be sanitized on the wire, and the hint must not
/// create a second, unbounded field.
#[test]
fn the_payload_and_its_context_hint_arrive_sanitized() {
    let mock = endpoint_answering("- <svg onload=alert(1)>");
    let client = client_at(&mock);

    let hint = format!(
        "reflected in an attribute\x07; blocked by \x1b[2mWAF{}",
        "B".repeat(20_000)
    );
    let variants = run_payload_mutations(&client, "<script>alert(1)</script>", Some(&hint))
        .expect("the mock answers 200");

    assert_eq!(variants, vec!["<svg onload=alert(1)>".to_string()]);

    let req = mock.only_request();
    let user = req.message(1);
    assert!(
        user.contains("<script>alert(1)</script>"),
        "the payload is sent"
    );
    assert!(user.contains("Context hint"), "the hint section is present");
    assert!(!user.contains('\x07'), "a bell byte reached the wire");
    assert!(!user.contains('\x1b'), "an escape byte reached the wire");
    assert!(
        !user.contains(&"B".repeat(10_000)),
        "the long tail did not go"
    );
    assert!(user.contains("[truncated]"));
    assert!(
        user.chars().count() <= (UNTRUSTED_MAX * 2) + 1024,
        "both untrusted inputs are bounded: {} chars",
        user.chars().count()
    );
}

/// The authorized-scope safety framing is not just built, it is *transmitted*:
/// a regression that dropped or weakened the system prompt would show up here
/// rather than in a string comparison nobody reads.
#[test]
fn the_authorized_scope_framing_reaches_the_endpoint() {
    let mock = endpoint_answering("1. probe /go?next=");
    let client = client_at(&mock);

    run_attack_plan(&client, "nginx + PHP, open redirect on /go").expect("the mock answers");

    let system = mock.only_message(0);
    let lower = system.to_lowercase();
    assert!(
        lower.contains("authorized"),
        "the framing must state the engagement is authorized: {system}"
    );
    assert!(
        lower.contains("unauthorized"),
        "the framing must refuse out-of-engagement work: {system}"
    );
    assert!(
        lower.contains("next-step") || lower.contains("next step"),
        "the task asks for next-step vectors: {system}"
    );
}

// ---------------------------------------------------------------------------
// Positive paths — the three assist tasks
// ---------------------------------------------------------------------------

/// `attack_plan`: a well-formed completion comes back as the plan text, and the
/// request that produced it carried the attack-surface summary.
#[test]
fn attack_plan_returns_the_endpoints_plan_text() {
    let plan = "1. Probe /go?next= for an open redirect (impact: token theft)\n\
                2. Fuzz /api/users/{id} for IDOR (impact: data disclosure)";
    let mock = endpoint_answering(plan);
    let client = client_at(&mock);

    let out = run_attack_plan(&client, "nginx + PHP, open redirect on /go")
        .expect("a 200 with content is a plan");

    assert_eq!(out, plan, "the plan text is returned unmodified");
    assert_eq!(mock.request_count(), 1);
    let req = mock.only_request();
    assert!(
        req.message(1).contains("nginx + PHP, open redirect on /go"),
        "the attack-surface summary reached the endpoint"
    );
}

/// `payload_mutations`: the model's reply is parsed into individual variants,
/// exercising the marker-stripping parser end to end (numbered, bulleted, fenced
/// lines all in one reply).
#[test]
fn payload_mutations_parse_each_variant_line_from_the_reply() {
    let reply = "```text\n\
                 1. <ScRiPt>alert(1)</ScRiPt>\n\
                 2) %3Cscript%3Ealert(1)%3C/script%3E\n\
                 - <img src=x onerror=alert(1)>\n\
                 `<svg/onload=alert(1)>`\n\
                 ~~~";
    let mock = endpoint_answering(reply);
    let client = client_at(&mock);

    let variants = run_payload_mutations(&client, "<script>alert(1)</script>", None)
        .expect("a 200 with content is a variant list");

    assert_eq!(
        variants,
        vec![
            "<ScRiPt>alert(1)</ScRiPt>".to_string(),
            "%3Cscript%3Ealert(1)%3C/script%3E".to_string(),
            "<img src=x onerror=alert(1)>".to_string(),
            "<svg/onload=alert(1)>".to_string(),
        ],
        "fence lines dropped, markers unwrapped, order preserved"
    );
}

/// `triage`: the impact ordering the endpoint returns must survive the client
/// intact — no reordering, no dropped line, no merged entries — and the system
/// prompt must ask for most-to-least severe prioritization.
#[test]
fn triage_returns_the_impact_ordering_the_endpoint_sent() {
    let ordered = "1. SSRF on /fetch — critical, reaches the metadata service.\n\
                   2. Reflected XSS on /search — high, session-bearing.\n\
                   3. Verbose error pages — low, information only.";
    let mock = endpoint_answering(ordered);
    let client = client_at(&mock);

    let out = run_triage(
        &client,
        "Open: SSRF on /fetch; reflected XSS on /search; verbose error pages",
    )
    .expect("a 200 with content is a triage order");

    assert_eq!(out, ordered, "the ordering is passed through verbatim");
    assert_eq!(out.lines().count(), 3, "no entry was dropped or merged");

    // The model is asked to prioritize by real-world impact, most severe first.
    let system = mock.only_message(0).to_lowercase();
    assert!(
        system.contains("impact"),
        "the triage task names impact: {system}"
    );
    assert!(
        system.contains("most to least") || system.contains("prioritize"),
        "the triage task orders by severity: {system}"
    );
}

/// The interactive copilot path takes three untrusted inputs and returns the
/// endpoint's answer; it is the same client, but it exercises the multi-section
/// prompt builder over the wire.
#[test]
fn copilot_carries_the_exchange_the_findings_and_the_question() {
    let mock = endpoint_answering("Try Authorization: Bearer with an empty JWT.");
    let client = client_at(&mock);

    let out = run_copilot(
        &client,
        "POST /api/login -> 200 Set-Cookie: sid=abc",
        "Missing HttpOnly on sid",
        "how would you escalate this?",
    )
    .expect("the mock answers");

    assert_eq!(out, "Try Authorization: Bearer with an empty JWT.");
    let req = mock.only_request();
    let user = req.message(1);
    assert!(user.contains("Active exchange:"));
    assert!(user.contains("POST /api/login"));
    assert!(user.contains("Current findings:"));
    assert!(user.contains("Missing HttpOnly on sid"));
    assert!(user.contains("Operator request:"));
    assert!(user.contains("how would you escalate this?"));
}

// ---------------------------------------------------------------------------
// Error paths
// ---------------------------------------------------------------------------

/// HTTP 500 maps to [`AiError::Api`] with the server body retained — but
/// truncated, so a chatty error page cannot become an unbounded error value.
#[test]
fn a_server_error_maps_to_api_error_with_a_truncated_body() {
    let loud_body = "boom: ".to_string() + &"E".repeat(6_000);
    let mock = MockEndpoint::start(move |_| Reply::Status(500, loud_body.clone()));
    let client = client_at(&mock);

    match client.complete("sys", "user") {
        Err(AiError::Api { status, body }) => {
            assert_eq!(status, 500);
            assert!(body.starts_with("boom: EEE"), "the head is kept: {body}");
            assert!(
                body.chars().count() <= 2_100,
                "the error body stays bounded: {} chars",
                body.chars().count()
            );
            assert!(body.contains("[truncated]"), "dropped text is marked");
        }
        other => panic!("expected Api{{500}}, got {other:?}"),
    }
}

/// HTTP 401 is an auth failure the operator must see verbatim enough to act on,
/// so the endpoint's own message is surfaced alongside the status.
#[test]
fn an_unauthorized_answer_maps_to_api_error() {
    let mock = MockEndpoint::start(|_| {
        Reply::Status(
            401,
            json!({"error": {"message": "invalid api key", "type": "auth_error"}}).to_string(),
        )
    });
    let client = client_at(&mock);

    match client.complete("sys", "user") {
        Err(AiError::Api { status, body }) => {
            assert_eq!(status, 401);
            assert!(
                body.contains("invalid api key"),
                "the endpoint's reason is surfaced: {body}"
            );
        }
        other => panic!("expected Api{{401}}, got {other:?}"),
    }
}

/// A stream cut mid-JSON is a decode failure, not a panic and not a silent empty
/// answer.
#[test]
fn a_truncated_json_body_maps_to_a_decode_error() {
    let mock = MockEndpoint::start(|_| {
        // Truncated inside the content string: unparseable.
        Reply::Status(
            200,
            r#"{"choices":[{"message":{"role":"assistant","content":"par"#.to_string(),
        )
    });
    let client = client_at(&mock);

    match client.complete("sys", "user") {
        Err(AiError::Decode(msg)) => {
            assert!(
                msg.contains("invalid JSON"),
                "the reason names the malformed body: {msg}"
            );
        }
        other => panic!("expected Decode, got {other:?}"),
    }
}

/// A 2xx whose shape has no assistant content is a decode error. This includes
/// an OpenAI-style `{"error": …}` returned *with* a 2xx, which a relay does: the
/// endpoint's own message must come through rather than a generic failure.
#[test]
fn a_2xx_without_assistant_content_maps_to_a_decode_error() {
    let empty_choices =
        MockEndpoint::start(|_| Reply::Status(200, r#"{"choices":[]}"#.to_string()));
    assert!(matches!(
        client_at(&empty_choices).complete("sys", "user"),
        Err(AiError::Decode(_))
    ));

    let error_object = MockEndpoint::start(|_| {
        Reply::Status(
            200,
            json!({"error": {"message": "upstream quota exceeded"}}).to_string(),
        )
    });
    match client_at(&error_object).complete("sys", "user") {
        Err(AiError::Decode(msg)) => assert!(
            msg.contains("upstream quota exceeded"),
            "the error object's message is surfaced: {msg}"
        ),
        other => panic!("expected Decode, got {other:?}"),
    }
}

/// An *empty* completion is a boundary worth pinning: it is a well-formed
/// response with no text, so it is a successful empty answer — not an error, and
/// not a crash downstream. `payload_mutations` turns it into an empty list.
#[test]
fn an_empty_completion_is_an_empty_answer_not_an_error() {
    let mock = endpoint_answering("");
    let client = client_at(&mock);

    let answer = client
        .complete("sys", "user")
        .expect("an empty completion is still a valid response");
    assert_eq!(answer, "");

    let variants =
        run_payload_mutations(&client, "<script>alert(1)</script>", None).expect("still a success");
    assert!(
        variants.is_empty(),
        "an empty reply yields no variants, not a panic"
    );
}

/// A declared body over the cap is refused on the header alone: the client never
/// pulls megabytes off the socket it has already declared it cannot accept.
#[test]
fn an_oversized_declared_body_is_refused_by_the_cap() {
    let mock = MockEndpoint::start(|_| Reply::Oversized {
        bytes: MAX_RESPONSE_BYTES + 4096,
        declared: true,
    });
    let client = client_at(&mock);

    match client.complete("sys", "user") {
        Err(AiError::Transport(msg)) => {
            assert!(
                msg.contains("cap") && msg.contains(&MAX_RESPONSE_BYTES.to_string()),
                "the refusal names the cap and the declared size: {msg}"
            );
        }
        other => panic!("expected Transport from the size cap, got {other:?}"),
    }
}

/// A body with no declared length is only discoverable by reading it, so the cap
/// must also be enforced across the stream — otherwise a chunked hostile reply
/// could grow the buffer until it OOMs.
#[test]
fn an_oversized_streamed_body_is_refused_while_reading() {
    let mock = MockEndpoint::start(|_| Reply::Oversized {
        bytes: MAX_RESPONSE_BYTES + 64 * 1024,
        declared: false,
    });
    let client = client_at(&mock);

    match client.complete("sys", "user") {
        Err(AiError::Transport(msg)) => {
            assert!(
                msg.contains("cap") && msg.contains(&MAX_RESPONSE_BYTES.to_string()),
                "the streaming refusal names the cap: {msg}"
            );
        }
        other => panic!("expected Transport from the size cap, got {other:?}"),
    }
}

/// A hanging endpoint must be abandoned at the client's configured timeout
/// rather than blocking the caller forever.
#[test]
fn a_hanging_endpoint_is_abandoned_at_the_configured_timeout() {
    let mock = MockEndpoint::start(|_| Reply::Hang);
    let client = AiClient::new(
        AiConfig::custom(mock.url(), MODEL, Some(KEY.to_string()))
            .with_timeout(Duration::from_millis(400)),
    )
    .expect("builds");

    let started = std::time::Instant::now();
    match client.complete("sys", "user") {
        Err(AiError::Transport(msg)) => {
            let msg = msg.to_lowercase();
            assert!(
                msg.contains("timed out") || msg.contains("timeout"),
                "the failure names the timeout: {msg}"
            );
        }
        other => panic!("expected a timeout Transport error, got {other:?}"),
    }
    // It really was the timeout that ended the call, not a flaky fast failure.
    assert_eq!(
        mock.request_count(),
        1,
        "the request did reach the endpoint"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the call returned rather than blocking: {:?}",
        started.elapsed()
    );
}

/// A slow-but-eventually-successful endpoint is *not* a timeout: the bound is a
/// ceiling, not a latency target.
#[test]
fn a_slow_endpoint_still_answers_inside_the_timeout() {
    let mock = MockEndpoint::start(|_| {
        Reply::Slow(Duration::from_millis(300), 200, completion("slow but ok"))
    });
    let client = AiClient::new(
        AiConfig::custom(mock.url(), MODEL, Some(KEY.to_string()))
            .with_timeout(Duration::from_secs(5)),
    )
    .expect("builds");

    let out = client
        .complete("sys", "user")
        .expect("300 ms is inside a 5 s bound");
    assert_eq!(out, "slow but ok");
}

/// A missing API key is a pre-flight refusal: the call never leaves the machine.
/// The endpoint is bound and listening precisely so "no request was sent" is a
/// measured fact, not an assumption.
#[test]
fn a_missing_api_key_fails_before_any_request_is_sent() {
    let mock = endpoint_answering("never requested");
    let cfg = AiConfig {
        provider: crate::Provider::NvidiaNim,
        base_url: mock.url(),
        model: MODEL.to_string(),
        api_key: None,
        timeout: crate::config::DEFAULT_REQUEST_TIMEOUT,
    };
    assert!(
        !cfg.is_ready(),
        "a keyed provider without a key is not ready"
    );

    let err = AiClient::new(cfg)
        .err()
        .expect("an unconfigured assistant must refuse, not build");
    match err {
        AiError::NotConfigured(msg) => assert!(
            msg.contains("needs an API key"),
            "the reason names the missing key: {msg}"
        ),
        other => panic!("expected NotConfigured, got {other:?}"),
    }
    assert_eq!(
        mock.request_count(),
        0,
        "nothing was sent for an unconfigured assistant"
    );
}

/// A closed port is a transport error, not a hang and not a panic: the operator
/// gets a reason they can act on (start the endpoint, or fix the URL).
#[test]
fn a_refused_connection_maps_to_a_transport_error() {
    // Bind a listener purely to learn a free port, then drop it so the port is
    // closed by the time the client connects.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind for a free port");
    let addr = closed.local_addr().expect("a bound address");
    drop(closed);

    let client = AiClient::new(
        AiConfig::custom(format!("http://{addr}"), MODEL, Some(KEY.to_string()))
            .with_timeout(Duration::from_secs(5)),
    )
    .expect("builds");

    match client.complete("sys", "user") {
        Err(AiError::Transport(msg)) => assert!(
            !msg.is_empty(),
            "a transport failure explains itself: {msg}"
        ),
        other => panic!("expected Transport, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Configuration override, end to end
// ---------------------------------------------------------------------------

/// `CAMIO_AI_BASE_URL` is the documented local/testing affordance: it moves the
/// endpoint and nothing else. This test drives `from_env` against the mock so
/// the override is proven at the transport, not just on the struct.
#[test]
fn the_base_url_environment_override_reaches_the_local_endpoint() {
    let _cleanup = EnvCleanup;
    let mock = endpoint_answering("routed by the environment");

    std::env::set_var("CAMIO_AI_PROVIDER", "ollama");
    std::env::set_var("CAMIO_AI_MODEL", MODEL);
    std::env::set_var("CAMIO_AI_BASE_URL", mock.url());

    let cfg = AiConfig::from_env();
    assert_eq!(cfg.base_url, mock.url(), "the override moved the endpoint");
    assert_eq!(cfg.model, MODEL, "and left the model alone");
    assert!(cfg.is_ready(), "Ollama needs no key");

    let client = AiClient::new(cfg).expect("a ready config builds a client");
    let out = client
        .complete("sys", "user")
        .expect("the environment-named endpoint answers");
    assert_eq!(out, "routed by the environment");

    let req = mock.only_request();
    assert_eq!(req.json()["model"], MODEL);
    assert_eq!(
        req.header("authorization"),
        None,
        "Ollama is keyless: the override must not invent a token"
    );
}
