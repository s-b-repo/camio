//! WebDriver BiDi network-capture codec (plan §5 "Browser traffic capture",
//! F05 — the browser-native capture path for the *managed* browser).
//!
//! The managed Camoufox browser speaks WebDriver BiDi. Capturing its traffic
//! means subscribing to `network.*` events and turning each into Camio's
//! [`HttpExchange`] model. This module is the **pure** half of that: it builds
//! the subscribe command and decodes BiDi event JSON into exchanges, so it is
//! fully unit-testable without a live browser. The WebSocket transport and the
//! browser launch (enabling the remote agent) are the separate, browser-
//! dependent glue that drives this codec.
//!
//! BiDi's `network.responseCompleted` event carries request and response
//! metadata (method, URL, status, headers) but **not** the response body, so a
//! captured exchange has an empty body — missing data stays explicitly absent
//! (plan §4.1) rather than being fabricated. A later interception or a BiDi
//! `network.getData` call can fill it in.

use camio_core::{Body, HeaderList, HttpExchange, HttpRequest, HttpResponse, HttpVersion, Source};
use serde_json::{json, Value};

/// The network events Camio subscribes to for capture.
pub const CAPTURE_EVENTS: &[&str] = &[
    "network.beforeRequestSent",
    "network.responseCompleted",
    "network.fetchError",
];

/// Build the BiDi `session.new` command that establishes a session before
/// subscribing (the first message a client sends after the WebSocket opens).
pub fn session_new_command(id: u64) -> Value {
    json!({
        "id": id,
        "method": "session.new",
        "params": { "capabilities": {} },
    })
}

/// The WebSocket path for a BiDi session.
///
/// * `None` — the **root** endpoint (`/session`), where `session.new` runs and
///   where a fresh session is created.
/// * `Some(id)` — an **existing** session (`/session/<id>`), which is the only
///   way to observe a browser that already has a session (the remote agent
///   answers `session.new` with `session not created` once one exists).
///
/// This distinction is the difference between capturing the operator's traffic
/// and silently capturing nothing: attaching to the wrong endpoint yields a
/// session with no browsing contexts, so zero events arrive and the capture
/// *looks* successful (plan §4.1: missing data stays explicitly absent).
pub fn session_path(session_id: Option<&str>) -> String {
    match session_id {
        Some(id) if !id.is_empty() => format!("/session/{id}"),
        _ => "/session".to_string(),
    }
}

/// Build the `session.status` command (a cheap liveness/ownership probe for an
/// attached session).
pub fn session_status_command(id: u64) -> Value {
    json!({ "id": id, "method": "session.status", "params": {} })
}

/// Release a subscription created by [`subscribe_network_command_for`], so the
/// session returns to its prior state when the client disconnects (see
/// [`AttachInfo::subscription_id`] for why this is mandatory).
pub fn unsubscribe_command(id: u64, subscription: &str) -> Value {
    json!({
        "id": id,
        "method": "session.unsubscribe",
        "params": { "subscriptions": [subscription] },
    })
}

/// `session.unsubscribe` in its events form: release every subscription to the
/// capture events, in any context. Used when the caller did not keep the
/// subscription handle (a probe that only checks whether a command exists).
pub fn unsubscribe_events_command(id: u64) -> Value {
    json!({
        "id": id,
        "method": "session.unsubscribe",
        "params": { "events": CAPTURE_EVENTS, "contexts": [] },
    })
}

/// Build the `browsingContext.getTree` command, which lists the session's
/// browsing contexts (tabs/windows) so capture can be scoped to them.
pub fn browsing_context_get_tree_command(id: u64) -> Value {
    json!({ "id": id, "method": "browsingContext.getTree", "params": {} })
}

/// Build a WebDriver BiDi `script.evaluate` command for a browsing context (F23).
pub fn script_evaluate_command(id: u64, context: &str, expression: &str) -> Value {
    json!({
        "id": id,
        "method": "script.evaluate",
        "params": {
            "expression": expression,
            "target": { "context": context },
            "awaitPromise": false,
            "resultOwnership": "none",
        },
    })
}

/// Evaluate a JavaScript expression in `context` via `script.evaluate` and
/// return its string or JSON value using `next_reply` + `parse_command_outcome`.
pub fn eval_in_context(
    transport: &mut impl BiDiTransport,
    id: u64,
    context: &str,
    expression: &str,
) -> Result<Value, String> {
    transport
        .send(&script_evaluate_command(id, context, expression))
        .map_err(|e| format!("sending script.evaluate: {e}"))?;
    let reply = next_reply(transport, id)
        .map_err(|e| format!("reading script.evaluate reply: {e}"))?
        .ok_or_else(|| "BiDi connection closed waiting for script.evaluate".to_string())?;
    match parse_command_outcome(&reply) {
        Some(CommandOutcome::Ok(res)) => {
            if let Some(exc) = res.get("exceptionDetails") {
                let text = exc
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or("script exception");
                return Err(format!("script exception: {text}"));
            }
            Ok(res
                .get("result")
                .and_then(|r| r.get("value"))
                .cloned()
                .unwrap_or(res))
        }
        Some(CommandOutcome::Err { error, message }) => {
            Err(format!("BiDi error {error}: {message}"))
        }
        None => Err("malformed BiDi reply to script.evaluate".to_string()),
    }
}

/// Extract the browsing-context ids from a `browsingContext.getTree` result,
/// descending into children (a window's tabs are nested).
pub fn parse_contexts(result: &Value) -> Vec<String> {
    fn walk(node: &Value, out: &mut Vec<String>) {
        if let Some(id) = node.get("context").and_then(Value::as_str) {
            out.push(id.to_string());
        }
        if let Some(children) = node.get("children").and_then(Value::as_array) {
            for child in children {
                walk(child, out);
            }
        }
    }
    let mut out = Vec::new();
    if let Some(contexts) = result.get("contexts").and_then(Value::as_array) {
        for c in contexts {
            walk(c, &mut out);
        }
    }
    out
}

/// Build the BiDi `session.subscribe` command that turns on network capture.
///
/// `contexts` narrows the subscription to specific browsing contexts. An empty
/// slice subscribes globally (every context in the session), which is what an
/// operator wants: traffic in *any* tab is captured.
pub fn subscribe_network_command(id: u64) -> Value {
    subscribe_network_command_for(id, &[])
}

/// `session.subscribe` scoped to specific browsing contexts.
pub fn subscribe_network_command_for(id: u64, contexts: &[String]) -> Value {
    let mut params = serde_json::Map::new();
    params.insert("events".into(), json!(CAPTURE_EVENTS));
    if !contexts.is_empty() {
        params.insert("contexts".into(), json!(contexts));
    }
    json!({ "id": id, "method": "session.subscribe", "params": Value::Object(params) })
}

// ---------------------------------------------------------------------------
// Command outcomes (F05): a BiDi reply is either a result or an error, and a
// client that ignores the difference reports success while capturing nothing.
// ---------------------------------------------------------------------------

/// The outcome of one BiDi command, as reported by the remote agent.
#[derive(Debug, Clone, PartialEq)]
pub enum CommandOutcome {
    /// The command succeeded; carries the `result` object.
    Ok(Value),
    /// The command failed; the remote agent's `error` code and message.
    Err { error: String, message: String },
}

impl CommandOutcome {
    pub fn is_ok(&self) -> bool {
        matches!(self, CommandOutcome::Ok(_))
    }
    /// Machine-readable error code (`unknown command`, `no such frame`, …).
    pub fn error_code(&self) -> Option<&str> {
        match self {
            CommandOutcome::Err { error, .. } => Some(error),
            _ => None,
        }
    }
}

/// Decode a BiDi reply message into a [`CommandOutcome`]. Returns `None` for
/// messages that are not command replies (events have no `id`).
pub fn parse_command_outcome(message: &Value) -> Option<CommandOutcome> {
    // An event carries no `id`, so it is not a command reply.
    message.get("id").and_then(Value::as_u64)?;
    if let Some(err) = message.get("error") {
        return Some(CommandOutcome::Err {
            error: err.as_str().unwrap_or("unknown error").to_string(),
            message: message
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        });
    }
    message
        .get("result")
        .cloned()
        .map(CommandOutcome::Ok)
        .or(Some(CommandOutcome::Ok(Value::Null)))
}

/// Why attaching to a BiDi session failed. Each variant names the operator
/// action that resolves it, because the common failure (attaching to the root
/// endpoint of a browser that already has a session) is otherwise invisible.
#[derive(Debug, Clone, PartialEq)]
pub enum AttachError {
    /// The endpoint has no such session — either it never existed, or this is
    /// the root endpoint of a browser that already has one.
    NoSuchSession { message: String },
    /// The remote agent closed the connection.
    Closed,
    /// Transport-level failure (TCP/WebSocket).
    Transport { message: String },
}

impl std::fmt::Display for AttachError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AttachError::NoSuchSession { message } => write!(
                f,
                "no such BiDi session ({message}); pass --session <id> to attach to the \
                 browser's existing session (list them with `camio browser contexts`)"
            ),
            AttachError::Closed => write!(f, "the browser closed the BiDi connection"),
            AttachError::Transport { message } => write!(f, "BiDi transport failed: {message}"),
        }
    }
}

/// What a successfully attached session looks like: the browsing contexts it
/// owns, so the caller can scope capture to them and report them to the
/// operator (an empty list means the capture will see no traffic at all).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AttachInfo {
    pub session_id: String,
    pub contexts: Vec<String>,
    /// `true` when the capture subscription is global (every context, now and
    /// in future); `false` when narrowed to `contexts`.
    pub global_subscription: bool,
    /// The `session.subscribe` handle, which the caller **must** pass to
    /// [`unsubscribe_command`] before disconnecting.
    ///
    /// A subscription outlives its connection: leaving one behind pointed at a
    /// closed socket wedges the remote agent, and every later command on the
    /// session stops being answered (verified against a live Firefox 153
    /// agent: after a probe that never unsubscribed, `browsingContext.create`
    /// received no reply at all). Releasing it is not optional.
    pub subscription_id: Option<String>,
}

/// Attach to a BiDi session over `transport` and turn on network capture.
///
/// `session_id` selects the endpoint ([`session_path`]). The session is
/// verified with `session.status` *before* subscribing, and its contexts are
/// enumerated with `browsingContext.getTree`, so:
/// * a wrong/root endpoint on an already-sessioned browser fails loudly with
///   [`AttachError::NoSuchSession`] instead of silently capturing zero events;
/// * an attached-but-context-less session is visible in [`AttachInfo`].
///
/// With `contexts` empty, capture is subscribed globally (all contexts); when
/// contexts are supplied they narrow the subscription.
pub fn attach_and_subscribe(
    transport: &mut impl BiDiTransport,
    session_id: Option<&str>,
    contexts: &[String],
) -> std::io::Result<Result<AttachInfo, AttachError>> {
    // 1. Prove the endpoint owns a session (and which one).
    transport.send(&session_status_command(1))?;
    let status = match next_reply(transport, 1) {
        Ok(Some(m)) => m,
        Ok(None) => return Ok(Err(AttachError::Closed)),
        Err(e) => {
            return Ok(Err(AttachError::Transport {
                message: e.to_string(),
            }))
        }
    };
    match parse_command_outcome(&status) {
        Some(CommandOutcome::Ok(_)) => {}
        Some(CommandOutcome::Err { error, message }) => {
            let unknown = error == "no such session" || error == "invalid session id";
            return Ok(Err(if unknown {
                AttachError::NoSuchSession { message }
            } else {
                AttachError::Transport {
                    message: format!("{error}: {message}"),
                }
            }));
        }
        None => {
            return Ok(Err(AttachError::Transport {
                message: "no reply to session.status".into(),
            }))
        }
    }

    // 2. Enumerate contexts so the operator knows what will be observed.
    transport.send(&browsing_context_get_tree_command(2))?;
    let mut found = Vec::new();
    if let Ok(Some(m)) = next_reply(transport, 2) {
        if let Some(CommandOutcome::Ok(result)) = parse_command_outcome(&m) {
            found = parse_contexts(&result);
        }
    }

    let mut subscription = None;
    // 3. Subscribe to the capture events. The default is a GLOBAL
    // subscription (no context filter): the browser's contexts are not stable
    // — the operator opens tabs, and a context-scoped subscription silently
    // misses every tab created after it was installed. Scoping is opt-in via
    // `contexts` (verified against a live Firefox 153 agent, 2026-12-06: a
    // context-scoped subscription captured zero events from a tab opened after
    // attaching).
    let scope: Vec<String> = if contexts.is_empty() {
        Vec::new()
    } else {
        contexts.to_vec()
    };
    transport.send(&subscribe_network_command_for(3, &scope))?;
    match next_reply(transport, 3) {
        Ok(Some(m)) => match parse_command_outcome(&m) {
            Some(CommandOutcome::Ok(result)) => {
                subscription = result
                    .get("subscription")
                    .and_then(Value::as_str)
                    .map(str::to_string);
            }
            Some(CommandOutcome::Err { error, message }) => {
                return Ok(Err(AttachError::Transport {
                    message: format!("session.subscribe failed: {error}: {message}"),
                }));
            }
            None => {}
        },
        Ok(None) => return Ok(Err(AttachError::Closed)),
        Err(e) => {
            return Ok(Err(AttachError::Transport {
                message: e.to_string(),
            }))
        }
    }

    Ok(Ok(AttachInfo {
        session_id: session_id.unwrap_or("(new)").to_string(),
        contexts: if contexts.is_empty() {
            found
        } else {
            contexts.to_vec()
        },
        // Whether the subscription is global (observing every tab, including
        // ones opened later) or narrowed to the operator's context list.
        global_subscription: contexts.is_empty(),
        subscription_id: subscription,
    }))
}

/// Read the next message that answers command `id`, skipping events (which
/// carry no `id`). Returns `Ok(None)` when the transport closes first.
pub fn next_reply(transport: &mut impl BiDiTransport, id: u64) -> std::io::Result<Option<Value>> {
    // Bounded so a browser that never answers cannot hang the CLI forever.
    const REPLY_DEADLINE_READS: usize = 200;
    for _ in 0..REPLY_DEADLINE_READS {
        match transport.recv() {
            Ok(Some(message)) => {
                if message.get("id").and_then(Value::as_u64) == Some(id) {
                    return Ok(Some(message));
                }
            }
            Ok(None) => return Ok(None),
            Err(ref e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

/// Decode BiDi headers (`[{name, value:{type:"string", value}}]`, or the simpler
/// `[{name, value}]` some builds emit) into a [`HeaderList`], preserving order.
fn parse_headers(value: &Value) -> HeaderList {
    let mut headers = HeaderList::new();
    if let Some(arr) = value.as_array() {
        for item in arr {
            let Some(name) = item.get("name").and_then(Value::as_str) else {
                continue;
            };
            // `value` is either `{ "type": "string", "value": "…" }` or a bare
            // string, depending on the BiDi build.
            let val = item.get("value").and_then(|v| {
                v.get("value")
                    .and_then(Value::as_str)
                    .or_else(|| v.as_str())
            });
            if let Some(val) = val {
                headers.push(name, val);
            }
        }
    }
    headers
}

/// Decode a BiDi `network.responseCompleted` event into a captured
/// [`HttpExchange`] ([`Source::Browser`]). Returns `None` if the event is not a
/// completed response or lacks a request URL.
pub fn parse_response_completed(event: &Value) -> Option<HttpExchange> {
    if event.get("method").and_then(Value::as_str) != Some("network.responseCompleted") {
        return None;
    }
    let params = event.get("params")?;

    let req = params.get("request")?;
    let url = req.get("url").and_then(Value::as_str)?;
    let mut request = HttpRequest::get(url);
    request.method = req
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("GET")
        .to_string();
    request.headers = parse_headers(req.get("headers").unwrap_or(&Value::Null));

    let resp = params.get("response")?;
    let status = resp.get("status").and_then(Value::as_u64).unwrap_or(0) as u16;
    let reason = resp
        .get("statusText")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let response = HttpResponse {
        status,
        version: HttpVersion::Http11,
        reason,
        headers: parse_headers(resp.get("headers").unwrap_or(&Value::Null)),
        // BiDi does not deliver the body in this event; keep it explicitly empty.
        body: Body::empty(),
    };

    Some(HttpExchange::new(request, Source::Browser).with_response(response))
}

/// Decode a `network.fetchError` event into the failed request's URL and error
/// text, for logging a capture that never produced a response.
pub fn parse_fetch_error(event: &Value) -> Option<(String, String)> {
    if event.get("method").and_then(Value::as_str) != Some("network.fetchError") {
        return None;
    }
    let params = event.get("params")?;
    let url = params
        .get("request")
        .and_then(|r| r.get("url"))
        .and_then(Value::as_str)?
        .to_string();
    let error = params
        .get("errorText")
        .and_then(Value::as_str)
        .unwrap_or("fetch error")
        .to_string();
    Some((url, error))
}

// ---------------------------------------------------------------------------
// Interception: pause / edit / continue / drop (plan §5, F05)
// ---------------------------------------------------------------------------

/// A request paused by an interception at the `beforeRequestSent` phase: the
/// operator may continue it (optionally edited) or drop it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PausedRequest {
    pub request_id: String,
    pub url: String,
    pub method: String,
}

/// Decode a `network.beforeRequestSent` event into the paused request, if the
/// event is an interception pause (it carries `isBlocked: true`).
pub fn parse_before_request_sent(event: &Value) -> Option<PausedRequest> {
    if event.get("method").and_then(Value::as_str) != Some("network.beforeRequestSent") {
        return None;
    }
    let params = event.get("params")?;
    // `network.beforeRequestSent` fires for EVERY request once the operator has
    // subscribed to network events; only requests actually held by an intercept
    // carry `isBlocked: true`. Returning a PausedRequest for an unblocked event
    // would make a caller try to continue/fail a request the browser never
    // paused, so gate on the flag (BiDi spec: BaseParameters.isBlocked).
    if params.get("isBlocked").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let req = params.get("request")?;
    Some(PausedRequest {
        request_id: req.get("request").and_then(Value::as_str)?.to_string(),
        url: req
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        method: req
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET")
            .to_string(),
    })
}

/// Enable request interception at the `beforeRequestSent` phase (so matching
/// requests pause for the operator).
pub fn add_intercept_command(id: u64) -> Value {
    json!({
        "id": id,
        "method": "network.addIntercept",
        "params": { "phases": ["beforeRequestSent"] },
    })
}

/// Continue a paused request unchanged.
pub fn continue_request_command(id: u64, request_id: &str) -> Value {
    json!({
        "id": id,
        "method": "network.continueRequest",
        "params": { "request": request_id },
    })
}

/// Continue a paused request with edits: any of method, headers, or body may be
/// overridden (headers/body use BiDi's `{type:"string", value}` shape).
pub fn continue_request_edited_command(
    id: u64,
    request_id: &str,
    method: Option<&str>,
    headers: Option<&[(String, String)]>,
    body: Option<&str>,
) -> Value {
    let mut params = serde_json::Map::new();
    params.insert("request".into(), json!(request_id));
    if let Some(m) = method {
        params.insert("method".into(), json!(m));
    }
    if let Some(hs) = headers {
        params.insert(
            "headers".into(),
            Value::Array(
                hs.iter()
                    .map(|(n, v)| json!({ "name": n, "value": { "type": "string", "value": v } }))
                    .collect(),
            ),
        );
    }
    if let Some(b) = body {
        params.insert("body".into(), json!({ "type": "string", "value": b }));
    }
    json!({ "id": id, "method": "network.continueRequest", "params": Value::Object(params) })
}

/// Drop a paused request (fail it so it never reaches the origin).
pub fn fail_request_command(id: u64, request_id: &str) -> Value {
    json!({
        "id": id,
        "method": "network.failRequest",
        "params": { "request": request_id },
    })
}

/// Disable an interception previously installed with [`add_intercept_command`]
/// (its handle comes back in that command's result).
pub fn remove_intercept_command(id: u64, intercept: &str) -> Value {
    json!({
        "id": id,
        "method": "network.removeIntercept",
        "params": { "intercept": intercept },
    })
}

/// Ask the browser for a request's captured data (request/response body) by
/// request id. Firefox reports `no such network data` unless the request was
/// intercepted, so callers must treat a missing body as *absent* (plan §4.1)
/// rather than fabricating one.
pub fn get_data_command(id: u64, request_id: &str, data_type: &str) -> Value {
    json!({
        "id": id,
        "method": "network.getData",
        "params": { "request": request_id, "dataType": data_type },
    })
}

/// The BiDi commands probed by `camio browser probe` (F05's *tested protocol
/// capability matrix*). Each entry is (method, why-it-matters): a browser that
/// does not implement one of these cannot support the corresponding surface, and
/// the operator should be told that instead of discovering it mid-run.
pub const CAPABILITY_PROBES: &[(&str, &str)] = &[
    ("session.status", "session attachment / liveness"),
    ("browsingContext.getTree", "context scoping for capture"),
    ("session.subscribe", "event subscription"),
    (
        "network.addIntercept",
        "request interception (pause/edit/continue/drop)",
    ),
    ("network.continueRequest", "continue a paused request"),
    ("network.continueRequest", "continue an edited request"),
    ("network.failRequest", "drop a paused request"),
    ("network.getData", "body retrieval for captured exchanges"),
    ("script.evaluate", "browser-assisted DOM inspection (F23)"),
];

/// Accumulates captured exchanges from a stream of BiDi messages. Transport-
/// agnostic: feed it each raw message (command result or event) and it keeps the
/// completed responses and records fetch errors. This is the capture state
/// machine — fully testable without a live browser.
#[derive(Default)]
pub struct BiDiCapture {
    exchanges: Vec<HttpExchange>,
    errors: Vec<(String, String)>,
}

impl BiDiCapture {
    pub fn new() -> Self {
        BiDiCapture::default()
    }

    /// Process one raw BiDi message: a `network.responseCompleted` event becomes
    /// a captured exchange, a `network.fetchError` is recorded, anything else is
    /// ignored.
    pub fn ingest(&mut self, message: &Value) {
        if let Some(ex) = parse_response_completed(message) {
            self.exchanges.push(ex);
        } else if let Some(err) = parse_fetch_error(message) {
            self.errors.push(err);
        }
    }

    pub fn exchanges(&self) -> &[HttpExchange] {
        &self.exchanges
    }

    pub fn errors(&self) -> &[(String, String)] {
        &self.errors
    }

    pub fn into_exchanges(self) -> Vec<HttpExchange> {
        self.exchanges
    }
}

/// A BiDi message transport (a WebSocket to the browser's remote agent, in
/// production). Abstracted so the capture loop is testable with a mock; the real
/// WebSocket implementation is the browser-dependent glue that plugs in here.
pub trait BiDiTransport {
    /// Send one BiDi command/JSON message.
    fn send(&mut self, message: &Value) -> std::io::Result<()>;
    /// Receive the next message, or `None` when the connection is closed.
    fn recv(&mut self) -> std::io::Result<Option<Value>>;
}

/// Subscribe to network events over `transport` and capture completed exchanges
/// until it closes or `stop` returns true. Pure over the transport, so the whole
/// capture session is unit-tested with a mock transport.
pub fn capture_session(
    transport: &mut impl BiDiTransport,
    mut stop: impl FnMut() -> bool,
) -> std::io::Result<BiDiCapture> {
    transport.send(&subscribe_network_command(1))?;
    let mut capture = BiDiCapture::new();
    while !stop() {
        match transport.recv() {
            Ok(Some(message)) => capture.ingest(&message),
            Ok(None) => break,
            Err(ref e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(capture)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_new_command_is_well_formed() {
        let cmd = session_new_command(1);
        assert_eq!(cmd["method"], "session.new");
        assert!(cmd["params"]["capabilities"].is_object());
    }

    #[test]
    fn subscribe_command_targets_network_events() {
        let cmd = subscribe_network_command(7);
        assert_eq!(cmd["id"], 7);
        assert_eq!(cmd["method"], "session.subscribe");
        let events = cmd["params"]["events"].as_array().unwrap();
        assert!(events.iter().any(|e| e == "network.responseCompleted"));
    }

    #[test]
    fn decodes_a_response_completed_event() {
        let event = json!({
            "method": "network.responseCompleted",
            "params": {
                "request": {
                    "request": "req-1",
                    "url": "https://app.test/api?id=5",
                    "method": "POST",
                    "headers": [
                        { "name": "Content-Type", "value": { "type": "string", "value": "application/json" } },
                        { "name": "X-Bare", "value": "bareform" }
                    ]
                },
                "response": {
                    "url": "https://app.test/api?id=5",
                    "status": 201,
                    "statusText": "Created",
                    "headers": [
                        { "name": "Server", "value": { "type": "string", "value": "nginx" } }
                    ]
                }
            }
        });
        let ex = parse_response_completed(&event).expect("should decode");
        assert_eq!(ex.request.method, "POST");
        assert_eq!(ex.request.url, "https://app.test/api?id=5");
        assert_eq!(
            ex.request.headers.get("Content-Type"),
            Some("application/json")
        );
        // Bare-string header value form is handled too.
        assert_eq!(ex.request.headers.get("X-Bare"), Some("bareform"));
        let resp = ex.response.as_ref().unwrap();
        assert_eq!(resp.status, 201);
        assert_eq!(resp.reason.as_deref(), Some("Created"));
        assert_eq!(resp.headers.get("Server"), Some("nginx"));
        // No body is delivered in this event.
        assert!(resp.body.is_empty());
        assert_eq!(ex.source, Source::Browser);
    }

    #[test]
    fn ignores_a_non_response_event() {
        let event = json!({ "method": "network.beforeRequestSent", "params": {} });
        assert!(parse_response_completed(&event).is_none());
    }

    #[test]
    fn missing_request_url_is_none() {
        let event = json!({
            "method": "network.responseCompleted",
            "params": { "request": { "method": "GET" }, "response": { "status": 200 } }
        });
        assert!(parse_response_completed(&event).is_none());
    }

    /// A mock transport that replays a queued sequence of messages, then closes.
    struct MockTransport {
        sent: Vec<Value>,
        inbox: std::collections::VecDeque<Value>,
    }
    impl BiDiTransport for MockTransport {
        fn send(&mut self, message: &Value) -> std::io::Result<()> {
            self.sent.push(message.clone());
            Ok(())
        }
        fn recv(&mut self) -> std::io::Result<Option<Value>> {
            Ok(self.inbox.pop_front())
        }
    }

    fn response_event(url: &str, status: u64) -> Value {
        json!({
            "method": "network.responseCompleted",
            "params": {
                "request": { "url": url, "method": "GET", "headers": [] },
                "response": { "status": status, "headers": [] }
            }
        })
    }

    #[test]
    fn capture_session_subscribes_then_accumulates_exchanges() {
        let mut t = MockTransport {
            sent: Vec::new(),
            inbox: [
                response_event("https://a.test/1", 200),
                json!({ "method": "network.beforeRequestSent", "params": {} }), // ignored
                response_event("https://a.test/2", 404),
            ]
            .into_iter()
            .collect(),
        };
        let capture = capture_session(&mut t, || false).unwrap();
        // It subscribed to network events first.
        assert_eq!(t.sent.len(), 1);
        assert_eq!(t.sent[0]["method"], "session.subscribe");
        // Two completed responses captured, the non-response event ignored.
        assert_eq!(capture.exchanges().len(), 2);
        assert_eq!(capture.exchanges()[0].request.url, "https://a.test/1");
        assert_eq!(
            capture.exchanges()[1].response.as_ref().unwrap().status,
            404
        );
    }

    #[test]
    fn capture_session_stops_when_asked() {
        let mut t = MockTransport {
            sent: Vec::new(),
            inbox: [response_event("https://a.test/1", 200)]
                .into_iter()
                .collect(),
        };
        // stop() true immediately → no messages consumed after subscribe.
        let capture = capture_session(&mut t, || true).unwrap();
        assert!(capture.exchanges().is_empty());
    }

    #[test]
    fn capture_records_fetch_errors_separately() {
        let mut capture = BiDiCapture::new();
        capture.ingest(&json!({
            "method": "network.fetchError",
            "params": { "request": { "url": "https://x.test/down" }, "errorText": "boom" }
        }));
        assert!(capture.exchanges().is_empty());
        assert_eq!(capture.errors().len(), 1);
        assert_eq!(capture.errors()[0].0, "https://x.test/down");
    }

    #[test]
    fn parses_a_paused_request() {
        let event = json!({
            "method": "network.beforeRequestSent",
            "params": { "isBlocked": true, "request": {
                "request": "req-9", "url": "https://x.test/login", "method": "POST"
            } }
        });
        let paused = parse_before_request_sent(&event).unwrap();
        assert_eq!(paused.request_id, "req-9");
        assert_eq!(paused.url, "https://x.test/login");
        assert_eq!(paused.method, "POST");
    }

    #[test]
    fn an_unblocked_before_request_sent_is_not_a_pause() {
        // The event fires for every request; without `isBlocked: true` it is an
        // ordinary (non-intercepted) request and must NOT be reported as paused,
        // or a caller would try to continue/fail a request the browser never held.
        let unblocked = json!({
            "method": "network.beforeRequestSent",
            "params": { "isBlocked": false, "request": {
                "request": "req-1", "url": "https://x.test/", "method": "GET"
            } }
        });
        assert!(parse_before_request_sent(&unblocked).is_none());
        // Absent flag is treated the same as false.
        let no_flag = json!({
            "method": "network.beforeRequestSent",
            "params": { "request": { "request": "req-2", "url": "https://x.test/", "method": "GET" } }
        });
        assert!(parse_before_request_sent(&no_flag).is_none());
    }

    #[test]
    fn interception_commands_are_well_formed() {
        assert_eq!(add_intercept_command(1)["method"], "network.addIntercept");
        assert_eq!(
            continue_request_command(2, "req-9")["params"]["request"],
            "req-9"
        );
        assert_eq!(
            fail_request_command(3, "req-9")["method"],
            "network.failRequest"
        );

        // Edited continue carries method + headers + body in BiDi shape.
        let headers = vec![("X-Edited".to_string(), "yes".to_string())];
        let cmd =
            continue_request_edited_command(4, "req-9", Some("PUT"), Some(&headers), Some("{}"));
        assert_eq!(cmd["method"], "network.continueRequest");
        assert_eq!(cmd["params"]["method"], "PUT");
        assert_eq!(cmd["params"]["headers"][0]["name"], "X-Edited");
        assert_eq!(cmd["params"]["headers"][0]["value"]["value"], "yes");
        assert_eq!(cmd["params"]["body"]["value"], "{}");
    }

    #[test]
    fn decodes_a_fetch_error() {
        let event = json!({
            "method": "network.fetchError",
            "params": { "request": { "url": "https://x.test/down" }, "errorText": "NS_ERROR_CONNECTION_REFUSED" }
        });
        let (url, err) = parse_fetch_error(&event).unwrap();
        assert_eq!(url, "https://x.test/down");
        assert!(err.contains("CONNECTION_REFUSED"));
    }

    #[test]
    fn parse_response_completed_requires_matching_method() {
        let no_method = json!({
            "id": 1,
            "params": {
                "request": { "url": "https://x.test/", "method": "GET" },
                "response": { "status": 200 }
            }
        });
        assert!(parse_response_completed(&no_method).is_none());
    }

    // -----------------------------------------------------------------------
    // Session attachment (F05): verified against the live message shapes a real
    // Firefox 153 remote agent emits, captured 2026-12-06.
    // -----------------------------------------------------------------------

    #[test]
    fn session_path_selects_root_or_existing_session() {
        assert_eq!(session_path(None), "/session");
        assert_eq!(session_path(Some("")), "/session");
        assert_eq!(session_path(Some("abc-123")), "/session/abc-123");
    }

    #[test]
    fn command_outcome_decodes_success_and_error() {
        let ok = json!({ "id": 4, "result": { "contexts": [] } });
        match parse_command_outcome(&ok) {
            Some(CommandOutcome::Ok(result)) => assert!(result.get("contexts").is_some()),
            other => panic!("expected Ok, got {other:?}"),
        }
        // Firefox's real reply to `session.new` on an already-sessioned browser:
        // {"type":"error","id":1,"error":"session not created","message":"Session is already started"}
        let err = json!({
            "type": "error", "id": 1, "error": "session not created",
            "message": "Session is already started"
        });
        match parse_command_outcome(&err) {
            Some(CommandOutcome::Err { error, message }) => {
                assert_eq!(error, "session not created");
                assert!(message.contains("already started"));
            }
            other => panic!("expected Err, got {other:?}"),
        }
        // An event (no id) is not a command reply.
        let event = json!({ "method": "network.responseCompleted", "params": {} });
        assert!(parse_command_outcome(&event).is_none());
    }

    #[test]
    fn contexts_are_extracted_from_the_get_tree_result() {
        // Live shape: windows nest their tabs in `children`.
        let result = json!({ "contexts": [
            { "context": "win-1", "children": [
                { "context": "tab-a", "children": [] },
                { "context": "tab-b" }
            ]}
        ]});
        assert_eq!(parse_contexts(&result), vec!["win-1", "tab-a", "tab-b"]);
        assert!(parse_contexts(&json!({})).is_empty());
    }

    #[test]
    fn subscribe_command_can_be_scoped_to_contexts() {
        let global = subscribe_network_command(2);
        assert!(global["params"].get("contexts").is_none());
        let scoped = subscribe_network_command_for(2, &["tab-a".to_string()]);
        assert_eq!(scoped["params"]["contexts"][0], "tab-a");
        assert_eq!(scoped["params"]["events"][0], "network.beforeRequestSent");
    }

    /// A mock transport that answers each command from a queue of replies.
    struct ScriptedTransport {
        sent: Vec<Value>,
        replies: std::collections::VecDeque<Option<Value>>,
        events: std::collections::VecDeque<Value>,
    }
    impl BiDiTransport for ScriptedTransport {
        fn send(&mut self, message: &Value) -> std::io::Result<()> {
            self.sent.push(message.clone());
            Ok(())
        }
        fn recv(&mut self) -> std::io::Result<Option<Value>> {
            if let Some(ev) = self.events.pop_front() {
                return Ok(Some(ev));
            }
            Ok(self.replies.pop_front().unwrap_or(None))
        }
    }

    fn transport_with(replies: Vec<Value>) -> ScriptedTransport {
        ScriptedTransport {
            sent: Vec::new(),
            replies: replies
                .into_iter()
                .map(Some)
                .chain(std::iter::once(None))
                .collect(),
            events: std::collections::VecDeque::new(),
        }
    }

    #[test]
    fn attach_subscribes_and_reports_contexts() {
        let mut t = transport_with(vec![
            json!({ "id": 1, "result": { "ready": true } }),
            json!({ "id": 2, "result": { "contexts": [ { "context": "tab-a" } ] } }),
            json!({ "id": 3, "result": {} }),
        ]);
        let info = attach_and_subscribe(&mut t, Some("sess-1"), &[])
            .unwrap()
            .unwrap();
        assert_eq!(info.session_id, "sess-1");
        assert_eq!(info.contexts, vec!["tab-a"]);
        // No context filter by default: every tab is observed, including ones
        // opened after attaching.
        assert!(info.global_subscription);
        assert!(t
            .sent
            .iter()
            .any(|m| m["method"] == "session.subscribe" && m["params"].get("contexts").is_none()));
        // status → getTree → subscribe, in that order.
        let methods: Vec<&str> = t
            .sent
            .iter()
            .map(|m| m["method"].as_str().unwrap())
            .collect();
        assert_eq!(
            methods,
            vec![
                "session.status",
                "browsingContext.getTree",
                "session.subscribe"
            ]
        );
    }

    #[test]
    fn attach_to_an_already_sessioned_root_endpoint_fails_loudly() {
        // Exactly what a real remote agent answers when `session.new` was used
        // against a browser that already has a session. Silent zero-capture is
        // the bug this prevents.
        let mut t = transport_with(vec![json!({
            "id": 1, "type": "error", "error": "no such session",
            "message": "Session is already started"
        })]);
        let err = attach_and_subscribe(&mut t, None, &[])
            .unwrap()
            .unwrap_err();
        match err {
            AttachError::NoSuchSession { .. } => {}
            other => panic!("expected NoSuchSession, got {other:?}"),
        }
        // The message names the remedy.
        assert!(err.to_string().contains("--session"));
        // Nothing was subscribed on the failed path.
        assert!(t.sent.iter().all(|m| m["method"] != "session.subscribe"));
    }

    #[test]
    fn attach_reports_a_closed_connection() {
        let mut t = transport_with(vec![]);
        match attach_and_subscribe(&mut t, Some("s"), &[])
            .unwrap()
            .unwrap_err()
        {
            AttachError::Closed => {}
            other => panic!("expected Closed, got {other:?}"),
        }
    }

    #[test]
    fn attach_skips_events_while_waiting_for_a_reply() {
        let mut t = ScriptedTransport {
            sent: Vec::new(),
            replies: [
                json!({ "id": 1, "result": { "ready": true } }),
                json!({ "id": 2, "result": { "contexts": [ { "context": "tab-x" } ] } }),
                json!({ "id": 3, "result": {} }),
            ]
            .into_iter()
            .map(Some)
            .collect(),
            events: [json!({ "method": "network.beforeRequestSent", "params": {} })]
                .into_iter()
                .collect(),
        };
        let info = attach_and_subscribe(&mut t, Some("s"), &[])
            .unwrap()
            .unwrap();
        assert_eq!(info.contexts, vec!["tab-x"]);
        assert!(info.global_subscription);
    }

    #[test]
    fn interception_helpers_are_well_formed() {
        assert_eq!(
            remove_intercept_command(9, "int-1")["params"]["intercept"],
            "int-1"
        );
        assert_eq!(
            get_data_command(9, "req-1", "response")["params"]["dataType"],
            "response"
        );
        assert_eq!(CAPABILITY_PROBES.len(), 9);
    }
}
