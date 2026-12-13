//! WebSocket-message input discovery and injection (plan item F10).
//!
//! ## Why this exists
//!
//! `planned.md` §3.1 recorded F10's residual as *"WebSocket-message input
//! discovery (needs the live WS frame model)"*. The premise is wrong in a
//! useful way: the frame model does **not** need a live browser or a live
//! socket. `camio_proxy::ws` already decodes RFC 6455 frames straight off the
//! byte stream the `ws://` relay carries — `decode_frames(bytes, from_server)`
//! unmasks each payload and reports its opcode and direction, entirely offline,
//! from a capture. So the payloads of both directions are available without
//! anything being connected, which is exactly the precondition
//! [`crate::discover::discover_inputs`] has for HTTP bodies.
//!
//! This module therefore works at the **message** level: the caller hands over
//! one [`WsMessage`] per decoded payload (opcode + direction + bytes) and gets
//! back the injection points inside those payloads, plus a way to rewrite one
//! of them for replay.
//!
//! ## Why there is no `camio-proxy` dependency
//!
//! [`WsMessage`] mirrors the four fields discovery and injection actually use
//! (`payload`, `opcode`, `from_server`) and drops the wire-level ones
//! (`wire`, `rsv`, `fin`) that only the relay needs, so this crate stays the
//! pure, dependency-light module `lib.rs` documents (plan §14 "prefer std /
//! hand-rolling") and the conversion from a decoded frame is one line at the
//! call site:
//!
//! ```ignore
//! // camio-proxy side, after the upgrade — the relay already decodes frames:
//! let (frames, _) = camio_proxy::ws::decode_frames(&buf, from_server);
//! let messages: Vec<WsMessage> = frames
//!     .into_iter()
//!     .map(|f| WsMessage::new(f.payload, f.opcode, f.from_server))
//!     .collect();
//! let inputs = camio_automate::ws_inputs::collect_ws_inputs(&messages);
//! ```
//!
//! ## What is discovered
//!
//! Per message, in the same spirit as [`crate::discover::discover_inputs`]
//! (plan §10 "Discover inputs in ... JSON/XML, GraphQL variables, **WebSocket messages**"):
//!
//! * **JSON scalar fields**, nested, at the same dotted paths the HTTP JSON discoverer produces (`user.name`, `items.0.sku`) - they come from the *same* walker, so `InputContext` references line up.
//! * **Query-string parameters**, in two shapes: a message that *is* a pair/URL string (`action=buy&item=3`, `/ws?token=abc`), and a query string *embedded* in a JSON string field (`{"path":"/v1/items?limit=10"}`), addressed `field?param`.
//! * **Token-ish keys** - an `id`/`session`/`token`-shaped *segment* of a JSON key (`session`, `sessionId`, `access_token`, `csrf`) is tagged [`WsInputKind::WsToken`] so a campaign can put an auth-bearing position at the front of its queue.
//! * **A raw entry** (`path: ""`, [`WsInputKind::WsRaw`]) when no finer address exists: a plain-text message, a malformed-JSON message, or a binary frame whose payload is not valid UTF-8. That is the documented rule for non-UTF-8 binary: **one clearly-labelled whole-payload entry and no invented paths**, because JSON and query parsing are defined over text and an address that does not exist would only send a probe at nothing. The entry is addressable - `set_ws_input(payload, "", value)` replaces the whole payload - so a caller can still fuzz a binary message as bytes.
//!
//! Messages that carry no message payload at all (RFC 6455 control frames:
//! close 0x8, ping 0x9, pong 0xA) are skipped, as are continuation frames
//! (0x0): a continuation frame is a *fragment*, so its bytes are not a complete
//! message and parsing one would report half a JSON document. A caller that
//! reassembles fragments hands over the completed message under the opcode it
//! started with, which is what [`WsMessage`] expects.
//!
//! ## Deduplication
//!
//! The same address discovered in several frames is one input, keyed by
//! `(opcode class, direction, kind, path)`: ten identical chat messages are one
//! input, not ten, so a campaign's projected request count stays honest
//! (plan §10 "show projected request count"). Direction is part of the key
//! because a client-side `id` and a server-side `id` are different positions —
//! only the client one can be rewritten and replayed.
//!
//! ## Nothing here sends anything
//!
//! This module is pure parsing and pure rewriting (plan §16: the caller sends,
//! through the fingerprint-matched, policy-gated engine).

use std::collections::HashSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::discover::{collect_json_scalar_paths, parse_pairs, percent_decode};
use crate::encoding::InputContext;

// ---------------------------------------------------------------------------
// The frame-agnostic message model
// ---------------------------------------------------------------------------

/// RFC 6455 opcodes this module distinguishes. Only the two data opcodes carry
/// a message payload; the rest are documented on [`WsMessage`].
pub const OP_TEXT: u8 = 0x1;
/// See [`OP_TEXT`].
pub const OP_BINARY: u8 = 0x2;
/// A continuation frame: a fragment of a message, not a message.
pub const OP_CONTINUATION: u8 = 0x0;
/// Close frame: a status code, not a message payload.
pub const OP_CLOSE: u8 = 0x8;
/// Ping frame: a control frame with an optional opaque payload.
pub const OP_PING: u8 = 0x9;
/// Pong frame: as [`OP_PING`].
pub const OP_PONG: u8 = 0xA;

/// One decoded WebSocket message: the payload, the opcode it arrived on, and
/// the direction it flowed.
///
/// The frame-agnostic view of what `camio_proxy::ws::decode_frames` yields —
/// everything a caller needs to hand over and nothing it does not, so the
/// discovery and injection below never touch a mask bit, an RSV bit or a wire
/// buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsMessage {
    /// The (unmasked) message payload. For a fragmented message this is the
    /// reassembled payload under the opcode the message started with.
    pub payload: Vec<u8>,
    /// RFC 6455 opcode ([`OP_TEXT`] or [`OP_BINARY`] for a data message).
    pub opcode: u8,
    /// `false` for a client→server message (the injectable direction),
    /// `true` for server→client.
    pub from_server: bool,
}

impl WsMessage {
    /// A message with an explicit opcode.
    pub fn new(payload: impl Into<Vec<u8>>, opcode: u8, from_server: bool) -> Self {
        WsMessage {
            payload: payload.into(),
            opcode,
            from_server,
        }
    }

    /// A text (opcode 0x1) message.
    pub fn text(payload: impl Into<Vec<u8>>, from_server: bool) -> Self {
        WsMessage::new(payload, OP_TEXT, from_server)
    }

    /// A binary (opcode 0x2) message.
    pub fn binary(payload: impl Into<Vec<u8>>, from_server: bool) -> Self {
        WsMessage::new(payload, OP_BINARY, from_server)
    }

    /// Whether this is a text-frame message.
    pub fn is_text(&self) -> bool {
        self.opcode == OP_TEXT
    }

    /// Whether this is a binary-frame message.
    pub fn is_binary(&self) -> bool {
        self.opcode == OP_BINARY
    }

    /// The payload as text when it is valid UTF-8. A binary frame that decodes
    /// as UTF-8 is treated exactly like a text frame (RFC 6455 says nothing
    /// about a binary payload's meaning, and JSON over binary is ordinary in
    /// the wild); a binary frame that does not is the documented raw case.
    pub fn as_text(&self) -> Option<&str> {
        std::str::from_utf8(&self.payload).ok()
    }

    /// Whether this frame carries a complete message payload this module can
    /// look inside. Control frames and continuation fragments return `false`.
    pub fn is_message_payload(&self) -> bool {
        matches!(self.opcode, OP_TEXT | OP_BINARY)
    }
}

// ---------------------------------------------------------------------------
// Discovered inputs
// ---------------------------------------------------------------------------

/// How a WebSocket-message input is shaped, and therefore how it is addressed by
/// [`set_ws_input`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WsInputKind {
    /// A JSON scalar field, addressed by its dotted path (`user.name`,
    /// `items.0.sku`) — the same paths the HTTP JSON discoverer produces.
    WsJson,
    /// A query-string parameter: either a message that *is* a pair/URL string
    /// (addressed `item`), or a query string embedded in a JSON string field
    /// (addressed `field?param`).
    WsQuery,
    /// A JSON scalar field whose key is token-ish (`session`, `sessionId`,
    /// `access_token`, `id`). Same addressing as [`WsInputKind::WsJson`]; the
    /// kind records that this is an auth/identity position so a caller can
    /// prioritize it, not a different parser.
    WsToken,
    /// The whole payload, when no finer address exists: a plain-text message, a
    /// malformed-JSON message, or a non-UTF-8 binary frame. Addressed by the
    /// empty path.
    WsRaw,
}

impl WsInputKind {
    /// Stable name, for reports and for a caller's own routing.
    pub fn name(self) -> &'static str {
        match self {
            WsInputKind::WsJson => "ws-json",
            WsInputKind::WsQuery => "ws-query",
            WsInputKind::WsToken => "ws-token",
            WsInputKind::WsRaw => "ws-raw",
        }
    }
}

/// One discovered WebSocket-message input: where it lives, what shape it has,
/// which direction it flowed, and what it looks like.
///
/// The frame-agnostic model: a caller can enumerate what to fuzz without
/// touching frames, and turn a row into a probe with [`set_ws_input`] against
/// the payload it captured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsMessageInput {
    /// The address, consistent with the rest of [`crate::discover`]: a dotted
    /// JSON path (`user.name`, `items.0.sku`), `field?param` for a query
    /// parameter embedded in a JSON string field, a bare parameter name for a
    /// pair/URL-shaped message, or `""` for the whole payload
    /// ([`WsInputKind::WsRaw`]).
    pub path: String,
    /// The shape of the input, which decides how it is addressed and encoded.
    pub kind: WsInputKind,
    /// `false` for a client→server message (rewritable and replayable),
    /// `true` for a server→client message (observed, not injectable).
    pub from_server: bool,
    /// The opcode the message arrived on ([`OP_TEXT`] or [`OP_BINARY`]).
    pub opcode: u8,
    /// A short single-line preview of the message, so a row is readable
    /// without decoding anything.
    pub preview: String,
}

impl WsMessageInput {
    /// The [`InputContext`] this input's payloads must be encoded for, so a
    /// caller can feed it straight into [`crate::encoding::expand_for_context`].
    ///
    /// The context follows the *shape* the input was found in, which is why
    /// [`WsInputKind::WsToken`] uses the same context as
    /// [`WsInputKind::WsJson`]: a token found in a JSON body is still a JSON
    /// string slot. A token-ish key in a pair/URL-shaped message is reported as
    /// [`WsInputKind::WsQuery`] instead, so the context stays truthful.
    pub fn input_context(&self) -> InputContext {
        match self.kind {
            WsInputKind::WsJson | WsInputKind::WsToken => InputContext::JsonString,
            WsInputKind::WsQuery => InputContext::UrlQuery,
            WsInputKind::WsRaw => InputContext::Raw,
        }
    }

    /// Whether this input can be rewritten for replay. Only a client→server
    /// message can: re-injecting into a server frame would rewrite the wrong
    /// side of the conversation.
    ///
    /// A [`WsInputKind::WsRaw`] entry qualifies — its address is the whole
    /// payload, and for a plain-text protocol (`ping`, a line-oriented bridge)
    /// the whole message *is* the input the application reads.
    pub fn is_replayable(&self) -> bool {
        !self.from_server
    }
}

/// The inputs discovered across a set of WebSocket messages.
///
/// Deduplicated by `(opcode class, direction, kind, path)`, in first-seen
/// order, so a caller sees one row per real position.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsInputSet {
    inputs: Vec<WsMessageInput>,
}

impl WsInputSet {
    /// Every discovered input, in first-seen order.
    pub fn inputs(&self) -> &[WsMessageInput] {
        &self.inputs
    }

    /// How many distinct inputs were found.
    pub fn len(&self) -> usize {
        self.inputs.len()
    }

    /// Whether nothing was found.
    pub fn is_empty(&self) -> bool {
        self.inputs.is_empty()
    }

    /// The client→server inputs, in order — the replayable subset.
    pub fn client_inputs(&self) -> Vec<&WsMessageInput> {
        self.inputs.iter().filter(|i| !i.from_server).collect()
    }

    /// Look one input up by its address.
    pub fn find(&self, path: &str) -> Option<&WsMessageInput> {
        self.inputs.iter().find(|i| i.path == path)
    }

    /// The `(path, kind)` pairs a caller's fuzz loop consumes, client→server
    /// only, deduplicated — the same shape `camio_active::params::discovered_params`
    /// returns for HTTP inputs, so both surfaces feed one loop.
    ///
    /// A [`WsInputKind::WsRaw`] entry is included: its path is `""`, so the loop
    /// substitutes the whole payload, which is exactly the right probe for a
    /// message whose text the application parses as a whole.
    pub fn fuzz_targets(&self) -> Vec<(String, WsInputKind)> {
        self.client_inputs()
            .into_iter()
            .map(|i| (i.path.clone(), i.kind))
            .collect()
    }
}

/// Discover the injectable inputs of every message in `messages`.
///
/// Order is first-seen across the slice; within one message the JSON keys
/// follow `serde_json`'s map iteration, exactly like the HTTP JSON discoverer.
/// Control and continuation frames contribute nothing (see the module docs).
pub fn collect_ws_inputs(messages: &[WsMessage]) -> WsInputSet {
    let mut set = WsInputSet::default();
    let mut seen: HashSet<(u8, bool, WsInputKind, String)> = HashSet::new();
    for message in messages {
        if !message.is_message_payload() {
            continue;
        }
        discover_message(message, &mut set, &mut seen);
    }
    set
}

/// Discover the inputs of one message into `set`, skipping anything already
/// recorded by `seen`.
fn discover_message(
    message: &WsMessage,
    set: &mut WsInputSet,
    seen: &mut HashSet<(u8, bool, WsInputKind, String)>,
) {
    let preview = payload_preview(&message.payload, PREVIEW_MAX);
    let text = match message.as_text() {
        Some(t) => t,
        // Documented rule: a non-UTF-8 binary payload yields exactly one
        // whole-payload entry and no invented paths.
        None => {
            record(
                set,
                seen,
                WsMessageInput {
                    path: String::new(),
                    kind: WsInputKind::WsRaw,
                    from_server: message.from_server,
                    opcode: message.opcode,
                    preview,
                },
            );
            return;
        }
    };

    // A JSON message: walk its scalar leaves with the *same* walker the HTTP
    // discoverer uses, so the paths are identical.
    if let Ok(root) = serde_json::from_str::<serde_json::Value>(text) {
        if root.is_object() || root.is_array() {
            let mut leaves: Vec<(String, String)> = Vec::new();
            collect_json_scalar_paths(&root, "", &mut leaves);
            for (path, value) in leaves {
                let kind = if is_token_key(last_segment(&path)) {
                    WsInputKind::WsToken
                } else {
                    WsInputKind::WsJson
                };
                let input = WsMessageInput {
                    path: path.clone(),
                    kind,
                    from_server: message.from_server,
                    opcode: message.opcode,
                    preview: preview.clone(),
                };
                record(set, seen, input);
                // A query string embedded in this string field is a second,
                // finer address for the same bytes.
                if let Some(query) = embedded_query(&value) {
                    for (name, _) in parse_pairs(query) {
                        record(
                            set,
                            seen,
                            WsMessageInput {
                                path: format!("{path}?{name}"),
                                kind: WsInputKind::WsQuery,
                                from_server: message.from_server,
                                opcode: message.opcode,
                                preview: preview.clone(),
                            },
                        );
                    }
                }
            }
            return;
        }
    }

    // A pair/URL-shaped message: everything after the first `?` is a pair
    // string, or the whole message is one. The shape decides the kind (a
    // token-ish pair in a pair string is a query position, not a JSON slot),
    // so the encoding context stays truthful.
    //
    // A message that *opens* like JSON but did not parse is malformed JSON, not
    // a pair string: reading `{"a":"b=c"` as pairs would invent a parameter
    // named `{"a":"b` out of a truncated document. It gets the raw entry below.
    if !opens_like_json(text) {
        if let Some(query) = embedded_query(text) {
            for (name, _) in parse_pairs(query) {
                record(
                    set,
                    seen,
                    WsMessageInput {
                        path: name.clone(),
                        kind: WsInputKind::WsQuery,
                        from_server: message.from_server,
                        opcode: message.opcode,
                        preview: preview.clone(),
                    },
                );
            }
            return;
        }
    }

    // Plain text: the whole payload is the only addressable position.
    record(
        set,
        seen,
        WsMessageInput {
            path: String::new(),
            kind: WsInputKind::WsRaw,
            from_server: message.from_server,
            opcode: message.opcode,
            preview,
        },
    );
}

/// Record one input, honouring the `(opcode, direction, kind, path)` dedup key.
fn record(
    set: &mut WsInputSet,
    seen: &mut HashSet<(u8, bool, WsInputKind, String)>,
    input: WsMessageInput,
) {
    if seen.insert((
        input.opcode,
        input.from_server,
        input.kind,
        input.path.clone(),
    )) {
        set.inputs.push(input);
    }
}

/// The query-string part of a text that carries one: the substring after the
/// first `?`, or the whole text when there is none.
///
/// Returns `None` when the text is not query-shaped, so an ordinary English
/// message (`is this on?`) or a bare word (`what?`) is not mistaken for a pair
/// string: the test is *no whitespace and at least one `=`*.
fn embedded_query(text: &str) -> Option<&str> {
    let query = match text.split_once('?') {
        Some((_, q)) => q,
        None => text,
    };
    if query.contains(char::is_whitespace) || !query.contains('=') {
        return None;
    }
    Some(query)
}

/// Whether a text opens like a JSON container (`{` or `[`, ignoring leading
/// whitespace). Such a message is JSON by intent: a parse failure means the
/// message is malformed, and it must not then be read as a pair string.
fn opens_like_json(text: &str) -> bool {
    matches!(
        text.trim_start().as_bytes().first(),
        Some(b'{') | Some(b'[')
    )
}

/// The last dotted segment of a path — the key a token-ish test looks at.
fn last_segment(path: &str) -> &str {
    match path.rsplit_once('.') {
        Some((_, last)) => last,
        None => path,
    }
}

/// Identifier segments of a key, lowercased, split on non-alphanumerics and on
/// camelCase boundaries: `sessionId` → `["session", "id"]`, `user_id` →
/// `["user", "id"]`, `video` → `["video"]`.
fn identifier_segments(key: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut prev_lower = false;
    for ch in key.chars() {
        if ch.is_ascii_alphanumeric() {
            if prev_lower && ch.is_ascii_uppercase() {
                out.push(std::mem::take(&mut current));
            }
            current.push(ch.to_ascii_lowercase());
            prev_lower = !ch.is_ascii_uppercase();
        } else {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            prev_lower = false;
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

/// Key segments that mark an auth/identity position (plan §10: WebSocket auth is
/// usually a field in the first message, not a header).
const TOKEN_SEGMENTS: &[&str] = &[
    "token",
    "session",
    "auth",
    "jwt",
    "id",
    "sid",
    "key",
    "secret",
    "password",
    "passwd",
    "nonce",
    "csrf",
    "xsrf",
    "signature",
    "sig",
    "cookie",
    "bearer",
    "credential",
    "credentials",
    "apikey",
];

/// Whether a key is token-ish.
///
/// Matching is per *segment*, not by substring: `video` contains `id` but is
/// not a credential position, while `sessionId` and `access_token` are. The
/// breadth on `id` is deliberate — an id is a session/identity position and, in
/// an IDOR probe, exactly the field worth mutating — and the kind only
/// prioritizes, it does not change the encoding.
fn is_token_key(key: &str) -> bool {
    if key.is_empty() {
        return false;
    }
    identifier_segments(key)
        .iter()
        .any(|seg| TOKEN_SEGMENTS.contains(&seg.as_str()))
}

/// How many characters of a message to show in a preview. Long enough to read a
/// small message whole, short enough for one table row.
pub const PREVIEW_MAX: usize = 120;

/// A short, single-line, control-character-free preview of a payload: the same
/// shape `camio_proxy::ws::Frame::preview` produces, so a capture note and a
/// fuzz row read alike.
fn payload_preview(payload: &[u8], max: usize) -> String {
    let take = payload.len().min(max);
    let text = String::from_utf8_lossy(&payload[..take]);
    let cleaned: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if payload.len() > take {
        format!("{trimmed}…")
    } else {
        trimmed.to_string()
    }
}

/// The current value at `path` in a message payload, decoded, or `None` when the
/// path does not resolve. The companion to [`set_ws_input`]: discover an input,
/// read what is there now, then rewrite it.
pub fn ws_input_value(payload: &[u8], path: &str) -> Option<String> {
    if path.is_empty() {
        // The whole payload, as text when it is text.
        return std::str::from_utf8(payload).ok().map(str::to_string);
    }
    let text = std::str::from_utf8(payload).ok()?;
    if let Some((field, param)) = path.split_once('?') {
        let url = json_string_at(text, field)?;
        return query_value(&url, param);
    }
    if let Ok(root) = serde_json::from_str::<serde_json::Value>(text) {
        if root.is_object() || root.is_array() {
            let segments: Vec<String> = path.split('.').map(str::to_string).collect();
            return json_value_at(text, &segments);
        }
    }
    // A message that opens like JSON but did not parse is malformed JSON, not a
    // pair string — the same rule discovery applies.
    if opens_like_json(text) {
        return None;
    }
    let query = embedded_query(text)?;
    query_value(query, path)
}

/// The decoded value of a query parameter in a pair/URL string.
fn query_value(text: &str, name: &str) -> Option<String> {
    let query = match text.split_once('?') {
        Some((_, q)) => q,
        None => text,
    };
    parse_pairs(query)
        .into_iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v)
}

// ---------------------------------------------------------------------------
// Rewriting for replay
// ---------------------------------------------------------------------------

/// Why a WebSocket message could not be rewritten.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsInputError {
    /// The payload is not valid UTF-8, so no text-shaped rewrite applies. The
    /// whole-payload path (`""`) still works on any bytes.
    NotText,
    /// No input resolves at this path in this payload — an unknown JSON path,
    /// an unknown query parameter, or a `field?param` whose field is not a
    /// string holding a query string.
    NotFound(String),
}

impl fmt::Display for WsInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WsInputError::NotText => {
                write!(
                    f,
                    "the message payload is not valid UTF-8, so no text input can be addressed"
                )
            }
            WsInputError::NotFound(path) => {
                write!(f, "no WebSocket message input at path `{path}`")
            }
        }
    }
}

impl std::error::Error for WsInputError {}

/// Rewrite one message for replay and return the re-encoded payload bytes.
///
/// `path` is the address [`collect_ws_inputs`] produced:
///
/// * `""` replaces the whole payload with `value`'s bytes — the
///   [`WsInputKind::WsRaw`] address, and the only one that works on a payload
///   that is not UTF-8.
/// * `user.name` / `items.0.sku` sets a JSON scalar field.
/// * `item` sets a query parameter of a message that *is* a pair/URL string.
/// * `field?param` sets a query parameter embedded in a JSON string field.
///
/// Everything else about the payload is preserved **byte for byte**: the JSON
/// rewrite replaces only the addressed value token, so the surrounding
/// whitespace, key order and formatting of the message survive exactly as they
/// arrived (unlike a `Value`-round-trip, which would reorder a JSON object's
/// keys — `serde_json`'s map is a `BTreeMap`). The new value is always written
/// as a JSON string, matching `camio_active::params::with_json_field`, so a
/// rewritten message is still valid JSON and still parseable by the server.
///
/// An address that does not resolve is [`WsInputError::NotFound`] rather than a
/// silently unchanged payload: a probe at an input the application never sent
/// tests nothing (plan §10 "a `200` is not automatically a hit" — an unanswered
/// probe is not a clean result either).
pub fn set_ws_input(payload: &[u8], path: &str, value: &str) -> Result<Vec<u8>, WsInputError> {
    if path.is_empty() {
        // The whole-payload address: byte replacement, valid for any payload.
        return Ok(value.as_bytes().to_vec());
    }
    let text = std::str::from_utf8(payload).map_err(|_| WsInputError::NotText)?;

    if let Some((field, param)) = path.split_once('?') {
        return set_embedded_query(text, field, param, value)
            .map(|rewritten| rewritten.into_bytes())
            .ok_or_else(|| WsInputError::NotFound(path.to_string()));
    }

    if let Ok(root) = serde_json::from_str::<serde_json::Value>(text) {
        if root.is_object() || root.is_array() {
            let segments: Vec<String> = path.split('.').map(str::to_string).collect();
            if let Some(rewritten) = set_json_path_text(text, &segments, value) {
                return Ok(rewritten.into_bytes());
            }
        }
    }

    // A message that opens like JSON but did not parse is malformed JSON, not
    // a pair string (see [`discover_message`]): rewriting `{"a":"b=c"` as a
    // pair would corrupt the braces.
    if !opens_like_json(text) {
        if let Some(rewritten) = set_query_pair(text, path, value) {
            return Ok(rewritten.into_bytes());
        }
    }

    Err(WsInputError::NotFound(path.to_string()))
}

/// Rewrite one JSON scalar field of `text` at `segments`, preserving every
/// other byte. `None` when the path does not resolve (the caller reports it).
fn set_json_path_text(text: &str, segments: &[String], value: &str) -> Option<String> {
    let raw = text.as_bytes();
    let (start, end) = locate_json_value(raw, segments)?;
    // A JSON string slot stays a JSON string slot: encode the payload once,
    // through serde, so quotes and control characters cannot break the message.
    let replacement = serde_json::to_string(value).ok()?;
    let mut out = Vec::with_capacity(raw.len() - (end - start) + replacement.len());
    out.extend_from_slice(raw.get(..start)?);
    out.extend_from_slice(replacement.as_bytes());
    out.extend_from_slice(raw.get(end..)?);
    String::from_utf8(out).ok()
}

/// Rewrite one query parameter of the pair/URL string held in the JSON string
/// field at `field`, preserving the rest of the field's URL.
fn set_embedded_query(text: &str, field: &str, param: &str, value: &str) -> Option<String> {
    let raw = text.as_bytes();
    let segments: Vec<String> = field.split('.').map(str::to_string).collect();
    let (start, end) = locate_json_value(raw, &segments)?;
    // The located value must be a JSON string token; decode it, rewrite the
    // query inside the decoded URL, then re-encode it as one JSON string.
    let token = text.get(start..end)?;
    let url: String = serde_json::from_str(token).ok()?;
    let rewritten = set_query_pair(&url, param, value)?;
    let replacement = serde_json::to_string(&rewritten).ok()?;
    let mut out = Vec::with_capacity(raw.len() - (end - start) + replacement.len());
    out.extend_from_slice(raw.get(..start)?);
    out.extend_from_slice(replacement.as_bytes());
    out.extend_from_slice(raw.get(end..)?);
    String::from_utf8(out).ok()
}

/// Rewrite the first query parameter named `name` in a pair/URL string,
/// preserving every other byte: the path/prefix, the other parameters, their
/// original percent-encoding and the delimiters that were actually used. The
/// new value is percent-encoded, exactly like
/// `camio_active::params::set_query_param`.
///
/// Returns `None` when the parameter is not present — an absent parameter is
/// not silently appended, because appending changes what the message *means*
/// rather than mutating an input the application already reads.
fn set_query_pair(text: &str, name: &str, value: &str) -> Option<String> {
    let (prefix, query) = match text.split_once('?') {
        Some((p, q)) => (p, q),
        None => ("", text),
    };
    let encoded = crate::encoding::Encoding::UrlEncoded.apply(value);
    let mut replaced = false;
    let mut out = String::with_capacity(text.len() + value.len() + 3);
    out.push_str(prefix);
    if text.contains('?') {
        out.push('?');
    }
    let mut start = 0usize;
    for (idx, ch) in query.char_indices() {
        if ch == '&' || ch == ';' {
            let segment = query.get(start..idx)?;
            if !segment.is_empty() {
                emit_pair(&mut out, segment, name, &encoded, &mut replaced);
                out.push(ch);
            }
            start = idx + 1;
        }
    }
    let tail = query.get(start..)?;
    if !tail.is_empty() {
        emit_pair(&mut out, tail, name, &encoded, &mut replaced);
    }
    replaced.then_some(out)
}

/// Emit one pair segment, replacing its value when it is the target and has not
/// been replaced yet.
fn emit_pair(out: &mut String, segment: &str, name: &str, encoded: &str, replaced: &mut bool) {
    let key = match segment.split_once('=') {
        Some((k, _)) => k,
        None => segment,
    };
    if !*replaced && percent_decode(key) == name {
        out.push_str(key);
        out.push('=');
        out.push_str(encoded);
        *replaced = true;
    } else {
        out.push_str(segment);
    }
}

/// The decoded value at a dotted JSON path.
fn json_value_at(text: &str, segments: &[String]) -> Option<String> {
    let raw = text.as_bytes();
    let (start, end) = locate_json_value(raw, segments)?;
    let token = text.get(start..end)?;
    match serde_json::from_str::<serde_json::Value>(token) {
        Ok(serde_json::Value::String(s)) => Some(s),
        Ok(other) => Some(other.to_string()),
        Err(_) => None,
    }
}

/// The decoded string held by the JSON field at `field`.
fn json_string_at(text: &str, field: &str) -> Option<String> {
    let segments: Vec<String> = field.split('.').map(str::to_string).collect();
    json_value_at(text, &segments)
}

// ---------------------------------------------------------------------------
// Surgical JSON walking
// ---------------------------------------------------------------------------

/// Byte range of the value token at `segments` inside raw JSON text.
///
/// This is deliberately *not* a `serde_json::Value` round-trip: `serde_json`'s
/// object map is a `BTreeMap`, so re-serializing would reorder the message's
/// keys and change bytes nobody asked to change. Walking the raw text keeps an
/// untouched message byte-identical, which is the same contract
/// [`crate::discover::set_xml_input`] has for XML.
fn locate_json_value(raw: &[u8], segments: &[String]) -> Option<(usize, usize)> {
    let mut cursor = 0usize;
    locate_at(raw, &mut cursor, segments)
}

/// Parse one value at `cursor`, returning the range of the value at `segments`
/// (empty of `cursor` movement when the caller continues elsewhere).
fn locate_at(raw: &[u8], cursor: &mut usize, segments: &[String]) -> Option<(usize, usize)> {
    skip_ws(raw, cursor);
    match raw.get(*cursor)? {
        b'{' => {
            *cursor += 1;
            loop {
                skip_ws(raw, cursor);
                if raw.get(*cursor) == Some(&b'}') {
                    *cursor += 1;
                    return None;
                }
                let key = string_token_range(raw, *cursor)?;
                let name = std::str::from_utf8(raw.get(key.content_start..key.content_end)?)
                    .ok()?
                    .to_string();
                *cursor = key.token_end;
                skip_ws(raw, cursor);
                if raw.get(*cursor) != Some(&b':') {
                    return None;
                }
                *cursor += 1;
                skip_ws(raw, cursor);
                let (value_start, value_end) = value_token_range(raw, *cursor)?;
                if segments.first().map(String::as_str) == Some(name.as_str()) {
                    if segments.len() == 1 {
                        return Some((value_start, value_end));
                    }
                    let mut inner = value_start;
                    if let Some(found) = locate_at(raw, &mut inner, &segments[1..]) {
                        return Some(found);
                    }
                }
                *cursor = value_end;
                skip_ws(raw, cursor);
                match raw.get(*cursor) {
                    Some(&b',') => *cursor += 1,
                    Some(&b'}') => {
                        *cursor += 1;
                        return None;
                    }
                    _ => return None,
                }
            }
        }
        b'[' => {
            *cursor += 1;
            let mut index = 0usize;
            loop {
                skip_ws(raw, cursor);
                if raw.get(*cursor) == Some(&b']') {
                    *cursor += 1;
                    return None;
                }
                let (value_start, value_end) = value_token_range(raw, *cursor)?;
                if segments.first().and_then(|s| s.parse::<usize>().ok()) == Some(index) {
                    if segments.len() == 1 {
                        return Some((value_start, value_end));
                    }
                    let mut inner = value_start;
                    if let Some(found) = locate_at(raw, &mut inner, &segments[1..]) {
                        return Some(found);
                    }
                }
                *cursor = value_end;
                index += 1;
                skip_ws(raw, cursor);
                match raw.get(*cursor) {
                    Some(&b',') => *cursor += 1,
                    Some(&b']') => {
                        *cursor += 1;
                        return None;
                    }
                    _ => return None,
                }
            }
        }
        _ => None,
    }
}

/// A parsed JSON string token.
struct StrTok {
    /// First byte of the content (after the opening quote).
    content_start: usize,
    /// One past the last byte of the content (the closing quote).
    content_end: usize,
    /// One past the closing quote — the end of the token.
    token_end: usize,
}

/// Range of the string token starting at `start` (which must be `"`).
fn string_token_range(raw: &[u8], start: usize) -> Option<StrTok> {
    if raw.get(start) != Some(&b'"') {
        return None;
    }
    let content_start = start + 1;
    let mut i = content_start;
    while let Some(&b) = raw.get(i) {
        match b {
            b'\\' => i += 2,
            b'"' => {
                return Some(StrTok {
                    content_start,
                    content_end: i,
                    token_end: i + 1,
                })
            }
            _ => i += 1,
        }
    }
    None
}

/// Range of the value token starting at `start`.
fn value_token_range(raw: &[u8], start: usize) -> Option<(usize, usize)> {
    match raw.get(start)? {
        b'"' => {
            let tok = string_token_range(raw, start)?;
            Some((start, tok.token_end))
        }
        b'{' | b'[' => container_token_range(raw, start),
        _ => {
            // A number, `true`, `false` or `null`: it ends at a delimiter.
            let mut end = start;
            while let Some(&b) = raw.get(end) {
                if matches!(b, b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n') {
                    break;
                }
                end += 1;
            }
            if end == start {
                None
            } else {
                Some((start, end))
            }
        }
    }
}

/// Range of a balanced `{…}` / `[…]` container, skipping over strings so a
/// brace inside a string is never counted.
fn container_token_range(raw: &[u8], start: usize) -> Option<(usize, usize)> {
    let mut depth = 0usize;
    let mut i = start;
    while let Some(&b) = raw.get(i) {
        match b {
            b'"' => {
                let tok = string_token_range(raw, i)?;
                i = tok.token_end;
                continue;
            }
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return Some((start, i));
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Skip JSON whitespace.
fn skip_ws(raw: &[u8], cursor: &mut usize) {
    while let Some(&b) = raw.get(*cursor) {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            *cursor += 1;
        } else {
            break;
        }
    }
}
// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::{expand_for_context, Encoding};
    use crate::payloads::builtin_pack;

    fn kinds(set: &WsInputSet) -> Vec<(String, WsInputKind)> {
        set.inputs()
            .iter()
            .map(|i| (i.path.clone(), i.kind))
            .collect()
    }

    fn kind_of(set: &WsInputSet, path: &str) -> WsInputKind {
        set.find(path)
            .unwrap_or_else(|| panic!("no input at {path}"))
            .kind
    }

    /// A client (rewriteable) text message.
    fn from_client(text: &str) -> WsMessage {
        WsMessage::text(text, false)
    }

    /// A server message: observed, never rewritten.
    fn from_server(text: &str) -> WsMessage {
        WsMessage::text(text, true)
    }

    #[test]
    fn nested_json_and_arrays_are_discovered_at_dotted_paths() {
        let payload = r#"{"user":{"name":"ada"},"tags":["x","y"],"order":{"items":[{"sku":"A"},{"sku":"B"}]}}"#;
        let set = collect_ws_inputs(&[from_client(payload)]);
        let names: Vec<&str> = set.inputs().iter().map(|i| i.path.as_str()).collect();
        assert!(names.contains(&"user.name"), "got {names:?}");
        // Array elements keep their position in the path, so a campaign can
        // address `order.items.1.sku` and not `order.items.sku`.
        assert!(names.contains(&"tags.0"), "got {names:?}");
        assert!(names.contains(&"tags.1"), "got {names:?}");
        assert!(names.contains(&"order.items.0.sku"), "got {names:?}");
        assert!(names.contains(&"order.items.1.sku"), "got {names:?}");
        // Only scalar leaves are inputs, not the containers.
        assert!(!names.contains(&"user"), "got {names:?}");
        assert!(!names.contains(&"order.items"), "got {names:?}");
        assert_eq!(kind_of(&set, "user.name"), WsInputKind::WsJson);
        assert!(!set.inputs()[0].from_server);
        assert_eq!(set.inputs()[0].opcode, OP_TEXT);
    }

    #[test]
    fn a_binary_frame_with_utf8_json_is_discovered_like_a_text_frame() {
        let payload = r#"{"user":{"name":"ada"},"count":3}"#;
        let text_set = collect_ws_inputs(&[from_client(payload)]);
        let binary_set = collect_ws_inputs(&[WsMessage::binary(payload, false)]);
        // The opcode is recorded, and everything else agrees: a binary frame
        // carrying UTF-8 JSON is an ordinary JSON message.
        assert_eq!(binary_set.len(), text_set.len());
        assert_eq!(kinds(&text_set), kinds(&binary_set));
        assert!(binary_set.inputs().iter().all(|i| i.opcode == OP_BINARY));
    }

    #[test]
    fn a_non_utf8_binary_frame_yields_one_raw_entry_and_no_paths() {
        // `ab` plus an invalid byte: text parsing is impossible, so the
        // documented rule applies — one whole-payload entry, no invented paths.
        let payload = b"ab\xff";
        let set = collect_ws_inputs(&[WsMessage::binary(payload.to_vec(), false)]);
        assert_eq!(set.len(), 1, "expected exactly the raw entry: {set:?}");
        let raw = &set.inputs()[0];
        assert_eq!(raw.path, "");
        assert_eq!(raw.kind, WsInputKind::WsRaw);
        assert_eq!(raw.opcode, OP_BINARY);
        assert!(!raw.from_server);
        assert!(!raw.preview.is_empty(), "a preview is still shown");
        assert_eq!(
            set.fuzz_targets(),
            vec![(String::new(), WsInputKind::WsRaw)],
            "the raw entry is the whole payload, so the probe substitutes bytes"
        );
        // The raw entry is still addressable as bytes.
        assert_eq!(set_ws_input(payload, "", "abc").unwrap(), b"abc");
        // A text path cannot be addressed in bytes that are not text.
        assert_eq!(
            set_ws_input(payload, "anything", "x"),
            Err(WsInputError::NotText)
        );
    }

    #[test]
    fn malformed_json_is_tolerated_without_panic_or_invented_inputs() {
        for payload in [
            r#"{"a":1,"b":}"#,
            r#"{"a":"#,
            r#"{"a":"b=c"#, // truncated JSON that contains an `=`
            r#"[{"id":1,"#, // truncated array
        ] {
            let set = collect_ws_inputs(&[from_client(payload)]);
            // Tolerated means: no panic, and no parameter invented out of the
            // braces. The whole payload stays addressable.
            assert_eq!(set.len(), 1, "{payload} -> {set:?}");
            assert_eq!(set.inputs()[0].kind, WsInputKind::WsRaw, "{payload}");
            assert_eq!(set.inputs()[0].path, "");
            // The rewrite refuses rather than corrupting a broken document.
            assert!(set_ws_input(payload.as_bytes(), "a", "1").is_err());
        }
    }

    #[test]
    fn query_params_of_a_pair_string_message_are_discovered() {
        let set = collect_ws_inputs(&[from_client("action=buy&item=3&token=abc")]);
        let names: Vec<&str> = set.inputs().iter().map(|i| i.path.as_str()).collect();
        assert_eq!(names, vec!["action", "item", "token"]);
        // The shape decides the kind and therefore the encoding context.
        assert_eq!(kind_of(&set, "item"), WsInputKind::WsQuery);
        assert_eq!(
            set.find("item").unwrap().input_context(),
            InputContext::UrlQuery
        );
        // A URL-shaped message addresses only the parameters after the `?`.
        let url = collect_ws_inputs(&[from_client("/ws?token=old&room=42")]);
        let names: Vec<&str> = url.inputs().iter().map(|i| i.path.as_str()).collect();
        assert_eq!(names, vec!["token", "room"], "got {names:?}");
        // An ordinary English sentence is not a pair string.
        let prose = collect_ws_inputs(&[from_client("is this on?")]);
        assert_eq!(prose.len(), 1);
        assert_eq!(prose.inputs()[0].kind, WsInputKind::WsRaw);
    }

    #[test]
    fn token_ish_keys_are_flagged_but_video_is_not() {
        let payload = r#"{"sessionId":"s","access_token":"t","video":1,"count":3}"#;
        let set = collect_ws_inputs(&[from_client(payload)]);
        // Per-segment matching: `sessionId` and `access_token` are credential
        // positions, `video` merely contains the letters `id`.
        assert_eq!(kind_of(&set, "sessionId"), WsInputKind::WsToken);
        assert_eq!(kind_of(&set, "access_token"), WsInputKind::WsToken);
        assert_eq!(kind_of(&set, "video"), WsInputKind::WsJson);
        assert_eq!(kind_of(&set, "count"), WsInputKind::WsJson);
        // A token is a JSON string slot, not a different parser.
        assert_eq!(
            set.find("sessionId").unwrap().input_context(),
            InputContext::JsonString
        );
        // A token-ish key in a pair-string message stays a query position, so
        // its encoding context is still the query one.
        let pairs = collect_ws_inputs(&[from_client("token=abc&room=1")]);
        assert_eq!(kind_of(&pairs, "token"), WsInputKind::WsQuery);
    }

    #[test]
    fn the_same_address_in_repeated_frames_is_one_input() {
        let messages = vec![
            from_client(r#"{"msg":"hi","seq":1}"#),
            from_client(r#"{"msg":"hi","seq":2}"#),
            from_client(r#"{"msg":"hi","seq":3}"#),
        ];
        let set = collect_ws_inputs(&messages);
        let names: Vec<&str> = set.inputs().iter().map(|i| i.path.as_str()).collect();
        assert_eq!(names, vec!["msg", "seq"], "got {names:?}");
    }

    #[test]
    fn client_and_server_frames_are_attributed_separately() {
        let set = collect_ws_inputs(&[from_client(r#"{"id":1}"#), from_server(r#"{"id":2}"#)]);
        assert_eq!(set.len(), 2, "direction is part of an input's identity");
        let client = set.inputs().iter().find(|i| !i.from_server).unwrap();
        let server = set.inputs().iter().find(|i| i.from_server).unwrap();
        assert!(!client.from_server);
        assert!(client.is_replayable());
        // Only the client side can be rewritten and replayed.
        assert!(server.from_server);
        assert!(!server.is_replayable());
        // A fuzz loop targets the client side only.
        let targets = set.fuzz_targets();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].0, "id");
    }

    #[test]
    fn set_and_reparse_equals_the_original_except_the_target_path() {
        let payload = r#"{"user":{"name":"ada"},"items":[{"sku":"A"},{"sku":"B"}],"note":"x"}"#;
        let bytes = payload.as_bytes();
        let once = set_ws_input(bytes, "items.1.sku", "PROBE").unwrap();
        let rewritten = std::str::from_utf8(&once).unwrap();

        // The rewritten message is the original document with one value changed.
        let original: serde_json::Value = serde_json::from_str(payload).unwrap();
        let mut expected = original.clone();
        expected["items"][1]["sku"] = serde_json::Value::String("PROBE".to_string());
        let actual: serde_json::Value = serde_json::from_str(rewritten).unwrap();
        assert_eq!(actual, expected);

        // ...and every other byte survived, including the formatting the
        // application actually used.
        assert!(rewritten.starts_with(r#"{"user":{"name":"ada"},"items":[{"sku":"A"},{"sku":""#));
        assert!(rewritten.ends_with(r#"}],"note":"x"}"#));

        // Rewriting the same path back restores the message byte for byte.
        let back = set_ws_input(&once, "items.1.sku", "B").unwrap();
        assert_eq!(
            back, bytes,
            "the rewrite is surgical, not a re-serialization"
        );
    }

    #[test]
    fn a_json_rewrite_on_a_nested_array_path_keeps_siblings() {
        let payload = r#"{"a":[{"k":"1"},{"k":"2"},{"k":"3"}]}"#;
        let out = set_ws_input(payload.as_bytes(), "a.0.k", "PROBE").unwrap();
        assert_eq!(
            std::str::from_utf8(&out).unwrap(),
            r#"{"a":[{"k":"PROBE"},{"k":"2"},{"k":"3"}]}"#
        );
    }

    #[test]
    fn an_unknown_path_is_not_found_rather_than_silently_ignored() {
        let payload = br#"{"a":1}"#;
        assert_eq!(
            set_ws_input(payload, "missing", "x"),
            Err(WsInputError::NotFound("missing".to_string()))
        );
        // A path that goes deeper than the document does.
        assert!(set_ws_input(payload, "a.b", "x").is_err());
        // A pair string does not carry a JSON path.
        assert!(set_ws_input(b"a=1", "a.0", "x").is_err());
        // An unknown pair is not appended either.
        assert!(set_ws_input(b"a=1", "b", "2").is_err());
    }

    #[test]
    fn a_query_rewrite_preserves_the_rest_of_the_message_byte_for_byte() {
        // Untouched pairs keep their original percent-encoding.
        let out = set_ws_input(b"action=buy&item=3&token=ab%20cd", "item", "9").unwrap();
        assert_eq!(out, b"action=buy&item=9&token=ab%20cd");
        // A URL-shaped message keeps its path and `?`.
        let out = set_ws_input(b"/ws?token=old&room=1", "token", "NEW").unwrap();
        assert_eq!(out, b"/ws?token=NEW&room=1");
        // The injected value is percent-encoded, so it cannot smuggle a
        // delimiter that changes the message's meaning.
        let out = set_ws_input(b"a=1&b=2", "b", "x y&z").unwrap();
        assert_eq!(out, b"a=1&b=x%20y%26z");
        // An encoded key still matches its decoded name.
        let out = set_ws_input(b"na%6de=old", "name", "new").unwrap();
        assert_eq!(out, b"na%6de=new");
    }

    #[test]
    fn a_query_param_embedded_in_a_json_field_is_discovered_and_rewritten() {
        let payload = br#"{"path":"/v1/items?limit=10&sort=name","n":3}"#;
        let set = collect_ws_inputs(&[from_client(std::str::from_utf8(payload).unwrap())]);
        // The whole field is one address; each parameter is a finer one.
        assert_eq!(kind_of(&set, "path"), WsInputKind::WsJson);
        assert_eq!(kind_of(&set, "path?limit"), WsInputKind::WsQuery);
        assert_eq!(kind_of(&set, "path?sort"), WsInputKind::WsQuery);
        assert_eq!(
            set.find("path?limit").unwrap().input_context(),
            InputContext::UrlQuery
        );
        // The current value is readable before the rewrite.
        assert_eq!(ws_input_value(payload, "path?limit").as_deref(), Some("10"));
        let out = set_ws_input(payload, "path?limit", "999").unwrap();
        assert_eq!(
            std::str::from_utf8(&out).unwrap(),
            r#"{"path":"/v1/items?limit=999&sort=name","n":3}"#
        );
        // A field that does not hold a query string is not addressable that way.
        let plain = br#"{"path":"/v1/items","n":3}"#;
        assert!(set_ws_input(plain, "path?limit", "1").is_err());
    }

    #[test]
    fn the_whole_payload_of_a_raw_entry_is_replaced() {
        // A plain-text message: the only addressable position is everything.
        let set = collect_ws_inputs(&[from_client("ping")]);
        assert_eq!(set.len(), 1);
        assert_eq!(set.inputs()[0].kind, WsInputKind::WsRaw);
        assert_eq!(set.inputs()[0].input_context(), InputContext::Raw);
        assert_eq!(set_ws_input(b"ping", "", "PWN").unwrap(), b"PWN");
        // A text payload can still be read through the same address.
        assert_eq!(ws_input_value(b"ping", "").as_deref(), Some("ping"));
    }

    #[test]
    fn an_empty_frame_yields_one_raw_entry() {
        // An empty payload is valid UTF-8, so it is not the binary-raw case;
        // it is simply a message with nothing finer than the whole payload.
        let set = collect_ws_inputs(&[WsMessage::text(Vec::new(), false)]);
        assert_eq!(set.len(), 1);
        assert_eq!(set.inputs()[0].kind, WsInputKind::WsRaw);
        assert_eq!(set.inputs()[0].path, "");
        assert_eq!(set.inputs()[0].preview, "");
        assert_eq!(set_ws_input(b"", "", "x").unwrap(), b"x");
    }

    #[test]
    fn control_and_continuation_frames_contribute_nothing() {
        let messages = vec![
            WsMessage::new(Vec::new(), OP_PING, false),
            WsMessage::new(Vec::new(), OP_PONG, true),
            WsMessage::new(vec![0x03, 0xe8], OP_CLOSE, false),
            // A continuation frame is a fragment, not a whole message.
            WsMessage::new(br#"{"a":"#.to_vec(), OP_CONTINUATION, false),
        ];
        assert!(collect_ws_inputs(&messages).is_empty());
        // A reassembled message under its first opcode is what is discovered.
        let set = collect_ws_inputs(&[WsMessage::text(br#"{"a":1}"#, false)]);
        assert_eq!(set.len(), 1);
    }

    #[test]
    fn the_current_value_of_a_json_input_is_readable() {
        let payload = br#"{"user":{"name":"ada"},"items":[{"sku":"A"}]}"#;
        assert_eq!(ws_input_value(payload, "user.name").as_deref(), Some("ada"));
        assert_eq!(ws_input_value(payload, "items.0.sku").as_deref(), Some("A"));
        assert!(ws_input_value(payload, "user.nope").is_none());
        // A pair-string message reads its parameter's decoded value.
        assert_eq!(
            ws_input_value(b"a=hello%20world", "a").as_deref(),
            Some("hello world")
        );
    }

    #[test]
    fn routing_a_discovered_input_through_the_fuzz_context() {
        // The full loop a caller's fuzz driver runs: discover, pick the
        // encoding context, inject, re-discover, and confirm the payload landed
        // at the same address.
        let payload = r#"{"user":{"name":"ada"},"session":"tok"}"#;
        let set = collect_ws_inputs(&[from_client(payload)]);
        let target = set
            .find("user.name")
            .expect("the nested JSON field is discovered");
        // `index`/`name` ordering is `serde_json`'s map order, so find by path.
        assert_eq!(target.kind, WsInputKind::WsJson);
        let ctx = target.input_context();
        let pack = builtin_pack("xss").expect("the builtin xss pack");
        let variants = expand_for_context(&pack, ctx);
        assert!(
            variants[0].encoding == Encoding::Raw,
            "the un-encoded shot comes first"
        );
        assert!(
            variants
                .iter()
                .any(|v| v.encoding == Encoding::JsonStringEscape),
            "a JSON slot gets JSON escaping"
        );

        let probe = set_ws_input(payload.as_bytes(), "user.name", "PAYLOAD").unwrap();
        let after = collect_ws_inputs(&[from_client(std::str::from_utf8(&probe).unwrap())]);
        // Re-discovery agrees the probe landed, at the same path, same shape.
        let found = after.find("user.name").expect("the path still resolves");
        assert_eq!(found.kind, WsInputKind::WsJson);
        assert_eq!(
            ws_input_value(&probe, "user.name").as_deref(),
            Some("PAYLOAD")
        );
        // The session field is untouched and still a token position.
        assert_eq!(kind_of(&after, "session"), WsInputKind::WsToken);
    }

    #[test]
    fn an_input_set_serde_roundtrips() {
        let set = collect_ws_inputs(&[
            from_client(r#"{"user":{"name":"ada"},"path":"/a?b=1"}"#),
            WsMessage::binary(b"\xff\xfe".to_vec(), false),
            from_server("plain"),
        ]);
        let json = serde_json::to_string(&set).unwrap();
        let back: WsInputSet = serde_json::from_str(&json).unwrap();
        assert_eq!(set, back);
        // The kind is a snake_case tag, like every other enum in this crate.
        assert!(json.contains("ws_json"), "got {json}");
        assert!(json.contains("ws_query"), "got {json}");
        assert!(json.contains("ws_raw"), "got {json}");
    }

    #[test]
    fn identifier_segments_split_camel_and_snake_case() {
        assert_eq!(identifier_segments("sessionId"), vec!["session", "id"]);
        assert_eq!(identifier_segments("user_id"), vec!["user", "id"]);
        assert_eq!(identifier_segments("video"), vec!["video"]);
        assert_eq!(identifier_segments("Access-Token"), vec!["access", "token"]);
        // Per-segment matching is what keeps `video` out.
        assert!(!is_token_key("video"));
        assert!(is_token_key("sessionId"));
        assert!(is_token_key("access_token"));
        assert!(is_token_key("id"));
        assert!(!is_token_key(""));
    }
}
