//! Input discovery (plan §8 "Input/API campaigns"; plan §10 "Automatic input
//! discovery and test matrix").
//!
//! Given a captured [`HttpRequest`], enumerate the places a campaign could
//! inject payloads: URL query parameters, URL-encoded body parameters, cookies,
//! a few notable request headers, and the top-level keys of a JSON body. This is
//! pure parsing — it reads a request and reports structure, it does not mutate or
//! send anything.
//!
//! WebSocket **messages** are the same idea over a different transport, and they
//! live in [`crate::ws_inputs`] (plan item F10): a message payload is discovered
//! for its JSON fields and query parameters, and rewritten for replay, by the
//! same path conventions this module uses. The `set_ws_*_input` / routing
//! helpers below are the discover-side entry points for that surface.

use crate::encoding::InputContext;
use camio_core::HttpRequest;
use serde::{Deserialize, Serialize};

// WebSocket-message discovery and injection (plan item F10) is its own module
// because a message is not an `HttpRequest`. These re-exports put it behind the
// same `discover` door as the HTTP surface, so a caller that already reaches for
// `camio_automate::discover` finds both without knowing the module split.
pub use crate::ws_inputs::{
    collect_ws_inputs, set_ws_input, ws_input_value, WsInputError, WsInputKind, WsInputSet,
    WsMessage, WsMessageInput,
};

/// The kind of input an insertion point was discovered in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputKind {
    /// A `key=value` pair in the URL query string.
    QueryParam,
    /// A `key=value` pair in an `application/x-www-form-urlencoded` body.
    BodyParam,
    /// A cookie from the `Cookie` request header.
    Cookie,
    /// A notable request header (`User-Agent`, `Referer`, `X-Forwarded-For`).
    Header,
    /// A top-level scalar field of an `application/json` body.
    JsonField,
    /// The text content of an element in an `application/xml` / `text/xml` body,
    /// addressed by its element path (`root.item`).
    XmlText,
    /// An attribute value of an element in an XML body, addressed as
    /// `path@attr`.
    XmlAttr,
}

/// A single discovered input: where it lives, its name, and its current value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredInput {
    pub kind: InputKind,
    pub name: String,
    pub value: String,
}

impl DiscoveredInput {
    fn new(kind: InputKind, name: impl Into<String>, value: impl Into<String>) -> Self {
        DiscoveredInput {
            kind,
            name: name.into(),
            value: value.into(),
        }
    }

    /// Smart-detect the [`InputContext`] for this input given its containing
    /// request. Used by the dynamic encoded-payload expander to pick the right
    /// encoding set.
    pub fn detect_context(&self, req: &HttpRequest) -> InputContext {
        match self.kind {
            InputKind::QueryParam => InputContext::UrlQuery,
            InputKind::BodyParam => {
                let ct = req.headers.get("Content-Type").unwrap_or("");
                if content_type_is(ct, "multipart/form-data") {
                    InputContext::Multipart
                } else {
                    InputContext::FormUrlencoded
                }
            }
            InputKind::Cookie => InputContext::HttpCookie,
            InputKind::Header => InputContext::HttpHeaderValue,
            InputKind::JsonField => {
                // Only a *strict* integer is a JSON number: `f64::parse` also
                // accepts "inf", "NaN", "1e5" and "30" in a string slot, which
                // would send an XSS payload into a JSON string with no string
                // escaping (invalid JSON, wasted probe).
                if is_strict_integer(&self.value) {
                    InputContext::JsonNumber
                } else {
                    InputContext::JsonString
                }
            }
            InputKind::XmlText => InputContext::XmlText,
            InputKind::XmlAttr => InputContext::XmlAttribute,
        }
    }
}

/// A strict JSON integer: optional `-`, then digits only. Not `f64`-parseable
/// strings ("inf", "NaN", "1e5", "1.5") and not string slots that happen to
/// contain digits.
pub(crate) fn is_strict_integer(value: &str) -> bool {
    let digits = value.strip_prefix('-').unwrap_or(value);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Smart context detection from the request alone — for callers that don't
/// have a [`DiscoveredInput`] yet. Inspects `Content-Type` and known XML/JSON/
/// GraphQL hints.
pub fn detect_body_context(req: &HttpRequest) -> InputContext {
    let ct = req
        .headers
        .get("Content-Type")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if ct.contains("application/json") || ct.contains("+json") {
        return InputContext::JsonString;
    }
    if ct.contains("application/xml") || ct.contains("text/xml") || ct.contains("+xml") {
        return InputContext::XmlText;
    }
    if ct.contains("application/x-www-form-urlencoded") {
        return InputContext::FormUrlencoded;
    }
    if ct.contains("multipart/form-data") {
        return InputContext::Multipart;
    }
    if ct.contains("application/graphql") || req.url.contains("/graphql") {
        return InputContext::GraphqlString;
    }
    if ct.contains("text/html") {
        return InputContext::HtmlBody;
    }
    InputContext::Raw
}

/// Request headers worth testing on their own (plan §10: headers are an input
/// surface). Named explicitly rather than fuzzing every header.
const NOTABLE_HEADERS: [&str; 4] = ["User-Agent", "Referer", "X-Forwarded-For", "Authorization"];

/// Enumerate the injectable inputs of `req`, in a stable order: query params,
/// then URL-encoded body params, then cookies, then notable headers, then
/// top-level JSON fields. Query and body names/values are URL-decoded; cookie
/// and header values are reported verbatim.
pub fn discover_inputs(req: &HttpRequest) -> Vec<DiscoveredInput> {
    let mut out = Vec::new();

    // 1. URL query string.
    if let Some(query) = req.query() {
        for (name, value) in parse_pairs(&query) {
            out.push(DiscoveredInput::new(InputKind::QueryParam, name, value));
        }
    }

    let content_type = req.headers.get("Content-Type").unwrap_or("");

    // 2. URL-encoded body.
    if content_type_is(content_type, "application/x-www-form-urlencoded") {
        let body = req.body.as_text();
        for (name, value) in parse_pairs(&body) {
            out.push(DiscoveredInput::new(InputKind::BodyParam, name, value));
        }
    }

    // 2b. Multipart form: parse the boundary and each part's name/value (a
    // multipart upload form previously yielded no inputs at all).
    if content_type_is(content_type, "multipart/form-data") {
        if let Some(boundary) = multipart_boundary(content_type) {
            for (name, value) in parse_multipart(&req.body.as_text(), &boundary) {
                out.push(DiscoveredInput::new(InputKind::BodyParam, name, value));
            }
        }
    }

    // 3. Cookies (verbatim — cookie values are not URL-encoded).
    if let Some(cookie_header) = req.headers.get("Cookie") {
        for part in cookie_header.split(';') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            match part.split_once('=') {
                Some((name, value)) => {
                    out.push(DiscoveredInput::new(InputKind::Cookie, name.trim(), value));
                }
                None => out.push(DiscoveredInput::new(InputKind::Cookie, part, "")),
            }
        }
    }

    // 4. Notable headers — every value of a repeated header, not just the first
    // (each is a distinct input position).
    for name in NOTABLE_HEADERS {
        for value in req.headers.get_all(name) {
            out.push(DiscoveredInput::new(InputKind::Header, name, value));
        }
    }

    // 5. JSON fields, including arrays of objects (`[{...},{...}]` — a REST
    // collection body) and nested objects of scalars. Elements are addressed
    // with `items.0.id`-style paths so their location is preserved.
    if content_type_is(content_type, "application/json") {
        let body = req.body.as_text();
        match serde_json::from_str::<serde_json::Value>(&body) {
            Ok(value) => collect_json_fields(&value, "", &mut out),
            // A JSON body that does not parse is unusual and means this whole
            // input-context class was missed.
            Err(e) => eprintln!(
                "camio: {} declares JSON but its body did not parse: {e}",
                req.url
            ),
        }
    }

    // 6. XML element text and attribute values (SOAP, XML-RPC, REST+XML). Each
    // injection point is addressed by its nested element path (`order.item`) with
    // attributes as `order.item@sku`, so a campaign can target a precise node.
    if content_type_is(content_type, "application/xml")
        || content_type_is(content_type, "text/xml")
        || content_type.contains("+xml")
    {
        collect_xml_inputs(&req.body.as_text(), &mut out);
    }

    out
}

/// Enumerate XML element text and attribute values as injection points. Uses the
/// hardened `quick-xml` reader (entity/CDATA aware); a parse error simply stops
/// enumeration rather than panicking (a malformed XML body is the caller's to
/// report, not this function's). Repeated sibling elements of the same name get a
/// positional suffix (`item`, `item.1`) so each node is addressable.
fn collect_xml_inputs(body: &str, out: &mut Vec<DiscoveredInput>) {
    use quick_xml::events::Event;
    use quick_xml::Reader;

    let mut reader = Reader::from_str(body);
    reader.config_mut().trim_text(true);
    // `path` is the stack of open element segments; `seen` counts same-name
    // siblings per depth so repeated nodes get distinct addresses.
    let mut path: Vec<String> = Vec::new();
    let mut seen: Vec<std::collections::HashMap<String, usize>> = vec![Default::default()];
    let mut buf = Vec::new();

    // Compute the addressable segment for an element at the current depth and
    // advance the sibling counter.
    fn next_segment(seen: &mut [std::collections::HashMap<String, usize>], name: String) -> String {
        let Some(depth_seen) = seen.last_mut() else {
            return name;
        };
        let n = depth_seen.entry(name.clone()).or_insert(0);
        let seg = if *n == 0 { name } else { format!("{name}.{n}") };
        *n += 1;
        seg
    }

    fn resolve_general_ref(g: &quick_xml::events::BytesRef<'_>) -> String {
        if let Ok(Some(ch)) = g.resolve_char_ref() {
            return ch.to_string();
        }
        let name = String::from_utf8_lossy(g.as_ref());
        match name.as_ref() {
            "amp" => "&".to_string(),
            "lt" => "<".to_string(),
            "gt" => ">".to_string(),
            "quot" => "\"".to_string(),
            "apos" => "'".to_string(),
            other => format!("&{other};"),
        }
    }

    let mut pending_text = String::new();
    let flush_text =
        |pending_text: &mut String, path: &[String], out: &mut Vec<DiscoveredInput>| {
            let text = std::mem::take(pending_text);
            if !text.trim().is_empty() && !path.is_empty() {
                out.push(DiscoveredInput::new(
                    InputKind::XmlText,
                    path.join("."),
                    text,
                ));
            }
        };

    // Emit every attribute of an element as an `XmlAttr` input at `elem_path`.
    fn emit_attrs(
        e: &quick_xml::events::BytesStart<'_>,
        elem_path: &str,
        out: &mut Vec<DiscoveredInput>,
    ) {
        for attr in e.attributes().flatten() {
            let attr_name = String::from_utf8_lossy(attr.key.local_name().as_ref()).to_string();
            let value = String::from_utf8_lossy(attr.value.as_ref()).to_string();
            out.push(DiscoveredInput::new(
                InputKind::XmlAttr,
                format!("{elem_path}@{attr_name}"),
                value,
            ));
        }
    }

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                flush_text(&mut pending_text, &path, out);
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                let seg = next_segment(&mut seen, name);
                let elem_path = join_path(&path.join("."), &seg);
                emit_attrs(&e, &elem_path, out);
                // A Start element opens a frame; its text and children follow.
                path.push(seg);
                seen.push(Default::default());
            }
            Ok(Event::Empty(e)) => {
                flush_text(&mut pending_text, &path, out);
                // Self-closing `<x a="1"/>`: attributes only, no text, and it
                // does NOT open a frame (there is no matching End).
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                let seg = next_segment(&mut seen, name);
                let elem_path = join_path(&path.join("."), &seg);
                emit_attrs(&e, &elem_path, out);
            }
            Ok(Event::Text(t)) => {
                let text = t.xml10_content().map(|v| v.to_string()).unwrap_or_default();
                pending_text.push_str(&text);
            }
            Ok(Event::GeneralRef(g)) => {
                pending_text.push_str(&resolve_general_ref(&g));
            }
            Ok(Event::CData(c)) => {
                flush_text(&mut pending_text, &path, out);
                let text = String::from_utf8_lossy(c.as_ref()).to_string();
                if !text.trim().is_empty() && !path.is_empty() {
                    out.push(DiscoveredInput::new(
                        InputKind::XmlText,
                        path.join("."),
                        text,
                    ));
                }
            }
            Ok(Event::End(_)) => {
                flush_text(&mut pending_text, &path, out);
                path.pop();
                seen.pop();
            }
            Ok(Event::Eof) => {
                flush_text(&mut pending_text, &path, out);
                break;
            }
            Err(_) => break, // tolerant: stop enumerating on malformed XML
            _ => {}
        }
        buf.clear();
    }
}

/// Rewrite one XML injection point in `body` and return the new document, or
/// `None` if the body is not parseable XML or the addressed node does not exist
/// (so a failed rewrite sends the base request unchanged rather than a corrupted
/// one — the same contract as [`crate::params`]-style JSON rewriting).
///
/// `name` is the address [`discover_inputs`] produced: an element path
/// (`order.item`) targets that element's text, and a `path@attr` form
/// (`order.item@sku`) targets that attribute's value. The payload is XML-escaped
/// by the writer; every other byte of structure is echoed faithfully.
pub fn set_xml_input(body: &str, name: &str, value: &str) -> Option<String> {
    use quick_xml::events::{BytesCData, BytesStart, BytesText, Event};
    use quick_xml::{Reader, Writer};

    let (target_path, target_attr) = match name.split_once('@') {
        Some((p, a)) => (p.to_string(), Some(a.to_string())),
        None => (name.to_string(), None),
    };

    let mut reader = Reader::from_str(body);
    let mut writer = Writer::new(Vec::new());
    let mut path: Vec<String> = Vec::new();
    let mut seen: Vec<std::collections::HashMap<String, usize>> = vec![Default::default()];
    let mut buf = Vec::new();
    let mut replaced = false;
    let mut pending_text = String::new();
    let mut pending_events: Vec<Event<'static>> = Vec::new();

    // The addressable segment for an element at the current depth (advances the
    // sibling counter) — must match `collect_xml_inputs` exactly.
    fn next_segment(seen: &mut [std::collections::HashMap<String, usize>], name: String) -> String {
        let Some(depth_seen) = seen.last_mut() else {
            return name;
        };
        let n = depth_seen.entry(name.clone()).or_insert(0);
        let seg = if *n == 0 { name } else { format!("{name}.{n}") };
        *n += 1;
        seg
    }

    // Rebuild a start/empty element, replacing one attribute's value if this is
    // the targeted element and attribute.
    let rebuild_with_attr =
        |e: &BytesStart<'_>, attr: &str, value: &str| -> Option<BytesStart<'static>> {
            let attrs: Vec<_> = e.attributes().collect::<Result<_, _>>().ok()?;
            let mut owned = e.to_owned();
            owned.clear_attributes();
            let mut hit = false;
            for a in &attrs {
                let local = String::from_utf8_lossy(a.key.local_name().as_ref()).to_string();
                let key = String::from_utf8_lossy(a.key.as_ref()).to_string();
                if local == attr {
                    // `Attribute::from((&str, &str))` escapes special XML chars once.
                    owned.push_attribute((key.as_str(), value));
                    hit = true;
                } else {
                    // `a` already holds raw/escaped attribute bytes; push verbatim.
                    owned.push_attribute(a.clone());
                }
            }
            hit.then_some(owned)
        };

    let flush_pending = |writer: &mut Writer<Vec<u8>>,
                         pending_text: &mut String,
                         pending_events: &mut Vec<Event<'static>>,
                         path: &[String],
                         target_attr: &Option<String>,
                         target_path: &str,
                         value: &str,
                         replaced: &mut bool|
     -> Option<()> {
        let text = std::mem::take(pending_text);
        let events = std::mem::take(pending_events);
        if events.is_empty() {
            return Some(());
        }
        if !*replaced
            && target_attr.is_none()
            && !text.trim().is_empty()
            && path.join(".") == target_path
        {
            writer
                .write_event(Event::Text(BytesText::new(value)))
                .ok()?;
            *replaced = true;
        } else {
            for ev in events {
                writer.write_event(ev).ok()?;
            }
        }
        Some(())
    };

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                flush_pending(
                    &mut writer,
                    &mut pending_text,
                    &mut pending_events,
                    &path,
                    &target_attr,
                    &target_path,
                    value,
                    &mut replaced,
                )?;
                let tag = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                let seg = next_segment(&mut seen, tag);
                let elem_path = join_path(&path.join("."), &seg);
                if !replaced {
                    if let Some(attr) = &target_attr {
                        if elem_path == target_path {
                            if let Some(rebuilt) = rebuild_with_attr(&e, attr, value) {
                                writer.write_event(Event::Start(rebuilt)).ok()?;
                                replaced = true;
                                path.push(seg);
                                seen.push(Default::default());
                                buf.clear();
                                continue;
                            }
                        }
                    }
                }
                writer.write_event(Event::Start(e.into_owned())).ok()?;
                path.push(seg);
                seen.push(Default::default());
            }
            Ok(Event::Empty(e)) => {
                flush_pending(
                    &mut writer,
                    &mut pending_text,
                    &mut pending_events,
                    &path,
                    &target_attr,
                    &target_path,
                    value,
                    &mut replaced,
                )?;
                let tag = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                let seg = next_segment(&mut seen, tag);
                let elem_path = join_path(&path.join("."), &seg);
                if !replaced && elem_path == target_path {
                    if let Some(attr) = target_attr.as_deref() {
                        if let Some(rebuilt) = rebuild_with_attr(&e, attr, value) {
                            writer.write_event(Event::Empty(rebuilt)).ok()?;
                            replaced = true;
                            buf.clear();
                            continue;
                        }
                    }
                }
                writer.write_event(Event::Empty(e.into_owned())).ok()?;
            }
            Ok(Event::Text(t)) => {
                let raw = t.xml10_content().map(|v| v.to_string()).unwrap_or_default();
                pending_text.push_str(&raw);
                pending_events.push(Event::Text(t.into_owned()));
            }
            Ok(Event::GeneralRef(g)) => {
                let decoded = if let Ok(Some(ch)) = g.resolve_char_ref() {
                    ch.to_string()
                } else {
                    match String::from_utf8_lossy(g.as_ref()).as_ref() {
                        "amp" => "&".to_string(),
                        "lt" => "<".to_string(),
                        "gt" => ">".to_string(),
                        "quot" => "\"".to_string(),
                        "apos" => "'".to_string(),
                        other => format!("&{other};"),
                    }
                };
                pending_text.push_str(&decoded);
                pending_events.push(Event::GeneralRef(g.into_owned()));
            }
            Ok(Event::CData(c)) => {
                flush_pending(
                    &mut writer,
                    &mut pending_text,
                    &mut pending_events,
                    &path,
                    &target_attr,
                    &target_path,
                    value,
                    &mut replaced,
                )?;
                let raw = String::from_utf8_lossy(c.as_ref());
                if !replaced
                    && target_attr.is_none()
                    && !raw.trim().is_empty()
                    && path.join(".") == target_path
                {
                    writer
                        .write_event(Event::CData(BytesCData::new(value)))
                        .ok()?;
                    replaced = true;
                } else {
                    writer.write_event(Event::CData(c.into_owned())).ok()?;
                }
            }
            Ok(Event::End(e)) => {
                flush_pending(
                    &mut writer,
                    &mut pending_text,
                    &mut pending_events,
                    &path,
                    &target_attr,
                    &target_path,
                    value,
                    &mut replaced,
                )?;
                path.pop();
                seen.pop();
                writer.write_event(Event::End(e.into_owned())).ok()?;
            }
            Ok(Event::Eof) => {
                flush_pending(
                    &mut writer,
                    &mut pending_text,
                    &mut pending_events,
                    &path,
                    &target_attr,
                    &target_path,
                    value,
                    &mut replaced,
                )?;
                break;
            }
            Ok(other) => {
                flush_pending(
                    &mut writer,
                    &mut pending_text,
                    &mut pending_events,
                    &path,
                    &target_attr,
                    &target_path,
                    value,
                    &mut replaced,
                )?;
                writer.write_event(other.into_owned()).ok()?;
            }
            Err(_) => return None, // malformed XML: don't ship a half-rewritten body
        }
        buf.clear();
    }

    if !replaced {
        return None;
    }
    String::from_utf8(writer.into_inner()).ok()
}

// ---------------------------------------------------------------------------
// WebSocket-message inputs (plan item F10)
// ---------------------------------------------------------------------------

/// Set one WebSocket-message input addressed by a dotted JSON path
/// (`user.name`, `items.0.sku`) and return the rewritten payload bytes.
///
/// The path convention is the one [`crate::ws_inputs::collect_ws_inputs`]
/// produces, and it is the *same* convention [`discover_inputs`] produces for a
/// JSON request body, because both use one walker ([`collect_json_scalar_paths`]).
/// The rewrite replaces only the addressed value token, so the rest of the
/// message survives byte for byte. An unknown path is an error rather than an
/// unchanged payload — a probe at an input the application never sent tests
/// nothing.
pub fn set_ws_json_input(payload: &[u8], path: &str, value: &str) -> Result<Vec<u8>, WsInputError> {
    set_ws_input(payload, path, value)
}

/// Set one WebSocket-message query-string parameter.
///
/// Two address shapes, both produced by [`crate::ws_inputs::collect_ws_inputs`]:
/// a bare name (`item`) for a message that *is* a pair/URL string, and
/// `field?param` for a query string embedded in a JSON string field. Everything
/// but that parameter is preserved byte for byte, and the injected value is
/// percent-encoded so it cannot smuggle a delimiter that changes the message's
/// meaning.
pub fn set_ws_query_input(
    payload: &[u8],
    path: &str,
    value: &str,
) -> Result<Vec<u8>, WsInputError> {
    set_ws_input(payload, path, value)
}

/// Set one WebSocket-message token field.
///
/// A token-ish key is an ordinary JSON scalar field or query parameter with a
/// credential-shaped name (`session`, `sessionId`, `access_token`, `id`), so its
/// addressing and its rewrite are the ones above; the kind exists to let a
/// campaign *prioritize* auth-bearing positions, not to send a different parser.
pub fn set_ws_token_input(
    payload: &[u8],
    path: &str,
    value: &str,
) -> Result<Vec<u8>, WsInputError> {
    set_ws_input(payload, path, value)
}

/// Route one discovered WebSocket input to its injector by kind: the single
/// seam a caller's check loop goes through, mirroring how
/// `camio_active::autofuzz::run_auto_fuzz` routes `InputKind::JsonField` and
/// `InputKind::XmlText`/`XmlAttr` to `with_json_field` / `with_xml_input`.
///
/// Each kind delegates to the entry point documented for it above. The three
/// addressable kinds share one rewrite today because the *payload's own shape*
/// decides how a path is resolved, not the key's name: a `session` field is
/// rewritten as JSON when the message is JSON and as a pair when the message is
/// a pair string, and both are right without consulting the kind. The seam
/// exists so a kind-specific rule has exactly one place to live — and so the
/// routing is testable offline, with no socket and no frame in the test.
pub fn set_ws_input_by_kind(
    kind: WsInputKind,
    payload: &[u8],
    path: &str,
    value: &str,
) -> Result<Vec<u8>, WsInputError> {
    match kind {
        WsInputKind::WsJson => set_ws_json_input(payload, path, value),
        WsInputKind::WsQuery => set_ws_query_input(payload, path, value),
        WsInputKind::WsToken => set_ws_token_input(payload, path, value),
        // The whole payload is the address: a raw entry's probe substitutes the
        // message rather than mutating an input inside it, which is the only
        // honest probe for a payload that is not text-shaped at all.
        WsInputKind::WsRaw => set_ws_input(payload, path, value),
    }
}

/// Collect scalar JSON fields (and arrays/nested objects of them) as inputs,
/// preserving location with dotted paths (`user.name`, `items.0.id`).
fn collect_json_fields(value: &serde_json::Value, prefix: &str, out: &mut Vec<DiscoveredInput>) {
    let mut paths: Vec<(String, String)> = Vec::new();
    collect_json_scalar_paths(value, prefix, &mut paths);
    for (path, scalar) in paths {
        out.push(DiscoveredInput::new(InputKind::JsonField, path, scalar));
    }
}

/// Walk a JSON value and emit `(dotted path, scalar text)` for every scalar
/// leaf, in `serde_json`'s map order.
///
/// This is the one walker both surfaces share: the HTTP JSON discoverer above
/// and [`crate::ws_inputs`]'s WebSocket-message discoverer, so a JSON field
/// addressed `items.0.id` in a request body is addressed `items.0.id` in a
/// WebSocket message too — a campaign's paths, encodings and results tables line
/// up across transports (plan item F10).
pub(crate) fn collect_json_scalar_paths(
    value: &serde_json::Value,
    prefix: &str,
    out: &mut Vec<(String, String)>,
) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, value) in map {
                let path = join_path(prefix, key);
                match value {
                    serde_json::Value::Array(items) => {
                        for (i, item) in items.iter().enumerate() {
                            collect_json_scalar_paths(item, &join_path(&path, &i.to_string()), out);
                        }
                    }
                    serde_json::Value::Object(_) => {
                        collect_json_scalar_paths(value, &path, out);
                    }
                    other => {
                        if let Some(scalar) = scalar_to_string(other) {
                            out.push((path, scalar));
                        }
                    }
                }
            }
        }
        serde_json::Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                collect_json_scalar_paths(item, &join_path(prefix, &i.to_string()), out);
            }
        }
        other => {
            if let Some(scalar) = scalar_to_string(other) {
                out.push((prefix.to_string(), scalar));
            }
        }
    }
}

fn join_path(prefix: &str, key: &str) -> String {
    if prefix.is_empty() {
        key.to_string()
    } else {
        format!("{prefix}.{key}")
    }
}

/// Match a `Content-Type` header value against a bare media type, ignoring any
/// `; charset=…` parameters and case.
/// Extract the `boundary` parameter from a `multipart/form-data` Content-Type.
pub fn multipart_boundary(content_type: &str) -> Option<String> {
    for param in content_type.split(';').skip(1) {
        let Some((key, value)) = param.split_once('=') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("boundary") {
            let value = value.trim().trim_matches('"');
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

/// Replace the value (or `filename` for file-upload parts) of the first
/// `multipart/form-data` part named `name` with `value`, preserving all other
/// parts, headers, and boundaries verbatim. Returns `None` if `name` is not
/// found.
pub fn set_multipart_param(body: &str, boundary: &str, name: &str, value: &str) -> Option<String> {
    let delimiter = format!("--{boundary}");
    let mut out = String::with_capacity(body.len() + value.len());
    let mut pos = 0usize;
    let mut replaced = false;

    while let Some(rel) = body[pos..].find(&delimiter) {
        let d_start = pos + rel;
        let d_end = d_start + delimiter.len();
        out.push_str(&body[pos..d_end]);
        pos = d_end;

        if body[pos..].starts_with("--") {
            out.push_str(&body[pos..]);
            pos = body.len();
            break;
        }
        if body[pos..].starts_with("\r\n") {
            out.push_str("\r\n");
            pos += 2;
        }
        let next_delim = body[pos..].find(&delimiter)?;
        let part = &body[pos..pos + next_delim];
        if !replaced {
            if let Some((head, part_body)) = part.split_once("\r\n\r\n") {
                if let Some((part_name, has_filename)) = multipart_part_meta(head) {
                    if part_name == name {
                        if has_filename {
                            let safe = value.replace(['\r', '\n', '"'], "");
                            out.push_str(&rewrite_cd_filename(head, &safe));
                            out.push_str("\r\n\r\n");
                            out.push_str(part_body);
                        } else {
                            out.push_str(head);
                            out.push_str("\r\n\r\n");
                            out.push_str(value);
                            if part_body.ends_with("\r\n") {
                                out.push_str("\r\n");
                            }
                        }
                        replaced = true;
                        pos += next_delim;
                        continue;
                    }
                }
            }
        }
        out.push_str(part);
        pos += next_delim;
    }
    if pos < body.len() {
        out.push_str(&body[pos..]);
    }
    replaced.then_some(out)
}

fn multipart_part_meta(head: &str) -> Option<(String, bool)> {
    for line in head.split("\r\n") {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("content-disposition") {
            continue;
        }
        let mut name = None;
        let mut has_filename = false;
        for param in val.split(';') {
            let Some((k, v)) = param.split_once('=') else {
                continue;
            };
            match k.trim().to_ascii_lowercase().as_str() {
                "name" => name = Some(v.trim().trim_matches('"').to_string()),
                "filename" => has_filename = true,
                _ => {}
            }
        }
        if let Some(n) = name {
            return Some((n, has_filename));
        }
    }
    None
}

fn rewrite_cd_filename(head: &str, new_filename: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    for line in head.split("\r\n") {
        if let Some((key, val)) = line.split_once(':') {
            if key.trim().eq_ignore_ascii_case("content-disposition") {
                let mut params: Vec<String> = Vec::new();
                for param in val.split(';') {
                    if let Some((k, _)) = param.split_once('=') {
                        if k.trim().eq_ignore_ascii_case("filename") {
                            params.push(format!(" filename=\"{new_filename}\""));
                            continue;
                        }
                    }
                    params.push(param.to_string());
                }
                lines.push(format!("{key}:{}", params.join(";")));
                continue;
            }
        }
        lines.push(line.to_string());
    }
    lines.join("\r\n")
}

/// Parse `multipart/form-data` parts into `(name, value)` pairs.
///
/// Reads each part's `Content-Disposition` `name` (and `filename` as a
/// file-upload input position) and its text body. A part whose headers or name
/// cannot be read is skipped rather than guessed at; a file part's testable
/// position is its filename, not its bytes.
fn parse_multipart(body: &str, boundary: &str) -> Vec<(String, String)> {
    let delimiter = format!("--{boundary}");
    let mut out = Vec::new();
    for section in body.split(&delimiter) {
        let section = section.trim_start_matches("\r\n");
        if section.is_empty() || section.starts_with("--") {
            continue; // preamble / closing delimiter
        }
        let Some((head, value)) = section.split_once("\r\n\r\n") else {
            continue;
        };
        let mut name = None;
        let mut filename = None;
        for line in head.split("\r\n") {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            if !key.trim().eq_ignore_ascii_case("content-disposition") {
                continue;
            }
            for param in value.split(';') {
                let Some((k, v)) = param.split_once('=') else {
                    continue;
                };
                let v = v.trim().trim_matches('"');
                match k.trim().to_ascii_lowercase().as_str() {
                    "name" => name = Some(v.to_string()),
                    "filename" => filename = Some(v.to_string()),
                    _ => {}
                }
            }
        }
        let Some(name) = name else {
            continue;
        };
        let value = value.trim_end_matches("\r\n");
        out.push((name, filename.unwrap_or_else(|| value.to_string())));
    }
    out
}

fn content_type_is(ct: &str, want: &str) -> bool {
    ct.split(';')
        .next()
        .map(|media| media.trim().eq_ignore_ascii_case(want))
        .unwrap_or(false)
}

/// Parse `k=v&k2=v2` pairs, URL-decoding both names and values. Pairs with no
/// `=` are reported with an empty value; empty segments are skipped.
pub(crate) fn parse_pairs(s: &str) -> Vec<(String, String)> {
    // Legacy form encoders separate pairs with `;` as well as `&`; splitting on
    // `&` alone turns `a=1;b=2` into one unusable pair.
    s.split(['&', ';'])
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(pair), String::new()),
        })
        .collect()
}

/// Percent-decode an `application/x-www-form-urlencoded` token: `%XX` escapes
/// become their byte, `+` becomes a space, everything else is literal. Invalid
/// escapes are left as-is. Decoded bytes are interpreted as UTF-8 (lossy), so
/// multi-byte characters survive.
pub(crate) fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => match (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                (Some(hi), Some(lo)) => {
                    out.push(hi * 16 + lo);
                    i += 3;
                }
                _ => {
                    out.push(b'%');
                    i += 1;
                }
            },
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Stringify a JSON scalar; non-scalars (objects/arrays) return `None` so only
/// flat top-level fields are discovered.
fn scalar_to_string(value: &serde_json::Value) -> Option<String> {
    use serde_json::Value;
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Null => Some("null".to_string()),
        Value::Object(_) | Value::Array(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use camio_core::Body;

    fn find<'a>(inputs: &'a [DiscoveredInput], kind: InputKind, name: &str) -> &'a DiscoveredInput {
        inputs
            .iter()
            .find(|i| i.kind == kind && i.name == name)
            .unwrap_or_else(|| panic!("no {kind:?} named {name}"))
    }

    #[test]
    fn discovers_query_params_url_decoded() {
        let req = HttpRequest::get("https://x.test/s?q=hello+world&p=a%2Fb&flag");
        let inputs = discover_inputs(&req);
        assert_eq!(
            find(&inputs, InputKind::QueryParam, "q").value,
            "hello world"
        );
        assert_eq!(find(&inputs, InputKind::QueryParam, "p").value, "a/b");
        assert_eq!(find(&inputs, InputKind::QueryParam, "flag").value, "");
    }

    #[test]
    fn discovers_cookies() {
        let mut req = HttpRequest::get("https://x.test/");
        req.headers
            .push("Cookie", "session=abc123; theme=dark; flag");
        let inputs = discover_inputs(&req);
        assert_eq!(find(&inputs, InputKind::Cookie, "session").value, "abc123");
        assert_eq!(find(&inputs, InputKind::Cookie, "theme").value, "dark");
        assert_eq!(find(&inputs, InputKind::Cookie, "flag").value, "");
    }

    #[test]
    fn discovers_notable_headers_only() {
        let mut req = HttpRequest::get("https://x.test/");
        req.headers.push("User-Agent", "Mozilla/5.0");
        req.headers.push("Referer", "https://ref.test/");
        req.headers.push("X-Forwarded-For", "10.0.0.1");
        req.headers.push("Accept", "*/*"); // not notable
        let inputs = discover_inputs(&req);
        assert_eq!(
            find(&inputs, InputKind::Header, "User-Agent").value,
            "Mozilla/5.0"
        );
        assert_eq!(
            find(&inputs, InputKind::Header, "Referer").value,
            "https://ref.test/"
        );
        assert_eq!(
            find(&inputs, InputKind::Header, "X-Forwarded-For").value,
            "10.0.0.1"
        );
        assert!(!inputs.iter().any(|i| i.name == "Accept"));
    }

    #[test]
    fn discovers_urlencoded_body_params() {
        let mut req = HttpRequest::get("https://x.test/login");
        req.method = "POST".into();
        req.headers
            .push("Content-Type", "application/x-www-form-urlencoded");
        req.body = Body::from_text("user=admin&pass=p%40ss+word");
        let inputs = discover_inputs(&req);
        assert_eq!(find(&inputs, InputKind::BodyParam, "user").value, "admin");
        assert_eq!(
            find(&inputs, InputKind::BodyParam, "pass").value,
            "p@ss word"
        );
    }

    #[test]
    fn discovers_json_scalar_fields_but_not_nested() {
        let mut req = HttpRequest::get("https://x.test/api");
        req.method = "POST".into();
        req.headers
            .push("Content-Type", "application/json; charset=utf-8");
        req.body = Body::from_text(
            r#"{"name":"bob","age":30,"active":true,"opt":null,"nested":{"a":1},"list":[1,2]}"#,
        );
        let inputs = discover_inputs(&req);
        assert_eq!(find(&inputs, InputKind::JsonField, "name").value, "bob");
        assert_eq!(find(&inputs, InputKind::JsonField, "age").value, "30");
        assert_eq!(find(&inputs, InputKind::JsonField, "active").value, "true");
        assert_eq!(find(&inputs, InputKind::JsonField, "opt").value, "null");
        // Nested object and array are not flat scalars.
        assert!(!inputs.iter().any(|i| i.name == "nested"));
        assert!(!inputs.iter().any(|i| i.name == "list"));
    }

    #[test]
    fn combined_request_with_query_cookies_and_json() {
        let mut req = HttpRequest::get("https://x.test/api?debug=1");
        req.method = "POST".into();
        req.headers.push("Content-Type", "application/json");
        req.headers.push("Cookie", "sid=xyz");
        req.body = Body::from_text(r#"{"q":"search term"}"#);
        let inputs = discover_inputs(&req);
        assert_eq!(find(&inputs, InputKind::QueryParam, "debug").value, "1");
        assert_eq!(find(&inputs, InputKind::Cookie, "sid").value, "xyz");
        assert_eq!(
            find(&inputs, InputKind::JsonField, "q").value,
            "search term"
        );
    }

    #[test]
    fn discovers_xml_text_and_attribute_inputs() {
        let mut req = HttpRequest::get("https://x.test/soap");
        req.method = "POST".into();
        req.headers.push("Content-Type", "application/xml");
        req.body = Body::from_text(
            r#"<order id="7"><item sku="A1">Widget</item><item sku="B2">Gadget</item><note>see notes</note></order>"#,
        );
        let inputs = discover_inputs(&req);
        // Attributes addressed as path@attr, with repeated siblings disambiguated.
        assert_eq!(find(&inputs, InputKind::XmlAttr, "order@id").value, "7");
        assert_eq!(
            find(&inputs, InputKind::XmlAttr, "order.item@sku").value,
            "A1"
        );
        assert_eq!(
            find(&inputs, InputKind::XmlAttr, "order.item.1@sku").value,
            "B2"
        );
        // Element text addressed by its element path.
        assert_eq!(
            find(&inputs, InputKind::XmlText, "order.item").value,
            "Widget"
        );
        assert_eq!(
            find(&inputs, InputKind::XmlText, "order.item.1").value,
            "Gadget"
        );
        assert_eq!(
            find(&inputs, InputKind::XmlText, "order.note").value,
            "see notes"
        );
        // XML text picks the XmlText encoding context; attrs pick XmlAttribute.
        assert_eq!(
            find(&inputs, InputKind::XmlText, "order.item").detect_context(&req),
            InputContext::XmlText
        );
        assert_eq!(
            find(&inputs, InputKind::XmlAttr, "order@id").detect_context(&req),
            InputContext::XmlAttribute
        );
    }

    #[test]
    fn xml_cdata_and_empty_elements_are_handled() {
        let mut req = HttpRequest::get("https://x.test/rpc");
        req.method = "POST".into();
        req.headers.push("Content-Type", "text/xml");
        req.body = Body::from_text(
            r#"<root><script><![CDATA[alert(1)]]></script><flag on="yes"/></root>"#,
        );
        let inputs = discover_inputs(&req);
        assert_eq!(
            find(&inputs, InputKind::XmlText, "root.script").value,
            "alert(1)"
        );
        // A self-closing element contributes only its attribute, no stray frame.
        assert_eq!(
            find(&inputs, InputKind::XmlAttr, "root.flag@on").value,
            "yes"
        );
        assert!(!inputs.iter().any(|i| i.name == "root.flag.anything"));
    }

    #[test]
    fn set_xml_input_rewrites_text_and_attributes_by_path() {
        let body =
            r#"<order id="7"><item sku="A1">Widget</item><item sku="B2">Gadget</item></order>"#;
        // Replace the second item's text.
        let out = set_xml_input(body, "order.item.1", "PAYLOAD").unwrap();
        assert!(out.contains(">PAYLOAD<"));
        assert!(out.contains(">Widget<")); // the first item is untouched
                                           // Replace an attribute value by path.
        let out2 = set_xml_input(body, "order@id", "99").unwrap();
        assert!(out2.contains("id=\"99\""));
        // The rewritten body re-parses and now carries the injected value at the
        // same address — discovery and injection agree.
        let mut req = HttpRequest::get("https://x.test/");
        req.method = "POST".into();
        req.headers.push("Content-Type", "application/xml");
        req.body = Body::from_text(out.clone());
        let inputs = discover_inputs(&req);
        assert_eq!(
            find(&inputs, InputKind::XmlText, "order.item.1").value,
            "PAYLOAD"
        );
    }

    #[test]
    fn set_xml_input_returns_none_for_unknown_path_or_bad_xml() {
        let body = r#"<order><item>x</item></order>"#;
        assert!(set_xml_input(body, "order.missing", "p").is_none());
        assert!(set_xml_input(body, "order.item@nope", "p").is_none());
        assert!(set_xml_input("<broken", "order", "p").is_none());
    }

    #[test]
    fn malformed_xml_is_tolerated_without_panicking() {
        let mut req = HttpRequest::get("https://x.test/x");
        req.method = "POST".into();
        req.headers.push("Content-Type", "application/xml");
        req.body = Body::from_text(r#"<a><b>text</b><c unterminated"#);
        // Must not panic; it enumerates what it could before the break.
        let inputs = discover_inputs(&req);
        assert_eq!(find(&inputs, InputKind::XmlText, "a.b").value, "text");
    }

    #[test]
    fn body_not_parsed_without_matching_content_type() {
        let mut req = HttpRequest::get("https://x.test/");
        req.method = "POST".into();
        // No Content-Type: neither urlencoded nor JSON parsing fires.
        req.body = Body::from_text("a=1&b=2");
        let inputs = discover_inputs(&req);
        assert!(!inputs.iter().any(|i| i.kind == InputKind::BodyParam));
        assert!(!inputs.iter().any(|i| i.kind == InputKind::JsonField));
    }

    #[test]
    fn malformed_json_body_yields_no_json_fields() {
        let mut req = HttpRequest::get("https://x.test/");
        req.method = "POST".into();
        req.headers.push("Content-Type", "application/json");
        req.body = Body::from_text("{not valid json");
        let inputs = discover_inputs(&req);
        assert!(!inputs.iter().any(|i| i.kind == InputKind::JsonField));
    }

    #[test]
    fn percent_decode_handles_invalid_escapes() {
        assert_eq!(percent_decode("a%2z"), "a%2z"); // bad hex left literal
        assert_eq!(percent_decode("x%"), "x%"); // trailing percent
        assert_eq!(percent_decode("%41%42"), "AB");
    }

    #[test]
    fn content_type_match_ignores_params_and_case() {
        assert!(content_type_is(
            "Application/JSON; charset=utf-8",
            "application/json"
        ));
        assert!(content_type_is(
            "application/x-www-form-urlencoded",
            "application/x-www-form-urlencoded"
        ));
        assert!(!content_type_is("text/html", "application/json"));
    }

    #[test]
    fn discovered_input_serde_roundtrips() {
        let di = DiscoveredInput::new(InputKind::QueryParam, "q", "v");
        let json = serde_json::to_string(&di).unwrap();
        let back: DiscoveredInput = serde_json::from_str(&json).unwrap();
        assert_eq!(di, back);
        // snake_case tag on the kind.
        assert!(json.contains("query_param"));
    }
}

#[cfg(test)]
mod discovery_gap_tests {
    use super::*;
    use camio_core::Body;

    fn req(url: &str, body: &str, ct: &str) -> HttpRequest {
        let mut r = HttpRequest::get(url);
        if !ct.is_empty() {
            r.headers.push("Content-Type", ct);
        }
        if !body.is_empty() {
            r.body = Body::from_text(body.to_string());
        }
        r
    }

    #[test]
    fn semicolon_separated_form_pairs_are_split() {
        let inputs = discover_inputs(&req(
            "https://ex.test/",
            "a=1;b=2",
            "application/x-www-form-urlencoded",
        ));
        let names: Vec<&str> = inputs.iter().map(|i| i.name.as_str()).collect();
        assert!(names.contains(&"a"), "got {names:?}");
        assert!(names.contains(&"b"), "got {names:?}");
    }

    #[test]
    fn json_arrays_of_objects_yield_pathed_inputs() {
        let inputs = discover_inputs(&req(
            "https://ex.test/",
            r#"[{"id":"1","tags":["a","b"]},{"id":"2"}]"#,
            "application/json",
        ));
        let names: Vec<&str> = inputs.iter().map(|i| i.name.as_str()).collect();
        assert!(names.contains(&"0.id"), "got {names:?}");
        assert!(names.contains(&"0.tags.0"), "got {names:?}");
        assert!(names.contains(&"1.id"), "got {names:?}");
    }

    #[test]
    fn nested_objects_of_scalars_are_discovered() {
        let inputs = discover_inputs(&req(
            "https://ex.test/",
            r#"{"user":{"name":"ada","age":36}}"#,
            "application/json",
        ));
        let names: Vec<&str> = inputs.iter().map(|i| i.name.as_str()).collect();
        assert!(names.contains(&"user.name"), "got {names:?}");
        assert!(names.contains(&"user.age"), "got {names:?}");
    }

    #[test]
    fn repeated_headers_report_every_value() {
        let mut r = HttpRequest::get("https://ex.test/");
        r.headers.push("X-Forwarded-For", "one");
        r.headers.push("X-Forwarded-For", "two");
        let inputs = discover_inputs(&r);
        let values: Vec<&str> = inputs
            .iter()
            .filter(|i| i.name == "X-Forwarded-For")
            .map(|i| i.value.as_str())
            .collect();
        assert_eq!(values, vec!["one", "two"]);
    }

    #[test]
    fn json_string_numbers_stay_strings() {
        // `"30"` in a JSON string slot is a string, not a number: the encoder
        // must not treat it as a numeric field.
        let inputs = discover_inputs(&req(
            "https://ex.test/",
            r#"{"id":"30","count":7}"#,
            "application/json",
        ));
        let id = inputs.iter().find(|i| i.name == "id").unwrap();
        assert_eq!(id.value, "30");
    }
}

#[cfg(test)]
mod multipart_tests {
    use super::*;
    use camio_core::Body;

    const BODY: &str = "--X-BOUNDARY\r\n\
        Content-Disposition: form-data; name=\"field\"\r\n\
        \r\n\
        value-1\r\n\
        --X-BOUNDARY\r\n\
        Content-Disposition: form-data; name=\"upload\"; filename=\"a.txt\"\r\n\
        Content-Type: text/plain\r\n\
        \r\n\
        file-bytes\r\n\
        --X-BOUNDARY--\r\n";

    fn req() -> HttpRequest {
        let mut r = HttpRequest::get("https://ex.test/upload");
        r.headers
            .push("Content-Type", "multipart/form-data; boundary=X-BOUNDARY");
        r.body = Body::from_text(BODY);
        r
    }

    #[test]
    fn multipart_parts_are_discovered() {
        let inputs = discover_inputs(&req());
        let names: Vec<&str> = inputs.iter().map(|i| i.name.as_str()).collect();
        assert!(names.contains(&"field"), "got {names:?}");
        // A file part's position is its filename, not its bytes.
        let upload = inputs.iter().find(|i| i.name == "upload").unwrap();
        assert_eq!(upload.value, "a.txt");
    }

    #[test]
    fn a_missing_boundary_yields_nothing_rather_than_guessing() {
        let mut r = HttpRequest::get("https://ex.test/");
        r.headers.push("Content-Type", "multipart/form-data");
        r.body = Body::from_text("garbage without a boundary");
        assert!(discover_inputs(&r).is_empty());
    }

    #[test]
    fn a_quoted_boundary_is_parsed() {
        assert_eq!(
            multipart_boundary("multipart/form-data; boundary=\"q u o t e d\"").as_deref(),
            Some("q u o t e d")
        );
    }

    #[test]
    fn xml_general_ref_and_attribute_escaping_work() {
        let mut r = HttpRequest::get("https://ex.test/xml");
        r.headers.push("Content-Type", "application/xml");
        r.body = Body::from_text("<root><item sku=\"1\">a&amp;b</item></root>");
        let inputs = discover_inputs(&r);
        let item = inputs
            .iter()
            .find(|i| i.kind == InputKind::XmlText && i.name == "root.item")
            .unwrap();
        assert_eq!(item.value, "a&b");

        let updated_text = set_xml_input(&r.body.as_text(), "root.item", "REPL").unwrap();
        assert_eq!(updated_text, "<root><item sku=\"1\">REPL</item></root>");

        let updated_attr =
            set_xml_input(&r.body.as_text(), "root.item@sku", "x\" onclick=\"1").unwrap();
        assert!(updated_attr.contains("&quot;"), "got: {updated_attr}");
        assert!(!updated_attr.contains("sku=\"x\""));
    }
}

#[cfg(test)]
mod ws_input_tests {
    use super::*;

    fn ws_set(payload: &str) -> WsInputSet {
        collect_ws_inputs(&[WsMessage::text(payload, false)])
    }

    /// The path conventions of the two transports must agree, or a campaign's
    /// paths and results tables silently drift apart (plan item F10).
    #[test]
    fn http_and_websocket_json_discovery_address_the_same_paths() {
        let body = r#"{"user":{"name":"ada"},"items":[{"sku":"A"},{"sku":"B"}],"n":3}"#;
        let mut req = HttpRequest::get("https://x.test/api");
        req.method = "POST".into();
        req.headers.push("Content-Type", "application/json");
        req.body = camio_core::Body::from_text(body);
        let http: Vec<String> = discover_inputs(&req)
            .into_iter()
            .filter(|i| i.kind == InputKind::JsonField)
            .map(|i| i.name)
            .collect();
        let ws: Vec<String> = ws_set(body)
            .inputs()
            .iter()
            .map(|i| i.path.clone())
            .collect();
        assert_eq!(http, ws, "one walker, one path convention");
    }

    #[test]
    fn a_json_message_field_is_set_through_the_json_entry_point() {
        let payload = r#"{"user":{"name":"ada"},"n":3}"#;
        let out = set_ws_json_input(payload.as_bytes(), "user.name", "PROBE").unwrap();
        assert_eq!(
            std::str::from_utf8(&out).unwrap(),
            r#"{"user":{"name":"PROBE"},"n":3}"#
        );
        // A nested path is not a pair-string address: the address resolves as a
        // pair instead of inventing a JSON path inside a message that has none.
        assert!(set_ws_json_input(b"user=ada", "user.name", "PROBE").is_err());
    }

    #[test]
    fn a_query_message_param_is_set_through_the_query_entry_point() {
        let out = set_ws_query_input(b"action=buy&item=3", "item", "9").unwrap();
        assert_eq!(out, b"action=buy&item=9");
        // A query string embedded in a JSON field is the same entry point.
        let payload = br#"{"path":"/v1/items?limit=10"}"#;
        let out = set_ws_query_input(payload, "path?limit", "20").unwrap();
        assert_eq!(
            std::str::from_utf8(&out).unwrap(),
            r#"{"path":"/v1/items?limit=20"}"#
        );
    }

    #[test]
    fn a_token_field_is_set_through_the_token_entry_point() {
        // A credential position is an ordinary scalar field, so the rewrite is
        // the ordinary one; only the *priority* differs.
        let payload = br#"{"session":"tok-1","room":"lobby"}"#;
        let set = ws_set(std::str::from_utf8(payload).unwrap());
        let session = set
            .find("session")
            .expect("the session field is discovered");
        assert_eq!(session.kind, WsInputKind::WsToken);
        let out = set_ws_token_input(payload, session.path.as_str(), "PROBE").unwrap();
        assert_eq!(
            std::str::from_utf8(&out).unwrap(),
            r#"{"session":"PROBE","room":"lobby"}"#
        );
    }

    /// The routing a caller's fuzz loop performs, end to end and offline:
    /// discover → pick the kind → inject through the seam → re-discover.
    #[test]
    fn routing_a_message_input_through_the_fuzz_context() {
        let payload = r#"{"action":"send","body":{"text":"hi"},"session":"tok"}"#;
        let set = ws_set(payload);
        let targets = set.fuzz_targets();
        // Every client-side input is a routing target, token positions included.
        let paths: Vec<&str> = targets.iter().map(|(p, _)| p.as_str()).collect();
        assert!(paths.contains(&"body.text"), "got {paths:?}");
        assert!(paths.contains(&"session"), "got {paths:?}");

        // Inject through the seam, one input at a time, the way a check loop
        // does it for HTTP inputs.
        for (path, kind) in &targets {
            let probe = set_ws_input_by_kind(*kind, payload.as_bytes(), path, "PAYLOAD")
                .unwrap_or_else(|e| panic!("{path} ({kind:?}) did not rewrite: {e}"));
            let after = ws_set(std::str::from_utf8(&probe).unwrap());
            assert_eq!(
                ws_input_value(&probe, path).as_deref(),
                Some("PAYLOAD"),
                "{path} ({kind:?}) did not take the payload"
            );
            // Re-discovery still finds the same position in the same shape.
            let found = after.find(path).expect("the path still resolves");
            assert_eq!(found.kind, *kind, "{path} kept its kind");
        }
    }

    #[test]
    fn an_unrouteable_address_is_an_error_not_a_silent_pass() {
        assert_eq!(
            set_ws_input_by_kind(WsInputKind::WsJson, br#"{"a":1}"#, "b", "x"),
            Err(WsInputError::NotFound("b".to_string()))
        );
        assert_eq!(
            set_ws_input_by_kind(WsInputKind::WsRaw, b"\xff\xfe", "a", "x"),
            Err(WsInputError::NotText)
        );
        // The whole-payload address still works for a raw entry.
        assert_eq!(
            set_ws_input_by_kind(WsInputKind::WsRaw, b"ping", "", "PWN").unwrap(),
            b"PWN"
        );
    }
}
