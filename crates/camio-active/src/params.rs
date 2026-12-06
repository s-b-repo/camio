//! Parameter discovery and rewriting for probe construction (plan §10
//! "Automatic input discovery and test matrix").
//!
//! Active checks target one input at a time: they clone the base request and
//! replace a single query or body parameter's value with a probe, preserving
//! every other part of the request byte-for-byte. The rewriting is hand-rolled
//! (plan §14 "prefer std / hand-rolling") so it keeps the original ordering and
//! percent-encoding of the untouched parameters and never canonicalizes the URL.

use camio_automate::{discover_inputs, InputKind};
use camio_core::{Body, HttpRequest};

/// Enumerate a request's injectable inputs as `(kind, name)` pairs — a thin
/// wrapper over [`camio_automate::discover_inputs`].
///
/// The full [`InputKind`] set is included. Query and urlencoded-body params are
/// the classic surface, but a JSON body's fields, an XML body's text nodes and
/// attributes, and cookies are all *real* injection points that a modern app
/// actually reads — excluding them meant the active checks silently skipped the
/// exact surface an API-driven target exposes. Order follows `discover_inputs`
/// (query params first, then body params); duplicates are not collapsed here
/// (callers that send probes de-duplicate before sending).
///
/// What is deliberately **not** here: request *headers*. [`with_param`] can
/// rewrite a header, but a header probe can change the request's meaning rather
/// than its input (spoofing `Host`, `Content-Length` or `Connection` moves the
/// request to a different endpoint or breaks framing), and the two checks that
/// genuinely need header control (`cors-misconfig`, `host-header-injection`)
/// build their own probes. Header injection is therefore opt-in per check
/// through [`INJECTABLE_HEADERS`], not a blanket surface.
pub fn discovered_params(base: &HttpRequest) -> Vec<(InputKind, String)> {
    discover_inputs(base)
        .into_iter()
        .map(|i| (i.kind, i.name))
        .collect()
}

/// Request headers a check may safely rewrite for an injection probe: headers
/// that carry *input* rather than framing or routing.
///
/// The exclusions are the point. `Host` selects the vhost (that is what
/// `host-header-injection` probes, deliberately, with its own request builder);
/// `Content-Length`, `Transfer-Encoding` and `Connection` are framing, where a
/// rewritten value produces a malformed request rather than a probe; `Cookie`
/// is handled as [`InputKind::Cookie`] so its *individual* values can be
/// targeted. A header that changes identity (`Authorization`, `Referer`,
/// `Origin`, `X-Forwarded-*`) is a session/routing control, not an input, and
/// stays with the checks that reason about it.
pub const INJECTABLE_HEADERS: &[&str] = &[
    "User-Agent",
    "Accept",
    "Accept-Language",
    "X-Forwarded-For",
    "X-Forwarded-Host",
    "X-Custom-Header",
    "X-Requested-With",
    "X-Api-Version",
    "X-Api-Key",
];

/// Replace the value of query parameter `name` in `url` with `value`, or append
/// `name=value` if it is not already present. The `value` is percent-encoded.
///
/// Everything else is preserved: the scheme/host/path, the URL fragment, and the
/// original text (including the original percent-encoding) of every other query
/// parameter. The first occurrence of `name` is the one replaced; any later
/// same-named pairs are left untouched. Matching is done on the URL-decoded key,
/// so an encoded key (`na%6de`) still matches `name`.
///
/// ```
/// use camio_active::set_query_param;
/// assert_eq!(
///     set_query_param("https://x.test/s?q=hello&p=2", "q", "new value"),
///     "https://x.test/s?q=new%20value&p=2"
/// );
/// assert_eq!(
///     set_query_param("https://x.test/s?q=hello", "r", "v"),
///     "https://x.test/s?q=hello&r=v"
/// );
/// ```
pub fn set_query_param(url: &str, name: &str, value: &str) -> String {
    let (before_fragment, fragment) = split_fragment(url);
    let (base, query) = split_query(before_fragment);
    let rebuilt = replace_or_append_pairs(query.unwrap_or(""), name, value);

    let mut out = String::with_capacity(url.len() + value.len() + 3);
    out.push_str(base);
    if !rebuilt.is_empty() {
        out.push('?');
        out.push_str(&rebuilt);
    }
    out.push_str(fragment);
    out
}

/// Clone `base` and set the parameter `(kind, name)` to `value`, rebuilding the
/// URL query or the urlencoded body as appropriate. Any other [`InputKind`] is
/// returned as an unmodified clone (the active checks only pass query/body
/// inputs). Headers — including `Content-Type` — and their order are preserved.
pub(crate) fn with_param(
    base: &HttpRequest,
    kind: InputKind,
    name: &str,
    value: &str,
) -> HttpRequest {
    let mut req = base.clone();
    match kind {
        InputKind::QueryParam => {
            req.url = set_query_param(&base.url, name, value);
        }
        InputKind::BodyParam => {
            let ct = base.headers.get("Content-Type").unwrap_or("");
            if ct
                .split(';')
                .next()
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("multipart/form-data"))
            {
                if let Some(boundary) = camio_automate::multipart_boundary(ct) {
                    if let Some(rebuilt) = camio_automate::set_multipart_param(
                        &base.body.as_text(),
                        &boundary,
                        name,
                        value,
                    ) {
                        req.body = Body::from_text(rebuilt);
                    }
                }
            } else {
                let rebuilt = replace_or_append_pairs(&base.body.as_text(), name, value);
                req.body = Body::from_text(rebuilt);
            }
        }
        InputKind::Cookie => {
            // Replace one cookie's value in the `Cookie` header, preserving the
            // header's other pairs and its order — a probe that drops the rest
            // of the session is testing a different request.
            if let Some(cookie) = base.headers.get("Cookie") {
                let rebuilt = replace_or_append_pairs(cookie, name, value);
                req.headers.set("Cookie", rebuilt);
            }
        }
        InputKind::Header => {
            // Only the safe, input-shaped headers; anything framing or routing
            // related is left alone (see [`INJECTABLE_HEADERS`]).
            if INJECTABLE_HEADERS
                .iter()
                .any(|h| h.eq_ignore_ascii_case(name))
            {
                req.headers.set(name, value.to_string());
            }
        }
        InputKind::JsonField => {
            // Only for a JSON body: rewriting a form body's "field" as JSON
            // would change the request's meaning.
            let ct = base.headers.get("Content-Type").unwrap_or("");
            if ct
                .split(';')
                .next()
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"))
            {
                return with_json_field(base, name, value);
            }
        }
        InputKind::XmlText | InputKind::XmlAttr => {
            let ct = base.headers.get("Content-Type").unwrap_or("");
            if ct.split(';').next().is_some_and(|m| {
                m.trim().eq_ignore_ascii_case("application/xml")
                    || m.trim().eq_ignore_ascii_case("text/xml")
            }) {
                return with_xml_input(base, name, value);
            }
        }
    }
    req
}

/// Clone `base` and set the XML injection point addressed by `name` (an element
/// path for text, `path@attr` for an attribute — the same addressing
/// [`camio_automate::discover_inputs`] produces) to `value`. Returns an
/// unmodified clone if the body is not XML or the node does not resolve.
pub(crate) fn with_xml_input(base: &HttpRequest, name: &str, value: &str) -> HttpRequest {
    let mut req = base.clone();
    if let Some(rewritten) = camio_automate::set_xml_input(&base.body.as_text(), name, value) {
        req.body = Body::from_text(rewritten);
    }
    req
}

/// Clone `base` and set the JSON body field at dotted `path` (the same
/// `user.name` / `items.0.id` addressing [`camio_automate::discover_inputs`]
/// produces) to `value` as a JSON string. Returns an unmodified clone if the
/// body is not JSON or the path does not resolve, so a failed rewrite simply
/// sends no meaningful probe rather than corrupting the request.
pub(crate) fn with_json_field(base: &HttpRequest, path: &str, value: &str) -> HttpRequest {
    let mut req = base.clone();
    // A body that claims JSON but does not parse is unusual; say so rather
    // than silently finding no parameters.
    match serde_json::from_str::<serde_json::Value>(&base.body.as_text()) {
        Ok(mut root) => {
            if set_json_path(&mut root, path, value) {
                req.body = Body::from_text(root.to_string());
            }
        }
        // A body that claims JSON but does not parse is unusual; the rewrite is
        // skipped, and the reason is visible rather than inferred from a
        // request that went out unmodified.
        Err(e) => eprintln!(
            "camio: JSON body of {} could not be parsed ({}); leaving it unmodified",
            base.url, e
        ),
    }
    req
}

/// Set the scalar at `path` (dotted, numeric segments index arrays) to a JSON
/// string `value`. Returns whether the path resolved to a settable location.
fn set_json_path(root: &mut serde_json::Value, path: &str, value: &str) -> bool {
    let segments: Vec<&str> = path.split('.').collect();
    let mut cur = root;
    for (i, seg) in segments.iter().enumerate() {
        let last = i + 1 == segments.len();
        if last {
            return match cur {
                serde_json::Value::Object(map) => {
                    map.insert(
                        seg.to_string(),
                        serde_json::Value::String(value.to_string()),
                    );
                    true
                }
                serde_json::Value::Array(arr) => match seg.parse::<usize>() {
                    Ok(idx) if idx < arr.len() => {
                        arr[idx] = serde_json::Value::String(value.to_string());
                        true
                    }
                    _ => false,
                },
                _ => false,
            };
        }
        cur = match cur {
            serde_json::Value::Object(map) => match map.get_mut(*seg) {
                Some(next) => next,
                None => return false,
            },
            serde_json::Value::Array(arr) => match seg.parse::<usize>() {
                Ok(idx) if idx < arr.len() => &mut arr[idx],
                _ => return false,
            },
            _ => return false,
        };
    }
    false
}

/// De-duplicate `(kind, name)` pairs, preserving first-seen order. Checks use
/// this so a parameter that appears twice (`?q=1&q=2`) is probed only once,
/// keeping the per-input probe budget honest (plan §15).
pub(crate) fn dedup_params(params: Vec<(InputKind, String)>) -> Vec<(InputKind, String)> {
    let mut seen: Vec<(InputKind, String)> = Vec::new();
    for p in params {
        if !seen.contains(&p) {
            seen.push(p);
        }
    }
    seen
}

// ---------------------------------------------------------------------------
// Internal string surgery
// ---------------------------------------------------------------------------

/// Split a URL into `(before_fragment, fragment)` at the first `#`. The returned
/// fragment includes the `#`, or is `""` when there is none.
fn split_fragment(url: &str) -> (&str, &str) {
    // `find` returns a char boundary, so both slices are in bounds; reading them
    // through `get` keeps that fact next to the slice instead of two lines away.
    match url.find('#') {
        Some(i) => (url.get(..i).unwrap_or(""), url.get(i..).unwrap_or("")),
        None => (url, ""),
    }
}

/// Split a fragment-free URL into `(base, query)` at the first `?`. The query (if
/// present) excludes the `?`.
fn split_query(s: &str) -> (&str, Option<&str>) {
    match s.find('?') {
        Some(i) => (s.get(..i).unwrap_or(s), s.get(i + 1..)),
        None => (s, None),
    }
}

/// Rebuild a `k=v&k2=v2` (or `;`-delimited) pair string, replacing the first
/// pair whose decoded key equals `name` (its key text is kept verbatim, its
/// value replaced with the percent-encoded `value`) or appending
/// `encode(name)=encode(value)` if absent. Other pairs and original delimiters
/// (`&` / `;`) are copied verbatim; empty segments are dropped.
fn replace_or_append_pairs(pairs: &str, name: &str, value: &str) -> String {
    let encoded_value = percent_encode(value);
    let mut parts: Vec<(String, Option<char>)> = Vec::new();
    let mut replaced = false;
    let mut start = 0usize;
    for (idx, ch) in pairs.char_indices() {
        if ch == '&' || ch == ';' {
            let seg = &pairs[start..idx];
            if !seg.is_empty() {
                let key = match seg.split_once('=') {
                    Some((k, _)) => k,
                    None => seg,
                };
                if !replaced && decode_component(key) == name {
                    parts.push((format!("{key}={encoded_value}"), Some(ch)));
                    replaced = true;
                } else {
                    parts.push((seg.to_string(), Some(ch)));
                }
            }
            start = idx + 1;
        }
    }
    let tail = &pairs[start..];
    if !tail.is_empty() {
        let key = match tail.split_once('=') {
            Some((k, _)) => k,
            None => tail,
        };
        if !replaced && decode_component(key) == name {
            parts.push((format!("{key}={encoded_value}"), None));
            replaced = true;
        } else {
            parts.push((tail.to_string(), None));
        }
    }
    // The separator for a pair that is *appended* (rather than replacing one that
    // already exists). This used to be `;` whenever the query contained a `;`
    // and no `&` — but a `;` inside a parameter *value* (`?q=a;b`) made an
    // appended pair join with `;`, which most servers treat as part of the
    // preceding value: the probe was sent, stored and counted while testing
    // nothing. `&` is the universal pair separator and is never wrong; `;` is
    // only correct when it was the separator actually observed for the pair being
    // replaced, which `parts[i].1` already records and which is used below.
    let _ = pairs;
    let default_sep = '&';
    let mut out = String::new();
    for (i, (seg, sep)) in parts.iter().enumerate() {
        if i > 0 {
            let prev_sep = parts[i - 1].1.unwrap_or(default_sep);
            out.push(prev_sep);
        }
        out.push_str(seg);
        let _ = sep;
    }
    if !replaced {
        if !out.is_empty() {
            out.push(default_sep);
        }
        out.push_str(&format!("{}={}", percent_encode(name), encoded_value));
    }
    out
}

/// Percent-encode a query/body component: unreserved characters
/// (`A-Za-z0-9-._~`) pass through, every other byte becomes upper-case `%XX`.
/// Spaces become `%20` (not `+`), so the encoding is unambiguous when later
/// decoded by either convention.
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push('%');
                out.push(hex_digit(b >> 4));
                out.push(hex_digit(b & 0x0f));
            }
        }
    }
    out
}

fn hex_digit(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        _ => (b'A' + (n - 10)) as char,
    }
}

/// Decode an `application/x-www-form-urlencoded` component for key comparison:
/// `+` becomes a space and `%XX` becomes its byte; invalid escapes are kept
/// verbatim. This mirrors [`camio_automate::discover_inputs`]' decoding so a
/// discovered parameter name matches the key it was discovered from.
fn decode_component(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => match (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                (Some(hi), Some(lo)) => {
                    out.push((hi << 4) | lo);
                    i += 3;
                }
                _ => {
                    out.push(b'%');
                    i += 1;
                }
            },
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A `;` inside a parameter *value* must not become the separator for an
    /// appended pair: most servers treat `q=a;b&new=1` as two parameters but
    /// `q=a;new=1` as one, so the appended probe would be swallowed whole —
    /// sent, stored, and counted while testing nothing.
    #[test]
    fn a_semicolon_in_a_value_does_not_become_the_appended_separator() {
        assert_eq!(
            set_query_param("https://x.test/s?q=a;b", "p", "PROBE"),
            "https://x.test/s?q=a;b&p=PROBE"
        );
        // A query that genuinely uses `;` as its pair separator still keeps it
        // for the pair it replaces — that one is observed, not guessed.
        assert_eq!(
            set_query_param("https://x.test/s?a=1;q=hello", "q", "NEW"),
            "https://x.test/s?a=1;q=NEW"
        );
        // And an ordinary query is untouched by the change.
        assert_eq!(
            set_query_param("https://x.test/s?q=hello", "r", "v"),
            "https://x.test/s?q=hello&r=v"
        );
    }

    #[test]
    fn replaces_existing_query_param() {
        assert_eq!(
            set_query_param("https://x.test/s?q=hello&p=2", "q", "NEW"),
            "https://x.test/s?q=NEW&p=2"
        );
        // Replacing a later-positioned param keeps the earlier ones verbatim.
        assert_eq!(
            set_query_param("https://x.test/s?a=1&q=hello", "q", "NEW"),
            "https://x.test/s?a=1&q=NEW"
        );
    }

    #[test]
    fn appends_absent_query_param() {
        assert_eq!(
            set_query_param("https://x.test/s?q=hello", "r", "v"),
            "https://x.test/s?q=hello&r=v"
        );
        // No query string at all -> introduce one.
        assert_eq!(
            set_query_param("https://x.test/s", "r", "v"),
            "https://x.test/s?r=v"
        );
    }

    #[test]
    fn percent_encodes_the_value() {
        assert_eq!(
            set_query_param("https://x.test/s", "x", "a b<>\""),
            "https://x.test/s?x=a%20b%3C%3E%22"
        );
        // The full XSS probe round-trips to a valid, fully-encoded value.
        assert_eq!(
            set_query_param(
                "https://x.test/s?q=1",
                "q",
                "camioX55\"'><svg/onload=camio>"
            ),
            "https://x.test/s?q=camioX55%22%27%3E%3Csvg%2Fonload%3Dcamio%3E"
        );
    }

    #[test]
    fn preserves_fragment_and_other_param_encoding() {
        // Fragment is kept, and the untouched `a=%20` keeps its original encoding.
        assert_eq!(
            set_query_param("https://x.test/s?a=%20&q=1#frag", "q", "2"),
            "https://x.test/s?a=%20&q=2#frag"
        );
    }

    #[test]
    fn matches_encoded_key() {
        // `na%6de` decodes to `name`, so it is the pair that gets replaced.
        assert_eq!(
            set_query_param("https://x.test/s?na%6de=old", "name", "new"),
            "https://x.test/s?na%6de=new"
        );
    }

    #[test]
    fn replaces_only_the_first_duplicate() {
        assert_eq!(
            set_query_param("https://x.test/s?q=1&q=2", "q", "X"),
            "https://x.test/s?q=X&q=2"
        );
    }

    #[test]
    fn discovered_params_covers_the_whole_input_surface() {
        let mut req = HttpRequest::get("https://x.test/search?q=1&page=2");
        req.method = "POST".into();
        req.headers
            .push("Content-Type", "application/x-www-form-urlencoded");
        req.headers.push("Cookie", "sid=abc");
        req.headers.push("User-Agent", "Mozilla/5.0");
        req.body = Body::from_text("a=1&b=2");
        let params = discovered_params(&req);
        // Query and body params.
        assert!(params.contains(&(InputKind::QueryParam, "q".to_string())));
        assert!(params.contains(&(InputKind::QueryParam, "page".to_string())));
        assert!(params.contains(&(InputKind::BodyParam, "a".to_string())));
        assert!(params.contains(&(InputKind::BodyParam, "b".to_string())));
        // Cookies are a real input surface now: an app that reads `sid` into
        // its query logic is injectable there.
        assert!(params.contains(&(InputKind::Cookie, "sid".to_string())));
    }

    #[test]
    fn with_param_rewrites_one_cookie_and_keeps_the_rest() {
        let mut base = HttpRequest::get("https://x.test/");
        base.headers.push("Cookie", "sid=abc; theme=dark");
        let req = with_param(&base, InputKind::Cookie, "sid", "PROBE");
        assert_eq!(req.headers.get("Cookie"), Some("sid=PROBE; theme=dark"));
    }

    #[test]
    fn with_param_rewrites_json_fields_only_for_a_json_body() {
        let mut base = HttpRequest::get("https://x.test/api");
        base.method = "POST".into();
        base.headers.push("Content-Type", "application/json");
        base.body = Body::from_text(r#"{"user":{"name":"ann"}}"#);
        let req = with_param(&base, InputKind::JsonField, "user.name", "PROBE");
        assert_eq!(
            req.body.as_text(),
            r#"{"user":{"name":"PROBE"}}"#,
            "a JSON field probe must rewrite the JSON body"
        );

        // A form body's "field" must not be rewritten as JSON.
        let mut form = HttpRequest::get("https://x.test/api");
        form.method = "POST".into();
        form.headers
            .push("Content-Type", "application/x-www-form-urlencoded");
        form.body = Body::from_text("user=ann");
        let untouched = with_param(&form, InputKind::JsonField, "user", "PROBE");
        assert_eq!(untouched.body.as_text(), "user=ann");
    }

    #[test]
    fn with_param_rewrites_xml_text_for_an_xml_body() {
        let mut base = HttpRequest::get("https://x.test/api");
        base.method = "POST".into();
        base.headers.push("Content-Type", "application/xml");
        base.body = Body::from_text("<root><item>a</item></root>");
        let req = with_param(&base, InputKind::XmlText, "root.item", "PROBE");
        assert!(
            req.body.as_text().contains("PROBE"),
            "got {}",
            req.body.as_text()
        );
    }

    #[test]
    fn with_param_refuses_framing_headers_but_allows_input_headers() {
        let mut base = HttpRequest::get("https://x.test/");
        base.headers.push("User-Agent", "Mozilla/5.0");
        base.headers.push("Host", "x.test");
        base.headers.push("Connection", "keep-alive");
        let req = with_param(&base, InputKind::Header, "User-Agent", "PROBE");
        assert_eq!(req.headers.get("User-Agent"), Some("PROBE"));
        // Framing / routing headers are not an input surface.
        let req = with_param(&base, InputKind::Header, "Host", "evil.test");
        assert_eq!(req.headers.get("Host"), Some("x.test"));
        let req = with_param(&base, InputKind::Header, "Connection", "close-now");
        assert_eq!(req.headers.get("Connection"), Some("keep-alive"));
    }

    #[test]
    fn with_param_rewrites_query_without_touching_headers() {
        let mut base = HttpRequest::get("https://x.test/s?q=hello");
        base.headers.push("User-Agent", "UA");
        base.headers.push("Accept", "*/*");
        let req = with_param(&base, InputKind::QueryParam, "q", "PROBE");
        assert_eq!(req.url, "https://x.test/s?q=PROBE");
        // Headers preserved, in order.
        assert_eq!(req.headers.0[0].name, "User-Agent");
        assert_eq!(req.headers.0[1].name, "Accept");
    }

    #[test]
    fn with_param_rewrites_urlencoded_body() {
        let mut base = HttpRequest::get("https://x.test/login");
        base.method = "POST".into();
        base.headers
            .push("Content-Type", "application/x-www-form-urlencoded");
        base.body = Body::from_text("user=admin&pass=secret");
        let req = with_param(&base, InputKind::BodyParam, "pass", "PROBE");
        assert_eq!(req.body.as_text(), "user=admin&pass=PROBE");
        // URL untouched.
        assert_eq!(req.url, "https://x.test/login");
    }

    #[test]
    fn dedup_params_collapses_repeats_in_order() {
        let input = vec![
            (InputKind::QueryParam, "q".to_string()),
            (InputKind::QueryParam, "q".to_string()),
            (InputKind::BodyParam, "q".to_string()),
            (InputKind::QueryParam, "p".to_string()),
        ];
        let out = dedup_params(input);
        assert_eq!(
            out,
            vec![
                (InputKind::QueryParam, "q".to_string()),
                (InputKind::BodyParam, "q".to_string()),
                (InputKind::QueryParam, "p".to_string()),
            ]
        );
    }

    #[test]
    fn percent_encode_leaves_unreserved_untouched() {
        assert_eq!(percent_encode("aZ09-._~"), "aZ09-._~");
        assert_eq!(percent_encode("a/b?c=d&e"), "a%2Fb%3Fc%3Dd%26e");
    }

    #[test]
    fn decode_component_matches_discovery_semantics() {
        assert_eq!(decode_component("a+b"), "a b");
        assert_eq!(decode_component("%41%42"), "AB");
        assert_eq!(decode_component("a%2z"), "a%2z"); // invalid escape kept
    }

    #[test]
    fn with_param_preserves_semicolon_delimiters_and_rewrites_multipart() {
        assert_eq!(
            set_query_param("https://x.test/s?a=1;b=2", "a", "9"),
            "https://x.test/s?a=9;b=2"
        );
        assert_eq!(
            set_query_param("https://x.test/s?a=1;b=2", "b", "8"),
            "https://x.test/s?a=1;b=8"
        );

        let mut mp = HttpRequest::get("https://x.test/upload");
        mp.method = "POST".into();
        mp.headers
            .push("Content-Type", "multipart/form-data; boundary=B1");
        mp.body = Body::from_text(
            "--B1\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\norig\r\n--B1--\r\n",
        );
        let rewritten = with_param(&mp, InputKind::BodyParam, "field", "PROBE");
        assert!(rewritten.body.as_text().contains("\r\n\r\nPROBE\r\n--B1--"));
        assert!(!rewritten.body.as_text().contains("&field="));
    }
}
