//! Multi-step Authentication & Session Macro Engine.
//!
//! Executes an ordered login / CSRF-token / session-refresh sequence, extracts
//! dynamic tokens from JSON bodies, response headers, `Set-Cookie` headers, or
//! regex captures, and injects them into subsequent scanner/fuzzer/repeater
//! requests. Pure over an injected sender closure so every outbound request
//! still passes through Camio's shared scope, policy, and matched engine.

use camio_core::{HttpExchange, HttpRequest};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TokenExtractor {
    /// Extract a scalar string/number from a JSON response body using dotted path
    /// (e.g. `data.access_token`).
    JsonPath { var: String, path: String },
    /// Extract a response header value (case-insensitive header name).
    Header { var: String, name: String },
    /// Extract a cookie value from `Set-Cookie` headers by cookie name.
    SetCookie { var: String, cookie: String },
    /// Extract capture group 1 (or group 0 if no group 1) from the response body.
    Regex { var: String, pattern: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TokenInjection {
    /// Set `Authorization: Bearer <value>`.
    Bearer { var: String },
    /// Set header `<name>: <value>` (replaces existing header if present).
    Header { var: String, name: String },
    /// Set or replace cookie `<cookie>=<value>` in the `Cookie` header.
    Cookie { var: String, cookie: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MacroStep {
    pub name: String,
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub extract: Vec<TokenExtractor>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthMacro {
    pub name: String,
    pub steps: Vec<MacroStep>,
    #[serde(default)]
    pub inject: Vec<TokenInjection>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MacroSession {
    pub vars: BTreeMap<String, String>,
    pub inject: Vec<TokenInjection>,
    pub steps_run: usize,
}

/// Extract variables defined by `extractors` from `exchange`.
pub fn extract_from_exchange(
    exchange: &HttpExchange,
    extractors: &[TokenExtractor],
    vars: &mut BTreeMap<String, String>,
) {
    let Some(resp) = &exchange.response else {
        return;
    };
    let body_text = resp.body.as_text();
    let parsed_json: Option<serde_json::Value> = serde_json::from_str(&body_text).ok();

    for ex in extractors {
        match ex {
            TokenExtractor::JsonPath { var, path } => {
                if let Some(root) = &parsed_json {
                    if let Some(val) = lookup_json_path(root, path) {
                        vars.insert(var.clone(), val);
                    }
                }
            }
            TokenExtractor::Header { var, name } => {
                if let Some(val) = resp.headers.get(name) {
                    vars.insert(var.clone(), val.to_string());
                }
            }
            TokenExtractor::SetCookie { var, cookie } => {
                for sc in resp.headers.get_all("Set-Cookie") {
                    if let Some((nv, _)) = sc.split_once(';').or(Some((sc, ""))) {
                        if let Some((k, v)) = nv.split_once('=') {
                            if k.trim() == cookie {
                                vars.insert(var.clone(), v.trim().to_string());
                            }
                        }
                    }
                }
            }
            TokenExtractor::Regex { var, pattern } => {
                match Regex::new(pattern) {
                    Ok(re) => {
                        if let Some(caps) = re.captures(&body_text) {
                            if let Some(m) = caps.get(1).or_else(|| caps.get(0)) {
                                vars.insert(var.clone(), m.as_str().to_string());
                            }
                        }
                    }
                    // A rule whose pattern will not compile leaves its variable
                    // unresolved, and the flow then fails downstream with a
                    // message that does not mention the regex — name it.
                    Err(e) => eprintln!("camio: extractor for `{var}` has an invalid regex: {e}"),
                }
            }
        }
    }
}

fn lookup_json_path(root: &serde_json::Value, path: &str) -> Option<String> {
    let mut cur = root;
    for seg in path.split('.') {
        cur = match cur {
            serde_json::Value::Object(map) => map.get(seg)?,
            serde_json::Value::Array(arr) => arr.get(seg.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    match cur {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Replace `{{var}}` placeholders in `input` using `vars`.
pub fn interpolate_vars(input: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = input.to_string();
    for (k, v) in vars {
        let placeholder = format!("{{{{{k}}}}}");
        if out.contains(&placeholder) {
            out = out.replace(&placeholder, v);
        }
    }
    out
}

/// Apply extracted session tokens/cookies onto an outbound [`HttpRequest`].
pub fn apply_macro_session(req: &mut HttpRequest, session: &MacroSession) {
    for inj in &session.inject {
        match inj {
            TokenInjection::Bearer { var } => {
                if let Some(tok) = session.vars.get(var) {
                    req.headers.set("Authorization", format!("Bearer {tok}"));
                }
            }
            TokenInjection::Header { var, name } => {
                if let Some(val) = session.vars.get(var) {
                    req.headers.set(name.clone(), val.clone());
                }
            }
            TokenInjection::Cookie { var, cookie } => {
                if let Some(val) = session.vars.get(var) {
                    let existing = req.headers.get("Cookie").unwrap_or("");
                    let mut pairs: Vec<String> = existing
                        .split(';')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .filter(|s| {
                            s.split_once('=')
                                .map(|(k, _)| k.trim() != cookie)
                                .unwrap_or(true)
                        })
                        .map(ToString::to_string)
                        .collect();
                    pairs.push(format!("{cookie}={val}"));
                    req.headers.set("Cookie", pairs.join("; "));
                }
            }
        }
    }
}

/// Execute an [`AuthMacro`] step-by-step using `send`, returning the populated
/// [`MacroSession`] ready to attach to active scans, fuzzing, or repeater calls.
pub fn run_auth_macro(
    mac: &AuthMacro,
    send: &dyn Fn(HttpRequest) -> Option<HttpExchange>,
) -> Result<MacroSession, String> {
    if mac.steps.is_empty() {
        return Err("auth macro has no steps".to_string());
    }
    let mut vars = BTreeMap::new();
    let mut steps_run = 0usize;
    for step in &mac.steps {
        let url = interpolate_vars(&step.url, &vars);
        let mut req = HttpRequest::get(&url);
        req.method = if step.method.trim().is_empty() {
            "GET".to_string()
        } else {
            step.method.trim().to_ascii_uppercase()
        };
        for (k, v) in &step.headers {
            req.headers.push(k.clone(), interpolate_vars(v, &vars));
        }
        if !step.body.is_empty() {
            req.body = camio_core::Body::from_text(interpolate_vars(&step.body, &vars));
        }
        let ex = send(req).ok_or_else(|| format!("macro step `{}` failed to send", step.name))?;
        extract_from_exchange(&ex, &step.extract, &mut vars);
        steps_run += 1;
    }
    Ok(MacroSession {
        vars,
        inject: mac.inject.clone(),
        steps_run,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use camio_core::{Body, HeaderList, HttpResponse, HttpVersion, Source};

    #[test]
    fn auth_macro_extracts_csrf_and_bearer_and_injects_requests() {
        let mac = AuthMacro {
            name: "login".into(),
            steps: vec![
                MacroStep {
                    name: "csrf".into(),
                    method: "GET".into(),
                    url: "https://app.test/login".into(),
                    headers: vec![],
                    body: String::new(),
                    extract: vec![
                        TokenExtractor::Regex {
                            var: "csrf".into(),
                            pattern: r#"name="csrf" value="([^"]+)""#.into(),
                        },
                        TokenExtractor::SetCookie {
                            var: "sid".into(),
                            cookie: "session".into(),
                        },
                    ],
                },
                MacroStep {
                    name: "token".into(),
                    method: "POST".into(),
                    url: "https://app.test/api/login".into(),
                    headers: vec![("X-CSRF".into(), "{{csrf}}".into())],
                    body: r#"{"csrf":"{{csrf}}"}"#.into(),
                    extract: vec![TokenExtractor::JsonPath {
                        var: "jwt".into(),
                        path: "auth.token".into(),
                    }],
                },
            ],
            inject: vec![
                TokenInjection::Bearer { var: "jwt".into() },
                TokenInjection::Cookie {
                    var: "sid".into(),
                    cookie: "session".into(),
                },
            ],
        };

        let session = run_auth_macro(&mac, &|req| {
            let mut resp_headers = HeaderList::new();
            let body = if req.url.ends_with("/api/login") {
                assert_eq!(req.headers.get("X-CSRF"), Some("c999"));
                r#"{"auth":{"token":"jwt-abc"}}"#
            } else {
                resp_headers.push("Set-Cookie", "session=s123; HttpOnly; Path=/");
                r#"<input name="csrf" value="c999">"#
            };
            Some(
                HttpExchange::new(req, Source::Automate).with_response(HttpResponse {
                    status: 200,
                    version: HttpVersion::Http11,
                    reason: None,
                    headers: resp_headers,
                    body: Body::from_text(body),
                }),
            )
        })
        .unwrap();

        assert_eq!(session.steps_run, 2);
        let mut target = HttpRequest::get("https://app.test/api/me");
        apply_macro_session(&mut target, &session);
        assert_eq!(target.headers.get("Authorization"), Some("Bearer jwt-abc"));
        assert_eq!(target.headers.get("Cookie"), Some("session=s123"));
    }
}
