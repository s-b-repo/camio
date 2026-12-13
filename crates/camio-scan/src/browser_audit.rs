//! Browser-assisted DOM inspection and clickjacking framing analysis (plan §F23).
//!
//! - [`DOM_INSPECT_JS`]: read-only script for WebDriver BiDi `script.evaluate`
//!   extracting forms, hidden inputs, external scripts, inline DOM-XSS sink hints,
//!   iframes, storage key names (never secret values), and cookie count.
//! - [`analyze_framing`]: evaluates `X-Frame-Options` and CSP `frame-ancestors`
//!   headers honestly into [`FramingVerdict`].
//! - [`build_clickjacking_poc`]: emits a self-contained local-only HTML proof
//!   artifact styled with Camio's Sentinel Blue palette.

use camio_core::{HeaderList, HttpExchange};
use serde::{Deserialize, Serialize};

/// Bounded, read-only DOM audit script evaluated inside a target browsing context.
pub const DOM_INSPECT_JS: &str = r#"(() => {
  const lim = (arr, n) => Array.from(arr).slice(0, n);
  const forms = lim(document.forms || [], 40).map(f => ({
    action: String(f.getAttribute('action') || location.href),
    method: String((f.getAttribute('method') || 'GET')).toUpperCase(),
    inputs: lim(f.elements || [], 40).map(el => ({
      name: String(el.name || el.id || ''),
      kind: String(el.type || el.tagName || '').toLowerCase(),
      hidden: (el.type || '').toLowerCase() === 'hidden'
    }))
  }));
  const scripts = [];
  const inline_sink_hits = [];
  const sinkRe = /\b(innerHTML|outerHTML|document\.write|insertAdjacentHTML|eval\s*\(|Function\s*\(|postMessage\s*\(|location\.(href|assign|replace)|setTimeout\s*\(\s*['"])/g;
  for (const s of lim(document.scripts || [], 80)) {
    if (s.src) scripts.push(String(s.src));
    else if (s.textContent) {
      const m = s.textContent.match(sinkRe);
      if (m && m.length) {
        inline_sink_hits.push(Array.from(new Set(m)).slice(0, 6).join(', ') + ': ' + s.textContent.trim().slice(0, 140));
      }
    }
  }
  const iframes = lim(document.querySelectorAll('iframe,frame'), 30).map(f => String(f.getAttribute('src') || 'about:blank'));
  let local_storage_keys = [];
  let session_storage_keys = [];
  try { local_storage_keys = Object.keys(localStorage).slice(0, 50); } catch (_) {}
  try { session_storage_keys = Object.keys(sessionStorage).slice(0, 50); } catch (_) {}
  const cookies_count = document.cookie ? document.cookie.split(';').filter(x => x.trim()).length : 0;
  return JSON.stringify({
    url: String(location.href),
    title: String(document.title || ''),
    forms,
    scripts: scripts.slice(0, 60),
    inline_sink_hits: inline_sink_hits.slice(0, 25),
    iframes,
    local_storage_keys,
    session_storage_keys,
    cookies_count
  });
})()"#;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomInput {
    pub name: String,
    pub kind: String,
    pub hidden: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomForm {
    pub action: String,
    pub method: String,
    pub inputs: Vec<DomInput>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomInspection {
    pub url: String,
    pub title: String,
    #[serde(default)]
    pub forms: Vec<DomForm>,
    #[serde(default)]
    pub scripts: Vec<String>,
    #[serde(default)]
    pub inline_sink_hits: Vec<String>,
    #[serde(default)]
    pub iframes: Vec<String>,
    #[serde(default)]
    pub local_storage_keys: Vec<String>,
    #[serde(default)]
    pub session_storage_keys: Vec<String>,
    #[serde(default)]
    pub cookies_count: usize,
}

/// Parse the serialized JSON returned by [`DOM_INSPECT_JS`].
pub fn parse_dom_inspection(raw: &str) -> Result<DomInspection, String> {
    serde_json::from_str::<DomInspection>(raw.trim())
        .map_err(|e| format!("parsing DOM inspection payload: {e}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FramingVerdict {
    Framable,
    Restricted,
    Protected,
}

impl FramingVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Framable => "framable",
            Self::Restricted => "restricted",
            Self::Protected => "protected",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FramingPosture {
    pub target_url: String,
    pub x_frame_options: Option<String>,
    pub frame_ancestors: Option<String>,
    pub verdict: FramingVerdict,
    pub reason: String,
}

/// Extract the `frame-ancestors` directive value from a CSP header string, if any.
fn extract_frame_ancestors(csp: &str) -> Option<String> {
    for directive in csp.split(';') {
        let trimmed = directive.trim();
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        if let Some(name) = parts.next() {
            if name.eq_ignore_ascii_case("frame-ancestors") {
                return Some(parts.next().unwrap_or("").trim().to_string());
            }
        }
    }
    None
}

/// Evaluate response framing defenses (`X-Frame-Options` + CSP `frame-ancestors`).
pub fn analyze_framing(target_url: &str, headers: &HeaderList) -> FramingPosture {
    let xfo: Vec<String> = headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("x-frame-options"))
        .map(|h| h.value.trim().to_string())
        .filter(|v| !v.is_empty())
        .collect();
    let x_frame_options = (!xfo.is_empty()).then(|| xfo.join(", "));

    let mut ancestors: Option<String> = None;
    for h in headers.iter() {
        if h.name.eq_ignore_ascii_case("content-security-policy") {
            if let Some(fa) = extract_frame_ancestors(&h.value) {
                ancestors = Some(fa);
                break;
            }
        }
    }

    // CSP frame-ancestors takes precedence over XFO in modern browsers.
    if let Some(fa) = &ancestors {
        let low = fa.to_ascii_lowercase();
        let tokens: Vec<&str> = low.split_whitespace().collect();
        if tokens.is_empty() || tokens.contains(&"'none'") || tokens.contains(&"'self'") {
            return FramingPosture {
                target_url: target_url.to_string(),
                x_frame_options,
                frame_ancestors: ancestors,
                verdict: FramingVerdict::Protected,
                reason: "CSP `frame-ancestors` blocks third-party embedding.".to_string(),
            };
        }
        if tokens.contains(&"*") {
            return FramingPosture {
                target_url: target_url.to_string(),
                x_frame_options,
                frame_ancestors: ancestors,
                verdict: FramingVerdict::Framable,
                reason: "CSP `frame-ancestors *` permits any origin to frame the page.".to_string(),
            };
        }
        let reason = format!("CSP `frame-ancestors` limits framing to: {fa}");
        return FramingPosture {
            target_url: target_url.to_string(),
            x_frame_options,
            frame_ancestors: ancestors,
            verdict: FramingVerdict::Restricted,
            reason,
        };
    }

    if let Some(xfo_val) = x_frame_options.as_deref() {
        let upper = xfo_val.to_ascii_uppercase();
        let reason = if upper.contains("DENY") || upper.contains("SAMEORIGIN") {
            Some((
                FramingVerdict::Protected,
                format!("`X-Frame-Options: {xfo_val}` blocks cross-origin framing."),
            ))
        } else if upper.contains("ALLOW-FROM") || upper.contains("ALLOWALL") {
            Some((
                FramingVerdict::Framable,
                format!(
                    "`X-Frame-Options: {xfo_val}` is deprecated or permissive in modern browsers."
                ),
            ))
        } else {
            Some((
                FramingVerdict::Restricted,
                format!(
                    "Unrecognized `X-Frame-Options` token `{xfo_val}` — verify browser handling."
                ),
            ))
        };
        if let Some((verdict, reason)) = reason {
            return FramingPosture {
                target_url: target_url.to_string(),
                x_frame_options,
                frame_ancestors: None,
                verdict,
                reason,
            };
        }
    }

    FramingPosture {
        target_url: target_url.to_string(),
        x_frame_options: None,
        frame_ancestors: None,
        verdict: FramingVerdict::Framable,
        reason: "Neither `Content-Security-Policy: frame-ancestors` nor `X-Frame-Options` is set."
            .to_string(),
    }
}

/// Evaluate framing posture of an already captured exchange.
pub fn analyze_exchange_framing(ex: &HttpExchange) -> FramingPosture {
    let empty = HeaderList::new();
    let headers = ex.response.as_ref().map(|r| &r.headers).unwrap_or(&empty);
    analyze_framing(&ex.request.url, headers)
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Generate a self-contained local HTML clickjacking proof-of-concept artifact
/// with framing header diagnostics, opacity toggle, and benign decoy overlay.
pub fn build_clickjacking_poc(posture: &FramingPosture, decoy_label: &str) -> String {
    let url = escape_html(&posture.target_url);
    let verdict = posture.verdict.as_str();
    let reason = escape_html(&posture.reason);
    let xfo = escape_html(posture.x_frame_options.as_deref().unwrap_or("(absent)"));
    let fa = escape_html(posture.frame_ancestors.as_deref().unwrap_or("(absent)"));
    let label = escape_html(if decoy_label.trim().is_empty() {
        "Continue (Benign PoC Decoy)"
    } else {
        decoy_label.trim()
    });

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Camio Clickjacking PoC — {url}</title>
<style>
  :root {{ --ink:#08111f; --surface:#101c2f; --line:#3b5877; --text:#e7eefb; --acc:#83bcff; --warn:#ff8297; }}
  body {{ margin:0; padding:24px; background:var(--ink); color:var(--text); font:14px/1.5 system-ui,sans-serif; }}
  .panel {{ max-width:980px; margin:0 auto 18px; padding:16px 20px; background:var(--surface); border:1px solid var(--line); border-radius:12px; }}
  h1 {{ margin:0 0 8px; font-size:1.15rem; color:var(--acc); }}
  code {{ background:#0b1423; padding:2px 6px; border-radius:4px; }}
  .controls {{ display:flex; align-items:center; gap:14px; flex-wrap:wrap; margin-top:10px; }}
  .stage {{ position:relative; max-width:980px; height:640px; margin:0 auto; border:1px solid var(--line); border-radius:12px; overflow:hidden; background:#fff; }}
  .decoy {{ position:absolute; inset:0; display:grid; place-items:center; pointer-events:none; background:radial-gradient(circle,#101c2f,#08111f); }}
  .decoy button {{ padding:14px 28px; font-size:1rem; font-weight:600; background:#215bab; color:#fff; border:1px solid var(--acc); border-radius:10px; }}
  iframe {{ position:relative; width:100%; height:100%; border:0; opacity:0.55; transition:opacity .15s; }}
</style>
</head>
<body>
<div class="panel">
  <h1>Camio Clickjacking Proof-of-Concept (Local Authorization Artifact)</h1>
  <div>Target: <code>{url}</code> · Verdict: <code>{verdict}</code></div>
  <div><code>X-Frame-Options</code>: <code>{xfo}</code> · CSP <code>frame-ancestors</code>: <code>{fa}</code></div>
  <p>{reason}</p>
  <div class="controls">
    <label for="op">Target frame opacity:</label>
    <input id="op" type="range" min="0.05" max="1" step="0.05" value="0.55"
           oninput="document.getElementById('tgt').style.opacity=this.value">
    <span>Recommended fix: send <code>Content-Security-Policy: frame-ancestors 'none'</code> (or <code>'self'</code>).</span>
  </div>
</div>
<div class="stage">
  <div class="decoy"><button type="button">{label}</button></div>
  <iframe id="tgt" src="{url}" sandbox="allow-scripts allow-same-origin allow-forms"></iframe>
</div>
</body>
</html>
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_prefers_csp_frame_ancestors_over_missing_xfo() {
        let mut h = HeaderList::new();
        h.push(
            "Content-Security-Policy",
            "default-src 'self'; frame-ancestors 'none'",
        );
        let p = analyze_framing("https://bank.test/transfer", &h);
        assert_eq!(p.verdict, FramingVerdict::Protected);

        let mut missing = HeaderList::new();
        missing.push("Content-Type", "text/html");
        let p2 = analyze_framing("https://legacy.test/profile", &missing);
        assert_eq!(p2.verdict, FramingVerdict::Framable);
        let html = build_clickjacking_poc(&p2, "Confirm Reward");
        assert!(html.contains("https://legacy.test/profile"));
        assert!(html.contains("Confirm Reward"));
        assert!(html.contains("frame-ancestors"));
    }

    #[test]
    fn parse_dom_inspection_decodes_valid_json() {
        let sample = r#"{
            "url": "https://app.test/",
            "title": "Login",
            "forms": [{"action": "/login", "method": "POST", "inputs": [{"name": "csrf", "kind": "hidden", "hidden": true}]}],
            "scripts": ["https://app.test/app.js"],
            "inline_sink_hits": ["innerHTML: el.innerHTML = loc"],
            "iframes": [],
            "local_storage_keys": ["theme"],
            "session_storage_keys": [],
            "cookies_count": 1
        }"#;
        let parsed = parse_dom_inspection(sample).unwrap();
        assert_eq!(parsed.title, "Login");
        assert_eq!(parsed.forms.len(), 1);
        assert_eq!(parsed.forms[0].inputs[0].name, "csrf");
        assert!(parsed.forms[0].inputs[0].hidden);
    }
}
