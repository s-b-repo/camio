//! Shared measured fingerprint parity helpers (plan §6.3, F06).
//!
//! Used by the CLI (`camio fingerprint measure`), the web workbench
//! (`/api/fingerprint`), and the native desktop app (`Fingerprint` surface) so
//! every frontend parses echo reports and evaluates field-by-field parity using
//! one implementation.

use crate::RequestEngine;
use serde::Serialize;
use serde_json::{json, Value};

/// The public endpoint Camio measures against by default.
pub const DEFAULT_ECHO_URL: &str = "https://tls.peet.ws/api/all";

/// One measured reading of a connection's fingerprint.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct FingerprintReading {
    pub ja3: String,
    pub ja3n: String,
    pub ja4: String,
    pub akamai_fp: String,
    pub http_version: String,
    pub alpn: String,
    pub cipher: String,
    pub user_agent: String,
    pub source: String,
}

impl FingerprintReading {
    /// Parse an echo endpoint's JSON reply into a [`FingerprintReading`].
    pub fn from_echo(text: &str, source: &str) -> Option<Self> {
        let v: Value = serde_json::from_str(text).ok()?;
        if !v.is_object() {
            return None;
        }
        let tls = v.get("tls").filter(|t| t.is_object()).cloned();
        let http2 = v.get("http2").filter(|h| h.is_object()).cloned();
        let nested = |key: &str| -> Option<&Value> {
            tls.as_ref()
                .and_then(|t| t.get(key))
                .or_else(|| http2.as_ref().and_then(|h| h.get(key)))
        };
        let flat = |key: &str| v.get(key);
        let pick = |keys: &[&str]| -> String {
            for k in keys {
                if let Some(val) = nested(k).or_else(|| flat(k)) {
                    if let Some(s) = val.as_str() {
                        return s.to_string();
                    }
                }
            }
            String::new()
        };
        Some(FingerprintReading {
            ja3: pick(&["ja3", "JA3"]),
            ja3n: pick(&["ja3n", "ja3_hash", "JA3N"]),
            ja4: pick(&["ja4", "JA4", "ja4_r"]),
            akamai_fp: pick(&["akamai_fingerprint", "akamaiFingerprint", "ja3_http2"]),
            http_version: pick(&["http_version", "httpVersion"]),
            alpn: pick(&["alpn", "ALPN"]),
            cipher: pick(&["cipher", "cipher_suite", "tls_cipher"]),
            user_agent: pick(&["User-Agent", "user_agent", "userAgent"]),
            source: source.to_string(),
        })
    }

    /// Parse a browser-rendered JSON viewer text (`key<TAB>"value"` lines).
    pub fn from_browser_text(text: &str, source: &str) -> Option<Self> {
        let mut reading = FingerprintReading {
            source: source.to_string(),
            ..Default::default()
        };
        let mut seen = 0usize;
        for line in text.lines() {
            let Some((key, value)) = line.split_once('\t') else {
                continue;
            };
            let value = value.trim().trim_matches('"');
            let field = match key.trim() {
                "ja3" => Some(&mut reading.ja3),
                "ja3n" | "ja3_hash" => Some(&mut reading.ja3n),
                "ja4" | "ja4_r" => Some(&mut reading.ja4),
                "akamai_fingerprint" => Some(&mut reading.akamai_fp),
                "http_version" => Some(&mut reading.http_version),
                "alpn" => Some(&mut reading.alpn),
                "cipher" => Some(&mut reading.cipher),
                "User-Agent" | "user_agent" => Some(&mut reading.user_agent),
                _ => None,
            };
            if let Some(slot) = field {
                if !value.is_empty() {
                    *slot = value.to_string();
                    seen += 1;
                }
            }
        }
        (seen > 0).then_some(reading)
    }

    pub const PARITY_FIELDS: &'static [&'static str] = &[
        "ja3",
        "ja3n",
        "ja4",
        "akamai_fp",
        "http_version",
        "alpn",
        "cipher",
    ];

    pub fn field(&self, name: &str) -> &str {
        match name {
            "ja3" => &self.ja3,
            "ja3n" => &self.ja3n,
            "ja4" => &self.ja4,
            "akamai_fp" => &self.akamai_fp,
            "http_version" => &self.http_version,
            "alpn" => &self.alpn,
            "cipher" => &self.cipher,
            "user_agent" => &self.user_agent,
            _ => "",
        }
    }

    pub fn measured_fields(&self) -> usize {
        Self::PARITY_FIELDS
            .iter()
            .filter(|f| !self.field(f).is_empty())
            .count()
    }

    pub fn against_profile(
        &self,
        _profile: &camio_core::FingerprintProfile,
    ) -> Vec<(String, String, String)> {
        let pinned = camio_core::PINNED_CAMOUFOX_VERSION.to_string();
        vec![(
            "engine version".to_string(),
            pinned,
            self.http_version.clone(),
        )]
    }
}

/// A field-by-field comparison of two readings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ParityComparison {
    pub mismatches: Vec<(String, String, String)>,
    pub matched: Vec<String>,
    pub unknown: Vec<String>,
}

impl ParityComparison {
    pub fn compare(engine: &FingerprintReading, browser: &FingerprintReading) -> Self {
        let mut out = ParityComparison {
            mismatches: Vec::new(),
            matched: Vec::new(),
            unknown: Vec::new(),
        };
        for f in FingerprintReading::PARITY_FIELDS {
            let a = engine.field(f);
            let b = browser.field(f);
            match (a.is_empty(), b.is_empty()) {
                (true, true) => out.unknown.push((*f).to_string()),
                (false, false) if a == b => out.matched.push((*f).to_string()),
                (false, false) => {
                    out.mismatches
                        .push(((*f).to_string(), a.to_string(), b.to_string()))
                }
                _ => out.unknown.push((*f).to_string()),
            }
        }
        out
    }

    pub fn is_full_parity(&self) -> bool {
        self.mismatches.is_empty() && self.unknown.is_empty() && !self.matched.is_empty()
    }

    pub fn verdict(&self) -> String {
        if self.is_full_parity() {
            format!(
                "parity: {}/{} fields match",
                self.matched.len(),
                FingerprintReading::PARITY_FIELDS.len()
            )
        } else if self.mismatches.is_empty() {
            "parity: not measurable (the endpoint reported no shared fingerprint fields)"
                .to_string()
        } else {
            format!(
                "parity: {} field(s) differ — {}",
                self.mismatches.len(),
                self.mismatches
                    .iter()
                    .map(|(f, a, b)| format!("{f}: engine {a} vs browser {b}"))
                    .collect::<Vec<_>>()
                    .join("; ")
            )
        }
    }
}

/// Build the measurement request summary JSON.
pub fn measurement_request(url: &str, profile_user_agent: &str) -> Value {
    json!({
        "url": url,
        "method": "GET",
        "headers": { "User-Agent": profile_user_agent, "Accept": "application/json" },
    })
}

/// Send one GET to `echo_url` through `engine` and parse the fingerprint report.
pub fn measure_engine(
    engine: &dyn RequestEngine,
    echo_url: &str,
) -> Result<FingerprintReading, String> {
    let req = camio_core::HttpRequest::get(echo_url);
    let exchange = engine
        .send(req, camio_core::Source::Replay)
        .map_err(|e| format!("measuring {echo_url}: {e}"))?;
    let body = exchange
        .response
        .as_ref()
        .map(|r| String::from_utf8_lossy(r.body.as_bytes()).into_owned())
        .unwrap_or_default();
    FingerprintReading::from_echo(&body, "matched-engine").ok_or_else(|| {
        format!(
            "the endpoint's reply could not be parsed as a fingerprint report ({} bytes)",
            body.len()
        )
    })
}
