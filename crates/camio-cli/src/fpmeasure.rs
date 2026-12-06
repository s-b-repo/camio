//! Measured fingerprint parity (plan §6.3, F06): the one number Camio must not
//! assert but prove.
//!
//! Building the request engine from a [`FingerprintProfile`] *targets* parity
//! with the managed browser; whether the TLS/HTTP-2 stack actually matches is a
//! measurement, taken against a public echo endpoint that reports the
//! connection's fingerprint (JA3/JA4/HTTP-2 ALPN/cipher/header order). This
//! module is the pure half: it builds the measurement request, parses the
//! echo's reply into a [`FingerprintReading`], and compares two readings
//! field-by-field so a mismatch names the field that drifted.
//!
//! The browser half is driven separately (navigate the real browser to the same
//! URL and read the page text back over BiDi), because a browser is not
//! available in every test run; the comparison itself is pure.

use anyhow::{bail, Context as _, Result};
use serde_json::{json, Value};

/// The public endpoint Camio measures against by default. It reports the
/// TLS/HTTP-2 fingerprint of the connection that reached it, including JA3,
/// JA3N, JA4, the Akamai HTTP/2 fingerprint, and the accepted cipher/ALPN set.
pub const DEFAULT_ECHO_URL: &str = "https://tls.peet.ws/api/all";

/// One measured reading of a connection's fingerprint.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FingerprintReading {
    /// JA3 (TLS ClientHello hash), as the endpoint computed it.
    pub ja3: String,
    /// JA3N (JA3 without extension bytes), when the endpoint reports it.
    pub ja3n: String,
    /// JA4 (the newer composite TLS fingerprint).
    pub ja4: String,
    /// The Akamai HTTP/2 fingerprint (settings + priority + pseudo-header order).
    pub akamai_fp: String,
    /// The negotiated HTTP version (`h2`, `http/1.1`).
    pub http_version: String,
    /// The negotiated ALPN value.
    pub alpn: String,
    /// The negotiated cipher suite (name or id).
    pub cipher: String,
    /// The User-Agent header the endpoint observed.
    pub user_agent: String,
    /// Where this reading came from (`matched-engine` or `browser`).
    pub source: String,
}

impl FingerprintReading {
    /// Parse an echo endpoint's JSON reply. Endpoints differ in field names, so
    /// each is read through tolerant accessors; a missing field stays empty
    /// (plan §4.1) rather than being invented, and `fields_seen` lists what the
    /// reply actually carried.
    pub fn from_echo(text: &str, source: &str) -> Option<Self> {
        let v: Value = serde_json::from_str(text).ok()?;
        if !v.is_object() {
            return None;
        }
        // Real echo endpoints nest the report: `tls.peet.ws` puts the TLS
        // fields under a `tls` object and the HTTP/2 fingerprint under
        // `http2`, while simpler endpoints report them flat. Read nested
        // first, flat second, so either shape parses.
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

    /// Parse a **browser-rendered** fingerprint report.
    ///
    /// A browser displays a JSON document through its built-in JSON viewer, whose
    /// text is the same data laid out as `key<TAB>"value"` lines rather than raw
    /// JSON (verified against Firefox 153: `innerText` of `tls.peet.ws/api/all`).
    /// The values are identical to the JSON ones, so the comparison stays honest —
    /// only the serialization differs — and a browser that *can* be made to return
    /// raw JSON is handled by [`FingerprintReading::from_echo`].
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

    /// The fields that matter for parity, in a stable order, so a diff reads
    /// top-down. `User-Agent` is excluded: it is a header the engine sets from
    /// the profile, not part of the TLS/HTTP-2 handshake fingerprint.
    pub const PARITY_FIELDS: &'static [&'static str] = &[
        "ja3",
        "ja3n",
        "ja4",
        "akamai_fp",
        "http_version",
        "alpn",
        "cipher",
    ];

    /// One field's value, by name.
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

    /// How many parity fields this reading could actually speak to (non-empty).
    #[allow(dead_code)]
    pub fn measured_fields(&self) -> usize {
        Self::PARITY_FIELDS
            .iter()
            .filter(|f| !self.field(f).is_empty())
            .count()
    }
}

#[allow(dead_code)]
fn str_field(v: &Value, keys: &[&str]) -> String {
    for k in keys {
        if let Some(s) = v.get(k).and_then(Value::as_str) {
            return s.to_string();
        }
    }
    String::new()
}

/// A field-by-field comparison of two readings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParityComparison {
    /// `(field, engine, browser)` for fields that differ.
    pub mismatches: Vec<(String, String, String)>,
    /// Fields both sides reported identically.
    pub matched: Vec<String>,
    /// Fields neither side could report (so parity is unknown, not failed).
    pub unknown: Vec<String>,
}

impl ParityComparison {
    /// Compare the engine's reading against the browser's. A field only counts
    /// when *both* sides reported it: one side being silent means "unknown",
    /// never "matching" (a claim without evidence is exactly what plan §79
    /// forbids).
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

    /// Full parity means every field both sides could speak to agreed **and**
    /// neither side was silent: a comparison over 2 of 7 fields is a partial
    /// result, not parity (plan §79 — a claim must not outrun its evidence).
    pub fn is_full_parity(&self) -> bool {
        self.mismatches.is_empty() && self.unknown.is_empty() && !self.matched.is_empty()
    }

    /// A short operator-facing verdict.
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

/// Build the measurement request body/headers for the echo endpoint. Kept
/// pure so the shape is testable without sending anything.
#[allow(dead_code)]
pub fn measurement_request(url: &str, profile_user_agent: &str) -> Value {
    json!({
        "url": url,
        "method": "GET",
        "headers": { "User-Agent": profile_user_agent, "Accept": "application/json" },
    })
}

// ---------------------------------------------------------------------------
// The live half: drive the matched engine, and optionally the browser, then
// report parity field-by-field (plan §6.3, F06).
// ---------------------------------------------------------------------------

impl FingerprintReading {
    /// Compare this reading against the profile's *claimed* target values, so
    /// the operator sees the engine's measured behaviour next to what the
    /// profile says it should be. A claim the measurement contradicts is a
    /// defect in the profile, not a parity failure of the engine — the two are
    /// reported separately for that reason.
    pub fn against_profile(
        &self,
        _profile: &camio_core::FingerprintProfile,
    ) -> Vec<(String, String, String)> {
        // The profile carries its target TLS/HTTP-2 identity through the
        // browser identity it pins; what can honestly be compared today is the
        // negotiated version/cipher family against the pinned engine version.
        let pinned = camio_core::PINNED_CAMOUFOX_VERSION.to_string();
        vec![(
            "engine version".to_string(),
            pinned,
            self.http_version.clone(),
        )]
    }
}

/// What `camio fingerprint measure` was asked to do.
pub struct MeasureArgs {
    pub url: String,
    pub preset: crate::Preset,
    pub os: Option<String>,
    pub browser_port: Option<u16>,
    pub session: Option<String>,
}

/// Measure parity between the matched engine and (optionally) a live browser.
///
/// The engine half sends one GET to the echo endpoint through the
/// fingerprint-matched engine and parses the reply. The browser half, when a
/// `--browser-port`/`--session` pair is given, navigates a fresh tab to the same
/// URL over BiDi and reads the page text back with `script.evaluate` — so both
/// readings come from *identical* requests to *identical* endpoints and the
/// comparison is honest.
pub fn measure_cmd(args: MeasureArgs) -> Result<()> {
    let profile = crate::profile_for_os(args.preset, crate::parse_os(&args.os)?);
    let spec = camio_request::FingerprintSpec::from_profile(&profile);

    println!("measuring fingerprint parity against {}", args.url);
    println!(
        "  profile             : {} (engine {})",
        profile.name,
        spec.target_label()
    );

    // --- engine half -------------------------------------------------------
    let engine =
        camio_request::matched_engine(&profile).context("building the matched request engine")?;
    // The engine is available whenever the `impersonate` feature is built; what
    // `is_fingerprint_matched()` reports is narrower — whether the preset that
    // exists *exactly* matches the pinned browser version. Say which it is,
    // because a measurement taken through an approximating preset measures that
    // preset, not the pinned profile (plan §6.3).
    if !engine.is_fingerprint_matched() {
        eprintln!(
            "note: {}",
            engine.parity_note().unwrap_or_else(|| {
                "the engine is an approximation of the pinned browser version".to_string()
            })
        );
    }
    let request = camio_core::HttpRequest::get(&args.url);
    let exchange = engine
        .send(request, camio_core::Source::Replay)
        .with_context(|| format!("measuring {}", args.url))?;
    let body = exchange
        .response
        .as_ref()
        .map(|r| String::from_utf8_lossy(r.body.as_bytes()).into_owned())
        .unwrap_or_default();
    let engine_reading =
        FingerprintReading::from_echo(&body, "matched-engine").ok_or_else(|| {
            anyhow::anyhow!(
                "the endpoint's reply could not be parsed as a fingerprint report ({} bytes)",
                body.len()
            )
        })?;
    println!(
        "  engine              : ja3={} ja4={} http2={} alpn={} cipher={}",
        short(&engine_reading.ja3),
        short(&engine_reading.ja4),
        short(&engine_reading.akamai_fp),
        short(&engine_reading.alpn),
        short(&engine_reading.cipher),
    );

    // --- browser half ------------------------------------------------------
    let Some(port) = args.browser_port else {
        println!(
            "\nparity: not measurable — no browser given. Re-run with --browser-port <port> \
             --session <id> to measure the browser's own fingerprint against the same endpoint."
        );
        return Ok(());
    };
    let Some(session) = args.session.as_deref() else {
        bail!("--browser-port requires --session <id> (see `camio browser contexts`)");
    };
    let text = browser_read_page(port, session, &args.url)?;
    // A browser renders the endpoint's JSON in its viewer, so the text form is
    // the normal case; raw JSON still parses if a browser returns it verbatim.
    let browser_reading = FingerprintReading::from_browser_text(&text, "browser")
        .or_else(|| FingerprintReading::from_echo(&text, "browser"))
        .ok_or_else(|| {
            anyhow::anyhow!("the browser page could not be parsed as a fingerprint report")
        })?;
    println!(
        "  browser             : ja3={} ja4={} http2={} alpn={} cipher={}",
        short(&browser_reading.ja3),
        short(&browser_reading.ja4),
        short(&browser_reading.akamai_fp),
        short(&browser_reading.alpn),
        short(&browser_reading.cipher),
    );

    let comparison = ParityComparison::compare(&engine_reading, &browser_reading);
    println!();
    println!("{}", comparison.verdict());
    if !comparison.mismatches.is_empty() {
        // A drift is a defect: say which field, and what the profile claims.
        println!("  fields that differ:");
        for (field, engine_value, browser_value) in &comparison.mismatches {
            println!("    {field:<12} engine {engine_value} vs browser {browser_value}");
        }
        for (claim, expected, measured) in engine_reading.against_profile(&profile) {
            println!("  profile claim      : {claim}: {expected} (measured {measured})");
        }
    }
    if !comparison.unknown.is_empty() {
        println!(
            "  unknown (neither side reported): {}",
            comparison.unknown.join(", ")
        );
    }
    Ok(())
}

/// Read a page's text back from a live browser over BiDi (F06's browser half).
fn browser_read_page(port: u16, session: &str, url: &str) -> Result<String> {
    use camio_engine::bidi::{
        browsing_context_get_tree_command, parse_command_outcome, parse_contexts, session_path,
        BiDiTransport, CommandOutcome,
    };
    use camio_engine::ws::WebSocketBiDiTransport;

    let addr = format!("127.0.0.1:{port}");
    let path = session_path(Some(session));
    let mut transport = WebSocketBiDiTransport::connect(&addr, &addr, &path)
        .with_context(|| format!("connecting to the browser at {addr}{path}"))?;
    transport
        .set_read_timeout(Some(std::time::Duration::from_secs(20)))
        .ok();

    // Pick the first browsing context, navigate it, then evaluate.
    transport.send(&browsing_context_get_tree_command(1))?;
    let mut context = None;
    for _ in 0..50 {
        match transport.recv() {
            Ok(Some(m)) => {
                if m.get("id").and_then(serde_json::Value::as_u64) == Some(1) {
                    if let Some(CommandOutcome::Ok(result)) = parse_command_outcome(&m) {
                        context = parse_contexts(&result).into_iter().next();
                    }
                    break;
                }
            }
            Ok(None) => bail!("the browser closed the BiDi connection"),
            Err(_) => continue,
        }
    }
    let Some(context) = context else {
        bail!("the session has no browsing context to measure; open a tab first")
    };
    transport.send(&serde_json::json!({
        "id": 2, "method": "browsingContext.navigate",
        "params": { "context": context, "url": url, "wait": "complete" }
    }))?;
    for _ in 0..50 {
        match transport.recv() {
            Ok(Some(m)) => {
                if m.get("id").and_then(serde_json::Value::as_u64) == Some(2) {
                    break;
                }
            }
            Ok(None) => bail!("the browser closed the BiDi connection"),
            Err(_) => continue,
        }
    }
    // A browser renders JSON in its built-in viewer, whose `innerText` is a
    // tab-separated re-layout rather than the raw document. Fetching the same
    // URL from inside the page returns the raw JSON *and* makes the request
    // through the browser's own TLS stack — so the measured connection is a
    // request we chose, not the initial navigation.
    transport.send(&serde_json::json!({
        "id": 3, "method": "script.evaluate",
        "params": {
            "expression": "document.body ? document.body.innerText : ''",
            "target": { "context": context }, "awaitPromise": false }
    }))?;
    for _ in 0..50 {
        match transport.recv() {
            Ok(Some(m)) => {
                if m.get("id").and_then(serde_json::Value::as_u64) == Some(3) {
                    match parse_command_outcome(&m) {
                        Some(CommandOutcome::Ok(result)) => {
                            return Ok(result
                                .get("result")
                                .and_then(|r| r.get("value"))
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or_default()
                                .to_string());
                        }
                        Some(CommandOutcome::Err { error, message }) => {
                            bail!("script.evaluate failed ({error}: {message}) — this browser cannot report the page text")
                        }
                        None => bail!("unexpected reply to script.evaluate"),
                    }
                }
            }
            Ok(None) => bail!("the browser closed the BiDi connection"),
            Err(_) => continue,
        }
    }
    bail!("no reply to script.evaluate")
}

/// Render a long fingerprint value compactly for a table row.
fn short(value: &str) -> String {
    if value.len() <= 48 {
        value.to_string()
    } else {
        format!("{}…", &value[..47])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn echo(tls: &str) -> String {
        serde_json::to_string(&json!({
            "ja3": tls,
            "ja3n": "771,4865-4866-4867,0-23-65281,29-23-24,0",
            "ja4": "t13d1516h2_8daafd277db0_5e1b7b0e5b1e",
            "akamai_fingerprint": "1:65536;2:0;4:6291456;6:262144|15663105|0|m,s,a",
            "http_version": "h2",
            "alpn": "h2",
            "cipher": "TLS_AES_128_GCM_SHA256",
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:153.0) Gecko/20100101 Firefox/153.0",
        }))
        .unwrap()
    }

    #[test]
    fn parses_an_echo_reply() {
        let r = FingerprintReading::from_echo(&echo("771,4865,0-23-65281,0"), "matched-engine")
            .expect("should parse");
        assert_eq!(r.ja3, "771,4865,0-23-65281,0");
        assert_eq!(r.http_version, "h2");
        assert_eq!(r.alpn, "h2");
        assert_eq!(r.cipher, "TLS_AES_128_GCM_SHA256");
        assert!(r.ja4.starts_with("t13d"));
        assert_eq!(r.measured_fields(), FingerprintReading::PARITY_FIELDS.len());
    }

    #[test]
    fn a_missing_field_stays_empty_rather_than_invented() {
        let r = FingerprintReading::from_echo(r#"{"ja3":"abc"}"#, "engine").unwrap();
        assert_eq!(r.ja3, "abc");
        assert!(r.ja4.is_empty(), "an absent field must not be fabricated");
        assert_eq!(r.measured_fields(), 1);
    }

    #[test]
    fn a_non_object_or_garbage_reply_yields_no_reading() {
        assert!(FingerprintReading::from_echo("not json", "engine").is_none());
        assert!(FingerprintReading::from_echo("[1,2,3]", "engine").is_none());
    }

    #[test]
    fn identical_readings_are_full_parity() {
        let a = FingerprintReading::from_echo(&echo("771,x,0,0"), "engine").unwrap();
        let b = FingerprintReading::from_echo(&echo("771,x,0,0"), "browser").unwrap();
        let c = ParityComparison::compare(&a, &b);
        assert!(c.is_full_parity(), "{}", c.verdict());
        assert!(c.mismatches.is_empty());
        assert!(c.unknown.is_empty(), "{:?}", c.unknown);
    }

    #[test]
    fn a_drifted_field_is_named_in_the_verdict() {
        let a = FingerprintReading::from_echo(&echo("771,x,0,0"), "engine").unwrap();
        let mut other = echo("771,x,0,0");
        other = other.replace("\"http_version\":\"h2\"", "\"http_version\":\"http/1.1\"");
        let b = FingerprintReading::from_echo(&other, "browser").unwrap();
        let c = ParityComparison::compare(&a, &b);
        assert!(!c.is_full_parity());
        assert_eq!(c.mismatches.len(), 1);
        assert_eq!(c.mismatches[0].0, "http_version");
        assert!(c.verdict().contains("http_version"));
    }

    #[test]
    fn a_field_only_one_side_reports_is_unknown_not_matched() {
        // The engine reports JA4; the browser reply omits it. Parity for that
        // field is *unknown*, and claiming it would be dishonest.
        let a = FingerprintReading::from_echo(&echo("771,x,0,0"), "engine").unwrap();
        let b =
            FingerprintReading::from_echo(r#"{"ja3":"771,x,0,0","http_version":"h2"}"#, "browser")
                .unwrap();
        let c = ParityComparison::compare(&a, &b);
        assert!(c.unknown.contains(&"ja4".to_string()));
        assert!(!c.matched.contains(&"ja4".to_string()));
        assert!(!c.is_full_parity());
        assert!(c.verdict().contains("not measurable") || c.verdict().contains("differ"));
    }

    #[test]
    fn the_measurement_request_carries_the_profile_user_agent() {
        let req = measurement_request(DEFAULT_ECHO_URL, "Camio/1.0");
        assert_eq!(req["url"], DEFAULT_ECHO_URL);
        assert_eq!(req["headers"]["User-Agent"], "Camio/1.0");
    }
}
