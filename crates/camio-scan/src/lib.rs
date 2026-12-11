//! `camio-scan` — passive security checks over captured exchanges (plan §8
//! "Scan & crawl" row: *"Passive checks first; opt-in scoped active checks; scan
//! configs, evidence, severity/confidence, dedup, exclusions …"*; plan §15
//! Phase 4: *"Passive checks first, then opt-in active checks …"*).
//!
//! This crate is **passive only**: every check reads an already-captured
//! [`HttpExchange`] and emits [`Finding`]s. Nothing here sends traffic — active
//! checks are deliberately out of scope for now, but the [`PassiveCheck`] trait
//! and the registry are the extension point a future active scanner slots into.
//!
//! ```
//! use camio_core::{HttpExchange, HttpRequest, HttpResponse, HeaderList, Body, HttpVersion, Source};
//! use camio_scan::scan_exchange;
//!
//! let mut headers = HeaderList::new();
//! headers.push("Content-Type", "text/html");
//! let resp = HttpResponse { status: 200, version: HttpVersion::Http11, reason: None, headers, body: Body::from_text("<html></html>") };
//! let ex = HttpExchange::new(HttpRequest::get("https://example.test/"), Source::Scanner).with_response(resp);
//!
//! // An HTML page with no security headers yields passive findings.
//! assert!(!scan_exchange(&ex).is_empty());
//! ```
//!
//! ## Invariants (shared with the rest of Camio)
//!
//! * **Findings carry evidence.** Each [`Finding::evidence`] links back to the
//!   [`ExchangeId`](camio_core::ExchangeId)(s) that justify it (plan §8).
//! * **New findings use `id = FindingId(0)` and `created_at_ms = 0`;** the store
//!   assigns the real id and timestamp on persistence (plan §13).
//! * **Headers are never reordered or canonicalized** (plan §6.1 item 3) — checks
//!   only read via case-insensitive lookups.
//! * **No panics.** This crate contains no `unwrap`/`expect`/`panic!` outside
//!   tests; everything degrades to "no finding".

use camio_core::{Finding, HttpExchange, Severity};
use serde::{Deserialize, Serialize};

pub mod attack_surface;
pub mod browser_audit;
mod checks;
mod review;

pub use attack_surface::{analyze as analyze_attack_surface, AttackSurface};
pub use browser_audit::{
    analyze_exchange_framing, analyze_framing, build_clickjacking_poc, parse_dom_inspection,
    DomForm, DomInput, DomInspection, FramingPosture, FramingVerdict, DOM_INSPECT_JS,
};

pub use camio_store::MAX_REVIEW_EXCHANGES;
pub use review::{
    review_checks, start_archive_review, start_passive_review, start_review_workflow,
    validate_review_plan, ReviewArchiveInput, ReviewCheck,
};

pub use checks::{
    detect_captcha_in_html, detect_pow_in_response, detect_takeover, detect_tech, detect_waf,
    BasicAuthOverHttp, CaptchaKind, CaptchaPresence, CorsMisconfig, DetectedTech, DirectoryListing,
    DomXssSinks, ExposedApiDocs, GraphqlIntrospection, InputEcho, InsecureCookies, JsEndpoints,
    JsSecretsLeak, MissingSecurityHeaders, MixedContent, PowChallengePresence, PowSystem,
    ReflectedInput, SensitiveDataInUrl, SensitiveJsonFields, SensitivePathExposure,
    ServerBannerDisclosure, SourceMapExposed, SubdomainTakeover, TechDb, TechFingerprint,
    VerboseError, WafDetection, WeakCsp,
};

/// A single passive security check.
///
/// Implementors inspect one captured [`HttpExchange`] and return zero or more
/// [`Finding`]s. Each returned finding sets `evidence = vec![ex.id]`,
/// `id = FindingId(0)` and `created_at_ms = 0` (the store assigns real values),
/// a specific `title`, a confidence appropriate to how certain the detection is,
/// and a Markdown `detail` explaining the issue.
pub trait PassiveCheck {
    /// Stable, kebab-case identifier (used for configuration and dedup of the
    /// check itself). Never changes once published.
    fn id(&self) -> &'static str;

    /// Short human-readable name of the check.
    fn title(&self) -> &'static str;

    /// The nominal (maximum) severity this check emits. Individual findings may
    /// be lower — e.g. a headers check emits both `Low` and `Medium`.
    fn severity(&self) -> Severity;

    /// Run the check against one exchange.
    fn check(&self, ex: &HttpExchange) -> Vec<Finding>;
}

/// The built-in passive checks, in a stable order.
///
/// This is the extension point for the scanner: a future active-check registry
/// mirrors it. The returned checks are stateless, so callers may build the set
/// once and reuse it across many exchanges.
pub fn default_checks() -> Vec<Box<dyn PassiveCheck>> {
    vec![
        Box::new(MissingSecurityHeaders),
        Box::new(InsecureCookies),
        Box::new(ServerBannerDisclosure),
        Box::new(DirectoryListing),
        Box::new(DomXssSinks),
        // Reports a CSP that is present but weak (unsafe-inline/eval, wildcards),
        // complementing MissingSecurityHeaders' "no CSP at all" (plan §8).
        Box::new(WeakCsp),
        Box::new(VerboseError),
        Box::new(ReflectedInput),
        Box::new(CorsMisconfig),
        Box::new(SensitiveDataInUrl),
        Box::new(BasicAuthOverHttp),
        Box::new(MixedContent),
        // Passive API / JavaScript / web-domain checks (plan §8).
        Box::new(JsSecretsLeak),
        Box::new(JsEndpoints),
        Box::new(ExposedApiDocs),
        Box::new(GraphqlIntrospection),
        Box::new(SourceMapExposed),
        Box::new(SensitiveJsonFields),
        Box::new(SensitivePathExposure),
        // Attack-surface context: which CAPTCHA wall (if any) guards this page.
        // Needed by automation so the operator can route around or opt into a
        // solver before replay (plan §8 Scan & crawl, discovery row).
        Box::new(CaptchaPresence),
        // Proof-of-work anti-bot walls (Anubis / mCaptcha / hashcash). Like the
        // CAPTCHA check, this is discovery context — but a PoW wall is solvable
        // locally (camio-automate::pow), so the operator can automate past it.
        Box::new(PowChallengePresence),
        // Recon context from other frameworks: WAF/CDN edge (wafw00f), the tech
        // stack (Wappalyzer/httpx), and dangling-resource takeover candidates
        // (subjack / can-i-take-over-xyz). All passive, read from the response.
        Box::new(WafDetection),
        Box::new(TechFingerprint),
        Box::new(SubdomainTakeover),
        // Combined-payload-catalog passive signal: match any captured response
        // body against short distinctive substrings from the Camio payload DB
        // (`payloads/DB/base/*.txt`). Passive — generates no traffic — so it
        // runs automatically under `proxy --auto-scan`.
        Box::new(InputEcho),
    ]
}

/// Run every [`default_checks`] check against a single exchange and return all
/// findings, in check order. No deduplication is applied (there is only one
/// exchange); use [`scan_all`] to scan and deduplicate across many.
pub fn scan_exchange(ex: &HttpExchange) -> Vec<Finding> {
    let checks = default_checks();
    let mut out = Vec::new();
    for check in &checks {
        for mut finding in check.check(ex) {
            if finding.rule.is_none() {
                finding.rule = Some(check.id().to_string());
            }
            out.push(finding);
        }
    }
    out
}

/// The result of statically analysing one JavaScript (or JSON/text) body:
/// the *kinds* of hard-coded secret found and the endpoints/paths it references
/// (plan §8 "Scan & crawl"; §15 Phase 4 "crawler/discovery").
///
/// This is the reusable core behind the [`JsSecretsLeak`] and [`JsEndpoints`]
/// checks, exposed so the app/CLI can analyse a bundle directly. It is purely
/// passive — it sends no traffic — and, per plan §16, `secrets` holds only the
/// kind labels, never the raw secret values.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsAnalysis {
    /// Kinds of hard-coded secret detected (e.g. `"AWS access key"`), each at
    /// most once. The secret values themselves are never included.
    pub secrets: Vec<String>,
    /// Referenced endpoints/paths (absolute/protocol-relative URLs or absolute
    /// paths), de-duplicated in first-seen order and capped.
    pub endpoints: Vec<String>,
}

/// Analyse a JavaScript/JSON/text `body` for hard-coded secrets and referenced
/// endpoints, returning a [`JsAnalysis`]. Sends no traffic; the returned
/// `secrets` are kind labels only (plan §16), never the raw values.
pub fn analyze_js(body: &str) -> JsAnalysis {
    let secrets = checks::find_secrets(body)
        .into_iter()
        .map(|hit| hit.kind.to_string())
        .collect();
    let endpoints = checks::extract_endpoints(body);
    JsAnalysis { secrets, endpoints }
}

/// The result of scanning a batch of exchanges (plan §8: evidence,
/// severity/confidence, dedup). Serializable so it can be exported as a report
/// (plan §8: "exportable reports").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassiveReport {
    /// Deduplicated findings, most-severe first.
    pub findings: Vec<Finding>,
    /// Number of distinct passive checks executed per exchange.
    pub checks_run: usize,
    /// Number of exchanges scanned.
    pub exchanges_scanned: usize,
}

/// A named selection of passive checks and a severity floor (plan §F13 "scan
/// profiles"). `include_ids = None` means every check; `exclude_ids` always wins;
/// findings below `min_severity` are dropped.
#[derive(Debug, Clone)]
pub struct ScanProfile {
    pub include_ids: Option<Vec<String>>,
    pub exclude_ids: Vec<String>,
    pub min_severity: Severity,
}

impl Default for ScanProfile {
    fn default() -> Self {
        ScanProfile::all()
    }
}

impl ScanProfile {
    /// Every check, no severity floor.
    pub fn all() -> Self {
        ScanProfile {
            include_ids: None,
            exclude_ids: Vec::new(),
            min_severity: Severity::Info,
        }
    }

    /// Only the named check ids.
    pub fn only<I: IntoIterator<Item = String>>(ids: I) -> Self {
        ScanProfile {
            include_ids: Some(ids.into_iter().collect()),
            ..ScanProfile::all()
        }
    }

    /// Set the severity floor (findings below it are dropped).
    pub fn with_min_severity(mut self, min: Severity) -> Self {
        self.min_severity = min;
        self
    }

    fn admits(&self, id: &str) -> bool {
        let included = self
            .include_ids
            .as_ref()
            .map(|ids| ids.iter().any(|i| i == id))
            .unwrap_or(true);
        included && !self.exclude_ids.iter().any(|i| i == id)
    }
}

/// The default checks filtered to those a profile admits.
pub fn checks_for_profile(profile: &ScanProfile) -> Vec<Box<dyn PassiveCheck>> {
    default_checks()
        .into_iter()
        .filter(|c| profile.admits(c.id()))
        .collect()
}

/// Run the passive checks across many exchanges and produce a deduplicated,
/// severity-sorted report.
///
/// Findings that share the same `(title, host)` are collapsed into one: their
/// evidence [`ExchangeId`](camio_core::ExchangeId)s are unioned (preserving
/// first-seen order) and the highest severity is kept. `host` is the request
/// host of the originating exchange (empty when the URL has no host). The final
/// list is sorted most-severe first; findings of equal severity keep their
/// first-seen order.
pub fn scan_all(exchanges: &[HttpExchange]) -> PassiveReport {
    scan_all_with_profile(exchanges, &ScanProfile::all())
}

/// Like [`scan_all`] but restricted to the checks and severity floor of a
/// [`ScanProfile`].
pub fn scan_all_with_profile(exchanges: &[HttpExchange], profile: &ScanProfile) -> PassiveReport {
    let checks = checks_for_profile(profile);
    let mut agg: Vec<Aggregated> = Vec::new();

    for ex in exchanges {
        let host = ex.request.host().unwrap_or_default();
        for check in &checks {
            for mut finding in check.check(ex) {
                if finding.severity < profile.min_severity {
                    continue;
                }
                // Tag each finding with its producing check's id (its report/
                // SARIF ruleId + cross-run dedup key), unless the check already
                // set a more specific one.
                if finding.rule.is_none() {
                    finding.rule = Some(check.id().to_string());
                }
                upsert(&mut agg, &host, finding);
            }
        }
    }

    let mut findings: Vec<Finding> = agg.into_iter().map(|a| a.finding).collect();
    // Stable sort, most-severe first (Severity: Info < Low < … < Critical).
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));

    PassiveReport {
        findings,
        checks_run: checks.len(),
        exchanges_scanned: exchanges.len(),
    }
}

/// One deduplication bucket keyed by `(host, finding.title)`.
struct Aggregated {
    host: String,
    title: String,
    finding: Finding,
}

/// Merge `finding` into `agg` under its `(host, title)` key: union evidence and
/// keep the highest severity **and** the highest confidence, or insert a new
/// bucket.
///
/// Confidence is promoted alongside severity. Promoting one and not the other
/// produced "High severity / Tentative confidence" from a Medium/Tentative and a
/// High/Firm finding sharing a title — a reviewer filtering on `Firm` then missed
/// a finding the run had actually confirmed, with nothing recorded that two
/// confidences ever existed.
fn upsert(agg: &mut Vec<Aggregated>, host: &str, mut finding: Finding) {
    if let Some(entry) = agg
        .iter_mut()
        .find(|a| a.host == host && a.title == finding.title)
    {
        for id in finding.evidence.drain(..) {
            if !entry.finding.evidence.contains(&id) {
                entry.finding.evidence.push(id);
            }
        }
        if finding.severity > entry.finding.severity {
            entry.finding.severity = finding.severity;
        }
        if finding.confidence > entry.finding.confidence {
            entry.finding.confidence = finding.confidence;
        }
    } else {
        agg.push(Aggregated {
            host: host.to_string(),
            title: finding.title.clone(),
            finding,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use camio_core::{
        Body, Confidence, ExchangeId, FindingId, HeaderList, HttpRequest, HttpResponse,
        HttpVersion, Source,
    };

    fn html_exchange(id: i64, url: &str, extra_headers: &[(&str, &str)]) -> HttpExchange {
        let mut h = HeaderList::new();
        h.push("Content-Type", "text/html");
        for (n, v) in extra_headers {
            h.push(*n, *v);
        }
        let resp = HttpResponse {
            status: 200,
            version: HttpVersion::Http11,
            reason: None,
            headers: h,
            body: Body::from_text("<html></html>"),
        };
        let mut ex = HttpExchange::new(HttpRequest::get(url), Source::Scanner).with_response(resp);
        ex.id = ExchangeId(id);
        ex
    }

    /// Promoting severity without confidence produced "High / Tentative" from a
    /// Medium/Tentative and a High/Firm finding sharing a title, so a reviewer
    /// filtering on `Firm` missed a finding the run had confirmed.
    #[test]
    fn dedup_promotes_confidence_with_severity() {
        let host = "target.test";
        let mk = |sev: Severity, conf: Confidence, title: &str| {
            Finding {
                id: FindingId(0),
                title: title.to_string(),
                severity: sev,
                confidence: conf,
                detail: String::new(),
                evidence: Vec::new(),
                created_at_ms: 0,
                rule: None,
            }
            .with_rule("missing-security-headers")
        };
        let mut agg: Vec<super::Aggregated> = Vec::new();
        super::upsert(
            &mut agg,
            host,
            mk(
                Severity::Medium,
                Confidence::Tentative,
                "Missing security headers",
            ),
        );
        super::upsert(
            &mut agg,
            host,
            mk(Severity::High, Confidence::Firm, "Missing security headers"),
        );
        assert_eq!(agg.len(), 1, "same host + title collapses");
        let merged = &agg[0].finding;
        assert_eq!(merged.severity, Severity::High);
        assert_eq!(
            merged.confidence,
            Confidence::Firm,
            "confidence must be promoted too, or a Firm finding reads as Tentative"
        );
    }

    #[test]
    fn default_checks_have_unique_ids() {
        let checks = default_checks();
        assert_eq!(checks.len(), 25);
        let mut ids: Vec<&str> = checks.iter().map(|c| c.id()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 25, "check ids must be unique");
    }

    #[test]
    fn every_check_reports_a_sane_nominal_severity() {
        // Each check's nominal severity is one of the known variants and the
        // trait object is usable through the registry.
        for c in default_checks() {
            let _ = c.title();
            assert!(matches!(
                c.severity(),
                Severity::Info
                    | Severity::Low
                    | Severity::Medium
                    | Severity::High
                    | Severity::Critical
            ));
        }
    }

    #[test]
    fn scan_exchange_runs_all_checks() {
        // Bare HTML page over HTTPS with a versioned banner: missing-header and
        // banner findings should both appear.
        let ex = html_exchange(1, "https://x.test/", &[("Server", "nginx/1.25.3")]);
        let findings = scan_exchange(&ex);
        assert!(findings
            .iter()
            .any(|f| f.title.starts_with("Missing security header")));
        assert!(findings
            .iter()
            .any(|f| f.title.contains("Version disclosure")));
        // Every finding is unpersisted and points back at this exchange.
        assert!(findings
            .iter()
            .all(|f| f.evidence == vec![ExchangeId(1)] && f.created_at_ms == 0));
    }

    #[test]
    fn scan_all_tags_findings_with_their_check_id() {
        // Every finding must carry the id of the check that produced it (its
        // report/SARIF ruleId + cross-run dedup key).
        let a = html_exchange(1, "https://shop.test/a", &[]);
        let report = scan_all(&[a]);
        assert!(!report.findings.is_empty());
        for f in &report.findings {
            let rule = f.rule.as_deref().expect("every finding carries a rule");
            assert!(
                rule.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                "rule `{rule}` must be a kebab-case check id"
            );
        }
    }

    #[test]
    fn scan_all_dedups_same_title_and_host_and_unions_evidence() {
        // Two pages on the SAME host, both missing CSP.
        let a = html_exchange(1, "https://shop.test/a", &[]);
        let b = html_exchange(2, "https://shop.test/b", &[]);
        let report = scan_all(&[a, b]);

        let csp: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.title == "Missing security header: Content-Security-Policy")
            .collect();
        assert_eq!(
            csp.len(),
            1,
            "same (title, host) must collapse to one finding"
        );
        assert_eq!(csp[0].evidence, vec![ExchangeId(1), ExchangeId(2)]);
        assert_eq!(report.exchanges_scanned, 2);
        assert_eq!(report.checks_run, 25);
    }

    #[test]
    fn scan_all_keeps_findings_separate_across_hosts() {
        let a = html_exchange(1, "https://one.test/", &[]);
        let b = html_exchange(2, "https://two.test/", &[]);
        let report = scan_all(&[a, b]);
        let csp = report
            .findings
            .iter()
            .filter(|f| f.title == "Missing security header: Content-Security-Policy")
            .count();
        assert_eq!(csp, 2, "different hosts remain distinct findings");
    }

    #[test]
    fn scan_all_sorts_most_severe_first() {
        // A page that triggers a High (CORS wildcard+creds), Mediums and Lows.
        let mut req = HttpRequest::get("https://api.test/data?token=secret");
        req.headers.push("Origin", "https://evil.test");
        let mut rh = HeaderList::new();
        rh.push("Content-Type", "text/html");
        rh.push("Access-Control-Allow-Origin", "*");
        rh.push("Access-Control-Allow-Credentials", "true");
        let resp = HttpResponse {
            status: 200,
            version: HttpVersion::Http11,
            reason: None,
            headers: rh,
            body: Body::from_text("<html></html>"),
        };
        let mut ex = HttpExchange::new(req, Source::Scanner).with_response(resp);
        ex.id = ExchangeId(7);

        let report = scan_all(&[ex]);
        assert!(report.findings.len() >= 3);
        // Severity is non-increasing down the list.
        for pair in report.findings.windows(2) {
            assert!(pair[0].severity >= pair[1].severity);
        }
        assert_eq!(report.findings[0].severity, Severity::High);
    }

    #[test]
    fn scan_all_handles_empty_input() {
        let report = scan_all(&[]);
        assert!(report.findings.is_empty());
        assert_eq!(report.exchanges_scanned, 0);
        assert_eq!(report.checks_run, 25);
    }

    #[test]
    fn upsert_takes_the_highest_severity() {
        let mut agg: Vec<Aggregated> = Vec::new();
        let low = checks::finding("T", Severity::Low, Confidence::Firm, "d", ExchangeId(1));
        let high = checks::finding("T", Severity::High, Confidence::Firm, "d", ExchangeId(2));
        upsert(&mut agg, "h", low);
        upsert(&mut agg, "h", high);
        assert_eq!(agg.len(), 1);
        assert_eq!(agg[0].finding.severity, Severity::High);
        assert_eq!(agg[0].finding.evidence, vec![ExchangeId(1), ExchangeId(2)]);
    }

    #[test]
    fn report_serde_roundtrips() {
        let ex = html_exchange(1, "https://x.test/", &[]);
        let report = scan_all(&[ex]);
        let json = serde_json::to_string(&report).expect("serialize");
        let back: PassiveReport = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(report, back);
        // Severity serializes snake_case per camio-core.
        assert!(json.contains("\"severity\""));
    }

    #[test]
    fn exchange_without_response_yields_no_findings() {
        let ex = HttpExchange::new(HttpRequest::get("https://x.test/"), Source::Scanner);
        // Request-only checks (sensitive URL, basic auth) still don't fire on a
        // clean https GET with no query or auth.
        assert!(scan_exchange(&ex).is_empty());
    }

    #[test]
    fn analyze_js_reports_secret_kinds_and_endpoints() {
        let blob = r#"const AWS_KEY = "AKIAIOSFODNN7EXAMPLE"; fetch("/api/x");"#;
        let a = analyze_js(blob);
        // Secret kind is named; the raw value is never surfaced.
        assert!(a.secrets.iter().any(|s| s.contains("AWS")));
        assert!(!a.secrets.iter().any(|s| s.contains("AKIAIOSFODNN7EXAMPLE")));
        // The `/api/x` endpoint is discovered.
        assert!(a.endpoints.iter().any(|e| e == "/api/x"));
    }

    #[test]
    fn analyze_js_is_empty_for_benign_code_and_roundtrips() {
        let a = analyze_js("function add(a, b) { return a + b; }");
        assert!(a.secrets.is_empty());
        assert!(a.endpoints.is_empty());
        // JsAnalysis is serde-serializable for export.
        let json = serde_json::to_string(&a).expect("serialize");
        let back: JsAnalysis = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(a, back);
    }

    #[test]
    fn scan_profile_selects_checks() {
        let total = default_checks().len();
        let only = ScanProfile::only(["missing-security-headers".to_string()]);
        assert_eq!(checks_for_profile(&only).len(), 1);
        let mut excl = ScanProfile::all();
        excl.exclude_ids = vec!["missing-security-headers".to_string()];
        assert_eq!(checks_for_profile(&excl).len(), total - 1);
        // Running the single-check profile reports one check executed.
        let ex = html_exchange(1, "https://ex.test/", &[]);
        assert_eq!(
            scan_all_with_profile(std::slice::from_ref(&ex), &only).checks_run,
            1
        );
    }

    #[test]
    fn scan_profile_severity_floor_drops_below() {
        let ex = html_exchange(1, "https://ex.test/", &[]);
        // A Critical floor drops the (Low/Medium/Info) passive findings.
        let report = scan_all_with_profile(
            std::slice::from_ref(&ex),
            &ScanProfile::all().with_min_severity(Severity::Critical),
        );
        assert!(report
            .findings
            .iter()
            .all(|f| f.severity >= Severity::Critical));
        // Info floor keeps everything the default scan would.
        let full = scan_all_with_profile(std::slice::from_ref(&ex), &ScanProfile::all());
        let baseline = scan_all(std::slice::from_ref(&ex));
        assert_eq!(full.findings.len(), baseline.findings.len());
    }
}
