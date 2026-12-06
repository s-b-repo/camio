//! The canonical Camio domain model (plan §13, "Core data objects").
//!
//! One representation of an HTTP exchange, project, scope decision, and finding,
//! shared by the UI, MCP server, request engine, proxy, and storage so none of
//! them can disagree about a request's destination or contents (plan §16: "one
//! canonical parser and scope-decision path per request").
//!
//! Design rules enforced here:
//!   * **Raw bytes and structured views are kept separately** and never silently
//!     rewritten (plan §13). Header order and casing are preserved exactly
//!     (plan §6.1 item 3) — we never alphabetize or canonicalize.
//!   * **One URL parser.** All host/port/path/scope decisions go through
//!     [`HttpRequest::parsed_url`] (the `url` crate), so a smuggled or malformed
//!     target cannot be read two ways.
//!   * Every exchange records its [`Source`] and the fingerprint profile used,
//!     so all automated traffic is attributable (plan §16).

use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use url::Url;

// ---------------------------------------------------------------------------
// Identifiers
// ---------------------------------------------------------------------------

macro_rules! id_newtype {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        pub struct $name(pub i64);

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{}", self.0)
            }
        }
        impl From<i64> for $name {
            fn from(v: i64) -> Self { $name(v) }
        }
    };
}

id_newtype!(
    /// Primary key of a stored [`HttpExchange`].
    ExchangeId
);
id_newtype!(
    /// Primary key of a [`Project`].
    ProjectId
);
id_newtype!(
    /// Primary key of a [`Finding`].
    FindingId
);
id_newtype!(
    /// Primary key of a [`Task`].
    TaskId
);

// ---------------------------------------------------------------------------
// HTTP primitives
// ---------------------------------------------------------------------------

/// Wire protocol version. Kept explicit because the HTTP/2 fingerprint differs
/// from HTTP/1.1 (plan §6.1 item 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HttpVersion {
    Http10,
    #[default]
    Http11,
    H2,
    H3,
}

impl HttpVersion {
    pub fn wire_token(self) -> &'static str {
        match self {
            HttpVersion::Http10 => "HTTP/1.0",
            HttpVersion::Http11 => "HTTP/1.1",
            HttpVersion::H2 => "HTTP/2",
            HttpVersion::H3 => "HTTP/3",
        }
    }
}

/// Where an exchange came from. Every exchange carries this so automated traffic
/// is attributable and scope/rate policy can be applied per origin (plan §16).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// Organic browser traffic captured at the browser layer (fingerprint-true).
    Browser,
    /// Replay/Repeater surface.
    Replay,
    /// Automate/Intruder fuzzing campaigns.
    Automate,
    /// Passive or active scanner.
    Scanner,
    /// Crawler/discovery.
    Crawler,
    /// The optional external-client MITM proxy (fingerprint-changing).
    Proxy,
    /// Imported from a Burp/Caido project or file.
    Import,
    /// Issued via the MCP server.
    Mcp,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Browser => "browser",
            Source::Replay => "replay",
            Source::Automate => "automate",
            Source::Scanner => "scanner",
            Source::Crawler => "crawler",
            Source::Proxy => "proxy",
            Source::Import => "import",
            Source::Mcp => "mcp",
        }
    }
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single header, preserving the exact name casing seen/sent on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    pub name: String,
    pub value: String,
}

impl Header {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Header {
            name: name.into(),
            value: value.into(),
        }
    }
}

/// An ordered list of headers that preserves order, casing, and duplicates
/// (plan §6.1 item 3: "preserves exact order and casing on the wire and never
/// alphabetizes/normalizes outbound").
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderList(pub Vec<Header>);

impl HeaderList {
    pub fn new() -> Self {
        HeaderList(Vec::new())
    }

    pub fn push(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.0.push(Header::new(name, value));
    }

    /// Replace every existing header matching `name` (case-insensitively) with
    /// a single entry `(name, value)`, or append if none was present.
    /// Drop every header with this name, returning how many were removed.
    ///
    /// Exists so a probe that changes a request's *framing* — clearing the body
    /// for a TRACE/OPTIONS/HEAD probe — can drop the `Content-Length` /
    /// `Transfer-Encoding` the base request carried. `prepare_request` only fills
    /// a `Content-Length` when one is absent, so a stale one otherwise survives
    /// onto a body-less probe: the request declares N bytes and sends none,
    /// which a stateful target answers with a desync or a 400.
    pub fn remove_all(&mut self, name: &str) -> usize {
        let before = self.0.len();
        self.0.retain(|h| !h.name.eq_ignore_ascii_case(name));
        before - self.0.len()
    }

    pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let name = name.into();
        let value = value.into();
        let mut replaced = false;
        self.0.retain_mut(|h| {
            if h.name.eq_ignore_ascii_case(&name) {
                if !replaced {
                    h.name = name.clone();
                    h.value = value.clone();
                    replaced = true;
                    true
                } else {
                    false
                }
            } else {
                true
            }
        });
        if !replaced {
            self.0.push(Header::new(name, value));
        }
    }

    /// First value for `name`, matched case-insensitively (HTTP header names are
    /// case-insensitive even though we preserve the original casing).
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    }

    /// Every value for `name` (headers may legitimately repeat).
    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.0
            .iter()
            .filter(move |h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    }

    pub fn iter(&self) -> std::slice::Iter<'_, Header> {
        self.0.iter()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// A message body. Stored as raw bytes; serialized as base64 so arbitrary binary
/// survives JSON round-trips without being rewritten.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Body(#[serde(with = "b64")] pub Vec<u8>);

impl Body {
    pub fn empty() -> Self {
        Body(Vec::new())
    }

    pub fn from_bytes(b: impl Into<Vec<u8>>) -> Self {
        Body(b.into())
    }

    pub fn from_text(s: impl Into<String>) -> Self {
        Body(s.into().into_bytes())
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Lossy UTF-8 view for text matching and display.
    pub fn as_text(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.0)
    }
}

/// base64 (de)serialization for [`Body`].
mod b64 {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        STANDARD
            .decode(s.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}

/// An HTTP request as captured or constructed. `url` is absolute so scope and
/// host/port derive from one place.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequest {
    /// Method token. A `String` (not an enum) so custom/approved and malformed
    /// methods for smuggling tests round-trip exactly (plan §10 method matrix).
    pub method: String,
    /// Absolute request URL.
    pub url: String,
    pub version: HttpVersion,
    pub headers: HeaderList,
    pub body: Body,
}

impl HttpRequest {
    pub fn get(url: impl Into<String>) -> Self {
        HttpRequest {
            method: "GET".to_string(),
            url: url.into(),
            version: HttpVersion::Http11,
            headers: HeaderList::new(),
            body: Body::empty(),
        }
    }

    /// Parse the absolute URL through the one canonical parser.
    pub fn parsed_url(&self) -> Option<Url> {
        Url::parse(&self.url).ok()
    }

    pub fn host(&self) -> Option<String> {
        self.parsed_url()
            .and_then(|u| u.host_str().map(|s| s.to_string()))
    }

    /// Port, falling back to the scheme's default (443 for https, 80 for http).
    pub fn port(&self) -> Option<u16> {
        self.parsed_url().and_then(|u| u.port_or_known_default())
    }

    pub fn scheme(&self) -> Option<String> {
        self.parsed_url().map(|u| u.scheme().to_string())
    }

    pub fn path(&self) -> String {
        self.parsed_url()
            .map(|u| u.path().to_string())
            .unwrap_or_default()
    }

    /// Resolve this request's URL against a redirect `Location` (absolute,
    /// scheme-relative, origin-relative, or path-relative), returning the next
    /// absolute URL, or `None` if either cannot be parsed. The caller must still
    /// re-check the result against scope before sending it.
    pub fn resolve_redirect(&self, location: &str) -> Option<String> {
        resolve_redirect(&self.url, location)
    }

    pub fn query(&self) -> Option<String> {
        self.parsed_url()
            .and_then(|u| u.query().map(|s| s.to_string()))
    }

    /// File extension of the last path segment, **including the leading dot**
    /// (so it matches Caido/HTTPQL `req.ext.eq:".js"`). `None` if there is none.
    pub fn extension(&self) -> Option<String> {
        let path = self.path();
        let last = path.rsplit('/').next()?;
        let dot = last.rfind('.')?;
        if dot == 0 {
            return None; // dotfile, no extension
        }
        Some(last[dot..].to_ascii_lowercase())
    }

    /// Origin-form target (path + query) for the request line.
    pub fn request_target(&self) -> String {
        match (self.parsed_url(), self.query()) {
            (Some(u), _) => {
                let mut t = u.path().to_string();
                if let Some(q) = u.query() {
                    t.push('?');
                    t.push_str(q);
                }
                t
            }
            (None, _) => self.url.clone(),
        }
    }

    /// Reconstruct the raw request as text (request line + headers + blank line +
    /// body). Lossy for non-UTF-8 bodies; used for `req.raw` matching and display.
    pub fn raw(&self) -> String {
        let mut out = String::new();
        out.push_str(&self.method);
        out.push(' ');
        out.push_str(&self.request_target());
        out.push(' ');
        out.push_str(self.version.wire_token());
        out.push_str("\r\n");
        for h in self.headers.iter() {
            out.push_str(&h.name);
            out.push_str(": ");
            out.push_str(&h.value);
            out.push_str("\r\n");
        }
        out.push_str("\r\n");
        out.push_str(&self.body.as_text());
        out
    }
}

/// An HTTP response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpResponse {
    pub status: u16,
    pub version: HttpVersion,
    pub reason: Option<String>,
    pub headers: HeaderList,
    pub body: Body,
}

impl HttpResponse {
    pub fn raw(&self) -> String {
        let mut out = String::new();
        out.push_str(self.version.wire_token());
        out.push(' ');
        out.push_str(&self.status.to_string());
        if let Some(r) = &self.reason {
            out.push(' ');
            out.push_str(r);
        }
        out.push_str("\r\n");
        for h in self.headers.iter() {
            out.push_str(&h.name);
            out.push_str(": ");
            out.push_str(&h.value);
            out.push_str("\r\n");
        }
        out.push_str("\r\n");
        out.push_str(&self.body.as_text());
        out
    }
}

/// Per-exchange timing in milliseconds from send start.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timings {
    /// Unix epoch millis when the request was sent.
    pub started_at_ms: i64,
    /// Round-trip time: send start → last response byte, in ms.
    pub roundtrip_ms: i64,
}

/// The decision made by the scope engine for an exchange's destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeDecision {
    /// In scope: tools may send here.
    InScope,
    /// Explicitly excluded or not matched by any include rule.
    OutOfScope,
    /// Blocked by an SSRF/safety guard (loopback, link-local, metadata).
    Blocked,
}

impl ScopeDecision {
    pub fn is_sendable(self) -> bool {
        matches!(self, ScopeDecision::InScope)
    }
    pub fn as_str(self) -> &'static str {
        match self {
            ScopeDecision::InScope => "in_scope",
            ScopeDecision::OutOfScope => "out_of_scope",
            ScopeDecision::Blocked => "blocked",
        }
    }
}

/// A full request/response exchange — the central record in Camio.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpExchange {
    /// Assigned by the store; `0` before persistence.
    pub id: ExchangeId,
    pub request: HttpRequest,
    pub response: Option<HttpResponse>,
    pub timings: Option<Timings>,
    pub source: Source,
    pub scope: Option<ScopeDecision>,
    /// Name of the [`crate::FingerprintProfile`] used to send this exchange, so
    /// a tester can prove what fingerprint any request went out on (plan §16).
    pub fingerprint_used: Option<String>,
    /// Unix epoch millis when this exchange was recorded.
    pub created_at_ms: i64,
    /// Optional free-text note.
    pub note: Option<String>,
}

impl HttpExchange {
    pub fn new(request: HttpRequest, source: Source) -> Self {
        HttpExchange {
            id: ExchangeId(0),
            request,
            response: None,
            timings: None,
            source,
            scope: None,
            fingerprint_used: None,
            created_at_ms: 0,
            note: None,
        }
    }

    pub fn with_response(mut self, response: HttpResponse) -> Self {
        self.response = Some(response);
        self
    }
}

// ---------------------------------------------------------------------------
// Project, findings, tasks
// ---------------------------------------------------------------------------

/// A testing project (plan §13). Owns targets, scope, profiles, history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Project {
    pub id: ProjectId,
    pub name: String,
    /// Name of the attached browser/fingerprint profile, if any.
    pub profile: Option<String>,
    pub created_at_ms: i64,
}

/// A discovered or declared target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub scheme: String,
}

/// Finding severity (plan §8 Scan row).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    /// Parse a severity token (case-insensitive). `None` if unrecognized.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" => Some(Severity::Critical),
            _ => None,
        }
    }
}

/// Finding confidence.
///
/// Ordered strongest-last so `<`/`>` compare by strength and a merge can promote
/// the weaker of two findings for the same host and title (see
/// `camio_scan::upsert`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Tentative,
    Firm,
    Certain,
}

/// Resolve a redirect `Location` against the URL it came from (absolute,
/// scheme-relative, origin-relative, or path-relative), returning the next
/// absolute URL or `None`. Shared by every Replay/send path so redirect
/// following behaves identically; callers re-check the result against scope.
pub fn resolve_redirect(base: &str, location: &str) -> Option<String> {
    let base = Url::parse(base).ok()?;
    base.join(location.trim()).ok().map(|u| u.to_string())
}

/// A security finding with evidence linking back to exchanges (plan §8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: FindingId,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    /// Markdown notes / description.
    pub detail: String,
    /// Exchanges that are evidence for this finding.
    pub evidence: Vec<ExchangeId>,
    pub created_at_ms: i64,
    /// Stable, kebab-case id of the check that produced this finding (e.g.
    /// `reflected-xss`, `http-method-audit`). Used as the report/SARIF `ruleId`
    /// and as a stable key for cross-run deduplication (plan §4.1, §F14). Added
    /// additively: older stored findings decode with `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
}

impl Finding {
    /// Set this finding's producing-check id (its report/SARIF `ruleId`).
    #[must_use]
    pub fn with_rule(mut self, rule: impl Into<String>) -> Self {
        self.rule = Some(rule.into());
        self
    }
}

impl Finding {
    /// Rank this finding from a CVSS v3.1 vector: parse it, set
    /// [`Finding::severity`] from the base score, and append the vector + score
    /// to [`Finding::detail`] so the rating is auditable. Returns the numeric
    /// base score, or [`CvssError`](crate::cvss::CvssError) for an invalid vector.
    pub fn apply_cvss(&mut self, vector: &str) -> Result<f64, crate::cvss::CvssError> {
        let cvss = crate::cvss::Cvss::parse(vector)?;
        self.severity = cvss.severity;
        // Record the provenance of the severity (once).
        if !self.detail.contains("CVSS:3.") {
            if !self.detail.is_empty() {
                self.detail.push_str("\n\n");
            }
            self.detail.push_str(&format!(
                "{} = {:.1} ({})",
                cvss.vector,
                cvss.base_score,
                cvss.severity.as_str()
            ));
        }
        Ok(cvss.base_score)
    }

    /// Builder form of [`Finding::apply_cvss`] that leaves the severity unchanged
    /// if `vector` is not a valid CVSS string (ergonomic during construction).
    #[must_use]
    pub fn with_cvss(mut self, vector: &str) -> Self {
        // The builder contract is "leave the severity unchanged if the vector
        // is not a valid CVSS string" — ignoring the error *is* the documented
        // behaviour, and the alternative (panicking, or forcing every caller to
        // handle a parse error) would be worse for a convenience constructor.
        // audit-allow: B5
        let _ = self.apply_cvss(vector);
        self
    }
}

#[cfg(test)]
mod finding_cvss_tests {
    use super::*;

    fn sample() -> Finding {
        Finding {
            id: FindingId(1),
            title: "SQL injection".into(),
            severity: Severity::Info,
            confidence: Confidence::Tentative,
            detail: "parameter id".into(),
            evidence: vec![],
            created_at_ms: 0,
            rule: None,
        }
    }

    #[test]
    fn apply_cvss_sets_severity_and_records_score() {
        let mut f = sample();
        let score = f
            .apply_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
            .unwrap();
        assert!((score - 9.8).abs() < 1e-9);
        assert_eq!(f.severity, Severity::Critical);
        assert!(f.detail.contains("9.8"));
        assert!(f.detail.contains("parameter id")); // original detail preserved
    }

    #[test]
    fn with_cvss_ignores_a_bad_vector() {
        let f = sample().with_cvss("not-a-vector");
        assert_eq!(f.severity, Severity::Info); // unchanged
    }

    #[test]
    fn apply_cvss_does_not_duplicate_the_note() {
        let mut f = sample();
        f.apply_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")
            .unwrap();
        let once = f.detail.clone();
        f.apply_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")
            .unwrap();
        assert_eq!(f.detail, once, "the vector note must not be appended twice");
    }
}

/// Lifecycle state of a long-running task (plan §11: "Long tasks return IDs with
/// status/cancel/results"; plan §4.2 lists the full persisted set and requires
/// validated transitions between them).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    /// Accepted, not yet started (queued behind other work).
    Queued,
    /// Created and waiting for the operator's approval before it may run.
    AwaitingApproval,
    /// Started in-process (kept as the alias of `Queued` the runtime used
    /// first, so old records stay valid).
    Pending,
    /// Executing.
    Running,
    /// Suspended at a real checkpoint. Pause is only exposed where the
    /// underlying work can actually resume (plan §4.2).
    Paused,
    /// Cancellation requested; the job is winding down cooperatively.
    Cancelling,
    /// Stopped by the operator before doing further work.
    Cancelled,
    /// Finished successfully.
    Completed,
    /// Finished with an error.
    Failed,
    /// Found still non-terminal after a restart; its work did not complete
    /// and is not blindly replayed (plan §4.2 restart reconciliation).
    Interrupted,
}

impl TaskState {
    pub fn as_str(self) -> &'static str {
        match self {
            TaskState::Queued => "queued",
            TaskState::AwaitingApproval => "awaiting_approval",
            TaskState::Pending => "pending",
            TaskState::Running => "running",
            TaskState::Paused => "paused",
            TaskState::Cancelling => "cancelling",
            TaskState::Completed => "completed",
            TaskState::Cancelled => "cancelled",
            TaskState::Failed => "failed",
            TaskState::Interrupted => "interrupted",
        }
    }

    /// Parse a stored/CLI state name. Accepts `-` and space as separators so
    /// operator-facing names match the serde spelling.
    pub fn parse(s: &str) -> Option<Self> {
        match s
            .trim()
            .to_ascii_lowercase()
            .replace(['-', ' '], "_")
            .as_str()
        {
            "queued" => Some(TaskState::Queued),
            "awaiting_approval" => Some(TaskState::AwaitingApproval),
            "pending" => Some(TaskState::Pending),
            "running" => Some(TaskState::Running),
            "paused" => Some(TaskState::Paused),
            "cancelling" => Some(TaskState::Cancelling),
            "completed" => Some(TaskState::Completed),
            "cancelled" => Some(TaskState::Cancelled),
            "failed" => Some(TaskState::Failed),
            "interrupted" => Some(TaskState::Interrupted),
            _ => None,
        }
    }

    /// Whether this is a terminal state (no further transitions).
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            TaskState::Completed
                | TaskState::Cancelled
                | TaskState::Failed
                | TaskState::Interrupted
        )
    }

    /// Whether `self -> next` is a valid lifecycle transition (plan §4.2).
    /// Terminal states never move, and no path skips the cancelling wind-down.
    pub fn can_transition_to(self, next: TaskState) -> bool {
        use TaskState::*;
        match self {
            Queued | Pending => matches!(
                next,
                AwaitingApproval | Running | Cancelling | Cancelled | Failed | Interrupted
            ),
            AwaitingApproval => matches!(
                next,
                Queued | Running | Cancelling | Cancelled | Failed | Interrupted
            ),
            Running => matches!(
                next,
                Paused | Cancelling | Completed | Cancelled | Failed | Interrupted
            ),
            Paused => matches!(
                next,
                Running | Cancelling | Cancelled | Failed | Interrupted
            ),
            Cancelling => matches!(next, Cancelled | Completed | Failed | Interrupted),
            Completed | Cancelled | Failed | Interrupted => false,
        }
    }
}

impl std::fmt::Display for TaskState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A bounded, cancellable unit of automated work (crawl, campaign, scan).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Task {
    pub id: TaskId,
    pub kind: String,
    pub state: TaskState,
    /// Requests issued so far (for budget display, plan §10).
    pub requests_sent: u64,
    /// Request budget ceiling; `None` = unbounded (discouraged).
    pub request_budget: Option<u64>,
    pub created_at_ms: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request() -> HttpRequest {
        let mut req = HttpRequest::get("https://example.com:8443/app/login.PHP?next=/home");
        req.headers.push("Host", "example.com:8443");
        req.headers.push("User-Agent", "Mozilla/5.0");
        req.headers.push("X-Custom", "one");
        req.headers.push("X-Custom", "two");
        req
    }

    #[test]
    fn url_parts_derive_from_one_parser() {
        let r = sample_request();
        assert_eq!(r.host().as_deref(), Some("example.com"));
        assert_eq!(r.port(), Some(8443));
        assert_eq!(r.scheme().as_deref(), Some("https"));
        assert_eq!(r.path(), "/app/login.PHP");
        assert_eq!(r.query().as_deref(), Some("next=/home"));
    }

    #[test]
    fn extension_includes_dot_and_lowercases() {
        let r = sample_request();
        assert_eq!(r.extension().as_deref(), Some(".php"));
        // No extension for a directory path.
        let r2 = HttpRequest::get("https://x.test/a/b/");
        assert_eq!(r2.extension(), None);
        // Dotfiles are not extensions.
        let r3 = HttpRequest::get("https://x.test/.env");
        assert_eq!(r3.extension(), None);
    }

    #[test]
    fn default_port_falls_back_to_scheme() {
        let r = HttpRequest::get("https://x.test/");
        assert_eq!(r.port(), Some(443));
        let r = HttpRequest::get("http://x.test/");
        assert_eq!(r.port(), Some(80));
    }

    #[test]
    fn headers_preserve_order_casing_and_duplicates() {
        let r = sample_request();
        // Case-insensitive lookup, original casing preserved in storage.
        assert_eq!(r.headers.get("user-agent"), Some("Mozilla/5.0"));
        assert_eq!(r.headers.0[1].name, "User-Agent");
        // Duplicate headers both retained, in order.
        let all: Vec<_> = r.headers.get_all("X-Custom").collect();
        assert_eq!(all, vec!["one", "two"]);
    }

    #[test]
    fn raw_request_has_request_line_and_blank_line() {
        let r = sample_request();
        let raw = r.raw();
        assert!(raw.starts_with("GET /app/login.PHP?next=/home HTTP/1.1\r\n"));
        assert!(raw.contains("\r\nUser-Agent: Mozilla/5.0\r\n"));
        assert!(raw.contains("\r\n\r\n"));
    }

    #[test]
    fn body_base64_roundtrips_binary() {
        let body = Body::from_bytes(vec![0u8, 159, 146, 150, 255]);
        let s = serde_json::to_string(&body).unwrap();
        // Non-UTF8 bytes must survive as base64, not be mangled.
        let back: Body = serde_json::from_str(&s).unwrap();
        assert_eq!(body, back);
    }

    #[test]
    fn exchange_roundtrips_json() {
        let ex = HttpExchange::new(sample_request(), Source::Replay);
        let s = serde_json::to_string(&ex).unwrap();
        let back: HttpExchange = serde_json::from_str(&s).unwrap();
        assert_eq!(ex, back);
    }
}
