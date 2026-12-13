//! Scope rules and the single scope-decision path (plan §16).
//!
//! Every tool — browser capture, Replay, Automate, Scanner, MCP — asks
//! [`Scope::decide`] the same question, so they cannot disagree about whether a
//! destination is in scope. Scope rules are expressed in CamioQL, so the scope
//! editor and the query bar share one language (plan §7.1).
//!
//! An SSRF/safety guard runs **first and always wins**: loopback, link-local,
//! cloud-metadata, and private destinations are blocked unless the project is a
//! lab profile that explicitly allows them (plan §16: "reject loopback,
//! link-local, metadata, and out-of-scope destinations unless explicitly
//! allowed in a lab profile").

use crate::camioql::{ParseError, Query};
use crate::model::{HttpExchange, HttpRequest, ScopeDecision};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A single scope rule: a CamioQL query plus whether matching includes or
/// excludes the exchange.
#[derive(Debug, Clone)]
pub struct ScopeRule {
    pub query: Query,
    /// `true` = an include rule, `false` = an exclude rule.
    pub include: bool,
    pub enabled: bool,
}

impl ScopeRule {
    pub fn include(query: &str) -> Result<Self, ParseError> {
        if query.trim().is_empty() {
            return Err(ParseError {
                message: "scope include rule cannot be empty".to_string(),
            });
        }
        Ok(ScopeRule {
            query: Query::compile(query)?,
            include: true,
            enabled: true,
        })
    }

    pub fn exclude(query: &str) -> Result<Self, ParseError> {
        if query.trim().is_empty() {
            return Err(ParseError {
                message: "scope exclude rule cannot be empty".to_string(),
            });
        }
        Ok(ScopeRule {
            query: Query::compile(query)?,
            include: false,
            enabled: true,
        })
    }
}

/// An ordered set of scope rules plus the safety posture.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    pub rules: Vec<ScopeRule>,
    /// Lab mode: when `true`, the SSRF guard permits private/loopback targets.
    /// Off by default — a safe default that a lab profile opts out of.
    pub allow_private: bool,
    /// Permit link-local and the cloud-metadata address (169.254.169.254,
    /// fe80::/10). Deliberately **separate** from [`Scope::allow_private`] and
    /// off by default even in lab mode: those addresses reach the host's own
    /// infrastructure (cloud credentials, router admin panels, instance
    /// metadata), so opting in must be explicit and reviewable, never a
    /// side effect of "allow private targets".
    pub allow_metadata: bool,
}

impl Scope {
    pub fn new() -> Self {
        Scope::default()
    }

    pub fn with_rule(mut self, rule: ScopeRule) -> Self {
        self.rules.push(rule);
        self
    }

    /// Allow private/loopback/metadata destinations (lab profile only).
    pub fn allowing_private(mut self) -> Self {
        self.allow_private = true;
        self
    }

    /// Additionally allow link-local / cloud-metadata destinations. Lab mode
    /// alone does **not** un-block these — see [`Scope::allow_metadata`].
    pub fn allowing_metadata(mut self) -> Self {
        self.allow_metadata = true;
        self
    }

    /// Decide an exchange's scope. The SSRF guard is checked first and cannot be
    /// overridden by include rules.
    pub fn decide(&self, ex: &HttpExchange) -> ScopeDecision {
        // An exchange with no parseable host cannot be reasoned about at all,
        // so the guard it would have run is skipped — and the fallback below
        // ("no include rules means in scope") would then *allow* it. Fail
        // closed: an unparseable destination is blocked, never in scope. This
        // is the shape a malformed CONNECT authority or a garbled target takes.
        // An empty host fails open, not closed: the `url` crate only rejects an empty
        // authority for *special* schemes, so `foo:///x` yields
        // `host() == Some("")`, `is_guarded_host("")` is false, and the guard
        // below would be skipped entirely — leaving the fallback ("no include
        // rules means in scope") to *allow* it. Treat "no host" and "an empty
        // host" the same: the destination cannot be reasoned about.
        match ex.request.host().as_deref() {
            None | Some("") => return ScopeDecision::Blocked,
            Some(_) => {}
        }
        // Link-local and the cloud-metadata address are blocked unless the
        // project explicitly opted in with `allow_metadata` — "lab mode" alone
        // is not permission to reach the host's own infrastructure.
        if !self.allow_metadata {
            if let Some(host) = ex.request.host() {
                if is_metadata_host(&host) {
                    return ScopeDecision::Blocked;
                }
            }
        }
        if !self.allow_private {
            if let Some(host) = ex.request.host() {
                if is_guarded_host(&host) {
                    return ScopeDecision::Blocked;
                }
            }
        }
        // A request may carry a `Host` header that disagrees with its URL
        // authority — a vhost, a Host-header injection test, or, the case this
        // closes, a value produced by a *template substitution* from a previous
        // step's response. The server routes on that header, so the guard has
        // to cover it: deciding on the URL alone sends a request whose
        // destination the scope decision never saw.
        //
        // This is additive. It only newly blocks a request whose `Host` header
        // itself names a guarded destination (loopback, private, link-local,
        // metadata, an internal name) — a legitimate host-header test points at
        // an ordinary public name and is unaffected.
        if !self.allow_private {
            if let Some(header_host) = request_host_header(&ex.request) {
                if is_guarded_host(&header_host) {
                    return ScopeDecision::Blocked;
                }
            }
        }
        // Same for the metadata range: a `Host` header naming the cloud-metadata
        // address or a metadata hostname is a direct SSRF primitive.
        if !self.allow_metadata {
            if let Some(header_host) = request_host_header(&ex.request) {
                if is_metadata_host(&header_host) {
                    return ScopeDecision::Blocked;
                }
            }
        }

        let mut excluded = false;
        let mut has_include = false;
        let mut included = false;

        for rule in self.rules.iter().filter(|r| r.enabled) {
            if rule.include {
                has_include = true;
                if rule.query.matches(ex) {
                    included = true;
                }
            } else if rule.query.matches(ex) {
                excluded = true;
            }
        }

        // An explicit exclude always wins over includes.
        if excluded {
            return ScopeDecision::OutOfScope;
        }
        // With no include rules, everything not excluded is in scope (Burp-style).
        if !has_include || included {
            ScopeDecision::InScope
        } else {
            ScopeDecision::OutOfScope
        }
    }

    /// Convenience: is this exchange sendable (in scope and not blocked)?
    pub fn is_in_scope(&self, ex: &HttpExchange) -> bool {
        self.decide(ex).is_sendable()
    }

    /// Whether this scope defines explicit targets — at least one enabled
    /// include rule (plan §4.3: "Require explicit project target selection
    /// before automated network tasks; do not treat the current empty-scope
    /// public-host default as permission for discovery or scanning").
    ///
    /// Passive browser capture legitimately starts before targets are chosen
    /// (first-run flow); automated sends are the paths that must refuse.
    pub fn has_explicit_targets(&self) -> bool {
        self.rules.iter().any(|r| r.enabled && r.include)
    }
}

/// The host part of a request's `Host` header, if it carries one.
///
/// The header is `host[:port]`, so the port is stripped before the guard runs —
/// `is_guarded_host` compares names and IP literals, and `localhost:8080` must
/// match `localhost`, not a name with a colon in it. IPv6 literals in a `Host`
/// header are bracketed (`[::1]:8080`) and are unbracketed here, which is the
/// form the guard expects.
///
/// Returns `None` for a header with no host part (an empty or malformed value),
/// which the caller treats as "nothing to guard here" rather than as a reason
/// to fail a request that has none.
fn request_host_header(req: &HttpRequest) -> Option<String> {
    let raw = req.headers.get("Host")?.trim();
    if raw.is_empty() {
        return None;
    }
    // A bracketed IPv6 literal keeps its brackets in a `Host` header.
    if let Some(rest) = raw.strip_prefix('[') {
        let end = rest.find(']')?;
        return Some(rest[..end].to_string());
    }
    // `host:port` — split on the last colon so an unbracketed IPv6 literal (not
    // valid in a Host header, but not worth panicking over) is not truncated.
    match raw.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => {
            Some(host.to_string())
        }
        _ => Some(raw.to_string()),
    }
}

/// Hostnames and IPs that reach the host's own infrastructure — blocked even
/// in lab mode unless [`Scope::allow_metadata`] is set: the cloud-metadata
/// address, the whole link-local range, and the well-known metadata hostnames.
pub fn is_metadata_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    // an unparseable host is not an IP literal; the SSRF guard handles it as a
    // name. Probing is the point of the match.
    // audit-allow: B4
    if let Ok(ip) = h.parse::<IpAddr>() {
        return is_metadata_ip(ip);
    }
    let name = host.trim_end_matches('.').to_ascii_lowercase();
    name == "metadata"
        || name == "metadata.google.internal"
        || name == "metadata.goog"
        || name.ends_with(".metadata.google.internal")
        || name.ends_with(".metadata")
}

/// Whether an IP is link-local or the cloud-metadata address.
pub fn is_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(), // 169.254.0.0/16 incl. 169.254.169.254
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return false; // loopback is covered by allow_private
            }
            let seg = v6.segments();
            (seg.first().copied().unwrap_or(0) & 0xffc0) == 0xfe80 // fe80::/10
        }
    }
}

/// Hostnames that are blocked by the SSRF guard regardless of scope rules.
fn is_guarded_name(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    h == "localhost"
        || h.ends_with(".localhost")
        || h == "metadata"
        || h == "metadata.google.internal"
        || h.ends_with(".internal")
        || h.ends_with(".local")
        // The rest of the special-use names that resolve to the host's own
        // infrastructure. `mDNS` (`.local`) and the IETF-reserved `.home.arpa`
        // are the two an operator's lab most likely to hit; the corporate ones
        // are the ones a target's DNS would resolve to an internal address.
        || h.ends_with(".home.arpa")
        || h.ends_with(".lan")
        || h.ends_with(".corp")
        || h.ends_with(".intranet")
        || h.ends_with(".localdomain")
        || h == "ip6-localhost"
        || h == "ip6-loopback"
}

/// Whether a request host must be blocked by the SSRF guard: a dangerous IP
/// literal, or a known-internal hostname.
// an unparseable host is not an IP literal; it is then treated as a name.
// audit-allow: B4
pub fn is_guarded_host(host: &str) -> bool {
    // Strip IPv6 brackets if present (url::Host keeps them off, but be safe).
    let h = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = h.parse::<IpAddr>() {
        return is_guarded_ip(ip);
    }
    is_guarded_name(host)
}

/// Whether an IP address is in a range the guard blocks (loopback, private,
/// link-local incl. the 169.254.169.254 metadata address, unspecified, ULA).
pub fn is_guarded_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_guarded_v4(v4),
        IpAddr::V6(v6) => is_guarded_v6(v6),
    }
}

fn is_guarded_v4(a: Ipv4Addr) -> bool {
    a.is_loopback()            // 127.0.0.0/8
        || a.is_private()      // 10/8, 172.16/12, 192.168/16
        || a.is_link_local()   // 169.254.0.0/16 (incl. cloud metadata .169.254)
        || a.is_unspecified()  // 0.0.0.0
        || a.is_broadcast()    // 255.255.255.255
        || a.octets()[0] == 100 && (a.octets()[1] & 0xc0) == 0x40 // 100.64/10 CGNAT
}

fn is_guarded_v6(a: Ipv6Addr) -> bool {
    if a.is_loopback() || a.is_unspecified() {
        return true;
    }
    let seg = a.segments();
    // Unique local fc00::/7.
    if (seg.first().copied().unwrap_or(0) & 0xfe00) == 0xfc00 {
        return true;
    }
    // Link-local fe80::/10.
    if (seg.first().copied().unwrap_or(0) & 0xffc0) == 0xfe80 {
        return true;
    }
    // IPv4-mapped (::ffff:a.b.c.d) → apply the v4 guard to the embedded address.
    if let Some(v4) = a.to_ipv4_mapped() {
        return is_guarded_v4(v4);
    }
    // The other IPv4-in-IPv6 forms, each of which some stack or front-end will
    // actually route to the embedded IPv4 address. Checking only
    // `to_ipv4_mapped()` leaves all of these answering `InScope` for
    // `127.0.0.1`, RFC1918 and the metadata address:
    for emb in embedded_ipv4(a) {
        if is_guarded_v4(emb) {
            return true;
        }
    }
    false
}

/// The IPv4 address an IPv6 form embeds, if the form carries one that a stack
/// will route on.
///
/// Only forms with a *fixed* prefix are unwrapped, and the tail must be a
/// plausible IPv4 address, so an ordinary global IPv6 address never matches:
///
/// * `64:ff9b::/96` — NAT64, the standard way an IPv6-only network reaches an
///   IPv4-only internal host (`64:ff9b::7f00:1` *is* loopback through the
///   gateway).
/// * `2002::/16` — 6to4, which embeds the IPv4 address in bits 16..48.
/// * `2001::/32` — Teredo, which embeds the server IPv4 in the same place.
/// * `::a.b.c.d` — the deprecated IPv4-compatible form, still parsed by
///   `Ipv6Addr` and honoured by some stacks.
fn embedded_ipv4(a: Ipv6Addr) -> Vec<Ipv4Addr> {
    let seg = a.segments();
    let mut out = Vec::new();
    // NAT64 well-known prefix (RFC 6052), /96 with the IPv4 in the low 32 bits.
    if seg[0] == 0x0064
        && seg[1] == 0xff9b
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0
        && seg[5] == 0
    {
        out.push(Ipv4Addr::from(u32::from(seg[6]) << 16 | u32::from(seg[7])));
    }
    // 6to4 (RFC 3056, `2002::/16`): the IPv4 address is bits 16..48, i.e. segments
    // 1 and 2 — `2002:7f00:1::` *is* 127.0.0.1.
    if seg[0] == 0x2002 {
        out.push(Ipv4Addr::from(u32::from(seg[1]) << 16 | u32::from(seg[2])));
    }
    // Teredo (RFC 4380, `2001::/32`): the server's IPv4 address is bits 32..64,
    // i.e. segments 2 and 3 — `2001:0:7f00:1::` *is* 127.0.0.1.
    if seg[0] == 0x2001 && seg[1] == 0x0000 {
        out.push(Ipv4Addr::from(u32::from(seg[2]) << 16 | u32::from(seg[3])));
    }
    // IPv4-compatible `::a.b.c.d`: the first six segments are zero and the IPv4
    // address is in the last two. (`::ffff:a.b.c.d`, the *mapped* form, has
    // `seg[5] == 0xffff` and is handled by `to_ipv4_mapped` above, so an all-zero
    // prefix here is unambiguously the compatible form. Note that `url`
    // normalises `::127.0.0.1` to `::7f00:1`, so this case really does arise
    // from an operator typing the dotted form.)
    if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0 {
        out.push(Ipv4Addr::from(u32::from(seg[6]) << 16 | u32::from(seg[7])));
    }
    out
}

/// What kind of target input was parsed by [`normalize_target_input`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Domain,
    WildcardDomain,
    Ipv4,
    Ipv6,
    CidrV4,
    CidrV6,
    Url,
    CamioQl,
}

impl TargetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TargetKind::Domain => "domain",
            TargetKind::WildcardDomain => "wildcard_domain",
            TargetKind::Ipv4 => "ipv4",
            TargetKind::Ipv6 => "ipv6",
            TargetKind::CidrV4 => "cidr_v4",
            TargetKind::CidrV6 => "cidr_v6",
            TargetKind::Url => "url",
            TargetKind::CamioQl => "camioql",
        }
    }
}

/// Canonical scope target normalized from a plain domain, wildcard domain, IP,
/// CIDR block, URL, or raw CamioQL expression.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NormalizedTarget {
    /// Original trimmed operator input.
    pub raw: String,
    /// Detected input classification.
    pub kind: TargetKind,
    /// Boundary-safe CamioQL expression compiled into the scope rule.
    pub expression: String,
    /// Concrete seed URLs derived for automated auditing (never empty for
    /// concrete domains, IPs, URLs, or small CIDR blocks).
    pub seed_urls: Vec<String>,
    /// Concise display label for UI badges and audit task names.
    pub display_target: String,
    /// Whether this target lies in a private/loopback/internal range that
    /// requires `allow_private` to pass the SSRF guard.
    pub requires_private: bool,
    /// Whether this target lies in a link-local / cloud-metadata range that
    /// requires `allow_metadata` to pass the SSRF guard.
    pub requires_metadata: bool,
}

/// Escape a value for a double-quoted CamioQL string literal.
fn quote_camioql(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Strict DNS hostname validation (ASCII labels, no spaces/quotes/wildcards).
fn is_valid_hostname(host: &str) -> bool {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    // Reject all-numeric last label (invalid DNS TLD; IPv4 must parse as IpAddr).
    if let Some(last) = labels.last() {
        if last.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
    }
    for label in labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return false;
        }
    }
    true
}

/// Whether `input` is explicitly structured as CamioQL rather than a bare target.
pub fn looks_like_camioql(input: &str) -> bool {
    let s = input.trim();
    if s.starts_with('(') || s.starts_with("NOT ") || s.starts_with("not ") {
        return true;
    }
    for prefix in [
        "req.",
        "resp.",
        "source.",
        "source:",
        "scope.",
        "scope:",
        "host.",
        "host:",
        "preset:",
        "id.",
        "id:",
        "fingerprint.",
    ] {
        if s.starts_with(prefix) {
            return true;
        }
    }
    s.contains(" AND ") || s.contains(" OR ") || s.contains(" && ") || s.contains(" || ")
}

fn host_expression(host: &str, include_subdomains: bool, port: Option<u16>) -> String {
    let q = quote_camioql(host);
    let base = if include_subdomains {
        let like_pat = quote_camioql(&format!("%.{}", host));
        format!("(req.host.eq:{q} OR req.host.like:{like_pat})")
    } else {
        format!("req.host.eq:{q}")
    };
    match port {
        Some(p) => format!("({base} AND req.port.eq:{p})"),
        None => base,
    }
}

fn seeds_for_host(host: &str, port: Option<u16>) -> Vec<String> {
    match port {
        Some(443) => vec![format!("https://{host}/")],
        Some(80) => vec![format!("http://{host}/")],
        Some(p) => vec![
            format!("https://{host}:{p}/"),
            format!("http://{host}:{p}/"),
        ],
        None => vec![format!("https://{host}/"), format!("http://{host}/")],
    }
}

fn split_host_and_port(input: &str) -> (&str, Option<u16>) {
    // Bracketed IPv6: `[::1]:8080` or `[::1]`
    if let Some(rest) = input.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let ip = &rest[..end];
            let tail = &rest[end + 1..];
            if let Some(port_s) = tail.strip_prefix(':') {
                if let Ok(port) = port_s.parse::<u16>() {
                    if port > 0 {
                        return (ip, Some(port));
                    }
                }
            }
            return (ip, None);
        }
    }
    // Single-colon `host:port` (do not split unbracketed IPv6 which has >=2 colons).
    if input.matches(':').count() == 1 {
        if let Some((h, p_str)) = input.rsplit_once(':') {
            if !h.is_empty() {
                if let Ok(port) = p_str.parse::<u16>() {
                    if port > 0 {
                        return (h, Some(port));
                    }
                }
            }
        }
    }
    (input, None)
}

/// Normalize a plain domain (`example.com`), wildcard (`*.example.com`),
/// IPv4/IPv6 (`203.0.113.10`, `10.0.0.5:8080`, `[::1]:8080`), CIDR block
/// (`203.0.113.0/24`, `2606:4700::/32`), URL (`https://app.example.com/api`),
/// or CamioQL expression into a validated, boundary-safe scope rule and
/// concrete audit seed URLs.
///
/// Unlike raw `FreeText` fallback, this never compiles an unrecognized string
/// into a substring haystack match that would allow cross-host scope bypasses.
pub fn normalize_target_input(
    input: &str,
    include_subdomains: bool,
) -> Result<NormalizedTarget, String> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err("enter a domain, IP, CIDR, URL, or CamioQL expression".to_string());
    }
    if raw.chars().any(char::is_control) {
        return Err("target input cannot contain control characters".to_string());
    }

    // 1. Explicit CamioQL expression: preserve verbatim after validation.
    if looks_like_camioql(raw) {
        ScopeRule::include(raw).map_err(|e| format!("rule `{raw}` was not added: {e}"))?;
        let seed_urls = extract_seed_urls_from_expression(raw);
        let (requires_private, requires_metadata) = seed_urls
            .iter()
            .filter_map(|u| url::Url::parse(u).ok())
            .filter_map(|u| u.host_str().map(str::to_string))
            .fold((false, false), |(p, m), h| {
                let meta = is_metadata_host(&h);
                let priv_ = !meta && is_guarded_host(&h);
                (p || priv_, m || meta)
            });
        let display_target = seed_urls
            .first()
            .and_then(|u| url::Url::parse(u).ok())
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_else(|| raw.to_string());
        return Ok(NormalizedTarget {
            raw: raw.to_string(),
            kind: TargetKind::CamioQl,
            expression: raw.to_string(),
            seed_urls,
            display_target,
            requires_private,
            requires_metadata,
        });
    }

    // 2. Full URL (`http://...` or `https://...`).
    if raw.starts_with("http://") || raw.starts_with("https://") {
        let parsed = url::Url::parse(raw).map_err(|e| format!("invalid URL `{raw}`: {e}"))?;
        let host_raw = parsed
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| format!("URL `{raw}` has no host"))?;
        let unbracketed = host_raw.trim_start_matches('[').trim_end_matches(']');
        let is_ip = unbracketed.parse::<IpAddr>().is_ok();
        let host_for_rule = if is_ip {
            host_raw.to_string()
        } else {
            host_raw.trim_end_matches('.').to_ascii_lowercase()
        };
        let explicit_port = parsed.port();
        let sub = include_subdomains && !is_ip;
        let expression = host_expression(&host_for_rule, sub, explicit_port);
        let requires_metadata = is_metadata_host(unbracketed);
        let requires_private = !requires_metadata && is_guarded_host(unbracketed);
        let display_target = match explicit_port {
            Some(p) => format!("{host_for_rule}:{p}"),
            None => host_for_rule,
        };
        return Ok(NormalizedTarget {
            raw: raw.to_string(),
            kind: TargetKind::Url,
            expression,
            seed_urls: vec![parsed.to_string()],
            display_target,
            requires_private,
            requires_metadata,
        });
    }

    // 3. CIDR block (`ip/prefix`).
    if let Some((ip_part, prefix_part)) = raw.split_once('/') {
        let ip_clean = ip_part.trim().trim_start_matches('[').trim_end_matches(']');
        if let (Ok(ip), Ok(prefix)) = (
            ip_clean.parse::<IpAddr>(),
            prefix_part.trim().parse::<u32>(),
        ) {
            match ip {
                IpAddr::V4(v4) if prefix <= 32 => {
                    let mask = if prefix == 0 {
                        0u32
                    } else {
                        !0u32 << (32 - prefix)
                    };
                    let network_u32 = u32::from(v4) & mask;
                    let network = Ipv4Addr::from(network_u32);
                    let cidr = format!("{network}/{prefix}");
                    let expression = format!("req.host.cidr:{}", quote_camioql(&cidr));
                    let broadcast_u32 = network_u32 | !mask;
                    let broadcast = Ipv4Addr::from(broadcast_u32);
                    let requires_metadata = is_metadata_ip(IpAddr::V4(network))
                        || is_metadata_ip(IpAddr::V4(broadcast));
                    let requires_private = !requires_metadata
                        && (is_guarded_ip(IpAddr::V4(network))
                            || is_guarded_ip(IpAddr::V4(broadcast)));
                    let mut seed_urls = Vec::new();
                    if prefix == 32 {
                        seed_urls.extend(seeds_for_host(&network.to_string(), None));
                    } else if prefix >= 29 {
                        // Bounded concrete seeds for tiny subnets (<= 8 hosts).
                        let first = if prefix == 31 {
                            network_u32
                        } else {
                            network_u32.saturating_add(1)
                        };
                        let last = if prefix == 31 {
                            broadcast_u32
                        } else {
                            broadcast_u32.saturating_sub(1)
                        };
                        for addr in first..=last {
                            let h = Ipv4Addr::from(addr).to_string();
                            seed_urls.push(format!("https://{h}/"));
                            seed_urls.push(format!("http://{h}/"));
                            if seed_urls.len() >= 16 {
                                break;
                            }
                        }
                    } else {
                        // Larger subnet: seed the first usable host (.1) bounded safely.
                        let first = Ipv4Addr::from(network_u32.saturating_add(1)).to_string();
                        seed_urls.push(format!("https://{first}/"));
                        seed_urls.push(format!("http://{first}/"));
                    }
                    return Ok(NormalizedTarget {
                        raw: raw.to_string(),
                        kind: TargetKind::CidrV4,
                        expression,
                        seed_urls,
                        display_target: cidr,
                        requires_private,
                        requires_metadata,
                    });
                }
                IpAddr::V6(v6) if prefix <= 128 => {
                    let mask = if prefix == 0 {
                        0u128
                    } else {
                        !0u128 << (128 - prefix)
                    };
                    let network_u128 = u128::from(v6) & mask;
                    let network = Ipv6Addr::from(network_u128);
                    let cidr = format!("{network}/{prefix}");
                    let expression = format!("req.host.cidr:{}", quote_camioql(&cidr));
                    let requires_metadata = is_metadata_ip(IpAddr::V6(network));
                    let requires_private = !requires_metadata && is_guarded_ip(IpAddr::V6(network));
                    let host_br = format!("[{network}]");
                    let seed_urls = seeds_for_host(&host_br, None);
                    return Ok(NormalizedTarget {
                        raw: raw.to_string(),
                        kind: TargetKind::CidrV6,
                        expression,
                        seed_urls,
                        display_target: cidr,
                        requires_private,
                        requires_metadata,
                    });
                }
                _ => {
                    return Err(format!(
                        "invalid CIDR prefix `{raw}` (IPv4 must be /0..=/32, IPv6 /0..=/128)"
                    ));
                }
            }
        }
        return Err(format!(
            "target `{raw}` looks like a path or CIDR but is not a valid IP/prefix or http(s):// URL"
        ));
    }

    // 4. Plain IPv4 or IPv6 (with optional `:port`).
    let (host_part, port) = split_host_and_port(raw);
    if let Ok(ip) = host_part.parse::<IpAddr>() {
        let (kind, host_for_rule) = match ip {
            IpAddr::V4(v4) => (TargetKind::Ipv4, v4.to_string()),
            IpAddr::V6(v6) => (TargetKind::Ipv6, format!("[{v6}]")),
        };
        let expression = host_expression(&host_for_rule, false, port);
        let requires_metadata = is_metadata_ip(ip);
        let requires_private = !requires_metadata && is_guarded_ip(ip);
        let seed_urls = seeds_for_host(&host_for_rule, port);
        let display_target = match port {
            Some(p) => format!("{host_for_rule}:{p}"),
            None => host_for_rule,
        };
        return Ok(NormalizedTarget {
            raw: raw.to_string(),
            kind,
            expression,
            seed_urls,
            display_target,
            requires_private,
            requires_metadata,
        });
    }

    // 5. Wildcard domain (`*.example.com`) or plain domain (`example.com`, `example.com:8443`).
    let (wildcard, domain_raw) = if let Some(rest) = host_part.strip_prefix("*.") {
        (true, rest)
    } else {
        (false, host_part)
    };
    let domain = domain_raw.trim_end_matches('.').to_ascii_lowercase();
    if is_valid_hostname(&domain) {
        let include_subs = wildcard || include_subdomains;
        let expression = host_expression(&domain, include_subs, port);
        let requires_metadata = is_metadata_host(&domain);
        let requires_private = !requires_metadata && is_guarded_host(&domain);
        let seed_urls = seeds_for_host(&domain, port);
        let display_target = match (wildcard, port) {
            (true, Some(p)) => format!("*.{domain}:{p}"),
            (true, None) => format!("*.{domain}"),
            (false, Some(p)) => format!("{domain}:{p}"),
            (false, None) => domain,
        };
        return Ok(NormalizedTarget {
            raw: raw.to_string(),
            kind: if wildcard {
                TargetKind::WildcardDomain
            } else {
                TargetKind::Domain
            },
            expression,
            seed_urls,
            display_target,
            requires_private,
            requires_metadata,
        });
    }

    Err(format!(
        "could not parse `{raw}` as a domain, IP, CIDR, URL, or CamioQL rule (e.g. `example.com`, `*.example.com`, `203.0.113.10`, `203.0.113.0/24`, `https://example.com`, or `req.host.eq:\"example.com\"`)"
    ))
}

/// Extract concrete seed URLs from a CamioQL scope expression (such as
/// `req.host.eq:"example.com"`, `req.host.cont:"app.test"`,
/// `req.host.cidr:"203.0.113.10/32"`, or `req.url.cont:"https://..."`).
pub fn extract_seed_urls_from_expression(expr: &str) -> Vec<String> {
    let mut seeds = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut push_seed = |url: String| {
        if seen.insert(url.clone()) {
            seeds.push(url);
        }
    };

    // Detect optional `req.port.eq:<port>` constraint in the expression.
    let port: Option<u16> = extract_port_clause(expr);

    // Scan for `req.url...:"http(s)://..."`, `req.host.cidr:"..."`, and
    // `req.host.{eq|cont|like}:"..."` or `host.{eq|cont}:"..."` values.
    for (field, value) in extract_quoted_or_word_clauses(expr) {
        let f = field.to_ascii_lowercase();
        let val = value.trim();
        if val.is_empty() {
            continue;
        }
        if f.starts_with("req.url") {
            if let Ok(u) = url::Url::parse(val) {
                push_seed(u.to_string());
            }
        } else if f == "req.host.cidr" || f == "host.cidr" {
            if let Ok(norm) = normalize_target_input(val, false) {
                for s in norm.seed_urls {
                    push_seed(s);
                }
            }
        } else if f.starts_with("req.host") || f.starts_with("host.") || f == "host" {
            let candidate = val.trim_start_matches("%.").trim_start_matches('.');
            if candidate.is_empty() || candidate.contains('%') || candidate.contains('*') {
                continue;
            }
            let unbr = candidate.trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = unbr.parse::<IpAddr>() {
                let h = match ip {
                    IpAddr::V4(v4) => v4.to_string(),
                    IpAddr::V6(v6) => format!("[{v6}]"),
                };
                for s in seeds_for_host(&h, port) {
                    push_seed(s);
                }
            } else if is_valid_hostname(candidate) {
                let h = candidate.trim_end_matches('.').to_ascii_lowercase();
                for s in seeds_for_host(&h, port) {
                    push_seed(s);
                }
            }
        }
    }

    seeds
}

/// Extract concrete, in-scope seed URLs from all enabled include rules in `scope`.
pub fn extract_seed_urls_from_scope(scope: &Scope) -> Vec<String> {
    let mut seeds = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for rule in scope.rules.iter().filter(|r| r.enabled && r.include) {
        for candidate in extract_seed_urls_from_expression(rule.query.source()) {
            let ex = HttpExchange::new(HttpRequest::get(&candidate), crate::model::Source::Scanner);
            if scope.decide(&ex).is_sendable() && seen.insert(candidate.clone()) {
                seeds.push(candidate);
            }
        }
    }
    seeds
}

fn extract_port_clause(expr: &str) -> Option<u16> {
    for (field, val) in extract_quoted_or_word_clauses(expr) {
        let f = field.to_ascii_lowercase();
        if f == "req.port.eq" || f == "req.port" {
            if let Ok(p) = val.trim().parse::<u16>() {
                if p > 0 {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn extract_quoted_or_word_clauses(expr: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = expr.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // Skip whitespace and grouping delimiters.
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || matches!(bytes[i], b'(' | b')'))
        {
            i += 1;
        }
        let start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b':' | b'(' | b')' | b'"')
        {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b':' {
            // Skip past quoted strings or non-clause tokens.
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            } else {
                i += 1;
            }
            continue;
        }
        let field = expr[start..i].to_string();
        i += 1; // skip ':'
        if i >= bytes.len() {
            break;
        }
        let value = if bytes[i] == b'"' {
            i += 1;
            let mut val = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    val.push(bytes[i + 1] as char);
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    val.push(bytes[i] as char);
                    i += 1;
                }
            }
            val
        } else {
            let vstart = i;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && !matches!(bytes[i], b'(' | b')')
            {
                i += 1;
            }
            expr[vstart..i].to_string()
        };
        if !field.is_empty() && !value.is_empty() {
            out.push((field, value));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HttpRequest, Source};

    fn ex(url: &str) -> HttpExchange {
        HttpExchange::new(HttpRequest::get(url), Source::Scanner)
    }

    #[test]
    fn an_exchange_with_no_parseable_host_is_blocked_not_allowed() {
        // The guard cannot run without a host, and the fallback ("no include
        // rules means in scope") would otherwise allow it. Fail closed.
        let scope = Scope::new();
        let mut request = HttpRequest::get("not a url");
        request.url = "http://".to_string();
        let broken = HttpExchange::new(request, Source::Scanner);
        assert_eq!(scope.decide(&broken), ScopeDecision::Blocked);
        // Even an explicit include rule cannot open it.
        let scoped =
            Scope::new().with_rule(ScopeRule::include(r#"req.host.cont:"anything""#).unwrap());
        assert_eq!(scoped.decide(&broken), ScopeDecision::Blocked);
    }

    /// The special-use names that resolve to the host's own infrastructure.
    ///
    /// A target's DNS can hand back an internal address for a name the guard
    /// does not know, which is exactly how a "public" host reaches a private
    /// one. Every IETF-reserved and the common corporate suffixes are covered,
    /// so the guard does not depend on the operator knowing to omit them.
    #[test]
    fn ssrf_guard_covers_the_reserved_and_corporate_name_suffixes() {
        let scope = Scope::new();
        for host in [
            "printer.home.arpa",
            "nas.lan",
            "intranet.corp",
            "wiki.intranet",
            "box.localdomain",
            "ip6-localhost",
            "ip6-loopback",
            "service.internal",
            "thing.local",
            "metadata.google.internal",
        ] {
            let url = format!("http://{host}/");
            assert_eq!(
                scope.decide(&ex(&url)),
                ScopeDecision::Blocked,
                "`{host}` reaches host-local infrastructure and must be blocked"
            );
        }
        // An ordinary public hostname is still in scope.
        assert_eq!(
            scope.decide(&ex("http://target.example/")),
            ScopeDecision::InScope
        );
    }

    /// A request may carry a `Host` header that disagrees with its URL
    /// authority — the shape a template substitution produces when a previous
    /// step's response supplies the value. The server routes on the header, so
    /// the guard must cover it: deciding on the URL alone sends a request whose
    /// destination the scope decision never saw.
    ///
    /// This is the hole a chain/workflow/macro closes when a target-controlled
    /// value lands in a header, and it is additive — it only newly blocks a
    /// request whose `Host` *itself* names a guarded destination.
    #[test]
    fn a_forged_host_header_cannot_reach_a_guarded_destination() {
        use crate::model::{Body, HeaderList};
        let scope = Scope::new();
        let with_host = |host: &str| {
            let mut headers = HeaderList::new();
            headers.push("Host", host.to_string());
            HttpExchange::new(
                HttpRequest {
                    method: "GET".to_string(),
                    url: "https://target.example/".to_string(),
                    version: crate::model::HttpVersion::Http11,
                    headers,
                    body: Body::empty(),
                },
                Source::Automate,
            )
        };
        for host in [
            "localhost",
            "localhost:8080",
            "127.0.0.1",
            "169.254.169.254",
            "[::1]",
            "[::1]:8443",
            "metadata.google.internal",
            "nas.internal",
            "10.0.0.5",
        ] {
            assert_eq!(
                scope.decide(&with_host(host)),
                ScopeDecision::Blocked,
                "`Host: {host}` reaches host-local infrastructure and must be blocked"
            );
        }
        // A matching Host header changes nothing: the ordinary case.
        assert_eq!(
            scope.decide(&with_host("target.example")),
            ScopeDecision::InScope
        );
        // A host-header *test* value is an ordinary public name, so the
        // host-header-injection check keeps working.
        assert_eq!(
            scope.decide(&with_host("camio-evil.example")),
            ScopeDecision::InScope
        );
        // A lab profile that explicitly opted in still allows it.
        let lab = Scope::new().allowing_private();
        assert_eq!(lab.decide(&with_host("localhost")), ScopeDecision::InScope);
    }

    /// An empty authority fails closed like a missing one. The `url` crate only
    /// rejects an empty host for special schemes, so `foo:///x` parses to
    /// `host() == Some("")` — and `is_guarded_host("")` is false, so the guard
    /// would be skipped and the "no include rules means in scope" fallback would
    /// allow it.
    #[test]
    fn an_empty_host_is_blocked_not_allowed() {
        let scope = Scope::new();
        // Note `http:///path` is *not* here: the url crate parses `path` as the
        // authority, so it is a real (if odd) hostname, not an empty one.
        for url in ["http://", "foo:///x", "https://:8080/"] {
            let decision = scope.decide(&ex(url));
            assert_eq!(decision, ScopeDecision::Blocked, "`{url}` must be blocked");
        }
        // Even an explicit include rule cannot open it.
        let scoped =
            Scope::new().with_rule(ScopeRule::include(r#"req.host.cont:"anything""#).unwrap());
        assert_eq!(scoped.decide(&ex("http://")), ScopeDecision::Blocked);
    }

    /// IPv6 forms that embed a guarded IPv4 address must be blocked, not just
    /// the `::ffff:a.b.c.d` mapped form. NAT64 (`64:ff9b::/96`) is how an
    /// IPv6-only network reaches an IPv4-only internal host; 6to4 and Teredo
    /// embed the address in bits 16..48; the deprecated IPv4-compatible form is
    /// still honoured by some stacks.
    #[test]
    fn ipv6_forms_embedding_a_guarded_ipv4_are_blocked() {
        let scope = Scope::new();
        for host in [
            "64:ff9b::7f00:1",    // NAT64 → 127.0.0.1
            "64:ff9b::a00:1",     // NAT64 → 10.0.0.1
            "64:ff9b::a9fe:a9fe", // NAT64 → 169.254.169.254
            "::127.0.0.1",        // IPv4-compatible → loopback
            "::10.0.0.1",         // IPv4-compatible → private
            "2002:7f00:1::",      // 6to4 → 127.0.0.1
            "2001:0:7f00:1::",    // Teredo → 127.0.0.1
        ] {
            let decision = scope.decide(&ex(&format!("http://[{host}]/")));
            assert_eq!(
                decision,
                ScopeDecision::Blocked,
                "`[{host}]` embeds a guarded IPv4 and must be blocked"
            );
        }
        // Ordinary global IPv6 addresses stay in scope: the unwrapping must not
        // fire on addresses that merely share a prefix shape.
        assert_eq!(
            scope.decide(&ex("http://[2606:4700:4700::1111]/")),
            ScopeDecision::InScope
        );
        assert_eq!(
            scope.decide(&ex("http://[2001:db8::1]/")),
            ScopeDecision::InScope
        );
    }

    #[test]
    fn ssrf_guard_blocks_dangerous_hosts() {
        let scope = Scope::new();
        assert_eq!(
            scope.decide(&ex("http://127.0.0.1/")),
            ScopeDecision::Blocked
        );
        assert_eq!(
            scope.decide(&ex("http://localhost:8080/")),
            ScopeDecision::Blocked
        );
        assert_eq!(
            scope.decide(&ex("http://169.254.169.254/latest/meta-data/")),
            ScopeDecision::Blocked
        );
        assert_eq!(
            scope.decide(&ex("http://10.0.0.5/")),
            ScopeDecision::Blocked
        );
        assert_eq!(
            scope.decide(&ex("http://192.168.1.1/")),
            ScopeDecision::Blocked
        );
        assert_eq!(scope.decide(&ex("http://[::1]/")), ScopeDecision::Blocked);
        assert_eq!(
            scope.decide(&ex("http://metadata.google.internal/")),
            ScopeDecision::Blocked
        );
    }

    #[test]
    fn lab_profile_can_allow_private() {
        let scope = Scope::new().allowing_private();
        assert_eq!(
            scope.decide(&ex("http://127.0.0.1:3000/")),
            ScopeDecision::InScope
        );
    }

    #[test]
    fn public_host_in_scope_by_default() {
        let scope = Scope::new();
        assert_eq!(
            scope.decide(&ex("https://example.com/")),
            ScopeDecision::InScope
        );
    }

    #[test]
    fn include_rules_restrict_scope() {
        let scope =
            Scope::new().with_rule(ScopeRule::include(r#"req.host.cont:"target.test""#).unwrap());
        assert_eq!(
            scope.decide(&ex("https://target.test/a")),
            ScopeDecision::InScope
        );
        assert_eq!(
            scope.decide(&ex("https://other.test/a")),
            ScopeDecision::OutOfScope
        );
    }

    #[test]
    fn exclude_overrides_include() {
        let scope = Scope::new()
            .with_rule(ScopeRule::include(r#"req.host.cont:"target.test""#).unwrap())
            .with_rule(ScopeRule::exclude(r#"req.path.cont:"/logout""#).unwrap());
        assert_eq!(
            scope.decide(&ex("https://target.test/app")),
            ScopeDecision::InScope
        );
        assert_eq!(
            scope.decide(&ex("https://target.test/logout")),
            ScopeDecision::OutOfScope
        );
    }

    #[test]
    fn explicit_targets_are_the_include_rules() {
        let bare = Scope::new();
        assert!(!bare.has_explicit_targets());
        let included =
            Scope::new().with_rule(ScopeRule::include(r#"req.host.cont:"target.test""#).unwrap());
        assert!(included.has_explicit_targets());
        // An exclude-only scope still defines no targets.
        let excluded =
            Scope::new().with_rule(ScopeRule::exclude(r#"req.path.cont:"/logout""#).unwrap());
        assert!(!excluded.has_explicit_targets());
        // A disabled include rule does not count.
        let mut disabled = ScopeRule::include(r#"req.host.cont:"target.test""#).unwrap();
        disabled.enabled = false;
        assert!(!Scope::new().with_rule(disabled).has_explicit_targets());
    }

    #[test]
    fn metadata_and_link_local_are_blocked_even_in_lab_mode() {
        // "allow_private" is not permission to reach the host's own
        // infrastructure: the metadata address and link-local stay blocked
        // until the operator explicitly opts in.
        let lab = Scope::new().allowing_private();
        assert_eq!(
            lab.decide(&ex("http://169.254.169.254/latest/meta-data/")),
            ScopeDecision::Blocked
        );
        assert_eq!(
            lab.decide(&ex("http://metadata.google.internal/")),
            ScopeDecision::Blocked
        );
        assert_eq!(lab.decide(&ex("http://[fe80::1]/")), ScopeDecision::Blocked);
        // Loopback and RFC1918 stay allowed in lab mode.
        assert_eq!(
            lab.decide(&ex("http://127.0.0.1:3000/")),
            ScopeDecision::InScope
        );
        assert_eq!(lab.decide(&ex("http://10.1.2.3/")), ScopeDecision::InScope);
    }

    #[test]
    fn metadata_requires_an_explicit_opt_in() {
        let lab = Scope::new()
            .allowing_private()
            .allowing_metadata()
            .with_rule(ScopeRule::include(r#"req.host.cont:"169.254""#).unwrap());
        assert_eq!(
            lab.decide(&ex("http://169.254.169.254/")),
            ScopeDecision::InScope
        );
        // The opt-in is not transitive: a metadata *name* outside the approved
        // include rule is still out of scope.
        assert_eq!(
            lab.decide(&ex("http://metadata.google.internal/")),
            ScopeDecision::OutOfScope
        );
    }

    #[test]
    fn guard_beats_scope_rules() {
        // Even if an include rule matches, the SSRF guard still blocks.
        let scope = Scope::new().with_rule(ScopeRule::include("req.host.cont:127").unwrap());
        assert_eq!(
            scope.decide(&ex("http://127.0.0.1/")),
            ScopeDecision::Blocked
        );
    }
}
