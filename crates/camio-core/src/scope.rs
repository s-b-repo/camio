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
        Ok(ScopeRule {
            query: Query::compile(query)?,
            include: true,
            enabled: true,
        })
    }

    pub fn exclude(query: &str) -> Result<Self, ParseError> {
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
