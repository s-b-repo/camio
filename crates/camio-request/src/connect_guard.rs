//! Connect-time destination enforcement — closing the DNS-rebinding TOCTOU
//! window (plan §F02, §4.3).
//!
//! # Why this module exists
//!
//! [`Scope::decide`](camio_core::Scope::decide) reasons about a **hostname**. It
//! is the right unit of scope for an operator (include/exclude rules name hosts)
//! and it already refuses loopback/private/link-local/metadata *literals* and
//! internal names (plan §16: "reject loopback, link-local, metadata, and
//! out-of-scope destinations unless explicitly allowed in a lab profile").
//!
//! It cannot reason about what a hostname *resolves to*, and that is exactly
//! the hole a rebinding attack lives in:
//!
//! 1. Camio asks "is `rebind.example` in scope?" — yes, it is a public name the
//!    operator authorized.
//! 2. The request is queued. Nothing has been connected to yet.
//! 3. Between the decision and the `connect()`, the name's DNS answer flips to
//!    `127.0.0.1` (or `169.254.169.254`, or the Kubernetes API). An attacker who
//!    controls the name's zone — or a resolver an attacker can race — chooses
//!    the target of an *authorized* request.
//! 4. The transport calls `getaddrinfo()` itself, gets the private address, and
//!    connects. The scope decision never saw that address.
//!
//! This is a time-of-check/time-of-use gap: the check and the connection
//! resolve the same name at two different moments. [`ConnectGuard`] closes it by
//! doing the three things that make the gap meaningful again:
//!
//! * **Resolve immediately before connecting** — the resolution the guard
//!   validates is the one the connection uses, not one taken seconds earlier.
//! * **Decide every resolved address**, not the hostname. A private, loopback,
//!   link-local or metadata address is refused *even when the hostname was in
//!   scope*, because the address — not the name — is what the packets actually
//!   reach. The guard is applied through the same predicates
//!   [`Scope::decide`](camio_core::Scope::decide) uses
//!   ([`is_guarded_ip`](camio_core::scope::is_guarded_ip),
//!   [`is_metadata_ip`](camio_core::scope::is_metadata_ip)), so the two paths
//!   cannot drift apart, and the lab opt-ins
//!   ([`Scope::allow_private`](camio_core::Scope::allow_private) /
//!   [`Scope::allow_metadata`](camio_core::Scope::allow_metadata)) are honoured
//!   identically.
//! * **Return the validated addresses so the caller can pin them.** A guard
//!   that validates and then lets the transport re-resolve is theatre: the
//!   transport could pick a different answer than the one checked.
//!   [`ValidatedTarget`] carries the exact addresses that were checked so the
//!   caller hands *those* to the transport (see
//!   [`ValidatedTarget::socket_addrs`]). The address checked is the address
//!   connected to.
//!
//! # What the guard is not
//!
//! Include/exclude rules stay a **hostname-level** concept, deliberately. A
//! scope whose include rule is `req.host.cont:"target.example"` must not be
//! re-evaluated against `93.184.216.34`: almost every public hostname would be
//! refused, because an IP literal matches no `req.host` rule. So the hostname is
//! decided once, in full, through [`Scope::decide`](camio_core::Scope::decide)
//! (SSRF guard + rules); each resolved *address* is then put through the guard
//! predicates alone, which are the part a rebinding answer must never escape.
//! An exclude rule written in terms of IP literals is therefore a rule the
//! connect guard does not re-apply — documented rather than silently assumed.
//!
//! # Offline by construction
//!
//! DNS is behind the [`HostResolver`] trait, so every decision in this module is
//! deterministic and never touches the network: tests inject a resolver that
//! answers from a fixture table. The system resolver ([`SystemResolver`]) is
//! the only piece that performs real lookups.

use std::fmt;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

use camio_core::scope::{is_guarded_ip, is_metadata_ip, Scope};
use camio_core::{
    ActionClass, HttpExchange, HttpRequest, Policy, PolicyOutcome, ScopeDecision, Source,
};

use crate::engine::RequestError;

/// Where a hostname's addresses come from.
///
/// This is the seam that makes the guard testable offline: a rebinding test is
/// just a resolver that answers `127.0.0.1` for a public name. It is also the
/// seam a future pinning transport (or a per-project resolver configuration)
/// plugs into — the guard never calls `getaddrinfo` itself.
///
/// Implemented for any `Fn(&str, u16) -> Result<Vec<IpAddr>, String>`, which is
/// the shape tests inject, and for [`SystemResolver`].
pub trait HostResolver: Send + Sync + 'static {
    /// Resolve `host` for a connection to `port`.
    ///
    /// Returns the addresses a connection would consider, in preference order.
    /// `Err` means the name could not be resolved at all. An **empty** `Ok` is a
    /// distinct case (see [`ConnectGuard::check`]: it is refused, because a
    /// destination with no address is not a destination).
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, String>;
}

impl<F> HostResolver for F
where
    F: Fn(&str, u16) -> Result<Vec<IpAddr>, String> + Send + Sync + 'static,
{
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, String> {
        self(host, port)
    }
}

/// The real resolver: `getaddrinfo` through [`ToSocketAddrs`].
///
/// Blocking by nature (a libc resolver may take seconds), so it is meant to be
/// called immediately before a connection — from the send path, not from a UI
/// event handler. Every port a request can name is reachable through this
/// resolver; there is no other resolver in the crate.
pub struct SystemResolver;

impl HostResolver for SystemResolver {
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, String> {
        (host, port)
            .to_socket_addrs()
            .map(|addrs| addrs.map(|sa| sa.ip()).collect())
            .map_err(|e| format!("{host}:{port}: {e}"))
    }
}

/// The addresses one request is allowed to connect to.
///
/// Produced by [`ConnectGuard::check`] and meant to be handed straight to the
/// transport, which is what makes the guard worth anything: these are the
/// addresses that were validated, so pinning them means the connection goes to
/// an address the scope guard actually saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTarget {
    /// The hostname exactly as the request named it (already normalized by the
    /// `url` crate: lower-case, IDNA, no brackets for IPv6).
    pub host: String,
    /// The port the connection will use (the URL's explicit port, else the
    /// scheme default).
    pub port: u16,
    /// The validated addresses, in resolver preference order.
    pub addrs: Vec<IpAddr>,
}

impl ValidatedTarget {
    /// The first address in preference order, if any.
    pub fn first(&self) -> Option<IpAddr> {
        self.addrs.first().copied()
    }

    /// The addresses as concrete connection targets, with this target's port.
    ///
    /// This is the pin: a transport that opens sockets itself (or a client that
    /// accepts a DNS override) takes these directly instead of asking the
    /// resolver again, so there is no second lookup to race.
    pub fn socket_addrs(&self) -> Vec<SocketAddr> {
        self.addrs
            .iter()
            .map(|ip| SocketAddr::new(*ip, self.port))
            .collect()
    }

    /// The request URL rewritten to name the first validated address, for a
    /// transport that can only be pinned by URL (a raw socket, a CONNECT
    /// authority, a `--resolve`-style flag).
    ///
    /// Only the authority's host changes: scheme, path, query, and fragment are
    /// preserved, and IPv6 literals are re-bracketed (that is the form a URL
    /// requires). `None` when the URL cannot be rewritten at all, which the
    /// caller must treat as a refusal rather than falling back to the hostname.
    pub fn pinned_url(&self, req: &HttpRequest) -> Option<String> {
        let ip = self.first()?;
        let mut url = req.parsed_url()?;
        // `Url::set_host` takes a bracketed IPv6 literal; a bare one is read as
        // `host:port` and rejected.
        let host = match ip {
            IpAddr::V6(_) => format!("[{ip}]"),
            IpAddr::V4(_) => ip.to_string(),
        };
        url.set_host(Some(&host)).ok()?;
        Some(url.to_string())
    }

    /// A one-line description for a status bar or audit detail.
    pub fn describe(&self) -> String {
        let addrs: Vec<String> = self.addrs.iter().map(|a| a.to_string()).collect();
        format!("{}:{} → {}", self.host, self.port, addrs.join(", "))
    }
}

impl fmt::Display for ValidatedTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.describe())
    }
}

/// A destination guard that re-resolves and re-validates at connect time.
///
/// # Order of checks (and why)
///
/// 1. **The URL must name a host and a port.** A request with neither cannot be
///    reasoned about, so it is refused rather than allowed (the same fail-closed
///    rule [`Scope::decide`](camio_core::Scope::decide) applies to an exchange
///    with no parseable host).
/// 2. **The hostname is decided in full**, through [`Scope::decide`] — or
///    [`Policy::gate_action`] when a class/confirmation is supplied. An
///    out-of-scope or blocked hostname is refused **before any resolution
///    happens**: there is no reason to ask DNS about a destination the operator
///    never approved, and an out-of-scope name must not even be resolved (some
///    resolvers log the query, and the question itself leaks the target).
/// 3. **An IP literal is decided directly**, with no resolver call. `127.0.0.1`
///    is already an address; asking DNS for it would be a pointless lookup.
/// 4. **The name is resolved, now.**
/// 5. **Every resolved address is validated.** One guarded address refuses the
///    whole request: a resolver that answers `[public, 127.0.0.1]` is a
///    rebinding setup, and letting the caller pin the "safe" entry would mean
///    the transport is still free to use the other one.
///
/// Every refusal is an error, never a silent downgrade: a guard that cannot
/// decide must not send.
pub struct ConnectGuard {
    scope: Scope,
    resolver: Box<dyn HostResolver>,
}

impl ConnectGuard {
    /// A guard over `scope` that resolves through `resolver`.
    pub fn new<R: HostResolver>(scope: Scope, resolver: R) -> Self {
        ConnectGuard {
            scope,
            resolver: Box::new(resolver),
        }
    }

    /// A guard over `scope` using the real system resolver.
    pub fn with_system_resolver(scope: Scope) -> Self {
        ConnectGuard::new(scope, SystemResolver)
    }

    /// The scope this guard enforces.
    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    /// Validate a request's destination and return the addresses to pin.
    ///
    /// Scope-only: the hostname is decided through [`Scope::decide`] and every
    /// resolved address through the guard predicates. See
    /// [`check_with_policy`](Self::check_with_policy) for the variant that also
    /// gates the action class.
    pub fn check(&self, req: &HttpRequest) -> Result<ValidatedTarget, RequestError> {
        self.enforce(req, None)
    }

    /// [`check`](Self::check) plus the action-class policy gate.
    ///
    /// The [`Policy`] is applied to the *hostname* first — it is the same
    /// `gate_action` every other entry point calls, so a guarded send cannot
    /// bypass class enablement, the confirmation requirement, or the
    /// explicit-targets rule (plan §4.3). The per-address guard then runs
    /// regardless, because the policy engine can only see the host: a denied
    /// action is refused before any DNS, and an allowed one is still re-checked
    /// against the addresses it actually resolves to.
    pub fn check_with_policy(
        &self,
        req: &HttpRequest,
        policy: &Policy,
        class: ActionClass,
        confirmed: bool,
    ) -> Result<ValidatedTarget, RequestError> {
        self.enforce(req, Some((policy, class, confirmed)))
    }

    fn enforce(
        &self,
        req: &HttpRequest,
        gate: Option<(&Policy, ActionClass, bool)>,
    ) -> Result<ValidatedTarget, RequestError> {
        let url = req
            .parsed_url()
            .ok_or_else(|| RequestError::InvalidUrl(req.url.clone()))?;

        let host = url
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| {
                RequestError::Blocked(format!(
                    "request URL {} names no host to connect to",
                    req.url
                ))
            })?
            .to_string();

        // A scheme with no conventional port (and no explicit one) cannot be
        // connected to at all; refuse rather than guess a port.
        let port = url.port_or_known_default().ok_or_else(|| {
            RequestError::Blocked(format!(
                "request URL {} has no port for scheme `{}`",
                req.url,
                url.scheme()
            ))
        })?;

        // (2) The hostname, in full, before anything is resolved.
        let exchange = HttpExchange::new(req.clone(), Source::Replay);
        match gate {
            Some((policy, class, confirmed)) => {
                match policy.gate_action(class, &self.scope, &exchange, confirmed) {
                    PolicyOutcome::Allow => {}
                    PolicyOutcome::Deny(reason) | PolicyOutcome::NeedsConfirmation(reason) => {
                        return Err(RequestError::Blocked(reason));
                    }
                }
            }
            None => match self.scope.decide(&exchange) {
                ScopeDecision::InScope => {}
                ScopeDecision::Blocked => {
                    return Err(RequestError::Blocked(format!(
                        "hostname {host} is blocked by the SSRF/safety guard"
                    )))
                }
                ScopeDecision::OutOfScope => {
                    return Err(RequestError::Blocked(format!(
                        "hostname {host} is out of scope for this project"
                    )))
                }
            },
        }

        // (3) An IP literal needs no lookup: it *is* the address.
        if let Ok(ip) = host.parse::<IpAddr>() {
            self.validate_ip(ip, &host)?;
            return Ok(ValidatedTarget {
                host,
                port,
                addrs: vec![ip],
            });
        }

        // (4) Resolve now, immediately before the connection this guards.
        let addrs = self.resolver.resolve(&host, port).map_err(|e| {
            RequestError::Blocked(format!("hostname {host} could not be resolved: {e}"))
        })?;
        if addrs.is_empty() {
            return Err(RequestError::Blocked(format!(
                "hostname {host} resolved to no addresses"
            )));
        }

        // (5) Decide every address. One guarded address refuses the request.
        for ip in &addrs {
            self.validate_ip(*ip, &host)?;
        }

        Ok(ValidatedTarget { host, port, addrs })
    }

    /// Put one resolved address through the guard predicates.
    ///
    /// These are the same absolute checks [`Scope::decide`] applies to an IP
    /// literal host, so a rebinding answer is refused by exactly the rule that
    /// would have refused the literal. The lab opt-ins are read off the scope
    /// rather than assumed, so a lab profile that allows private destinations
    /// can still pin its loopback lab target.
    fn validate_ip(&self, ip: IpAddr, host: &str) -> Result<(), RequestError> {
        if !self.scope.allow_metadata && is_metadata_ip(ip) {
            return Err(RequestError::Blocked(format!(
                "hostname {host} resolves to {ip}, which is link-local or the cloud-metadata \
                 address; allow it explicitly for a lab profile"
            )));
        }
        if !self.scope.allow_private && is_guarded_ip(ip) {
            return Err(RequestError::Blocked(format!(
                "hostname {host} resolves to {ip}, a loopback/private/other reserved address the \
                 SSRF guard refuses (this is what a DNS-rebinding answer looks like)"
            )));
        }
        Ok(())
    }
}

impl fmt::Debug for ConnectGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The resolver is an opaque hook (and may capture fixtures), so the
        // debug view reports what matters for a decision: the scope posture.
        f.debug_struct("ConnectGuard")
            .field("allow_private", &self.scope.allow_private)
            .field("allow_metadata", &self.scope.allow_metadata)
            .field("rules", &self.scope.rules.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use camio_core::ScopeRule;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A public address in documentation space (RFC 5737). No packet ever goes
    /// to it: the resolver is a fixture table.
    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const PRIVATE: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    const METADATA: IpAddr = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));

    /// A resolver that answers from a fixture table and counts its calls, so a
    /// test can prove a refusal happened *before* any resolution.
    fn counting_resolver(
        calls: Arc<AtomicUsize>,
        fixtures: &[(&'static str, IpAddr)],
    ) -> impl Fn(&str, u16) -> Result<Vec<IpAddr>, String> + Send + Sync + 'static {
        let owned: Vec<(&'static str, IpAddr)> = fixtures.to_vec();
        move |host: &str, _port: u16| {
            calls.fetch_add(1, Ordering::SeqCst);
            owned
                .iter()
                .find(|(h, _)| *h == host)
                .map(|(_, ip)| vec![*ip])
                .ok_or_else(|| format!("no fixture for `{host}`"))
        }
    }

    fn scoped_for(host: &str) -> Scope {
        Scope::new().with_rule(ScopeRule::include(&format!(r#"req.host.cont:"{host}""#)).unwrap())
    }

    fn refused(guard: &ConnectGuard, url: &str) -> String {
        match guard.check(&HttpRequest::get(url)) {
            Err(RequestError::Blocked(msg)) => msg,
            Err(other) => panic!("expected a guard refusal, got {other:?}"),
            Ok(t) => panic!("expected a refusal for {url}, got {t:?}"),
        }
    }

    #[test]
    fn a_public_host_resolving_to_a_public_address_is_allowed() {
        let calls = Arc::new(AtomicUsize::new(0));
        let guard = ConnectGuard::new(
            scoped_for("target.example"),
            counting_resolver(calls.clone(), &[("target.example", PUBLIC)]),
        );
        let target = guard
            .check(&HttpRequest::get("https://target.example/"))
            .expect("a public host resolving to a public address must be allowed");

        // The validated addresses are what the caller pins.
        assert_eq!(target.host, "target.example");
        assert_eq!(target.port, 443);
        assert_eq!(target.addrs, vec![PUBLIC]);
        assert_eq!(target.socket_addrs(), vec![SocketAddr::new(PUBLIC, 443)]);
        // Resolution happened — immediately before the connection.
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_public_host_that_rebinds_to_loopback_is_refused() {
        // The whole point: the hostname is in scope and public, and the answer
        // is loopback. The address is what the packets reach, so this is refused.
        let calls = Arc::new(AtomicUsize::new(0));
        let guard = ConnectGuard::new(
            scoped_for("rebind.example"),
            counting_resolver(calls.clone(), &[("rebind.example", LOOPBACK)]),
        );
        let msg = refused(&guard, "https://rebind.example/admin");
        assert!(msg.contains("127.0.0.1"), "{msg}");
        assert!(msg.contains("rebind.example"), "{msg}");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_private_resolved_address_is_refused() {
        let calls = Arc::new(AtomicUsize::new(0));
        let guard = ConnectGuard::new(
            scoped_for("internal.example"),
            counting_resolver(calls.clone(), &[("internal.example", PRIVATE)]),
        );
        let msg = refused(&guard, "http://internal.example:8080/");
        assert!(msg.contains("10.0.0.5"), "{msg}");
    }

    #[test]
    fn the_metadata_address_is_named_as_such_and_needs_its_own_opt_in() {
        let calls = Arc::new(AtomicUsize::new(0));
        // Even a lab profile that allows private destinations must opt in to
        // link-local/metadata separately (plan §4.3).
        let lab = Scope::new()
            .allowing_private()
            .with_rule(ScopeRule::include(r#"req.host.cont:"rebind.example""#).unwrap());
        let guard = ConnectGuard::new(
            lab,
            counting_resolver(calls.clone(), &[("rebind.example", METADATA)]),
        );
        let msg = refused(&guard, "http://rebind.example/latest/meta-data/");
        assert!(msg.contains("169.254.169.254"), "{msg}");
        assert!(msg.contains("metadata"), "{msg}");
    }

    #[test]
    fn an_empty_resolution_is_refused() {
        // A name that resolves to nothing is not a destination: there is no
        // address to validate and nothing safe to fall back to.
        let guard = ConnectGuard::new(scoped_for("target.example"), |_host: &str, _port: u16| {
            Ok(Vec::new())
        });
        let msg = refused(&guard, "https://target.example/");
        assert!(msg.contains("no addresses"), "{msg}");
    }

    #[test]
    fn an_out_of_scope_hostname_is_refused_before_any_resolution() {
        let calls = Arc::new(AtomicUsize::new(0));
        let guard = ConnectGuard::new(
            scoped_for("target.example"),
            counting_resolver(calls.clone(), &[("other.example", PUBLIC)]),
        );
        let msg = refused(&guard, "https://other.example/");
        assert!(msg.contains("out of scope"), "{msg}");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "an out-of-scope name must not even be resolved"
        );
    }

    #[test]
    fn a_blocked_hostname_is_refused_before_any_resolution() {
        let calls = Arc::new(AtomicUsize::new(0));
        // `localhost` is guarded by name, so it never reaches the resolver.
        let guard = ConnectGuard::new(
            Scope::new().with_rule(ScopeRule::include(r#"req.host.cont:"localhost""#).unwrap()),
            counting_resolver(calls.clone(), &[]),
        );
        let msg = refused(&guard, "http://localhost:8080/");
        assert!(msg.contains("blocked"), "{msg}");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_resolver_failure_fails_closed() {
        let guard = ConnectGuard::new(scoped_for("target.example"), |_host: &str, _port: u16| {
            Result::Err("temporary failure in name resolution".to_string())
        });
        let msg = refused(&guard, "https://target.example/");
        assert!(msg.contains("could not be resolved"), "{msg}");
    }

    #[test]
    fn one_guarded_address_in_a_mixed_answer_refuses_the_request() {
        // A resolver answering `[public, loopback]` is the rebinding setup
        // itself: pinning the public entry would still leave the transport free
        // to use the other one, so the request is refused whole.
        let guard = ConnectGuard::new(scoped_for("rebind.example"), |_host: &str, _port: u16| {
            Ok(vec![PUBLIC, LOOPBACK])
        });
        let msg = refused(&guard, "https://rebind.example/");
        assert!(msg.contains("127.0.0.1"), "{msg}");
    }

    #[test]
    fn an_ip_literal_is_validated_without_resolution() {
        let calls = Arc::new(AtomicUsize::new(0));
        let resolver = counting_resolver(calls.clone(), &[]);

        // Non-lab: a loopback literal is refused by the guard, not by DNS.
        let strict = ConnectGuard::new(Scope::new(), resolver);
        let msg = refused(&strict, "http://127.0.0.1:3000/");
        assert!(msg.contains("127.0.0.1"), "{msg}");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "an IP literal needs no lookup"
        );

        // Lab: the same literal is allowed and is the pinned address.
        let lab = ConnectGuard::new(
            Scope::new()
                .allowing_private()
                .with_rule(ScopeRule::include(r#"req.host.cont:"127.0.0.1""#).unwrap()),
            |_host: &str, _port: u16| Result::Err("must not be called".to_string()),
        );
        let target = lab
            .check(&HttpRequest::get("http://127.0.0.1:3000/"))
            .expect("a lab profile may pin its loopback lab target");
        assert_eq!(target.addrs, vec![LOOPBACK]);
        assert_eq!(target.port, 3000);
    }

    #[test]
    fn a_lab_profile_may_pin_a_loopback_destination_by_name() {
        // The lab use case that must keep working: a private target reached by
        // hostname, resolved at connect time and pinned to the loopback answer.
        let guard = ConnectGuard::new(
            Scope::new()
                .allowing_private()
                .with_rule(ScopeRule::include(r#"req.host.cont:"lab.test""#).unwrap()),
            |_host: &str, _port: u16| Ok(vec![LOOPBACK]),
        );
        let target = guard
            .check(&HttpRequest::get("http://lab.test:3000/"))
            .expect("a lab profile that allows private destinations may resolve to loopback");
        assert_eq!(target.addrs, vec![LOOPBACK]);
        assert_eq!(target.socket_addrs(), vec![SocketAddr::new(LOOPBACK, 3000)]);
    }

    #[test]
    fn the_guard_predicates_are_the_ones_scope_decide_applies() {
        // The invariant that keeps the two paths from drifting: whatever the
        // scope engine decides for an IP literal, the connect guard decides for
        // that same address when a hostname resolves to it — so a rebinding
        // answer cannot slip through a rule the literal path would have applied.
        for (literal, ip) in [
            ("http://127.0.0.1/", LOOPBACK),
            ("http://10.0.0.5/", PRIVATE),
            ("http://169.254.169.254/", METADATA),
            ("http://[::1]/", IpAddr::V6(Ipv6Addr::LOCALHOST)),
        ] {
            let by_literal = Scope::new().decide(&HttpExchange::new(
                HttpRequest::get(literal),
                Source::Replay,
            ));
            assert_eq!(
                by_literal,
                ScopeDecision::Blocked,
                "`{literal}` must be blocked as a URL literal"
            );

            let guard = ConnectGuard::new(
                scoped_for("rebind.example"),
                move |_host: &str, _port: u16| Ok(vec![ip]),
            );
            let msg = refused(&guard, "http://rebind.example/");
            assert!(
                msg.contains(&ip.to_string()),
                "same address, same rule: {msg}"
            );
        }
    }

    #[test]
    fn the_policy_gate_refuses_before_any_resolution() {
        let calls = Arc::new(AtomicUsize::new(0));
        let guard = ConnectGuard::new(
            scoped_for("target.example"),
            counting_resolver(calls.clone(), &[("target.example", PUBLIC)]),
        );
        let policy = Policy::safe();
        let req = HttpRequest::get("https://target.example/");

        // Unconfirmed mutating action needs confirmation: refused, and DNS was
        // never consulted for a destination that is not going to be sent to.
        let msg = match guard.check_with_policy(&req, &policy, ActionClass::Mutating, false) {
            Err(RequestError::Blocked(msg)) => msg,
            other => panic!("expected the confirmation refusal, got {other:?}"),
        };
        assert!(msg.contains("confirmation"), "{msg}");
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // Confirmed: allowed, with the same per-address guard still applied.
        let target = guard
            .check_with_policy(&req, &policy, ActionClass::Mutating, true)
            .expect("a confirmed mutating send to a public host is allowed");
        assert_eq!(target.addrs, vec![PUBLIC]);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn the_policy_path_still_revalidates_every_resolved_address() {
        // Policy says "go", the name is in scope, and the answer is loopback.
        // The address wins: policy cannot see what a hostname resolves to.
        let policy = Policy {
            allow_active: true,
            require_confirmation: false,
            ..Policy::safe()
        };
        let guard = ConnectGuard::new(scoped_for("rebind.example"), |_host: &str, _port: u16| {
            Ok(vec![LOOPBACK])
        });
        let req = HttpRequest::get("https://rebind.example/");
        assert!(guard
            .check_with_policy(&req, &policy, ActionClass::Active, true)
            .is_err());
    }

    #[test]
    fn a_request_with_no_host_or_port_is_refused() {
        let guard = ConnectGuard::new(Scope::new(), |_host: &str, _port: u16| {
            Result::Err("must not be called".to_string())
        });
        // A destination that cannot be reasoned about is refused, never allowed:
        // whether the URL will not parse at all, names no host, or names a
        // scheme with no conventional port.
        for url in [
            "not a url",
            "http://",
            "foo:///x",
            "https://:8080/",
            "file:///etc/passwd",
        ] {
            let detail = match guard.check(&HttpRequest::get(url)) {
                Err(RequestError::Blocked(detail)) => {
                    assert!(
                        detail.contains("no host") || detail.contains("no port"),
                        "`{url}` produced: {detail}"
                    );
                    detail
                }
                // An unparseable URL is refused by the engine's own parser,
                // which is the same outcome for the caller: nothing is sent.
                Err(RequestError::InvalidUrl(bad)) => {
                    assert_eq!(bad, url);
                    bad
                }
                Err(other) => panic!("expected a refusal for `{url}`, got {other:?}"),
                Ok(t) => panic!("expected a refusal for `{url}`, got {t:?}"),
            };
            assert!(!detail.is_empty());
        }
    }

    #[test]
    fn a_validated_target_can_rewrite_the_url_for_a_pinned_transport() {
        let guard = ConnectGuard::new(
            Scope::new()
                .allowing_private()
                .with_rule(ScopeRule::include(r#"req.host.cont:"lab.test""#).unwrap()),
            |_host: &str, _port: u16| Ok(vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]),
        );
        let req = HttpRequest::get("http://lab.test:3000/a/b?q=1#frag");
        let target = guard.check(&req).expect("loopback is allowed in lab mode");
        let pinned = target.pinned_url(&req).expect("the URL can be rewritten");
        assert_eq!(pinned, "http://[::1]:3000/a/b?q=1#frag");

        // A request whose URL cannot be parsed has nothing to rewrite.
        assert!(target.pinned_url(&HttpRequest::get("not a url")).is_none());
        // The one-line description names the host, the port, and the address
        // (an IPv6 address unbracketed, as `IpAddr::Display` writes it).
        let described = target.describe();
        assert!(described.contains("lab.test"), "{described}");
        assert!(described.contains("3000"), "{described}");
        assert!(described.contains("::1"), "{described}");
        assert!(format!("{target}").contains("::1"));
    }
}
