//! `camio-request` — the fingerprint-matched request engine (plan §13 item 4).
//!
//! Tool-originated traffic (Replay, Automate, Scanner, MCP) must **not** revert
//! to a stock Rust TLS stack, whose JA3/JA4 is itself a flaggable tell
//! (plan §6.2). This crate sends such traffic through a BoringSSL-based client
//! whose TLS and HTTP/2 fingerprint is derived from — and pinned to — the same
//! [`FingerprintProfile`](camio_core::FingerprintProfile) the managed browser
//! uses, so browser and tool share one fingerprint (plan §6.3).
//!
//! * [`FingerprintSpec`] — the derived impersonation target (pure data).
//! * [`RequestEngine`] — the trait all senders implement.
//! * [`DryRunEngine`] — a no-network engine (prepares + stamps requests) that is
//!   always available and honestly reports `is_fingerprint_matched() == false`.
//! * The real impersonating backend ([`impersonate::ImpersonatingEngine`]) is
//!   compiled with the default `impersonate` feature.
//!
//! Two enforcement modules accompany the transport. Both are feature-independent
//! so the no-network build can still be reasoned about and tested (plan §F02):
//!
//! * [`connect_guard`] — re-resolves a destination immediately before
//!   connecting, refuses private/loopback/blocked addresses even when the
//!   hostname was in scope, and returns the addresses to pin (closing the
//!   DNS-rebinding TOCTOU window).
//! * [`budget`] — the shared, fail-closed per-run request/time/byte budget.
//!
//! **Parity is measured, not asserted** (plan §6.3): building from the profile
//! *targets* parity; the Phase-0 parity suite must confirm it against JA3/JA4/
//! HTTP-2 reflection endpoints.

pub mod budget;
pub mod connect_guard;
pub mod engine;
pub mod measure;
pub mod session;
pub mod snippet;
pub mod spec;

#[cfg(feature = "impersonate")]
pub mod impersonate;

pub use budget::{BudgetDimension, BudgetLedger, BudgetUsage, RunBudget, SharedBudget};
pub use connect_guard::{ConnectGuard, HostResolver, SystemResolver, ValidatedTarget};
pub use engine::{
    host_header_value, order_headers, prepare_request, DryRunEngine, RequestEngine, RequestError,
};
pub use spec::{BrowserFamily, FingerprintSpec, Http2Fingerprint};

use camio_core::FingerprintProfile;

/// Build the best available *sending* engine for a profile.
///
/// With the `impersonate` feature (default) this is the BoringSSL-backed
/// [`impersonate::ImpersonatingEngine`], which reproduces the browser's
/// fingerprint. Without it, there is no network backend and this returns
/// [`RequestError::Unavailable`] — the caller can still use [`DryRunEngine`].
pub fn matched_engine(
    profile: &FingerprintProfile,
) -> Result<Box<dyn RequestEngine>, RequestError> {
    matched_engine_with_proxy(profile, None)
}

/// Like [`matched_engine`] but routes all outbound traffic through an upstream
/// proxy (e.g. `http://127.0.0.1:8080` to chain through Burp/ZAP, or a
/// `socks5://` URL with the `socks` feature). The fingerprint is unchanged.
pub fn matched_engine_with_proxy(
    profile: &FingerprintProfile,
    upstream_proxy: Option<&str>,
) -> Result<Box<dyn RequestEngine>, RequestError> {
    let spec = FingerprintSpec::from_profile(profile);
    #[cfg(feature = "impersonate")]
    {
        let engine = impersonate::ImpersonatingEngine::new_with_proxy(spec, upstream_proxy)?;
        Ok(Box::new(engine))
    }
    #[cfg(not(feature = "impersonate"))]
    {
        // Neither value can be used without the `impersonate` feature; naming
        // them keeps the configuration readable at the call site.
        let _spec = spec;
        let _proxy = upstream_proxy;
        Err(RequestError::Unavailable(
            "built without the `impersonate` feature; use DryRunEngine".into(),
        ))
    }
}

/// Build a [`DryRunEngine`] for a profile (always available).
pub fn dry_run_engine(profile: &FingerprintProfile) -> DryRunEngine {
    DryRunEngine::new(FingerprintSpec::from_profile(profile))
}
