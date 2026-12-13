//! Per-run budgets: requests, seconds, and bytes (plan §F02, §4.3).
//!
//! plan §4.3 asks for exactly this: *"Preview counts as exact, bounded
//! estimates, or unknown. An unknown count must not be displayed as a guaranteed
//! limit. Enforce total attempts/time/bytes independently at the execution
//! boundary."* A campaign that previews "500 requests" must actually stop at 500
//! — including what redirects, retries, and auxiliary probes add — or the preview
//! is a lie the operator relied on.
//!
//! # Where the enforcement lives
//!
//! The counter has to be at the **execution boundary** (the send path), not in
//! the planner: a planner-side count cannot see a redirect that produces three
//! more sends, nor a second tool sharing the run. So [`BudgetLedger`] is a small
//! piece of shared, thread-safe state that a send path consults **before** it
//! puts a request on the wire:
//!
//! ```rust,ignore
//! // Charge before sending: an exhausted budget must produce zero requests,
//! // never "one more because it was already in flight".
//! ledger.try_charge_request(req.body.len() as u64)?;
//! ```
//!
//! The three dimensions are independent, and all three are checked on every
//! charge: a run can be stopped by request count, by wall-clock, or by bytes.
//!
//! # Fail closed
//!
//! A budget is a safety limit, so every way of *not knowing* resolves against
//! the limit, not the request:
//!
//! * `Ok` is only ever returned when the charge fits every configured
//!   dimension. The counters are only committed once all of them pass, so a
//!   refused charge never inflates them.
//! * A poisoned lock (one panicking caller on a shared ledger) is reported as
//!   [`RequestError::BudgetExhausted`] with the
//!   [`BudgetDimension::Accounting`] reason. It is *not* silently treated as
//!   "unlimited": that would turn a panic in one task into unbounded traffic
//!   from every other.
//! * [`BudgetLedger::remaining_requests`] reports `Some(0)` rather than `None`
//!   when the ledger cannot be read, so a caller that only inspects the
//!   remaining count also stops.
//!
//! # Determinism
//!
//! The elapsed-time dimension is the only non-deterministic part, so it is a
//! plain [`Instant`] read rather than an injected clock: a budget that can be
//! faked by a test is not a budget. A `Some(0)` seconds budget refuses from the
//! first instant, which is how the seconds dimension is tested without sleeping.
//! The request and byte dimensions are pure counters.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::engine::RequestError;

/// Which limit stopped the run. Carried by [`RequestError::BudgetExhausted`]
/// so the surface that shows the error (CLI, status bar, audit detail) can name
/// the exhausted dimension instead of printing "budget exceeded".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetDimension {
    /// [`RunBudget::max_requests`].
    Requests,
    /// [`RunBudget::max_seconds`].
    Seconds,
    /// [`RunBudget::max_bytes`].
    Bytes,
    /// The ledger itself is unusable (a poisoned lock), so the charge is refused
    /// rather than permitted. Not a configured limit — the fail-closed signal.
    Accounting,
}

impl BudgetDimension {
    /// The stable machine-readable name.
    pub fn as_str(self) -> &'static str {
        match self {
            BudgetDimension::Requests => "requests",
            BudgetDimension::Seconds => "seconds",
            BudgetDimension::Bytes => "bytes",
            BudgetDimension::Accounting => "accounting",
        }
    }
}

impl fmt::Display for BudgetDimension {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a run is allowed to do.
///
/// `None` on a dimension means "no limit on this one" — the default is
/// unlimited in every dimension, because a budget is something an operator (or
/// a workflow) opts into, not a default that quietly truncates a manual Replay.
/// A limit of `0` is a real limit: it permits nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RunBudget {
    /// Maximum requests charged, counting redirects and retries.
    pub max_requests: Option<u64>,
    /// Maximum wall-clock seconds since the ledger was created.
    pub max_seconds: Option<u64>,
    /// Maximum bytes charged (request bodies at charge time; see
    /// [`BudgetLedger::record_bytes`] for response bodies).
    pub max_bytes: Option<u64>,
}

impl RunBudget {
    /// No limits at all.
    pub fn unlimited() -> Self {
        RunBudget::default()
    }

    /// A budget with all three dimensions set (the common CLI shape).
    pub fn bounded(max_requests: u64, max_seconds: u64, max_bytes: u64) -> Self {
        RunBudget {
            max_requests: Some(max_requests),
            max_seconds: Some(max_seconds),
            max_bytes: Some(max_bytes),
        }
    }

    /// Cap the number of requests.
    pub fn with_max_requests(mut self, n: u64) -> Self {
        self.max_requests = Some(n);
        self
    }

    /// Cap the wall-clock seconds.
    pub fn with_max_seconds(mut self, s: u64) -> Self {
        self.max_seconds = Some(s);
        self
    }

    /// Cap the bytes moved.
    pub fn with_max_bytes(mut self, b: u64) -> Self {
        self.max_bytes = Some(b);
        self
    }

    /// Whether any dimension is bounded at all.
    pub fn is_bounded(&self) -> bool {
        self.max_requests.is_some() || self.max_seconds.is_some() || self.max_bytes.is_some()
    }
}

/// A shareable handle to a [`BudgetLedger`].
///
/// "Shareable" is the point (plan §4.3: *shared* rates and limits across
/// simultaneous jobs): one `Arc` handed to every engine, campaign task, and
/// auxiliary probe of a run, so a campaign split across threads still stops at
/// the operator's number instead of at `n_threads × max_requests`.
pub type SharedBudget = Arc<BudgetLedger>;

/// What a run has used so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BudgetUsage {
    /// Requests charged.
    pub requests: u64,
    /// Bytes charged or recorded.
    pub bytes: u64,
    /// Wall-clock time since the ledger was created.
    pub elapsed: Duration,
}

impl fmt::Display for BudgetUsage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} requests, {} bytes in {:.3}s",
            self.requests,
            self.bytes,
            self.elapsed.as_secs_f64()
        )
    }
}

/// The live accounting state, guarded by one mutex so the three counters cannot
/// be observed or committed half-applied.
#[derive(Default)]
struct LedgerState {
    requests: u64,
    bytes: u64,
}

/// The shared, thread-safe budget for one run.
///
/// Cheap to clone behind an [`Arc`] (that is what [`SharedBudget`] is for) and
/// safe to call from many threads at once: the whole check-and-commit sequence
/// for a charge happens under one lock, so two concurrent senders can never both
/// observe "one request remaining" and both take it.
pub struct BudgetLedger {
    budget: RunBudget,
    started: Instant,
    state: Mutex<LedgerState>,
}

impl BudgetLedger {
    /// A ledger for `budget`, starting its clock now.
    pub fn new(budget: RunBudget) -> Self {
        BudgetLedger {
            budget,
            started: Instant::now(),
            state: Mutex::new(LedgerState::default()),
        }
    }

    /// [`new`](Self::new) wrapped in the shareable handle.
    pub fn shared(budget: RunBudget) -> SharedBudget {
        Arc::new(BudgetLedger::new(budget))
    }

    /// The budget being enforced (a copy — `RunBudget` is plain data).
    pub fn budget(&self) -> RunBudget {
        self.budget
    }

    /// The instant the run started, for callers that correlate with other clocks.
    pub fn started_at(&self) -> Instant {
        self.started
    }

    /// Wall-clock time used. Monotonic, so it does not jump when the system
    /// clock is adjusted.
    pub fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    /// Charge one outgoing request carrying `bytes` (the request body length,
    /// or an allowance the caller reserves for the response).
    ///
    /// Returns the usage *after* the charge. Every configured dimension is
    /// checked, and the counters are committed only when all of them pass:
    ///
    /// * over [`RunBudget::max_requests`] →
    ///   [`BudgetDimension::Requests`]
    /// * over [`RunBudget::max_seconds`] → [`BudgetDimension::Seconds`]
    /// * over [`RunBudget::max_bytes`] → [`BudgetDimension::Bytes`]
    ///
    /// Call it **before** sending. Charging after a successful send cannot stop
    /// the last request, and charging after a failed one makes a run of failures
    /// consume a budget it never used.
    pub fn try_charge_request(&self, bytes: u64) -> Result<BudgetUsage, RequestError> {
        // The time dimension is independent of the counters, so it is checked
        // first and without the lock: a run that has run out of time is refused
        // even if the counters are momentarily unreadable.
        if let Some(max) = self.budget.max_seconds {
            let elapsed = self.elapsed();
            if elapsed >= Duration::from_secs(max) {
                return Err(RequestError::budget_exhausted(
                    BudgetDimension::Seconds,
                    format!(
                        "{:.3} seconds elapsed of the {max} seconds allowed for this run",
                        elapsed.as_secs_f64()
                    ),
                ));
            }
        }

        let usage = self.usage_snapshot()?;
        let requests = usage.requests.saturating_add(1);
        let bytes_total = usage.bytes.saturating_add(bytes);

        if let Some(max) = self.budget.max_requests {
            if requests > max {
                return Err(RequestError::budget_exhausted(
                    BudgetDimension::Requests,
                    format!("{requests} would exceed the {max} requests allowed for this run"),
                ));
            }
        }
        if let Some(max) = self.budget.max_bytes {
            if bytes_total > max {
                return Err(RequestError::budget_exhausted(
                    BudgetDimension::Bytes,
                    format!(
                        "{bytes_total} bytes would exceed the {max} bytes allowed for this run"
                    ),
                ));
            }
        }

        let mut state = self
            .state
            .lock()
            .map_err(|_| self.accounting_unavailable())?;
        // Re-check under the lock: another thread may have charged since the
        // snapshot. Saturating the prospective value against the limit is what
        // keeps two concurrent senders from both taking the last request.
        let requests_now = state.requests.saturating_add(1);
        let bytes_now = state.bytes.saturating_add(bytes);
        if let Some(max) = self.budget.max_requests {
            if requests_now > max {
                return Err(RequestError::budget_exhausted(
                    BudgetDimension::Requests,
                    format!("{requests_now} would exceed the {max} requests allowed for this run"),
                ));
            }
        }
        if let Some(max) = self.budget.max_bytes {
            if bytes_now > max {
                return Err(RequestError::budget_exhausted(
                    BudgetDimension::Bytes,
                    format!("{bytes_now} bytes would exceed the {max} bytes allowed for this run"),
                ));
            }
        }
        state.requests = requests_now;
        state.bytes = bytes_now;

        Ok(BudgetUsage {
            requests: state.requests,
            bytes: state.bytes,
            elapsed: self.elapsed(),
        })
    }

    /// Record bytes that moved *after* the request was charged — normally the
    /// response body, the size nothing knows before sending.
    ///
    /// This never charges a request and never refuses the run: it only keeps the
    /// byte total honest so the *next* charge sees the real total. The request's
    /// own body is charged by [`try_charge_request`](Self::try_charge_request)
    /// and must not be double-counted here.
    ///
    /// A best-effort no-op when the ledger cannot be locked; the next charge
    /// then fails closed rather than trusting an incomplete byte total.
    pub fn record_bytes(&self, bytes: u64) {
        if let Ok(mut state) = self.state.lock() {
            state.bytes = state.bytes.saturating_add(bytes);
        }
    }

    /// Requests still available, or `None` when that dimension is unbounded.
    ///
    /// `Some(0)` when the ledger cannot be read: fail closed, so a caller that
    /// only inspects the remaining count stops too.
    pub fn remaining_requests(&self) -> Option<u64> {
        let max = self.budget.max_requests?;
        match self.state.lock() {
            Ok(state) => Some(max.saturating_sub(state.requests)),
            Err(_) => Some(0),
        }
    }

    /// Bytes still available, or `None` when that dimension is unbounded.
    ///
    /// `Some(0)` when the ledger cannot be read (see
    /// [`remaining_requests`](Self::remaining_requests)).
    pub fn remaining_bytes(&self) -> Option<u64> {
        let max = self.budget.max_bytes?;
        match self.state.lock() {
            Ok(state) => Some(max.saturating_sub(state.bytes)),
            Err(_) => Some(0),
        }
    }

    /// Whether every configured dimension is already used up.
    ///
    /// A convenience for a run loop that wants to stop before its next charge
    /// rather than treat the charge's error as control flow. Fails closed.
    pub fn is_exhausted(&self) -> bool {
        if let Some(max) = self.budget.max_seconds {
            if self.elapsed() >= Duration::from_secs(max) {
                return true;
            }
        }
        match self.state.lock() {
            Ok(state) => {
                let over_requests = self
                    .budget
                    .max_requests
                    .is_some_and(|max| state.requests >= max);
                let over_bytes = self.budget.max_bytes.is_some_and(|max| state.bytes >= max);
                over_requests || over_bytes
            }
            Err(_) => true,
        }
    }

    /// What the run has used. Reports a zeroed usage when the ledger cannot be
    /// read, because there is nothing honest to report; callers that need to
    /// *act* on the total use [`remaining_requests`](Self::remaining_requests)
    /// or a charge, both of which fail closed.
    pub fn usage(&self) -> BudgetUsage {
        let state = self.lock_or_default();
        BudgetUsage {
            requests: state.requests,
            bytes: state.bytes,
            elapsed: self.elapsed(),
        }
    }

    /// The counters plus the clock, in one locked read.
    fn usage_snapshot(&self) -> Result<BudgetUsage, RequestError> {
        let state = self
            .state
            .lock()
            .map_err(|_| self.accounting_unavailable())?;
        Ok(BudgetUsage {
            requests: state.requests,
            bytes: state.bytes,
            elapsed: self.elapsed(),
        })
    }

    /// A guard over the state that recovers the counters from a poisoned mutex.
    ///
    /// Poisoning means a caller panicked *while holding the lock*; the counters
    /// themselves are plain integers, so reading them is still correct, and
    /// treating one panicking task as "budget unavailable forever" would make a
    /// crash in one thread disable the limit for the whole run. The fail-closed
    /// decision is made by the callers that act on the value.
    fn lock_or_default(&self) -> MutexGuard<'_, LedgerState> {
        match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn accounting_unavailable(&self) -> RequestError {
        RequestError::budget_exhausted(
            BudgetDimension::Accounting,
            "the budget ledger could not be read; refusing the send rather than permitting an \
             unbounded run"
                .to_string(),
        )
    }
}

impl fmt::Debug for BudgetLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BudgetLedger")
            .field("budget", &self.budget)
            .field("usage", &self.usage())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exhausted(err: &RequestError, dimension: BudgetDimension) -> String {
        match err {
            RequestError::BudgetExhausted {
                dimension: d,
                detail,
            } => {
                assert_eq!(*d, dimension, "wrong dimension named");
                detail.clone()
            }
            other => panic!("expected a budget exhaustion, got {other:?}"),
        }
    }

    #[test]
    fn an_unlimited_ledger_never_refuses_and_reports_no_remaining() {
        let ledger = BudgetLedger::new(RunBudget::unlimited());
        assert!(!ledger.budget().is_bounded());
        assert_eq!(ledger.remaining_requests(), None);
        assert_eq!(ledger.remaining_bytes(), None);
        for i in 0..1000 {
            ledger
                .try_charge_request(i)
                .expect("an unbounded run must not be stopped");
        }
        assert_eq!(ledger.usage().requests, 1000);
        assert!(!ledger.is_exhausted());
    }

    #[test]
    fn the_request_dimension_is_named_when_it_is_exhausted() {
        let ledger = BudgetLedger::shared(RunBudget::unlimited().with_max_requests(2));
        assert_eq!(ledger.remaining_requests(), Some(2));
        assert!(ledger.try_charge_request(0).is_ok());
        assert_eq!(ledger.remaining_requests(), Some(1));
        assert!(ledger.try_charge_request(0).is_ok());
        assert_eq!(ledger.remaining_requests(), Some(0));
        let msg = exhausted(
            &ledger.try_charge_request(0).unwrap_err(),
            BudgetDimension::Requests,
        );
        // The message names the dimension and the operator's limit, so the
        // surface showing it does not have to guess.
        assert!(msg.contains("requests"), "{msg}");
        assert!(msg.contains('2'), "{msg}");
        // A refused charge does not inflate the counter, and the ledger stays
        // exhausted rather than recovering.
        assert_eq!(ledger.usage().requests, 2);
        assert!(ledger.try_charge_request(0).is_err());
        assert!(ledger.is_exhausted());
    }

    #[test]
    fn the_bytes_dimension_is_named_when_it_is_exhausted() {
        let ledger = BudgetLedger::new(RunBudget::unlimited().with_max_bytes(64));
        let msg = exhausted(
            &ledger.try_charge_request(65).unwrap_err(),
            BudgetDimension::Bytes,
        );
        assert!(msg.contains("bytes"), "{msg}");
        assert!(msg.contains("65"), "{msg}");
        assert!(msg.contains("64"), "{msg}");
        // Fitting exactly is allowed: the limit is inclusive.
        let fitting = BudgetLedger::new(RunBudget::unlimited().with_max_bytes(64));
        assert!(fitting.try_charge_request(64).is_ok());
        assert_eq!(fitting.remaining_bytes(), Some(0));
    }

    #[test]
    fn the_seconds_dimension_is_named_without_sleeping() {
        // `max_seconds = 0` refuses from the first instant — the deterministic
        // way to test a clock dimension. A budget that can be faked by a test
        // is not a budget, so this is the whole seam.
        let ledger = BudgetLedger::new(RunBudget::unlimited().with_max_seconds(0));
        let msg = exhausted(
            &ledger.try_charge_request(1).unwrap_err(),
            BudgetDimension::Seconds,
        );
        assert!(msg.contains("seconds"), "{msg}");
        assert!(ledger.is_exhausted());
        // A ledger with time still on the clock charges normally.
        let open = BudgetLedger::new(RunBudget::unlimited().with_max_seconds(60));
        assert!(open.try_charge_request(1).is_ok());
        assert!(!open.is_exhausted());
    }

    #[test]
    fn dimensions_are_checked_independently() {
        // Only requests bounded: bytes are unlimited, so a big body is fine.
        let only_requests = BudgetLedger::new(RunBudget::unlimited().with_max_requests(1));
        assert!(only_requests.try_charge_request(1 << 20).is_ok());
        // Only bytes bounded: many small requests are fine.
        let only_bytes = BudgetLedger::new(RunBudget::unlimited().with_max_bytes(3));
        assert!(only_bytes.try_charge_request(1).is_ok());
        assert!(only_bytes.try_charge_request(1).is_ok());
        assert!(only_bytes.try_charge_request(1).is_ok());
        assert!(only_bytes.try_charge_request(1).is_err());
        assert_eq!(only_bytes.usage().requests, 3);
        // And the refused request is not counted.
        assert_eq!(only_bytes.usage().bytes, 3);
    }

    #[test]
    fn a_shared_ledger_stops_every_engine_that_uses_it() {
        // The F02 requirement: one run, one budget, however many senders.
        let ledger = BudgetLedger::shared(RunBudget::unlimited().with_max_requests(1));
        let first = Arc::clone(&ledger);
        let second = Arc::clone(&ledger);

        assert!(first.try_charge_request(0).is_ok());
        // The second engine shares the same exhausted budget.
        let msg = exhausted(
            &second.try_charge_request(0).unwrap_err(),
            BudgetDimension::Requests,
        );
        assert!(msg.contains("requests"), "{msg}");
        // Both handles report the same, spent budget.
        assert_eq!(first.remaining_requests(), Some(0));
        assert_eq!(second.remaining_requests(), Some(0));
        assert_eq!(second.usage().requests, 1);
    }

    #[test]
    fn concurrent_charges_never_exceed_the_limit() {
        // The check-and-commit sequence is atomic, so N threads racing for the
        // last request cannot all win. Deterministic outcome: exactly
        // `max_requests` charges succeed.
        let max = 25u64;
        let ledger = BudgetLedger::shared(RunBudget::unlimited().with_max_requests(max));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let ledger = Arc::clone(&ledger);
            handles.push(std::thread::spawn(move || {
                let mut ok = 0u64;
                for _ in 0..max {
                    if ledger.try_charge_request(1).is_ok() {
                        ok += 1;
                    }
                }
                ok
            }));
        }
        let granted: u64 = handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert_eq!(
            granted, max,
            "exactly the budgeted number of requests may be charged, got {granted}"
        );
        assert_eq!(ledger.usage().requests, max);
    }

    #[test]
    fn response_bytes_are_recorded_without_charging_a_request() {
        let ledger = BudgetLedger::new(RunBudget::unlimited().with_max_bytes(100));
        // The request body is charged before the send.
        assert!(ledger.try_charge_request(10).is_ok());
        // The response arrives and is recorded after — no second request.
        ledger.record_bytes(40);
        assert_eq!(ledger.usage().bytes, 50);
        assert_eq!(ledger.usage().requests, 1);
        assert_eq!(ledger.remaining_bytes(), Some(50));
        // The next charge sees the real total and is refused.
        assert!(matches!(
            ledger.try_charge_request(60),
            Err(RequestError::BudgetExhausted {
                dimension: BudgetDimension::Bytes,
                ..
            })
        ));
    }

    #[test]
    fn a_poisoned_ledger_fails_closed() {
        let ledger = BudgetLedger::shared(RunBudget::unlimited().with_max_requests(5));
        // One caller panics while holding the lock: the shared ledger is now
        // poisoned. Nothing may treat that as "unlimited".
        let poisoned = Arc::clone(&ledger);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = poisoned.state.lock().unwrap();
            panic!("a task died while accounting");
        }));
        assert!(panicked.is_err());

        let msg = exhausted(
            &ledger.try_charge_request(1).unwrap_err(),
            BudgetDimension::Accounting,
        );
        assert!(msg.contains("fail") || msg.contains("refus"), "{msg}");
        // Inspection also fails closed, so a caller that only reads the
        // remaining count stops too.
        assert_eq!(ledger.remaining_requests(), Some(0));
        assert!(ledger.is_exhausted());
    }

    #[test]
    fn usage_reports_what_the_run_consumed() {
        let ledger = BudgetLedger::new(RunBudget::bounded(10, 60, 4096));
        assert_eq!(ledger.budget().max_requests, Some(10));
        assert_eq!(ledger.budget().max_seconds, Some(60));
        assert_eq!(ledger.budget().max_bytes, Some(4096));
        ledger.try_charge_request(7).unwrap();
        ledger.record_bytes(11);
        let usage = ledger.usage();
        assert_eq!(usage.requests, 1);
        assert_eq!(usage.bytes, 18);
        assert!(usage.elapsed < Duration::from_secs(1));
        assert!(format!("{usage}").contains("1 requests"));
        assert!(format!("{}", BudgetDimension::Bytes) == "bytes");
        // Debug output carries the posture and the usage, which is what an
        // operator needs when a run stops.
        let debug = format!("{ledger:?}");
        assert!(debug.contains("max_requests"), "{debug}");
        assert!(debug.contains("requests: 1"), "{debug}");
    }

    #[test]
    fn a_zero_limit_permits_nothing() {
        // `Some(0)` is a real limit, not "unset": a run budgeted at zero
        // requests must produce none.
        let ledger = BudgetLedger::new(RunBudget::unlimited().with_max_requests(0));
        assert_eq!(ledger.remaining_requests(), Some(0));
        assert!(matches!(
            ledger.try_charge_request(0),
            Err(RequestError::BudgetExhausted {
                dimension: BudgetDimension::Requests,
                ..
            })
        ));
    }
}
