//! The live execution policy for the workbench (plan §16: "one shared
//! authorization/scope/rate/confirmation/audit policy for UI, MCP, plugins,
//! automation, and the request engine").
//!
//! The launch flags and `camio.toml` seed the posture — that is where an
//! engagement's authorization is declared — but the *operator* has to be able to
//! turn active testing on and off while a session runs, exactly as the native
//! desktop app's Scope surface has always done with its checkbox. Before this,
//! the web workbench had no such control: a GUI launched without
//! `--allow-active` could only ever refuse active work, with no way out short
//! of restarting the process, and the refusal named a flag the operator could
//! not press from where they were standing.
//!
//! Scope is the other half of that story, and the two are deliberately shaped
//! the same way: [`ScopeLive`](crate::scope_api::ScopeLive) holds the rules
//! behind a lock every handler reads, and this holds the posture. A handler
//! decides against whatever is in force *right now*, so toggling active testing
//! takes effect on the next request rather than on the next restart.
//!
//! Every toggle is recorded in the audit log (plan §F02): changing what a
//! workspace is allowed to send is itself a decision an operator later needs to
//! be able to explain, and "someone enabled active testing on Tuesday" is
//! exactly that.

use camio_core::Policy;
use camio_store::{NewAudit, Store};
use serde_json::{json, Value};
use std::sync::RwLock;

/// A runtime-mutable execution policy, shared by every handler.
#[derive(Debug, Default)]
pub struct PolicyLive {
    posture: RwLock<Policy>,
}

impl PolicyLive {
    /// Build a live policy seeded from `seed` (the launch flags / config file).
    pub fn new(seed: Policy) -> Self {
        PolicyLive {
            posture: RwLock::new(seed),
        }
    }

    /// The posture in force right now.
    ///
    /// A poisoned lock is recovered rather than propagated: a handler that
    /// panicked while holding the write lock should not permanently lock the
    /// workbench out of its own policy, and reading the last written posture is
    /// far better than failing every subsequent gate.
    pub fn get(&self) -> Policy {
        match self.posture.read() {
            Ok(guard) => *guard,
            Err(poisoned) => *poisoned.into_inner(),
        }
    }

    /// Set the whole posture at once. Used by seed loading and by a restore.
    pub fn set(&self, policy: Policy) {
        self.write(policy);
    }

    /// Toggle `allow_active` and return the posture that results.
    ///
    /// This is the one switch the GUI exposes, because it is the one that stands
    /// between "the workbench refuses every probe" and "the workbench works" —
    /// and because `allow_destructive` stays off: destructive testing is per
    /// target and per action, never a workspace posture.
    pub fn set_allow_active(&self, allow: bool) -> Policy {
        let mut next = self.get();
        next.allow_active = allow;
        self.write(next);
        next
    }

    /// A view of the posture for the GUI: what is on, and what turning it on
    /// actually permits.
    pub fn state(&self) -> Value {
        let policy = self.get();
        json!({
            "allow_active": policy.allow_active,
            "allow_destructive": policy.allow_destructive,
            "require_confirmation": policy.require_confirmation,
            "note": if policy.allow_active {
                "Active testing is ON for this workspace: in-scope targets may be probed after confirmation."
            } else {
                "Active testing is OFF: scans, fuzzing, sweeps and crawling are refused until it is enabled."
            },
        })
    }

    /// Parse the `POST /api/policy` body: either `{ \"op\": \"set\", ... }` or the
    /// fields directly.
    pub fn op_from_args(args: &Value) -> Result<PolicyOp, String> {
        match args.get("op").and_then(Value::as_str).unwrap_or("get") {
            "get" | "status" => Ok(PolicyOp::Get),
            "set" => {
                let allow_active = args
                    .get("allow_active")
                    .and_then(Value::as_bool)
                    .ok_or("setting the policy needs `allow_active` (true|false)")?;
                Ok(PolicyOp::SetAllowActive(allow_active))
            }
            "set_allow_active" => {
                let allow = args
                    .get("allow_active")
                    .and_then(Value::as_bool)
                    .ok_or("set_allow_active needs `allow_active` (true|false)")?;
                Ok(PolicyOp::SetAllowActive(allow))
            }
            other => Err(format!("unknown op `{other}` (get|set)")),
        }
    }

    fn write(&self, next: Policy) {
        let mut guard = match self.posture.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = next;
    }
}

/// What a caller asked the policy surface to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyOp {
    Get,
    SetAllowActive(bool),
}

/// Run one policy operation, recording a toggle in the workspace's audit log.
///
/// The audit row is written best-effort: a workspace whose database cannot be
/// opened must still be allowed to change its posture, but the *attempt* is
/// recorded whenever the rows are reachable, so an audit log that says nothing
/// is a database problem rather than a policy change that went unnoticed.
pub fn api_policy(
    live: &PolicyLive,
    db: &std::path::Path,
    op: &PolicyOp,
) -> std::result::Result<Value, String> {
    match op {
        PolicyOp::Get => Ok(live.state()),
        PolicyOp::SetAllowActive(allow) => {
            let allow = *allow;
            let before = live.get().allow_active;
            let after = live.set_allow_active(allow);
            if let Ok(store) = Store::open(db) {
                let entry = NewAudit::new(
                    "web",
                    if allow { "ACTIVE" } else { "READ" },
                    "policy.allow_active",
                    if allow { "allowed" } else { "denied" },
                )
                .target("workspace")
                .detail(format!("allow_active {} -> {}", before, after.allow_active));
                if let Err(e) = store.record_audit(&entry) {
                    eprintln!("camio: could not record the policy toggle: {e:#}");
                }
            }
            let mut state = live.state();
            state["ok"] = json!(true);
            state["changed"] = json!(before != after.allow_active);
            Ok(state)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn live() -> PolicyLive {
        PolicyLive::new(Policy::safe())
    }

    #[test]
    fn the_posture_starts_safe_and_is_readable() {
        let policy = live();
        assert!(!policy.get().allow_active);
        assert!(!policy.get().allow_destructive);
        assert!(policy.get().require_confirmation);
        assert_eq!(policy.state()["allow_active"], json!(false));
    }

    #[test]
    fn a_toggle_takes_effect_on_the_next_read() {
        let policy = live();
        let after = policy.set_allow_active(true);
        assert!(after.allow_active);
        assert!(policy.get().allow_active);
        // And back: a toggle that could only go one way would be a ratchet.
        let off = policy.set_allow_active(false);
        assert!(!off.allow_active);
        assert!(!policy.get().allow_active);
    }

    #[test]
    fn a_toggle_reports_whether_it_changed_anything() {
        let policy = live();
        let op = PolicyOp::SetAllowActive(true);
        let saved = api_policy(&policy, std::path::Path::new(":memory:"), &op).expect("toggled");
        assert_eq!(saved["ok"], json!(true));
        assert_eq!(saved["changed"], json!(true));
        // Setting it again is a no-op, and says so.
        let again = api_policy(&policy, std::path::Path::new(":memory:"), &op).expect("toggled");
        assert_eq!(again["changed"], json!(false));
    }

    #[test]
    fn an_unknown_op_is_the_callers_fault_not_a_500() {
        let args = json!({ "op": "frobnicate" });
        let error = PolicyLive::op_from_args(&args).expect_err("an unknown op is refused");
        assert!(error.contains("unknown op"), "{error}");
        let malformed =
            PolicyLive::op_from_args(&json!({ "op": "set" })).expect_err("setting needs a value");
        assert!(malformed.contains("allow_active"), "{malformed}");
    }

    #[test]
    fn reading_needs_no_body_at_all() {
        assert_eq!(
            PolicyLive::op_from_args(&json!({})).expect("get is the default"),
            PolicyOp::Get
        );
    }
}
