//! Live, reloadable scope rules (plan §F02, §16).
//!
//! Re-exported from [`camio_store::scope`] so the web server and native desktop
//! app share one SQLite-backed implementation (`scope_rules`, schema v13).

#[allow(unused_imports)]
pub use camio_store::scope::{
    api_scope_rules, parse_op, scope_rules_status, DbScopeRuleStore, JsonFileStore, RuleSpec,
    ScopeLive, ScopeRuleRow, ScopeRuleStore, ScopeRulesOp, MAX_EXPRESSION_BYTES, MAX_SCOPE_RULES,
};

#[cfg(test)]
mod tests {
    use super::*;
    use camio_core::{HttpExchange, Scope, ScopeDecision, ScopeRule};
    use serde_json::json;
    use std::path::PathBuf;
    use std::sync::Arc;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "camio-scope-{label}-{}-{}",
            std::process::id(),
            camio_core::approval::now_ms()
        ));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    fn store_in(label: &str) -> (PathBuf, Arc<JsonFileStore>) {
        let dir = temp_dir(label);
        let store = Arc::new(JsonFileStore::beside_db(&dir.join("workspace.db")));
        (dir, store)
    }

    fn live_handle(label: &str, seed: &Scope) -> (ScopeLive, PathBuf) {
        let (dir, store) = store_in(label);
        let handle = ScopeLive::load(seed, store).expect("the scope loads");
        (handle, dir)
    }

    fn spec(expression: &str, include: bool) -> RuleSpec {
        RuleSpec {
            expression: expression.to_string(),
            include,
            enable: true,
            allow_private: false,
            allow_metadata: false,
        }
    }

    fn decide(scope: &ScopeLive, url: &str) -> ScopeDecision {
        scope.decide(&HttpExchange::new(
            camio_core::HttpRequest::get(url),
            camio_core::Source::Replay,
        ))
    }

    #[test]
    fn a_rule_round_trips_through_the_store_and_the_live_scope() {
        let (dir, store) = store_in("round-trip");
        let live = ScopeLive::load(&Scope::new(), store.clone()).expect("loads");
        assert!(live.rules().is_empty(), "a first run has no rules");

        let added = live
            .add(&spec(r#"req.host.cont:"target.test""#, true))
            .expect("a good expression is added");
        assert_eq!(added.expression, r#"req.host.cont:"target.test""#);
        assert!(added.include);
        assert_eq!(live.rules().len(), 1);

        // The durable rows carry it, and a *reload* — what a restart does —
        // produces the same decisions.
        assert_eq!(store.scope_rules().expect("reads back").len(), 1);
        let reloaded = ScopeLive::load(&Scope::new(), store).expect("reloads");
        assert_eq!(
            decide(&reloaded, "https://target.test/a"),
            ScopeDecision::InScope
        );
        assert_eq!(
            decide(&reloaded, "https://other.test/a"),
            ScopeDecision::OutOfScope
        );

        // Removing it takes the durable row and the live decision with it.
        let removed = live.remove(added.id).expect("the row is there");
        assert_eq!(removed.id, added.id);
        assert!(live.rules().is_empty());
        assert_eq!(
            decide(&live, "http://10.1.2.3/"),
            ScopeDecision::Blocked,
            "removing a rule cannot widen the SSRF guard"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_bad_expression_is_refused_with_the_reason_and_changes_nothing() {
        let (dir, store) = store_in("bad-expression");
        let live = ScopeLive::load(&Scope::new(), store.clone()).expect("loads");
        live.add(&spec(r#"req.host.cont:"target.test""#, true))
            .expect("the good rule first");

        // Each of these is a different way to be a non-rule, and each answer
        // names the expression that failed.
        for broken in [
            r#"req.host.cont:"unterminated"#,
            "req.method.eq:",
            "req.host.cont:\"unterminated",
        ] {
            let error = live
                .add(&spec(broken, true))
                .expect_err("a rule that cannot compile is refused");
            assert!(
                error.contains(broken),
                "the refused expression is named: {error}"
            );
            assert!(
                error.contains("was not added"),
                "the reason is the parse failure: {error}"
            );
        }
        // An empty field is a validation error, not a scope decision.
        let empty = live
            .add(&spec("   ", true))
            .expect_err("an empty expression is refused");
        assert!(empty.contains("enter a CamioQL expression"), "{empty}");
        // Nothing was persisted and nothing was published.
        assert_eq!(store.scope_rules().expect("reads back").len(), 1);
        assert_eq!(live.rules().len(), 1);
        assert_eq!(
            decide(&live, "https://other.test/"),
            ScopeDecision::OutOfScope,
            "a refused rule leaves the scope exactly as it was"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_include_rule_cannot_unblock_a_guarded_destination() {
        // The safety requirement: a rule that *matches* 127.0.0.1 does not open
        // it, because the SSRF guard still runs first and always wins.
        let (live, dir) = live_handle("guard-wins", &Scope::new());
        live.add(&spec(r#"req.host.cont:"127.0.0.1""#, true))
            .expect("the rule compiles");
        assert_eq!(
            decide(&live, "http://127.0.0.1/"),
            ScopeDecision::Blocked,
            "an include rule must not make a refused destination sendable"
        );
        assert_eq!(
            decide(&live, "http://localhost/"),
            ScopeDecision::Blocked,
            "a name the guard knows is refused too"
        );
        let _ = std::fs::remove_dir_all(&dir);

        // Enabling allow_private opens loopback and RFC1918 — and nothing else.
        let (lab, lab_dir) = live_handle("lab-mode", &Scope::new());
        lab.add(&RuleSpec {
            expression: r#"req.host.cont:"127.0.0.1""#.to_string(),
            include: true,
            enable: true,
            allow_private: true,
            allow_metadata: false,
        })
        .expect("a lab rule compiles");
        assert!(lab.with_scope(|scope| scope.allow_private));
        assert_eq!(
            decide(&lab, "http://127.0.0.1/"),
            ScopeDecision::InScope,
            "lab mode is the explicit opt-in for loopback"
        );
        assert_eq!(
            decide(&lab, "http://169.254.169.254/latest/meta-data/"),
            ScopeDecision::Blocked,
            "allow_private alone must not reach the cloud-metadata address"
        );
        assert_eq!(
            decide(&lab, "http://[fe80::1]/"),
            ScopeDecision::Blocked,
            "allow_private alone must not reach link-local"
        );
        assert_eq!(
            decide(&lab, "http://metadata.google.internal/"),
            ScopeDecision::Blocked,
            "allow_private alone must not reach a metadata hostname"
        );
        let _ = std::fs::remove_dir_all(&lab_dir);

        // Opting into metadata is a separate, explicit act — and it still only
        // opens what an include rule covers.
        let (meta, meta_dir) = live_handle("metadata-opt-in", &Scope::new());
        meta.add(&RuleSpec {
            expression: r#"req.host.cont:"169.254""#.to_string(),
            include: true,
            enable: true,
            allow_private: true,
            allow_metadata: true,
        })
        .expect("a metadata lab rule compiles");
        assert_eq!(
            decide(&meta, "http://169.254.169.254/"),
            ScopeDecision::InScope
        );
        assert_eq!(
            decide(&meta, "http://metadata.google.internal/"),
            ScopeDecision::OutOfScope,
            "the metadata opt-in is not a blanket permission"
        );
        let _ = std::fs::remove_dir_all(&meta_dir);
    }

    #[test]
    fn the_live_handle_reflects_an_update_immediately() {
        let (live, dir) = live_handle("live-reload", &Scope::new());
        // A scope with no include rules default-allows, so "nothing covers it"
        // is not observable here; the guard is.
        assert_eq!(
            decide(&live, "https://second.test/"),
            ScopeDecision::InScope,
            "with no include rules the scope default-allows (Burp-style)"
        );
        let added = live
            .add(&spec(r#"req.host.cont:"second.test""#, true))
            .expect("added");
        assert_eq!(
            decide(&live, "https://second.test/"),
            ScopeDecision::InScope,
            "the same handle, read again, sees the new rule with no restart"
        );
        live.remove(added.id).expect("removed");
        assert_eq!(live.rules().len(), 0, "the rule left the live scope");
        // Default-allow with no rules, so the guard is the invariant that changed.
        assert_eq!(
            decide(&live, "http://192.168.1.1/"),
            ScopeDecision::Blocked,
            "removing a rule cannot widen the SSRF guard"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_api_answers_ok_for_a_good_rule_and_refuses_a_bad_one() {
        let (live, dir) = live_handle("api-status", &Scope::new());
        let op = parse_op(&json!({
            "op": "add",
            "expression": r#"req.host.cont:"api.test""#,
            "include": true
        }))
        .expect("a well-formed add");
        let value = api_scope_rules(&live, &op).expect("a good expression is accepted");
        assert_eq!(value["ok"], json!(true));
        assert_eq!(value["count"], json!(1));
        assert_eq!(
            value["added"]["expression"],
            json!(r#"req.host.cont:"api.test""#)
        );
        assert_eq!(value["allow_private"], json!(false));

        let broken = parse_op(&json!({
            "op": "add",
            "expression": "req.host.cont:\"open",
            "include": true
        }))
        .expect("the op parses even when the expression does not");
        let error = api_scope_rules(&live, &broken)
            .expect_err("a bad expression is refused, not a silent drop");
        assert!(
            error.contains("was not added"),
            "the caller is told the rule did not land: {error}"
        );
        assert_eq!(scope_rules_status(&error), 400);

        // Listing is the read side of the same surface.
        let listed = api_scope_rules(&live, &ScopeRulesOp::List).expect("listed");
        assert_eq!(listed["count"], json!(1));

        // Unknown ops and unknown ids are the caller's fault, never a 500.
        let unknown =
            parse_op(&json!({ "op": "frobnicate" })).expect_err("an unknown op is refused");
        assert_eq!(scope_rules_status(&unknown), 400);
        let missing = api_scope_rules(&live, &ScopeRulesOp::Remove(4242))
            .expect_err("an unknown id is refused");
        assert_eq!(scope_rules_status(&missing), 404);
        assert!(missing.contains("4242"), "{missing}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn launch_flags_seed_an_empty_rule_set_and_persist() {
        let (dir, store) = store_in("seed-flags");
        let seed = Scope::new()
            .with_rule(ScopeRule::include(r#"req.host.cont:"seeded.test""#).expect("a valid rule"))
            .allowing_private();
        let live = ScopeLive::load(&seed, store.clone()).expect("loads");
        // Flags win on a first run.
        assert_eq!(live.rules().len(), 1);
        assert_eq!(live.rules()[0].expression, r#"req.host.cont:"seeded.test""#);
        assert!(live.rules()[0].allow_private);
        assert_eq!(
            decide(&live, "https://seeded.test/"),
            ScopeDecision::InScope
        );
        // ... and they are now durable: the flags only had to be typed once.
        assert_eq!(store.scope_rules().expect("reads back").len(), 1);
        // A restart without the flags keeps the rule.
        let reloaded = ScopeLive::load(&Scope::new(), store).expect("reloads");
        assert_eq!(reloaded.rules().len(), 1);
        assert_eq!(
            decide(&reloaded, "https://seeded.test/"),
            ScopeDecision::InScope
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_curated_rule_set_wins_over_the_launch_flags() {
        let (dir, store) = store_in("stored-wins");
        // A rule the operator added through the UI first.
        let live = ScopeLive::load(&Scope::new(), store.clone()).expect("loads");
        live.add(&spec(r#"req.host.cont:"curated.test""#, true))
            .expect("added");
        // A later launch with a different flag must not replace it.
        let reflagged = Scope::new()
            .with_rule(ScopeRule::include(r#"req.host.cont:"other.test""#).expect("a valid rule"));
        let reloaded = ScopeLive::load(&reflagged, store).expect("loads");
        assert_eq!(reloaded.rules().len(), 1, "the stored set is the authority");
        assert_eq!(
            decide(&reloaded, "https://curated.test/"),
            ScopeDecision::InScope
        );
        assert_eq!(
            decide(&reloaded, "https://other.test/"),
            ScopeDecision::OutOfScope,
            "a flag cannot widen a curated scope"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_disabled_rule_decides_nothing_and_grants_nothing() {
        let (dir, store) = store_in("disabled");
        let live = ScopeLive::load(&Scope::new(), store.clone()).expect("loads");
        live.add(&RuleSpec {
            expression: r#"req.host.cont:"off.test""#.to_string(),
            include: true,
            enable: false,
            allow_private: true,
            allow_metadata: false,
        })
        .expect("added");
        assert_eq!(live.rules().len(), 1, "the row is still listed");
        assert!(
            !live.rules()[0].enable,
            "disabled means disabled: the rule cannot grant anything"
        );
        // With no include rule the scope default-allows, so the observable
        // invariant is that the *guard* still wins even when a rule names a
        // guarded host.
        assert_eq!(
            decide(&live, "http://127.0.0.1/"),
            ScopeDecision::Blocked,
            "a rule cannot widen the SSRF guard"
        );
        assert!(
            !live.with_scope(|scope| scope.allow_private),
            "a disabled rule carries no lab posture"
        );
        assert_eq!(decide(&live, "http://127.0.0.1/"), ScopeDecision::Blocked);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unreadable_rule_file_refuses_to_load_rather_than_dropping_rules() {
        let (dir, store) = store_in("corrupt");
        std::fs::write(store.file(), b"{ not a rule list").expect("write the file");
        let error = ScopeLive::load(&Scope::new(), store)
            .expect_err("a rule file that cannot be read is not an empty scope");
        assert!(
            error.contains("cannot read"),
            "the reason is stated: {error}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_exclude_rule_still_wins_over_an_include() {
        let (live, dir) = live_handle("exclude-wins", &Scope::new());
        live.add(&spec(r#"req.host.cont:"target.test""#, true))
            .expect("include added");
        live.add(&spec(r#"req.path.cont:"/logout""#, false))
            .expect("exclude added");
        assert_eq!(
            decide(&live, "https://target.test/app"),
            ScopeDecision::InScope
        );
        assert_eq!(
            decide(&live, "https://target.test/logout"),
            ScopeDecision::OutOfScope
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
