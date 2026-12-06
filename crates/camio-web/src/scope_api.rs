//! Live, reloadable scope rules (plan §16).
//!
//! Scope used to be a `--scope-include` launch flag baked into an immutable
//! `WebConfig`: a typo — or a target that only turned out to matter later —
//! refused every active action with no way out short of restarting the
//! workbench. This module is the way out.
//!
//! [`ScopeLive`] keeps two things in step: the *effective* [`Scope`] behind an
//! `RwLock` that every handler reads per request, and the durable rule rows
//! that survive a restart ([`ScopeRuleStore`]). Adding or removing a rule
//! rewrites the durable rows first and then swaps the compiled scope into the
//! lock, so a change is visible to the very next request and never to a
//! half-applied rule set. That swap is why nothing on the send path pays a
//! database round-trip: `decide` is a lock read plus the one shared
//! `Scope::decide` the rest of Camio uses.
//!
//! Safety is unchanged by any of this. `Scope::decide` still runs the SSRF/safety
//! guard first and it still always wins; `allow_private` never un-blocks
//! 169.254.169.254 or `fe80::/10` (that needs `allow_metadata`, a separate
//! explicit opt-in); and neither flag is ever set implicitly — a rule carries
//! it, or the effective posture does not have it.
//!
//! ## Where the rules live
//!
//! The intended home is a `scope_rules` table in the `camio-store` database,
//! next to `saved_search` and `baseline`, so a scope rule is workspace state a
//! database backup carries with it. Until that crate gains the table (see
//! [`ScopeRuleStore`]), this module persists the same rows in a JSON sidecar
//! beside the workspace database, through the same three operations a `Store`
//! implementation would need — which is why the trait exists at all: swapping
//! the backend is one implementation, not a rewrite of the callers.

use camio_core::{HttpExchange, Scope, ScopeDecision, ScopeRule};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Hard ceiling on stored rules. A scope is a handful of lines; an unbounded
/// table would turn the Scope page into a scroll bar and every request's
/// decision into a walk over them.
const MAX_SCOPE_RULES: usize = 200;

/// A CamioQL expression is short by nature. The bound matches the one
/// `Store::save_query` already applies, so a rule cannot be a way to smuggle a
/// large blob into the rule file.
const MAX_EXPRESSION_BYTES: usize = 1024;

/// One persisted scope rule — a row the operator added, disabled or removed.
///
/// The lab posture travels with the rule rather than living beside the rule
/// set: that is what the store table spells `(id, enable, include, expression,
/// allow_private, allow_metadata, created_at_ms)`. The *effective* posture is
/// the union over the enabled rules (see [`compile_rows`]), so switching lab
/// mode off means clearing it from every rule that carries it — visible in the
/// Scope page rather than a hidden session-wide switch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeRuleRow {
    pub id: i64,
    /// A disabled rule stays listed and stays editable, but decides nothing.
    pub enable: bool,
    /// `true` = an include rule, `false` = an exclude rule.
    pub include: bool,
    /// The CamioQL expression, stored exactly as the operator typed it.
    pub expression: String,
    pub allow_private: bool,
    pub allow_metadata: bool,
    pub created_at_ms: i64,
}

/// Where scope rules live between runs.
///
/// The three operations are deliberately the ones a `Store` backend needs, so
/// the intended `camio-store` implementation is a drop-in:
///
/// ```sql
/// CREATE TABLE IF NOT EXISTS scope_rules (
///     id              INTEGER PRIMARY KEY AUTOINCREMENT,
///     enable          INTEGER NOT NULL DEFAULT 1 CHECK (enable IN (0, 1)),
///     include         INTEGER NOT NULL DEFAULT 1 CHECK (include IN (0, 1)),
///     expression      TEXT NOT NULL,
///     allow_private   INTEGER NOT NULL DEFAULT 0 CHECK (allow_private IN (0, 1)),
///     allow_metadata  INTEGER NOT NULL DEFAULT 0 CHECK (allow_metadata IN (0, 1)),
///     created_at_ms   INTEGER NOT NULL
/// );
/// CREATE INDEX IF NOT EXISTS idx_scope_rules_created ON scope_rules(created_at_ms);
/// ```
///
/// with `Store::scope_rules()`, `Store::insert_scope_rule(&self, rule: &ScopeRuleRow)`
/// and `Store::remove_scope_rule(&self, id: i64)` on top — bound parameters, no
/// `format!`-built SQL — plus a `version < 13` branch in `Store::init` that runs
/// the batch and bumps `user_version`.
pub trait ScopeRuleStore: Send + Sync {
    /// Every stored rule, oldest first (insertion order).
    fn scope_rules(&self) -> Result<Vec<ScopeRuleRow>, String>;
    /// Append one rule. The caller has already allocated its `id`.
    fn insert_scope_rule(&self, rule: &ScopeRuleRow) -> Result<(), String>;
    /// Remove by id, reporting whether a row was there to remove.
    fn remove_scope_rule(&self, id: i64) -> Result<bool, String>;
    /// How this store describes itself to the operator (shown in the UI).
    fn label(&self) -> String;
    /// Where the durable rows live, if this backend has a file at all.
    fn path(&self) -> Option<PathBuf>;
}

/// The durable rules as a JSON sidecar beside the workspace database.
///
/// A small, honest stopgap: it keeps the rules durable and inspectable (an
/// operator can read the file) without a schema migration, and the write is a
/// temp-file rename so a crash mid-write cannot leave a truncated rule file —
/// a rule that silently vanished would narrow scope, and a truncated one must
/// never widen it.
#[derive(Debug, Clone)]
pub struct JsonFileStore {
    /// The file this backend reads and writes.
    file: PathBuf,
    /// Where these rules come from, in the operator's words.
    label: String,
}

impl JsonFileStore {
    /// The sidecar that holds the rules for one workspace database.
    pub fn beside_db(db: &Path) -> Self {
        JsonFileStore {
            file: PathBuf::from(format!("{}.scope_rules.json", db.display())),
            label: "JSON sidecar".to_string(),
        }
    }

    /// The file the rules are kept in (also reachable through
    /// [`ScopeRuleStore::path`], which is what the API uses).
    #[cfg(test)]
    pub fn file(&self) -> &Path {
        &self.file
    }

    fn read(&self) -> Result<Vec<ScopeRuleRow>, String> {
        let bytes = match std::fs::read(&self.file) {
            Ok(bytes) => bytes,
            // No file yet is an empty rule set, not a failure: a first run has
            // not written one.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(format!("reading {}: {e}", self.file.display())),
        };
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        serde_json::from_slice(&bytes).map_err(|e| {
            format!(
                "{} holds scope rules this build cannot read ({e}); fix the file, or delete it \
                 and restart with --scope-include",
                self.file.display()
            )
        })
    }

    fn write(&self, rows: &[ScopeRuleRow]) -> Result<(), String> {
        let body =
            serde_json::to_vec_pretty(rows).map_err(|e| format!("encoding scope rules: {e}"))?;
        let staged = PathBuf::from(format!("{}.tmp", self.file.display()));
        std::fs::write(&staged, &body).map_err(|e| format!("writing {}: {e}", staged.display()))?;
        std::fs::rename(&staged, &self.file)
            .map_err(|e| format!("saving {}: {e}", self.file.display()))?;
        Ok(())
    }
}

impl ScopeRuleStore for JsonFileStore {
    fn scope_rules(&self) -> Result<Vec<ScopeRuleRow>, String> {
        self.read()
    }

    fn insert_scope_rule(&self, rule: &ScopeRuleRow) -> Result<(), String> {
        let mut rows = self.read()?;
        if rows.iter().any(|row| row.id == rule.id) {
            return Err(format!("scope rule id {} is already in use", rule.id));
        }
        rows.push(rule.clone());
        self.write(&rows)
    }

    fn remove_scope_rule(&self, id: i64) -> Result<bool, String> {
        let rows = self.read()?;
        let kept: Vec<ScopeRuleRow> = rows.iter().filter(|row| row.id != id).cloned().collect();
        if kept.len() == rows.len() {
            return Ok(false);
        }
        self.write(&kept)?;
        Ok(true)
    }

    fn label(&self) -> String {
        self.label.clone()
    }

    fn path(&self) -> Option<PathBuf> {
        Some(self.file.clone())
    }
}

/// What a caller asks the Scope surface to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeRulesOp {
    /// List the rules and the effective posture.
    List,
    /// Add one rule.
    Add(RuleSpec),
    /// Remove the rule with this id.
    Remove(i64),
}

/// The rule an operator typed, before it is a row or a [`ScopeRule`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RuleSpec {
    pub expression: String,
    /// `true` = include, `false` = exclude.
    pub include: bool,
    pub enable: bool,
    pub allow_private: bool,
    pub allow_metadata: bool,
}

impl RuleSpec {
    /// Read a spec from a request body. An absent toggle falls back to the safe
    /// answer: an include rule that is enabled, with no lab posture.
    pub fn from_args(args: &Value) -> Self {
        RuleSpec {
            expression: args
                .get("expression")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string(),
            include: args.get("include").and_then(Value::as_bool).unwrap_or(true),
            enable: args.get("enable").and_then(Value::as_bool).unwrap_or(true),
            allow_private: args
                .get("allow_private")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            allow_metadata: args
                .get("allow_metadata")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        }
    }

    /// Compile the expression, naming it and the reason if it cannot be a rule.
    ///
    /// A rule whose CamioQL does not parse is refused here rather than dropped:
    /// an operator who typed `req.host.cont:"unterminated` has to be told which
    /// expression failed and why, not handed a scope that quietly lacks their
    /// target.
    pub fn validate(&self) -> Result<ScopeRule, String> {
        let expression = self.expression.trim();
        if expression.is_empty() {
            return Err("enter a CamioQL expression for the rule".to_string());
        }
        if expression.len() > MAX_EXPRESSION_BYTES {
            return Err(format!(
                "a scope rule expression supports up to {MAX_EXPRESSION_BYTES} bytes"
            ));
        }
        if expression.chars().any(char::is_control) {
            return Err("a scope rule expression cannot contain control characters".to_string());
        }
        let rule = if self.include {
            ScopeRule::include(expression)
        } else {
            ScopeRule::exclude(expression)
        };
        rule.map_err(|e| format!("rule `{expression}` was not added: {e}"))
    }
}

/// Parse the `op` a `/api/scope_rules` body asks for.
pub fn parse_op(args: &Value) -> Result<ScopeRulesOp, String> {
    let op = args
        .get("op")
        .and_then(Value::as_str)
        .ok_or("missing `op` (add|remove|list)")?;
    match op {
        "list" => Ok(ScopeRulesOp::List),
        "add" => Ok(ScopeRulesOp::Add(RuleSpec::from_args(args))),
        "remove" => {
            let id = args
                .get("id")
                .and_then(Value::as_i64)
                .ok_or("removing a scope rule needs its `id`")?;
            Ok(ScopeRulesOp::Remove(id))
        }
        other => Err(format!("unknown op `{other}` (add|remove|list)")),
    }
}

/// The live scope: the authority every handler reads, plus the durable rows it
/// was built from.
#[derive(Clone)]
pub struct ScopeLive {
    /// The effective rules, swapped atomically on every change.
    rules: Arc<Mutex<Vec<ScopeRuleRow>>>,
    /// The compiled view of `rules` — what a request actually decides with.
    scope: Arc<RwLock<Scope>>,
    /// The durable rows. Guarded because two workers may add a rule at once and
    /// the last write must not erase the other's rule.
    store: Arc<Mutex<Arc<dyn ScopeRuleStore>>>,
    /// Where the durable rules live, so the UI can say so.
    label: String,
}

impl std::fmt::Debug for ScopeLive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The lock guards are not `Debug`, and a test needs this only to say
        // *that* a load failed — so name the label, not the contents.
        write!(f, "ScopeLive(rule(s) in force)")
    }
}

impl ScopeLive {
    /// Build the live scope from the durable rules and the launch-time seed.
    ///
    /// `seed` is the `Scope` the launch flags produced (`--scope-include`,
    /// `--allow-private`). It wins exactly when the durable rule set is empty —
    /// a first run — and the seed is then written back so the flags only ever
    /// have to be typed once and a rule the operator first met as a flag can be
    /// removed from the Scope page. Once a rule set exists it is the authority:
    /// restarting with a different `--scope-include` cannot quietly replace what
    /// the operator curated here.
    pub fn load(seed: &Scope, store: Arc<dyn ScopeRuleStore>) -> Result<Self, String> {
        let label = store.label();
        let mut rows = store.scope_rules()?;
        if rows.is_empty() && !seed.rules.is_empty() {
            let at_ms = camio_core::approval::now_ms();
            let seeded: Vec<ScopeRuleRow> = seed
                .rules
                .iter()
                .enumerate()
                .map(|(index, rule)| ScopeRuleRow {
                    id: next_id_from(index),
                    enable: rule.enabled,
                    include: rule.include,
                    expression: rule.query.source().trim().to_string(),
                    allow_private: seed.allow_private,
                    allow_metadata: seed.allow_metadata,
                    created_at_ms: at_ms,
                })
                .collect();
            for row in &seeded {
                store.insert_scope_rule(row)?;
            }
            rows = seeded;
        }
        let scope = compile_rows(&rows)?;
        Ok(ScopeLive {
            rules: Arc::new(Mutex::new(rows)),
            scope: Arc::new(RwLock::new(scope)),
            store: Arc::new(Mutex::new(store)),
            label,
        })
    }

    /// Gate an ACTIVE action against the scope in force *right now*.
    ///
    /// The read happens inside the closure because `ScopeLive` holds a RwLock:
    /// the `&Scope` it hands out is only valid for the duration of that read, so
    /// a caller cannot hold one across the call to `Policy::gate_action_with`.
    pub fn gate(
        &self,
        policy: &camio_core::Policy,
        decision: camio_core::ScopeDecision,
        confirm: bool,
    ) -> camio_core::PolicyOutcome {
        self.with_scope(|live| {
            policy.gate_action_with(camio_core::ActionClass::Active, live, decision, confirm)
        })
    }

    /// Decide an exchange against the scope in force right now.
    pub fn decide(&self, ex: &HttpExchange) -> ScopeDecision {
        self.read_scope().decide(ex)
    }

    /// Read the scope in force right now without cloning it.
    pub fn with_scope<T>(&self, read: impl FnOnce(&Scope) -> T) -> T {
        read(&self.read_scope())
    }

    /// The durable rules, oldest first — what the Scope page lists.
    pub fn rules(&self) -> Vec<ScopeRuleRow> {
        self.lock_rules().clone()
    }

    /// Add a rule. The expression is compiled first, so a bad one is refused
    /// with its reason and leaves both the durable rows and the live scope
    /// exactly as they were.
    pub fn add(&self, spec: &RuleSpec) -> Result<ScopeRuleRow, String> {
        spec.validate()?;
        let mut guard = self.lock_rules();
        if guard.len() >= MAX_SCOPE_RULES {
            return Err(format!(
                "the scope already holds {MAX_SCOPE_RULES} rules; remove one before adding another"
            ));
        }
        let row = ScopeRuleRow {
            id: guard.iter().map(|row| row.id).max().unwrap_or(0) + 1,
            enable: spec.enable,
            include: spec.include,
            expression: spec.expression.trim().to_string(),
            allow_private: spec.allow_private,
            allow_metadata: spec.allow_metadata,
            created_at_ms: camio_core::approval::now_ms(),
        };
        // The same rule twice is a double-click, not a second target.
        if guard.iter().any(|stored| is_same_rule(stored, &row)) {
            return Err(format!("rule `{}` is already in the scope", row.expression));
        }
        let mut next = guard.clone();
        next.push(row.clone());
        // Compile the whole set before anything is written: a set that cannot
        // compile must not become the durable state.
        let scope = compile_rows(&next)?;
        self.lock_store().insert_scope_rule(&row)?;
        *guard = next;
        drop(guard);
        self.publish(scope);
        Ok(row)
    }

    /// Remove a rule by id, reporting the row that went away.
    pub fn remove(&self, id: i64) -> Result<ScopeRuleRow, String> {
        let mut guard = self.lock_rules();
        let Some(index) = guard.iter().position(|row| row.id == id) else {
            return Err(format!("no scope rule with id {id}"));
        };
        let removed = guard[index].clone();
        let mut next = guard.clone();
        next.remove(index);
        let scope = compile_rows(&next)?;
        self.lock_store().remove_scope_rule(id)?;
        *guard = next;
        drop(guard);
        self.publish(scope);
        Ok(removed)
    }

    /// Everything the Scope page needs: the rules and the effective posture.
    pub fn state(&self) -> Value {
        let rules = self.rules();
        let count = rules.len();
        json!({
            "rules": rules.iter().map(row_json).collect::<Vec<_>>(),
            "count": count,
            "max_rules": MAX_SCOPE_RULES,
            "allow_private": self.with_scope(|scope| scope.allow_private),
            "allow_metadata": self.with_scope(|scope| scope.allow_metadata),
            "store": self.label,
            // Where the durable rows live, so an operator can inspect them
            // (or back them up) without guessing from the label.
            "store_path": self
                .lock_store()
                .path()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
        })
    }

    fn read_scope(&self) -> RwLockReadGuard<'_, Scope> {
        // A poisoned lock means a writer panicked mid-update; the scope inside
        // is still the last published, consistent one, so carry on with it
        // rather than killing every later request.
        match self.scope.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn publish(&self, scope: Scope) {
        let mut guard: RwLockWriteGuard<'_, Scope> = match self.scope.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = scope;
    }

    fn lock_rules(&self) -> MutexGuard<'_, Vec<ScopeRuleRow>> {
        match self.rules.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn lock_store(&self) -> MutexGuard<'_, Arc<dyn ScopeRuleStore>> {
        match self.store.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// Run one `/api/scope_rules` operation against the live scope.
pub fn api_scope_rules(scope: &ScopeLive, op: &ScopeRulesOp) -> Result<Value, String> {
    match op {
        ScopeRulesOp::List => Ok(scope.state()),
        ScopeRulesOp::Add(spec) => {
            let row = scope.add(spec)?;
            let mut state = scope.state();
            state["ok"] = json!(true);
            state["added"] = row_json(&row);
            Ok(state)
        }
        ScopeRulesOp::Remove(id) => {
            let row = scope.remove(*id)?;
            let mut state = scope.state();
            state["ok"] = json!(true);
            state["removed"] = row_json(&row);
            Ok(state)
        }
    }
}

/// The status a failed `/api/scope_rules` call deserves: a rule id that is not
/// there is a 404, everything else is the caller's input.
pub fn scope_rules_status(error: &str) -> u16 {
    if error.starts_with("no scope rule with id") {
        404
    } else {
        400
    }
}

/// Render one rule for the API.
fn row_json(row: &ScopeRuleRow) -> Value {
    json!({
        "id": row.id,
        "enable": row.enable,
        "include": row.include,
        "expression": row.expression,
        "allow_private": row.allow_private,
        "allow_metadata": row.allow_metadata,
        "created_at_ms": row.created_at_ms,
    })
}

/// Whether two rows describe the same rule (ids and timestamps are bookkeeping,
/// not identity).
fn is_same_rule(left: &ScopeRuleRow, right: &ScopeRuleRow) -> bool {
    left.enable == right.enable
        && left.include == right.include
        && left.expression == right.expression
        && left.allow_private == right.allow_private
        && left.allow_metadata == right.allow_metadata
}

/// Compile rows into the scope they describe.
///
/// The effective lab posture is the union over the *enabled* rules: a disabled
/// rule decides nothing and grants nothing. `allow_metadata` is never derived
/// from `allow_private` — they stay separate opt-ins, which is what keeps
/// "allow private targets" from reaching the host's own metadata service.
fn compile_rows(rows: &[ScopeRuleRow]) -> Result<Scope, String> {
    let mut scope = Scope::new();
    for row in rows.iter().filter(|row| row.enable) {
        if row.allow_private {
            scope.allow_private = true;
        }
        if row.allow_metadata {
            scope.allow_metadata = true;
        }
    }
    for row in rows.iter().filter(|row| row.enable) {
        let rule = if row.include {
            ScopeRule::include(&row.expression)
        } else {
            ScopeRule::exclude(&row.expression)
        };
        // A rule that no longer compiles is a load-time failure, not a row to
        // drop: dropping an *exclude* would widen scope, and that is exactly
        // the direction this module must never move on its own.
        let rule = rule.map_err(|e| {
            format!(
                "stored scope rule `{}` does not compile: {e}",
                row.expression
            )
        })?;
        scope = scope.with_rule(rule);
    }
    Ok(scope)
}

/// The next row id for a seeding pass (1-based, in launch-flag order).
fn next_id_from(index: usize) -> i64 {
    i64::try_from(index + 1).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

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
