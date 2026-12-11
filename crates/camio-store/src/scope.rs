//! Persisted and live scope rules (plan §F02, §16).
//!
//! Previously, live scope rules lived in a web-only JSON sidecar while the
//! native desktop app used an immutable launch-time `Scope`. Moving the table
//! (`scope_rules`, schema v13) and [`LiveScope`] into `camio-store` unifies
//! both frontends: rules edited in either the native app or the web workbench
//! persist inside the workspace database, travel with backups, and take effect
//! immediately on the very next request.

use crate::Store;
use anyhow::Result;
use camio_core::{HttpExchange, NormalizedTarget, Scope, ScopeDecision, ScopeRule};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Hard ceiling on stored rules. A scope is a handful of lines; an unbounded
/// table would turn the Scope page into a scroll bar and every request's
/// decision into a walk over them.
pub const MAX_SCOPE_RULES: usize = 200;

/// Maximum bytes for one CamioQL scope expression (matches `Store::save_query`).
pub const MAX_EXPRESSION_BYTES: usize = 1024;

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS scope_rules (
    id              INTEGER PRIMARY KEY,
    enable          INTEGER NOT NULL DEFAULT 1 CHECK (enable IN (0, 1)),
    include         INTEGER NOT NULL DEFAULT 1 CHECK (include IN (0, 1)),
    expression      TEXT NOT NULL,
    allow_private   INTEGER NOT NULL DEFAULT 0 CHECK (allow_private IN (0, 1)),
    allow_metadata  INTEGER NOT NULL DEFAULT 0 CHECK (allow_metadata IN (0, 1)),
    created_at_ms   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scope_rules_created ON scope_rules(created_at_ms);
";

/// One persisted scope rule — a row the operator added, toggled, or removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeRuleRow {
    pub id: i64,
    pub enable: bool,
    /// `true` = include rule, `false` = exclude rule.
    pub include: bool,
    pub expression: String,
    pub allow_private: bool,
    pub allow_metadata: bool,
    pub created_at_ms: i64,
}

impl Store {
    /// List every stored scope rule, oldest first.
    pub fn scope_rules(&self) -> Result<Vec<ScopeRuleRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, enable, include, expression, allow_private, allow_metadata, created_at_ms
             FROM scope_rules
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ScopeRuleRow {
                id: row.get(0)?,
                enable: row.get::<_, i64>(1)? != 0,
                include: row.get::<_, i64>(2)? != 0,
                expression: row.get(3)?,
                allow_private: row.get::<_, i64>(4)? != 0,
                allow_metadata: row.get::<_, i64>(5)? != 0,
                created_at_ms: row.get(6)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    /// Persist a scope rule row.
    pub fn insert_scope_rule(&self, rule: &ScopeRuleRow) -> Result<()> {
        self.conn.execute(
            "INSERT INTO scope_rules
             (id, enable, include, expression, allow_private, allow_metadata, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                rule.id,
                i64::from(rule.enable),
                i64::from(rule.include),
                rule.expression,
                i64::from(rule.allow_private),
                i64::from(rule.allow_metadata),
                rule.created_at_ms,
            ],
        )?;
        Ok(())
    }

    /// Remove a scope rule by id, reporting whether a row was deleted.
    pub fn remove_scope_rule(&self, id: i64) -> Result<bool> {
        let changed = self
            .conn
            .execute("DELETE FROM scope_rules WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }

    /// Enable or disable an existing scope rule, reporting whether it existed.
    pub fn set_scope_rule_enabled(&self, id: i64, enable: bool) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE scope_rules SET enable = ?1 WHERE id = ?2",
            params![i64::from(enable), id],
        )?;
        Ok(changed > 0)
    }
}

/// Persistence backend for live scope rules.
pub trait ScopeRuleStore: Send + Sync {
    /// Every stored rule, oldest first (insertion order).
    fn scope_rules(&self) -> std::result::Result<Vec<ScopeRuleRow>, String>;
    /// Append one rule. The caller has already allocated its `id`.
    fn insert_scope_rule(&self, rule: &ScopeRuleRow) -> std::result::Result<(), String>;
    /// Remove by id, reporting whether a row was there to remove.
    fn remove_scope_rule(&self, id: i64) -> std::result::Result<bool, String>;
    /// Toggle `enable` by id, reporting whether a row existed.
    fn set_scope_rule_enabled(&self, id: i64, enable: bool) -> std::result::Result<bool, String>;
    /// How this store describes itself to the operator (shown in the UI).
    fn label(&self) -> String;
    /// Where the durable rows live, if this backend has a file at all.
    fn path(&self) -> Option<PathBuf>;
}

/// SQLite-backed scope rule store inside the workspace database, with one-time
/// migration from any legacy `<db>.scope_rules.json` sidecar.
#[derive(Debug, Clone)]
pub struct DbScopeRuleStore {
    db: PathBuf,
}

impl DbScopeRuleStore {
    pub fn new(db: impl Into<PathBuf>) -> Self {
        Self { db: db.into() }
    }

    fn sidecar_path(&self) -> PathBuf {
        PathBuf::from(format!("{}.scope_rules.json", self.db.display()))
    }

    fn open(&self) -> std::result::Result<Store, String> {
        Store::open(&self.db).map_err(|e| format!("opening {}: {e:#}", self.db.display()))
    }

    fn migrate_sidecar_if_needed(&self, store: &Store) -> std::result::Result<(), String> {
        let sidecar = self.sidecar_path();
        let bytes = match std::fs::read(&sidecar) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("reading {}: {e}", sidecar.display())),
        };
        if bytes.is_empty() {
            return Ok(());
        }
        let rows: Vec<ScopeRuleRow> = serde_json::from_slice(&bytes).map_err(|e| {
            format!(
                "{} holds scope rules this build cannot read ({e}); fix the file, or delete it \
                 and restart with --scope-include",
                sidecar.display()
            )
        })?;
        for row in &rows {
            store
                .insert_scope_rule(row)
                .map_err(|e| format!("migrating {}: {e:#}", sidecar.display()))?;
        }
        let migrated = PathBuf::from(format!("{}.migrated", sidecar.display()));
        let _ = std::fs::rename(&sidecar, &migrated);
        Ok(())
    }
}

impl ScopeRuleStore for DbScopeRuleStore {
    fn scope_rules(&self) -> std::result::Result<Vec<ScopeRuleRow>, String> {
        let store = self.open()?;
        let rows = store
            .scope_rules()
            .map_err(|e| format!("reading scope rules: {e:#}"))?;
        if rows.is_empty() {
            self.migrate_sidecar_if_needed(&store)?;
            return store
                .scope_rules()
                .map_err(|e| format!("reading scope rules: {e:#}"));
        }
        Ok(rows)
    }

    fn insert_scope_rule(&self, rule: &ScopeRuleRow) -> std::result::Result<(), String> {
        let store = self.open()?;
        store
            .insert_scope_rule(rule)
            .map_err(|e| format!("saving scope rule: {e:#}"))
    }

    fn remove_scope_rule(&self, id: i64) -> std::result::Result<bool, String> {
        let store = self.open()?;
        store
            .remove_scope_rule(id)
            .map_err(|e| format!("removing scope rule {id}: {e:#}"))
    }

    fn set_scope_rule_enabled(&self, id: i64, enable: bool) -> std::result::Result<bool, String> {
        let store = self.open()?;
        store
            .set_scope_rule_enabled(id, enable)
            .map_err(|e| format!("updating scope rule {id}: {e:#}"))
    }

    fn label(&self) -> String {
        "Workspace database".to_string()
    }

    fn path(&self) -> Option<PathBuf> {
        Some(self.db.clone())
    }
}

/// JSON sidecar store (retained for tests and standalone file-backed usage).
#[derive(Debug, Clone)]
pub struct JsonFileStore {
    file: PathBuf,
    label: String,
}

impl JsonFileStore {
    pub fn beside_db(db: &Path) -> Self {
        JsonFileStore {
            file: PathBuf::from(format!("{}.scope_rules.json", db.display())),
            label: "JSON sidecar".to_string(),
        }
    }

    pub fn file(&self) -> &Path {
        &self.file
    }

    fn read(&self) -> std::result::Result<Vec<ScopeRuleRow>, String> {
        let bytes = match std::fs::read(&self.file) {
            Ok(bytes) => bytes,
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

    fn write(&self, rows: &[ScopeRuleRow]) -> std::result::Result<(), String> {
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
    fn scope_rules(&self) -> std::result::Result<Vec<ScopeRuleRow>, String> {
        self.read()
    }

    fn insert_scope_rule(&self, rule: &ScopeRuleRow) -> std::result::Result<(), String> {
        let mut rows = self.read()?;
        if rows.iter().any(|row| row.id == rule.id) {
            return Err(format!("scope rule id {} is already in use", rule.id));
        }
        rows.push(rule.clone());
        self.write(&rows)
    }

    fn remove_scope_rule(&self, id: i64) -> std::result::Result<bool, String> {
        let rows = self.read()?;
        let kept: Vec<ScopeRuleRow> = rows.iter().filter(|row| row.id != id).cloned().collect();
        if kept.len() == rows.len() {
            return Ok(false);
        }
        self.write(&kept)?;
        Ok(true)
    }

    fn set_scope_rule_enabled(&self, id: i64, enable: bool) -> std::result::Result<bool, String> {
        let mut rows = self.read()?;
        let Some(found) = rows.iter_mut().find(|row| row.id == id) else {
            return Ok(false);
        };
        found.enable = enable;
        self.write(&rows)?;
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
    List,
    Add(RuleSpec),
    /// Add a rule built from a plain domain, wildcard, IP, CIDR, URL, or
    /// CamioQL expression — the shape an operator actually types (`golecloud.co.za`),
    /// rather than the CamioQL they would have to learn. Normalizing happens
    /// here so the web GUI and the desktop app cannot disagree about what
    /// `example.com` means, and so the caller learns the seed URLs the rule
    /// implies (what it can go on to test).
    AddTarget(TargetSpec),
    Remove(i64),
    Toggle {
        id: i64,
        enable: bool,
    },
}

/// A target an operator typed, before it is a rule or a row.
///
/// This is the input half of the Scope surface: `golecloud.co.za`,
/// `*.golecloud.co.za`, `203.0.113.10`, `10.0.0.0/24`,
/// `https://app.example.com/api?x=1`, or a CamioQL expression — all normalized
/// to a boundary-safe rule through [`camio_core::normalize_target_input`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetSpec {
    /// What the operator typed.
    pub target: String,
    pub include: bool,
    /// Match subdomains too, when the target is a name.
    pub include_subdomains: bool,
    pub allow_private: bool,
    pub allow_metadata: bool,
    pub enable: bool,
}

impl Default for TargetSpec {
    fn default() -> Self {
        TargetSpec {
            target: String::new(),
            include: true,
            include_subdomains: true,
            allow_private: false,
            allow_metadata: false,
            enable: true,
        }
    }
}

impl TargetSpec {
    /// Read a target spec out of a request body.
    pub fn from_args(args: &Value) -> Self {
        let mut spec = TargetSpec {
            target: args
                .get("target")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string(),
            include: args.get("include").and_then(Value::as_bool).unwrap_or(true),
            include_subdomains: args
                .get("include_subdomains")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            allow_private: args
                .get("allow_private")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            allow_metadata: args
                .get("allow_metadata")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            enable: args.get("enable").and_then(Value::as_bool).unwrap_or(true),
        };
        // An explicitly-supplied expression is the same input in CamioQL form,
        // which is what the surface's "write CamioQL instead" disclosure sends.
        if spec.target.is_empty() {
            if let Some(expression) = args.get("expression").and_then(Value::as_str) {
                spec.target = expression.trim().to_string();
            }
        }
        spec
    }

    /// Normalize the typed target into a rule to add, plus the seed URLs the
    /// resulting rule covers — the URLs a full assessment of this target starts
    /// from. Subdomain matching only applies to names, and is passed through
    /// rather than re-parsed here.
    pub fn normalize(&self) -> std::result::Result<(RuleSpec, NormalizedTarget), String> {
        RuleSpec::from_target(
            &self.target,
            self.include_subdomains,
            self.include,
            self.allow_private,
            self.allow_metadata,
        )
    }
}

/// The rule an operator typed, before it is a row or a [`ScopeRule`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RuleSpec {
    pub expression: String,
    pub include: bool,
    pub enable: bool,
    pub allow_private: bool,
    pub allow_metadata: bool,
}

impl RuleSpec {
    pub fn from_args(args: &Value) -> Self {
        let include_subdomains = args
            .get("include_subdomains")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let target = args
            .get("target")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let raw_expr = args
            .get("expression")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let source_input = target.unwrap_or(raw_expr);
        let expression =
            if !source_input.is_empty() && !camio_core::looks_like_camioql(source_input) {
                match camio_core::normalize_target_input(source_input, include_subdomains) {
                    Ok(norm) => norm.expression,
                    Err(_) => source_input.to_string(),
                }
            } else {
                source_input.to_string()
            };
        RuleSpec {
            expression,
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

    /// Build a scope rule from a plain domain, wildcard, IP, CIDR, URL, or
    /// CamioQL expression, returning both the normalized target metadata and
    /// the ready-to-add `RuleSpec`.
    pub fn from_target(
        input: &str,
        include_subdomains: bool,
        include: bool,
        allow_private: bool,
        allow_metadata: bool,
    ) -> std::result::Result<(Self, camio_core::NormalizedTarget), String> {
        let norm = camio_core::normalize_target_input(input, include_subdomains)?;
        let spec = RuleSpec {
            expression: norm.expression.clone(),
            include,
            enable: true,
            allow_private: include && allow_private,
            allow_metadata: include && allow_metadata,
        };
        spec.validate()?;
        Ok((spec, norm))
    }

    pub fn validate(&self) -> std::result::Result<ScopeRule, String> {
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
        // Reject bare non-CamioQL inputs that would silently compile as FreeText
        // substring matches across raw headers/URLs and cause scope bypasses.
        if !camio_core::looks_like_camioql(expression) {
            let norm = camio_core::normalize_target_input(expression, false)
                .map_err(|e| format!("rule `{expression}` was not added: {e}"))?;
            let rule = if self.include {
                ScopeRule::include(&norm.expression)
            } else {
                ScopeRule::exclude(&norm.expression)
            };
            return rule.map_err(|e| format!("rule `{expression}` was not added: {e}"));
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
///
/// `op:"add"` accepts either a ready CamioQL `expression` or a plain `target`
/// (domain, wildcard, IP, CIDR, URL), because the Scope surface's default field
/// is the plain one and the CamioQL disclosure is the exception. A caller that
/// sends both gets the plain target, which is the more specific intent.
pub fn parse_op(args: &Value) -> std::result::Result<ScopeRulesOp, String> {
    let op = args
        .get("op")
        .and_then(Value::as_str)
        .ok_or("missing `op` (add|remove|toggle|list)")?;
    match op {
        "list" => Ok(ScopeRulesOp::List),
        "add" | "add_target" => {
            // A plain target outranks an expression: the surface sends the
            // target it read, and an expression only when the operator wrote
            // one in the disclosure.
            if args
                .get("target")
                .and_then(Value::as_str)
                .is_some_and(|t| !t.trim().is_empty())
                || (args
                    .get("expression")
                    .and_then(Value::as_str)
                    .is_some_and(|e| !e.trim().is_empty())
                    && !camio_core::looks_like_camioql(
                        args.get("expression").and_then(Value::as_str).unwrap_or(""),
                    ))
            {
                return Ok(ScopeRulesOp::AddTarget(TargetSpec::from_args(args)));
            }
            Ok(ScopeRulesOp::Add(RuleSpec::from_args(args)))
        }
        "remove" => {
            let id = args
                .get("id")
                .and_then(Value::as_i64)
                .ok_or("removing a scope rule needs its `id`")?;
            Ok(ScopeRulesOp::Remove(id))
        }
        "toggle" => {
            let id = args
                .get("id")
                .and_then(Value::as_i64)
                .ok_or("toggling a scope rule needs its `id`")?;
            let enable = args
                .get("enable")
                .and_then(Value::as_bool)
                .ok_or("toggling a scope rule needs `enable` (true|false)")?;
            Ok(ScopeRulesOp::Toggle { id, enable })
        }
        other => Err(format!("unknown op `{other}` (add|remove|toggle|list)")),
    }
}

/// Live, thread-safe scope shared across handlers and UI surfaces.
#[derive(Clone)]
pub struct ScopeLive {
    rules: Arc<Mutex<Vec<ScopeRuleRow>>>,
    scope: Arc<RwLock<Scope>>,
    store: Arc<Mutex<Arc<dyn ScopeRuleStore>>>,
    label: String,
    base_allow_private: bool,
    base_allow_metadata: bool,
}

impl std::fmt::Debug for ScopeLive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ScopeLive(rule(s) in force)")
    }
}

impl ScopeLive {
    /// Load a live scope from `store`, seeding from `seed` on first run when
    /// `store` has no saved rules and `seed` has rules.
    pub fn load(seed: &Scope, store: Arc<dyn ScopeRuleStore>) -> std::result::Result<Self, String> {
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
                    allow_private: rule.include && seed.allow_private,
                    allow_metadata: rule.include && seed.allow_metadata,
                    created_at_ms: at_ms,
                })
                .collect();
            for row in &seeded {
                store.insert_scope_rule(row)?;
            }
            rows = seeded;
        }
        let scope = compile_rows(&rows, seed.allow_private, seed.allow_metadata)?;
        Ok(ScopeLive {
            rules: Arc::new(Mutex::new(rows)),
            scope: Arc::new(RwLock::new(scope)),
            store: Arc::new(Mutex::new(store)),
            label,
            base_allow_private: seed.allow_private,
            base_allow_metadata: seed.allow_metadata,
        })
    }

    /// Underlying shared `RwLock<Scope>` handle so long-lived services (such as
    /// `camio-proxy`) observe live scope edits immediately without restarting.
    pub fn shared_scope(&self) -> Arc<RwLock<Scope>> {
        self.scope.clone()
    }

    /// Re-read durable rules from the backing store and republish the compiled
    /// [`Scope`] so edits made from another process (CLI / web / desktop) are
    /// reflected immediately.
    pub fn reload(&self) -> std::result::Result<Vec<ScopeRuleRow>, String> {
        let rows = self.lock_store().scope_rules()?;
        let scope = compile_rows(&rows, self.base_allow_private, self.base_allow_metadata)?;
        *self.lock_rules() = rows.clone();
        self.publish(scope);
        Ok(rows)
    }

    /// Gate an ACTIVE action against the scope in force right now.
    pub fn gate(
        &self,
        policy: &camio_core::Policy,
        decision: ScopeDecision,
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

    /// Snapshot the current compiled [`Scope`].
    pub fn snapshot(&self) -> Scope {
        self.read_scope().clone()
    }

    /// Read the scope in force right now without cloning it.
    pub fn with_scope<T>(&self, read: impl FnOnce(&Scope) -> T) -> T {
        read(&self.read_scope())
    }

    /// The durable rules, oldest first.
    pub fn rules(&self) -> Vec<ScopeRuleRow> {
        self.lock_rules().clone()
    }

    /// Add a rule.
    pub fn add(&self, spec: &RuleSpec) -> std::result::Result<ScopeRuleRow, String> {
        spec.validate()?;
        let normalized_expr = {
            let raw = spec.expression.trim();
            if camio_core::looks_like_camioql(raw) {
                raw.to_string()
            } else {
                camio_core::normalize_target_input(raw, false)
                    .map(|n| n.expression)
                    .unwrap_or_else(|_| raw.to_string())
            }
        };
        let mut guard = self.lock_rules();
        // Sync with the durable store before allocating an ID so edits made by
        // another process sharing the workspace DB cannot cause PK collisions.
        let store_rows = self.lock_store().scope_rules()?;
        if store_rows != *guard {
            *guard = store_rows;
        }
        if guard.len() >= MAX_SCOPE_RULES {
            return Err(format!(
                "the scope already holds {MAX_SCOPE_RULES} rules; remove one before adding another"
            ));
        }
        let row = ScopeRuleRow {
            id: guard.iter().map(|row| row.id).max().unwrap_or(0) + 1,
            enable: spec.enable,
            include: spec.include,
            expression: normalized_expr,
            // Exclude rules can never weaken the SSRF guard.
            allow_private: spec.include && spec.allow_private,
            allow_metadata: spec.include && spec.allow_metadata,
            created_at_ms: camio_core::approval::now_ms(),
        };
        if guard.iter().any(|stored| is_same_rule(stored, &row)) {
            return Err(format!("rule `{}` is already in the scope", row.expression));
        }
        let mut next = guard.clone();
        next.push(row.clone());
        let scope = compile_rows(&next, self.base_allow_private, self.base_allow_metadata)?;
        self.lock_store().insert_scope_rule(&row)?;
        *guard = next;
        drop(guard);
        self.publish(scope);
        Ok(row)
    }

    /// Remove a rule by id, reporting the row that went away.
    pub fn remove(&self, id: i64) -> std::result::Result<ScopeRuleRow, String> {
        let mut guard = self.lock_rules();
        let Some(index) = guard.iter().position(|row| row.id == id) else {
            return Err(format!("no scope rule with id {id}"));
        };
        let removed = guard[index].clone();
        let mut next = guard.clone();
        next.remove(index);
        let scope = compile_rows(&next, self.base_allow_private, self.base_allow_metadata)?;
        self.lock_store().remove_scope_rule(id)?;
        *guard = next;
        drop(guard);
        self.publish(scope);
        Ok(removed)
    }

    /// Enable or disable an existing rule by id.
    pub fn toggle(&self, id: i64, enable: bool) -> std::result::Result<ScopeRuleRow, String> {
        let mut guard = self.lock_rules();
        let Some(index) = guard.iter().position(|row| row.id == id) else {
            return Err(format!("no scope rule with id {id}"));
        };
        let mut next = guard.clone();
        next[index].enable = enable;
        let updated = next[index].clone();
        let scope = compile_rows(&next, self.base_allow_private, self.base_allow_metadata)?;
        self.lock_store().set_scope_rule_enabled(id, enable)?;
        *guard = next;
        drop(guard);
        self.publish(scope);
        Ok(updated)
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
            "store_path": self
                .lock_store()
                .path()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
        })
    }

    fn read_scope(&self) -> RwLockReadGuard<'_, Scope> {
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
pub fn api_scope_rules(scope: &ScopeLive, op: &ScopeRulesOp) -> std::result::Result<Value, String> {
    match op {
        ScopeRulesOp::List => Ok(scope.state()),
        ScopeRulesOp::Add(spec) => {
            let row = scope.add(spec)?;
            let mut state = scope.state();
            state["ok"] = json!(true);
            state["added"] = row_json(&row);
            Ok(state)
        }
        ScopeRulesOp::AddTarget(spec) => {
            // Normalize first, so a malformed target changes nothing and its
            // answer names what was wrong — a half-added scope is a scope the
            // operator cannot reason about.
            let (rule, normalized) = spec.normalize()?;
            let row = scope.add(&rule)?;
            let mut state = scope.state();
            state["ok"] = json!(true);
            state["added"] = row_json(&row);
            // The seed URLs the new rule covers: what a full assessment of
            // this target starts from, so a caller can go straight on to
            // testing it without re-deriving a URL from an expression.
            state["seed_urls"] = json!(normalized.seed_urls);
            state["target"] = json!({
                "raw": normalized.raw,
                "kind": format!("{:?}", normalized.kind).to_lowercase(),
                "display": normalized.display_target,
                "requires_private": normalized.requires_private,
                "requires_metadata": normalized.requires_metadata,
            });
            Ok(state)
        }
        ScopeRulesOp::Remove(id) => {
            let row = scope.remove(*id)?;
            let mut state = scope.state();
            state["ok"] = json!(true);
            state["removed"] = row_json(&row);
            Ok(state)
        }
        ScopeRulesOp::Toggle { id, enable } => {
            let row = scope.toggle(*id, *enable)?;
            let mut state = scope.state();
            state["ok"] = json!(true);
            state["updated"] = row_json(&row);
            Ok(state)
        }
    }
}

pub fn scope_rules_status(error: &str) -> u16 {
    if error.starts_with("no scope rule with id") {
        404
    } else {
        400
    }
}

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

fn is_same_rule(left: &ScopeRuleRow, right: &ScopeRuleRow) -> bool {
    left.enable == right.enable
        && left.include == right.include
        && left.expression == right.expression
        && left.allow_private == right.allow_private
        && left.allow_metadata == right.allow_metadata
}

fn compile_rows(
    rows: &[ScopeRuleRow],
    base_allow_private: bool,
    base_allow_metadata: bool,
) -> std::result::Result<Scope, String> {
    let mut scope = Scope::new();
    scope.allow_private = base_allow_private;
    scope.allow_metadata = base_allow_metadata;
    // Only enabled INCLUDE rules may opt into private/metadata lab posture;
    // an exclude rule can never weaken the SSRF guard.
    for row in rows.iter().filter(|row| row.enable && row.include) {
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

fn next_id_from(index: usize) -> i64 {
    i64::try_from(index + 1).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "camio-target-{label}-{}",
            camio_core::approval::now_ms()
        ));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    fn live(label: &str) -> (ScopeLive, std::path::PathBuf) {
        let dir = temp_dir(label);
        let store = Arc::new(JsonFileStore::beside_db(&dir.join("workspace.db")));
        let handle = ScopeLive::load(&Scope::new(), store).expect("the scope loads");
        (handle, dir)
    }

    #[test]
    fn a_plain_domain_becomes_a_rule_and_seed_urls_the_assessment_uses() {
        let (handle, dir) = live("domain");
        let out = api_scope_rules(
            &handle,
            &parse_op(&json!({
                "op": "add_target",
                "target": "golecloud.co.za",
                "include_subdomains": true
            }))
            .expect("a plain domain is an add_target"),
        )
        .expect("the target normalizes");

        let expression = out["added"]["expression"].as_str().unwrap_or_default();
        assert!(
            expression.contains("golecloud.co.za"),
            "the rule names the host: {expression}"
        );
        // The seed URLs are what the full assessment starts from: a caller that
        // just put a host in scope must not have to re-derive a URL from an
        // expression to be able to test it.
        let seeds: Vec<String> =
            serde_json::from_value(out["seed_urls"].clone()).expect("seeds are a string list");
        assert!(
            seeds.iter().any(|s| s.contains("golecloud.co.za")),
            "the seeds name the host: {seeds:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_pasted_url_keeps_its_path_in_the_seed() {
        let (handle, dir) = live("url");
        let out = api_scope_rules(
            &handle,
            &parse_op(&json!({
                "op": "add_target",
                "target": "https://app.golecloud.co.za/login?next=/"
            }))
            .expect("a URL is an add_target"),
        )
        .expect("the URL normalizes");
        let seeds: Vec<String> =
            serde_json::from_value(out["seed_urls"].clone()).expect("seeds are a string list");
        assert_eq!(
            seeds.first().map(String::as_str),
            Some("https://app.golecloud.co.za/login?next=/"),
            "the seed is the page they pasted: {seeds:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_expressions_the_normalizer_emits_name_their_host_verbatim() {
        // The web Scope surface decodes a row's expression back into a host to
        // offer "test now", so every shape the normalizer can emit has to keep a
        // `req.host.(eq|cont|like):"<host>"` value in it.
        for (target, subdomains, fragment) in [
            ("golecloud.co.za", true, "\"golecloud.co.za\""),
            ("golecloud.co.za", false, "\"golecloud.co.za\""),
            ("*.golecloud.co.za", true, "\"golecloud.co.za\""),
            (
                "https://app.golecloud.co.za/api",
                true,
                "\"app.golecloud.co.za\"",
            ),
            ("127.0.0.1:7781", true, "\"127.0.0.1\""),
        ] {
            let (spec, norm) = RuleSpec::from_target(target, subdomains, true, false, false)
                .unwrap_or_else(|e| panic!("{target} should normalize: {e}"));
            assert!(
                spec.expression.contains(fragment),
                "{} -> {} (the surface could not read the host back)",
                target,
                spec.expression
            );
            assert!(
                !norm.seed_urls.is_empty(),
                "{target} yields seed URLs the assessment starts from"
            );
        }
    }

    #[test]
    fn a_bad_target_changes_nothing_and_names_the_input() {
        let (handle, dir) = live("bad");
        let error = api_scope_rules(
            &handle,
            &parse_op(&json!({ "op": "add_target", "target": "   " })).expect("the op parses"),
        )
        .expect_err("an unusable target is refused");
        assert!(handle.rules().is_empty(), "no rule was added: {error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_wildcard_and_a_cidr_both_normalize_to_their_own_expression() {
        let (handle, dir) = live("shapes");
        for (target, fragment) in [
            ("*.golecloud.co.za", "golecloud.co.za"),
            ("203.0.113.0/24", "203.0.113.0/24"),
        ] {
            let out = api_scope_rules(
                &handle,
                &parse_op(&json!({ "op": "add_target", "target": target })).expect("the op parses"),
            )
            .unwrap_or_else(|e| panic!("{target} should normalize: {e}"));
            assert!(
                out["added"]["expression"]
                    .as_str()
                    .unwrap_or_default()
                    .contains(fragment),
                "{target} -> {}",
                out["added"]["expression"]
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_plain_target_in_an_expression_field_still_normalizes() {
        // The CamioQL disclosure's "Add rule" button sends `expression`; when
        // what is typed is a domain rather than CamioQL it must still normalize
        // instead of compiling into a substring match across other hosts.
        let (handle, dir) = live("expr-field");
        let out = api_scope_rules(
            &handle,
            &parse_op(&json!({ "op": "add", "expression": "golecloud.co.za" }))
                .expect("a plain domain in the expression field is an add_target"),
        )
        .expect("the domain normalizes");
        assert!(out["added"]["expression"]
            .as_str()
            .unwrap_or_default()
            .contains("golecloud.co.za"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_camioql_expression_stays_an_expression_not_a_target() {
        let (handle, dir) = live("camioql");
        let op = parse_op(&json!({
            "op": "add",
            "expression": r#"req.host.cont:"golecloud.co.za" AND req.path.cont:"/api""#
        }))
        .expect("the op parses");
        assert!(
            matches!(op, ScopeRulesOp::Add(_)),
            "an operator-authored expression is preserved verbatim: {op:?}"
        );
        let out = api_scope_rules(&handle, &op).expect("the expression compiles");
        assert_eq!(
            out["added"]["expression"].as_str(),
            Some(r#"req.host.cont:"golecloud.co.za" AND req.path.cont:"/api""#)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn target_defaults_are_the_friendly_ones() {
        let spec = TargetSpec::from_args(&json!({ "target": "example.com" }));
        assert!(spec.include, "include is the default act");
        assert!(
            spec.include_subdomains,
            "subdomains are the default reading of a domain"
        );
        assert!(
            !spec.allow_private,
            "opening private destinations is never a default"
        );
        assert!(!spec.allow_metadata, "nor is the metadata range");
    }
}
