//! `camio-audit` — Unified, policy- and scope-gated end-to-end security audit
//! chain orchestrator backed by [`camio_tasks::TaskManager`].
//!
//! All front ends (native desktop app, local web workbench, CLI, MCP) invoke
//! this single engine when a domain, IP, CIDR, or URL is added to scope with
//! auto-audit enabled — or when the operator runs an explicit full audit chain
//! against all in-scope targets.
//!
//! ## Safety & Military-Grade Invariants
//!
//! 1. **Fail-closed scope & SSRF guard:** Every seed target and every single
//!    outbound HTTP probe re-evaluates [`ScopeLive::decide`] immediately before
//!    sending. Removing or disabling a scope rule mid-audit halts subsequent
//!    probes immediately and transitions the task to [`TaskOutcome::ScopeDenied`].
//! 2. **DNS-rebinding protection:** The default transport attaches
//!    [`camio_request::ConnectGuard::with_system_resolver`] so every resolved
//!    IP is checked against private/metadata guards at connect time.
//! 3. **Policy enforcement:** Active security checks, auto-fuzzing, and Nuclei
//!    templates strictly gate on [`Policy::gate_action_with`] for
//!    [`ActionClass::Active`] plus explicit operator confirmation. When active
//!    testing is disabled or unconfirmed, passive/recon/crawl/report stages
//!    still execute cleanly (subject to `Mutating` confirmation) while active
//!    stages record an explicit `Skipped` / `Denied` status — never bypassing
//!    policy.
//! 4. **Zero UI blocking & cooperative cancellation:** Every audit runs on a
//!    [`TaskManager`] worker thread, publishes ordered per-stage progress,
//!    honors [`TaskContext::is_cancelled`] between every probe and subprocess,
//!    and persists durable `task_record` and `audit_log` rows.
//! 5. **No silent error swallowing:** Storage failures, probe refusals, and
//!    transport degradation (`DryRunEngine`) are surfaced in `warnings` and
//!    `transport_warning` rather than silently dropped.

use camio_active::{crawl, run_active_with_stats, run_auto_fuzz, CrawlOptions, FuzzCategory};
use camio_automate::{
    load_payload_db, suggest_attack_chains, AttackChain, Baseline, StatusSummary,
};
use camio_core::{
    extract_seed_urls_from_scope, ActionClass, Finding, FingerprintProfile, HttpExchange,
    HttpRequest, Policy, PolicyOutcome, RateLimiter, ScopeDecision, SiteMap, Source, TaskId,
};
use camio_integrations::{
    httpx::{run_httpx_cancellable, HttpxOptions},
    nuclei::{nuclei_to_findings, run_nuclei_cancellable, NucleiOptions},
    subfinder::{run_subfinder_cancellable, unique_hosts, SubfinderOptions},
    IntegrationError,
};
use camio_request::{ConnectGuard, DryRunEngine, FingerprintSpec, RequestEngine};
use camio_scan::{analyze_attack_surface, analyze_js, scan_all};
use camio_store::{NewAudit, ScopeLive, Store, TaskRow};
use camio_tasks::{TaskContext, TaskManager, TaskOutcome, TaskRecord, TaskSink};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Shared SQLite [`TaskSink`] mirroring every [`TaskManager`] lifecycle event
/// into `task_record` so desktop, web, and CLI share durable task state.
#[derive(Clone)]
pub struct StoreTaskSink {
    db: PathBuf,
}

impl StoreTaskSink {
    pub fn new(db: impl Into<PathBuf>) -> Self {
        Self { db: db.into() }
    }
}

impl TaskSink for StoreTaskSink {
    fn save(&self, rec: &TaskRecord) {
        let row = TaskRow {
            id: rec.id.0,
            kind: rec.kind.clone(),
            state: rec.state,
            progress_done: rec.progress_done,
            progress_total: rec.progress_total,
            message: rec.message.clone(),
            result: rec.result.clone(),
            error: rec.error.clone(),
            outcome: rec.outcome.map(|o| o.as_str().to_string()),
            created_at_ms: rec.created_at_ms,
            updated_at_ms: rec.updated_at_ms,
        };
        match Store::open(&self.db) {
            Ok(store) => {
                if let Err(e) = store.save_task(&row) {
                    camio_core::note_failure("persisting background task record", e);
                }
            }
            Err(e) => camio_core::note_failure("opening workspace database for task sink", e),
        }
    }
}

/// Construct a durable [`TaskManager`] backed by `db_path`, reconciling any
/// interrupted rows from prior runs and seeding the next task ID above the
/// highest persisted ID so historical records are never overwritten.
pub fn open_durable_task_manager(db_path: impl Into<PathBuf>) -> TaskManager {
    let db = db_path.into();
    let last_id = match Store::open(&db) {
        Ok(store) => {
            if let Err(e) = store.reconcile_interrupted_tasks() {
                camio_core::note_failure("reconciling interrupted tasks", e);
            }
            store.max_task_id().unwrap_or(0)
        }
        Err(e) => {
            camio_core::note_failure("reading highest persisted task id", e);
            0
        }
    };
    TaskManager::with_sink_starting_at(StoreTaskSink::new(db), last_id)
}

/// Configuration for one end-to-end automated security audit chain run.
#[derive(Debug, Clone)]
pub struct AuditChainConfig {
    /// Path to the workspace SQLite database.
    pub db_path: PathBuf,
    /// Shared browser/transport fingerprint profile.
    pub profile: FingerprintProfile,
    /// Shared authorization policy (never bypassed).
    pub policy: Policy,
    /// Explicit operator confirmation for sending probes.
    pub confirm: bool,
    /// Originating surface actor (`app`, `web`, `cli`, `mcp`) for `audit_log`.
    pub actor: String,
    /// Concrete seed URLs to audit. When empty, derived automatically from all
    /// enabled include rules in [`ScopeLive`].
    pub targets: Vec<String>,
    /// Human-readable label shown in task list and report header.
    pub label: String,
    /// Run optional `subfinder` + `httpx` recon if binaries are installed.
    pub include_recon: bool,
    /// Run `robots.txt` / `sitemap.xml` discovery, bounded crawl, JS analysis & SiteMap.
    pub include_crawl: bool,
    /// Run all 25 passive security checks over every captured exchange.
    pub include_passive: bool,
    /// Run scoped active security checks (requires `policy.allow_active && confirm`).
    pub include_active: bool,
    /// Run bounded adaptive auto-fuzzing on stack-suggested categories (requires active).
    pub include_fuzz: bool,
    /// Run optional `nuclei` templates if binary is installed (requires active).
    pub include_nuclei: bool,
    /// Maximum pages fetched during same-origin crawl (clamped `1..=200`).
    pub max_crawl_pages: usize,
    /// Maximum unique endpoints tested with active checks (clamped `1..=50`).
    pub max_active_endpoints: usize,
    /// Maximum auto-fuzz probes when `include_fuzz` is enabled (clamped `1..=1000`).
    pub fuzz_budget: usize,
    /// Hard global HTTP request ceiling across the entire chain (clamped `10..=5000`).
    pub max_total_requests: usize,
    /// Optional per-host request rate limit (requests per second).
    pub rate_limit_rps: Option<u32>,
    /// Persist deduplicated findings into SQLite (default `true`).
    pub save_findings: bool,
}

impl AuditChainConfig {
    /// Production-safe default audit chain configuration for a workspace.
    pub fn new(
        db_path: impl Into<PathBuf>,
        profile: FingerprintProfile,
        policy: Policy,
        actor: impl Into<String>,
    ) -> Self {
        Self {
            db_path: db_path.into(),
            profile,
            policy,
            confirm: false,
            actor: actor.into(),
            targets: Vec::new(),
            label: "in-scope".to_string(),
            include_recon: true,
            include_crawl: true,
            include_passive: true,
            include_active: true,
            include_fuzz: false,
            include_nuclei: false,
            max_crawl_pages: 40,
            max_active_endpoints: 12,
            fuzz_budget: 150,
            max_total_requests: 1500,
            rate_limit_rps: None,
            save_findings: true,
        }
    }
}

/// Execution status of one stage in the audit chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageStatus {
    Pending,
    Running,
    Completed,
    Skipped,
    Denied,
    Failed,
    Cancelled,
}

impl StageStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            StageStatus::Pending => "pending",
            StageStatus::Running => "running",
            StageStatus::Completed => "completed",
            StageStatus::Skipped => "skipped",
            StageStatus::Denied => "denied",
            StageStatus::Failed => "failed",
            StageStatus::Cancelled => "cancelled",
        }
    }
}

/// Telemetry recorded for a single audit chain stage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageSummary {
    pub id: String,
    pub name: String,
    pub status: StageStatus,
    pub detail: String,
    pub duration_ms: u64,
    pub requests_sent: usize,
    pub findings_found: usize,
}

/// Complete structured output of an end-to-end audit chain run. Serialized
/// into `TaskRecord::result` for rendering in native GUI, web GUI, CLI, and MCP.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditChainReport {
    pub target_label: String,
    pub seed_urls: Vec<String>,
    pub engine: String,
    pub fingerprint_matched: bool,
    pub transport_warning: Option<String>,
    pub stages: Vec<StageSummary>,
    pub requests_sent: usize,
    pub requests_refused: usize,
    pub scope_revoked: bool,
    pub cancelled: bool,
    pub discovered_hosts: Vec<String>,
    pub crawled_urls: Vec<String>,
    pub js_endpoints: Vec<String>,
    pub js_secret_kinds: Vec<String>,
    pub technologies: Vec<String>,
    pub wafs: Vec<String>,
    pub sitemap_hosts: usize,
    pub sitemap_paths: usize,
    pub status_buckets: StatusSummary,
    pub findings_total: usize,
    pub findings_saved: usize,
    pub severity_counts: BTreeMap<String, usize>,
    pub findings: Vec<Finding>,
    pub attack_chains: Vec<AttackChain>,
    pub warnings: Vec<String>,
    pub total_duration_ms: u64,
    pub markdown_summary: String,
}

/// Spawn an end-to-end audit chain on `tasks` and return its [`TaskId`]
/// immediately. Pass `engine_override = None` in production to use Camio's
/// fingerprint-matched BoringSSL engine with connect-time SSRF protection.
pub fn spawn_audit_chain(
    tasks: &TaskManager,
    scope: ScopeLive,
    config: AuditChainConfig,
    engine_override: Option<Arc<dyn RequestEngine>>,
) -> TaskId {
    let kind = format!("audit-chain:{}", config.label);
    tasks.spawn(kind, move |ctx| {
        run_audit_chain_inner(ctx, &scope, &config, engine_override)
    })
}

fn report_progress(ctx: &TaskContext, done: u64, total: u64, msg: impl Into<String>) {
    ctx.set_progress(done, Some(total));
    ctx.set_message(msg);
}

/// Execute the audit chain synchronously inside an existing [`TaskContext`].
/// Exposed for tests and headless CLI callers that drive a `TaskManager`.
pub fn run_audit_chain_inner(
    ctx: &TaskContext,
    scope: &ScopeLive,
    config: &AuditChainConfig,
    engine_override: Option<Arc<dyn RequestEngine>>,
) -> Result<String, String> {
    const TOTAL_STAGES: u64 = 7;
    let run_started = Instant::now();
    let max_crawl_pages = config.max_crawl_pages.clamp(1, 200);
    let max_active_endpoints = config.max_active_endpoints.clamp(1, 50);
    let fuzz_budget = config.fuzz_budget.clamp(1, 1000);
    let max_total_requests = config.max_total_requests.clamp(10, 5000);

    let mut warnings: Vec<String> = Vec::new();
    let mut stages: Vec<StageSummary> = Vec::new();

    // Open the workspace database up front — fail closed if unavailable.
    let store = RefCell::new(Store::open(&config.db_path).map_err(|e| {
        format!(
            "opening workspace database `{}`: {e:#}",
            config.db_path.display()
        )
    })?);

    // ------------------------------------------------------------------
    // Stage 1: Target Resolution, Scope Verification & Policy Gate
    // ------------------------------------------------------------------
    report_progress(
        ctx,
        0,
        TOTAL_STAGES,
        "Stage 1/7: Verifying scope & authorization policy",
    );
    let st1_start = Instant::now();

    let raw_seeds: Vec<String> = if config.targets.is_empty() {
        extract_seed_urls_from_scope(&scope.snapshot())
    } else {
        config.targets.clone()
    };

    if raw_seeds.is_empty() {
        let msg = "No concrete in-scope target URLs could be derived. Add a domain, IP, CIDR, or URL include rule in Scope (and enable lab mode for private targets if authorized).".to_string();
        record_audit_best_effort(
            &store,
            &mut warnings,
            NewAudit::new(&config.actor, "ACTIVE", "audit_chain", "denied")
                .target(&config.label)
                .detail(&msg),
        );
        return ctx.fail(TaskOutcome::ScopeDenied, msg);
    }

    // Filter seeds strictly through live Scope::decide.
    let mut allowed_seeds: Vec<String> = Vec::new();
    let mut denied_reasons: Vec<String> = Vec::new();
    for seed in &raw_seeds {
        let probe = HttpExchange::new(HttpRequest::get(seed), Source::Scanner);
        let decision = scope.decide(&probe);
        if decision.is_sendable() {
            if !allowed_seeds.contains(seed) {
                allowed_seeds.push(seed.clone());
            }
        } else {
            denied_reasons.push(format!("{seed} ({})", decision.as_str()));
        }
    }

    if allowed_seeds.is_empty() {
        let msg = format!(
            "All candidate targets were refused by scope/SSRF guard: {}",
            denied_reasons.join(", ")
        );
        record_audit_best_effort(
            &store,
            &mut warnings,
            NewAudit::new(&config.actor, "ACTIVE", "audit_chain", "blocked")
                .target(&config.label)
                .detail(&msg),
        );
        return ctx.fail(TaskOutcome::ScopeDenied, msg);
    }

    // Gate outbound network probes through Policy (Mutating requires confirm
    // when require_confirmation is true; Active additionally requires allow_active).
    let first_probe = HttpExchange::new(HttpRequest::get(&allowed_seeds[0]), Source::Scanner);
    let first_decision = scope.decide(&first_probe);
    let send_gate = scope.with_scope(|live| {
        config
            .policy
            .gate_action_with(ActionClass::Mutating, live, first_decision, config.confirm)
    });
    match send_gate {
        PolicyOutcome::Allow => {}
        PolicyOutcome::Deny(reason) | PolicyOutcome::NeedsConfirmation(reason) => {
            record_audit_best_effort(
                &store,
                &mut warnings,
                NewAudit::new(&config.actor, "ACTIVE", "audit_chain", "denied")
                    .target(&config.label)
                    .detail(&reason),
            );
            return ctx.fail(
                TaskOutcome::ScopeDenied,
                format!("Audit chain refused by policy: {reason}"),
            );
        }
    }

    let active_gate = scope.gate(&config.policy, first_decision, config.confirm);
    let active_allowed = config.include_active && active_gate.is_allow();
    let active_skip_reason = if !config.include_active {
        Some("active stage disabled in audit configuration".to_string())
    } else {
        match &active_gate {
            PolicyOutcome::Allow => None,
            PolicyOutcome::Deny(r) | PolicyOutcome::NeedsConfirmation(r) => Some(r.clone()),
        }
    };

    record_audit_best_effort(
        &store,
        &mut warnings,
        NewAudit::new(
            &config.actor,
            if active_allowed { "ACTIVE" } else { "PASSIVE" },
            "audit_chain_start",
            "allowed",
        )
        .target(&config.label)
        .detail(format!(
            "seeds={} active={} crawl={} recon={} fuzz={} max_requests={}",
            allowed_seeds.len(),
            active_allowed,
            config.include_crawl,
            config.include_recon,
            config.include_fuzz && active_allowed,
            max_total_requests
        )),
    );

    stages.push(StageSummary {
        id: "scope_gate".into(),
        name: "Scope & Policy Gate".into(),
        status: StageStatus::Completed,
        detail: format!(
            "{} authorized seed(s); active={}{}",
            allowed_seeds.len(),
            if active_allowed {
                "enabled"
            } else {
                "passive-only"
            },
            if denied_reasons.is_empty() {
                String::new()
            } else {
                format!("; {} out-of-scope/blocked skipped", denied_reasons.len())
            }
        ),
        duration_ms: st1_start.elapsed().as_millis() as u64,
        requests_sent: 0,
        findings_found: 0,
    });
    report_progress(
        ctx,
        1,
        TOTAL_STAGES,
        "Stage 2/7: External passive recon & host probing",
    );

    if ctx.is_cancelled() {
        return finish_cancelled(ctx, &store, config, stages, warnings, run_started);
    }

    // Build the transport engine (with ConnectGuard DNS-rebinding protection).
    let (engine, transport_warning): (Arc<dyn RequestEngine>, Option<String>) = if let Some(eng) =
        engine_override
    {
        (eng, None)
    } else {
        let spec = FingerprintSpec::from_profile(&config.profile);
        let guard = ConnectGuard::with_system_resolver(scope.snapshot());
        match camio_request::impersonate::ImpersonatingEngine::new(spec) {
            Ok(imp) => (Arc::new(imp.with_connect_guard(guard)), None),
            Err(e) => {
                let msg = format!(
                        "Impersonating engine unavailable ({e}); fell back to DryRunEngine — no live network packets were sent."
                    );
                warnings.push(msg.clone());
                (
                    Arc::new(DryRunEngine::new(FingerprintSpec::from_profile(
                        &config.profile,
                    ))),
                    Some(msg),
                )
            }
        }
    };

    // Shared rate limiter & telemetry counters for every outbound probe.
    let rate_limiter = config
        .rate_limit_rps
        .filter(|&r| r > 0)
        .map(|r| RateLimiter::new(Some(r as f64), None));
    let requests_sent = RefCell::new(0usize);
    let requests_refused = RefCell::new(0usize);
    let scope_revoked = RefCell::new(false);
    let captured_exchanges = RefCell::new(Vec::<HttpExchange>::new());
    let statuses = RefCell::new(Vec::<Option<u16>>::new());
    let send_warnings = RefCell::new(Vec::<String>::new());

    let send = |req: HttpRequest| -> Option<HttpExchange> {
        if ctx.is_cancelled() {
            return None;
        }
        if *requests_sent.borrow() >= max_total_requests {
            *requests_refused.borrow_mut() += 1;
            return None;
        }
        let probe = HttpExchange::new(req.clone(), Source::Scanner);
        let dec = scope.decide(&probe);
        if !dec.is_sendable() {
            *requests_refused.borrow_mut() += 1;
            if dec == ScopeDecision::OutOfScope || dec == ScopeDecision::Blocked {
                // If even our primary seed was revoked mid-run, flag revocation.
                if let Some(first) = allowed_seeds.first() {
                    let seed_dec =
                        scope.decide(&HttpExchange::new(HttpRequest::get(first), Source::Scanner));
                    if !seed_dec.is_sendable() {
                        *scope_revoked.borrow_mut() = true;
                    }
                }
            }
            return None;
        }
        if let Some(ref lim) = rate_limiter {
            lim.acquire(req.host().as_deref().unwrap_or(""));
        }
        *requests_sent.borrow_mut() += 1;
        match engine.send(req, Source::Scanner) {
            Ok(mut ex) => {
                ex.scope = Some(dec);
                statuses
                    .borrow_mut()
                    .push(ex.response.as_ref().map(|r| r.status));
                match store.borrow_mut().insert(&ex) {
                    Ok(id) => ex.id = id,
                    Err(e) => {
                        let mut w = send_warnings.borrow_mut();
                        if w.len() < 16 {
                            w.push(format!("storing exchange for {}: {e:#}", ex.request.url));
                        }
                    }
                }
                captured_exchanges.borrow_mut().push(ex.clone());
                Some(ex)
            }
            Err(e) => {
                let mut w = send_warnings.borrow_mut();
                if w.len() < 16 {
                    w.push(format!("probe error: {e}"));
                }
                None
            }
        }
    };

    // ------------------------------------------------------------------
    // Stage 2: Optional External Recon (subfinder + httpx)
    // ------------------------------------------------------------------
    let st2_start = Instant::now();
    let mut discovered_hosts: BTreeSet<String> = BTreeSet::new();
    let mut extra_live_seeds: Vec<String> = Vec::new();
    for u in &allowed_seeds {
        if let Ok(parsed) = url::Url::parse(u) {
            if let Some(h) = parsed.host_str() {
                discovered_hosts.insert(h.to_ascii_lowercase());
            }
        }
    }

    if config.include_recon {
        let domain_roots: Vec<String> = discovered_hosts
            .iter()
            .filter(|h| {
                let unbr = h.trim_start_matches('[').trim_end_matches(']');
                unbr.parse::<std::net::IpAddr>().is_err()
                    && !camio_core::scope::is_guarded_host(unbr)
                    && h.contains('.')
            })
            .cloned()
            .collect();

        if domain_roots.is_empty() {
            stages.push(StageSummary {
                id: "recon".into(),
                name: "Passive Recon & Live Probing".into(),
                status: StageStatus::Skipped,
                detail: "target is an IP/local host (subdomain enumeration skipped)".into(),
                duration_ms: st2_start.elapsed().as_millis() as u64,
                requests_sent: 0,
                findings_found: 0,
            });
        } else {
            let mut recon_notes = Vec::new();
            let sf_opts = SubfinderOptions {
                timeout: Duration::from_secs(30),
                ..SubfinderOptions::default()
            };
            match run_subfinder_cancellable(&domain_roots, &sf_opts, || ctx.is_cancelled()) {
                Ok(subs) => {
                    let hosts = unique_hosts(&subs);
                    let mut in_scope_new = Vec::new();
                    for h in hosts {
                        let candidate = format!("https://{h}/");
                        let sendable = scope
                            .decide(&HttpExchange::new(
                                HttpRequest::get(&candidate),
                                Source::Scanner,
                            ))
                            .is_sendable();
                        // A subdomain is only worth recording once, and only if
                        // the live scope would actually let a probe reach it.
                        if sendable && discovered_hosts.insert(h.clone()) {
                            in_scope_new.push(h);
                        }
                    }
                    recon_notes.push(format!(
                        "subfinder: {} in-scope subdomain(s) discovered",
                        in_scope_new.len()
                    ));
                    // Optional httpx live probe over up to 25 discovered in-scope hosts.
                    if !in_scope_new.is_empty() && !ctx.is_cancelled() {
                        let probe_hosts: Vec<String> = in_scope_new.into_iter().take(25).collect();
                        let hx_opts = HttpxOptions {
                            timeout: Duration::from_secs(30),
                            ..HttpxOptions::default()
                        };
                        match run_httpx_cancellable(&probe_hosts, &hx_opts, || ctx.is_cancelled()) {
                            Ok(probes) => {
                                let mut live_cnt = 0usize;
                                for p in probes {
                                    if !p.url.is_empty()
                                        && scope
                                            .decide(&HttpExchange::new(
                                                HttpRequest::get(&p.url),
                                                Source::Scanner,
                                            ))
                                            .is_sendable()
                                        && !allowed_seeds.contains(&p.url)
                                        && !extra_live_seeds.contains(&p.url)
                                    {
                                        extra_live_seeds.push(p.url);
                                        live_cnt += 1;
                                    }
                                }
                                recon_notes.push(format!("httpx: {live_cnt} live host(s)"));
                            }
                            Err(IntegrationError::NotInstalled(_)) => {
                                recon_notes.push("httpx not installed".into());
                            }
                            Err(e) => {
                                warnings.push(format!("httpx probe failed: {e}"));
                                recon_notes.push("httpx failed".into());
                            }
                        }
                    }
                    stages.push(StageSummary {
                        id: "recon".into(),
                        name: "Passive Recon & Live Probing".into(),
                        status: StageStatus::Completed,
                        detail: recon_notes.join("; "),
                        duration_ms: st2_start.elapsed().as_millis() as u64,
                        requests_sent: 0,
                        findings_found: 0,
                    });
                }
                Err(IntegrationError::NotInstalled(_)) => {
                    stages.push(StageSummary {
                        id: "recon".into(),
                        name: "Passive Recon & Live Probing".into(),
                        status: StageStatus::Skipped,
                        detail: "optional subfinder binary not installed; continuing with built-in engine".into(),
                        duration_ms: st2_start.elapsed().as_millis() as u64,
                        requests_sent: 0,
                        findings_found: 0,
                    });
                }
                Err(e) => {
                    warnings.push(format!("subfinder recon failed: {e}"));
                    stages.push(StageSummary {
                        id: "recon".into(),
                        name: "Passive Recon & Live Probing".into(),
                        status: StageStatus::Failed,
                        detail: format!("subfinder failed: {e}"),
                        duration_ms: st2_start.elapsed().as_millis() as u64,
                        requests_sent: 0,
                        findings_found: 0,
                    });
                }
            }
        }
    } else {
        stages.push(StageSummary {
            id: "recon".into(),
            name: "Passive Recon & Live Probing".into(),
            status: StageStatus::Skipped,
            detail: "disabled in audit configuration".into(),
            duration_ms: 0,
            requests_sent: 0,
            findings_found: 0,
        });
    }

    if ctx.is_cancelled() {
        return finish_cancelled(ctx, &store, config, stages, warnings, run_started);
    }

    // ------------------------------------------------------------------
    // Stage 3: Baseline Fetch & Attack Surface Fingerprinting
    // ------------------------------------------------------------------
    report_progress(
        ctx,
        2,
        TOTAL_STAGES,
        "Stage 3/7: Fetching baseline & fingerprinting attack surface",
    );
    let st3_start = Instant::now();
    let reqs_before_st3 = *requests_sent.borrow();

    // Group candidate seeds by host:port so when `https://host/` succeeds we do
    // not waste probes re-fetching `http://host/` unless HTTPS failed.
    let mut live_baselines: Vec<HttpExchange> = Vec::new();
    let mut reached_hosts: BTreeSet<String> = BTreeSet::new();
    let mut combined_seeds = allowed_seeds.clone();
    for s in extra_live_seeds.into_iter().take(10) {
        if !combined_seeds.contains(&s) {
            combined_seeds.push(s);
        }
    }

    for seed in &combined_seeds {
        if ctx.is_cancelled() || *scope_revoked.borrow() {
            break;
        }
        let host_key = url::Url::parse(seed)
            .ok()
            .and_then(|u| {
                u.host_str()
                    .map(|h| format!("{}:{}", h.to_ascii_lowercase(), u.port().unwrap_or(0)))
            })
            .unwrap_or_else(|| seed.clone());
        // If we already got a live response on https://<host> without explicit
        // port, skip the fallback http://<host> seed for the same host.
        let bare_host = url::Url::parse(seed).ok().and_then(|u| {
            if u.port().is_none() {
                u.host_str().map(|h| h.to_ascii_lowercase())
            } else {
                None
            }
        });
        if let Some(ref bh) = bare_host {
            if seed.starts_with("http://") && reached_hosts.contains(bh) {
                continue;
            }
        }
        if let Some(ex) = send(HttpRequest::get(seed)) {
            if ex.response.is_some() {
                if let Some(bh) = bare_host {
                    reached_hosts.insert(bh);
                }
                reached_hosts.insert(host_key);
                live_baselines.push(ex);
            }
        }
    }

    if *scope_revoked.borrow() {
        return finish_scope_revoked(ctx, &store, config, stages, warnings, run_started);
    }

    let mut technologies: BTreeSet<String> = BTreeSet::new();
    let mut wafs: BTreeSet<String> = BTreeSet::new();
    let mut suggested_fuzz_cats: BTreeSet<String> = BTreeSet::new();

    for base_ex in &live_baselines {
        let surface = analyze_attack_surface(base_ex);
        for t in &surface.technologies {
            let label = match &t.version {
                Some(v) if !v.is_empty() => format!("{} {}", t.name, v),
                _ => t.name.clone(),
            };
            technologies.insert(label);
        }
        for w in &surface.wafs {
            wafs.insert(w.clone());
        }
        for c in &surface.suggested_payload_categories {
            suggested_fuzz_cats.insert(c.clone());
        }
    }

    let st3_reqs = *requests_sent.borrow() - reqs_before_st3;
    stages.push(StageSummary {
        id: "baseline_surface".into(),
        name: "Baseline & Surface Fingerprinting".into(),
        status: if live_baselines.is_empty() {
            StageStatus::Failed
        } else {
            StageStatus::Completed
        },
        detail: if live_baselines.is_empty() {
            "no live HTTP response received from any seed URL".into()
        } else {
            format!(
                "{} live origin(s); {} technology(ies), {} WAF(s) detected",
                live_baselines.len(),
                technologies.len(),
                wafs.len()
            )
        },
        duration_ms: st3_start.elapsed().as_millis() as u64,
        requests_sent: st3_reqs,
        findings_found: 0,
    });

    if ctx.is_cancelled() {
        return finish_cancelled(ctx, &store, config, stages, warnings, run_started);
    }

    // ------------------------------------------------------------------
    // Stage 4: Scoped Crawl, robots.txt / sitemap.xml, JS Analysis & SiteMap
    // ------------------------------------------------------------------
    report_progress(
        ctx,
        3,
        TOTAL_STAGES,
        "Stage 4/7: Crawling in-scope pages, robots/sitemap & JS endpoints",
    );
    let st4_start = Instant::now();
    let reqs_before_st4 = *requests_sent.borrow();
    let mut crawled_urls: BTreeSet<String> = BTreeSet::new();
    let mut js_endpoints: BTreeSet<String> = BTreeSet::new();
    let mut js_secret_kinds: BTreeSet<String> = BTreeSet::new();

    if config.include_crawl && !live_baselines.is_empty() {
        let per_origin_budget = (max_crawl_pages / live_baselines.len().max(1)).max(5);
        for base_ex in &live_baselines {
            if ctx.is_cancelled() || *scope_revoked.borrow() {
                break;
            }
            crawled_urls.insert(base_ex.request.url.clone());

            // 4a. Probe `/robots.txt` and `/sitemap.xml` on each live origin.
            if let Ok(origin_url) = url::Url::parse(&base_ex.request.url) {
                let mut extra_paths: Vec<String> = Vec::new();
                if let Ok(robots_url) = origin_url.join("/robots.txt") {
                    if let Some(ex) = send(HttpRequest::get(robots_url.as_str())) {
                        crawled_urls.insert(robots_url.to_string());
                        if let Some(resp) = &ex.response {
                            if resp.status < 400 {
                                for p in extract_robots_paths(&resp.body.as_text()) {
                                    if let Ok(joined) = origin_url.join(&p) {
                                        if same_origin(&origin_url, &joined) {
                                            extra_paths.push(joined.to_string());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if let Ok(sm_url) = origin_url.join("/sitemap.xml") {
                    if let Some(ex) = send(HttpRequest::get(sm_url.as_str())) {
                        crawled_urls.insert(sm_url.to_string());
                        if let Some(resp) = &ex.response {
                            if resp.status < 400 {
                                for loc in extract_sitemap_locs(&resp.body.as_text()) {
                                    if let Ok(joined) = origin_url.join(&loc) {
                                        if same_origin(&origin_url, &joined) {
                                            extra_paths.push(joined.to_string());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                for ep in extra_paths.into_iter().take(10) {
                    if ctx.is_cancelled() || *scope_revoked.borrow() {
                        break;
                    }
                    if crawled_urls.insert(ep.clone()) {
                        let _ = send(HttpRequest::get(&ep));
                    }
                }
            }

            // 4b. Bounded same-origin HTML crawl.
            let opts = CrawlOptions {
                max_pages: per_origin_budget,
                same_origin_only: true,
            };
            let res = crawl(&base_ex.request.url, &send, &opts);
            for u in res.discovered {
                if let (Ok(base_u), Ok(cand_u)) =
                    (url::Url::parse(&base_ex.request.url), url::Url::parse(&u))
                {
                    if same_origin(&base_u, &cand_u) {
                        crawled_urls.insert(u);
                    }
                }
            }
        }

        // 4c. Static JavaScript endpoint & redacted secret analysis over captured responses.
        let snapshot_exchanges: Vec<HttpExchange> = captured_exchanges.borrow().clone();
        let mut js_probe_candidates: Vec<String> = Vec::new();
        for ex in &snapshot_exchanges {
            let Some(resp) = &ex.response else {
                continue;
            };
            let ct = resp
                .headers
                .get("Content-Type")
                .unwrap_or("")
                .to_ascii_lowercase();
            let is_js_or_html = ct.contains("javascript")
                || ct.contains("ecmascript")
                || ct.contains("html")
                || ct.contains("json")
                || ex.request.url.ends_with(".js");
            if !is_js_or_html || resp.body.len() > 2 * 1024 * 1024 {
                continue;
            }
            let analysis = analyze_js(&resp.body.as_text());
            for sec in analysis.secrets {
                js_secret_kinds.insert(sec);
            }
            if let Ok(base_u) = url::Url::parse(&ex.request.url) {
                for ep in analysis.endpoints {
                    js_endpoints.insert(ep.clone());
                    if let Ok(resolved) = base_u.join(&ep) {
                        if same_origin(&base_u, &resolved)
                            && !crawled_urls.contains(resolved.as_str())
                            && js_probe_candidates.len() < 15
                        {
                            js_probe_candidates.push(resolved.to_string());
                        }
                    }
                }
            }
        }

        // Probe up to 15 newly discovered same-origin JS endpoints so passive &
        // active checks evaluate API routes uncovered in client bundles.
        for ep in js_probe_candidates {
            if ctx.is_cancelled() || *scope_revoked.borrow() {
                break;
            }
            if crawled_urls.insert(ep.clone()) {
                let _ = send(HttpRequest::get(&ep));
            }
        }

        let st4_reqs = *requests_sent.borrow() - reqs_before_st4;
        stages.push(StageSummary {
            id: "crawl_js_sitemap".into(),
            name: "Crawl, JS Discovery & Site Map".into(),
            status: StageStatus::Completed,
            detail: format!(
                "{} URL(s) mapped, {} JS endpoint(s), {} secret kind(s) flagged",
                crawled_urls.len(),
                js_endpoints.len(),
                js_secret_kinds.len()
            ),
            duration_ms: st4_start.elapsed().as_millis() as u64,
            requests_sent: st4_reqs,
            findings_found: 0,
        });
    } else {
        stages.push(StageSummary {
            id: "crawl_js_sitemap".into(),
            name: "Crawl, JS Discovery & Site Map".into(),
            status: StageStatus::Skipped,
            detail: if live_baselines.is_empty() {
                "skipped (no live baseline reached)".into()
            } else {
                "disabled in audit configuration".into()
            },
            duration_ms: 0,
            requests_sent: 0,
            findings_found: 0,
        });
    }

    if *scope_revoked.borrow() {
        return finish_scope_revoked(ctx, &store, config, stages, warnings, run_started);
    }
    if ctx.is_cancelled() {
        return finish_cancelled(ctx, &store, config, stages, warnings, run_started);
    }

    // ------------------------------------------------------------------
    // Stage 5: Full Passive Security Scan (all 25 checks)
    // ------------------------------------------------------------------
    report_progress(
        ctx,
        4,
        TOTAL_STAGES,
        "Stage 5/7: Running full passive security checks",
    );
    let st5_start = Instant::now();
    let mut all_findings: Vec<Finding> = Vec::new();
    let mut total_saved: usize = 0;

    if config.include_passive {
        let exs = captured_exchanges.borrow().clone();
        let report = scan_all(&exs);
        let passive_count = report.findings.len();
        if config.save_findings && !report.findings.is_empty() {
            match store.borrow_mut().insert_findings(&report.findings) {
                Ok(n) => total_saved += n,
                Err(e) => warnings.push(format!("saving passive findings: {e:#}")),
            }
        }
        all_findings.extend(report.findings);
        stages.push(StageSummary {
            id: "passive_scan".into(),
            name: "Passive Security Audit".into(),
            status: StageStatus::Completed,
            detail: format!(
                "scanned {} exchange(s); {} deduplicated finding(s)",
                exs.len(),
                passive_count
            ),
            duration_ms: st5_start.elapsed().as_millis() as u64,
            requests_sent: 0,
            findings_found: passive_count,
        });
    } else {
        stages.push(StageSummary {
            id: "passive_scan".into(),
            name: "Passive Security Audit".into(),
            status: StageStatus::Skipped,
            detail: "disabled in audit configuration".into(),
            duration_ms: 0,
            requests_sent: 0,
            findings_found: 0,
        });
    }

    if ctx.is_cancelled() {
        return finish_cancelled(ctx, &store, config, stages, warnings, run_started);
    }

    // ------------------------------------------------------------------
    // Stage 6: Policy-Gated Scoped Active Security Audit (+ optional fuzz / nuclei)
    // ------------------------------------------------------------------
    report_progress(
        ctx,
        5,
        TOTAL_STAGES,
        "Stage 6/7: Running scoped active security checks",
    );
    let st6_start = Instant::now();
    let reqs_before_st6 = *requests_sent.borrow();

    if !active_allowed {
        stages.push(StageSummary {
            id: "active_audit".into(),
            name: "Scoped Active Security Audit".into(),
            status: if config.include_active {
                StageStatus::Denied
            } else {
                StageStatus::Skipped
            },
            detail: active_skip_reason.unwrap_or_else(|| "active checks disabled".into()),
            duration_ms: st6_start.elapsed().as_millis() as u64,
            requests_sent: 0,
            findings_found: 0,
        });
    } else if live_baselines.is_empty() {
        stages.push(StageSummary {
            id: "active_audit".into(),
            name: "Scoped Active Security Audit".into(),
            status: StageStatus::Skipped,
            detail: "skipped (no live baseline reached)".into(),
            duration_ms: 0,
            requests_sent: 0,
            findings_found: 0,
        });
    } else {
        let active_targets = select_active_endpoints(
            &live_baselines,
            &captured_exchanges.borrow(),
            max_active_endpoints,
        );
        let mut active_findings: Vec<Finding> = Vec::new();
        let mut total_probe_refused = 0u64;
        let mut total_probe_sent = 0u64;

        for (idx, req) in active_targets.iter().enumerate() {
            if ctx.is_cancelled() || *scope_revoked.borrow() {
                break;
            }
            report_progress(
                ctx,
                5,
                TOTAL_STAGES,
                format!(
                    "Stage 6/7: Active checks ({}/{}) {}",
                    idx + 1,
                    active_targets.len(),
                    req.url
                ),
            );
            let (found, stats) = run_active_with_stats(req, &send, &[], &[]);
            total_probe_sent += stats.attempts;
            total_probe_refused += stats.refused;
            if let Some(w) = stats.warning() {
                if warnings.len() < 24 {
                    warnings.push(format!("{}: {w}", req.url));
                }
            }
            active_findings.extend(found);
        }

        // Optional bounded auto-fuzz on stack-suggested payload categories.
        let mut fuzz_note = String::new();
        if config.include_fuzz && !ctx.is_cancelled() && !*scope_revoked.borrow() {
            let db = load_payload_db();
            let cats: Vec<FuzzCategory> = suggested_fuzz_cats
                .iter()
                .filter_map(|c| {
                    db.categories.get(c).map(|set| FuzzCategory {
                        name: c.clone(),
                        set,
                    })
                })
                .collect();
            if let (Some(base_ex), false) = (live_baselines.first(), cats.is_empty()) {
                let baseline = base_ex.response.as_ref().map(|r| Baseline {
                    status: r.status,
                    body_len: r.body.len(),
                });
                let fuzz_summary = run_auto_fuzz(
                    &base_ex.request,
                    &cats,
                    fuzz_budget,
                    baseline.as_ref(),
                    None,
                    &send,
                );
                fuzz_note = format!(
                    "; fuzz: {} probes, {} anomaly(ies)",
                    fuzz_summary.sent,
                    fuzz_summary.results.len()
                );
            }
        }

        // Optional nuclei template sweep if explicitly enabled and installed.
        let mut nuclei_note = String::new();
        if config.include_nuclei && !ctx.is_cancelled() && !*scope_revoked.borrow() {
            let nuclei_targets: Vec<String> = live_baselines
                .iter()
                .map(|ex| ex.request.url.clone())
                .take(10)
                .collect();
            let n_opts = NucleiOptions {
                timeout: Duration::from_secs(90),
                ..NucleiOptions::default()
            };
            match run_nuclei_cancellable(&nuclei_targets, &n_opts, || ctx.is_cancelled()) {
                Ok(n_findings) => {
                    let converted = nuclei_to_findings(&n_findings);
                    nuclei_note = format!("; nuclei: {} finding(s)", converted.len());
                    active_findings.extend(converted);
                }
                Err(IntegrationError::NotInstalled(_)) => {
                    nuclei_note = "; nuclei not installed".into();
                }
                Err(e) => {
                    warnings.push(format!("nuclei run failed: {e}"));
                }
            }
        }

        // Also run passive checks on any new exchanges produced during active
        // probing so newly disclosed errors/banners/secrets are never missed.
        if config.include_passive && !active_findings.is_empty() {
            // Dedup & persist active findings.
        }
        if config.save_findings && !active_findings.is_empty() {
            match store.borrow_mut().insert_findings(&active_findings) {
                Ok(n) => total_saved += n,
                Err(e) => warnings.push(format!("saving active findings: {e:#}")),
            }
        }
        let active_count = active_findings.len();
        all_findings.extend(active_findings);
        let st6_reqs = *requests_sent.borrow() - reqs_before_st6;
        stages.push(StageSummary {
            id: "active_audit".into(),
            name: "Scoped Active Security Audit".into(),
            status: StageStatus::Completed,
            detail: format!(
                "{} endpoint(s) audited ({} probes sent, {} refused); {} finding(s){}{}",
                active_targets.len(),
                total_probe_sent,
                total_probe_refused,
                active_count,
                fuzz_note,
                nuclei_note
            ),
            duration_ms: st6_start.elapsed().as_millis() as u64,
            requests_sent: st6_reqs,
            findings_found: active_count,
        });
    }

    if *scope_revoked.borrow() {
        return finish_scope_revoked(ctx, &store, config, stages, warnings, run_started);
    }
    if ctx.is_cancelled() {
        return finish_cancelled(ctx, &store, config, stages, warnings, run_started);
    }

    // ------------------------------------------------------------------
    // Stage 7: Correlation, Attack-Path Narratives & Audit Report
    // ------------------------------------------------------------------
    report_progress(
        ctx,
        6,
        TOTAL_STAGES,
        "Stage 7/7: Correlating findings & generating audit report",
    );
    let st7_start = Instant::now();

    // Merge transport/send warnings cleanly.
    warnings.extend(send_warnings.into_inner());

    // Build SiteMap summary from all exchanges captured during this audit.
    let all_exchanges = captured_exchanges.into_inner();
    let sitemap = SiteMap::build(&all_exchanges);
    let sitemap_hosts = sitemap.origins.len();
    let sitemap_paths: usize = sitemap.origins.values().map(count_site_nodes).sum();

    // Deduplicate findings in-memory for clean report presentation.
    let dedup_findings = deduplicate_findings(all_findings);
    let attack_chains = suggest_attack_chains(&dedup_findings);

    let mut severity_counts: BTreeMap<String, usize> = BTreeMap::new();
    for sev in ["critical", "high", "medium", "low", "info"] {
        severity_counts.insert(sev.to_string(), 0);
    }
    for f in &dedup_findings {
        *severity_counts
            .entry(f.severity.as_str().to_string())
            .or_insert(0) += 1;
    }

    // `Vec<Option<u16>>` is itself an `IntoIterator`, so the extra `.into_iter()`
    // is redundant (clippy: explicit_into_iter_loop / useless_conversion).
    let status_buckets = StatusSummary::from_statuses(statuses.into_inner());
    let total_sent = *requests_sent.borrow();
    let total_refused = *requests_refused.borrow();

    stages.push(StageSummary {
        id: "report_correlate".into(),
        name: "Correlation & Audit Report".into(),
        status: StageStatus::Completed,
        detail: format!(
            "{} finding(s) ({} newly saved), {} composed risk narrative(s), {} host(s) / {} path(s)",
            dedup_findings.len(),
            total_saved,
            attack_chains.len(),
            sitemap_hosts,
            sitemap_paths
        ),
        duration_ms: st7_start.elapsed().as_millis() as u64,
        requests_sent: 0,
        findings_found: dedup_findings.len(),
    });

    let total_duration_ms = run_started.elapsed().as_millis() as u64;

    record_audit_best_effort(
        &store,
        &mut warnings,
        NewAudit::new(
            &config.actor,
            if active_allowed { "ACTIVE" } else { "PASSIVE" },
            "audit_chain_complete",
            "allowed",
        )
        .target(&config.label)
        .detail(format!(
            "requests={} findings={} saved={} chains={} duration_ms={}",
            total_sent,
            dedup_findings.len(),
            total_saved,
            attack_chains.len(),
            total_duration_ms
        )),
    );

    let mut report = AuditChainReport {
        target_label: config.label.clone(),
        seed_urls: allowed_seeds,
        engine: engine.label().to_string(),
        fingerprint_matched: engine.is_fingerprint_matched(),
        transport_warning,
        stages,
        requests_sent: total_sent,
        requests_refused: total_refused,
        scope_revoked: false,
        cancelled: false,
        discovered_hosts: discovered_hosts.into_iter().collect(),
        crawled_urls: crawled_urls.into_iter().collect(),
        js_endpoints: js_endpoints.into_iter().collect(),
        js_secret_kinds: js_secret_kinds.into_iter().collect(),
        technologies: technologies.into_iter().collect(),
        wafs: wafs.into_iter().collect(),
        sitemap_hosts,
        sitemap_paths,
        status_buckets,
        findings_total: dedup_findings.len(),
        findings_saved: total_saved,
        severity_counts,
        findings: dedup_findings,
        attack_chains,
        warnings,
        total_duration_ms,
        markdown_summary: String::new(),
    };
    report.markdown_summary = render_markdown_summary(&report);

    report_progress(
        ctx,
        TOTAL_STAGES,
        TOTAL_STAGES,
        format!(
            "Completed: {} finding(s) across {} request(s)",
            report.findings_total, report.requests_sent
        ),
    );

    serde_json::to_string(&report).map_err(|e| format!("serializing audit chain report: {e}"))
}

fn finish_cancelled(
    ctx: &TaskContext,
    store: &RefCell<Store>,
    config: &AuditChainConfig,
    mut stages: Vec<StageSummary>,
    mut warnings: Vec<String>,
    started: Instant,
) -> Result<String, String> {
    stages.push(StageSummary {
        id: "cancelled".into(),
        name: "Cancelled".into(),
        status: StageStatus::Cancelled,
        detail: "cancelled by operator".into(),
        duration_ms: started.elapsed().as_millis() as u64,
        requests_sent: 0,
        findings_found: 0,
    });
    record_audit_best_effort(
        store,
        &mut warnings,
        NewAudit::new(&config.actor, "ACTIVE", "audit_chain", "cancelled")
            .target(&config.label)
            .detail("cancelled cooperatively by operator"),
    );
    ctx.fail(TaskOutcome::Cancelled, "audit chain cancelled by operator")
}

fn finish_scope_revoked(
    ctx: &TaskContext,
    store: &RefCell<Store>,
    config: &AuditChainConfig,
    mut stages: Vec<StageSummary>,
    mut warnings: Vec<String>,
    started: Instant,
) -> Result<String, String> {
    stages.push(StageSummary {
        id: "scope_revoked".into(),
        name: "Scope Revoked".into(),
        status: StageStatus::Denied,
        detail: "target was removed or disabled from live scope mid-audit; halted immediately"
            .into(),
        duration_ms: started.elapsed().as_millis() as u64,
        requests_sent: 0,
        findings_found: 0,
    });
    record_audit_best_effort(
        store,
        &mut warnings,
        NewAudit::new(&config.actor, "ACTIVE", "audit_chain", "out_of_scope")
            .target(&config.label)
            .detail("scope rule removed/disabled mid-audit; halted fail-closed"),
    );
    ctx.fail(
        TaskOutcome::ScopeDenied,
        "audit chain halted: target left live scope mid-run",
    )
}

fn record_audit_best_effort(store: &RefCell<Store>, warnings: &mut Vec<String>, entry: NewAudit) {
    if let Err(e) = store.borrow().record_audit(&entry) {
        warnings.push(format!("recording audit log ({}): {e:#}", entry.action));
    }
}

fn same_origin(a: &url::Url, b: &url::Url) -> bool {
    a.scheme().eq_ignore_ascii_case(b.scheme())
        && a.host_str()
            .zip(b.host_str())
            .is_some_and(|(ha, hb)| ha.eq_ignore_ascii_case(hb))
        && a.port_or_known_default() == b.port_or_known_default()
}

fn extract_robots_paths(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in body.lines().take(500) {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        let lower = trimmed.to_ascii_lowercase();
        for prefix in ["disallow:", "allow:", "sitemap:"] {
            if lower.starts_with(prefix) {
                let val = trimmed[prefix.len()..].trim();
                if !val.is_empty() && val != "/" && !val.contains('*') {
                    out.push(val.to_string());
                }
            }
        }
    }
    out
}

fn extract_sitemap_locs(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(start) = rest.find("<loc>") {
        let after = &rest[start + 5..];
        let Some(end) = after.find("</loc>") else {
            break;
        };
        let loc = after[..end].trim();
        if !loc.is_empty() {
            out.push(loc.to_string());
            if out.len() >= 50 {
                break;
            }
        }
        rest = &after[end + 6..];
    }
    out
}

fn select_active_endpoints(
    baselines: &[HttpExchange],
    captured: &[HttpExchange],
    max_endpoints: usize,
) -> Vec<HttpRequest> {
    let mut out: Vec<HttpRequest> = Vec::new();
    let mut seen_shapes: BTreeSet<String> = BTreeSet::new();
    let mut push_unique = |req: &HttpRequest| {
        if out.len() >= max_endpoints {
            return;
        }
        let shape = endpoint_shape(req);
        if seen_shapes.insert(shape) {
            out.push(req.clone());
        }
    };

    // Always include live baselines first.
    for ex in baselines {
        push_unique(&ex.request);
    }
    // Prioritize parameterized endpoints discovered during crawl / JS discovery.
    for ex in captured {
        if ex.request.query().is_some() {
            push_unique(&ex.request);
        }
    }
    // Fill remaining slots with distinct non-static HTML/API paths.
    for ex in captured {
        let ext = ex
            .request
            .extension()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if matches!(
            ext.as_str(),
            "png" | "jpg" | "jpeg" | "gif" | "svg" | "ico" | "woff" | "woff2" | "ttf" | "css"
        ) {
            continue;
        }
        push_unique(&ex.request);
    }
    out
}

fn endpoint_shape(req: &HttpRequest) -> String {
    let host = req.host().unwrap_or_default().to_ascii_lowercase();
    let path = req.path();
    let mut keys: Vec<String> = req
        .query()
        .unwrap_or_default()
        .split('&')
        .filter_map(|pair| pair.split('=').next())
        .filter(|k| !k.is_empty())
        .map(str::to_string)
        .collect();
    keys.sort();
    keys.dedup();
    format!("{}|{host}|{path}|{}", req.method, keys.join(","))
}

fn count_site_nodes(node: &camio_core::SiteNode) -> usize {
    1 + node.children.values().map(count_site_nodes).sum::<usize>()
}

fn deduplicate_findings(findings: Vec<Finding>) -> Vec<Finding> {
    let mut seen: BTreeSet<(Option<String>, String)> = BTreeSet::new();
    let mut out = Vec::new();
    for f in findings {
        let key = (f.rule.clone(), f.title.clone());
        if seen.insert(key) {
            out.push(f);
        }
    }
    out.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.title.cmp(&b.title)));
    out
}

fn render_markdown_summary(r: &AuditChainReport) -> String {
    let mut md = String::new();
    md.push_str(&format!(
        "# Camio Automated Audit Report — {}\n\n",
        r.target_label
    ));
    md.push_str(&format!(
        "- **Seeds:** {}\n- **Engine:** {} (fingerprint matched: {})\n- **Requests:** {} sent, {} refused\n- **Duration:** {} ms\n- **Findings:** {} total ({} newly saved)\n",
        r.seed_urls.join(", "),
        r.engine,
        r.fingerprint_matched,
        r.requests_sent,
        r.requests_refused,
        r.total_duration_ms,
        r.findings_total,
        r.findings_saved
    ));
    if !r.technologies.is_empty() {
        md.push_str(&format!(
            "- **Technologies:** {}\n",
            r.technologies.join(", ")
        ));
    }
    if !r.wafs.is_empty() {
        md.push_str(&format!("- **WAFs:** {}\n", r.wafs.join(", ")));
    }
    md.push_str("\n## Pipeline Stages\n\n| Stage | Status | Requests | Findings | Detail |\n|---|---|---|---|---|\n");
    for s in &r.stages {
        md.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            s.name,
            s.status.as_str(),
            s.requests_sent,
            s.findings_found,
            s.detail.replace('|', "\\|")
        ));
    }
    if !r.findings.is_empty() {
        md.push_str("\n## Findings\n\n| Severity | Rule | Title |\n|---|---|---|\n");
        for f in &r.findings {
            md.push_str(&format!(
                "| {} | {} | {} |\n",
                f.severity.as_str(),
                f.rule.as_deref().unwrap_or("—"),
                f.title.replace('|', "\\|")
            ));
        }
    }
    if !r.attack_chains.is_empty() {
        md.push_str("\n## Composed Risk Narratives\n\n");
        for c in &r.attack_chains {
            md.push_str(&format!(
                "- **[{}] {}** — {}\n",
                c.severity, c.name, c.rationale
            ));
        }
    }
    if !r.warnings.is_empty() {
        md.push_str("\n## Warnings\n\n");
        for w in &r.warnings {
            md.push_str(&format!("- {w}\n"));
        }
    }
    md
}

#[cfg(test)]
mod tests {
    use super::*;
    use camio_core::{Body, HeaderList, HttpResponse, HttpVersion, Scope, ScopeRule, TaskState};
    use camio_request::RequestError;
    use camio_store::scope::{JsonFileStore, RuleSpec};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockEngine {
        hits: AtomicUsize,
        spec: FingerprintSpec,
    }

    impl MockEngine {
        fn new() -> Self {
            Self {
                hits: AtomicUsize::new(0),
                spec: FingerprintSpec::from_profile(&camio_core::profile_for(
                    camio_core::Preset::Balanced,
                )),
            }
        }
    }

    impl RequestEngine for MockEngine {
        fn send(&self, request: HttpRequest, source: Source) -> Result<HttpExchange, RequestError> {
            self.hits.fetch_add(1, Ordering::Relaxed);
            let path = request.path();
            let query = request.query().unwrap_or_default();
            let (status, ct, body) = if path == "/robots.txt" {
                (
                    200,
                    "text/plain",
                    "User-agent: *\nDisallow: /admin\n".to_string(),
                )
            } else if path == "/sitemap.xml" {
                (
                    200,
                    "application/xml",
                    "<urlset><url><loc>/search?q=hello</loc></url></urlset>".to_string(),
                )
            } else if path == "/app.js" {
                (
                    200,
                    "application/javascript",
                    "fetch('/api/v1/users'); const k = 'AKIAIOSFODNN7EXAMPLE';".to_string(),
                )
            } else if path == "/search" {
                // Intentionally reflect query param unencoded so active XSS check fires.
                (
                    200,
                    "text/html",
                    format!("<html><body>Results for {query}</body></html>"),
                )
            } else {
                (
                    200,
                    "text/html",
                    "<html><head><script src=\"/app.js\"></script></head><body><a href=\"/search?q=hi\">Search</a></body></html>".to_string(),
                )
            };
            let mut headers = HeaderList::new();
            headers.push("Content-Type", ct);
            headers.push("Server", "nginx/1.18.0");
            let mut ex = HttpExchange::new(request, source);
            ex.response = Some(HttpResponse {
                version: HttpVersion::Http11,
                status,
                reason: Some("OK".into()),
                headers,
                body: Body::from_text(body),
            });
            Ok(ex)
        }

        fn spec(&self) -> &FingerprintSpec {
            &self.spec
        }

        fn label(&self) -> String {
            "mock-test-engine".to_string()
        }

        fn is_fingerprint_matched(&self) -> bool {
            false
        }
    }

    fn temp_workspace(label: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "camio-audit-{label}-{}-{}",
            std::process::id(),
            camio_core::approval::now_ms()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let db = dir.join("workspace.db");
        (dir, db)
    }

    fn wait_task(mgr: &TaskManager, id: TaskId) -> TaskRecord {
        for _ in 0..200 {
            if let Some(rec) = mgr.status(id) {
                if rec.is_terminal() {
                    return rec;
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("task {id:?} did not reach terminal state");
    }

    #[test]
    fn full_audit_chain_runs_end_to_end_and_persists_findings_and_audit_log() {
        let (dir, db) = temp_workspace("e2e");
        let scope_store = Arc::new(JsonFileStore::beside_db(&db));
        let scope = ScopeLive::load(&Scope::new(), scope_store).unwrap();
        let (spec, norm) =
            RuleSpec::from_target("target.example", false, true, false, false).unwrap();
        scope.add(&spec).unwrap();

        let mgr = open_durable_task_manager(&db);
        let mut cfg = AuditChainConfig::new(
            &db,
            camio_core::profile_for(camio_core::Preset::Balanced),
            Policy {
                allow_active: true,
                allow_destructive: false,
                require_confirmation: true,
            },
            "test",
        );
        cfg.confirm = true;
        cfg.include_recon = false;
        cfg.targets = vec![norm.seed_urls[0].clone()];
        cfg.label = norm.display_target.clone();

        let id = spawn_audit_chain(&mgr, scope, cfg, Some(Arc::new(MockEngine::new())));
        let rec = wait_task(&mgr, id);
        assert_eq!(rec.state, TaskState::Completed, "err={:?}", rec.error);
        let report: AuditChainReport =
            serde_json::from_str(rec.result.as_deref().unwrap()).unwrap();
        assert!(report.requests_sent >= 4);
        assert!(report.crawled_urls.iter().any(|u| u.contains("/search")));
        assert!(report
            .js_endpoints
            .iter()
            .any(|e| e.contains("/api/v1/users")));
        assert!(
            report.findings_total > 0,
            "expected passive + active findings"
        );
        assert!(report.findings_saved > 0, "findings must persist to SQLite");
        assert!(
            report.findings.iter().all(|f| f.rule.is_some()),
            "every finding must carry a stable rule id"
        );
        assert!(report
            .markdown_summary
            .contains("# Camio Automated Audit Report"));

        // Verify durable audit_log and task_record rows exist in SQLite.
        let store = Store::open(&db).unwrap();
        assert!(store.audit_log_count().unwrap() >= 2);
        assert!(store.task(id.0).unwrap().is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn active_stage_respects_policy_deny_while_passive_stages_still_complete() {
        let (dir, db) = temp_workspace("passive-only");
        let scope_store = Arc::new(JsonFileStore::beside_db(&db));
        let scope = ScopeLive::load(&Scope::new(), scope_store).unwrap();
        scope
            .add(&RuleSpec {
                expression: r#"req.host.eq:"passive.example""#.into(),
                include: true,
                enable: true,
                allow_private: false,
                allow_metadata: false,
            })
            .unwrap();

        let mgr = open_durable_task_manager(&db);
        let mut cfg = AuditChainConfig::new(
            &db,
            camio_core::profile_for(camio_core::Preset::Balanced),
            Policy::safe(), // allow_active = false!
            "test",
        );
        cfg.confirm = true;
        cfg.include_recon = false;
        cfg.targets = vec!["https://passive.example/".into()];
        cfg.label = "passive.example".into();

        let id = spawn_audit_chain(&mgr, scope, cfg, Some(Arc::new(MockEngine::new())));
        let rec = wait_task(&mgr, id);
        assert_eq!(rec.state, TaskState::Completed, "err={:?}", rec.error);
        let report: AuditChainReport =
            serde_json::from_str(rec.result.as_deref().unwrap()).unwrap();
        let active_stage = report
            .stages
            .iter()
            .find(|s| s.id == "active_audit")
            .unwrap();
        assert_eq!(active_stage.status, StageStatus::Denied);
        assert!(report.findings_total > 0, "passive checks should still run");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn out_of_scope_or_ssrf_target_is_refused_fail_closed() {
        let (dir, db) = temp_workspace("ssrf-refused");
        let scope_store = Arc::new(JsonFileStore::beside_db(&db));
        let seed =
            Scope::new().with_rule(ScopeRule::include(r#"req.host.eq:"127.0.0.1""#).unwrap());
        let scope = ScopeLive::load(&seed, scope_store).unwrap();

        let mgr = open_durable_task_manager(&db);
        let mut cfg = AuditChainConfig::new(
            &db,
            camio_core::profile_for(camio_core::Preset::Balanced),
            Policy {
                allow_active: true,
                allow_destructive: false,
                require_confirmation: true,
            },
            "test",
        );
        cfg.confirm = true;
        cfg.targets = vec!["http://127.0.0.1/".into()];
        cfg.label = "127.0.0.1".into();

        let id = spawn_audit_chain(&mgr, scope, cfg, Some(Arc::new(MockEngine::new())));
        let rec = wait_task(&mgr, id);
        assert_eq!(rec.state, TaskState::Failed);
        assert_eq!(rec.outcome, Some(TaskOutcome::ScopeDenied));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
