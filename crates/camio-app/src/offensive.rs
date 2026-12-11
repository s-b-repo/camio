//! Offensive surfaces the native app was missing relative to the web workbench
//! (plan §7 "no gaps"): multi-step attack chains, finding retest, crawling, and
//! the headless DAST contract.
//!
//! Every one of these goes through the one shared scope + policy engine, the
//! same as the UI, CLI and MCP paths (plan §16).
//!
//! Three of the four SEND traffic. `retest`, `crawl` and `dast` each gate their
//! action class through [`Policy::gate_action_with`] *before* a request is
//! built, and then re-check scope on every individual probe inside the `Sender`
//! closure they hand to `camio_active` — the same two-stage pattern the CLI and
//! the web handlers use. There is no second, weaker send path in this pane.
//! `chains` composes only from findings already stored, so it never sends.
//!
//! Each surface mirrors the CLI command and the web API of the same name, so the
//! front ends cannot drift on what a run sends or what it reports.
//!
//! The runs are synchronous, like the native app's other sending surfaces
//! (`run_fuzz`, `run_active_scan`, `run_autopilot`): the matched request engine
//! and the store live on the UI thread and there is no duplicate transport to
//! keep in sync. A crawl or DAST run therefore blocks the window for its
//! duration, which is why the page budget is clamped and shown before it runs.

use super::Output;
use camio_core::{
    ActionClass, Finding, FindingId, HttpExchange, HttpRequest, Policy, PolicyOutcome, Scope,
    Severity, Source,
};
use camio_store::{NewAudit, Store};
use egui::RichText;
use std::sync::mpsc;

/// The worker channel a chain run reports back on.
type ChainRunChannel = mpsc::Receiver<Result<(Vec<String>, u64), String>>;

/// The actor written into the durable audit log for actions this pane takes
/// (plan §F02). The CLI writes `cli` and MCP writes `mcp`; the native app is its
/// own actor so a row says which front end made the call.
const AUDIT_ACTOR: &str = "app";

#[derive(Default)]
pub(super) struct OffensivePane {
    /// Chains: only list chains at or above this severity (blank = all).
    pub chains_min_sev: String,
    /// Chains: the base request every executable chain is built from (absolute
    /// URL). A chain is a request builder, so it needs one to start from.
    pub chains_url: String,
    /// Chains: optional OAST base for the blind blueprints.
    pub chains_oast: String,
    /// Chains: inject into the POST body instead of the first query parameter.
    pub chains_body_site: bool,
    /// Chains: the running chain's live progress, when one is executing.
    pub chains_running: Option<String>,
    /// Chains: the worker channel while a chain is executing on a thread.
    pub chains_pending: Option<ChainRunChannel>,
    /// Chains: the last run's per-step log, shown under the surface.
    pub chains_log: Vec<String>,
    // Retest
    pub retest_id: String,
    pub retest_mark: bool,
    /// The stored findings, so the operator can see the id they are about to
    /// retest. Loaded on the first visit and refreshed explicitly rather than
    /// re-read from SQLite on every frame.
    pub retest_findings: Vec<Finding>,
    pub retest_loaded: bool,
    // Crawl
    pub crawl_limit: String,
    pub crawl_cross_origin: bool,
    // DAST
    pub dast_fail_on: String,
    pub dast_save: bool,
}

impl super::CamioApp {
    /// Multi-step attack chains composed from the stored findings.
    pub(super) fn chains_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Attack chains");
        ui.label(
            "Which stored vulnerabilities combine into a higher-impact exploitation path. \
             Composed from the findings already in this workspace — nothing is sent.",
        );
        ui.horizontal(|ui| {
            ui.label("Minimum severity");
            ui.add(
                egui::TextEdit::singleline(&mut self.offensive.chains_min_sev)
                    .hint_text("info|low|medium|high|critical")
                    .desired_width(130.0),
            );
            if ui.button("Compose chains").clicked() {
                self.run_chains();
            }
        });
        ui.add_space(10.0);
        ui.label(
            RichText::new("Run an executable chain")
                .strong()
                .color(egui::Color32::from_rgb(210, 153, 34)),
        );
        ui.label(
            "The narratives above are prose. This compiles the same findings into a real \
             multi-step chain — step 2 is built from step 1's response — and runs it \
             through the same scope/policy-gated engine as every other surface.",
        );
        ui.horizontal(|ui| {
            ui.label("Base URL");
            ui.add(
                egui::TextEdit::singleline(&mut self.offensive.chains_url)
                    .hint_text("https://target/search?q=hi")
                    .desired_width(360.0),
            );
        });
        ui.horizontal_wrapped(|ui| {
            ui.label("OAST base (optional)");
            ui.add(
                egui::TextEdit::singleline(&mut self.offensive.chains_oast)
                    .hint_text("https://oast.example/token")
                    .desired_width(240.0),
            );
            ui.checkbox(&mut self.offensive.chains_body_site, "inject into body");
        });
        ui.horizontal(|ui| {
            let armed = ui
                .add_enabled(self.confirm, egui::Button::new("Run chain (sends)"))
                .clicked();
            if armed {
                self.run_executable_chains(ui.ctx());
            }
            if !self.confirm {
                ui.label(RichText::new("tick confirm first").small().weak());
            }
        });
        // A live progress line: the chain's steps are the unit of progress, and
        // "waiting" with no indication of *how far along* is the worst possible
        // state for a multi-request run.
        if let Some(step) = &self.offensive.chains_running {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(RichText::new(format!("running: {step}")).small());
            });
        }
        if !self.offensive.chains_log.is_empty() {
            ui.add_space(6.0);
            for line in &self.offensive.chains_log {
                ui.label(RichText::new(line).small().monospace());
            }
        }
    }

    /// Re-send a stored finding's evidence request and re-run its checks (F14).
    pub(super) fn retest_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Retest finding");
        ui.label(
            "Re-send the finding's evidence request and report whether it still fires. \
             Sends ACTIVE probes — in-scope + confirm required.",
        );
        // Loaded once per visit: a retest that re-triages a finding invalidates
        // the list, and re-reading it every frame would hit SQLite per repaint.
        if !self.offensive.retest_loaded {
            self.load_retest_findings();
        }
        ui.horizontal(|ui| {
            ui.label("Finding id");
            ui.add(egui::TextEdit::singleline(&mut self.offensive.retest_id).desired_width(80.0));
            if ui.button("Reload findings").clicked() {
                self.load_retest_findings();
            }
        });
        let mut picked: Option<i64> = None;
        if self.offensive.retest_findings.is_empty() {
            ui.weak("No findings stored yet — run a scan first, then retest one of its findings.");
        } else {
            egui::ScrollArea::vertical()
                .id_salt("retest-findings")
                .max_height(170.0)
                .show(ui, |ui| {
                    egui::Grid::new("retest-findings")
                        .striped(true)
                        .show(ui, |ui| {
                            ui.strong("id");
                            ui.strong("severity");
                            ui.strong("rule");
                            ui.strong("title");
                            ui.end_row();
                            for f in &self.offensive.retest_findings {
                                ui.monospace(f.id.0.to_string());
                                ui.monospace(f.severity.as_str());
                                ui.monospace(f.rule.as_deref().unwrap_or("—"));
                                if ui.link(super::truncate(&f.title, 70)).clicked() {
                                    picked = Some(f.id.0);
                                }
                                ui.end_row();
                            }
                        });
                });
        }
        if let Some(id) = picked {
            self.offensive.retest_id = id.to_string();
        }
        ui.checkbox(
            &mut self.offensive.retest_mark,
            "update the finding's status from the result (confirmed / fixed)",
        );
        ui.checkbox(&mut self.confirm, "confirm (re-send the evidence request)");
        if ui.button("Retest").clicked() {
            self.run_retest();
        }
    }

    /// Crawl an authorized target, bounded and same-origin (plan §8).
    pub(super) fn crawl_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Crawl");
        ui.label(
            "Bounded, same-origin crawl through the fingerprint-matched engine. \
             Crawling sends many requests automatically — in-scope + confirm required.",
        );
        // The shared request builder, exactly as the fuzz / active-scan /
        // autopilot surfaces build the seed: one URL field per surface stack.
        self.request_builder(ui);
        ui.horizontal_wrapped(|ui| {
            ui.label("Max pages");
            ui.add(egui::TextEdit::singleline(&mut self.offensive.crawl_limit).desired_width(70.0));
            ui.checkbox(
                &mut self.offensive.crawl_cross_origin,
                "follow links off the seed's host (cross-origin)",
            );
            ui.checkbox(&mut self.confirm, "confirm (crawl)");
        });
        if ui.button("Crawl").clicked() {
            self.run_crawl();
        }
    }

    /// Headless DAST run for CI (F25): baseline + active + passive, exit code gate.
    pub(super) fn dast_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Headless DAST");
        ui.label(
            "Baseline + active + passive sweep over the matched engine, emitting the \
             machine-readable result contract. Non-interactive: confirm, then read the JSON \
             (the desktop has no exit code, so the gate is the report).",
        );
        self.request_builder(ui);
        ui.horizontal_wrapped(|ui| {
            ui.label("Fail on severity");
            ui.add(
                egui::TextEdit::singleline(&mut self.offensive.dast_fail_on)
                    .hint_text("info|low|medium|high|critical (blank = never fails)")
                    .desired_width(190.0),
            );
            ui.checkbox(&mut self.offensive.dast_save, "save findings");
            ui.checkbox(&mut self.confirm, "confirm (run the sweep)");
        });
        if ui.button("Run DAST").clicked() {
            self.run_dast();
        }
    }

    /// Read the stored findings so the retest surface has something to pick from.
    fn load_retest_findings(&mut self) {
        match self.open().and_then(|store| {
            store
                .list_findings()
                .map_err(|e| camio_core::error_text(&*e))
        }) {
            Ok(findings) => {
                self.offensive.retest_findings = findings;
                self.offensive.retest_loaded = true;
            }
            Err(e) => {
                // An unreadable findings table is not worth an error banner on a
                // surface the operator just navigated to; the retest itself will
                // surface the same failure with context.
                eprintln!("camio: could not list findings for the retest surface: {e}");
                self.offensive.retest_findings = Vec::new();
                self.offensive.retest_loaded = true;
            }
        }
    }

    /// Compile the stored findings into executable chains, then run them on a
    /// worker thread.
    ///
    /// The thread is not a convenience: a chain is *several requests* whose
    /// second step is built from the first one's response, and running that on
    /// the UI thread freezes the window for its whole duration with no way to
    /// show progress or cancel. Everything the worker needs is owned before it
    /// starts — its own engine built from the same profile, its own store
    /// connection, a clone of the scope and the policy — so the UI thread keeps
    /// painting a live spinner while the requests go out (plan §5 "interaction
    /// latency" as a product gate).
    fn run_executable_chains(&mut self, ctx: &egui::Context) {
        use camio_automate::chain_blueprints::{blueprints_from, BlueprintContext, InjectionSite};

        if self.offensive.chains_pending.is_some() {
            return;
        }
        let base = HttpRequest::get(self.offensive.chains_url.trim());
        if self.offensive.chains_url.trim().is_empty() {
            self.out = Output::Error("enter a base URL for the chain to build from".into());
            return;
        }
        let live_scope = self.scope_live.snapshot();
        let decision = live_scope.decide(&HttpExchange::new(base.clone(), Source::Automate));
        match self.cfg.policy.gate_action_with(
            ActionClass::Active,
            &live_scope,
            decision,
            self.confirm,
        ) {
            PolicyOutcome::Deny(r) => {
                self.out = Output::Error(format!("refused: {r}"));
                return;
            }
            PolicyOutcome::NeedsConfirmation(r) => {
                self.out = Output::Error(format!("{r}. Tick 'confirm'."));
                return;
            }
            PolicyOutcome::Allow => {}
        }

        // Everything the worker needs, owned. Planned on the UI thread so a
        // compose error (no findings, no blueprints) is immediate rather than a
        // silent round-trip.
        let plan = (|| {
            let store = std::cell::RefCell::new(self.open()?);
            let findings = store
                .borrow()
                .list_findings()
                .map_err(|e| camio_core::error_text(&*e))?;
            let mut ctx_bp = BlueprintContext::new(base);
            if self.offensive.chains_body_site {
                ctx_bp = BlueprintContext {
                    site: InjectionSite::Body,
                    ..ctx_bp
                };
            }
            if !self.offensive.chains_oast.trim().is_empty() {
                ctx_bp = BlueprintContext {
                    oast_base: Some(self.offensive.chains_oast.trim().to_string()),
                    ..ctx_bp
                };
            }
            let blueprints = blueprints_from(&findings, &ctx_bp);
            if blueprints.is_empty() {
                return Err(format!(
                    "no executable chains compose from the {} stored finding(s)",
                    findings.len()
                ));
            }
            Ok::<_, String>(blueprints)
        })();
        let blueprints = match plan {
            Ok(b) => b,
            Err(e) => {
                self.out = Output::Error(e);
                return;
            }
        };

        let profile = self.cfg.profile.clone();
        let scope = live_scope;
        let db = self.cfg.db.clone();
        let names: Vec<String> = blueprints.iter().map(|b| b.name.clone()).collect();
        let ctx = ctx.clone();
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("camio-chain-run".into())
            .spawn(move || {
                let result = (|| {
                    // A fresh engine from the same profile: the worker must not
                    // reach across threads for the UI's engine, and it must not
                    // silently fall back to a stock TLS client either.
                    let engine = camio_request::matched_engine(&profile)
                        .map_err(|e| camio_core::error_text(&e))?;
                    let store = std::cell::RefCell::new(
                        Store::open(&db).map_err(|e| camio_core::error_text(&*e))?,
                    );
                    let unstored = std::cell::Cell::new(0usize);
                    let send: &camio_automate::chain_run::ChainSender =
                        &|req: &HttpRequest| -> Option<HttpExchange> {
                            if !scope
                                .decide(&HttpExchange::new(req.clone(), Source::Automate))
                                .is_sendable()
                            {
                                return None; // never send out of scope (plan §16)
                            }
                            let target = req.url.clone();
                            match engine.send(req.clone(), Source::Automate) {
                                Ok(mut ex) => {
                                    match store.borrow_mut().insert(&ex) {
                                        Ok(id) => ex.id = id,
                                        Err(_) => unstored.set(unstored.get() + 1),
                                    }
                                    Some(ex)
                                }
                                Err(e) => {
                                    camio_core::note_failure(&format!("chain step to {target}"), e);
                                    None
                                }
                            }
                        };
                    let mut log: Vec<String> = Vec::new();
                    let mut total = 0u64;
                    for bp in &blueprints {
                        log.push(format!(
                            "▶ {} [{}] ({} request(s) planned)",
                            bp.name, bp.severity, bp.plan.projected_requests
                        ));
                        for line in bp.plan.summary().lines() {
                            log.push(format!("   plan: {line}"));
                        }
                        let run = camio_automate::chain_run::run_chain(
                            &bp.chain,
                            &Default::default(),
                            send,
                            None,
                        );
                        total += run.requests_sent;
                        for step in &run.steps {
                            let status = step
                                .status
                                .map(|c| c.to_string())
                                .unwrap_or_else(|| "no response".into());
                            let payload = step
                                .payload
                                .as_deref()
                                .map(|p| format!(" payload={p:?}"))
                                .unwrap_or_default();
                            let err = step
                                .error
                                .as_deref()
                                .map(|e| format!(" ERROR={e}"))
                                .unwrap_or_default();
                            log.push(format!("   - {}{payload} → {status}{err}", step.label));
                            for (var, value) in &step.extracted {
                                log.push(format!("       {var} = {value:?}"));
                            }
                        }
                        for (label, why) in &run.skipped {
                            log.push(format!("   - {label}: SKIPPED ({why})"));
                        }
                        for sig in run.signals() {
                            log.push(format!("   ! {sig}"));
                        }
                        if let Some(aborted) = &run.aborted {
                            log.push(format!("   ! aborted: {aborted}"));
                        }
                        let unstored_here = unstored.get();
                        if unstored_here > 0 {
                            log.push(format!("   ({unstored_here} exchange(s) not stored)"));
                        }
                        // Passive review of what the chain produced: its
                        // exchanges are exactly the flows worth a passive look.
                        let mut found = 0usize;
                        for ex in &run.exchanges {
                            for one in camio_scan::scan_exchange(ex) {
                                if store.borrow_mut().insert_finding(&one).is_ok() {
                                    found += 1;
                                }
                            }
                        }
                        if found > 0 {
                            log.push(format!("   {found} passive finding(s) from this chain"));
                        }
                    }
                    Ok::<_, String>((log, total))
                })();
                camio_core::expected(tx.send(result));
                ctx.request_repaint();
            });
        match thread {
            Ok(_) => {
                self.offensive.chains_pending = Some(rx);
                self.offensive.chains_running = Some(names.join(", "));
                self.offensive.chains_log.clear();
                self.out = Output::Text("Running chain…".into());
            }
            Err(error) => self.out = Output::Error(error.to_string()),
        }
    }

    /// Poll the chain worker and fold its result back into the pane.
    pub(super) fn poll_chains(&mut self) -> bool {
        let Some(rx) = self.offensive.chains_pending.as_ref() else {
            return false;
        };
        let out = match rx.try_recv() {
            Ok(Ok((log, total))) => {
                self.offensive.chains_pending = None;
                self.offensive.chains_running = None;
                self.offensive.chains_log = log;
                Some(Output::Text(format!(
                    "{total} request(s) sent across the composed chains. Scope was re-checked on every step."
                )))
            }
            Ok(Err(error)) => {
                self.offensive.chains_pending = None;
                self.offensive.chains_running = None;
                Some(Output::Error(error))
            }
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => {
                self.offensive.chains_pending = None;
                self.offensive.chains_running = None;
                Some(Output::Error("The chain worker stopped.".into()))
            }
        };
        if let Some(out) = out {
            self.workbench.history.invalidate();
            if self.surface == super::Surface::Chains {
                self.out = out;
            } else {
                self.surface_outputs.insert(super::Surface::Chains, out);
            }
            true
        } else {
            false
        }
    }

    fn run_chains(&mut self) {
        let res = (|| {
            let store = self.open()?;
            let findings = store
                .list_findings()
                .map_err(|e| camio_core::error_text(&*e))?;
            // OAST callbacks corroborate the blind/SSRF step of a chain; a
            // confirmed callback is the strongest evidence Camio produces, so it
            // is worth carrying into the composition.
            let oast = store
                .oast_interactions(200)
                .map_err(|e| camio_core::error_text(&*e))?
                .len();
            Ok::<_, String>((chain_rows(&findings, oast), findings.len()))
        })();
        let min_sev = self.offensive.chains_min_sev.trim().to_string();
        self.out = match res {
            Err(e) => Output::Error(e),
            Ok((rows, stored)) => {
                let shown = chains_at_least(&rows, &min_sev);
                if shown.is_empty() {
                    if rows.is_empty() {
                        Output::Text(
                            "no multi-step attack chains suggested from the stored findings"
                                .to_string(),
                        )
                    } else {
                        Output::Text(format!(
                            "{} chain(s) composed, none at or above `{}`",
                            rows.len(),
                            min_sev
                        ))
                    }
                } else {
                    let mut text = format!(
                        "{} attack chain(s) from {stored} stored finding(s):\n",
                        shown.len()
                    );
                    for row in shown {
                        text.push('\n');
                        text.push_str(&render_chain(row));
                    }
                    Output::Text(text)
                }
            }
        };
    }

    /// Run the retest flow for the id in the pane's `retest_id` field.
    ///
    /// Public within the crate so the findings surface (F14, `retest_action`) can
    /// invoke this one flow rather than a button-specific copy of it.
    pub(super) fn run_retest(&mut self) {
        self.run_retest_confirmed(self.confirm);
    }

    pub(super) fn run_retest_confirmed(&mut self, confirmed: bool) {
        let res = (|| -> Result<(String, bool), String> {
            let id = crate::retest_action::parse_finding_id(&self.offensive.retest_id)?;
            let store = self.open()?;
            let finding = store
                .list_findings()
                .map_err(|e| camio_core::error_text(&*e))?
                .into_iter()
                .find(|f| f.id.0 == id)
                .ok_or_else(|| format!("no finding #{id} in this workspace"))?;
            let origin_id = *finding
                .evidence
                .first()
                .ok_or_else(|| format!("finding #{id} has no evidence exchange to replay"))?;
            let origin = store
                .get(origin_id)
                .map_err(|e| camio_core::error_text(&*e))?
                .ok_or_else(|| format!("evidence exchange #{} is no longer stored", origin_id.0))?;
            let base = origin.request.clone();

            let live_scope = self.scope_live.snapshot();
            // Stage 1: the action class is ACTIVE and is gated once, up front.
            let scope = match gate_active(
                &live_scope,
                &self.cfg.policy,
                &base,
                Source::Scanner,
                confirmed,
            ) {
                Ok(scope) => scope,
                Err(refusal) => {
                    if let Some(decision) = refusal.audit_decision {
                        audit_row(
                            &store,
                            "retest",
                            decision,
                            &base.url,
                            &format!("finding #{id}: {}", refusal.message),
                        );
                    }
                    return Err(refusal.message);
                }
            };

            // Stage 2: scope is re-checked on every probe (plan §16).
            let store = std::cell::RefCell::new(store);
            let engine = self.engine.as_ref();
            let scope_ref = &live_scope;
            let send = |req: HttpRequest| -> Option<HttpExchange> {
                if !scope_ref
                    .decide(&HttpExchange::new(req.clone(), Source::Scanner))
                    .is_sendable()
                {
                    return None;
                }
                match engine.send(req, Source::Scanner) {
                    Ok(mut ex) => {
                        // Adopt the stored row id so the finding links to its
                        // evidence; a lost insert is logged, not silent.
                        match store.borrow_mut().insert(&ex) {
                            Ok(id) => ex.id = id,
                            Err(e) => {
                                eprintln!("camio: retest exchange not stored: {e}");
                            }
                        }
                        Some(ex)
                    }
                    Err(e) => {
                        eprintln!("camio: retest send failed: {e}");
                        None
                    }
                }
            };

            // Re-run both the active checks (which send their own probes) and the
            // passive checks over a fresh fetch — the producing check is among
            // them regardless of the finding's class.
            let mut reproduced = camio_active::run_active(&base, &send);
            if let Some(ex) = send(base.clone()) {
                reproduced.extend(camio_scan::scan_exchange(&ex));
            }
            let still = crate::retest_action::still_present(&finding, &reproduced);
            let label = crate::retest_action::finding_label(&finding);
            let mut text = if still {
                format!("finding #{id} ({label}) is STILL PRESENT on retest (scope {scope}).")
            } else {
                format!(
                    "finding #{id} ({label}) was NOT reproduced — it appears fixed \
                     (verify manually)."
                )
            };
            text.push_str(&format!(
                "\n{} check(s) re-run over the evidence request.",
                reproduced.len() + 1
            ));

            // The finding list is stale after a triage change.
            let mut reload = false;
            if self.offensive.retest_mark {
                // The present/fixed mapping is the CLI's `--mark` rule, kept in
                // `retest_action` so a retest from either surface triages alike.
                let status = crate::retest_action::status_for(still);
                store
                    .borrow_mut()
                    .set_finding_status(FindingId(id), status, Some("set by retest"))
                    .map_err(|e| camio_core::error_text(&*e))?;
                text.push_str(&format!("\nstatus → {}", status.as_str()));
                reload = true;
            }
            audit_row(
                &store.borrow(),
                "retest",
                "allowed",
                &base.url,
                &format!(
                    "finding #{id} {}",
                    if still {
                        "still present"
                    } else {
                        "not reproduced"
                    }
                ),
            );
            Ok((text, reload))
        })();
        self.out = match res {
            Ok((text, reload)) => {
                if reload {
                    self.offensive.retest_loaded = false;
                }
                Output::Text(text)
            }
            Err(e) => Output::Error(e),
        };
    }

    fn run_crawl(&mut self) {
        let seed = self.url.trim().to_string();
        if seed.is_empty() {
            self.out = Output::Error("enter a seed URL".into());
            return;
        }
        let max_pages = crawl_page_limit(&self.offensive.crawl_limit);
        let same_origin = !self.offensive.crawl_cross_origin;
        let live_scope = self.scope_live.snapshot();
        let scope_label = match gate_active(
            &live_scope,
            &self.cfg.policy,
            &HttpRequest::get(&seed),
            Source::Crawler,
            self.confirm,
        ) {
            Ok(scope) => scope,
            Err(refusal) => {
                self.out = Output::Error(refusal.message);
                return;
            }
        };

        let db = self.cfg.db.clone();
        let profile = self.cfg.profile.clone();
        let scope_live = self.scope_live.clone();
        let task_seed = seed.clone();
        let id = self.tasks.spawn(format!("crawl:{seed}"), move |ctx| {
            ctx.set_progress(0, Some(max_pages as u64));
            ctx.set_message(format!("crawling {task_seed} (max {max_pages} pages)"));
            let store =
                std::cell::RefCell::new(Store::open(&db).map_err(|e| camio_core::error_text(&*e))?);
            let engine: Box<dyn camio_request::RequestEngine> =
                match camio_request::matched_engine(&profile) {
                    Ok(e) => e,
                    Err(_) => Box::new(camio_request::dry_run_engine(&profile)),
                };
            let fetched_n = std::cell::Cell::new(0u64);
            let send = |req: HttpRequest| -> Option<HttpExchange> {
                if ctx.is_cancelled() {
                    return None;
                }
                if !scope_live
                    .decide(&HttpExchange::new(req.clone(), Source::Crawler))
                    .is_sendable()
                {
                    return None;
                }
                match engine.send(req, Source::Crawler) {
                    Ok(mut ex) => {
                        let done = fetched_n.get() + 1;
                        fetched_n.set(done);
                        ctx.set_progress(done, Some(max_pages as u64));
                        // Adopt the stored row id so a finding discovered on this page links back
                        // to the exchange that justifies it (plan §8) — the same
                        // contract every other sender in this app keeps.
                        if let Ok(id) = store.borrow_mut().insert(&ex) {
                            ex.id = id;
                        }
                        Some(ex)
                    }
                    Err(e) => {
                        eprintln!("camio: fetch failed: {e}");
                        None
                    }
                }
            };
            let opts = camio_active::CrawlOptions {
                max_pages,
                same_origin_only: same_origin,
            };
            let result = camio_active::crawl(&task_seed, &send, &opts);
            audit_row(
                &store.borrow(),
                "crawl",
                "allowed",
                &task_seed,
                &format!(
                    "fetched={} discovered={} skipped={}",
                    result.fetched.len(),
                    result.discovered.len(),
                    result.skipped
                ),
            );
            let mut text = format!(
                "crawled {task_seed} (scope {scope_label}, max {max_pages} page(s), {})\n",
                if same_origin {
                    "same-origin"
                } else {
                    "cross-origin"
                }
            );
            for url in &result.discovered {
                text.push_str(url);
                text.push('\n');
            }
            text.push_str(&format!(
                "\n{} page(s) fetched · {} URL(s) discovered · {} refused/out-of-scope",
                result.fetched.len(),
                result.discovered.len(),
                result.skipped
            ));
            Ok(text)
        });
        self.workbench.history.invalidate();
        self.out = Output::Text(format!(
            "Started background crawl task #{} for {seed} (max {max_pages} pages) — see Tasks for progress & cancel.",
            id.0
        ));
    }

    fn run_dast(&mut self) {
        let base = match self.built_request() {
            Ok(r) => r,
            Err(e) => {
                self.out = Output::Error(e);
                return;
            }
        };
        let threshold = match parse_fail_on(&self.offensive.dast_fail_on) {
            Ok(t) => t,
            Err(e) => {
                self.out = Output::Error(e);
                return;
            }
        };
        let live_scope = self.scope_live.snapshot();
        let scope_label = match gate_active(
            &live_scope,
            &self.cfg.policy,
            &base,
            Source::Scanner,
            self.confirm,
        ) {
            Ok(scope) => scope,
            Err(refusal) => {
                if let Some(decision) = refusal.audit_decision {
                    if let Ok(store) = self.open() {
                        audit_row(&store, "dast", decision, &base.url, &refusal.message);
                    }
                }
                self.out = Output::Error(refusal.message);
                return;
            }
        };

        let db = self.cfg.db.clone();
        let profile = self.cfg.profile.clone();
        let scope_live = self.scope_live.clone();
        let dast_save = self.offensive.dast_save;
        let target_url = base.url.clone();
        // The worker thread closes over the URL (its task name and its first
        // progress message); the confirmation below is written on the UI
        // thread afterwards, so it borrows a second copy rather than the one
        // that moved.
        let target_label = target_url.clone();
        let id = self.tasks.spawn(format!("dast:{target_url}"), move |ctx| {
            ctx.set_progress(0, Some(3));
            ctx.set_message(format!("DAST baseline & active sweep for {target_url}"));
            let store =
                std::cell::RefCell::new(Store::open(&db).map_err(|e| camio_core::error_text(&*e))?);
            let engine: Box<dyn camio_request::RequestEngine> =
                match camio_request::matched_engine(&profile) {
                    Ok(e) => e,
                    Err(_) => Box::new(camio_request::dry_run_engine(&profile)),
                };
            let sent = std::cell::Cell::new(0usize);
            let send = |req: HttpRequest| -> Option<HttpExchange> {
                if ctx.is_cancelled() {
                    return None;
                }
                if !scope_live
                    .decide(&HttpExchange::new(req.clone(), Source::Scanner))
                    .is_sendable()
                {
                    return None;
                }
                match engine.send(req, Source::Scanner) {
                    Ok(mut ex) => {
                        sent.set(sent.get() + 1);
                        match store.borrow_mut().insert(&ex) {
                            Ok(id) => ex.id = id,
                            Err(e) => eprintln!("camio: dast exchange not stored: {e}"),
                        }
                        Some(ex)
                    }
                    Err(e) => {
                        eprintln!("camio: probe send failed: {e}");
                        None
                    }
                }
            };

            let baseline = send(base.clone());
            ctx.set_progress(1, Some(3));
            let mut findings = camio_active::run_active(&base, &send);
            ctx.set_progress(2, Some(3));
            if let Some(ex) = &baseline {
                findings.extend(camio_scan::scan_exchange(ex));
            }
            if dast_save {
                let mut st = store.borrow_mut();
                if let Err(e) = st.insert_findings(&findings) {
                    eprintln!("camio: dast findings could not be saved: {e}");
                }
            }

            let exchanges_sent = sent.get();
            let over = threshold.map(|t| over_threshold(&findings, t)).unwrap_or(0);
            let contract = DastContract {
                tool: "camio",
                version: env!("CARGO_PKG_VERSION"),
                target: base.url.clone(),
                scope_decision: scope_label,
                engine: engine.label(),
                fingerprint_matched: engine.is_fingerprint_matched(),
                checks_run: checks_run(exchanges_sent, baseline.is_some()),
                exchanges_sent,
                total_findings: findings.len(),
                severity_breakdown: severity_breakdown(&findings),
                gate: DastGate {
                    threshold: threshold.map(|t| t.as_str().to_string()),
                    over_threshold: over,
                    passed: exchanges_sent > 0 && over == 0,
                },
            };
            audit_row(
                &store.borrow(),
                "dast",
                "allowed",
                &base.url,
                &format!(
                    "sent={} findings={} gate={}",
                    contract.exchanges_sent,
                    contract.total_findings,
                    if contract.gate.passed {
                        "passed"
                    } else {
                        "over"
                    }
                ),
            );
            ctx.set_progress(3, Some(3));
            Ok(super::pretty_json(&contract))
        });
        self.workbench.history.invalidate();
        self.out = Output::Text(format!(
            "Started background DAST task #{} for {target_label} — see Tasks for live progress & JSON contract.",
            id.0
        ));
    }
}

/// The shared gate's answer when an ACTIVE action may not proceed.
#[derive(Debug)]
struct Refusal {
    /// Operator-facing explanation.
    message: String,
    /// The audit `decision` token, or `None` when the action was merely not
    /// confirmed yet: the CLI records a *denied* row for a refusal, not an
    /// unconfirmed one.
    audit_decision: Option<&'static str>,
}

/// Gate an ACTIVE (sending) action through the one shared scope + policy engine
/// — the exact call the CLI and the web handlers make (plan §16).
///
/// `Ok(scope)` is the only case in which a caller may send. An `Err` carries the
/// reason to show and, for a hard refusal, the audit token to record it under.
fn gate_active(
    scope: &Scope,
    policy: &Policy,
    base: &HttpRequest,
    source: Source,
    confirm: bool,
) -> Result<String, Refusal> {
    let decision = scope.decide(&HttpExchange::new(base.clone(), source));
    match policy.gate_action_with(ActionClass::Active, scope, decision, confirm) {
        PolicyOutcome::Deny(reason) => Err(Refusal {
            message: format!("refused: {reason}"),
            audit_decision: Some("denied"),
        }),
        PolicyOutcome::NeedsConfirmation(reason) => Err(Refusal {
            message: format!(
                "{reason}. Tick 'confirm' to run this active test (scope {}).",
                decision.as_str()
            ),
            audit_decision: None,
        }),
        PolicyOutcome::Allow => Ok(decision.as_str().to_string()),
    }
}

/// Append one row to the durable audit log (plan §F02), best-effort: the action
/// already happened, so a failed write is logged and never fails the run.
fn audit_row(store: &Store, action: &str, decision: &str, target: &str, detail: &str) {
    let entry = NewAudit::new(AUDIT_ACTOR, "ACTIVE", action, decision)
        .target(target)
        .detail(detail);
    if let Err(e) = store.record_audit(&entry) {
        eprintln!("camio: could not write the audit log for {action}: {e}");
    }
}

/// Parse a finding id out of the pane's text box. The retest decision helpers
/// live in [`crate::retest_action`], shared with the findings surface so the two
/// surfaces cannot classify the same finding differently (F14).
///
/// The crawl's page budget: parsed, then clamped to the same 1..=500 range the
/// web handler enforces, so a pasted `0` or `99999` cannot silently disable or
/// explode the crawl.
fn crawl_page_limit(raw: &str) -> usize {
    raw.trim().parse::<usize>().unwrap_or(50).clamp(1, 500)
}

/// The severity gate input for a DAST run: blank means "never fail on findings".
fn parse_fail_on(raw: &str) -> Result<Option<Severity>, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Ok(None);
    }
    Severity::parse(text)
        .map(Some)
        .ok_or_else(|| format!("unknown severity `{text}` (use info|low|medium|high|critical)"))
}

/// Count findings at or above `threshold` (the CI gate).
fn over_threshold(findings: &[Finding], threshold: Severity) -> usize {
    findings.iter().filter(|f| f.severity >= threshold).count()
}

/// Non-empty severity buckets, most severe first — the contract's
/// `severity_breakdown`. Empty buckets are dropped so a clean run does not
/// publish a five-row zero table.
fn severity_breakdown(findings: &[Finding]) -> Vec<SeverityCount> {
    [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ]
    .into_iter()
    .filter_map(|severity| {
        let count = findings.iter().filter(|f| f.severity == severity).count();
        (count > 0).then(|| SeverityCount {
            severity: severity.as_str().to_string(),
            count,
        })
    })
    .collect()
}

/// How many checks the run actually executed. The active checks only run once at
/// least one probe was answered, and the passive ones only over the baseline
/// response: a run whose baseline send failed ran neither, and reporting the
/// nominal totals would claim coverage that never happened.
fn checks_run(probes_sent: usize, baseline_seen: bool) -> usize {
    let active = if probes_sent > 0 {
        camio_active::default_active_checks().len()
    } else {
        0
    };
    let passive = if baseline_seen {
        camio_scan::default_checks().len()
    } else {
        0
    };
    active + passive
}

/// One chain as the surface renders it: the narrative plus the stored finding
/// ids that gated it.
struct ChainRow {
    name: String,
    severity: Severity,
    steps: Vec<String>,
    rationale: String,
    /// Stored finding ids whose `rule` is one of the chain's gating ids.
    supporting: Vec<i64>,
    oast_confirmed: bool,
}

/// Compose the stored findings into attack chains and link each chain to the
/// findings that gated it. The linking is by **rule id**, sourced from
/// [`camio_automate::verify_attack_chains`]: matching on the display name
/// mis-linked evidence three ways (`"SQL injection …"` does not contain `sqli`,
/// and the CRLF chain's name contains `xss`).
fn chain_rows(findings: &[Finding], oast_interactions: usize) -> Vec<ChainRow> {
    camio_automate::verify_attack_chains(findings, oast_interactions)
        .into_iter()
        .map(|verified| ChainRow {
            name: verified.chain.name,
            severity: Severity::parse(&verified.chain.severity).unwrap_or(Severity::Info),
            steps: verified.chain.steps,
            rationale: verified.chain.rationale,
            supporting: verified.supporting_finding_ids,
            oast_confirmed: verified.oast_confirmed,
        })
        .collect()
}

/// Keep the chains at or above `floor`; a blank/unparseable floor keeps all.
fn chains_at_least<'a>(rows: &'a [ChainRow], floor: &str) -> Vec<&'a ChainRow> {
    let floor = Severity::parse(floor);
    rows.iter()
        .filter(|row| floor.map(|f| row.severity >= f).unwrap_or(true))
        .collect()
}

/// Render one chain the way the CLI does, plus the evidence the rule-id match
/// resolved.
fn render_chain(row: &ChainRow) -> String {
    let mut text = format!("▶ {} [{}]", row.name, row.severity.as_str());
    for (i, step) in row.steps.iter().enumerate() {
        text.push_str(&format!("\n  {}. {step}", i + 1));
    }
    text.push_str(&format!("\n  rationale: {}", row.rationale));
    text.push_str(&format!(
        "\n  evidence: {}",
        if row.supporting.is_empty() {
            "(no stored finding linked — none of the gating findings are persisted)".to_string()
        } else {
            row.supporting
                .iter()
                .map(|id| format!("#{id}"))
                .collect::<Vec<_>>()
                .join(" ")
        }
    ));
    if row.oast_confirmed {
        text.push_str("\n  oast: callback confirmed");
    }
    text
}

/// The machine-readable result contract a DAST run emits (F25): the same fields
/// `camio dast` writes, so a desktop run and a CI artifact compare line for line.
#[derive(serde::Serialize)]
struct DastContract {
    tool: &'static str,
    version: &'static str,
    target: String,
    scope_decision: String,
    engine: String,
    fingerprint_matched: bool,
    checks_run: usize,
    exchanges_sent: usize,
    total_findings: usize,
    severity_breakdown: Vec<SeverityCount>,
    gate: DastGate,
}

/// One non-empty severity bucket.
#[derive(serde::Serialize)]
struct SeverityCount {
    severity: String,
    count: usize,
}

/// The severity gate: how many findings were at or above the threshold, and
/// whether the run passed it.
#[derive(serde::Serialize)]
struct DastGate {
    threshold: Option<String>,
    over_threshold: usize,
    passed: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use camio_core::{Confidence, ScopeRule};

    /// Build a finding carrying just what the chain composition and the retest
    /// comparison read.
    fn finding(rule: &str, severity: Severity, id: i64) -> Finding {
        Finding {
            id: FindingId(id),
            title: rule.to_string(),
            severity,
            confidence: Confidence::Firm,
            detail: String::new(),
            evidence: vec![],
            created_at_ms: 0,
            rule: Some(rule.to_string()),
        }
    }

    /// A project scope with one explicit target, as a real workspace would have.
    fn scoped(host: &str) -> Scope {
        let rule = ScopeRule::include(&format!("req.host.cont:\"{host}\"")).unwrap();
        Scope::new().with_rule(rule)
    }

    // --- gate ------------------------------------------------------------

    #[test]
    fn gate_allows_a_confirmed_in_scope_active_action() {
        let scope = scoped("target.test");
        let policy = Policy {
            allow_active: true,
            require_confirmation: true,
            ..Policy::safe()
        };
        let outcome = gate_active(
            &scope,
            &policy,
            &HttpRequest::get("https://target.test/app"),
            Source::Scanner,
            true,
        );
        assert_eq!(outcome.map_err(|r| r.message), Ok("in_scope".to_string()));
    }

    #[test]
    fn gate_asks_for_confirmation_before_sending() {
        let scope = scoped("target.test");
        let policy = Policy {
            allow_active: true,
            require_confirmation: true,
            ..Policy::safe()
        };
        let err = gate_active(
            &scope,
            &policy,
            &HttpRequest::get("https://target.test/app"),
            Source::Scanner,
            false,
        )
        .unwrap_err();
        assert!(err.message.contains("confirm"), "{}", err.message);
        assert!(err.message.contains("in_scope"), "{}", err.message);
        // Not yet a refusal: nothing is denied, so nothing is audited as denied.
        assert_eq!(err.audit_decision, None);
    }

    #[test]
    fn gate_refuses_out_of_scope_and_audits_the_refusal() {
        let scope = scoped("target.test");
        let policy = Policy {
            allow_active: true,
            require_confirmation: false,
            ..Policy::safe()
        };
        let err = gate_active(
            &scope,
            &policy,
            &HttpRequest::get("https://other.test/app"),
            Source::Scanner,
            true,
        )
        .unwrap_err();
        assert!(err.message.starts_with("refused:"), "{}", err.message);
        assert_eq!(err.audit_decision, Some("denied"));
    }

    #[test]
    fn gate_refuses_when_active_testing_is_disabled() {
        let scope = scoped("target.test");
        let err = gate_active(
            &scope,
            &Policy::safe(),
            &HttpRequest::get("https://target.test/app"),
            Source::Scanner,
            true,
        )
        .unwrap_err();
        assert!(err.message.contains("active testing is disabled"));
        assert_eq!(err.audit_decision, Some("denied"));
    }

    // --- retest ----------------------------------------------------------
    // The retest decision helpers (matching, labelling, id parsing) moved to
    // `retest_action`, shared with the findings surface's F14 button — see the
    // tests there. The flow's own gating is tested below.

    #[test]
    fn a_blank_or_junk_finding_id_is_rejected() {
        assert!(crate::retest_action::parse_finding_id("").is_err());
        assert!(crate::retest_action::parse_finding_id("abc").is_err());
        assert_eq!(crate::retest_action::parse_finding_id(" 12 ").unwrap(), 12);
    }

    // --- crawl -----------------------------------------------------------

    #[test]
    fn crawl_page_limit_is_parsed_and_clamped() {
        assert_eq!(crawl_page_limit(""), 50);
        assert_eq!(crawl_page_limit("junk"), 50);
        assert_eq!(crawl_page_limit("0"), 1);
        assert_eq!(crawl_page_limit("12"), 12);
        assert_eq!(crawl_page_limit("1000"), 500);
    }

    // --- dast ------------------------------------------------------------

    #[test]
    fn dast_counts_only_findings_at_or_above_the_threshold() {
        let findings = [
            finding("reflected-xss", Severity::High, 1),
            finding("cors-misconfig", Severity::Medium, 2),
            finding("missing-security-headers", Severity::Low, 3),
        ];
        assert_eq!(over_threshold(&findings, Severity::High), 1);
        assert_eq!(over_threshold(&findings, Severity::Medium), 2);
        assert_eq!(over_threshold(&findings, Severity::Info), 3);
        assert_eq!(over_threshold(&findings, Severity::Critical), 0);
    }

    #[test]
    fn dast_breakdown_skips_empty_buckets_most_severe_first() {
        let findings = [
            finding("cors-misconfig", Severity::Medium, 1),
            finding("reflected-xss", Severity::High, 2),
            finding("ssti", Severity::High, 3),
        ];
        let rows = severity_breakdown(&findings);
        let labels: Vec<&str> = rows.iter().map(|r| r.severity.as_str()).collect();
        assert_eq!(labels, vec!["high", "medium"]);
        assert_eq!(rows[0].count, 2);
        assert_eq!(rows[1].count, 1);
    }

    #[test]
    fn fail_on_is_optional_and_validated() {
        assert_eq!(parse_fail_on("").unwrap(), None);
        assert_eq!(parse_fail_on("  ").unwrap(), None);
        assert_eq!(parse_fail_on("high").unwrap(), Some(Severity::High));
        assert!(parse_fail_on("severe").is_err());
    }

    #[test]
    fn checks_run_counts_only_the_checks_that_ran() {
        // No probe answered: neither suite ran.
        assert_eq!(checks_run(0, false), 0);
        // Baseline answered but the active sweep never got through.
        let passive = camio_scan::default_checks().len();
        assert_eq!(checks_run(0, true), passive);
        // A full sweep ran both suites.
        let total = camio_active::default_active_checks().len() + passive;
        assert_eq!(checks_run(2, true), total);
    }

    // --- chains ----------------------------------------------------------

    #[test]
    fn chains_link_findings_by_rule_id_never_by_name() {
        let findings = [
            finding("error-based-sqli", Severity::High, 1),
            finding("reflected-xss", Severity::High, 2),
            finding("crlf-injection", Severity::Medium, 3),
        ];
        let rows = chain_rows(&findings, 0);
        let get = |needle: &str| {
            rows.iter()
                .find(|r| r.name.contains(needle))
                .unwrap_or_else(|| panic!("expected a chain matching {needle}"))
        };
        // The SQLi chain cites the SQLi finding — the old name-based filter
        // dropped it, because "SQL injection → …" does not contain "sqli".
        assert_eq!(get("SQL injection").supporting, vec![1]);
        // The CRLF chain's *name* says "→ stored XSS", but by rule id it cites
        // only the CRLF finding, never the reflected-XSS one.
        assert_eq!(get("Header injection").supporting, vec![3]);
    }

    #[test]
    fn oast_callbacks_confirm_only_the_blind_ssrf_chain() {
        let findings = [finding("oast-ssrf", Severity::High, 7)];
        let rows = chain_rows(&findings, 3);
        let ssrf = rows.iter().find(|r| r.name.contains("Blind SSRF")).unwrap();
        assert!(ssrf.oast_confirmed);
        assert_eq!(ssrf.supporting, vec![7]);
        // With no interactions, nothing is confirmed.
        assert!(chain_rows(&findings, 0).iter().all(|r| !r.oast_confirmed));
    }

    #[test]
    fn unrecognised_rule_ids_compose_no_chain() {
        assert!(chain_rows(&[finding("not-a-real-rule", Severity::High, 1)], 0).is_empty());
    }

    #[test]
    fn severity_floor_filters_the_chain_list() {
        let findings = [
            // The SSTI chain is escalated to Critical regardless of the rating.
            finding("ssti", Severity::High, 1),
            // The CRLF chain stays Medium.
            finding("crlf-injection", Severity::Medium, 2),
        ];
        let rows = chain_rows(&findings, 0);
        assert_eq!(chains_at_least(&rows, "").len(), 2);
        assert_eq!(chains_at_least(&rows, "critical").len(), 1);
        assert_eq!(
            chains_at_least(&rows, "critical")[0].name,
            "Template injection → RCE"
        );
        assert_eq!(chains_at_least(&rows, "high").len(), 1);
        // An unrecognised floor keeps everything rather than hiding the chains.
        assert_eq!(chains_at_least(&rows, "severe").len(), 2);
    }

    #[test]
    fn render_chain_names_the_steps_rationale_and_evidence() {
        let findings = [finding("oast-ssrf", Severity::High, 7)];
        let rows = chain_rows(&findings, 1);
        let text = render_chain(&rows[0]);
        assert!(text.starts_with("▶ Blind SSRF"), "{text}");
        assert!(text.contains("1. "), "{text}");
        assert!(text.contains("rationale:"), "{text}");
        assert!(text.contains("#7"), "{text}");
        assert!(text.contains("oast: callback confirmed"), "{text}");
    }

    #[test]
    fn render_chain_says_so_when_no_finding_is_linked() {
        // An unsaved (id 0) finding gates a chain but cannot be cited.
        let rows = chain_rows(&[finding("ssti", Severity::High, 0)], 0);
        assert!(render_chain(&rows[0]).contains("no stored finding linked"));
    }
}
