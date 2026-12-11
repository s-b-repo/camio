//! Unified feature-parity panels for `camio-app` so the native desktop
//! workbench offers the exact same capabilities as `camio-web` and `camio-cli`:
//!
//! - Live DB-backed **Scope** rule editor (`ScopeLive`)
//! - Self-hosted **OAST** collector (`camio-oast` + `DurableCollector`)
//! - **Backup & verify** (plain / XChaCha20-Poly1305 sealed SQLite backups +
//!   `ReviewEvidenceBundle` verification)
//! - **Projects** registry manager (create, switch/touch, rename, deregister/delete)

use super::Output;
use camio_core::{BrowserOs, HttpExchange, HttpRequest, Preset, Source};
use camio_oast::durable::{DurableCollector, RetentionPolicy};
use camio_oast::{Collector, Interaction, OastHandle, OastServer};
use camio_store::scope::RuleSpec;
use camio_store::{ProjectEntry, ReviewEvidenceBundle, Store, MAX_BUNDLE_BYTES};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const BACKUP_PASSPHRASE_ENV: &str = "CAMIO_BACKUP_PASSPHRASE";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FpRenderFormat {
    JsonSpec,
    UserJs,
    CamoufoxConfig,
}

impl FpRenderFormat {
    pub const ALL: [Self; 3] = [Self::JsonSpec, Self::UserJs, Self::CamoufoxConfig];

    pub fn label(self) -> &'static str {
        match self {
            Self::JsonSpec => "JSON Spec",
            Self::UserJs => "Firefox user.js",
            Self::CamoufoxConfig => "Camoufox config",
        }
    }
}

pub(super) struct ScopePane {
    pub expr: String,
    pub include: bool,
    pub include_subdomains: bool,
    pub allow_private: bool,
    pub allow_metadata: bool,
    pub auto_audit_on_add: bool,
    pub audit_recon: bool,
    pub audit_crawl: bool,
    pub audit_passive: bool,
    pub audit_active: bool,
    pub audit_fuzz: bool,
    pub audit_nuclei: bool,
    pub last_audit_task: Option<camio_core::TaskId>,
    pub check_url: String,
}

impl Default for ScopePane {
    fn default() -> Self {
        Self {
            expr: String::new(),
            include: true,
            include_subdomains: true,
            allow_private: false,
            allow_metadata: false,
            auto_audit_on_add: true,
            audit_recon: true,
            audit_crawl: true,
            audit_passive: true,
            audit_active: true,
            audit_fuzz: false,
            audit_nuclei: false,
            last_audit_task: None,
            check_url: String::new(),
        }
    }
}

pub(super) struct OastPane {
    pub listen: String,
    pub base: String,
    pub retain_max: String,
    pub retain_secs: String,
    pub filter_token: String,
    pub last_minted: Option<(String, String, String)>,
    pub collector: Arc<Collector>,
    pub durable: Option<Arc<DurableCollector>>,
    pub handle: Option<OastHandle>,
    pub bound_listen: Option<String>,
    pub status: String,
    pub cached_persisted_count: usize,
    pub last_persisted_refresh: Option<std::time::Instant>,
}

impl Default for OastPane {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:0".to_string(),
            base: "127.0.0.1".to_string(),
            retain_max: "200".to_string(),
            retain_secs: "86400".to_string(),
            filter_token: String::new(),
            last_minted: None,
            collector: Collector::new("127.0.0.1"),
            durable: None,
            handle: None,
            bound_listen: None,
            status: "Collector stopped".to_string(),
            cached_persisted_count: 0,
            last_persisted_refresh: None,
        }
    }
}

impl OastPane {
    pub fn is_running(&self) -> bool {
        self.handle
            .as_ref()
            .map(|h| h.is_running())
            .unwrap_or(false)
    }

    pub fn stop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.stop_and_join();
        }
        self.bound_listen = None;
        self.status = "Collector stopped".to_string();
    }
}

pub(super) struct BackupPane {
    pub out_path: String,
    pub seal_encrypt: bool,
    pub passphrase: String,
    pub sealed_in_path: String,
    pub plain_out_path: String,
    pub bundle_path: String,
}

impl Default for BackupPane {
    fn default() -> Self {
        Self {
            out_path: "camio-backup.db".to_string(),
            seal_encrypt: false,
            passphrase: String::new(),
            sealed_in_path: "camio-backup.sealed".to_string(),
            plain_out_path: "camio-restored.db".to_string(),
            bundle_path: String::new(),
        }
    }
}

#[derive(Default)]
pub(super) struct ProjectsPane {
    pub entries: Option<Vec<ProjectEntry>>,
    pub new_name: String,
    pub new_db_path: String,
    pub rename_from: String,
    pub rename_to: String,
    pub delete_confirm_db: bool,
}

pub(super) struct ParityPane {
    pub scope: ScopePane,
    pub oast: OastPane,
    pub backup: BackupPane,
    pub projects: ProjectsPane,
    pub fp_preset: Preset,
    pub fp_os: BrowserOs,
    pub fp_format: FpRenderFormat,
    pub fp_random_count: String,
    pub fp_random_seed: String,
    pub fp_echo_url: String,
    pub int_tools: Option<Vec<camio_integrations::ToolStatus>>,
    pub int_tools_rx: Option<std::sync::mpsc::Receiver<Vec<camio_integrations::ToolStatus>>>,
    pub int_tool_idx: usize,
    pub int_module: String,
    pub int_timeout_secs: String,
    pub session_jar: camio_request::session::SessionJar,
    pub use_session: bool,
    pub jar_domain: String,
    pub jar_name: String,
    pub jar_value: String,
    pub jar_capture_id: String,
    pub fuzz_grep: String,
    pub last_clusters: Vec<camio_automate::AnomalyCluster>,
    pub clickjack_target: String,
    pub clickjack_label: String,
}

impl Default for ParityPane {
    fn default() -> Self {
        Self {
            scope: ScopePane::default(),
            oast: OastPane::default(),
            backup: BackupPane::default(),
            projects: ProjectsPane::default(),
            fp_preset: Preset::Balanced,
            fp_os: BrowserOs::Linux,
            fp_format: FpRenderFormat::JsonSpec,
            fp_random_count: "3".to_string(),
            fp_random_seed: String::new(),
            fp_echo_url: camio_request::measure::DEFAULT_ECHO_URL.to_string(),
            int_tools: None,
            int_tools_rx: None,
            int_tool_idx: 0,
            int_module: "port_scanner".to_string(),
            int_timeout_secs: "120".to_string(),
            session_jar: camio_request::session::SessionJar::new(),
            use_session: false,
            jar_domain: String::new(),
            jar_name: String::new(),
            jar_value: String::new(),
            jar_capture_id: String::new(),
            fuzz_grep: String::new(),
            last_clusters: Vec::new(),
            clickjack_target: String::new(),
            clickjack_label: "Confirm Action".to_string(),
        }
    }
}

impl super::CamioApp {
    /// Interactive DB-backed Scope editor + automated end-to-end audit chain
    /// command center (parity with web `/api/scope_rules` & `/api/audit_chain`).
    pub(super) fn scope_surface(&mut self, ui: &mut egui::Ui) {
        let ok_col = self.theme.ok_color();
        let warn_col = self.theme.warn_color();
        let err_col = self.theme.err_color();
        let accent = self.theme.accent_color();

        ui.heading("Scope & Automated Audit Chain");
        ui.label(
            "Enter any domain, wildcard (*.example.com), IP, CIDR block, URL, or CamioQL \
             rule. When Auto-Audit is armed and confirmed, adding an in-scope target \
             automatically runs the full 7-stage security audit chain in the background.",
        );
        ui.add_space(6.0);

        // --- Execution policy & automated audit controls ----------------------
        ui.group(|ui| {
            ui.strong("Execution Policy & End-to-End Auto-Audit");
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(
                    &mut self.cfg.policy.allow_active,
                    "Allow active checks (XSS, SQLi, SSRF, traversal, SSTI, headers)",
                );
                ui.checkbox(
                    &mut self.confirm,
                    "Confirm authorized scope (arms probes & auto-audit)",
                );
            });
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(
                    &mut self.parity.scope.auto_audit_on_add,
                    "Auto-run full audit chain when target is added to scope",
                );
            });
            ui.horizontal_wrapped(|ui| {
                ui.label(egui::RichText::new("Pipeline stages:").small().strong());
                ui.checkbox(
                    &mut self.parity.scope.audit_recon,
                    "Recon (subfinder/httpx)",
                );
                ui.checkbox(&mut self.parity.scope.audit_crawl, "Crawl + JS + SiteMap");
                ui.checkbox(&mut self.parity.scope.audit_passive, "Passive (25 checks)");
                ui.checkbox(&mut self.parity.scope.audit_active, "Active checks");
                ui.checkbox(&mut self.parity.scope.audit_fuzz, "Auto-fuzz");
                ui.checkbox(&mut self.parity.scope.audit_nuclei, "Nuclei");
            });
            ui.label(
                egui::RichText::new(
                    "Every probe re-checks live scope + SSRF guard + ConnectGuard DNS pinning. \
                     Disabling or removing a scope rule halts any running audit immediately.",
                )
                .weak()
                .size(11.0),
            );
        });
        ui.add_space(6.0);

        // --- Target / Rule Entry with live normalization preview --------------
        ui.group(|ui| {
            ui.strong("Add In-Scope Target (Domain, IP, CIDR, URL, or CamioQL)");
            let input_preview = if self.parity.scope.expr.trim().is_empty() {
                None
            } else {
                Some(camio_core::normalize_target_input(
                    &self.parity.scope.expr,
                    self.parity.scope.include_subdomains,
                ))
            };
            ui.horizontal_wrapped(|ui| {
                let w = (ui.available_width() - 180.0).clamp(200.0, 420.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.parity.scope.expr)
                        .hint_text("example.com, *.target.io, 203.0.113.10, 10.0.0.0/24, https://app.test")
                        .desired_width(w),
                );
                ui.selectable_value(&mut self.parity.scope.include, true, "Include");
                ui.selectable_value(&mut self.parity.scope.include, false, "Exclude");
            });
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut self.parity.scope.include_subdomains, "Include subdomains");
                ui.checkbox(&mut self.parity.scope.allow_private, "Allow private / lab IP");
                ui.checkbox(&mut self.parity.scope.allow_metadata, "Allow link-local / metadata");
                let add_label = if self.parity.scope.include && self.parity.scope.auto_audit_on_add
                {
                    "Add to Scope & Auto-Audit"
                } else {
                    "Add rule"
                };
                if ui.button(egui::RichText::new(add_label).strong()).clicked() {
                    self.add_scope_target_and_maybe_audit();
                }
                if ui.button("Audit All In-Scope").clicked() {
                    let seeds = camio_core::extract_seed_urls_from_scope(&self.scope_live.snapshot());
                    if seeds.is_empty() {
                        self.out = Output::Error(
                            "No concrete in-scope domains/IPs/URLs found in enabled include rules."
                                .into(),
                        );
                    } else {
                        let label = format!("in-scope ({} seed(s))", seeds.len());
                        self.launch_audit_chain(seeds, label);
                    }
                }
                if ui.button("Reload from DB").clicked() {
                    match self.scope_live.reload() {
                        Ok(rows) => {
                            self.cfg.scope = self.scope_live.snapshot();
                            self.out = Output::Text(format!(
                                "Reloaded {} scope rule(s) from workspace DB.",
                                rows.len()
                            ));
                        }
                        Err(e) => self.out = Output::Error(e),
                    }
                }
            });

            if let Some(preview) = input_preview {
                match preview {
                    Ok(norm) => {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                egui::RichText::new(format!("[{}]", norm.kind.as_str()))
                                    .small()
                                    .strong()
                                    .color(accent),
                            );
                            ui.label(egui::RichText::new("Compiled rule:").small().weak());
                            ui.monospace(&norm.expression);
                        });
                        if norm.requires_metadata && !self.parity.scope.allow_metadata {
                            ui.colored_label(
                                warn_col,
                                "Warning: target is in link-local/metadata range — tick 'Allow link-local / metadata' if explicitly authorized.",
                            );
                        } else if norm.requires_private && !self.parity.scope.allow_private {
                            ui.colored_label(
                                warn_col,
                                "Lab note: target is a private/loopback/internal host — tick 'Allow private / lab IP' if this is an authorized lab target.",
                            );
                        }
                    }
                    Err(e) => {
                        ui.colored_label(err_col, format!("Parse note: {e}"));
                    }
                }
            }
        });

        // --- Live Audit Chain Monitor (if an audit task was launched) ----------
        if let Some(task_id) = self.parity.scope.last_audit_task {
            if let Some(rec) = self.tasks.status(task_id) {
                ui.add_space(6.0);
                self.render_audit_chain_card(ui, &rec, ok_col, warn_col, err_col, accent);
                if !rec.is_terminal() {
                    ui.ctx()
                        .request_repaint_after(std::time::Duration::from_millis(250));
                }
            }
        }

        ui.add_space(8.0);
        let rules = self.scope_live.rules();
        ui.strong(format!("Configured rules ({})", rules.len()));
        if rules.is_empty() {
            ui.label(
                egui::RichText::new(
                    "No explicit rules saved — add a domain, IP, CIDR, or URL above to scope and audit it.",
                )
                .weak(),
            );
        } else {
            let mut toggle_id: Option<(i64, bool)> = None;
            let mut remove_id: Option<i64> = None;
            let mut audit_rule_expr: Option<String> = None;
            egui::Grid::new("scope-rules-grid")
                .striped(true)
                .num_columns(5)
                .spacing([10.0, 4.0])
                .show(ui, |ui| {
                    ui.strong("ID");
                    ui.strong("Kind");
                    ui.strong("Expression");
                    ui.strong("Flags");
                    ui.strong("Actions");
                    ui.end_row();
                    for rule in &rules {
                        ui.monospace(format!("#{}", rule.id));
                        let kind = if rule.include { "include" } else { "exclude" };
                        ui.colored_label(if rule.include { ok_col } else { err_col }, kind);
                        ui.monospace(&rule.expression);
                        let mut flags = Vec::new();
                        if !rule.enable {
                            flags.push("disabled");
                        }
                        if rule.allow_private {
                            flags.push("private");
                        }
                        if rule.allow_metadata {
                            flags.push("metadata");
                        }
                        ui.label(if flags.is_empty() {
                            "standard".to_string()
                        } else {
                            flags.join(", ")
                        });
                        ui.horizontal(|ui| {
                            if rule.include && rule.enable && ui.small_button("Audit").clicked() {
                                audit_rule_expr = Some(rule.expression.clone());
                            }
                            let label = if rule.enable { "Disable" } else { "Enable" };
                            if ui.small_button(label).clicked() {
                                toggle_id = Some((rule.id, !rule.enable));
                            }
                            if ui.small_button("Remove").clicked() {
                                remove_id = Some(rule.id);
                            }
                        });
                        ui.end_row();
                    }
                });
            if let Some(expr) = audit_rule_expr {
                let seeds = camio_core::extract_seed_urls_from_expression(&expr);
                if seeds.is_empty() {
                    self.out = Output::Error(format!(
                        "Could not derive a concrete target URL from rule `{expr}`."
                    ));
                } else {
                    let label = seeds.first().cloned().unwrap_or_else(|| expr.clone());
                    self.launch_audit_chain(seeds, label);
                }
            }
            if let Some((id, enable)) = toggle_id {
                match self.scope_live.toggle(id, enable) {
                    Ok(_) => {
                        self.cfg.scope = self.scope_live.snapshot();
                        self.out = Output::Text(format!(
                            "Rule #{id} {}",
                            if enable { "enabled" } else { "disabled" }
                        ));
                    }
                    Err(e) => self.out = Output::Error(e),
                }
            }
            if let Some(id) = remove_id {
                match self.scope_live.remove(id) {
                    Ok(_) => {
                        self.cfg.scope = self.scope_live.snapshot();
                        self.out = Output::Text(format!("Removed rule #{id}"));
                    }
                    Err(e) => self.out = Output::Error(e),
                }
            }
        }

        ui.add_space(8.0);
        ui.separator();
        ui.strong("Evaluate URL against live scope");
        ui.horizontal_wrapped(|ui| {
            let w = (ui.available_width() - 96.0).clamp(180.0, 380.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.parity.scope.check_url)
                    .hint_text("https://target.example.com/api")
                    .desired_width(w),
            );
            if ui.button("Check").clicked() {
                let check_target = self.parity.scope.check_url.trim().to_string();
                self.run_scope_for(&check_target);
            }
        });
    }

    fn add_scope_target_and_maybe_audit(&mut self) {
        let raw = self.parity.scope.expr.trim().to_string();
        if raw.is_empty() {
            self.out = Output::Error(
                "Enter a domain, wildcard, IP, CIDR, URL, or CamioQL expression.".into(),
            );
            return;
        }
        match RuleSpec::from_target(
            &raw,
            self.parity.scope.include_subdomains,
            self.parity.scope.include,
            self.parity.scope.allow_private,
            self.parity.scope.allow_metadata,
        ) {
            Ok((spec, norm)) => match self.scope_live.add(&spec) {
                Ok(row) => {
                    self.cfg.scope = self.scope_live.snapshot();
                    self.parity.scope.expr.clear();
                    let base_msg = format!(
                        "Added rule #{}: {} {}",
                        row.id,
                        if row.include { "include" } else { "exclude" },
                        row.expression
                    );
                    if row.include
                        && self.parity.scope.auto_audit_on_add
                        && !norm.seed_urls.is_empty()
                    {
                        if !self.confirm {
                            self.out = Output::Text(format!(
                                "{base_msg}\n\nAuto-audit paused: tick 'Confirm authorized scope' above and click 'Audit' on rule #{} (or 'Audit All In-Scope') to launch.",
                                row.id
                            ));
                        } else {
                            self.launch_audit_chain(norm.seed_urls, norm.display_target);
                        }
                    } else {
                        self.out = Output::Text(base_msg);
                    }
                }
                Err(e) => self.out = Output::Error(e),
            },
            Err(e) => self.out = Output::Error(e),
        }
    }

    pub(super) fn launch_audit_chain(&mut self, seeds: Vec<String>, label: String) {
        if !self.confirm {
            self.out = Output::Error(
                "Audit chain requires explicit confirmation. Tick 'Confirm authorized scope' first."
                    .into(),
            );
            return;
        }
        let mut cfg = camio_audit::AuditChainConfig::new(
            self.cfg.db.clone(),
            self.cfg.profile.clone(),
            self.cfg.policy,
            "app",
        );
        cfg.confirm = self.confirm;
        cfg.targets = seeds;
        cfg.label = label.clone();
        cfg.include_recon = self.parity.scope.audit_recon;
        cfg.include_crawl = self.parity.scope.audit_crawl;
        cfg.include_passive = self.parity.scope.audit_passive;
        cfg.include_active = self.parity.scope.audit_active;
        cfg.include_fuzz = self.parity.scope.audit_fuzz;
        cfg.include_nuclei = self.parity.scope.audit_nuclei;

        let id = camio_audit::spawn_audit_chain(&self.tasks, self.scope_live.clone(), cfg, None);
        self.parity.scope.last_audit_task = Some(id);
        self.workbench.history.invalidate();
        self.out = Output::Text(format!(
            "Launched automated end-to-end audit chain #{} for `{label}` — tracking live progress below and in Tasks.",
            id.0
        ));
    }

    fn render_audit_chain_card(
        &mut self,
        ui: &mut egui::Ui,
        rec: &camio_tasks::TaskRecord,
        ok_col: egui::Color32,
        warn_col: egui::Color32,
        err_col: egui::Color32,
        accent: egui::Color32,
    ) {
        ui.group(|ui| {
            ui.horizontal_wrapped(|ui| {
                ui.strong(format!("Audit Chain #{} — {}", rec.id.0, rec.kind));
                let state_col = match rec.state {
                    camio_core::TaskState::Completed => ok_col,
                    camio_core::TaskState::Failed | camio_core::TaskState::Interrupted => err_col,
                    camio_core::TaskState::Cancelled | camio_core::TaskState::Cancelling => warn_col,
                    _ => accent,
                };
                ui.colored_label(state_col, rec.state.as_str().to_uppercase());
                if !rec.is_terminal() {
                    ui.spinner();
                    if ui.small_button("Cancel audit").clicked() {
                        let _ = self.tasks.cancel(rec.id);
                    }
                }
                if ui.small_button("Tasks").clicked() {
                    self.navigate(super::Surface::Tasks);
                }
                if ui.small_button("Findings").clicked() {
                    self.navigate(super::Surface::Findings);
                }
                if ui.small_button("Report").clicked() {
                    self.navigate(super::Surface::Report);
                }
            });
            if let Some(frac) = rec.fraction() {
                ui.add(
                    egui::ProgressBar::new(frac)
                        .text(&rec.message)
                        .animate(!rec.is_terminal() && self.theme.motion),
                );
            } else if !rec.message.is_empty() {
                ui.label(&rec.message);
            }
            if let Some(err) = &rec.error {
                ui.colored_label(err_col, err);
            }
            if let Some(raw_json) = &rec.result {
                if let Ok(report) = serde_json::from_str::<camio_audit::AuditChainReport>(raw_json)
                {
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(format!(
                            "Requests: {} sent ({} refused) · Crawled: {} · JS endpoints: {} · Findings: {} ({} saved)",
                            report.requests_sent,
                            report.requests_refused,
                            report.crawled_urls.len(),
                            report.js_endpoints.len(),
                            report.findings_total,
                            report.findings_saved
                        ));
                    });
                    if !report.technologies.is_empty() || !report.wafs.is_empty() {
                        ui.label(
                            egui::RichText::new(format!(
                                "Stack: {} · WAF: {}",
                                if report.technologies.is_empty() {
                                    "none detected".to_string()
                                } else {
                                    report.technologies.join(", ")
                                },
                                if report.wafs.is_empty() {
                                    "none detected".to_string()
                                } else {
                                    report.wafs.join(", ")
                                }
                            ))
                            .small(),
                        );
                    }
                    if let Some(w) = &report.transport_warning {
                        ui.colored_label(warn_col, w);
                    }
                    egui::Grid::new(("audit-stages-grid", rec.id.0))
                        .striped(true)
                        .num_columns(4)
                        .spacing([10.0, 3.0])
                        .show(ui, |ui| {
                            ui.strong("Stage");
                            ui.strong("Status");
                            ui.strong("Reqs / Findings");
                            ui.strong("Detail");
                            ui.end_row();
                            for st in &report.stages {
                                ui.label(&st.name);
                                let col = match st.status {
                                    camio_audit::StageStatus::Completed => ok_col,
                                    camio_audit::StageStatus::Skipped => self.theme.muted_color(),
                                    camio_audit::StageStatus::Denied
                                    | camio_audit::StageStatus::Cancelled => warn_col,
                                    camio_audit::StageStatus::Failed => err_col,
                                    _ => accent,
                                };
                                ui.colored_label(col, st.status.as_str());
                                ui.monospace(format!("{} / {}", st.requests_sent, st.findings_found));
                                ui.label(&st.detail);
                                ui.end_row();
                            }
                        });
                    if ui.small_button("Copy Markdown Report").clicked() {
                        ui.ctx().copy_text(report.markdown_summary.clone());
                    }
                }
            }
        });
    }

    /// Self-hosted OAST collector surface (`camio-oast` + `DurableCollector`).
    pub(super) fn oast_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("OAST collector");
        ui.label(
            "Self-hosted local callback listener for out-of-band vulnerabilities \
             (blind SSRF, XXE, webhook callbacks). Plant a minted URL in payloads.",
        );
        ui.add_space(6.0);

        let running = self.parity.oast.is_running();
        ui.horizontal(|ui| {
            ui.label("Status:");
            if running {
                ui.colored_label(
                    egui::Color32::from_rgb(63, 185, 80),
                    format!(
                        "running on {} (base {})",
                        self.parity
                            .oast
                            .bound_listen
                            .as_deref()
                            .unwrap_or(&self.parity.oast.listen),
                        self.parity.oast.base
                    ),
                );
            } else {
                ui.colored_label(egui::Color32::from_rgb(210, 153, 34), "stopped");
            }
        });

        ui.horizontal_wrapped(|ui| {
            ui.label("Listen (loopback):");
            ui.add_enabled(
                !running,
                egui::TextEdit::singleline(&mut self.parity.oast.listen).desired_width(150.0),
            );
            ui.label("Callback base (host[:port]):");
            ui.add_enabled(
                !running,
                egui::TextEdit::singleline(&mut self.parity.oast.base).desired_width(170.0),
            );
        });
        ui.horizontal_wrapped(|ui| {
            ui.label("Retain max:");
            ui.add_enabled(
                !running,
                egui::TextEdit::singleline(&mut self.parity.oast.retain_max).desired_width(60.0),
            );
            ui.label("Max age (secs):");
            ui.add_enabled(
                !running,
                egui::TextEdit::singleline(&mut self.parity.oast.retain_secs).desired_width(80.0),
            );
        });
        ui.checkbox(
            &mut self.confirm,
            "confirm (bind loopback listening socket for OAST callbacks)",
        );

        ui.horizontal_wrapped(|ui| {
            if !running && ui.button("Start collector").clicked() {
                self.start_oast_collector();
            }
            if running && ui.button("Stop collector").clicked() {
                self.parity.oast.stop();
                self.out = Output::Text("OAST collector stopped.".into());
            }
            if ui.button("Mint callback token").clicked() {
                match self.parity.oast.collector.new_token() {
                    Ok(token) => {
                        let http_cb = self.parity.oast.collector.callback_url(&token);
                        let dns_cb = self.parity.oast.collector.dns_callback_url(&token);
                        self.parity.oast.last_minted =
                            Some((token.clone(), http_cb.clone(), dns_cb.clone()));
                        self.out = Output::Text(format!(
                            "Token: {token}\nHTTP callback: {http_cb}\nDNS callback : {dns_cb}"
                        ));
                    }
                    Err(e) => self.out = Output::Error(format!("minting token: {e}")),
                }
            }
            if ui.button("Refresh interactions").clicked() {
                self.show_oast_interactions();
            }
        });

        if let Some((token, http_cb, dns_cb)) = self.parity.oast.last_minted.clone() {
            ui.add_space(6.0);
            let mut jump_to_replay: Option<String> = None;
            ui.group(|ui| {
                ui.strong(format!("Latest minted token: {token}"));
                ui.horizontal(|ui| {
                    ui.monospace(&http_cb);
                    if ui.small_button("Use URL in Repeater").clicked() {
                        jump_to_replay = Some(http_cb.clone());
                    }
                });
                ui.monospace(&dns_cb);
            });
            if let Some(url) = jump_to_replay {
                self.url = url;
                self.navigate(super::Surface::Replay);
            }
        }

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label("Filter by token:");
            ui.add(
                egui::TextEdit::singleline(&mut self.parity.oast.filter_token)
                    .hint_text("optional token")
                    .desired_width(180.0),
            );
        });
        let live: Vec<Interaction> = self.parity.oast.collector.all();
        let filter = self.parity.oast.filter_token.trim().to_string();
        let filtered: Vec<&Interaction> = live
            .iter()
            .filter(|i| filter.is_empty() || i.token.as_deref() == Some(filter.as_str()))
            .collect();
        // Refresh persisted interaction count at most once every 1.5s instead of
        // issuing a SQLite `SELECT ... LIMIT 1000` on every repaint frame.
        // `map_or` rather than `is_none_or`: the workspace's MSRV is 1.80, and
        // `Option::is_none_or` only stabilized in 1.82.
        let due = self
            .parity
            .oast
            .last_persisted_refresh
            .map_or(true, |t| t.elapsed() >= Duration::from_millis(1500));
        if due {
            if let Some(d) = self.parity.oast.durable.as_ref() {
                self.parity.oast.cached_persisted_count = d.all_persisted().len();
            } else {
                self.parity.oast.cached_persisted_count = 0;
            }
            self.parity.oast.last_persisted_refresh = Some(std::time::Instant::now());
        }
        if running {
            ui.ctx().request_repaint_after(Duration::from_millis(1500));
        }
        ui.label(format!(
            "Live interactions: {} · Durable persisted: {}",
            filtered.len(),
            self.parity.oast.cached_persisted_count
        ));
        for item in filtered.iter().rev().take(25) {
            ui.horizontal(|ui| {
                ui.monospace(item.token.as_deref().unwrap_or("-"));
                ui.strong(&item.method);
                ui.monospace(&item.target);
                ui.label(&item.source);
            });
        }
    }

    fn start_oast_collector(&mut self) {
        if !self.confirm {
            self.out = Output::Error(
                "refused: starting the OAST collector opens a listening socket. Tick 'confirm' first.".into(),
            );
            return;
        }
        let listen = self.parity.oast.listen.trim().to_string();
        let parsed: Result<SocketAddr, _> = listen.parse();
        match parsed {
            Ok(addr) if addr.ip().is_loopback() => {}
            _ => {
                self.out = Output::Error(format!(
                    "`{listen}` must be a loopback socket address (e.g. 127.0.0.1:0 or 127.0.0.1:777)"
                ));
                return;
            }
        }
        let listener = match TcpListener::bind(&listen) {
            Ok(l) => l,
            Err(e) => {
                self.out = Output::Error(format!("binding {listen}: {e}"));
                return;
            }
        };
        let bound = match listener.local_addr() {
            Ok(a) => a,
            Err(e) => {
                self.out = Output::Error(format!("reading bound address: {e}"));
                return;
            }
        };
        let base_input = self.parity.oast.base.trim().to_string();
        let base = if base_input.is_empty() || base_input == "127.0.0.1" {
            bound.to_string()
        } else {
            base_input
        };
        let collector = Collector::new(base.clone());
        let max_interactions = self
            .parity
            .oast
            .retain_max
            .trim()
            .parse::<usize>()
            .unwrap_or(200)
            .clamp(1, 10_000);
        let max_age_secs = self
            .parity
            .oast
            .retain_secs
            .trim()
            .parse::<u64>()
            .unwrap_or(86_400)
            .clamp(1, 30 * 86_400);
        let durable = match Store::open(&self.cfg.db) {
            Ok(store) => Some(Arc::new(DurableCollector::new(
                collector.clone(),
                store,
                RetentionPolicy {
                    max_interactions,
                    max_age: Duration::from_secs(max_age_secs),
                },
            ))),
            Err(e) => {
                camio_core::note_failure("opening durable OAST collector store", e);
                None
            }
        };
        let recorder = durable.clone();
        let server = OastServer::new(collector.clone()).on_interaction(move |interaction| {
            if let Some(d) = recorder.as_ref() {
                if let Err(e) = d.record(interaction) {
                    camio_core::note_failure("recording OAST interaction", e);
                }
            }
        });
        let handle = match server.spawn(listener) {
            Ok(h) => h,
            Err(e) => {
                self.out = Output::Error(format!("starting collector on {bound}: {e}"));
                return;
            }
        };
        self.parity.oast.collector = collector;
        self.parity.oast.durable = durable;
        self.parity.oast.handle = Some(handle);
        self.parity.oast.bound_listen = Some(bound.to_string());
        self.parity.oast.base = base.clone();
        self.parity.oast.status = format!("Running on {bound} (base {base})");
        self.out = Output::Text(format!(
            "OAST collector running on {bound} (callback base {base})."
        ));
    }

    fn show_oast_interactions(&mut self) {
        let all = self.parity.oast.collector.all();
        let filter = self.parity.oast.filter_token.trim();
        let rows: Vec<Vec<String>> = all
            .iter()
            .filter(|i| filter.is_empty() || i.token.as_deref() == Some(filter))
            .map(|i| {
                vec![
                    i.token.clone().unwrap_or_else(|| "-".into()),
                    i.method.clone(),
                    i.target.clone(),
                    i.source.clone(),
                    i.received_at_ms.to_string(),
                ]
            })
            .collect();
        self.out = Output::Table {
            cols: vec![
                "Token".into(),
                "Method".into(),
                "Target".into(),
                "Source".into(),
                "At ms".into(),
            ],
            rows,
        };
    }

    /// Backup, sealed decryption, and evidence-bundle verification surface.
    pub(super) fn backup_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Backup & evidence verification");
        ui.label(
            "Consistent SQLite workspace backup (F01), optional XChaCha20-Poly1305 sealing (F04), \
             and tampered-proof ReviewEvidenceBundle verification.",
        );
        ui.add_space(8.0);

        ui.group(|ui| {
            ui.strong("Export workspace backup");
            ui.horizontal(|ui| {
                ui.label("Output file:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.parity.backup.out_path)
                        .desired_width(280.0),
                );
            });
            ui.checkbox(
                &mut self.parity.backup.seal_encrypt,
                "Seal with XChaCha20-Poly1305 passphrase",
            );
            if self.parity.backup.seal_encrypt {
                ui.horizontal(|ui| {
                    ui.label("Passphrase:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.parity.backup.passphrase)
                            .password(true)
                            .hint_text("or leave blank to read $CAMIO_BACKUP_PASSPHRASE")
                            .desired_width(280.0),
                    );
                });
            }
            if ui.button("Export backup").clicked() {
                self.run_export_backup();
            }
        });

        ui.add_space(8.0);
        ui.group(|ui| {
            ui.strong("Open sealed backup (.sealed -> .db)");
            ui.horizontal(|ui| {
                ui.label("Sealed file:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.parity.backup.sealed_in_path)
                        .desired_width(240.0),
                );
            });
            ui.horizontal(|ui| {
                ui.label("Plaintext out:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.parity.backup.plain_out_path)
                        .desired_width(240.0),
                );
            });
            if !self.parity.backup.seal_encrypt {
                ui.horizontal(|ui| {
                    ui.label("Passphrase:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.parity.backup.passphrase)
                            .password(true)
                            .hint_text("or leave blank to read $CAMIO_BACKUP_PASSPHRASE")
                            .desired_width(280.0),
                    );
                });
            }
            if ui.button("Decrypt sealed backup").clicked() {
                self.run_open_sealed_backup();
            }
        });

        ui.add_space(8.0);
        ui.group(|ui| {
            ui.strong("Verify exported ReviewEvidenceBundle");
            ui.horizontal(|ui| {
                ui.label("Bundle JSON path:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.parity.backup.bundle_path)
                        .hint_text("evidence-bundle.json")
                        .desired_width(280.0),
                );
                if ui.button("Verify bundle").clicked() {
                    self.run_verify_bundle();
                }
            });
        });
    }

    fn resolve_backup_passphrase(&self) -> Result<String, String> {
        let typed = self.parity.backup.passphrase.trim();
        if !typed.is_empty() {
            return Ok(typed.to_string());
        }
        match std::env::var(BACKUP_PASSPHRASE_ENV) {
            Ok(v) if !v.is_empty() => Ok(v),
            _ => Err(format!(
                "enter a passphrase or set ${BACKUP_PASSPHRASE_ENV}"
            )),
        }
    }

    fn run_export_backup(&mut self) {
        let res = (|| -> Result<String, String> {
            let dest = PathBuf::from(self.parity.backup.out_path.trim());
            if dest.as_os_str().is_empty() {
                return Err("enter an output file path".into());
            }
            if self.parity.backup.seal_encrypt {
                let pass = self.resolve_backup_passphrase()?;
                let temp = std::env::temp_dir().join(format!(
                    "camio-app-backup-{}-{}.tmp",
                    std::process::id(),
                    camio_core::approval::now_ms()
                ));
                let read_res = (|| -> Result<Vec<u8>, String> {
                    self.open()?
                        .backup_to(&temp)
                        .map_err(|e| format!("{e:#}"))?;
                    std::fs::read(&temp).map_err(|e| format!("{e:#}"))
                })();
                let _ = std::fs::remove_file(&temp);
                let plain = read_res?;
                let sealed =
                    camio_core::secretbox::seal(&plain, &pass, camio_core::DEFAULT_PBKDF2_ITERS)
                        .map_err(|e| e.to_string())?;
                std::fs::write(&dest, &sealed)
                    .map_err(|e| format!("writing {}: {e}", dest.display()))?;
                Ok(format!(
                    "Sealed backup written to {} ({} bytes, XChaCha20-Poly1305).",
                    dest.display(),
                    sealed.len()
                ))
            } else {
                self.open()?
                    .backup_to(&dest)
                    .map_err(|e| format!("{e:#}"))?;
                let len = std::fs::metadata(&dest).map(|m| m.len()).unwrap_or(0);
                Ok(format!(
                    "Backup written to {} ({len} bytes).",
                    dest.display()
                ))
            }
        })();
        self.out = match res {
            Ok(t) => Output::Text(t),
            Err(e) => Output::Error(e),
        };
    }

    fn run_open_sealed_backup(&mut self) {
        let res = (|| -> Result<String, String> {
            let src = PathBuf::from(self.parity.backup.sealed_in_path.trim());
            let dst = PathBuf::from(self.parity.backup.plain_out_path.trim());
            if src.as_os_str().is_empty() || dst.as_os_str().is_empty() {
                return Err("enter both sealed input and plaintext output paths".into());
            }
            let pass = self.resolve_backup_passphrase()?;
            let sealed =
                std::fs::read(&src).map_err(|e| format!("reading {}: {e}", src.display()))?;
            let plain = camio_core::secretbox::open(&sealed, &pass)
                .map_err(|e| format!("{e}; check the passphrase or container"))?;
            std::fs::write(&dst, &plain).map_err(|e| format!("writing {}: {e}", dst.display()))?;
            Ok(format!(
                "Decrypted {} -> {} ({} bytes).",
                src.display(),
                dst.display(),
                plain.len()
            ))
        })();
        self.out = match res {
            Ok(t) => Output::Text(t),
            Err(e) => Output::Error(e),
        };
    }

    fn run_verify_bundle(&mut self) {
        let res = (|| -> Result<String, String> {
            let path = PathBuf::from(self.parity.backup.bundle_path.trim());
            if path.as_os_str().is_empty() {
                return Err("enter a bundle path".into());
            }
            let meta = std::fs::metadata(&path).map_err(|e| format!("{e:#}"))?;
            if meta.len() > MAX_BUNDLE_BYTES {
                return Err("evidence bundles support up to 16 MiB".into());
            }
            let data = std::fs::read(&path).map_err(|e| format!("{e:#}"))?;
            let bundle =
                ReviewEvidenceBundle::verified_json(&data).map_err(|e| format!("{e:#}"))?;
            Ok(format!(
                "VALID evidence bundle (schema v{}, {} exchange(s), {} unavailable)",
                bundle.schema_version,
                bundle.evidence.len(),
                bundle.manifest.unavailable.len()
            ))
        })();
        self.out = match res {
            Ok(t) => Output::Text(t),
            Err(e) => Output::Error(e),
        };
    }

    /// Refresh the cached project registry entries.
    pub(super) fn refresh_projects(&mut self) {
        if let Ok(entries) = Store::projects() {
            self.parity.projects.entries = Some(entries);
        }
    }

    /// Project registry management surface (create, live switch, rename, deregister/delete).
    pub(super) fn projects_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Projects registry");
        ui.horizontal(|ui| {
            ui.label(format!("Active DB: {}", self.cfg.db.display()));
            if ui.small_button("Refresh").clicked() {
                self.refresh_projects();
            }
        });
        ui.label(
            egui::RichText::new(format!(
                "Registry file: {}",
                camio_store::registry_path().display()
            ))
            .weak()
            .size(11.0),
        );
        ui.add_space(6.0);

        ui.group(|ui| {
            ui.strong("Create or register project");
            ui.horizontal_wrapped(|ui| {
                ui.label("Name:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.parity.projects.new_name)
                        .hint_text("client-engagement")
                        .desired_width(180.0),
                );
                ui.label("DB path (optional):");
                ui.add(
                    egui::TextEdit::singleline(&mut self.parity.projects.new_db_path)
                        .hint_text("auto in projects dir")
                        .desired_width(220.0),
                );
                if ui.button("Create & register").clicked() {
                    let name = self.parity.projects.new_name.trim().to_string();
                    let db = if self.parity.projects.new_db_path.trim().is_empty() {
                        None
                    } else {
                        Some(PathBuf::from(self.parity.projects.new_db_path.trim()))
                    };
                    match Store::register_project(&name, db.as_deref()) {
                        Ok(entry) => {
                            self.parity.projects.new_name.clear();
                            self.parity.projects.new_db_path.clear();
                            self.refresh_projects();
                            self.out = Output::Text(format!(
                                "Registered project `{}` at {}",
                                entry.name, entry.db_path
                            ));
                        }
                        Err(e) => self.out = Output::Error(format!("{e:#}")),
                    }
                }
            });
        });

        ui.add_space(6.0);
        ui.checkbox(
            &mut self.parity.projects.delete_confirm_db,
            "Also delete SQLite DB file on disk when removing a project",
        );

        let entries = self.parity.projects.entries.clone().unwrap_or_default();
        if entries.is_empty() {
            ui.label(egui::RichText::new("No registered projects yet.").weak());
        } else {
            let mut open_name: Option<String> = None;
            let mut remove_name: Option<String> = None;
            egui::Grid::new("projects-grid")
                .striped(true)
                .num_columns(4)
                .spacing([12.0, 4.0])
                .show(ui, |ui| {
                    ui.strong("Project");
                    ui.strong("Database path");
                    ui.strong("Status");
                    ui.strong("Actions");
                    ui.end_row();
                    for entry in &entries {
                        ui.strong(&entry.name);
                        ui.monospace(&entry.db_path);
                        let is_active = std::path::Path::new(&entry.db_path) == self.cfg.db;
                        ui.label(if is_active {
                            "active"
                        } else if entry.exists() {
                            "ready"
                        } else {
                            "db missing"
                        });
                        ui.horizontal(|ui| {
                            if !is_active && ui.small_button("Open").clicked() {
                                open_name = Some(entry.name.clone());
                            }
                            if ui.small_button("Remove").clicked() {
                                remove_name = Some(entry.name.clone());
                            }
                        });
                        ui.end_row();
                    }
                });
            if let Some(name) = open_name {
                self.switch_project(&name);
            }
            if let Some(name) = remove_name {
                let res = if self.parity.projects.delete_confirm_db {
                    Store::delete_project(&name).map(|p| {
                        format!("Deleted project `{name}` and database file {}", p.display())
                    })
                } else {
                    Store::remove_project(&name).map(|p| {
                        format!("Deregistered `{name}` (database kept at {})", p.display())
                    })
                };
                match res {
                    Ok(msg) => {
                        self.refresh_projects();
                        self.out = Output::Text(msg);
                    }
                    Err(e) => self.out = Output::Error(format!("{e:#}")),
                }
            }
        }

        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.label("Rename:");
            ui.add(
                egui::TextEdit::singleline(&mut self.parity.projects.rename_from)
                    .hint_text("existing name")
                    .desired_width(140.0),
            );
            ui.label("->");
            ui.add(
                egui::TextEdit::singleline(&mut self.parity.projects.rename_to)
                    .hint_text("new name")
                    .desired_width(140.0),
            );
            if ui.button("Rename project").clicked() {
                let from = self.parity.projects.rename_from.trim().to_string();
                let to = self.parity.projects.rename_to.trim().to_string();
                match Store::rename_project(&from, &to) {
                    Ok(entry) => {
                        self.parity.projects.rename_from.clear();
                        self.parity.projects.rename_to.clear();
                        self.refresh_projects();
                        self.out = Output::Text(format!("Renamed `{from}` -> `{}`", entry.name));
                    }
                    Err(e) => self.out = Output::Error(format!("{e:#}")),
                }
            }
        });
    }

    fn switch_project(&mut self, name: &str) {
        let running_proxy = self
            .proxy_handle
            .as_ref()
            .map(|h| h.is_running())
            .unwrap_or(false);
        let running_tasks = self.tasks.list().iter().any(|t| {
            matches!(
                t.state,
                camio_core::TaskState::Queued | camio_core::TaskState::Running
            )
        });
        if running_proxy
            || self.parity.oast.is_running()
            || self.active_pending.is_some()
            || self.archive_pending.is_some()
            || self.offensive.chains_pending.is_some()
            || running_tasks
        {
            if let Ok(entry) = Store::touch_project(name) {
                self.out = Output::Error(format!(
                    "Marked `{}` active, but cannot swap DB while proxy/OAST/chains/tasks are active. Restart with: camio app --db {}",
                    entry.name, entry.db_path
                ));
            }
            return;
        }
        match Store::touch_project(name) {
            Ok(entry) => {
                let db = entry.db_file().to_path_buf();
                self.cfg.db = db.clone();
                let store_arc = Arc::new(camio_store::DbScopeRuleStore::new(&db));
                let mut scope_err: Option<String> = None;
                match camio_store::ScopeLive::load(&camio_core::Scope::new(), store_arc) {
                    Ok(live) => {
                        self.cfg.scope = live.snapshot();
                        self.scope_live = live;
                    }
                    Err(e) => {
                        scope_err = Some(format!("switched DB, scope reload failed: {e}"));
                    }
                }
                self.tasks = camio_audit::open_durable_task_manager(db.clone());
                self.surface_outputs.clear();
                self.workbench = super::workbench::Workbench::default();
                self.collections = super::collections::CollectionsPane::default();
                self.workflows = super::workflows::WorkflowView::default();
                self.inventory = super::inventory::InventoryPane::default();
                self.offensive.retest_findings.clear();
                self.offensive.retest_loaded = false;
                self.parity.scope.last_audit_task = None;
                self.parity.oast.cached_persisted_count = 0;
                self.parity.oast.last_persisted_refresh = None;
                // A switched workspace invalidates the AI exchange selection:
                // ids are per-database, so a carried-over id would point at a
                // different row (or none) in the new workspace.
                self.ai_exchange_id = None;
                self.refresh_projects();
                self.enter_workbench(self.surface);
                if let Some(err) = scope_err {
                    self.out = Output::Error(err);
                } else {
                    self.out = Output::Text(format!(
                        "Switched active workspace to `{}` ({})",
                        entry.name,
                        db.display()
                    ));
                }
            }
            Err(e) => self.out = Output::Error(format!("{e:#}")),
        }
    }

    /// Run a scope-gated + confirmed integration tool (`nuclei`, `httpx`, `subfinder`, `rustsploit`)
    /// as a tracked background task in `self.tasks`.
    pub(super) fn start_integration(
        &mut self,
        tool: &str,
        target: &str,
        module: &str,
        timeout_secs: u64,
    ) {
        let tool = tool.trim().to_ascii_lowercase();
        let target = target.trim().to_string();
        if target.is_empty() {
            self.out = Output::Error("enter a target URL, host, or domain".into());
            return;
        }
        let scope_url = if target.contains("://") {
            target.clone()
        } else {
            format!("https://{target}/")
        };
        let decision = self.scope_live.decide(&HttpExchange::new(
            HttpRequest::get(&scope_url),
            Source::Scanner,
        ));
        match self
            .scope_live
            .gate(&self.cfg.policy, decision, self.confirm)
        {
            camio_core::PolicyOutcome::Deny(r) => {
                self.out = Output::Error(format!("refused: {r}"));
                return;
            }
            camio_core::PolicyOutcome::NeedsConfirmation(r) => {
                self.out = Output::Error(format!(
                    "{r}. Tick 'confirm' to run `{tool}` against {target} (scope {}).",
                    decision.as_str()
                ));
                return;
            }
            camio_core::PolicyOutcome::Allow => {}
        }

        let db = self.cfg.db.clone();
        let module = module.trim().to_string();
        if tool == "rustsploit" && module.is_empty() {
            self.out = Output::Error("enter a rustsploit module name (e.g. port_scanner)".into());
            return;
        }
        let timeout = Duration::from_secs(timeout_secs.clamp(5, 600));
        let task_name = tool.clone();
        let id = self.tasks.spawn(&task_name, move |ctx| {
            ctx.set_message(format!("running {tool} against {target}"));
            let mut store = Store::open(&db).map_err(|e| camio_core::error_text(&*e))?;
            match tool.as_str() {
                "nuclei" => {
                    let opts = camio_integrations::NucleiOptions {
                        timeout,
                        ..Default::default()
                    };
                    let raw = camio_integrations::run_nuclei_cancellable(
                        std::slice::from_ref(&target),
                        &opts,
                        || ctx.is_cancelled(),
                    )
                    .map_err(|e| camio_core::error_text(&e))?;
                    let findings = camio_integrations::nuclei_to_findings(&raw);
                    let saved = store
                        .insert_findings(&findings)
                        .map_err(|e| camio_core::error_text(&*e))?;
                    if let Err(e) = store.record_audit(
                        &camio_store::NewAudit::new("app", "ACTIVE", "nuclei", "allowed")
                            .target(&target)
                            .detail(format!("{} finding(s)", findings.len())),
                    ) {
                        camio_core::note_failure("recording nuclei audit entry", e);
                    }
                    Ok(format!(
                        "{} finding(s) found, {saved} new saved to {}",
                        findings.len(),
                        db.display()
                    ))
                }
                "httpx" => {
                    let opts = camio_integrations::HttpxOptions {
                        timeout,
                        ..Default::default()
                    };
                    let raw = camio_integrations::run_httpx_raw(
                        std::slice::from_ref(&target),
                        &opts,
                        || ctx.is_cancelled(),
                    )
                    .map_err(|e| camio_core::error_text(&e))?;
                    let probes = camio_integrations::parse_httpx_jsonl(&raw);
                    if let Err(e) = store.record_audit(
                        &camio_store::NewAudit::new("app", "ACTIVE", "httpx", "allowed")
                            .target(&target)
                            .detail(format!("{} probe(s)", probes.len())),
                    ) {
                        camio_core::note_failure("recording httpx audit entry", e);
                    }
                    Ok(format!("{} HTTP probe(s) returned", probes.len()))
                }
                "subfinder" => {
                    let host = HttpRequest::get(&scope_url)
                        .host()
                        .unwrap_or_else(|| target.clone());
                    let opts = camio_integrations::SubfinderOptions {
                        timeout,
                        ..Default::default()
                    };
                    let subs = camio_integrations::run_subfinder_cancellable(
                        std::slice::from_ref(&host),
                        &opts,
                        || ctx.is_cancelled(),
                    )
                    .map_err(|e| camio_core::error_text(&e))?;
                    let hosts = camio_integrations::unique_hosts(&subs);
                    if let Err(e) = store.record_audit(
                        &camio_store::NewAudit::new("app", "ACTIVE", "subfinder", "allowed")
                            .target(&host)
                            .detail(format!("{} host(s)", hosts.len())),
                    ) {
                        camio_core::note_failure("recording subfinder audit entry", e);
                    }
                    Ok(format!(
                        "{} unique host(s): {}",
                        hosts.len(),
                        hosts.join(", ")
                    ))
                }
                "rustsploit" => {
                    let opts = camio_integrations::RustploitOptions {
                        module: module.clone(),
                        target: target.clone(),
                        timeout,
                        ..Default::default()
                    };
                    let raw = camio_integrations::run_rustsploit_cancellable(&opts, || {
                        ctx.is_cancelled()
                    })
                    .map_err(|e| camio_core::error_text(&e))?;
                    let truncated = raw.len() >= camio_integrations::MAX_OUTPUT_BYTES;
                    let hits = camio_integrations::parse_rustsploit_output(&raw, &module, &target);
                    let run = camio_integrations::RustploitRun {
                        module: module.clone(),
                        target: target.clone(),
                        hits,
                        raw,
                        truncated,
                    };
                    let findings = camio_integrations::rustsploit_to_findings(&run);
                    let saved = store
                        .insert_findings(&findings)
                        .map_err(|e| camio_core::error_text(&*e))?;
                    if let Err(e) = store.record_audit(
                        &camio_store::NewAudit::new("app", "ACTIVE", "rustsploit", "allowed")
                            .target(&target)
                            .detail(format!("module={module}, {} finding(s)", findings.len())),
                    ) {
                        camio_core::note_failure("recording rustsploit audit entry", e);
                    }
                    Ok(format!(
                        "{} finding(s) ({saved} saved)\n{}",
                        findings.len(),
                        camio_integrations::redact_secrets(&run.raw)
                    ))
                }
                other => Err(format!("unknown integration tool `{other}`")),
            }
        });
        self.out = Output::Text(format!(
            "Started {task_name} as task #{} — see Tasks for live progress.",
            id.0
        ));
    }

    /// Live fingerprint parity check using shared `camio_request::measure`.
    pub(super) fn run_fingerprint_measure(&mut self) {
        let echo_url = self.parity.fp_echo_url.trim().to_string();
        if echo_url.is_empty() {
            self.out = Output::Error("enter an echo URL".into());
            return;
        }
        let decision = self.scope_live.decide(&HttpExchange::new(
            HttpRequest::get(&echo_url),
            Source::Replay,
        ));
        match self
            .cfg
            .policy
            .gate(camio_core::ActionClass::Mutating, decision, self.confirm)
        {
            camio_core::PolicyOutcome::Deny(r) => {
                self.out = Output::Error(format!("refused: {r}"));
                return;
            }
            camio_core::PolicyOutcome::NeedsConfirmation(r) => {
                self.out = Output::Error(format!(
                    "{r}. Tick 'confirm' to send parity probe to {echo_url} (scope {}).",
                    decision.as_str()
                ));
                return;
            }
            camio_core::PolicyOutcome::Allow => {}
        }
        match camio_request::measure::measure_engine(self.engine.as_ref(), &echo_url) {
            Ok(reading) => {
                self.out = Output::Text(
                    serde_json::to_string_pretty(&reading).unwrap_or_else(|e| e.to_string()),
                );
            }
            Err(e) => self.out = Output::Error(e),
        }
    }

    /// Execute a workflow document string (shared by WorkflowBuilder and WorkflowCanvas).
    pub(super) fn run_workflow_doc(&mut self, json_text: &str) {
        use camio_automate::{WorkflowAction, WorkflowDoc};
        let res = (|| -> Result<String, String> {
            let doc: WorkflowDoc = WorkflowDoc::from_json(json_text)
                .map_err(|e| format!("invalid workflow JSON: {e}"))?;
            if let Err(errs) = doc.validate() {
                return Err(format!("workflow invalid: {}", errs.join("; ")));
            }
            let has_active = doc
                .steps
                .iter()
                .any(|s| matches!(s.action, WorkflowAction::ActiveScan { .. }));
            let first_url = doc.steps.iter().find_map(|s| match &s.action {
                WorkflowAction::Request { url, .. } | WorkflowAction::ActiveScan { url } => {
                    Some(url.clone())
                }
                _ => None,
            });
            if let Some(url) = &first_url {
                let decision = self.scope_live.decide(&HttpExchange::new(
                    HttpRequest::get(url),
                    if has_active {
                        Source::Scanner
                    } else {
                        Source::Automate
                    },
                ));
                let class = if has_active {
                    camio_core::ActionClass::Active
                } else {
                    camio_core::ActionClass::Mutating
                };
                let outcome = self.scope_live.with_scope(|s| {
                    self.cfg
                        .policy
                        .gate_action_with(class, s, decision, self.confirm)
                });
                match outcome {
                    camio_core::PolicyOutcome::Deny(r) => return Err(format!("refused: {r}")),
                    camio_core::PolicyOutcome::NeedsConfirmation(r) => {
                        return Err(format!("{r}. Tick 'confirm' to run workflow."));
                    }
                    camio_core::PolicyOutcome::Allow => {}
                }
            }
            let store = std::cell::RefCell::new(self.open()?);
            let engine = self.engine.as_ref();
            let scope = &self.scope_live;
            let send = |req: HttpRequest| -> Option<HttpExchange> {
                if !scope
                    .decide(&HttpExchange::new(req.clone(), Source::Scanner))
                    .is_sendable()
                {
                    return None;
                }
                match engine.send(req, Source::Scanner) {
                    Ok(mut ex) => {
                        if let Ok(id) = store.borrow_mut().insert(&ex) {
                            ex.id = id;
                        }
                        Some(ex)
                    }
                    Err(_) => None,
                }
            };
            let run = camio_automate::workflow::execute_doc(
                &doc,
                &send,
                &|ex| camio_scan::scan_exchange(ex),
                &|base, sender| camio_active::run_active(base, sender),
                &|op, input| {
                    let t = camio_convert::Transform::from_name(op)
                        .ok_or_else(|| format!("unknown transform `{op}`"))?;
                    let out = t
                        .apply(input.as_bytes())
                        .map_err(|e| format!("transform `{op}` failed: {e}"))?;
                    Ok(String::from_utf8_lossy(&out).into_owned())
                },
            )?;
            let saved = if !run.findings.is_empty() {
                store
                    .borrow_mut()
                    .insert_findings(&run.findings)
                    .map_err(|e| camio_core::error_text(&*e))?
            } else {
                0
            };
            if let Some(url) = first_url {
                let _ = store.borrow().record_audit(
                    &camio_store::NewAudit::new(
                        "app",
                        if has_active { "ACTIVE" } else { "MUTATING" },
                        "workflow",
                        "allowed",
                    )
                    .target(&url)
                    .detail(format!(
                        "{} step(s), {} finding(s)",
                        run.steps.len(),
                        run.findings.len()
                    )),
                );
            }
            let mut summary = format!(
                "Workflow `{}` completed ({} step(s), {} finding(s), {saved} saved):\n",
                run.name,
                run.steps.len(),
                run.findings.len()
            );
            for s in &run.steps {
                summary.push_str(&format!("- [{}] {}: {}\n", s.id, s.action, s.detail));
            }
            Ok(summary)
        })();
        self.out = match res {
            Ok(t) => Output::Text(t),
            Err(e) => Output::Error(e),
        };
    }

    pub(super) fn session_jar_ui(&mut self, ui: &mut egui::Ui) {
        ui.group(|ui| {
            ui.strong(format!(
                "Session Cookie Jar ({} cookie(s))",
                self.parity.session_jar.entries().len()
            ));
            ui.horizontal_wrapped(|ui| {
                ui.label("Domain");
                ui.add(
                    egui::TextEdit::singleline(&mut self.parity.jar_domain)
                        .hint_text("example.com")
                        .desired_width(130.0),
                );
                ui.label("Name");
                ui.add(
                    egui::TextEdit::singleline(&mut self.parity.jar_name)
                        .hint_text("session")
                        .desired_width(110.0),
                );
                ui.label("Value");
                ui.add(
                    egui::TextEdit::singleline(&mut self.parity.jar_value)
                        .hint_text("token")
                        .desired_width(140.0),
                );
                if ui.button("Set cookie").clicked() {
                    let dom = self.parity.jar_domain.trim().to_string();
                    let name = self.parity.jar_name.trim().to_string();
                    if dom.is_empty() || name.is_empty() {
                        self.out = Output::Error("enter domain and cookie name".into());
                    } else {
                        self.parity
                            .session_jar
                            .set(camio_request::session::CookieEntry {
                                domain: dom.clone(),
                                path: "/".into(),
                                name: name.clone(),
                                value: self.parity.jar_value.clone(),
                                secure: false,
                                http_only: false,
                            });
                        self.parity.use_session = true;
                        self.out = Output::Text(format!("Set cookie `{name}` for `{dom}`."));
                    }
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("Capture Set-Cookie from Exchange #");
                ui.add(
                    egui::TextEdit::singleline(&mut self.parity.jar_capture_id)
                        .hint_text("1")
                        .desired_width(70.0),
                );
                if ui.button("Capture").clicked() {
                    match self.parity.jar_capture_id.trim().parse::<i64>() {
                        Ok(id) => match self.open().and_then(|s| {
                            s.get(camio_core::ExchangeId(id)).map_err(|e| e.to_string())
                        }) {
                            Ok(Some(ex)) => {
                                let captured = self.parity.session_jar.capture_from_exchange(&ex);
                                self.parity.use_session = true;
                                self.out = Output::Text(format!(
                                    "Captured {captured} cookie(s) from exchange #{id}."
                                ));
                            }
                            Ok(None) => {
                                self.out = Output::Error(format!("exchange #{id} not found"))
                            }
                            Err(e) => self.out = Output::Error(e),
                        },
                        Err(_) => self.out = Output::Error("enter a numeric exchange ID".into()),
                    }
                }
                if ui.button("Clear jar").clicked() {
                    self.parity.session_jar.clear();
                    self.out = Output::Text("Session Cookie Jar cleared.".into());
                }
            });
            let entries = self.parity.session_jar.entries();
            if entries.is_empty() {
                ui.weak("Cookie jar is empty.");
            } else {
                let mut remove: Option<(String, String)> = None;
                egui::Grid::new("session-jar-grid")
                    .striped(true)
                    .num_columns(5)
                    .spacing([10.0, 4.0])
                    .show(ui, |ui| {
                        ui.strong("Domain");
                        ui.strong("Path");
                        ui.strong("Name");
                        ui.strong("Value");
                        ui.strong("Action");
                        ui.end_row();
                        for c in &entries {
                            ui.monospace(&c.domain);
                            ui.monospace(&c.path);
                            ui.monospace(&c.name);
                            ui.monospace(&c.value);
                            if ui.small_button("Remove").clicked() {
                                remove = Some((c.domain.clone(), c.name.clone()));
                            }
                            ui.end_row();
                        }
                    });
                if let Some((dom, name)) = remove {
                    self.parity.session_jar.remove(&dom, &name);
                }
            }
        });
    }
}
