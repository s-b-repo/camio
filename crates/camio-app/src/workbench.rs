use super::retest_action;
use super::{CamioApp, Output, Surface};
use camio_core::{ExchangeId, Finding, FindingId, Query, TaskId, TaskState};
use camio_store::{
    ArtifactFormat, ArtifactSummary, ExchangePreview, FindingReview, HistoryPage, Observation,
    ReportFormat, ReviewState, ReviewTask, SavedExchange, SavedQuery, TaskRow, WorkspaceSummary,
    ARTIFACT_BYTES,
};
use egui::{Color32, RichText, Stroke};
use std::io::Read;
use std::time::{Duration, Instant};

// Ordered Burp-style: the top tab bar renders these groups left-to-right with a
// thin separator between each, so the most-used tools (Dashboard, Target, Proxy,
// Repeater, Intruder, Scanner) lead, mirroring Burp Suite's layout. Labels use
// Burp's tool names where there's a direct equivalent so the muscle memory
// carries over; group names are structure only (not shown as tabs).
pub(super) const NAV: &[(&str, &[(Surface, &str)])] = &[
    (
        "Dashboard",
        &[
            (Surface::Status, "Dashboard"),
            (Surface::Projects, "Projects"),
            (Surface::Tasks, "Tasks"),
            (Surface::Workflows, "Workflows"),
            (Surface::Library, "Library"),
            (Surface::Collection, "Collections"),
            (Surface::Baseline, "Baselines"),
        ],
    ),
    (
        "Target",
        &[
            (Surface::Sitemap, "Target"),
            (Surface::Inventory, "Assets"),
            (Surface::Discover, "Discover"),
            (Surface::Label, "Labels"),
            (Surface::Audit, "Audit log"),
            (Surface::Scope, "Scope"),
            (Surface::Crawl, "Crawl"),
        ],
    ),
    (
        "Proxy",
        &[
            (Surface::Proxy, "Proxy"),
            (Surface::History, "HTTP history"),
            (Surface::Query, "CamioQL"),
            (Surface::MatchReplace, "Match & Replace"),
            (Surface::Browser, "Browser"),
            (Surface::Oast, "OAST collector"),
            (Surface::Profiles, "Profiles"),
            (Surface::Diff, "Diff"),
        ],
    ),
    (
        "Attack",
        &[
            (Surface::Replay, "Repeater"),
            (Surface::Fuzz, "Intruder"),
            (Surface::Macro, "Auth macros"),
            (Surface::Sequencer, "Sequencer"),
            (Surface::Chains, "Attack chains"),
            (Surface::Retest, "Retest"),
        ],
    ),
    (
        "Scanner",
        &[
            (Surface::Assessment, "Full assessment"),
            (Surface::Scan, "Passive scan"),
            (Surface::Recon, "Attack surface"),
            (Surface::ActiveScan, "Active scan"),
            (Surface::Autopilot, "Quick check"),
            (Surface::Dast, "CI scan"),
            (Surface::Findings, "Findings"),
            (Surface::Report, "Report"),
            (Surface::WorkflowBuilder, "Workflow builder"),
            // F12: the node canvas over the same typed document the builder
            // edits as text.
            (Surface::WorkflowCanvas, "Workflow canvas"),
            (Surface::Team, "Team sync (Pro)"),
            (Surface::Import, "Import"),
            (Surface::Integrations, "Integrations"),
        ],
    ),
    (
        "Tools",
        &[
            (Surface::Convert, "Decoder"),
            (Surface::Comparer, "Comparer"),
            (Surface::Jwt, "JWT"),
            (Surface::AnalyzeJs, "Analyze JS"),
            (Surface::Payloads, "Payloads"),
            (Surface::Combo, "Combo"),
            (Surface::Encode, "Encode"),
            (Surface::EncodeChain, "Encode chain"),
            (Surface::FaviconHash, "Favicon hash"),
            (Surface::UserAgent, "User-Agent"),
            (Surface::Captcha, "CAPTCHA"),
            (Surface::Pow, "PoW"),
            (Surface::Ai, "AI"),
            // F08: the in-place byte editor that closes the plan's F08 GUI gap.
            (Surface::HexEditor, "Byte editor"),
        ],
    ),
    (
        "Settings",
        &[
            (Surface::Fingerprint, "Transport"),
            (Surface::Plugins, "Extensions"),
            (Surface::Settings, "Settings"),
            (Surface::Backup, "Backup & verify"),
            (Surface::Sbom, "SBOM"),
        ],
    ),
];

pub(super) fn title(surface: Surface) -> &'static str {
    NAV.iter()
        .flat_map(|(_, items)| items.iter())
        .find(|(item, _)| *item == surface)
        .map(|(_, label)| *label)
        .unwrap_or("Overview")
}

pub(super) struct Workbench {
    summary: Option<WorkspaceSummary>,
    recent: Vec<camio_store::HistoryRow>,
    workspace_name: String,
    pub(super) command_open: bool,
    command_query: String,
    command_focus: bool,
    pub(super) history: HistoryView,
    inspector: Option<Inspector>,
    findings: Vec<FindingReview>,
    finding_offset: usize,
    review_filter: Option<ReviewState>,
    finding_draft: Option<(FindingId, ReviewState, String)>,
    /// F14: the finding retest the operator has asked for and confirmed, as
    /// `(id, mark, preview)` — the preview line is the CLI's `--confirm` gate
    /// made visible before anything is sent.
    retest_confirm: Option<(i64, bool, String)>,
    review_tasks: Vec<ReviewTask>,
    review_selection: Option<TaskId>,
    task_offset: usize,
    task_findings: Vec<Finding>,
    tasks_checked: Option<Instant>,
    /// Durable background-task records (plan §4.2), refreshed with the rest.
    task_rows: Vec<TaskRow>,
    artifact_format: ArtifactFormat,
    artifacts: Vec<ArtifactSummary>,
    /// Whether another page of artifacts exists. Derived from a
    /// `PAGE_SIZE + 1` lookahead, not from `artifacts.len() == 50`: a page that
    /// is exactly full with nothing after it used to show an "Older" button that
    /// re-fetched the same rows forever.
    artifact_has_next: bool,
    artifact_before: Option<i64>,
    artifact_selected: Option<i64>,
    artifact_cursor: Option<i64>,
    artifact_next: Option<i64>,
    artifact_rows: Vec<Observation>,
    artifact_version: String,
    artifact_path: String,
    artifact_text: String,
    saved_name: String,
    saved_queries: Vec<SavedQuery>,
    saved_exchanges: Vec<SavedExchange>,
    library_offset: usize,
    review_limit: usize,
    report_path: String,
    pdf_path: String,
    pdf_exec_note: String,
    pro_license: String,
    pro_status_cache: Option<camio_core::ProStatus>,
    team_peer_addr: String,
    team_secret: String,
    team_peers: Vec<camio_core::TeamPeer>,
}

impl Default for Workbench {
    fn default() -> Self {
        Self {
            summary: None,
            recent: Vec::new(),
            workspace_name: String::new(),
            command_open: false,
            command_query: String::new(),
            command_focus: false,
            history: HistoryView::default(),
            inspector: None,
            findings: Vec::new(),
            finding_offset: 0,
            review_filter: None,
            finding_draft: None,
            retest_confirm: None,
            review_tasks: Vec::new(),
            review_selection: None,
            task_offset: 0,
            task_findings: Vec::new(),
            tasks_checked: None,
            task_rows: Vec::new(),
            artifact_format: ArtifactFormat::Httpx,
            artifacts: Vec::new(),
            artifact_has_next: false,
            artifact_before: None,
            artifact_selected: None,
            artifact_cursor: None,
            artifact_next: None,
            artifact_rows: Vec::new(),
            artifact_version: String::new(),
            artifact_path: String::new(),
            artifact_text: String::new(),
            saved_name: String::new(),
            saved_queries: Vec::new(),
            saved_exchanges: Vec::new(),
            library_offset: 0,
            review_limit: 200,
            report_path: "camio-report.md".to_string(),
            pdf_path: "camio-management-report.pdf".to_string(),
            pdf_exec_note: String::new(),
            pro_license: String::new(),
            pro_status_cache: None,
            team_peer_addr: "127.0.0.1:47892".to_string(),
            team_secret: String::new(),
            team_peers: Vec::new(),
        }
    }
}

#[derive(Default)]
pub(super) struct HistoryView {
    page: Option<HistoryPage>,
    before: Vec<Option<ExchangeId>>,
    filter: String,
    limit: usize,
}

impl HistoryView {
    pub(super) fn invalidate(&mut self) {
        self.page = None;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MessageView {
    Structured,
    Raw,
    Hex,
}

struct Inspector {
    preview: ExchangePreview,
    response: bool,
    view: MessageView,
    label: String,
    note: String,
    saved: bool,
    notice: Option<Result<String, String>>,
    quick_dec_in: String,
    quick_dec_step_idx: usize,
    quick_dec_out: Option<String>,
}

impl CamioApp {
    pub(super) fn enter_workbench(&mut self, surface: Surface) {
        match surface {
            Surface::Status => self.refresh_overview(),
            Surface::Workflows => self.refresh_workflows(),
            Surface::Inventory => self.refresh_inventory(),
            Surface::History | Surface::Query => {
                if self.workbench.history.page.is_none() {
                    self.refresh_history(true);
                }
                self.reload_queries();
            }
            Surface::Tasks => self.refresh_tasks(),
            Surface::Findings => self.refresh_findings(),
            Surface::Integrations => {
                self.refresh_artifacts();
                if self.parity.int_tools.is_none() && self.parity.int_tools_rx.is_none() {
                    self.start_registry_probe();
                }
            }
            Surface::Projects => self.refresh_projects(),
            Surface::Library => {
                self.reload_queries();
                self.reload_saved_exchanges();
            }
            Surface::Report | Surface::Team => {
                if self.workbench.pro_status_cache.is_none() {
                    let key = self.pro_license_opt();
                    self.workbench.pro_status_cache = Some(camio_core::pro_status(key.as_deref()));
                }
            }
            Surface::Settings if self.workbench.summary.is_none() => self.refresh_overview(),
            _ => {}
        }
    }

    fn refresh_overview(&mut self) {
        match self.open().and_then(|store| {
            let all = Query::all();
            Ok((
                store.workspace().map_err(message)?,
                store
                    .history_page(&all, None, 5)
                    .map_err(message)?
                    .exchanges,
            ))
        }) {
            Ok((summary, recent)) => {
                self.workbench
                    .workspace_name
                    .clone_from(&summary.project.name);
                self.workbench.summary = Some(summary);
                self.workbench.recent = recent;
            }
            Err(error) => self.out = Output::Error(error),
        }
    }

    pub(super) fn overview_ui(&mut self, ui: &mut egui::Ui) {
        let accent = self.theme.accent_color();
        let rounds = egui::Rounding::same(self.theme.rounding);
        let panel = self.theme.panel_color();
        let heading = self
            .workbench
            .summary
            .as_ref()
            .map(|workspace| workspace.project.name.as_str())
            .unwrap_or("Local workspace")
            .to_string();
        let paint = ui.painter().add(egui::Shape::Noop);
        let grid = ui.painter().add(egui::Shape::Noop);
        let frame = egui::Frame::none()
            .inner_margin(egui::Margin::symmetric(18.0, 13.0))
            .show(ui, |ui| {
                ui.set_min_width((ui.available_width() - 2.0).max(100.0));
                ui.columns(2, |columns| {
                    // `columns` is a `ui.columns(2, …)` slice: exactly two
                    // entries, so indexing is the API's own contract.
                    // audit-allow: D1
                    columns[0].label(RichText::new("WORKSPACE OVERVIEW").size(10.0).monospace());
                    columns[0].label(RichText::new(&heading).size(35.0).strong());
                    columns[0].label("Review stored traffic and the findings it supports.");
                    columns[0].add_space(8.0);
                    columns[0].horizontal_wrapped(|ui| {
                        if ui.button("Proxy").clicked() {
                            self.navigate(Surface::Proxy);
                        }
                        if ui.button("Repeater").clicked() {
                            self.navigate(Surface::Replay);
                        }
                        if ui.button("Intruder").clicked() {
                            self.navigate(Surface::Fuzz);
                        }
                        if ui.button("Open browser").clicked() {
                            self.navigate(Surface::Browser);
                        }
                        if ui.button("Import traffic").clicked() {
                            self.navigate(Surface::Import);
                        }
                        if ui.button("Browse history").clicked() {
                            self.navigate(Surface::History);
                        }
                    });
                    columns[1].add_space(3.0);
                    egui::Frame::none()
                        .fill(panel)
                        .rounding(rounds)
                        .stroke(Stroke::new(1.0_f32, accent.gamma_multiply(0.55)))
                        .inner_margin(egui::Margin::same(11.0))
                        .show(&mut columns[1], |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.label(
                                RichText::new("REQUEST TRANSPORT")
                                    .monospace()
                                    .size(10.0)
                                    .strong(),
                            );
                            ui.separator();
                            ui.label(format!("Profile    {}", self.cfg.profile.name));
                            ui.label(format!("Engine     {}", self.engine.label()));
                            // The transport status is measured, not asserted: a
                            // dry-run engine says so, and an approximating
                            // preset is labelled "approximated", not "matched".
                            let parity = if self.engine.is_fingerprint_matched() {
                                RichText::new("Measured parity    matched to the pinned build")
                                    .color(self.theme.ok_color())
                            } else {
                                RichText::new("Measured parity    NOT matched — see the note below")
                                    .color(self.theme.warn_color())
                            };
                            ui.label(parity);
                            if let Some(note) = self.engine.parity_note() {
                                ui.label(RichText::new(note).small().weak());
                            }
                        });
                });
            });
        let rect = frame.response.rect;
        let tint = accent.gamma_multiply(if self.theme.dark { 0.17 } else { 0.06 });
        let fill = egui::lerp(
            egui::Rgba::from(panel)..=egui::Rgba::from(accent),
            if self.theme.dark { 0.045 } else { 0.05 },
        );
        let grid_rect = rect.shrink(3.0);

        // Keep the subtle grid on the right half so it never pokes behind left CTA buttons.
        let mut lines = Vec::new();
        let left = grid_rect.center().x + 4.0;
        let mut x = left;
        while x < grid_rect.right() {
            lines.push(egui::Shape::line_segment(
                [
                    egui::pos2(x, grid_rect.top()),
                    egui::pos2(x, grid_rect.bottom()),
                ],
                Stroke::new(1.0_f32, tint),
            ));
            x += 23.0;
        }
        let mut y = grid_rect.top() + 16.0;
        while y < grid_rect.bottom() {
            lines.push(egui::Shape::line_segment(
                [egui::pos2(left, y), egui::pos2(grid_rect.right(), y)],
                Stroke::new(1.0_f32, tint),
            ));
            y += 23.0;
        }
        if self.theme.motion && ui.ctx().input(|input| input.focused) {
            let phase = ui.input(|input| (input.time / 7.0).fract() as f32);
            let x = egui::lerp(left..=grid_rect.right(), phase);
            let glow = (std::f32::consts::PI * phase).sin() * 0.22;
            lines.push(egui::Shape::line_segment(
                [
                    egui::pos2(x, grid_rect.top()),
                    egui::pos2(x, grid_rect.bottom()),
                ],
                Stroke::new(2.0_f32, accent.gamma_multiply(glow)),
            ));
            ui.ctx().request_repaint_after(Duration::from_millis(45));
        }
        ui.painter().set(grid, egui::Shape::Vec(lines));
        // Place the grid below the foreground content.
        let background = egui::Shape::Vec(vec![
            egui::Shape::rect_filled(rect, rounds, Color32::from(fill)),
            egui::Shape::rect_stroke(
                rect,
                rounds,
                Stroke::new(1.0_f32, accent.gamma_multiply(0.55)),
            ),
        ]);
        ui.painter().set(paint, background);

        ui.add_space(7.0);
        if let Some(summary) = &self.workbench.summary {
            let cards = [
                ("Exchanges", summary.exchanges, Surface::History),
                ("Open findings", summary.open_findings, Surface::Findings),
                (
                    "Imported artifacts",
                    summary.artifacts,
                    Surface::Integrations,
                ),
                ("Saved exchanges", summary.saved_exchanges, Surface::Library),
            ];
            let narrow = ui.available_width() < 640.0;
            let cols = if narrow { 2 } else { 4 };
            let mut nav_to: Option<Surface> = None;
            for chunk in cards.chunks(cols) {
                ui.columns(chunk.len(), |columns| {
                    for (column, &(label, count, surface)) in columns.iter_mut().zip(chunk.iter()) {
                        let text = RichText::new(format!("{count}\n{label}"))
                            .size(14.0)
                            .strong();
                        if column
                            .add_sized(
                                [column.available_width(), 56.0],
                                egui::Button::new(text).fill(panel),
                            )
                            .clicked()
                        {
                            nav_to = Some(surface);
                        }
                    }
                });
                if narrow {
                    ui.add_space(4.0);
                }
            }
            if let Some(surface) = nav_to {
                self.navigate(surface);
            }
        }

        ui.add_space(12.0);
        egui::Frame::none()
            .fill(panel)
            .rounding(rounds)
            .stroke(ui.visuals().window_stroke)
            .inner_margin(egui::Margin::same(13.0))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.heading("Recent traffic");
                    if ui.button("Refresh").clicked() {
                        self.refresh_overview();
                    }
                    if ui.button("Review tasks").clicked() {
                        self.navigate(Surface::Tasks);
                    }
                });
                ui.separator();
                if self.workbench.recent.is_empty() {
                    ui.label("No traffic has been recorded here.");
                }
                if let Some(id) = history_rows(ui, &self.workbench.recent, 150.0, "recent") {
                    self.open_inspector(id);
                }
            });
    }

    pub(super) fn command_ui(&mut self, ctx: &egui::Context) {
        if ctx.input_mut(|input| input.consume_key(egui::Modifiers::COMMAND, egui::Key::K)) {
            self.workbench.command_open = !self.workbench.command_open;
            self.workbench.command_focus = self.workbench.command_open;
        }
        if !self.workbench.command_open {
            return;
        }
        if ctx.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Escape)) {
            self.workbench.command_open = false;
            return;
        }

        let mut open = self.workbench.command_open;
        let mut selected = None;
        egui::Window::new("Search tools")
            .id(egui::Id::new("commands"))
            .open(&mut open)
            .default_width(350.0)
            .anchor(egui::Align2::CENTER_TOP, [0.0, 86.0])
            .resizable(false)
            .show(ctx, |ui| {
                let input = ui.add(
                    egui::TextEdit::singleline(&mut self.workbench.command_query)
                        .hint_text("Find a tool or workspace view…")
                        .desired_width(f32::INFINITY),
                );
                if std::mem::take(&mut self.workbench.command_focus) {
                    input.request_focus();
                }
                let term = self.workbench.command_query.to_lowercase();
                let mut matches = NAV
                    .iter()
                    .flat_map(|(_, items)| items.iter())
                    .filter(|(_, label)| label.to_lowercase().contains(&term))
                    .peekable();
                let enter =
                    input.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
                if enter {
                    selected = matches.peek().map(|(surface, _)| *surface);
                }
                if matches.peek().is_none() {
                    ui.label("No tools match.");
                }
                egui::ScrollArea::vertical()
                    .max_height(320.0)
                    .show(ui, |ui| {
                        for (surface, label) in matches {
                            if ui
                                .selectable_label(self.surface == *surface, *label)
                                .clicked()
                            {
                                selected = Some(*surface);
                            }
                        }
                    });
            });
        self.workbench.command_open = open && selected.is_none();
        if let Some(surface) = selected {
            self.navigate(surface);
        }
    }

    pub(super) fn toggle_command(&mut self) {
        self.workbench.command_open = !self.workbench.command_open;
        self.workbench.command_focus = self.workbench.command_open;
    }

    fn reload_queries(&mut self) {
        match self
            .open()
            .and_then(|store| store.saved_queries().map_err(message))
        {
            Ok(queries) => self.workbench.saved_queries = queries,
            Err(error) => self.out = Output::Error(error),
        }
    }

    fn refresh_history(&mut self, reset: bool) {
        if reset {
            self.workbench.history.before = vec![None];
            self.workbench.history.filter = self.query.trim().to_owned();
            self.workbench.history.limit = self.limit_usize(50).clamp(1, 200);
        }
        let history = &self.workbench.history;
        let result = self.open().and_then(|store| {
            if history.filter.len() > 1024 {
                return Err("CamioQL filters support up to 1024 bytes.".into());
            }
            let query = Query::compile(&history.filter).map_err(message)?;
            store
                .history_page(
                    &query,
                    history.before.last().copied().flatten(),
                    history.limit,
                )
                .map_err(message)
        });
        match result {
            Ok(page) => {
                self.workbench.history.page = Some(page);
                self.out = Output::None;
            }
            Err(error) => {
                self.workbench.history.page = None;
                self.out = Output::Error(error);
            }
        }
    }

    pub(super) fn history_ui(&mut self, ui: &mut egui::Ui) {
        ui.heading(title(self.surface));
        ui.label("Review stored exchanges or filter by method, URL, headers, and body.");
        ui.horizontal(|ui| {
            ui.label("CamioQL");
            let input = ui.add(
                egui::TextEdit::singleline(&mut self.query)
                    .hint_text("resp.code.gte:400")
                    .desired_width((ui.available_width() - 145.0).max(70.0)),
            );
            if ui.button("Apply").clicked()
                || (input.lost_focus() && ui.input(|state| state.key_pressed(egui::Key::Enter)))
            {
                self.refresh_history(true);
            }
            if ui.button("Clear").clicked() {
                self.query.clear();
                self.refresh_history(true);
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.label("Page size");
            ui.add(egui::TextEdit::singleline(&mut self.limit).desired_width(42.0));
            let mut use_query = None;
            egui::ComboBox::from_id_salt("saved-filter")
                .selected_text("Saved queries")
                .show_ui(ui, |ui| {
                    if self.workbench.saved_queries.is_empty() {
                        ui.label("No saved queries");
                    }
                    for query in &self.workbench.saved_queries {
                        if ui.selectable_label(false, &query.name).clicked() {
                            use_query = Some(query.expression.clone());
                        }
                    }
                });
            if let Some(expression) = use_query {
                self.query = expression;
                self.refresh_history(true);
            }
        });
        ui.collapsing("Save filter to the library", |ui| {
            ui.horizontal(|ui| {
                ui.label("Query name");
                ui.add(
                    egui::TextEdit::singleline(&mut self.workbench.saved_name).desired_width(180.0),
                );
                if ui.button("Save query").clicked() {
                    let result = self.open().and_then(|store| {
                        store
                            .save_query(&self.workbench.saved_name, &self.query)
                            .map_err(message)
                    });
                    if result.is_ok() {
                        self.workbench.saved_name.clear();
                        self.reload_queries();
                    }
                    self.operation(result, "Query saved.");
                }
            });
        });

        if let Some(page) = &self.workbench.history.page {
            let next = page.next_before;
            let mut step = None;
            ui.horizontal_wrapped(|ui| {
                ui.label(format!(
                    "{} exchanges · Page {}",
                    page.exchanges.len(),
                    self.workbench.history.before.len()
                ));
                if page.skipped_large > 0 {
                    ui.label(format!(
                        "{} oversized exchanges skipped",
                        page.skipped_large
                    ));
                }
                if ui
                    .add_enabled(
                        self.workbench.history.before.len() > 1,
                        egui::Button::new("Previous"),
                    )
                    .clicked()
                {
                    step = Some(None);
                }
                if ui
                    .add_enabled(next.is_some(), egui::Button::new("Next"))
                    .clicked()
                {
                    step = Some(next);
                }
            });
            if let Some(cursor) = step {
                if let Some(cursor) = cursor {
                    self.workbench.history.before.push(Some(cursor));
                } else {
                    self.workbench.history.before.pop();
                }
                self.refresh_history(false);
            }
            if let Some(page) = &self.workbench.history.page {
                if page.exchanges.is_empty() {
                    ui.label("No exchanges on this page.");
                }
                if let Some(id) = history_rows(ui, &page.exchanges, 440.0, "history-page") {
                    self.open_inspector(id);
                }
            }
        }
    }

    pub(super) fn open_inspector(&mut self, id: ExchangeId) {
        match self.open().and_then(|store| {
            let preview = store
                .inspect_exchange(id)
                .map_err(message)?
                .ok_or("Exchange was not found.")?;
            let saved = store.saved_exchange(id).map_err(message)?;
            Ok((preview, saved))
        }) {
            Ok((preview, saved)) => {
                let is_saved = saved.is_some();
                let (label, note) = saved
                    .map(|entry| (entry.label, entry.note))
                    .unwrap_or_default();
                self.workbench.inspector = Some(Inspector {
                    preview,
                    response: false,
                    view: MessageView::Structured,
                    label,
                    note,
                    saved: is_saved,
                    notice: None,
                    quick_dec_in: String::new(),
                    quick_dec_step_idx: 0,
                    quick_dec_out: None,
                });
            }
            Err(error) => self.out = Output::Error(error),
        }
    }

    pub(super) fn inspector_ui(&mut self, ctx: &egui::Context) {
        let Some(inspector) = &mut self.workbench.inspector else {
            return;
        };
        let mut open = true;
        let mut bookmark = None;
        let mut handoff: Option<(Surface, &'static str)> = None;
        let id = inspector.preview.exchange.id;
        egui::Window::new(format!("Exchange #{id}"))
            .id(egui::Id::new("exchange-inspector"))
            .open(&mut open)
            .default_width(720.0)
            .default_height(480.0)
            .vscroll(true)
            .show(ctx, |ui| {
                ui.label(RichText::new(&inspector.preview.exchange.request.url).monospace());
                ui.horizontal_wrapped(|ui| {
                    if ui.button("→ Repeater").clicked() {
                        handoff = Some((Surface::Replay, "load"));
                    }
                    if ui.button("→ Intruder").clicked() {
                        handoff = Some((Surface::Fuzz, "load"));
                    }
                    if ui.button("→ Match & Replace").clicked() {
                        handoff = Some((Surface::MatchReplace, "load"));
                    }
                    if ui.button("→ Comparer A").clicked() {
                        handoff = Some((Surface::Comparer, "cmp_a"));
                    }
                    if ui.button("→ Comparer B").clicked() {
                        handoff = Some((Surface::Comparer, "cmp_b"));
                    }
                    if ui.button("→ Active scan").clicked() {
                        handoff = Some((Surface::ActiveScan, "load"));
                    }
                    if ui.button("→ Ask AI Copilot").clicked() {
                        handoff = Some((Surface::Ai, "load"));
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    if ui.small_button("Copy cURL").clicked() {
                        let s = camio_request::snippet::render_snippet(
                            &inspector.preview.exchange.request,
                            camio_request::snippet::SnippetFormat::Curl,
                        );
                        ui.ctx().copy_text(s);
                        inspector.notice = Some(Ok("Copied cURL snippet.".into()));
                    }
                    if ui.small_button("Copy Python").clicked() {
                        let s = camio_request::snippet::render_snippet(
                            &inspector.preview.exchange.request,
                            camio_request::snippet::SnippetFormat::PythonRequests,
                        );
                        ui.ctx().copy_text(s);
                        inspector.notice = Some(Ok("Copied Python requests snippet.".into()));
                    }
                    if ui.small_button("Copy URL").clicked() {
                        ui.ctx()
                            .copy_text(inspector.preview.exchange.request.url.clone());
                        inspector.notice = Some(Ok("Copied URL.".into()));
                    }
                    if ui.small_button("Copy raw").clicked() {
                        let raw = if inspector.response {
                            inspector
                                .preview
                                .exchange
                                .response
                                .as_ref()
                                .map(|r| {
                                    format!(
                                        "{} {} {}\r\n{}\r\n\r\n{}",
                                        r.version.wire_token(),
                                        r.status,
                                        r.reason.as_deref().unwrap_or_default(),
                                        r.headers
                                            .iter()
                                            .map(|h| format!("{}: {}", h.name, h.value))
                                            .collect::<Vec<_>>()
                                            .join("\r\n"),
                                        r.body.as_text()
                                    )
                                })
                                .unwrap_or_default()
                        } else {
                            inspector.preview.exchange.request.raw()
                        };
                        ui.ctx().copy_text(raw);
                        inspector.notice = Some(Ok("Copied raw message.".into()));
                    }
                });
                ui.collapsing("Quick decode (Base64 / URL / Hex / SHA-256)", |ui| {
                    const DEC_STEPS: [&str; 5] = [
                        "base64-decode",
                        "url-decode",
                        "hex-decode",
                        "base64url-decode",
                        "sha256",
                    ];
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut inspector.quick_dec_in)
                                .hint_text("Paste token, query parameter, or encoded value…")
                                .desired_width(320.0),
                        );
                        let sel = DEC_STEPS[inspector.quick_dec_step_idx.min(DEC_STEPS.len() - 1)];
                        egui::ComboBox::from_id_salt("insp-quick-dec")
                            .selected_text(sel)
                            .show_ui(ui, |ui| {
                                for (idx, name) in DEC_STEPS.iter().enumerate() {
                                    ui.selectable_value(
                                        &mut inspector.quick_dec_step_idx,
                                        idx,
                                        *name,
                                    );
                                }
                            });
                        if ui.button("Decode").clicked() {
                            let step_name =
                                DEC_STEPS[inspector.quick_dec_step_idx.min(DEC_STEPS.len() - 1)];
                            let out = camio_convert::Transform::from_name(step_name)
                                .ok_or_else(|| format!("unknown transform {step_name}"))
                                .and_then(|t| {
                                    t.apply(inspector.quick_dec_in.as_bytes())
                                        .map_err(|e| camio_core::error_text(&e))
                                })
                                .map(|b| String::from_utf8_lossy(&b).into_owned());
                            inspector.quick_dec_out = Some(match out {
                                Ok(s) => s,
                                Err(e) => format!("error: {e}"),
                            });
                        }
                    });
                    if let Some(dec) = &inspector.quick_dec_out {
                        ui.monospace(dec);
                    }
                });
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    ui.selectable_value(&mut inspector.response, false, "Request");
                    if inspector.preview.exchange.response.is_some() {
                        ui.selectable_value(&mut inspector.response, true, "Response");
                    }
                    ui.separator();
                    for (view, name) in [
                        (MessageView::Structured, "Structured"),
                        (MessageView::Raw, "Raw"),
                        (MessageView::Hex, "Body hex"),
                    ] {
                        ui.selectable_value(&mut inspector.view, view, name);
                    }
                });
                message_view(ui, inspector);
                ui.collapsing("Save to library", |ui| {
                    ui.label("Label");
                    ui.text_edit_singleline(&mut inspector.label);
                    ui.label("Notes");
                    ui.text_edit_multiline(&mut inspector.note);
                    ui.horizontal(|ui| {
                        if ui.button("Save exchange").clicked() {
                            bookmark = Some(true);
                        }
                        if inspector.saved && ui.button("Remove saved exchange").clicked() {
                            bookmark = Some(false);
                        }
                    });
                    if let Some(result) = &inspector.notice {
                        match result {
                            Ok(note) => {
                                ui.label(note);
                            }
                            Err(error) => {
                                ui.colored_label(ui.visuals().error_fg_color, error);
                            }
                        }
                    }
                });
            });
        if !open {
            self.workbench.inspector = None;
        } else if let Some(save) = bookmark {
            // Snapshot the two fields before `open()` runs. `open()` rebuilds
            // state, so re-reading the inspector afterwards was an `unwrap()`
            // waiting for the day `open()` clears it.
            let Some(inspector) = self.workbench.inspector.as_ref() else {
                return;
            };
            let label = inspector.label.clone();
            let note = inspector.note.clone();
            let result = self.open().and_then(|store| {
                if save {
                    store.save_exchange(id, &label, &note).map_err(message)
                } else {
                    store.delete_saved_exchange(id).map_err(message)
                }
            });
            if result.is_ok() && self.surface == Surface::Library {
                self.reload_saved_exchanges();
            }
            if let Some(inspector) = self.workbench.inspector.as_mut() {
                if result.is_ok() {
                    inspector.saved = save;
                }
                inspector.notice = Some(result.map(|_| {
                    if save {
                        "Saved to the library.".into()
                    } else {
                        "Removed from the library.".into()
                    }
                }));
            }
        }
        if let Some((target, mode)) = handoff {
            if let Some(insp) = &self.workbench.inspector {
                let ex = insp.preview.exchange.clone();
                match mode {
                    "cmp_a" => {
                        self.cmp_a = ex
                            .response
                            .as_ref()
                            .map(|r| r.body.as_text().into_owned())
                            .unwrap_or_else(|| ex.request.raw());
                    }
                    "cmp_b" => {
                        self.cmp_b = ex
                            .response
                            .as_ref()
                            .map(|r| r.body.as_text().into_owned())
                            .unwrap_or_else(|| ex.request.raw());
                    }
                    _ => {
                        self.load_exchange_into_workbench(&ex);
                    }
                }
                self.ai_exchange_id = Some(ex.id.0);
                self.navigate(target);
            }
        }
    }

    fn reload_saved_exchanges(&mut self) {
        match self.open().and_then(|store| {
            store
                .saved_exchanges(self.workbench.library_offset)
                .map_err(message)
        }) {
            Ok(exchanges) => self.workbench.saved_exchanges = exchanges,
            Err(error) => self.out = Output::Error(error),
        }
    }

    pub(super) fn scan_ui(&mut self, ui: &mut egui::Ui) {
        ui.heading("Passive review");
        ui.label("Run built-in checks on already stored traffic.");
        ui.label("CamioQL filter");
        ui.add(
            egui::TextEdit::singleline(&mut self.query)
                .hint_text("Every exchange in the review window")
                .desired_width(f32::INFINITY),
        );
        ui.horizontal_wrapped(|ui| {
            ui.label("Recent exchanges to examine");
            ui.add(
                egui::DragValue::new(&mut self.workbench.review_limit)
                    .range(1..=camio_scan::MAX_REVIEW_EXCHANGES),
            );
            ui.checkbox(&mut self.scan_save, "Add findings to triage");
        });
        if ui.button("Start review").clicked() {
            match camio_scan::start_passive_review(
                &self.cfg.db,
                &self.query,
                self.workbench.review_limit,
                self.scan_save,
            ) {
                Ok(id) => self.open_review(id),
                Err(error) => self.out = Output::Error(format!("{error:#}")),
            }
        }
    }

    pub(super) fn attack_surface_ui(&mut self, ui: &mut egui::Ui) {
        ui.heading("Attack surface");
        ui.label(
            "Fuse tech + WAF + takeover recon from a stored exchange into payload categories, \
             evasion encodings, and a scope rule. Read-only — nothing is sent.",
        );
        ui.label("CamioQL filter (newest matching exchange)");
        ui.add(
            egui::TextEdit::singleline(&mut self.query)
                .hint_text("req.host.cont:\"example.com\"")
                .desired_width(f32::INFINITY),
        );
        if ui.button("Analyze").clicked() {
            self.out = match self.analyze_surface() {
                Ok(text) => Output::Text(text),
                Err(error) => Output::Error(error),
            };
        }
        ui.separator();
        ui.heading("Clickjacking Framing & PoC (F23)");
        ui.horizontal_wrapped(|ui| {
            ui.label("Exchange ID or URL:");
            ui.add(
                egui::TextEdit::singleline(&mut self.parity.clickjack_target)
                    .hint_text("12 or https://target.example/account")
                    .desired_width(240.0),
            );
            ui.label("Decoy button:");
            ui.add(
                egui::TextEdit::singleline(&mut self.parity.clickjack_label).desired_width(140.0),
            );
            if ui.button("Generate Clickjacking PoC").clicked() {
                let raw = self.parity.clickjack_target.trim().to_string();
                let label = self.parity.clickjack_label.clone();
                self.out = if let Ok(id) = raw.parse::<i64>() {
                    match self
                        .open()
                        .and_then(|s| s.get(camio_core::ExchangeId(id)).map_err(message))
                    {
                        Ok(Some(ex)) => {
                            let posture = camio_scan::analyze_exchange_framing(&ex);
                            let poc = camio_scan::build_clickjacking_poc(&posture, &label);
                            Output::Text(format!(
                                "Verdict: {} ({})\n\n{poc}",
                                posture.verdict.as_str(),
                                posture.reason
                            ))
                        }
                        Ok(None) => Output::Error(format!("exchange #{id} not found")),
                        Err(e) => Output::Error(e),
                    }
                } else if raw.is_empty() {
                    Output::Error("enter a stored exchange ID or URL".into())
                } else {
                    let posture = camio_scan::analyze_framing(&raw, &camio_core::HeaderList::new());
                    let poc = camio_scan::build_clickjacking_poc(&posture, &label);
                    Output::Text(format!(
                        "Verdict: {} ({})\n\n{poc}",
                        posture.verdict.as_str(),
                        posture.reason
                    ))
                };
            }
        });
    }

    fn analyze_surface(&self) -> Result<String, String> {
        let store = self.open()?;
        let query =
            Query::compile(self.query.trim()).map_err(|e| format!("invalid CamioQL: {e}"))?;
        let exchanges = store.query_with_bodies(&query, 1).map_err(message)?;
        let ex = exchanges
            .into_iter()
            .next()
            .ok_or("no stored exchange matched — capture traffic first, or widen the query")?;
        let s = camio_scan::analyze_attack_surface(&ex);
        let mut out = format!("host: {}\n", s.host.as_deref().unwrap_or("-"));
        if s.technologies.is_empty() {
            out.push_str("technologies: (none detected)\n");
        } else {
            out.push_str("technologies:\n");
            for t in &s.technologies {
                let ver = t
                    .version
                    .as_deref()
                    .map(|v| format!(" {v}"))
                    .unwrap_or_default();
                let imp = if t.implied { " [implied]" } else { "" };
                out.push_str(&format!("  - {}{ver}{imp}\n", t.name));
            }
        }
        if !s.wafs.is_empty() {
            out.push_str(&format!("waf/cdn: {}\n", s.wafs.join(", ")));
        }
        if let Some(service) = &s.takeover {
            out.push_str(&format!("takeover candidate: {service}\n"));
        }
        out.push_str(&format!(
            "payload categories: {}\n",
            s.suggested_payload_categories.join(", ")
        ));
        if !s.suggested_encodings.is_empty() {
            let encs: Vec<String> = s
                .suggested_encodings
                .iter()
                .map(|e| format!("{e:?}"))
                .collect();
            out.push_str(&format!("evasion encodings: {}\n", encs.join(", ")));
        }
        if let Some(rule) = &s.suggested_scope_rule {
            out.push_str(&format!("scope rule: {rule}\n"));
        }
        Ok(out)
    }

    fn pro_license_opt(&self) -> Option<String> {
        let trimmed = self.workbench.pro_license.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    pub(super) fn report_ui(&mut self, ui: &mut egui::Ui) {
        ui.heading("Report export");
        ui.label(
            "Free local documentation & technical reports (Markdown, JSON, HTML, SARIF) — safe \
             for repositories, documentation, and CI.",
        );
        const FORMATS: [(&str, camio_store::ReportFormat, &str); 4] = [
            (
                "Markdown (.md)",
                camio_store::ReportFormat::Markdown,
                "camio-report.md",
            ),
            ("JSON", camio_store::ReportFormat::Json, "camio-report.json"),
            ("HTML", camio_store::ReportFormat::Html, "camio-report.html"),
            (
                "SARIF",
                camio_store::ReportFormat::Sarif,
                "camio-report.sarif.json",
            ),
        ];
        ui.horizontal_wrapped(|ui| {
            ui.label("Format");
            for (i, (label, _, default_name)) in FORMATS.iter().enumerate() {
                if ui
                    .selectable_value(&mut self.report_fmt, i, *label)
                    .clicked()
                {
                    self.workbench.report_path = (*default_name).to_string();
                }
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.label("Output file:");
            ui.add(
                egui::TextEdit::singleline(&mut self.workbench.report_path).desired_width(240.0),
            );
            if ui.button("Preview report").clicked() {
                let fmt = FORMATS
                    .get(self.report_fmt)
                    .map(|(_, f, _)| *f)
                    .unwrap_or(camio_store::ReportFormat::Markdown);
                self.out = match self.open().and_then(|store| {
                    store
                        .finding_report(None)
                        .and_then(|r| r.render(fmt))
                        .map_err(message)
                }) {
                    Ok(text) => Output::Text(text),
                    Err(error) => Output::Error(error),
                };
            }
            if ui.button("Save file").clicked() {
                let fmt = FORMATS
                    .get(self.report_fmt)
                    .map(|(_, f, _)| *f)
                    .unwrap_or(camio_store::ReportFormat::Markdown);
                let dest = self.workbench.report_path.trim().to_string();
                let res = self.open().and_then(|store| {
                    let rendered = store
                        .finding_report(None)
                        .and_then(|r| r.render(fmt))
                        .map_err(message)?;
                    std::fs::write(&dest, rendered.as_bytes()).map_err(message)?;
                    Ok(format!("Wrote {} bytes to {}", rendered.len(), dest))
                });
                self.out = match res {
                    Ok(msg) => Output::Text(msg),
                    Err(error) => Output::Error(error),
                };
            }
        });

        ui.add_space(10.0);
        ui.separator();
        ui.add_space(6.0);
        ui.heading("Management PDF Report (Camio Pro)");
        ui.label(
            "Executive risk posture, compound attack chains, and prioritized remediation register \
             rendered by the private hardened camio-pro extension.",
        );
        self.pro_license_bar(ui);
        ui.horizontal(|ui| {
            ui.label("PDF output path:");
            ui.add(egui::TextEdit::singleline(&mut self.workbench.pdf_path).desired_width(260.0));
        });
        ui.label("Executive note (optional)");
        ui.add(
            egui::TextEdit::multiline(&mut self.workbench.pdf_exec_note)
                .desired_width(f32::INFINITY)
                .desired_rows(2),
        );
        if ui.button("Generate Management PDF (Pro)").clicked() {
            self.run_management_pdf();
        }
    }

    fn pro_license_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.label("License key:");
            ui.add(
                egui::TextEdit::singleline(&mut self.workbench.pro_license)
                    .hint_text("CAMIO-PRO.<payload>.<sig> (or CAMIO_PRO_LICENSE)")
                    .desired_width(300.0),
            );
            if ui.button("Verify license").clicked() {
                let key = self.pro_license_opt();
                self.workbench.pro_status_cache = Some(camio_core::pro_status(key.as_deref()));
            }
        });
        if let Some(st) = &self.workbench.pro_status_cache {
            let color = if st.licensed {
                Color32::from_rgb(63, 185, 80)
            } else {
                Color32::from_rgb(210, 153, 34)
            };
            ui.colored_label(
                color,
                format!(
                    "camio-pro: {} · licensed: {} · {}",
                    if st.available { "detected" } else { "missing" },
                    st.licensed,
                    st.note
                ),
            );
        }
    }

    fn run_management_pdf(&mut self) {
        let key = self.pro_license_opt();
        let dest = self.workbench.pdf_path.trim().to_string();
        if dest.is_empty() {
            self.out = Output::Error("specify a PDF output path".into());
            return;
        }
        let res = self.open().and_then(|store| {
            let ws = store.workspace().map_err(message)?;
            let reviews = store.finding_reviews(None, 0, 500).map_err(message)?;
            let raw: Vec<Finding> = reviews.iter().map(|r| r.finding.clone()).collect();
            let chains = camio_automate::suggest_attack_chains(&raw);
            let scope_includes: Vec<String> = self.scope_live.with_scope(|scope| {
                scope
                    .rules
                    .iter()
                    .filter(|r| r.enabled && r.include)
                    .map(|r| r.query.source().to_string())
                    .collect()
            });
            let req = camio_core::ManagementPdfRequest {
                project_name: ws.project.name,
                generated_at_ms: camio_core::approval::now_ms(),
                scope_summary: if scope_includes.is_empty() {
                    "Default scope".to_string()
                } else {
                    scope_includes.join(", ")
                },
                executive_note: self.workbench.pdf_exec_note.clone(),
                findings: reviews
                    .iter()
                    .map(|r| camio_core::PdfFindingItem {
                        id: r.finding.id.0,
                        title: r.finding.title.clone(),
                        rule: r.finding.rule.clone(),
                        severity: r.finding.severity,
                        confidence: r.finding.confidence,
                        review_state: r.state.as_str().to_string(),
                        detail: r.finding.detail.clone(),
                        evidence_count: r.finding.evidence.len(),
                    })
                    .collect(),
                attack_chains: chains
                    .into_iter()
                    .map(|c| camio_core::PdfChainItem {
                        name: c.name,
                        severity: c.severity,
                        rationale: c.rationale,
                        steps: c.steps,
                    })
                    .collect(),
            };
            let bytes = camio_core::generate_management_pdf(key.as_deref(), &req)?;
            std::fs::write(&dest, &bytes).map_err(message)?;
            self.workbench.pro_status_cache = Some(camio_core::pro_status(key.as_deref()));
            Ok(format!(
                "Generated Management PDF ({} bytes, {} finding(s), {} attack chain(s)) -> {}",
                bytes.len(),
                req.findings.len(),
                req.attack_chains.len(),
                dest
            ))
        });
        self.out = match res {
            Ok(msg) => Output::Text(msg),
            Err(error) => Output::Error(error),
        };
    }

    pub(super) fn team_ui(&mut self, ui: &mut egui::Ui) {
        ui.heading("LAN P2P Team Sync (Camio Pro)");
        ui.label(
            "Share findings, triage notes, review states, and scope rules across teammates over \
             encrypted LAN TCP (X25519 + PSK + ChaCha20-Poly1305).",
        );
        self.pro_license_bar(ui);
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.label("Peer address:");
            ui.add(
                egui::TextEdit::singleline(&mut self.workbench.team_peer_addr).desired_width(200.0),
            );
            ui.label("Team secret:");
            ui.add(
                egui::TextEdit::singleline(&mut self.workbench.team_secret)
                    .password(true)
                    .hint_text("min 8 chars")
                    .desired_width(170.0),
            );
        });
        ui.horizontal(|ui| {
            if ui.button("Discover LAN peers").clicked() {
                let key = self.pro_license_opt();
                match camio_core::team_discover(key.as_deref(), 1500) {
                    Ok(peers) => {
                        let count = peers.len();
                        self.workbench.team_peers = peers;
                        self.out = Output::Text(format!("Discovered {count} LAN peer(s)."));
                    }
                    Err(e) => self.out = Output::Error(e),
                }
            }
            if ui.button("Sync findings & reviews").clicked() {
                self.run_team_sync();
            }
        });
        if !self.workbench.team_peers.is_empty() {
            ui.separator();
            ui.label("Discovered peers (click to select):");
            let mut chosen = None;
            for p in &self.workbench.team_peers {
                let label = format!("{} @ {} ({})", p.peer_id, p.addr, p.project_name);
                if ui.selectable_label(false, label).clicked() {
                    chosen = Some(p.addr.clone());
                }
            }
            if let Some(addr) = chosen {
                self.workbench.team_peer_addr = addr;
            }
        }
    }

    fn run_team_sync(&mut self) {
        let key = self.pro_license_opt();
        let peer_addr = self.workbench.team_peer_addr.trim().to_string();
        let secret = self.workbench.team_secret.trim().to_string();
        if peer_addr.is_empty() || secret.len() < 8 {
            self.out = Output::Error(
                "enter peer address (host:port) and team secret (min 8 chars)".into(),
            );
            return;
        }
        let res = self.open().and_then(|mut store| {
            let ws = store.workspace().map_err(message)?;
            let reviews = store.finding_reviews(None, 0, 500).map_err(message)?;
            let (scope_includes, scope_excludes): (Vec<String>, Vec<String>) =
                self.scope_live.with_scope(|scope| {
                    let inc = scope
                        .rules
                        .iter()
                        .filter(|r| r.enabled && r.include)
                        .map(|r| r.query.source().to_string())
                        .collect();
                    let exc = scope
                        .rules
                        .iter()
                        .filter(|r| r.enabled && !r.include)
                        .map(|r| r.query.source().to_string())
                        .collect();
                    (inc, exc)
                });
            let snap = camio_core::TeamSnapshot {
                project_name: ws.project.name.clone(),
                peer_id: format!("desktop-{}", std::process::id()),
                updated_at_ms: camio_core::approval::now_ms(),
                findings: reviews
                    .iter()
                    .map(|r| camio_core::SyncedFinding {
                        sync_key: format!(
                            "{}:{}",
                            r.finding.rule.as_deref().unwrap_or("finding"),
                            r.finding.title
                        ),
                        title: r.finding.title.clone(),
                        rule: r.finding.rule.clone(),
                        severity: r.finding.severity,
                        confidence: r.finding.confidence,
                        detail: r.finding.detail.clone(),
                        updated_at_ms: r.last_seen_at_ms,
                    })
                    .collect(),
                reviews: reviews
                    .iter()
                    .map(|r| camio_core::SyncedReview {
                        sync_key: format!(
                            "{}:{}",
                            r.finding.rule.as_deref().unwrap_or("finding"),
                            r.finding.title
                        ),
                        state: r.state.as_str().to_string(),
                        note: r.note.clone(),
                        updated_at_ms: r.last_seen_at_ms,
                    })
                    .collect(),
                scope_includes,
                scope_excludes,
                shared_exchanges: Vec::new(),
            };
            let outcome = camio_core::team_sync(key.as_deref(), &peer_addr, &secret, &snap)?;
            let existing: std::collections::HashSet<String> = reviews
                .iter()
                .map(|r| {
                    format!(
                        "{}:{}",
                        r.finding.rule.as_deref().unwrap_or("finding"),
                        r.finding.title
                    )
                })
                .collect();
            let now_ms = camio_core::approval::now_ms();
            let mut imported = 0usize;
            for sf in &outcome.merged.findings {
                if !existing.contains(&sf.sync_key) {
                    let f = Finding {
                        id: FindingId(0),
                        title: sf.title.clone(),
                        severity: sf.severity,
                        confidence: sf.confidence,
                        detail: sf.detail.clone(),
                        evidence: Vec::new(),
                        created_at_ms: now_ms,
                        rule: sf.rule.clone(),
                    };
                    if store.insert_finding(&f).is_ok() {
                        imported += 1;
                    }
                }
            }
            Ok(format!(
                "Synced with peer `{}`: sent {}, received {}, imported {} new finding(s), merged total {}.",
                outcome.peer_id,
                outcome.sent_items,
                outcome.received_items,
                imported,
                outcome.merged.findings.len()
            ))
        });
        self.out = match res {
            Ok(msg) => Output::Text(msg),
            Err(error) => Output::Error(error),
        };
    }

    pub(super) fn open_review(&mut self, id: TaskId) {
        self.workbench.review_selection = Some(id);
        self.workbench.task_offset = 0;
        self.navigate(Surface::Tasks);
    }

    fn refresh_tasks(&mut self) {
        self.workbench.tasks_checked = Some(Instant::now());
        match self.open().and_then(|store| {
            let tasks = store.review_tasks().map_err(message)?;
            let selection = self
                .workbench
                .review_selection
                .or_else(|| tasks.first().map(|task| task.task.id));
            let findings = match selection {
                Some(id) => store
                    .review_results(id, self.workbench.task_offset)
                    .map_err(message)?,
                None => Vec::new(),
            };
            // Durable background-task records (plan §4.2), which survive a
            // restart: interrupted runs stay visible instead of vanishing.
            let task_rows = store.tasks(50).map_err(message)?;
            Ok((tasks, selection, findings, task_rows))
        }) {
            Ok((tasks, selection, findings, task_rows)) => {
                let new_capture = selection
                    .and_then(|id| tasks.iter().find(|task| task.task.id == id))
                    .and_then(|task| task.archive.as_ref())
                    .is_some_and(|archive| archive.sha256.is_some() && !archive.reused);
                if new_capture
                    && !self.workbench.review_tasks.iter().any(|task| {
                        Some(task.task.id) == selection
                            && task
                                .archive
                                .as_ref()
                                .is_some_and(|archive| archive.sha256.is_some())
                    })
                {
                    self.workbench.history.invalidate();
                }
                self.workbench.review_tasks = tasks;
                self.workbench.review_selection = selection;
                self.workbench.task_findings = findings;
                self.workbench.task_rows = task_rows;
            }
            Err(error) => self.out = Output::Error(error),
        }
    }

    pub(super) fn tasks_ui(&mut self, ui: &mut egui::Ui) {
        // Live background tasks (F03): external tool runs, etc.
        let tasks = self.tasks.list();
        if !tasks.is_empty() {
            ui.heading("Background tasks");
            let mut cancel: Option<camio_core::TaskId> = None;
            let mut clear = false;
            egui::ScrollArea::vertical()
                .id_salt("bg-tasks")
                .max_height(180.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for t in &tasks {
                        ui.horizontal(|ui| {
                            ui.monospace(format!("#{}", t.id.0));
                            ui.label(&t.kind);
                            ui.label(
                                egui::RichText::new(t.state.as_str())
                                    .color(task_state_color(t.state)),
                            );
                            if let Some(f) = t.fraction() {
                                ui.add(egui::ProgressBar::new(f).desired_width(90.0));
                            }
                            let line = t
                                .result
                                .as_deref()
                                .or(t.error.as_deref())
                                .unwrap_or(&t.message);
                            if !line.is_empty() {
                                ui.label(egui::RichText::new(line).weak());
                            }
                            if !t.is_terminal() && ui.small_button("Cancel").clicked() {
                                cancel = Some(t.id);
                            }
                        });
                    }
                });
            if ui.small_button("Clear finished").clicked() {
                clear = true;
            }
            if let Some(id) = cancel {
                self.tasks.cancel(id);
            }
            if clear {
                self.tasks.clear_finished();
            }
            ui.separator();
        }

        // Durable records from earlier runs (plan §4.2): background tasks that
        // finished — or were interrupted by a restart — stay visible here.
        let live_ids: std::collections::HashSet<i64> =
            self.tasks.list().into_iter().map(|t| t.id.0).collect();
        let past: Vec<&TaskRow> = self
            .workbench
            .task_rows
            .iter()
            .filter(|row| !live_ids.contains(&row.id))
            .collect();
        if !past.is_empty() {
            ui.heading("Earlier background tasks");
            egui::ScrollArea::vertical()
                .id_salt("bg-tasks-past")
                .max_height(140.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for row in past {
                        ui.horizontal(|ui| {
                            ui.monospace(format!("#{}", row.id));
                            ui.label(&row.kind);
                            ui.label(
                                egui::RichText::new(row.state.as_str())
                                    .color(task_state_color(row.state)),
                            );
                            let line = row
                                .result
                                .as_deref()
                                .or(row.error.as_deref())
                                .unwrap_or(&row.message);
                            if !line.is_empty() {
                                ui.label(egui::RichText::new(line).weak());
                            }
                            if let Some(outcome) = row.outcome.as_deref() {
                                ui.label(egui::RichText::new(outcome).weak().small());
                            }
                        });
                    }
                });
            ui.separator();
        }

        ui.heading("Review tasks");
        ui.horizontal_wrapped(|ui| {
            if ui.button("New passive review").clicked() {
                self.navigate(Surface::Scan);
            }
            if ui.button("Refresh").clicked() {
                self.refresh_tasks();
            }
        });
        let any_live_task = self.tasks.list().iter().any(|t| !t.is_terminal());
        let any_active_review = self
            .workbench
            .review_tasks
            .iter()
            .any(|t| matches!(t.task.state, TaskState::Pending | TaskState::Running));
        let period = Duration::from_millis(900);
        if self.workbench.tasks_checked.is_none()
            || ((any_live_task || any_active_review)
                && self
                    .workbench
                    .tasks_checked
                    .is_some_and(|last| last.elapsed() >= period))
        {
            self.refresh_tasks();
        }
        if any_live_task || any_active_review {
            ui.ctx().request_repaint_after(period);
        }
        let mut selected = None;
        if self.workbench.review_tasks.is_empty() {
            ui.label("No review runs yet.");
        }
        egui::ScrollArea::vertical()
            .id_salt("jobs")
            .max_height(135.0)
            .show(ui, |ui| {
                for task in &self.workbench.review_tasks {
                    let label = format!(
                        "#{}   {:?}   ·   {} scanned   ·   {} findings",
                        task.task.id, task.task.state, task.counts.scanned, task.counts.findings
                    );
                    if ui
                        .selectable_label(
                            self.workbench.review_selection == Some(task.task.id),
                            label,
                        )
                        .clicked()
                    {
                        selected = Some(task.task.id);
                    }
                }
            });
        if let Some(selected) = selected {
            self.workbench.review_selection = Some(selected);
            self.workbench.task_offset = 0;
            self.refresh_tasks();
        }
        let task = self
            .workbench
            .review_tasks
            .iter()
            .find(|task| Some(task.task.id) == self.workbench.review_selection)
            .cloned();
        if let Some(task) = task {
            ui.separator();
            let active = matches!(task.task.state, TaskState::Pending | TaskState::Running);
            ui.label(
                RichText::new(format!("Review #{} · {:?}", task.task.id, task.task.state)).strong(),
            );
            let denom = task.limit.max(1) as f32;
            ui.add(
                egui::ProgressBar::new((task.counts.examined as f32 / denom).clamp(0.0, 1.0)).text(
                    format!(
                        "{} examined · {} matched · {} findings",
                        task.counts.examined, task.counts.scanned, task.counts.findings
                    ),
                ),
            );
            if let Some(workflow) = task.workflow {
                ui.label(format!("{} · Version {}", workflow.name, workflow.version));
            }
            if let Some(archive) = task.archive {
                let status = match archive.imported {
                    Some(imported) => {
                        let exchanges = if imported == 1 {
                            "exchange"
                        } else {
                            "exchanges"
                        };
                        let warnings = if archive.warning_count == 1 {
                            "warning"
                        } else {
                            "warnings"
                        };
                        let action = if archive.reused { "reused" } else { "imported" };
                        format!(
                            "{imported} {exchanges} {action} · {} {warnings}",
                            archive.warning_count
                        )
                    }
                    None if active => "Importing archive".into(),
                    None => "Import incomplete".into(),
                };
                ui.label(format!("{} · {status}", archive.name));
                if let Some(hash) = archive.sha256 {
                    ui.monospace(format!("SHA-256 {hash}"));
                }
                if !archive.warnings.is_empty() {
                    ui.collapsing("Import warnings", |ui| {
                        for warning in &archive.warnings {
                            ui.label(warning);
                        }
                    });
                }
            }
            if !task.query.is_empty() {
                ui.monospace(task.query);
            }
            if task.counts.skipped_large > 0 || task.counts.omitted > 0 {
                ui.label(format!(
                    "{} oversized exchanges skipped · {} candidates omitted",
                    task.counts.skipped_large, task.counts.omitted
                ));
            }
            if let Some(error) = task.error {
                ui.colored_label(ui.visuals().error_fg_color, error);
            }
            if active && ui.button("Cancel review").clicked() {
                let result = self
                    .open()
                    .and_then(|s| s.cancel_review(task.task.id).map_err(message));
                if let Err(error) = result {
                    self.out = Output::Error(error);
                }
                self.refresh_tasks();
            }
            if !active {
                ui.horizontal_wrapped(|ui| {
                    self.report_menu(ui, Some(task.task.id));
                    if ui.button("Copy evidence bundle").clicked() {
                        let result = self.open().and_then(|store| {
                            let bundle = store
                                .review_evidence_bundle(task.task.id)
                                .map_err(message)?;
                            serde_json::to_string_pretty(&bundle).map_err(message)
                        });
                        match result {
                            Ok(bundle) => {
                                ui.ctx().copy_text(bundle);
                                self.out = Output::Text("Evidence bundle copied.".into());
                            }
                            Err(error) => self.out = Output::Error(error),
                        }
                    }
                });
            }
            let mut offset = self.workbench.task_offset;
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(offset > 0, egui::Button::new("Previous results"))
                    .clicked()
                {
                    offset = offset.saturating_sub(50);
                }
                if ui
                    .add_enabled(
                        offset + 50 < task.counts.findings,
                        egui::Button::new("Next results"),
                    )
                    .clicked()
                {
                    offset += 50;
                }
            });
            if offset != self.workbench.task_offset {
                self.workbench.task_offset = offset;
                self.refresh_tasks();
            }
            if let Some(id) = task_result_ui(ui, &self.workbench.task_findings) {
                self.open_inspector(id);
            }
        }
    }

    fn refresh_findings(&mut self) {
        match self.open().and_then(|store| {
            store
                .finding_reviews(
                    self.workbench.review_filter,
                    self.workbench.finding_offset,
                    50,
                )
                .map_err(message)
        }) {
            Ok(findings) => self.workbench.findings = findings,
            Err(error) => self.out = Output::Error(error),
        }
    }

    pub(super) fn findings_ui(&mut self, ui: &mut egui::Ui) {
        ui.heading("Findings");
        let previous = self.workbench.review_filter;
        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::from_id_salt("finding-status")
                .selected_text(previous.map_or("All statuses", ReviewState::as_str))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.workbench.review_filter, None, "All statuses");
                    for state in ReviewState::ALL {
                        ui.selectable_value(
                            &mut self.workbench.review_filter,
                            Some(state),
                            state.as_str(),
                        );
                    }
                });
            if ui.button("Refresh").clicked() {
                self.refresh_findings();
            }
            self.report_menu(ui, None);
        });
        if previous != self.workbench.review_filter {
            self.workbench.finding_offset = 0;
            self.refresh_findings();
        }
        let mut update = None;
        if let Some((id, state, note)) = self.workbench.finding_draft.as_mut() {
            ui.separator();
            ui.label(RichText::new(format!("Triage finding #{id}")).strong());
            egui::ComboBox::from_id_salt("draft-state")
                .selected_text(state.as_str())
                .show_ui(ui, |ui| {
                    for option in ReviewState::ALL {
                        ui.selectable_value(state, option, option.as_str());
                    }
                });
            ui.add(
                egui::TextEdit::multiline(note)
                    .hint_text("Review notes")
                    .desired_width(f32::INFINITY),
            );
            ui.horizontal(|ui| {
                if ui.button("Save triage").clicked() {
                    update = Some(Some((*id, *state, note.clone())));
                }
                if ui.button("Close").clicked() {
                    update = Some(None);
                }
            });
        }
        match update {
            Some(Some((id, state, note))) => {
                let result = self.open().and_then(|store| {
                    store
                        .update_finding_review(id, state, &note)
                        .map_err(message)
                });
                if result.is_ok() {
                    self.refresh_findings();
                }
                self.operation(result, "Triage saved.");
            }
            Some(None) => self.workbench.finding_draft = None,
            None => {}
        }
        let mut draft = None;
        let mut inspect = None;
        // F14: the retest action, collected during rendering and applied after,
        // because a run needs `&mut self` while the row is still borrowed.
        let mut retest: Option<(i64, bool)> = None;
        if self.workbench.findings.is_empty() {
            ui.label("No findings on this page.");
        }
        for review in &self.workbench.findings {
            ui.push_id(review.finding.id.0, |ui| {
                ui.collapsing(
                    format!(
                        "{:?} · {} · {}",
                        review.finding.severity,
                        review.state.as_str(),
                        review.finding.title
                    ),
                    |ui| {
                        ui.label(&review.finding.detail);
                        if !review.note.is_empty() {
                            ui.label(&review.note);
                        }
                        if let Some(id) = evidence_buttons(ui, &review.finding) {
                            inspect = Some(id);
                        }
                        if ui.button("Triage finding").clicked() {
                            draft = Some((review.finding.id, review.state, review.note.clone()));
                        }
                        // The retest drives the app's one retest flow
                        // (`run_retest`): it replays this finding's evidence
                        // request, re-runs the active and passive checks, and
                        // reports STILL PRESENT versus not-reproduced — gated,
                        // audited, and identical to `camio retest`. "& mark"
                        // additionally writes the finding's status from the
                        // result, the GUI equivalent of `--mark`.
                        let can_retest = retest_action::retestable(&review.finding);
                        if ui
                            .add_enabled(can_retest, egui::Button::new("Retest finding"))
                            .clicked()
                        {
                            retest = Some((
                                retest_action::review_id(review),
                                self.offensive.retest_mark,
                            ));
                        }
                        if ui
                            .add_enabled(can_retest, egui::Button::new("Retest & mark"))
                            .clicked()
                        {
                            retest = Some((retest_action::review_id(review), true));
                        }
                        if ui
                            .checkbox(&mut self.offensive.retest_mark, "mark from result")
                            .changed()
                        {
                            // Persisted in the pane's own state, so it survives
                            // a re-render and is shared with the Retest surface.
                        }
                        if !can_retest {
                            ui.label(
                                RichText::new("no evidence exchange to replay")
                                    .small()
                                    .weak(),
                            );
                        }
                    },
                );
            });
        }
        if let Some(draft) = draft {
            self.workbench.finding_draft = Some(draft);
        }
        if let Some(id) = inspect {
            self.open_inspector(id);
        }
        if let Some((id, mark)) = retest {
            // The replay is spelled out before anything is sent, then the run
            // needs one explicit confirmation — the GUI shape of the CLI's
            // preview/`--confirm` gate.
            match self.prepare_retest(id) {
                Ok(preview) => self.workbench.retest_confirm = Some((id, mark, preview)),
                Err(error) => self.out = Output::Error(error),
            }
        }
        if let Some((id, mark, preview)) = self.workbench.retest_confirm.clone() {
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(preview).color(egui::Color32::from_rgb(210, 153, 34)));
                if ui.button("Send retest").clicked() {
                    self.workbench.retest_confirm = None;
                    self.retest_finding(id, mark);
                    // A marked retest changes the finding's review row, so the
                    // list re-reads rather than showing the status it had before.
                    if mark {
                        self.refresh_findings();
                    }
                }
                if ui.button("Cancel").clicked() {
                    self.workbench.retest_confirm = None;
                }
            });
        }
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    self.workbench.finding_offset > 0,
                    egui::Button::new("Previous"),
                )
                .clicked()
            {
                self.workbench.finding_offset = self.workbench.finding_offset.saturating_sub(50);
                self.refresh_findings();
            }
            if ui
                .add_enabled(
                    self.workbench.findings.len() == 50,
                    egui::Button::new("Next"),
                )
                .clicked()
            {
                self.workbench.finding_offset += 50;
                self.refresh_findings();
            }
        });
    }

    fn report_menu(&mut self, ui: &mut egui::Ui, task: Option<TaskId>) {
        ui.menu_button(
            if task.is_some() {
                "Copy run report"
            } else {
                "Copy redacted report"
            },
            |ui| {
                for format in ReportFormat::ALL {
                    if ui.button(format.label()).clicked() {
                        let result = self.open().and_then(|store| {
                            let report = match task {
                                Some(id) => store.review_report(id),
                                None => store.finding_report(self.workbench.review_filter),
                            };
                            report
                                .and_then(|report| report.render(format))
                                .map_err(message)
                        });
                        match result {
                            Ok(text) => {
                                ui.ctx().copy_text(text);
                                self.out =
                                    Output::Text(format!("{} report copied.", format.label()));
                            }
                            Err(error) => self.out = Output::Error(error),
                        }
                        ui.close_menu();
                    }
                }
            },
        );
    }

    fn refresh_artifacts(&mut self) {
        match self.open().and_then(|store| {
            store
                .artifacts_page(self.workbench.artifact_before)
                .map_err(message)
        }) {
            Ok((artifacts, next)) => {
                // Cursor for the *next* page, not "the last row I happen to have".
                self.workbench.artifact_has_next = next.is_some();
                self.workbench.artifacts = artifacts;
            }
            Err(error) => self.out = Output::Error(error),
        }
    }

    fn start_registry_probe(&mut self) {
        let (tx, rx) = std::sync::mpsc::channel();
        self.parity.int_tools_rx = Some(rx);
        let _ = std::thread::Builder::new()
            .name("camio-registry-probe".into())
            .spawn(move || {
                let _ = tx.send(camio_integrations::registry());
            });
    }

    pub(super) fn integrations_ui(&mut self, ui: &mut egui::Ui) {
        if let Some(rx) = self.parity.int_tools_rx.as_ref() {
            match rx.try_recv() {
                Ok(tools) => {
                    self.parity.int_tools = Some(tools);
                    self.parity.int_tools_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    ui.ctx().request_repaint_after(Duration::from_millis(120));
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.parity.int_tools_rx = None;
                }
            }
        }
        ui.heading("Integration registry & runner");
        ui.horizontal_wrapped(|ui| {
            ui.label("External security tools managed by Camio with scope + confirmation gates.");
            if ui
                .add_enabled(
                    self.parity.int_tools_rx.is_none(),
                    egui::Button::new("Refresh status").small(),
                )
                .clicked()
            {
                self.start_registry_probe();
            }
            if self.parity.int_tools_rx.is_some() {
                ui.spinner();
                ui.label(RichText::new("probing installed binaries…").small().weak());
            }
        });
        if self.parity.int_tools.is_none() && self.parity.int_tools_rx.is_none() {
            self.start_registry_probe();
        }
        let ok_col = self.theme.ok_color();
        let warn_col = self.theme.warn_color();
        if let Some(tools) = &self.parity.int_tools {
            egui::Grid::new("integrations-registry-grid")
                .striped(true)
                .num_columns(4)
                .spacing([12.0, 4.0])
                .show(ui, |ui| {
                    ui.strong("Tool");
                    ui.strong("Status");
                    ui.strong("Version");
                    ui.strong("Purpose");
                    ui.end_row();
                    for t in tools {
                        ui.strong(t.name);
                        ui.colored_label(
                            if t.installed { ok_col } else { warn_col },
                            if t.installed { "installed" } else { "missing" },
                        );
                        ui.monospace(t.version.as_deref().unwrap_or("-"));
                        ui.label(t.purpose);
                        ui.end_row();
                    }
                });
        }
        ui.separator();

        let tools = ["nuclei", "httpx", "subfinder", "rustsploit"];
        let selected_tool = tools[self.parity.int_tool_idx.min(tools.len() - 1)];
        ui.heading("Run external integration");
        ui.horizontal_wrapped(|ui| {
            ui.label("Tool:");
            egui::ComboBox::from_id_salt("int-tool-select")
                .selected_text(selected_tool)
                .show_ui(ui, |ui| {
                    for (idx, name) in tools.iter().enumerate() {
                        ui.selectable_value(&mut self.parity.int_tool_idx, idx, *name);
                    }
                });
            ui.label("Target URL / Host:");
            ui.add(
                egui::TextEdit::singleline(&mut self.nuclei_url)
                    .hint_text("https://authorized-target")
                    .desired_width(240.0),
            );
            if selected_tool == "rustsploit" {
                ui.label("Module:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.parity.int_module)
                        .hint_text("port_scanner")
                        .desired_width(140.0),
                );
            }
            ui.label("Timeout (s):");
            ui.add(
                egui::TextEdit::singleline(&mut self.parity.int_timeout_secs).desired_width(50.0),
            );
        });
        ui.horizontal(|ui| {
            ui.checkbox(
                &mut self.confirm,
                "confirm (execute external tool against in-scope target)",
            );
            if ui
                .add_enabled(
                    !self.nuclei_url.trim().is_empty(),
                    egui::Button::new(format!("▶ Run {selected_tool}")),
                )
                .clicked()
            {
                let target = self.nuclei_url.clone();
                let module = self.parity.int_module.clone();
                let timeout = self
                    .parity
                    .int_timeout_secs
                    .trim()
                    .parse::<u64>()
                    .unwrap_or(120);
                self.start_integration(selected_tool, &target, &module, timeout);
            }
        });
        ui.label(
            egui::RichText::new(
                "Runs as a tracked background task (see Tasks) with Cancel, scope gate, and workspace audit logging.",
            )
            .weak()
            .size(11.0),
        );
        ui.separator();

        ui.heading("Integration evidence");
        ui.label("Import existing httpx or Nuclei JSONL. Other reports can be stored as raw text.");
        egui::ComboBox::from_id_salt("artifact-format")
            .selected_text(self.workbench.artifact_format.label())
            .show_ui(ui, |ui| {
                for format in ArtifactFormat::ALL {
                    ui.selectable_value(
                        &mut self.workbench.artifact_format,
                        format,
                        format.label(),
                    );
                }
            });
        ui.horizontal_wrapped(|ui| {
            ui.label("File path");
            ui.add(
                egui::TextEdit::singleline(&mut self.workbench.artifact_path).desired_width(230.0),
            );
            ui.label("Tool version (optional)");
            ui.add(
                egui::TextEdit::singleline(&mut self.workbench.artifact_version)
                    .desired_width(100.0),
            );
        });
        ui.add(
            egui::TextEdit::multiline(&mut self.workbench.artifact_text)
                .hint_text("Or paste evidence")
                .desired_width(f32::INFINITY)
                .desired_rows(4),
        );
        ui.horizontal_wrapped(|ui| {
            for (label, save) in [("Preview evidence", false), ("Store evidence", true)] {
                if ui.button(label).clicked() {
                    self.import_evidence(save);
                }
            }
            if ui.button("Refresh").clicked() {
                self.refresh_artifacts();
            }
        });
        ui.separator();
        ui.heading("Stored artifacts");
        if self.workbench.artifacts.is_empty() {
            ui.label("No artifacts on this page.");
        }
        let mut selected = None;
        egui::ScrollArea::vertical()
            .id_salt("artifact-list")
            .max_height(150.0)
            .show(ui, |ui| {
                for item in &self.workbench.artifacts {
                    let label = format!(
                        "#{}   {}   ·   {} records   ·   {} skipped",
                        item.id, item.format, item.records, item.skipped
                    );
                    if ui
                        .selectable_label(Some(item.id) == self.workbench.artifact_selected, label)
                        .clicked()
                    {
                        selected = Some(item.id);
                    }
                }
            });
        ui.horizontal_wrapped(|ui| {
            if self.workbench.artifact_before.is_some() && ui.button("Newest artifacts").clicked() {
                self.workbench.artifact_before = None;
                self.refresh_artifacts();
            }
            if self.workbench.artifact_has_next && ui.button("Older artifacts").clicked() {
                self.workbench.artifact_before =
                    self.workbench.artifacts.last().map(|artifact| artifact.id);
                self.refresh_artifacts();
            }
        });
        if let Some(id) = selected {
            self.workbench.artifact_selected = Some(id);
            self.workbench.artifact_cursor = None;
            self.read_observations(id);
        }
        if let Some(id) = self.workbench.artifact_selected {
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(format!("Artifact #{id}")).strong());
                if ui.button("Copy original text").clicked() {
                    let result = self
                        .open()
                        .and_then(|store| store.artifact_text(id).map_err(message))
                        .and_then(|raw| raw.ok_or_else(|| "Artifact was not found.".into()));
                    match result {
                        Ok(raw) => {
                            ui.ctx().copy_text(raw);
                            self.out = Output::Text("Original evidence copied.".into());
                        }
                        Err(error) => self.out = Output::Error(error),
                    }
                }
                if self.workbench.artifact_cursor.is_some()
                    && ui.button("Newest observations").clicked()
                {
                    self.workbench.artifact_cursor = None;
                    self.read_observations(id);
                }
                if self.workbench.artifact_next.is_some()
                    && ui.button("Older observations").clicked()
                {
                    self.workbench.artifact_cursor = self.workbench.artifact_next;
                    self.read_observations(id);
                }
            });
            for observation in &self.workbench.artifact_rows {
                ui.push_id(observation.line, |ui| {
                    ui.collapsing(
                        format!(
                            "Line {} · {} · {}",
                            observation.line, observation.outcome, observation.location
                        ),
                        |ui| {
                            if let Some(title) = &observation.title {
                                ui.label(title);
                            }
                            for (label, value) in [
                                ("Template", observation.template.as_deref()),
                                ("Matcher", observation.matcher.as_deref()),
                                ("Severity", observation.severity.as_deref()),
                                ("Server", observation.server.as_deref()),
                                ("Content type", observation.content_type.as_deref()),
                                ("Timestamp", observation.timestamp.as_deref()),
                            ] {
                                if let Some(value) = value {
                                    ui.label(format!("{label}  {value}"));
                                }
                            }
                            if let Some(status) = observation.status {
                                ui.label(format!("HTTP {status}"));
                            }
                            if !observation.technologies.is_empty() {
                                ui.label(observation.technologies.join(", "));
                            }
                        },
                    );
                });
            }
        }
    }

    pub(super) fn open_inventory_artifact(&mut self, id: i64) {
        self.navigate(Surface::Integrations);
        self.workbench.artifact_selected = Some(id);
        self.workbench.artifact_cursor = None;
        self.read_observations(id);
    }

    fn read_observations(&mut self, id: i64) {
        match self.open().and_then(|store| {
            store
                .observations(id, self.workbench.artifact_cursor)
                .map_err(message)
        }) {
            Ok(page) => {
                self.workbench.artifact_next = page.next_before;
                self.workbench.artifact_rows = page.observations;
            }
            Err(error) => self.out = Output::Error(error),
        }
    }

    fn import_evidence(&mut self, save: bool) {
        let result = (|| {
            let data = local_input(&self.workbench.artifact_path, &self.workbench.artifact_text)?;
            let content = std::str::from_utf8(&data).map_err(message)?;
            self.open()?
                .import_artifact(
                    self.workbench.artifact_format,
                    content,
                    Some(&self.workbench.artifact_version),
                    save,
                )
                .map_err(message)
        })();
        match result {
            Ok(result) => {
                self.out = Output::Text(format!(
                    "{} records · {} skipped{}\nSHA-256 {}\n{}",
                    result.records,
                    result.skipped,
                    result
                        .artifact_id
                        .map(|id| format!(" · Artifact #{id}"))
                        .unwrap_or_default(),
                    result.sha256,
                    result.warnings.join("\n")
                ));
                if let Some(id) = result.artifact_id {
                    self.workbench.artifact_before = None;
                    self.refresh_artifacts();
                    self.workbench.artifact_selected = Some(id);
                    self.workbench.artifact_cursor = None;
                    self.read_observations(id);
                } else {
                    let preview = result
                        .sample
                        .iter()
                        .map(|row| {
                            format!("Line {} • {} • {}", row.line, row.outcome, row.location)
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    if let Output::Text(text) = &mut self.out {
                        text.push('\n');
                        text.push_str(&preview);
                    }
                }
            }
            Err(error) => self.out = Output::Error(error),
        }
    }

    pub(super) fn library_ui(&mut self, ui: &mut egui::Ui) {
        ui.heading("Library");
        ui.label("Return to saved exchanges and CamioQL searches.");
        ui.separator();
        ui.heading("Saved exchanges");
        let entries = &self.workbench.saved_exchanges;
        let has_next = entries.len() == 100;
        if entries.is_empty() {
            ui.label("Save an exchange from its inspector to see it here.");
        }
        let mut selected_exchange = None;
        for entry in entries {
            ui.horizontal_wrapped(|ui| {
                if ui.link(format!("#{}", entry.id)).clicked() {
                    selected_exchange = Some(entry.id);
                }
                ui.label(&entry.label);
                ui.monospace(&entry.url);
                if !entry.note.is_empty() {
                    ui.label(&entry.note);
                }
            });
        }
        if let Some(id) = selected_exchange {
            self.open_inspector(id);
        }
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    self.workbench.library_offset > 0,
                    egui::Button::new("Previous"),
                )
                .clicked()
            {
                self.workbench.library_offset = self.workbench.library_offset.saturating_sub(100);
                self.reload_saved_exchanges();
            }
            if ui
                .add_enabled(has_next, egui::Button::new("Next"))
                .clicked()
            {
                self.workbench.library_offset += 100;
                self.reload_saved_exchanges();
            }
            if ui.button("Refresh library").clicked() {
                self.reload_saved_exchanges();
                self.reload_queries();
            }
        });

        ui.separator();
        ui.heading("Saved queries");
        let mut remove = None;
        let mut selected = None;
        for query in &self.workbench.saved_queries {
            ui.horizontal_wrapped(|ui| {
                ui.label(&query.name);
                ui.monospace(&query.expression);
                if ui.button("Run").clicked() {
                    selected = Some(query.expression.clone());
                }
                if ui.button("Remove").clicked() {
                    remove = Some(query.name.clone());
                }
            });
        }
        if self.workbench.saved_queries.is_empty() {
            ui.label("Save a filter in History or CamioQL to reuse it here.");
        }
        if let Some(name) = remove {
            let result = self
                .open()
                .and_then(|store| store.delete_query(&name).map_err(message));
            if result.is_ok() {
                self.reload_queries();
            }
            self.operation(result, "Saved query removed.");
        }
        if let Some(query) = selected {
            self.query = query;
            self.navigate(Surface::Query);
            self.refresh_history(true);
        }
    }

    pub(super) fn workspace_settings(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.label("Workspace name");
            ui.add(
                egui::TextEdit::singleline(&mut self.workbench.workspace_name).desired_width(215.0),
            );
            if ui.button("Save name").clicked() {
                let result = self.open().and_then(|store| {
                    store
                        .rename_workspace(&self.workbench.workspace_name)
                        .map_err(message)
                });
                if result.is_ok() {
                    self.refresh_overview();
                }
                self.operation(result, "Workspace name saved.");
            }
        });
    }

    fn operation(&mut self, result: Result<(), String>, notice: &str) {
        self.out = match result {
            Ok(()) => Output::Text(notice.into()),
            Err(error) => Output::Error(error),
        }
    }

    pub(super) fn workbench_notice(&self, ui: &mut egui::Ui) {
        if !matches!(self.out, Output::None) {
            ui.separator();
            self.output_ui(ui);
        }
    }
}

fn history_rows(
    ui: &mut egui::Ui,
    rows: &[camio_store::HistoryRow],
    height: f32,
    salt: &str,
) -> Option<ExchangeId> {
    if rows.is_empty() {
        return None;
    }
    let mut clicked = None;
    egui::ScrollArea::vertical()
        .id_salt(salt)
        .max_height(height)
        .auto_shrink([false, true])
        .show_rows(ui, 24.0, rows.len(), |ui, range| {
            for index in range {
                let row = &rows[index];
                ui.push_id(row.id.0, |ui| {
                    ui.horizontal(|ui| {
                        if ui.link(format!("#{}", row.id)).clicked() {
                            clicked = Some(row.id);
                        }
                        let method =
                            egui::Label::new(RichText::new(&row.method).monospace()).truncate();
                        ui.add_sized([50.0, 24.0], method);
                        ui.add_sized(
                            [35.0, 24.0],
                            egui::Label::new(
                                row.status
                                    .map(|s| s.to_string())
                                    .unwrap_or_else(|| "—".into()),
                            ),
                        );
                        ui.add(egui::Label::new(RichText::new(&row.url).monospace()).truncate())
                            .on_hover_text(&row.url);
                    });
                });
            }
        });
    clicked
}

fn message_view(ui: &mut egui::Ui, inspector: &Inspector) {
    let exchange = &inspector.preview.exchange;
    let (start, headers, body, length) = if inspector.response {
        let Some(response) = exchange.response.as_ref() else {
            return;
        };
        (
            format!(
                "{} {} {}",
                response.version.wire_token(),
                response.status,
                response.reason.as_deref().unwrap_or_default()
            ),
            &response.headers,
            &response.body,
            inspector.preview.resp_len.unwrap_or(0),
        )
    } else {
        let request = &exchange.request;
        (
            format!(
                "{} {} {}",
                request.method,
                request.url,
                request.version.wire_token()
            ),
            &request.headers,
            &request.body,
            inspector.preview.req_len,
        )
    };
    ui.label(if body.len() as i64 >= length {
        format!("{length} bytes")
    } else {
        format!("Showing {} of {length} bytes", body.len())
    });
    egui::ScrollArea::both()
        .id_salt("exchange-bytes")
        .max_height(290.0)
        .auto_shrink([false, true])
        .show(ui, |ui| match inspector.view {
            MessageView::Structured => {
                ui.monospace(start);
                egui::Grid::new("exchange-headers")
                    .striped(true)
                    .num_columns(2)
                    .show(ui, |ui| {
                        for header in headers.iter() {
                            ui.monospace(&header.name);
                            ui.monospace(&header.value);
                            ui.end_row();
                        }
                    });
                ui.monospace(if body.is_empty() {
                    "(empty body)".into()
                } else {
                    body.as_text()
                });
            }
            MessageView::Raw => {
                ui.label("Reconstructed message");
                ui.monospace(format!(
                    "{start}\r\n{}\r\n{}",
                    headers
                        .iter()
                        .map(|header| format!("{}: {}\r\n", header.name, header.value))
                        .collect::<String>(),
                    body.as_text()
                ));
            }
            MessageView::Hex => {
                let mut text = String::new();
                for (index, chunk) in body.as_bytes().chunks(16).enumerate() {
                    let offset = index * 16;
                    text.push_str(&format!("{offset:06x}  "));
                    for byte in chunk {
                        text.push_str(&format!("{byte:02x} "));
                    }
                    text.push('\n');
                }
                ui.monospace(if text.is_empty() {
                    "(empty body)".into()
                } else {
                    text
                });
            }
        });
}

fn task_result_ui(ui: &mut egui::Ui, findings: &[Finding]) -> Option<ExchangeId> {
    let mut inspect = None;
    for (index, finding) in findings.iter().enumerate() {
        ui.push_id(index, |ui| {
            ui.collapsing(
                format!("{:?} · {}", finding.severity, finding.title),
                |ui| {
                    ui.label(&finding.detail);
                    if let Some(id) = evidence_buttons(ui, finding) {
                        inspect = Some(id);
                    }
                },
            );
        });
    }
    inspect
}

fn evidence_buttons(ui: &mut egui::Ui, finding: &Finding) -> Option<ExchangeId> {
    let mut inspect = None;
    ui.horizontal_wrapped(|ui| {
        for id in &finding.evidence {
            if ui.link(format!("Exchange #{id}")).clicked() {
                inspect = Some(*id);
            }
        }
    });
    inspect
}

pub(super) fn local_input(path: &str, contents: &str) -> Result<Vec<u8>, String> {
    let mut data = Vec::new();
    if !path.trim().is_empty() {
        let path = path.trim();
        if !std::fs::metadata(path).map_err(message)?.is_file() {
            return Err("Select a regular file.".into());
        }
        std::fs::File::open(path)
            .map_err(message)?
            .take(ARTIFACT_BYTES as u64 + 1)
            .read_to_end(&mut data)
            .map_err(message)?;
    } else if contents.len() <= ARTIFACT_BYTES {
        data.extend_from_slice(contents.as_bytes());
    } else {
        return Err("Select up to 4 MiB of content.".into());
    }
    if data.len() > ARTIFACT_BYTES {
        return Err("Select up to 4 MiB of content.".into());
    }
    if data.is_empty() {
        return Err("Choose a file or paste its contents.".into());
    }
    Ok(data)
}

fn message(error: impl ToString) -> String {
    error.to_string()
}

fn task_state_color(state: camio_core::TaskState) -> egui::Color32 {
    use camio_core::TaskState;
    match state {
        TaskState::Completed => egui::Color32::from_rgb(120, 200, 120),
        TaskState::Failed | TaskState::Interrupted => egui::Color32::from_rgb(230, 120, 120),
        TaskState::Cancelled | TaskState::Cancelling => egui::Color32::from_rgb(200, 180, 120),
        TaskState::Running => egui::Color32::from_rgb(120, 170, 240),
        TaskState::AwaitingApproval => egui::Color32::from_rgb(200, 160, 240),
        TaskState::Pending | TaskState::Queued | TaskState::Paused => egui::Color32::GRAY,
    }
}
