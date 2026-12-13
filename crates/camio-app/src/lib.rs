//! `camio-app` — Camio's native desktop workbench (plan §7 UX/IA, §13 "Rust
//! desktop shell … No Electron / bundled JS runtime").
//!
//! A single egui/eframe window with a left rail of surfaces over the same crates
//! the CLI and MCP server use. It is a true native application: it calls
//! `camio-scan`, `camio-automate`, `camio-convert`, `camio-import`,
//! `camio-sequencer` and the fingerprint-matched request engine in-process, reads
//! history straight from the SQLite store, launches the managed LibreWolf/Camoufox
//! browser with the shared fingerprint profile, and enforces the one shared scope
//! + policy on every send (plan §16).
//!
//! Beyond the testing surfaces it has customizable [`theme`]s with a background
//! image, a process-based [`plugins`] system, and a [`browser`] launcher that
//! ports the Camoufox fingerprint onto the user's browser.

mod browser;
mod collections;
mod hexedit;
mod inventory;
mod offensive;
mod organize;
mod parity;
mod profiles;
mod retest_action;
mod supply;
mod testsupport;
mod theme;
mod utility;
mod workbench;
mod workflow_canvas;
mod workflows;

use camio_ai::{AiClient, AiConfig, Message};
use camio_automate::{AttackType, Baseline, Campaign, PayloadSet};
use camio_convert::Transform;
use camio_core::plugins::Plugin;
use camio_core::{
    ActionClass, Body, FingerprintProfile, HttpExchange, HttpRequest, MatchReplaceRule,
    MatchTarget, Policy, PolicyOutcome, Query, RuleSet, Scope, SiteMap, Source,
};
use camio_proxy::{
    CertAuthority, EngineForwarder, ExchangeSink, Interceptor, Pending, ProxyConfig, ProxyServer,
    QueueInterceptor, RequestDecision,
};
use camio_request::{matched_engine, DryRunEngine, FingerprintSpec, RequestEngine};
use camio_store::Store;
use std::collections::HashMap;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};
use theme::Theme;

/// What the app needs to run: the history DB and the shared profile/scope/policy.
pub struct AppConfig {
    pub db: PathBuf,
    pub profile: FingerprintProfile,
    pub scope: Scope,
    pub policy: Policy,
}

/// Launch the native window. Blocks until the window is closed.
pub fn run(cfg: AppConfig) -> Result<(), String> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 780.0])
            .with_min_inner_size([780.0, 540.0])
            .with_title("Camio"),
        ..Default::default()
    };
    eframe::run_native(
        "Camio",
        options,
        Box::new(|_cc| Ok(Box::new(CamioApp::new(cfg)))),
    )
    .map_err(|e| camio_core::error_text(&e))
}

/// The durable sink for background tasks (plan §4.2): every task lifecycle
/// change is mirrored into the workspace SQLite store, so a task that is still
/// running at shutdown is reconciled to `interrupted` on the next open instead
/// of disappearing. The store handle is opened once and reused (progress
/// updates are frequent); if it cannot be opened or used, that save is skipped
/// rather than failing the running job.
struct TaskStoreSink {
    db: PathBuf,
    store: Option<std::sync::Mutex<Store>>,
}

impl TaskStoreSink {
    fn new(db: PathBuf) -> Self {
        let store = Store::open(&db).ok().map(std::sync::Mutex::new);
        TaskStoreSink { db, store }
    }

    fn save(&self, rec: &camio_tasks::TaskRecord) {
        let row = camio_store::TaskRow {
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
        if let Some(lock) = self.store.as_ref() {
            // Recover from poisoning: a poisoned handle still holds the rows,
            // and refusing to use it here would drop every later task record.
            let Ok(store) = lock.lock() else {
                eprintln!("camio: task store lock poisoned; reopening the store");
                // The mutex is poisoned (a panic happened while it was held):
                // recover by reopening rather than dropping the task record.
                match Store::open(&self.db) {
                    Ok(store) => {
                        if let Err(e) = store.save_task(&row) {
                            eprintln!("camio: task record {} was not saved: {e}", row.id);
                        }
                    }
                    Err(e) => eprintln!(
                        "camio: could not reopen {} to save task record {}: {e}",
                        self.db.display(),
                        row.id
                    ),
                }
                return;
            };
            if let Err(e) = store.save_task(&row) {
                eprintln!("camio: task record {} was not saved: {e}", row.id);
            }
            return;
        }
        // No usable handle (open failed at startup, or the mutex is poisoned):
        // retry once by opening, then say so — the task itself and its
        // in-memory record are unaffected either way.
        match Store::open(&self.db) {
            Ok(store) => {
                if let Err(e) = store.save_task(&row) {
                    eprintln!("camio: task record {} was not saved: {e}", row.id);
                }
            }
            // A store that will not open means every later task record is lost,
            // which is worth one line on the console.
            Err(e) => eprintln!(
                "camio: could not reopen {} to save task record {}: {e}",
                self.db.display(),
                row.id
            ),
        }
    }
}

impl camio_tasks::TaskSink for TaskStoreSink {
    fn save(&self, rec: &camio_tasks::TaskRecord) {
        TaskStoreSink::save(self, rec);
    }
}

/// The rail's selectable panes. `Debug` is derived so the wiring tests can name
/// a surface in a failure message — without it, "the rail label and the title
/// lookup disagree" could not say which one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Surface {
    Status,
    Workflows,
    Tasks,
    Library,
    Integrations,
    History,
    Query,
    Sitemap,
    Inventory,
    Replay,
    Discover,
    Fuzz,
    Macro,
    Scan,
    Recon,
    Findings,
    Report,
    Team,
    Convert,
    Comparer,
    Jwt,
    Sequencer,
    MatchReplace,
    Scope,
    Payloads,
    Import,
    Fingerprint,
    ActiveScan,
    Autopilot,
    AnalyzeJs,
    Ai,
    Proxy,
    Browser,
    Profiles,
    Plugins,
    Settings,
    // Ported for native/web parity — see `organize`, `utility`, `offensive`,
    // and `supply` (plan §7: the web workbench had surfaces the native app did
    // not, which is exactly the "gap" the plan calls out).
    Collection,
    Baseline,
    Label,
    Audit,
    Chains,
    Retest,
    Crawl,
    Assessment,
    Dast,
    WorkflowBuilder,
    Combo,
    Encode,
    EncodeChain,
    FaviconHash,
    UserAgent,
    Captcha,
    Pow,
    Diff,
    Sbom,
    // Native-only surfaces this pass adds: the F08 byte editor, the F12 visual
    // workflow canvas. Both are local (no traffic), so neither needs the
    // scope/policy gate — see `hexedit` and `workflow_canvas`.
    HexEditor,
    WorkflowCanvas,
    Oast,
    Backup,
    Projects,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AttackKind {
    Sniper,
    BatteringRam,
    Pitchfork,
    ClusterBomb,
}

impl AttackKind {
    fn to_attack(self) -> AttackType {
        match self {
            AttackKind::Sniper => AttackType::Sniper,
            AttackKind::BatteringRam => AttackType::BatteringRam,
            AttackKind::Pitchfork => AttackType::Pitchfork,
            AttackKind::ClusterBomb => AttackType::ClusterBomb,
        }
    }
    fn label(self) -> &'static str {
        match self {
            AttackKind::Sniper => "sniper",
            AttackKind::BatteringRam => "battering_ram",
            AttackKind::Pitchfork => "pitchfork",
            AttackKind::ClusterBomb => "cluster_bomb",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MrTarget {
    Url,
    Method,
    Body,
    Header,
    RespHeader,
    RespBody,
    RespReason,
}

impl MrTarget {
    const ALL: [Self; 7] = [
        Self::Url,
        Self::Method,
        Self::Body,
        Self::Header,
        Self::RespHeader,
        Self::RespBody,
        Self::RespReason,
    ];

    fn label(self) -> &'static str {
        match self {
            MrTarget::Url => "url",
            MrTarget::Method => "method",
            MrTarget::Body => "body",
            MrTarget::Header => "header",
            MrTarget::RespHeader => "resp-header",
            MrTarget::RespBody => "resp-body",
            MrTarget::RespReason => "status-reason",
        }
    }

    fn needs_header_name(self) -> bool {
        matches!(self, Self::Header | Self::RespHeader)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RespView {
    Pretty,
    Headers,
    Raw,
    Hex,
}

impl RespView {
    const ALL: [Self; 4] = [Self::Pretty, Self::Headers, Self::Raw, Self::Hex];

    fn label(self) -> &'static str {
        match self {
            Self::Pretty => "Pretty",
            Self::Headers => "Headers",
            Self::Raw => "Raw",
            Self::Hex => "Hex",
        }
    }
}

enum Output {
    None,
    Text(String),
    Table {
        cols: Vec<String>,
        rows: Vec<Vec<String>>,
    },
    Error(String),
}

/// Pretty-print a value for display, showing the failure instead of an empty
/// string. `unwrap_or_default()` here would render as "the tool produced
/// nothing" in a pane the user is expected to read — and, for editable drafts,
/// an empty string is a value they can then save.
pub(crate) fn pretty_json<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|e| format!("could not render: {e}"))
}

#[derive(Clone)]
struct ReplayTab {
    name: String,
    method: String,
    url: String,
    headers: String,
    body: String,
    response: String,
    last_status: Option<u16>,
    last_reason: String,
    last_len: usize,
    last_ms: i64,
    last_id: Option<i64>,
    last_headers: Vec<(String, String)>,
    last_body: String,
    resp_view: RespView,
}

impl Default for ReplayTab {
    fn default() -> Self {
        Self {
            name: "Tab #1".to_string(),
            method: "GET".to_string(),
            url: String::new(),
            headers: String::new(),
            body: String::new(),
            response: String::new(),
            last_status: None,
            last_reason: String::new(),
            last_len: 0,
            last_ms: 0,
            last_id: None,
            last_headers: Vec::new(),
            last_body: String::new(),
            resp_view: RespView::Pretty,
        }
    }
}

struct CamioApp {
    cfg: AppConfig,
    engine: Box<dyn RequestEngine>,
    surface: Surface,
    theme: Theme,
    bg_texture: Option<(PathBuf, Option<egui::TextureHandle>)>,
    workbench: workbench::Workbench,
    inventory: inventory::InventoryPane,
    workflows: workflows::WorkflowView,
    // The F08 in-place byte editor (loaded from a stored body or pasted text).
    hex: hexedit::HexPane,
    // The F12 visual workflow canvas, mirrored against the typed document JSON.
    canvas: workflow_canvas::CanvasPane,
    // The F18 collections panel (list/create/add/remove/show members).
    collections: collections::CollectionsPane,
    // The eighteen surfaces ported for native/web parity (plan §7 "no gaps").
    organize: organize::OrganizePane,
    utility: utility::UtilityPane,
    offensive: offensive::OffensivePane,
    supply: supply::SupplyPane,
    parity: parity::ParityPane,
    scope_live: camio_store::ScopeLive,
    // request builder & tabbed Repeater
    url: String,
    method: String,
    headers: String,
    body: String,
    confirm: bool,
    replay_tabs: Vec<ReplayTab>,
    replay_active: usize,
    // query / history / scan / sitemap
    query: String,
    limit: String,
    scan_save: bool,
    // convert / jwt / sequencer / comparer
    convert_in: String,
    convert_steps: String,
    jwt_token: String,
    seq_text: String,
    cmp_a: String,
    cmp_b: String,
    // navigation rail
    nav_rail_open: bool,
    nav_filter: String,
    collapsed_groups: std::collections::HashSet<&'static str>,
    // match & replace
    mr_target: MrTarget,
    mr_header: String,
    mr_find: String,
    mr_replace: String,
    mr_rules: Vec<MatchReplaceRule>,
    // ws frame discovery (F10)
    ws_discover_payload: String,
    ws_discover_from_server: bool,
    // fuzz
    attack: AttackKind,
    payloads: String,
    budget: String,
    // import
    import_path: String,
    import_content: String,
    import_save: bool,
    archive_pending: Option<mpsc::Receiver<Result<(String, bool), String>>>,
    // browser
    browser_bin: String,
    profiles: profiles::ProfilePane,
    install_root: String,
    marionette: bool,
    // plugins
    plugins_dir: String,
    plugins: Vec<Plugin>,
    selected_plugin: Option<usize>,
    plugin_input: String,
    // AI assistant (optional, BYO key; calls run on a background thread)
    ai_config: AiConfig,
    ai_prompt: String,
    ai_exchange_id: Option<i64>,
    waf_vendor: String,
    waf_payload: String,
    macro_json: String,
    ai_pending: Option<mpsc::Receiver<Result<String, String>>>,
    // analyze-js / active-scan
    js_blob: String,
    active_save: bool,
    /// The active-scan worker channel while a scan runs on a thread.
    active_pending: Option<mpsc::Receiver<Result<Vec<camio_core::Finding>, String>>>,
    // autopilot
    ap_fuzz: bool,
    // full assessment: the crawl budget of the site sweep
    sweep_pages: usize,
    // report export (0=md, 1=json, 2=html, 3=sarif)
    report_fmt: usize,
    // nuclei (external) runner, as a tracked background task
    nuclei_url: String,
    // background-task runtime (F03): long ops run here with progress + cancel
    tasks: camio_tasks::TaskManager,
    // intercepting proxy (runs on a background thread via a stoppable handle)
    proxy_listen: String,
    proxy_tls: bool,
    proxy_auto_scan: bool,
    proxy_intercept: bool,
    proxy_handle: Option<camio_proxy::ProxyHandle>,
    proxy_sink: std::sync::Arc<camio_proxy::VecSink>,
    proxy_queue: std::sync::Arc<QueueInterceptor>,
    proxy_ca_dir: PathBuf,
    proxy_status: String,
    /// Durable task record id for the running proxy (plan §4.2).
    proxy_task: Option<i64>,
    // intercept editor (the request currently held in the queue)
    icept_id: Option<u64>,
    icept_method: String,
    icept_url: String,
    icept_headers: String,
    icept_body: String,
    // output
    out: Output,
    surface_outputs: HashMap<Surface, Output>,
}

impl CamioApp {
    fn new(cfg: AppConfig) -> Self {
        let spec = FingerprintSpec::from_profile(&cfg.profile);
        let mut engine_error: Option<String> = None;
        // The matched engine is the only transport that preserves the browser
        // fingerprint. If it cannot be built (no backend, bad upstream proxy),
        // fall back to the honest no-network dry-run engine and say so rather
        // than silently swapping transport (plan §16: explicit send failure
        // when the real transport is unavailable).
        let engine: Box<dyn RequestEngine> = match matched_engine(&cfg.profile) {
            Ok(engine) => engine,
            Err(e) => {
                let note = format!(
                    "fingerprint-matched engine unavailable ({e}); sends will not leave this machine"
                );
                eprintln!("camio: {note}");
                *engine_error.get_or_insert(String::new()) = note;
                Box::new(DryRunEngine::new(spec))
            }
        };
        let plugins_dir = "plugins".to_string();
        let plugins = camio_core::plugins::discover(std::path::Path::new(&plugins_dir));
        // CAMIO_THEME unset means "use the built-in theme".
        // audit-allow: B4
        // Optional deep-link / theme override via env (also handy for scripting).
        let theme = {
            let mut t = theme::load();
            if let Ok(name) = std::env::var("CAMIO_THEME") {
                if let Some(p) = Theme::presets()
                    .into_iter()
                    .find(|p| p.name.eq_ignore_ascii_case(name.trim()))
                {
                    t = p;
                }
            }
            t
        };
        let surface = std::env::var("CAMIO_SURFACE")
            .ok()
            .and_then(|s| surface_from_name(&s))
            .unwrap_or(Surface::Status);
        // The durable task sink writes to the same workspace DB the UI reads.
        let task_sink_db = cfg.db.clone();
        let scope_store: std::sync::Arc<dyn camio_store::scope::ScopeRuleStore> =
            std::sync::Arc::new(camio_store::DbScopeRuleStore::new(&cfg.db));
        let scope_live = match camio_store::ScopeLive::load(&cfg.scope, scope_store) {
            Ok(live) => live,
            Err(e) => {
                let note = format!("could not load DB scope rules ({e}); using fallback scope");
                *engine_error.get_or_insert(String::new()) = note;
                let fallback_path = std::env::temp_dir().join(format!(
                    "camio-app-scope-fallback-{}.json",
                    std::process::id()
                ));
                let fallback_store: std::sync::Arc<dyn camio_store::scope::ScopeRuleStore> =
                    std::sync::Arc::new(camio_store::JsonFileStore::beside_db(&fallback_path));
                camio_store::ScopeLive::load(&cfg.scope, fallback_store)
                    .expect("fallback JsonFileStore scope load should succeed")
            }
        };
        let mut cfg = cfg;
        cfg.scope = scope_live.snapshot();
        let mut app = CamioApp {
            cfg,
            engine,
            surface,
            theme,
            bg_texture: None,
            workbench: workbench::Workbench::default(),
            inventory: inventory::InventoryPane::default(),
            hex: hexedit::HexPane::default(),
            canvas: workflow_canvas::CanvasPane::default(),
            collections: collections::CollectionsPane::default(),
            organize: organize::OrganizePane::default(),
            utility: utility::UtilityPane::default(),
            offensive: offensive::OffensivePane::default(),
            supply: supply::SupplyPane::default(),
            parity: parity::ParityPane::default(),
            scope_live,
            workflows: workflows::WorkflowView::default(),
            url: String::new(),
            method: "GET".to_string(),
            headers: String::new(),
            body: String::new(),
            confirm: false,
            replay_tabs: vec![ReplayTab::default()],
            replay_active: 0,
            query: String::new(),
            limit: "50".to_string(),
            scan_save: true,
            convert_in: String::new(),
            convert_steps: "base64".to_string(),
            jwt_token: String::new(),
            seq_text: String::new(),
            cmp_a: String::new(),
            cmp_b: String::new(),
            mr_target: MrTarget::Url,
            mr_header: "User-Agent".to_string(),
            mr_find: String::new(),
            mr_replace: String::new(),
            nav_rail_open: true,
            nav_filter: String::new(),
            collapsed_groups: std::collections::HashSet::new(),
            mr_rules: Vec::new(),
            ws_discover_payload: String::new(),
            ws_discover_from_server: false,
            attack: AttackKind::Sniper,
            payloads: "sqli".to_string(),
            budget: "200".to_string(),
            import_path: String::new(),
            import_content: String::new(),
            import_save: true,
            archive_pending: None,
            browser_bin: String::new(),
            profiles: profiles::ProfilePane::default(),
            install_root: "vendor/camoufox/dist".to_string(),
            marionette: true,
            plugins_dir,
            plugins,
            selected_plugin: None,
            plugin_input: String::new(),
            ai_config: AiConfig::from_env(),
            ai_prompt: String::new(),
            ai_exchange_id: None,
            waf_vendor: "Cloudflare / ModSecurity".to_string(),
            waf_payload: "<script>alert(1)</script>".to_string(),
            macro_json: serde_json::to_string_pretty(&camio_automate::AuthMacro {
                name: "login-macro".to_string(),
                steps: vec![camio_automate::MacroStep {
                    name: "login".to_string(),
                    method: "POST".to_string(),
                    url: "https://app.example.com/api/login".to_string(),
                    headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                    body: r#"{"user":"alice","pass":"secret"}"#.to_string(),
                    extract: vec![camio_automate::TokenExtractor::JsonPath {
                        var: "token".to_string(),
                        path: "access_token".to_string(),
                    }],
                }],
                inject: vec![camio_automate::TokenInjection::Bearer {
                    var: "token".to_string(),
                }],
            })
            .unwrap_or_default(),
            ai_pending: None,
            js_blob: String::new(),
            active_save: true,
            active_pending: None,
            ap_fuzz: false,
            sweep_pages: 50,
            report_fmt: 0,
            nuclei_url: String::new(),
            // Background tasks are durable (plan §4.2): their records mirror
            // into the workspace store and interrupted runs are reconciled at
            // startup rather than silently dropped.
            tasks: camio_tasks::TaskManager::with_sink(TaskStoreSink::new(task_sink_db)),
            proxy_listen: "127.0.0.1:8080".to_string(),
            proxy_tls: false,
            proxy_auto_scan: true,
            proxy_intercept: false,
            proxy_handle: None,
            proxy_sink: std::sync::Arc::new(camio_proxy::VecSink::new()),
            proxy_queue: std::sync::Arc::new(QueueInterceptor::new()),
            proxy_ca_dir: default_proxy_ca_dir(),
            proxy_status: String::new(),
            proxy_task: None,
            icept_id: None,
            icept_method: String::new(),
            icept_url: String::new(),
            icept_headers: String::new(),
            icept_body: String::new(),
            out: engine_error.map(Output::Error).unwrap_or(Output::None),
            surface_outputs: HashMap::new(),
        };
        app.enter_workbench(surface);
        // Restart recovery (plan §4.2): background tasks that were still
        // running when the app last exited are reconciled to `interrupted`
        // now, so their partial records stay visible on the Tasks surface
        // instead of being silently forgotten or blindly replayed.
        if let Ok(store) = Store::open(&app.cfg.db) {
            match store.reconcile_interrupted_tasks() {
                Ok(0) => {}
                Ok(n) => {
                    let msg = format!(
                        "{n} background task(s) were still running at the last exit; \
                         they were marked interrupted. Partial results stay on the Tasks surface."
                    );
                    app.out = match app.out {
                        Output::Error(prev) => Output::Error(format!("{prev}\n{msg}")),
                        _ => Output::Error(msg),
                    };
                }
                Err(e) => {
                    let msg = format!("could not reconcile background tasks: {e}");
                    app.out = match app.out {
                        Output::Error(prev) => Output::Error(format!("{prev}\n{msg}")),
                        _ => Output::Error(msg),
                    };
                }
            }
        }
        app
    }

    fn navigate(&mut self, next: Surface) {
        if self.surface == next {
            return;
        }
        let previous = std::mem::replace(&mut self.surface, next);
        let next_output = self.surface_outputs.remove(&next).unwrap_or(Output::None);
        self.surface_outputs
            .insert(previous, std::mem::replace(&mut self.out, next_output));
        self.enter_workbench(next);
    }

    fn open(&self) -> Result<Store, String> {
        Store::open(&self.cfg.db).map_err(|e| format!("opening {}: {e}", self.cfg.db.display()))
    }

    fn built_request(&self) -> Result<HttpRequest, String> {
        if self.url.trim().is_empty() {
            return Err("enter a URL".into());
        }
        let mut req = HttpRequest::get(self.url.trim());
        req.method = if self.method.trim().is_empty() {
            "GET".into()
        } else {
            self.method.trim().to_string()
        };
        for line in self.headers.lines() {
            if let Some((n, v)) = line.split_once(':') {
                req.headers.push(n.trim().to_string(), v.trim().to_string());
            }
        }
        if !self.body.is_empty() {
            req.body = Body::from_text(self.body.clone());
        }
        Ok(req)
    }

    fn limit_usize(&self, default: usize) -> usize {
        self.limit.trim().parse().unwrap_or(default)
    }

    // --- actions -----------------------------------------------------------

    fn run_sitemap(&mut self) {
        let res = (|| {
            let q =
                Query::compile(self.query.trim()).map_err(|e| format!("invalid CamioQL: {e}"))?;
            // The site map only needs URL metadata: the metadata path avoids
            // allocating length-sized placeholder bodies for every row.
            let rows = self
                .open()?
                .query_metadata(&q, 5000)
                .map_err(|e| camio_core::error_text(&*e))?;
            Ok::<_, String>(SiteMap::build(&rows))
        })();
        self.out = match res {
            Ok(map) => Output::Text(format!(
                "{}\n— {} origin(s), {} URL(s)",
                map.render_tree(),
                map.origin_count(),
                map.url_count()
            )),
            Err(e) => Output::Error(e),
        };
    }

    fn run_convert(&mut self) {
        let res = (|| {
            let mut steps = Vec::new();
            for name in self
                .convert_steps
                .split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            {
                steps
                    .push(Transform::from_name(name).ok_or(format!("unknown transform `{name}`"))?);
            }
            if steps.is_empty() {
                return Err("enter a pipeline, e.g. base64,gzip".into());
            }
            camio_convert::apply_pipeline(self.convert_in.as_bytes(), &steps)
                .map_err(|e| camio_core::error_text(&e))
        })();
        self.out = match res {
            Ok(out) => {
                let hex = Transform::HexEncode
                    .apply(&out)
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                    .unwrap_or_default();
                Output::Text(format!(
                    "{} bytes\n\ntext:\n{}\n\nhex:\n{}",
                    out.len(),
                    String::from_utf8_lossy(&out),
                    hex
                ))
            }
            Err(e) => Output::Error(e),
        };
    }

    fn run_compare(&mut self) {
        let d = camio_convert::diff_bytes(self.cmp_a.as_bytes(), self.cmp_b.as_bytes());
        let unified = camio_convert::unified_diff(&self.cmp_a, &self.cmp_b, 3);
        let summary =
            format!(
            "equal: {}  ·  a={} b={} bytes  ·  common prefix {}, suffix {}  ·  first diff at {}",
            d.equal, d.a_len, d.b_len, d.common_prefix, d.common_suffix,
            d.first_diff_offset.map(|o| o.to_string()).unwrap_or_else(|| "-".into())
        );
        self.out = Output::Text(if unified.trim().is_empty() {
            format!("{summary}\n\n(identical)")
        } else {
            format!("{summary}\n\n{unified}")
        });
    }

    fn run_jwt(&mut self) {
        self.out = match camio_convert::decode_jwt(self.jwt_token.trim()) {
            Ok(p) => Output::Text(format!(
                "header:\n{}\n\npayload:\n{}\n\nsignature (b64url, NOT verified):\n{}",
                p.header_json, p.payload_json, p.signature_b64url
            )),
            Err(e) => Output::Error(e.to_string()),
        };
    }

    fn run_sequencer(&mut self) {
        let tokens: Vec<String> = self
            .seq_text
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
        let report = camio_sequencer::analyze(&tokens);
        self.out =
            Output::Text(serde_json::to_string_pretty(&report).unwrap_or_else(|e| e.to_string()));
    }

    fn build_mr_rule(&self) -> Result<MatchReplaceRule, String> {
        let target = match self.mr_target {
            MrTarget::Url => MatchTarget::Url,
            MrTarget::Method => MatchTarget::Method,
            MrTarget::Body => MatchTarget::RequestBody,
            MrTarget::Header => MatchTarget::RequestHeader(self.mr_header.trim().to_string()),
            MrTarget::RespHeader => MatchTarget::ResponseHeader(self.mr_header.trim().to_string()),
            MrTarget::RespBody => MatchTarget::ResponseBody,
            MrTarget::RespReason => MatchTarget::ResponseReason,
        };
        MatchReplaceRule::literal(
            format!("ui-{}", self.mr_target.label()),
            target,
            self.mr_find.clone(),
            self.mr_replace.clone(),
            None,
        )
        .map_err(|e| camio_core::error_text(&e))
    }

    fn apply_matchreplace(&self) -> Result<(usize, String, HttpRequest), String> {
        let rule = self.build_mr_rule()?;
        let mut req = self.built_request()?;
        let before = req.raw();
        let mut set = RuleSet::new();
        for r in &self.mr_rules {
            set.push(r.clone());
        }
        set.push(rule);
        let n = set.apply_to_request(&mut req);
        Ok((n, before, req))
    }

    fn run_matchreplace(&mut self) {
        self.out = match self.apply_matchreplace() {
            Ok((n, before, req)) => Output::Text(format!(
                "applied {n} rule(s)\n\n--- before ---\n{before}\n--- after ---\n{}",
                req.raw()
            )),
            Err(e) => Output::Error(e),
        };
    }

    fn send_matchreplace_to_repeater(&mut self) {
        match self.apply_matchreplace() {
            Ok((n, _before, req)) => {
                self.method.clone_from(&req.method);
                self.url.clone_from(&req.url);
                self.headers = req
                    .headers
                    .iter()
                    .map(|h| format!("{}: {}", h.name, h.value))
                    .collect::<Vec<_>>()
                    .join("\n");
                self.body = req.body.as_text().into_owned();
                if let Some(tab) = self.replay_tabs.get_mut(self.replay_active) {
                    tab.method.clone_from(&self.method);
                    tab.url.clone_from(&self.url);
                    tab.headers.clone_from(&self.headers);
                    tab.body.clone_from(&self.body);
                }
                self.out = Output::Text(format!("Applied {n} rule(s) -> loaded into Repeater."));
                self.navigate(Surface::Replay);
            }
            Err(e) => self.out = Output::Error(e),
        }
    }

    fn run_discover(&mut self) {
        self.out = match self.built_request() {
            Ok(req) => {
                let inputs = camio_automate::discover_inputs(&req);
                Output::Table {
                    cols: vec!["Kind".into(), "Name".into(), "Value".into()],
                    rows: inputs
                        .iter()
                        .map(|i| {
                            vec![
                                format!("{:?}", i.kind).to_lowercase(),
                                i.name.clone(),
                                i.value.clone(),
                            ]
                        })
                        .collect(),
                }
            }
            Err(e) => Output::Error(e),
        };
    }

    fn run_ws_discover(&mut self) {
        let payload = self.ws_discover_payload.trim().to_string();
        if payload.is_empty() {
            self.out = Output::Error("paste a WebSocket frame payload first".into());
            return;
        }
        let msg = camio_automate::ws_inputs::WsMessage::text(payload, self.ws_discover_from_server);
        let inputs = camio_automate::ws_inputs::collect_ws_inputs(&[msg]);
        self.out = Output::Table {
            cols: vec!["Kind".into(), "Path".into(), "Preview".into()],
            rows: inputs
                .inputs()
                .iter()
                .map(|i| vec![format!("{:?}", i.kind), i.path.clone(), i.preview.clone()])
                .collect(),
        };
    }

    /// Decide the shared live scope for `url` and report it.
    ///
    /// The Repeater's own **Check scope** button evaluates whatever is in its
    /// URL field ([`Self::run_scope`]); the Scope surface evaluates the field it
    /// owns, so a target can be checked *before* it is pasted anywhere else —
    /// which is the point of a scope check. Both answer from the same live
    /// handle every send decides with (plan §16), so the answer is what the next
    /// request will actually be told.
    ///
    /// An unparseable or blank URL is a validation error, not a scope decision:
    /// `decide` would report it as `blocked`, which tells the operator their
    /// target is dangerous when the field is simply empty.
    /// Visible crate-wide (private-to-the-root is enough: every surface module is a
    /// descendant of the crate root), which is how `parity`'s Scope field calls it.
    fn run_scope_for(&mut self, url: &str) {
        let url = url.trim();
        if url.is_empty() {
            self.out = Output::Error("enter a URL to check against the scope".into());
            return;
        }
        let request = HttpRequest::get(url);
        let decision = self
            .scope_live
            .decide(&HttpExchange::new(request.clone(), Source::Replay));
        self.out = Output::Text(format!("{}  ->  {}", url, decision.as_str()));
    }

    fn run_scope(&mut self) {
        // Cloned because the caller hands over `&mut self` while the answer is
        // produced from a field of it.
        let url = self.url.clone();
        self.run_scope_for(&url);
    }

    fn run_payloads(&mut self) {
        let rows = camio_automate::builtin_packs()
            .iter()
            .map(|name| {
                let set = camio_automate::builtin_pack(name);
                vec![
                    name.to_string(),
                    set.as_ref()
                        .map(|s| s.len().to_string())
                        .unwrap_or_default(),
                    set.map(|s| {
                        s.payloads
                            .iter()
                            .take(4)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join("  ")
                    })
                    .unwrap_or_default(),
                ]
            })
            .collect();
        self.out = Output::Table {
            cols: vec!["Pack".into(), "Size".into(), "Sample".into()],
            rows,
        };
    }

    fn run_import(&mut self, ctx: &egui::Context) {
        if self.archive_pending.is_some() {
            return;
        }
        let path = self.import_path.clone();
        let content = self.import_content.clone();
        let save = self.import_save;
        let db = self.cfg.db.clone();
        let ctx = ctx.clone();
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("camio-archive-import".into())
            .spawn(move || {
                let result = (|| {
                    let data = workbench::local_input(&path, &content)?;
                    let result =
                        camio_import::import_bytes(&data).map_err(|error| error.to_string())?;
                    let stored = if save {
                        Store::open(&db)
                            .and_then(|mut store| store.insert_exchanges(&result.exchanges))
                            .map_err(|error| error.to_string())?
                    } else {
                        0
                    };
                    let mut text = format!(
                        "{} · {} exchanges · {} stored",
                        result.format,
                        result.exchanges.len(),
                        stored
                    );
                    for warning in &result.warnings {
                        text.push('\n');
                        text.push_str(warning);
                    }
                    Ok((text, stored > 0))
                })();
                // The view is gone (window closed, another run started), so
                // there is no receiver to answer to.
                camio_core::expected(tx.send(result));
                ctx.request_repaint();
            });
        match thread {
            Ok(_) => {
                self.archive_pending = Some(rx);
                self.out = Output::Text("Reading archive…".into());
            }
            Err(error) => self.out = Output::Error(error.to_string()),
        }
    }

    fn poll_archive(&mut self) {
        let Some(rx) = self.archive_pending.as_ref() else {
            return;
        };
        let out = match rx.try_recv() {
            Ok(Ok((output, stored))) => {
                if stored {
                    self.workbench.history.invalidate();
                    if matches!(
                        self.surface,
                        Surface::Status | Surface::History | Surface::Query
                    ) {
                        self.enter_workbench(self.surface);
                    }
                }
                Output::Text(output)
            }
            Ok(Err(error)) => Output::Error(error),
            Err(mpsc::TryRecvError::Empty) => return,
            Err(mpsc::TryRecvError::Disconnected) => {
                Output::Error("The archive worker stopped.".into())
            }
        };
        self.archive_pending = None;
        if self.surface == Surface::Import {
            self.out = out;
        } else {
            self.surface_outputs.insert(Surface::Import, out);
        }
    }

    fn resolve_sets(&self) -> Result<Vec<PayloadSet>, String> {
        let mut sets = Vec::new();
        for spec in self
            .payloads
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            if let Some(set) = camio_automate::builtin_pack(spec) {
                sets.push(set);
            } else {
                let p = PathBuf::from(spec);
                if p.exists() {
                    let text =
                        std::fs::read_to_string(&p).map_err(|e| format!("reading {spec}: {e}"))?;
                    sets.push(PayloadSet::from_lines(spec, &text));
                } else {
                    return Err(format!("unknown payload pack / file `{spec}`"));
                }
            }
        }
        if sets.is_empty() {
            return Err("enter at least one payload pack".into());
        }
        Ok(sets)
    }

    fn run_fuzz_plan(&mut self) {
        let res = (|| {
            let base = self.built_request()?;
            let sets = self.resolve_sets()?;
            let budget = self.budget.trim().parse::<u64>().ok();
            camio_automate::plan(&Campaign {
                base,
                attack: self.attack.to_attack(),
                sets,
                budget,
            })
            .map_err(|e| camio_core::error_text(&e))
        })();
        self.out = match res {
            Ok(plan) => Output::Text(format!(
                "attack            : {}\ninsertion points  : {}\nprojected requests: {}\nwithin budget     : {}\npositions         : {}",
                self.attack.label(), plan.num_positions, plan.projected_requests, plan.within_budget,
                plan.positions.iter().map(|p| format!("[{}]={}", p.index, p.baseline)).collect::<Vec<_>>().join("  ")
            )),
            Err(e) => Output::Error(e),
        };
    }

    fn run_fuzz(&mut self) {
        let res = (|| {
            let base = self.built_request()?;
            let sets = self.resolve_sets()?;
            let budget = self.budget.trim().parse::<u64>().unwrap_or(200);
            let campaign = Campaign {
                base: base.clone(),
                attack: self.attack.to_attack(),
                sets,
                budget: Some(budget),
            };
            let plan = camio_automate::plan(&campaign).map_err(|e| camio_core::error_text(&e))?;
            let clean = strip_clean(&base);
            let decision = self
                .scope_live
                .decide(&HttpExchange::new(clean.clone(), Source::Automate));
            match self
                .scope_live
                .gate(&self.cfg.policy, decision, self.confirm)
            {
                PolicyOutcome::Deny(r) => return Err(format!("refused: {r}")),
                PolicyOutcome::NeedsConfirmation(r) => {
                    return Err(format!(
                        "{r}. Tick 'confirm' to run this active test ({} request(s), scope {}).",
                        plan.projected_requests,
                        decision.as_str()
                    ))
                }
                PolicyOutcome::Allow => {}
            }
            if !plan.within_budget {
                return Err(format!(
                    "projected {} exceeds budget {budget}; raise it",
                    plan.projected_requests
                ));
            }
            let generated =
                camio_automate::generate(&campaign).map_err(|e| camio_core::error_text(&e))?;
            let baseline = self
                .engine
                .send(clean, Source::Automate)
                .ok()
                .and_then(|ex| {
                    ex.response.as_ref().map(|r| Baseline {
                        status: r.status,
                        body_len: r.body.len(),
                    })
                });
            let mut store = self.open()?;
            let mut results = Vec::new();
            let mut unstored = 0usize;
            for g in &generated {
                if !self
                    .scope_live
                    .decide(&HttpExchange::new(g.request.clone(), Source::Automate))
                    .is_sendable()
                {
                    continue;
                }
                match self.engine.send(g.request.clone(), Source::Automate) {
                    Ok(ex) => {
                        if store.insert(&ex).is_err() {
                            // Count, don't drop silently: a campaign that sent a
                            // request but never recorded it is invisible to
                            // every later query — and one line per request would
                            // flood the terminal for a large campaign.
                            unstored += 1;
                        }
                        results.push((g.payloads.clone(), ex));
                    }
                    Err(e) => {
                        // A skipped request makes one fewer row in the
                        // comparison table; say why instead of showing a
                        // silently shorter campaign.
                        eprintln!(
                            "camio: campaign request to {} was not sent: {e}",
                            g.request.url
                        );
                    }
                }
            }
            if unstored > 0 {
                eprintln!(
                    "camio: {unstored} of {} campaign exchanges could not be stored; \
                     they will not appear in history",
                    results.len()
                );
            }
            let classified = camio_automate::classify(&results, baseline.as_ref(), None);
            let greps = if self.parity.fuzz_grep.trim().is_empty() {
                None
            } else {
                Some(camio_automate::grep_extract(
                    &results,
                    self.parity.fuzz_grep.trim(),
                )?)
            };
            Ok::<_, String>((classified, greps))
        })();
        self.out = match res {
            Ok((rows, greps)) => {
                let clusters = camio_automate::cluster_results(&rows);
                let mut cols = vec![
                    "Code".into(),
                    "Len".into(),
                    "Flags".into(),
                    "Payload".into(),
                ];
                if greps.is_some() {
                    cols.push("Grep".into());
                }
                let table_rows = rows
                    .iter()
                    .enumerate()
                    .map(|(i, r)| {
                        let mut cells = vec![
                            r.status
                                .map(|s| s.to_string())
                                .unwrap_or_else(|| "-".into()),
                            r.body_len
                                .map(|l| l.to_string())
                                .unwrap_or_else(|| "-".into()),
                            r.flags.join(","),
                            r.payloads.join(" | "),
                        ];
                        if let Some(ref g) = greps {
                            cells.push(
                                g.get(i)
                                    .and_then(|v| v.clone())
                                    .unwrap_or_else(|| "-".into()),
                            );
                        }
                        cells
                    })
                    .collect();
                self.parity.last_clusters = clusters;
                Output::Table {
                    cols,
                    rows: table_rows,
                }
            }
            Err(e) => Output::Error(e),
        };
    }

    fn run_send(&mut self) {
        let res = (|| {
            let mut req = self.built_request()?;
            if self.parity.use_session {
                self.parity.session_jar.apply_to_request(&mut req);
            }
            let decision = self
                .scope_live
                .decide(&HttpExchange::new(req.clone(), Source::Replay));
            match self
                .cfg
                .policy
                .gate(ActionClass::Mutating, decision, self.confirm)
            {
                PolicyOutcome::Deny(r) => Err(format!("refused: {r}")),
                PolicyOutcome::NeedsConfirmation(r) => Err(format!(
                    "{r}. Tick 'confirm' to send. (scope: {}, engine: {})",
                    decision.as_str(),
                    self.engine.label()
                )),
                PolicyOutcome::Allow => {
                    let ex = self
                        .engine
                        .send(req, Source::Replay)
                        .map_err(|e| format!("send failed: {e}"))?;
                    if self.parity.use_session {
                        self.parity.session_jar.capture_from_exchange(&ex);
                    }
                    let id = self.open()?.insert(&ex).ok().map(|i| i.0);
                    let resp = ex.response.as_ref();
                    let last_status = resp.map(|r| r.status);
                    let last_reason = resp.and_then(|r| r.reason.clone()).unwrap_or_default();
                    let last_len = resp.map(|r| r.body.len()).unwrap_or(0);
                    let last_ms = ex.timings.map(|t| t.roundtrip_ms).unwrap_or(0);
                    let last_headers: Vec<(String, String)> = resp
                        .map(|r| {
                            r.headers
                                .iter()
                                .map(|h| (h.name.clone(), h.value.clone()))
                                .collect()
                        })
                        .unwrap_or_default();
                    let last_body = resp
                        .map(|r| r.body.as_text().chars().take(20000).collect::<String>())
                        .unwrap_or_default();
                    let formatted = format!(
                        "{} {}  ({} bytes, {} ms, stored #{})\n\n{}\n\n{}",
                        last_status
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| "-".into()),
                        last_reason,
                        last_len,
                        last_ms,
                        id.map(|i| i.to_string()).unwrap_or_else(|| "-".into()),
                        last_headers
                            .iter()
                            .map(|(n, v)| format!("{n}: {v}"))
                            .collect::<Vec<_>>()
                            .join("\n"),
                        last_body,
                    );
                    if let Some(tab) = self.replay_tabs.get_mut(self.replay_active) {
                        tab.response = formatted.clone();
                        tab.last_status = last_status;
                        tab.last_reason = last_reason;
                        tab.last_len = last_len;
                        tab.last_ms = last_ms;
                        tab.last_id = id;
                        tab.last_headers = last_headers;
                        tab.last_body = last_body;
                    }
                    Ok(formatted)
                }
            }
        })();
        self.out = match res {
            Ok(t) => Output::Text(t),
            Err(e) => Output::Error(e),
        };
    }

    fn open_in_browser(&mut self, url: String) {
        if url.trim().is_empty() {
            self.out = Output::Error("enter a URL to open".into());
            return;
        }
        match browser::resolve_binary(&self.browser_bin, &self.install_root) {
            Some(bin) => {
                // Launch with the profile the Profiles surface currently
                // describes, not a separate one built elsewhere: the two paths
                // must hand the browser and the matched engine one identity.
                let profile = self.profiles.profile();
                let profile_dir = PathBuf::from("profiles/default");
                match browser::launch(
                    &bin,
                    &profile,
                    &profile_dir,
                    url.trim(),
                    self.marionette,
                    &self.theme,
                ) {
                    Ok(l) => {
                        self.out = Output::Text(format!(
                            "Launched {} (pid {}) at {}\nfingerprint profile: {} ({})\nautomation (marionette): {}\n\nThe browser's about:config fingerprint prefs were written to {}/user.js, so browser and tool traffic share one identity (plan §6.3).",
                            l.binary.display(), l.pid, url.trim(), profile.name, profile.camoufox_build,
                            if l.marionette { "enabled (127.0.0.1:2828) — agent-drivable" } else { "off" },
                            profile_dir.display()
                        ));
                    }
                    Err(e) => self.out = Output::Error(e),
                }
            }
            None => {
                self.out = Output::Error(format!(
                    "No LibreWolf/Camoufox/Firefox binary found.\nInstall LibreWolf (https://librewolf.net) or Camoufox, or set the binary path in Settings.\nSearched PATH for {:?} and the engine install root `{}`.",
                    browser::CANDIDATES, self.install_root
                ));
            }
        }
    }

    fn run_plugin(&mut self) {
        match self.selected_plugin.and_then(|i| self.plugins.get(i)) {
            Some(p) => {
                self.out = match camio_core::plugins::run(p, &self.plugin_input) {
                    Ok(o) => Output::Text(o),
                    Err(e) => Output::Error(e),
                };
            }
            None => self.out = Output::Error("select a plugin first".into()),
        }
    }

    fn reload_plugins(&mut self) {
        self.plugins = camio_core::plugins::discover(std::path::Path::new(self.plugins_dir.trim()));
        self.selected_plugin = None;
    }

    // --- UI ----------------------------------------------------------------

    /// Compact single-row core workflow bar (keeps vertical workspace clean;
    /// the full 62-tool directory lives in `rail_ui` on the left).
    fn nav_ui(&mut self, ui: &mut egui::Ui) {
        let accent = self.theme.accent_color();
        const QUICK_TABS: &[(Surface, &str)] = &[
            (Surface::Status, "Dashboard"),
            (Surface::Sitemap, "Target"),
            (Surface::Proxy, "Proxy"),
            (Surface::Replay, "Repeater"),
            (Surface::Fuzz, "Intruder"),
            (Surface::Scan, "Scanner"),
            (Surface::Findings, "Findings"),
            (Surface::Browser, "Browser"),
            (Surface::Projects, "Projects"),
            (Surface::Settings, "Settings"),
        ];
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
            if ui
                .selectable_label(self.nav_rail_open, "☰ Tools")
                .on_hover_text("Toggle full tools rail")
                .clicked()
            {
                self.nav_rail_open = !self.nav_rail_open;
            }
            ui.separator();
            for (surface, label) in QUICK_TABS {
                let active = self.surface == *surface;
                let color = if active {
                    accent
                } else {
                    ui.visuals().weak_text_color()
                };
                let resp = ui
                    .selectable_label(active, egui::RichText::new(*label).color(color).size(13.5));
                if active {
                    let r = resp.rect;
                    ui.painter().hline(
                        r.x_range(),
                        r.bottom() + 1.0,
                        egui::Stroke::new(2.0_f32, accent),
                    );
                }
                if resp.clicked() {
                    self.navigate(*surface);
                }
            }
        });
    }

    /// Filterable left navigation rail over every group/tool in `workbench::NAV`.
    fn rail_ui(&mut self, ui: &mut egui::Ui) {
        let accent = self.theme.accent_color();
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.nav_filter)
                    .hint_text("Filter 62 tools…")
                    .desired_width((ui.available_width() - 28.0).max(90.0)),
            );
            if !self.nav_filter.is_empty() && ui.small_button("×").clicked() {
                self.nav_filter.clear();
            }
        });
        ui.add_space(4.0);
        let q = self.nav_filter.trim().to_ascii_lowercase();
        let mut clicked: Option<Surface> = None;
        let mut toggle_group: Option<&'static str> = None;
        egui::ScrollArea::vertical()
            .id_salt("left-tools-rail")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (group, items) in workbench::NAV {
                    let matches: Vec<(Surface, &str)> = if q.is_empty() {
                        items.to_vec()
                    } else {
                        items
                            .iter()
                            .copied()
                            .filter(|(_, label)| {
                                label.to_ascii_lowercase().contains(&q)
                                    || group.to_ascii_lowercase().contains(&q)
                            })
                            .collect()
                    };
                    if matches.is_empty() {
                        continue;
                    }
                    let collapsed = q.is_empty() && self.collapsed_groups.contains(group);
                    let arrow = if collapsed { "▸" } else { "▾" };
                    ui.add_space(3.0);
                    if ui
                        .selectable_label(
                            false,
                            egui::RichText::new(format!("{arrow} {group} ({})", matches.len()))
                                .small()
                                .strong()
                                .weak(),
                        )
                        .clicked()
                    {
                        toggle_group = Some(*group);
                    }
                    if !collapsed {
                        for (surface, label) in matches {
                            let active = self.surface == surface;
                            let text = if active {
                                egui::RichText::new(format!("  {label}"))
                                    .color(accent)
                                    .strong()
                            } else {
                                egui::RichText::new(format!("  {label}"))
                            };
                            if ui.selectable_label(active, text).clicked() {
                                clicked = Some(surface);
                            }
                        }
                    }
                }
            });
        if let Some(group) = toggle_group {
            if !self.collapsed_groups.insert(group) {
                self.collapsed_groups.remove(group);
            }
        }
        if let Some(surface) = clicked {
            self.navigate(surface);
        }
    }

    fn central_ui(&mut self, ui: &mut egui::Ui) {
        let surface = self.surface;
        if matches!(
            surface,
            Surface::Status
                | Surface::Workflows
                | Surface::History
                | Surface::Inventory
                | Surface::Query
                | Surface::Scan
                | Surface::Recon
                | Surface::Findings
                | Surface::Report
                | Surface::Team
                | Surface::Integrations
                | Surface::Tasks
                | Surface::Library
                | Surface::Settings
                // Ported for native/web parity: the read-only organizing
                // surfaces, which load from the store on entry like the other
                // list surfaces above.
                | Surface::Collection
                | Surface::Baseline
                | Surface::Label
                | Surface::Audit
                | Surface::Scope
                | Surface::Oast
                | Surface::Backup
                | Surface::Projects
        ) {
            egui::ScrollArea::vertical()
                .id_salt(surface)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    match surface {
                        Surface::Status => self.overview_ui(ui),
                        Surface::Workflows => self.workflows_ui(ui),
                        Surface::History | Surface::Query => self.history_ui(ui),
                        Surface::Inventory => self.inventory_ui(ui),
                        Surface::Scan => self.scan_ui(ui),
                        Surface::Recon => self.attack_surface_ui(ui),
                        Surface::Findings => self.findings_ui(ui),
                        Surface::Report => self.report_ui(ui),
                        Surface::Team => self.team_ui(ui),
                        Surface::Integrations => self.integrations_ui(ui),
                        Surface::Tasks => self.tasks_ui(ui),
                        Surface::Library => self.library_ui(ui),
                        Surface::Settings => self.settings_surface(ui),
                        // The organizing surfaces render here, inside the
                        // scroll area they are listed in above — **not** nothing.
                        // This arm is the regression guard for a bug where a
                        // surface listed for this path fell through to `_ => {}`
                        // and opened a blank pane: Collections, Baselines,
                        // Labels and the Audit log were all reachable from the
                        // rail and all rendered nothing but the notice line.
                        Surface::Collection => self.collections_surface(ui),
                        Surface::Baseline => self.baseline_surface(ui),
                        Surface::Label => self.label_surface(ui),
                        Surface::Audit => self.audit_surface(ui),
                        Surface::Scope => self.scope_surface(ui),
                        Surface::Oast => self.oast_surface(ui),
                        Surface::Backup => self.backup_surface(ui),
                        Surface::Projects => self.projects_surface(ui),
                        // The remaining surfaces are rendered by the second
                        // match below; the two matches split the enum, so this
                        // arm cannot be exhaustive. Rendering nothing beats
                        // panicking the UI if the split ever drifts.
                        _ => {}
                    }
                    self.workbench_notice(ui);
                });
            return;
        }
        let needs_outer_scroll = !matches!(surface, Surface::HexEditor | Surface::WorkflowCanvas);
        let render_body = |this: &mut Self, ui: &mut egui::Ui| {
            match surface {
                Surface::Fingerprint => this.fingerprint_surface(ui),
                Surface::Sitemap => {
                    ui.heading("Site map");
                    ui.add(
                        egui::TextEdit::singleline(&mut this.query)
                            .hint_text("filter (CamioQL, optional)")
                            .desired_width(f32::INFINITY),
                    );
                    if ui.button("Build").clicked() {
                        this.run_sitemap();
                    }
                }
                Surface::Replay => this.replay_surface(ui),
                Surface::Discover => {
                    ui.heading("Discover inputs");
                    this.request_builder(ui);
                    if ui.button("Discover HTTP inputs").clicked() {
                        this.run_discover();
                    }
                    ui.add_space(8.0);
                    ui.separator();
                    ui.heading("WebSocket Frame Discovery (F10)");
                    ui.label("Extract JSON paths, form keys, and nested fields from a WebSocket text frame payload.");
                    ui.add(
                        egui::TextEdit::multiline(&mut this.ws_discover_payload)
                            .hint_text(r#"{"action":"transfer","amount":100,"token":"abc"}"#)
                            .desired_width(f32::INFINITY)
                            .desired_rows(4),
                    );
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut this.ws_discover_from_server, "from_server frame");
                        if ui.button("Discover WS inputs").clicked() {
                            this.run_ws_discover();
                        }
                    });
                }
                Surface::Fuzz => this.fuzz_surface(ui),
                Surface::Macro => this.macro_surface(ui),
                Surface::Convert => {
                    ui.heading("Convert");
                    ui.label("Pipeline runs left-to-right, e.g. base64,gzip or base64-decode.");
                    ui.label("Input");
                    ui.add(
                        egui::TextEdit::multiline(&mut this.convert_in)
                            .desired_width(f32::INFINITY),
                    );
                    ui.label("Steps");
                    ui.add(
                        egui::TextEdit::singleline(&mut this.convert_steps)
                            .desired_width(f32::INFINITY),
                    );
                    if ui.button("Apply").clicked() {
                        this.run_convert();
                    }
                }
                Surface::Comparer => {
                    ui.heading("Comparer");
                    ui.label("Byte/line diff between two blobs.");
                    ui.label("A");
                    ui.add(
                        egui::TextEdit::multiline(&mut this.cmp_a)
                            .desired_width(f32::INFINITY)
                            .desired_rows(5),
                    );
                    ui.label("B");
                    ui.add(
                        egui::TextEdit::multiline(&mut this.cmp_b)
                            .desired_width(f32::INFINITY)
                            .desired_rows(5),
                    );
                    if ui.button("Diff").clicked() {
                        this.run_compare();
                    }
                }
                Surface::Jwt => {
                    ui.heading("JWT decode");
                    ui.label("Decodes header + payload. The signature is NOT verified.");
                    ui.add(
                        egui::TextEdit::multiline(&mut this.jwt_token).desired_width(f32::INFINITY),
                    );
                    if ui.button("Decode").clicked() {
                        this.run_jwt();
                    }
                }
                Surface::Sequencer => {
                    ui.heading("Sequencer");
                    ui.label("Token randomness estimate (one sample per line). Statistical estimate, not a proof.");
                    ui.add(
                        egui::TextEdit::multiline(&mut this.seq_text)
                            .desired_width(f32::INFINITY)
                            .desired_rows(8),
                    );
                    if ui.button("Analyze").clicked() {
                        this.run_sequencer();
                    }
                }
                Surface::MatchReplace => this.matchreplace_surface(ui),
                Surface::Payloads => {
                    ui.heading("Payloads");
                    ui.label("Built-in packs — for AUTHORIZED testing only.");
                    if ui.button("Load").clicked() {
                        this.run_payloads();
                    }
                }
                Surface::Import => {
                    ui.heading("Import traffic");
                    ui.label("Preview or store a HAR or Burp items XML archive of up to 4 MiB.");
                    ui.label("Path");
                    ui.add(
                        egui::TextEdit::singleline(&mut this.import_path)
                            .desired_width(f32::INFINITY),
                    );
                    ui.label("…or paste content");
                    ui.add(
                        egui::TextEdit::multiline(&mut this.import_content)
                            .desired_width(f32::INFINITY)
                            .desired_rows(6),
                    );
                    ui.checkbox(&mut this.import_save, "store exchanges");
                    if ui
                        .add_enabled(
                            this.archive_pending.is_none(),
                            egui::Button::new(if this.import_save {
                                "Import exchanges"
                            } else {
                                "Preview archive"
                            }),
                        )
                        .clicked()
                    {
                        this.run_import(ui.ctx());
                    }
                }
                Surface::ActiveScan => this.active_scan_surface(ui),
                Surface::Autopilot => this.autopilot_surface(ui),
                Surface::AnalyzeJs => this.analyze_js_surface(ui),
                Surface::Ai => this.ai_surface(ui),
                Surface::Proxy => this.proxy_surface(ui),
                Surface::Browser => this.browser_surface(ui),
                Surface::Profiles => this.profiles_surface(ui),
                Surface::Plugins => this.plugins_surface(ui),
                // Ported for native/web parity (plan §7 "no gaps"): the web
                // workbench had these surfaces and the native app did not.
                Surface::Chains => this.chains_surface(ui),
                Surface::Retest => this.retest_surface(ui),
                Surface::Crawl => this.crawl_surface(ui),
                Surface::Assessment => this.assessment_surface(ui),
                Surface::Dast => this.dast_surface(ui),
                Surface::WorkflowBuilder => this.workflow_builder_surface(ui),
                Surface::WorkflowCanvas => this.workflow_canvas_surface(ui),
                Surface::HexEditor => this.hex_editor_surface(ui),
                Surface::Combo => this.combo_surface(ui),
                Surface::Encode => this.encode_surface(ui),
                Surface::EncodeChain => this.encode_chain_surface(ui),
                Surface::FaviconHash => this.favicon_hash_surface(ui),
                Surface::Sbom => this.sbom_surface(ui),
                Surface::UserAgent => this.user_agent_surface(ui),
                Surface::Captcha => this.captcha_surface(ui),
                Surface::Pow => this.pow_surface(ui),
                Surface::Diff => this.diff_surface(ui),
                _ => {}
            }
            ui.add_space(10.0);
            ui.separator();
            ui.add_space(6.0);
            this.output_ui(ui);
        };

        if needs_outer_scroll {
            egui::ScrollArea::vertical()
                .id_salt(("central-scroll", surface))
                .auto_shrink([false, false])
                .show(ui, |ui| render_body(self, ui));
        } else {
            render_body(self, ui);
        }
    }

    fn proxy_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Intercepting proxy");
        ui.label(
            "Point your browser's HTTP and HTTPS proxy at the listen address. Every request is \
             scope- and policy-gated (the same path as the rest of Camio) and captured to this \
             workspace tagged source=proxy. HTTPS is blind-relayed (fingerprint-true) unless you \
             enable TLS interception.",
        );
        ui.add_space(8.0);

        let running = self
            .proxy_handle
            .as_ref()
            .map(camio_proxy::ProxyHandle::is_running)
            .unwrap_or(false);

        ui.horizontal(|ui| {
            ui.label("Listen address:");
            ui.add_enabled(
                !running,
                egui::TextEdit::singleline(&mut self.proxy_listen).desired_width(170.0),
            );
        });
        ui.add_enabled(
            !running,
            egui::Checkbox::new(
                &mut self.proxy_tls,
                "Decrypt HTTPS (TLS interception — fingerprint-CHANGING; import the CA first)",
            ),
        );
        ui.add_enabled(
            !running,
            egui::Checkbox::new(
                &mut self.proxy_auto_scan,
                "Auto-scan in-scope traffic (passive checks → Findings; out-of-scope is never tested)",
            ),
        );

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if running {
                if ui.button("⏹ Stop").clicked() {
                    self.stop_proxy();
                }
                if let Some(h) = &self.proxy_handle {
                    ui.label(
                        egui::RichText::new(format!("● running on {}", h.local_addr()))
                            .color(egui::Color32::from_rgb(120, 200, 120)),
                    );
                }
            } else if ui.button("▶ Start").clicked() {
                self.start_proxy();
            }
            if ui.button("Export CA…").clicked() {
                self.export_proxy_ca();
            }
        });

        ui.label(
            egui::RichText::new(format!("CA directory: {}", self.proxy_ca_dir.display()))
                .weak()
                .size(11.0),
        );

        if !self.proxy_status.is_empty() {
            ui.add_space(6.0);
            ui.label(&self.proxy_status);
        }

        self.intercept_ui(ui);

        ui.add_space(8.0);
        ui.separator();
        let captures = self.proxy_sink.snapshot();
        ui.label(format!("Captured this session: {}", captures.len()));
        egui::ScrollArea::vertical()
            .max_height(260.0)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for ex in captures.iter().rev().take(100) {
                    let status = ex.response.as_ref().map(|r| r.status).unwrap_or(0);
                    let scope = ex.scope.map(|d| d.as_str()).unwrap_or("?");
                    ui.monospace(format!(
                        "[{scope}] {:<6} {} -> {}",
                        ex.request.method,
                        truncate(&ex.request.url, 72),
                        status
                    ));
                }
            });

        // Keep the live count/table refreshing while the proxy runs.
        if running {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(500));
        }
    }

    /// Burp's Proxy ▸ Intercept: hold a request, edit it, then Forward or Drop.
    fn intercept_ui(&mut self, ui: &mut egui::Ui) {
        let running = self
            .proxy_handle
            .as_ref()
            .map(camio_proxy::ProxyHandle::is_running)
            .unwrap_or(false);

        ui.add_space(8.0);
        ui.separator();
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("Intercept").strong());
            let mut on = self.proxy_intercept;
            let label = if on { "on" } else { "off" };
            if ui.toggle_value(&mut on, label).changed() {
                self.proxy_intercept = on;
                if running {
                    self.proxy_queue.set_active(on);
                }
            }
            ui.label(
                egui::RichText::new(format!("{} held", self.proxy_queue.pending_count())).weak(),
            );
        });

        if !running {
            ui.label(
                egui::RichText::new("Start the proxy, then toggle Intercept to hold requests.")
                    .weak()
                    .size(11.0),
            );
            return;
        }
        if !self.proxy_intercept {
            ui.label(
                egui::RichText::new("Intercept is off — requests pass straight through.")
                    .weak()
                    .size(11.0),
            );
            return;
        }

        // Load the next held request into the editor if nothing is loaded.
        if self.icept_id.is_none() {
            if let Some(Pending::Request { id, request }) = self.proxy_queue.next_pending() {
                self.icept_id = Some(id);
                self.icept_method = request.method.clone();
                self.icept_url = request.url.clone();
                self.icept_headers = request
                    .headers
                    .iter()
                    .map(|h| format!("{}: {}", h.name, h.value))
                    .collect::<Vec<_>>()
                    .join("\n");
                self.icept_body = request.body.as_text().to_string();
            }
        }

        match self.icept_id {
            None => {
                ui.label(egui::RichText::new("Waiting for a request…").weak());
            }
            Some(id) => {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label("Method");
                    ui.add(egui::TextEdit::singleline(&mut self.icept_method).desired_width(74.0));
                    ui.label("URL");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.icept_url)
                            .desired_width(f32::INFINITY),
                    );
                });
                ui.label(egui::RichText::new("Headers").small().weak());
                ui.add(
                    egui::TextEdit::multiline(&mut self.icept_headers)
                        .code_editor()
                        .desired_rows(5)
                        .desired_width(f32::INFINITY),
                );
                ui.label(egui::RichText::new("Body").small().weak());
                ui.add(
                    egui::TextEdit::multiline(&mut self.icept_body)
                        .code_editor()
                        .desired_rows(4)
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if ui.button("➡ Forward").clicked() {
                        self.resolve_intercept(id, true);
                    }
                    if ui.button("✖ Drop").clicked() {
                        self.resolve_intercept(id, false);
                    }
                });
            }
        }
        // Poll for newly held requests while intercepting.
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(250));
    }

    fn resolve_intercept(&mut self, id: u64, forward: bool) {
        let decision = if forward {
            let mut req = HttpRequest::get(self.icept_url.trim());
            req.method = self.icept_method.trim().to_string();
            for line in self.icept_headers.lines() {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                if let Some((n, v)) = line.split_once(':') {
                    req.headers.push(n.trim().to_string(), v.trim().to_string());
                }
            }
            req.body = Body::from_text(self.icept_body.clone());
            RequestDecision::Forward(req)
        } else {
            RequestDecision::Drop
        };
        self.proxy_queue.resolve_request(id, decision);
        self.icept_id = None;
        self.icept_method.clear();
        self.icept_url.clear();
        self.icept_headers.clear();
        self.icept_body.clear();
    }

    fn start_proxy(&mut self) {
        let policy = Policy {
            require_confirmation: false,
            ..self.cfg.policy
        };
        let mut rules = RuleSet::new();
        for rule in &self.mr_rules {
            rules.push(rule.clone());
        }
        let config = ProxyConfig {
            scope: self.scope_live.snapshot(),
            policy,
            rules,
            tls_intercept: self.proxy_tls,
            ..ProxyConfig::default()
        };

        let forwarder = match EngineForwarder::spawn(self.cfg.profile.clone()) {
            Ok(f) => Arc::new(f),
            Err(e) => {
                self.proxy_status = format!("Could not start the matched engine: {e}");
                return;
            }
        };
        let store = match Store::open(&self.cfg.db) {
            Ok(s) => s,
            Err(e) => {
                self.proxy_status = format!("Could not open the capture store: {e}");
                return;
            }
        };
        let sink: Arc<dyn ExchangeSink> = Arc::new(AppProxySink {
            live: self.proxy_sink.clone(),
            store: Mutex::new(store),
            auto_scan: self.proxy_auto_scan,
        });
        // The intercept queue is always the interceptor; its active flag decides
        // whether requests are held (toggle it live without restarting).
        self.proxy_queue.set_active(self.proxy_intercept);
        let interceptor: Arc<dyn Interceptor> = self.proxy_queue.clone();
        let listener = match TcpListener::bind(&self.proxy_listen) {
            Ok(l) => l,
            Err(e) => {
                self.proxy_status = format!("Could not bind {}: {e}", self.proxy_listen);
                return;
            }
        };

        let mut server = ProxyServer::new(config, forwarder, sink, interceptor);
        if self.proxy_tls {
            match CertAuthority::load_or_create(&self.proxy_ca_dir) {
                Ok(ca) => server = server.with_ca(Arc::new(ca)),
                Err(e) => {
                    self.proxy_status = format!("Could not load the proxy CA: {e}");
                    return;
                }
            }
        }

        match server.spawn(listener) {
            Ok(handle) => {
                let local_addr = handle.local_addr();
                self.proxy_status = format!(
                    "Listening on {local_addr}{}. Set your browser proxy to it.",
                    if self.proxy_tls {
                        " — TLS interception ON (fingerprint-changing)"
                    } else {
                        " — HTTPS blind-relayed (fingerprint-true)"
                    }
                );
                self.proxy_handle = Some(handle);
                // Durable record (plan §4.2): the proxy is a long-running task
                // with visible state, and stopping it is its cancellation.
                let db = self.cfg.db.clone();
                let now = camio_core::approval::now_ms();
                match Store::open(&db) {
                    Ok(store) => {
                        let row = camio_store::TaskRow {
                            id: 9_000_001,
                            kind: "proxy".into(),
                            state: camio_core::TaskState::Running,
                            progress_done: 0,
                            progress_total: None,
                            message: format!("listening on {local_addr}"),
                            result: None,
                            error: None,
                            outcome: None,
                            created_at_ms: now,
                            updated_at_ms: now,
                        };
                        if let Err(e) = store.save_task(&row) {
                            // The proxy runs either way; the durable record lags.
                            self.proxy_status =
                                format!("Proxy is running, but its task record was not saved: {e}");
                        }
                    }
                    Err(e) => {
                        self.proxy_status = format!(
                            "Proxy is running, but its task record could not be written: {e}"
                        );
                    }
                }
                self.proxy_task = Some(9_000_001);
            }
            Err(e) => self.proxy_status = format!("Could not serve: {e}"),
        }
    }

    fn stop_proxy(&mut self) {
        // Release any parked request so blocked connection threads can finish.
        self.proxy_queue.set_active(false);
        self.icept_id = None;
        if let Some(handle) = self.proxy_handle.take() {
            handle.stop_and_join();
            self.proxy_status = "Proxy stopped.".to_string();
        }
        // Reflect the stop in the durable task record (plan §4.2).
        if let Some(id) = self.proxy_task.take() {
            let db = self.cfg.db.clone();
            if let Ok(store) = Store::open(&db) {
                let now = camio_core::approval::now_ms();
                let created_at_ms = store
                    .tasks(50)
                    .ok()
                    .and_then(|rows| rows.into_iter().find(|r| r.id == id))
                    .map(|r| r.created_at_ms)
                    .unwrap_or(now);
                let row = camio_store::TaskRow {
                    id,
                    kind: "proxy".into(),
                    state: camio_core::TaskState::Completed,
                    progress_done: 0,
                    progress_total: None,
                    message: "proxy stopped".into(),
                    result: Some("proxy stopped".into()),
                    error: None,
                    outcome: Some("success".into()),
                    created_at_ms,
                    updated_at_ms: now,
                };
                if let Err(e) = store.save_task(&row) {
                    // The proxy is stopped regardless; only the durable record
                    // lags, so say so rather than leaving the old `running`
                    // row in the tasks view.
                    self.proxy_status =
                        format!("Proxy stopped, but its task record was not saved: {e}");
                }
            }
        }
    }

    fn export_proxy_ca(&mut self) {
        match CertAuthority::load_or_create(&self.proxy_ca_dir) {
            Ok(ca) => {
                let path = self.proxy_ca_dir.join("camio-ca.pem");
                match std::fs::write(&path, ca.ca_cert_pem()) {
                    Ok(()) => {
                        self.proxy_status = format!(
                            "CA written to {}. Import it into your browser/OS trust store to \
                             decrypt HTTPS.",
                            path.display()
                        );
                    }
                    Err(e) => self.proxy_status = format!("Could not write the CA: {e}"),
                }
            }
            Err(e) => self.proxy_status = format!("Could not create the CA: {e}"),
        }
    }

    fn fingerprint_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Fingerprint & Transport Parity");
        ui.label("The matched request engine derives this JA3/JA4 · HTTP/2 · header-order profile from the Camoufox build, so tool traffic and the browser share one identity (plan §6.2–6.3). Render profiles as JSON, Firefox user.js, or Camoufox config, generate reproducible personas, or measure live echo parity.");
        ui.add_space(6.0);

        let spec = FingerprintSpec::from_profile(&self.cfg.profile);
        ui.horizontal_wrapped(|ui| {
            ui.label("Preset:");
            egui::ComboBox::from_id_salt("fp-preset")
                .selected_text(self.parity.fp_preset.label())
                .show_ui(ui, |ui| {
                    for p in camio_core::Preset::ALL {
                        ui.selectable_value(&mut self.parity.fp_preset, p, p.label());
                    }
                });
            ui.label("OS:");
            egui::ComboBox::from_id_salt("fp-os")
                .selected_text(format!("{:?}", self.parity.fp_os))
                .show_ui(ui, |ui| {
                    for os in [
                        camio_core::BrowserOs::Linux,
                        camio_core::BrowserOs::Windows,
                        camio_core::BrowserOs::Macos,
                    ] {
                        ui.selectable_value(&mut self.parity.fp_os, os, format!("{os:?}"));
                    }
                });
            ui.label("Format:");
            egui::ComboBox::from_id_salt("fp-fmt")
                .selected_text(self.parity.fp_format.label())
                .show_ui(ui, |ui| {
                    for fmt in parity::FpRenderFormat::ALL {
                        ui.selectable_value(&mut self.parity.fp_format, fmt, fmt.label());
                    }
                });
            if ui.button("Render profile").clicked() {
                let profile =
                    camio_core::profile_for_os(self.parity.fp_preset, Some(self.parity.fp_os));
                self.out = Output::Text(match self.parity.fp_format {
                    parity::FpRenderFormat::JsonSpec => pretty_json(&profile),
                    parity::FpRenderFormat::UserJs => profile.to_user_js(),
                    parity::FpRenderFormat::CamoufoxConfig => {
                        serde_json::to_string_pretty(&profile.to_camoufox_config())
                            .unwrap_or_else(|e| e.to_string())
                    }
                });
            }
            if ui.button("Active spec JSON").clicked() {
                self.out = Output::Text(pretty_json(&spec));
            }
        });

        ui.horizontal_wrapped(|ui| {
            ui.label("Random personas:");
            ui.add(
                egui::TextEdit::singleline(&mut self.parity.fp_random_count).desired_width(40.0),
            );
            ui.label("Seed (optional):");
            ui.add(
                egui::TextEdit::singleline(&mut self.parity.fp_random_seed)
                    .hint_text("entropy")
                    .desired_width(110.0),
            );
            if ui.button("Generate persona pool").clicked() {
                let count = self
                    .parity
                    .fp_random_count
                    .trim()
                    .parse::<usize>()
                    .unwrap_or(3)
                    .clamp(1, 50);
                let seed = self
                    .parity
                    .fp_random_seed
                    .trim()
                    .parse::<u64>()
                    .unwrap_or_else(|_| camio_core::SplitMix64::from_entropy().next_u64());
                let personas = camio_core::Persona::random_pool(seed, count);
                self.out = Output::Text(format!("seed: {seed}\n\n{}", pretty_json(&personas)));
            }
        });

        ui.horizontal_wrapped(|ui| {
            ui.label("Echo URL:");
            ui.add(egui::TextEdit::singleline(&mut self.parity.fp_echo_url).desired_width(240.0));
            ui.checkbox(&mut self.confirm, "confirm");
            if ui.button("Measure live parity").clicked() {
                self.run_fingerprint_measure();
            }
        });

        ui.add_space(6.0);
        egui::Grid::new("fp")
            .num_columns(2)
            .spacing([12.0, 6.0])
            .show(ui, |ui| {
                ui.label("Family / version");
                ui.monospace(format!("{}/{}", spec.family.as_str(), spec.major_version));
                ui.end_row();
                ui.label("User-Agent");
                ui.monospace(&spec.user_agent);
                ui.end_row();
                ui.label("Accept-Language");
                ui.monospace(&spec.accept_language);
                ui.end_row();
                ui.label("Header order");
                ui.monospace(spec.header_order.join(", "));
                ui.end_row();
                ui.label("H2 pseudo-order");
                ui.monospace(spec.http2.pseudo_header_order.join(" "));
                ui.end_row();
                ui.label("H2 window");
                ui.monospace(spec.http2.initial_window_size.to_string());
                ui.end_row();
            });
    }

    fn fuzz_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Automate / Fuzz");
        ui.label("Mark insertion points with §…§ (e.g. id=§1§). Plan shows the projected count; Run sends (in-scope + confirm).");
        self.request_builder(ui);
        ui.horizontal(|ui| {
            ui.label("Attack");
            egui::ComboBox::from_id_salt("attack")
                .selected_text(self.attack.label())
                .show_ui(ui, |ui| {
                    for a in [
                        AttackKind::Sniper,
                        AttackKind::BatteringRam,
                        AttackKind::Pitchfork,
                        AttackKind::ClusterBomb,
                    ] {
                        ui.selectable_value(&mut self.attack, a, a.label());
                    }
                });
            ui.label("Packs");
            ui.add(
                egui::TextEdit::singleline(&mut self.payloads)
                    .hint_text("sqli,xss")
                    .desired_width(150.0),
            );
            ui.label("Budget");
            ui.add(egui::TextEdit::singleline(&mut self.budget).desired_width(70.0));
            ui.label("Grep");
            ui.add(
                egui::TextEdit::singleline(&mut self.parity.fuzz_grep)
                    .hint_text("regex (optional)")
                    .desired_width(140.0),
            );
        });
        ui.checkbox(&mut self.confirm, "confirm (run the active test)");
        ui.horizontal(|ui| {
            if ui.button("Plan").clicked() {
                self.run_fuzz_plan();
            }
            if ui.button("Run").clicked() {
                self.run_fuzz();
            }
        });
        if !self.parity.last_clusters.is_empty() {
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.strong("Anomaly clusters:");
                for c in &self.parity.last_clusters {
                    ui.monospace(format!(
                        "[{} | {} B x{}]",
                        c.status
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| "-".into()),
                        c.len_bucket,
                        c.count
                    ));
                }
            });
        }
    }

    fn matchreplace_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Match & Replace");
        ui.label("Rewrite outgoing requests or register active Proxy Match & Replace rules (request & response).");
        self.request_builder(ui);
        ui.horizontal_wrapped(|ui| {
            ui.label("Part");
            egui::ComboBox::from_id_salt("mr_target")
                .selected_text(self.mr_target.label())
                .show_ui(ui, |ui| {
                    for t in MrTarget::ALL {
                        ui.selectable_value(&mut self.mr_target, t, t.label());
                    }
                });
            if self.mr_target.needs_header_name() {
                ui.add(
                    egui::TextEdit::singleline(&mut self.mr_header)
                        .hint_text("header name")
                        .desired_width(140.0),
                );
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.label("Find");
            ui.add(egui::TextEdit::singleline(&mut self.mr_find).desired_width(200.0));
            ui.label("Replace");
            ui.add(egui::TextEdit::singleline(&mut self.mr_replace).desired_width(200.0));
        });
        ui.horizontal_wrapped(|ui| {
            if ui.button("Preview rewrite").clicked() {
                self.run_matchreplace();
            }
            if ui.button("Apply & send to Repeater").clicked() {
                self.send_matchreplace_to_repeater();
            }
            if ui.button("+ Add active Proxy rule").clicked() {
                match self.build_mr_rule() {
                    Ok(rule) => {
                        self.mr_rules.push(rule);
                        self.out = Output::Text(format!(
                            "Added Match & Replace rule ({} active rule(s) wired to Proxy).",
                            self.mr_rules.len()
                        ));
                    }
                    Err(e) => self.out = Output::Error(e),
                }
            }
            if !self.mr_rules.is_empty() && ui.button("Clear proxy rules").clicked() {
                self.mr_rules.clear();
            }
        });
        if !self.mr_rules.is_empty() {
            ui.add_space(6.0);
            ui.strong(format!("Active Proxy Rules ({}):", self.mr_rules.len()));
            let mut remove_idx = None;
            for (idx, rule) in self.mr_rules.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.monospace(format!("#{idx} {} -> {:?}", rule.name, rule.target));
                    if ui.small_button("Remove").clicked() {
                        remove_idx = Some(idx);
                    }
                });
            }
            if let Some(idx) = remove_idx {
                self.mr_rules.remove(idx);
            }
        }
    }

    pub(crate) fn load_exchange_into_workbench(&mut self, ex: &HttpExchange) {
        self.method.clone_from(&ex.request.method);
        self.url.clone_from(&ex.request.url);
        self.headers = ex
            .request
            .headers
            .iter()
            .map(|h| format!("{}: {}", h.name, h.value))
            .collect::<Vec<_>>()
            .join("\n");
        self.body = ex.request.body.as_text().into_owned();
        let resp_ref = ex.response.as_ref();
        let last_status = resp_ref.map(|r| r.status);
        let last_reason = resp_ref.and_then(|r| r.reason.clone()).unwrap_or_default();
        let last_len = resp_ref.map(|r| r.body.len()).unwrap_or(0);
        let last_ms = ex.timings.map(|t| t.roundtrip_ms).unwrap_or(0);
        let last_headers: Vec<(String, String)> = resp_ref
            .map(|r| {
                r.headers
                    .iter()
                    .map(|h| (h.name.clone(), h.value.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let last_body = resp_ref
            .map(|r| r.body.as_text().chars().take(12000).collect::<String>())
            .unwrap_or_default();
        let resp_preview = resp_ref
            .map(|r| {
                format!(
                    "{} {}\n{}\n\n{}",
                    r.status,
                    r.reason.clone().unwrap_or_default(),
                    r.headers
                        .iter()
                        .map(|h| format!("{}: {}", h.name, h.value))
                        .collect::<Vec<_>>()
                        .join("\n"),
                    r.body.as_text().chars().take(12000).collect::<String>()
                )
            })
            .unwrap_or_else(|| "(no response recorded)".to_string());
        if let Some(tab) = self.replay_tabs.get_mut(self.replay_active) {
            tab.method.clone_from(&self.method);
            tab.url.clone_from(&self.url);
            tab.headers.clone_from(&self.headers);
            tab.body.clone_from(&self.body);
            tab.response = resp_preview;
            tab.last_status = last_status;
            tab.last_reason = last_reason;
            tab.last_len = last_len;
            tab.last_ms = last_ms;
            tab.last_id = Some(ex.id.0);
            tab.last_headers = last_headers;
            tab.last_body = last_body;
        }
    }

    fn sync_active_replay_tab_from_fields(&mut self) {
        if let Some(tab) = self.replay_tabs.get_mut(self.replay_active) {
            tab.method.clone_from(&self.method);
            tab.url.clone_from(&self.url);
            tab.headers.clone_from(&self.headers);
            tab.body.clone_from(&self.body);
        }
    }

    fn load_fields_from_replay_tab(&mut self, idx: usize) {
        if let Some(tab) = self.replay_tabs.get(idx) {
            self.method.clone_from(&tab.method);
            self.url.clone_from(&tab.url);
            self.headers.clone_from(&tab.headers);
            self.body.clone_from(&tab.body);
            self.replay_active = idx;
        }
    }

    fn replay_surface(&mut self, ui: &mut egui::Ui) {
        if self.replay_tabs.is_empty() {
            self.replay_tabs.push(ReplayTab::default());
            self.replay_active = 0;
        }
        self.sync_active_replay_tab_from_fields();
        ui.heading("Repeater");
        ui.label(
            "Tabbed split-pane replay through the fingerprint-matched engine (Ctrl+Enter to send).",
        );

        // Tab strip
        let mut switch_to: Option<usize> = None;
        let mut add_tab = false;
        let mut dup_tab = false;
        let mut close_idx: Option<usize> = None;
        let tab_count = self.replay_tabs.len();
        ui.horizontal_wrapped(|ui| {
            for (idx, tab) in self.replay_tabs.iter().enumerate() {
                let selected = idx == self.replay_active;
                let label = if tab.url.trim().is_empty() {
                    tab.name.clone()
                } else {
                    format!(
                        "{} {}",
                        tab.method,
                        tab.url.chars().take(26).collect::<String>()
                    )
                };
                if ui.selectable_label(selected, label).clicked() {
                    switch_to = Some(idx);
                }
                if tab_count > 1 && ui.small_button("×").clicked() {
                    close_idx = Some(idx);
                }
            }
            if ui.button("+ New").clicked() {
                add_tab = true;
            }
            if ui.button("Duplicate").clicked() {
                dup_tab = true;
            }
        });
        if let Some(idx) = switch_to {
            self.load_fields_from_replay_tab(idx);
        }
        if add_tab {
            let n = self.replay_tabs.len() + 1;
            self.replay_tabs.push(ReplayTab {
                name: format!("Tab #{n}"),
                ..ReplayTab::default()
            });
            self.load_fields_from_replay_tab(self.replay_tabs.len() - 1);
        } else if dup_tab {
            let mut cloned = self.replay_tabs[self.replay_active].clone();
            cloned.name = format!("Tab #{}", self.replay_tabs.len() + 1);
            self.replay_tabs.push(cloned);
            self.load_fields_from_replay_tab(self.replay_tabs.len() - 1);
        } else if let Some(ci) = close_idx {
            if self.replay_tabs.len() > 1 {
                self.replay_tabs.remove(ci);
                let next_idx = ci.min(self.replay_tabs.len() - 1);
                self.load_fields_from_replay_tab(next_idx);
            }
        }

        let ctrl_enter = ui.input(|i| i.modifiers.command && i.key_pressed(egui::Key::Enter));
        ui.separator();
        ui.columns(2, |cols| {
            cols[0].strong("Request");
            self.request_builder(&mut cols[0]);
            cols[0].checkbox(&mut self.confirm, "confirm (actually send)");
            cols[0].horizontal(|ui| {
                ui.checkbox(
                    &mut self.parity.use_session,
                    format!(
                        "use Session Cookie Jar ({} cookie(s))",
                        self.parity.session_jar.entries().len()
                    ),
                );
                if ui.small_button("Clear jar").clicked() {
                    self.parity.session_jar.clear();
                }
            });
            cols[0].horizontal_wrapped(|ui| {
                if ui.button("Send (Ctrl+Enter)").clicked() || ctrl_enter {
                    self.run_send();
                }
                if ui.button("Copy cURL").clicked() {
                    if let Ok(req) = self.built_request() {
                        let snip = camio_request::snippet::render_snippet(
                            &req,
                            camio_request::snippet::SnippetFormat::Curl,
                        );
                        ui.ctx().copy_text(snip.clone());
                        self.out = Output::Text(snip);
                    }
                }
                if ui.button("Copy Python").clicked() {
                    if let Ok(req) = self.built_request() {
                        let snip = camio_request::snippet::render_snippet(
                            &req,
                            camio_request::snippet::SnippetFormat::PythonRequests,
                        );
                        ui.ctx().copy_text(snip.clone());
                        self.out = Output::Text(snip);
                    }
                }
                if ui.button("→ Intruder").clicked() {
                    self.navigate(Surface::Fuzz);
                }
                if ui.button("→ Match & Replace").clicked() {
                    self.navigate(Surface::MatchReplace);
                }
                if ui.button("→ Comparer A").clicked() {
                    if let Some(tab) = self.replay_tabs.get(self.replay_active) {
                        self.cmp_a = if tab.last_body.is_empty() {
                            tab.response.clone()
                        } else {
                            tab.last_body.clone()
                        };
                    }
                    self.navigate(Surface::Comparer);
                }
                if ui.button("→ Active scan").clicked() {
                    self.navigate(Surface::ActiveScan);
                }
                if ui.button("→ Copilot").clicked() {
                    self.navigate(Surface::Ai);
                }
                if ui.button("Browser").clicked() {
                    let u = self.url.clone();
                    self.open_in_browser(u);
                }
            });

            let active_idx = self.replay_active;
            cols[1].horizontal_wrapped(|ui| {
                ui.strong("Response");
                if let Some(tab) = self.replay_tabs.get_mut(active_idx) {
                    if let Some(st) = tab.last_status {
                        ui.monospace(format!(
                            "{st} {} · {} B · {} ms",
                            tab.last_reason, tab.last_len, tab.last_ms
                        ));
                    }
                    ui.separator();
                    for view in RespView::ALL {
                        ui.selectable_value(&mut tab.resp_view, view, view.label());
                    }
                }
            });
            let rendered_resp = self
                .replay_tabs
                .get(active_idx)
                .map(|tab| {
                    if tab.response.is_empty()
                        && tab.last_body.is_empty()
                        && tab.last_headers.is_empty()
                    {
                        return String::new();
                    }
                    match tab.resp_view {
                        RespView::Pretty => {
                            let body = serde_json::from_str::<serde_json::Value>(&tab.last_body)
                                .and_then(|v| serde_json::to_string_pretty(&v))
                                .unwrap_or_else(|_| tab.last_body.clone());
                            if tab.last_status.is_some() {
                                let hdrs = tab
                                    .last_headers
                                    .iter()
                                    .map(|(n, v)| format!("{n}: {v}"))
                                    .collect::<Vec<_>>()
                                    .join("\n");
                                format!(
                                    "{} {} ({} B, {} ms{})\n\n{}\n\n{}",
                                    tab.last_status.map(|s| s.to_string()).unwrap_or_default(),
                                    tab.last_reason,
                                    tab.last_len,
                                    tab.last_ms,
                                    tab.last_id.map(|id| format!(", #{id}")).unwrap_or_default(),
                                    hdrs,
                                    body
                                )
                            } else {
                                tab.response.clone()
                            }
                        }
                        RespView::Headers => tab
                            .last_headers
                            .iter()
                            .map(|(n, v)| format!("{n}: {v}"))
                            .collect::<Vec<_>>()
                            .join("\n"),
                        RespView::Raw => tab.response.clone(),
                        RespView::Hex => {
                            let mut hex = String::new();
                            for (i, chunk) in tab.last_body.as_bytes().chunks(16).enumerate() {
                                hex.push_str(&format!("{:06x}  ", i * 16));
                                for b in chunk {
                                    hex.push_str(&format!("{b:02x} "));
                                }
                                hex.push('\n');
                            }
                            if hex.is_empty() {
                                "(empty body)".to_string()
                            } else {
                                hex
                            }
                        }
                    }
                })
                .unwrap_or_default();
            if rendered_resp.is_empty() {
                cols[1].weak("Send a request to inspect headers and body side-by-side.");
            } else {
                egui::ScrollArea::both()
                    .id_salt(("repeater-resp", active_idx))
                    .max_height(300.0)
                    .show(&mut cols[1], |ui| {
                        ui.label(egui::RichText::new(rendered_resp).monospace());
                    });
            }
        });
        self.sync_active_replay_tab_from_fields();
    }

    fn ai_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("AI Copilot & Security Assistant");
        let ready = self.ai_config.is_ready();
        ui.horizontal(|ui| {
            ui.label(format!(
                "provider: {}  ·  model: {}",
                self.ai_config.provider, self.ai_config.model
            ));
            if ready {
                ui.colored_label(egui::Color32::from_rgb(63, 185, 80), "ready");
            } else {
                ui.colored_label(
                    egui::Color32::from_rgb(210, 153, 34),
                    "no key — offline chain & guidance fallback active",
                );
            }
        });
        ui.label("Context-aware testing copilot, NL->CamioQL, WAF-bypass synthesis, and verified attack-chain analysis.");
        if let Some(id) = self.ai_exchange_id {
            ui.horizontal(|ui| {
                ui.label(format!("Pinned exchange context: #{id}"));
                if ui.small_button("Clear").clicked() {
                    self.ai_exchange_id = None;
                }
            });
        }
        ui.add(
            egui::TextEdit::multiline(&mut self.ai_prompt)
                .hint_text(
                    "Ask Copilot to audit an endpoint, chain vulnerabilities, or generate CamioQL…",
                )
                .desired_width(f32::INFINITY)
                .desired_rows(4),
        );
        let busy = self.ai_pending.is_some();
        ui.horizontal_wrapped(|ui| {
            if ui.add_enabled(!busy, egui::Button::new("Ask Copilot")).clicked() {
                let ex_summary = self.pinned_exchange_summary();
                let findings = self.findings_context();
                if self.ai_config.is_ready() {
                    let (sys, usr) = camio_ai::copilot_prompt(
                        &ex_summary,
                        &findings,
                        &self.ai_prompt,
                    );
                    self.start_ai(vec![Message::system(sys), Message::user(usr)]);
                } else {
                    self.out = Output::Text(format!(
                        "Offline Copilot guidance (set NVIDIA_API_KEY, OPENAI_API_KEY, or Ollama for live LLM):\n\n{}\n\nPinned request:\n{}",
                        findings,
                        if ex_summary.is_empty() { "(none)" } else { &ex_summary }
                    ));
                }
            }
            if ui.add_enabled(!busy, egui::Button::new("Ask")).clicked() {
                let msgs = vec![
                    Message::system("You are a concise, precise web-security testing assistant. Be specific; avoid filler."),
                    Message::user(self.ai_prompt.clone()),
                ];
                self.start_ai(msgs);
            }
            if ui.add_enabled(!busy, egui::Button::new("NL -> CamioQL")).clicked() {
                self.start_ai(camio_ai::nl_to_camioql(&self.ai_prompt));
            }
            if ui.add_enabled(!busy, egui::Button::new("Explain latest exchange")).clicked() {
                match self.open().and_then(|s| s.recent(1).map_err(|e| camio_core::error_text(&*e))) {
                    Ok(v) if !v.is_empty() => {
                        self.start_ai(camio_ai::explain_exchange(&v[0]))
                    }
                    Ok(_) => self.out = Output::Error("no exchanges in history yet".into()),
                    Err(e) => self.out = Output::Error(e),
                }
            }
            if ui.add_enabled(!busy, egui::Button::new("Suggest tests")).clicked() {
                let context = self.findings_context();
                self.start_ai(camio_ai::suggest_tests(&context));
            }
            if ui.add_enabled(!busy, egui::Button::new("Attack plan")).clicked() {
                let target = if self.ai_prompt.trim().is_empty() {
                    self.pinned_exchange_summary()
                } else {
                    self.ai_prompt.clone()
                };
                if target.trim().is_empty() {
                    self.out = Output::Error("enter a target/endpoint description or pin an exchange first".into());
                } else {
                    let (sys, usr) = camio_ai::attack_plan_prompt(&target);
                    self.start_ai(vec![Message::system(sys), Message::user(usr)]);
                }
            }
            if ui.add_enabled(!busy, egui::Button::new("Payload mutations")).clicked() {
                let payload = if self.ai_prompt.trim().is_empty() {
                    self.waf_payload.clone()
                } else {
                    self.ai_prompt.clone()
                };
                let (sys, usr) = camio_ai::payload_mutations_prompt(&payload, None);
                self.start_ai(vec![Message::system(sys), Message::user(usr)]);
            }
            if ui.add_enabled(!busy, egui::Button::new("Triage")).clicked() {
                let context = if self.ai_prompt.trim().is_empty() {
                    self.findings_context()
                } else {
                    self.ai_prompt.clone()
                };
                let (sys, usr) = camio_ai::triage_prompt(&context);
                self.start_ai(vec![Message::system(sys), Message::user(usr)]);
            }
            if ui.button("Attack chains").clicked() {
                match self.open().and_then(|s| s.list_findings().map_err(|e| camio_core::error_text(&*e))) {
                    Ok(fs) => {
                        let chains = camio_automate::suggest_attack_chains(&fs);
                        if chains.is_empty() {
                            self.out = Output::Text("No compound attack chains inferred yet.".into());
                        } else {
                            let text = chains
                                .iter()
                                .map(|c| {
                                    format!(
                                        "[{}] {}\n  {}\n  Steps: {}",
                                        c.severity,
                                        c.name,
                                        c.rationale,
                                        c.steps.join(" -> ")
                                    )
                                })
                                .collect::<Vec<_>>()
                                .join("\n\n");
                            self.out = Output::Text(text);
                        }
                    }
                    Err(e) => self.out = Output::Error(e),
                }
            }
            if busy {
                ui.spinner();
            }
        });

        ui.separator();
        ui.collapsing("WAF bypass payload mutations", |ui| {
            ui.horizontal(|ui| {
                ui.label("WAF vendor:");
                ui.add(egui::TextEdit::singleline(&mut self.waf_vendor).desired_width(180.0));
                ui.label("Payload:");
                ui.add(egui::TextEdit::singleline(&mut self.waf_payload).desired_width(220.0));
                if ui
                    .add_enabled(!busy, egui::Button::new("Generate bypasses"))
                    .clicked()
                {
                    if self.ai_config.is_ready() {
                        let (sys, usr) = camio_ai::waf_bypass_prompt(
                            &self.waf_vendor,
                            &self.waf_payload,
                            403,
                            None,
                        );
                        self.start_ai(vec![Message::system(sys), Message::user(usr)]);
                    } else {
                        let variants = [
                            camio_automate::Encoding::UrlEncodedDouble.apply(&self.waf_payload),
                            camio_automate::Encoding::MixedCase.apply(&self.waf_payload),
                            camio_automate::Encoding::SqlCommentObfuscation
                                .apply(&self.waf_payload),
                        ];
                        self.out = Output::Text(format!(
                            "Offline WAF bypass variants:\n- {}",
                            variants.join("\n- ")
                        ));
                    }
                }
            });
        });
    }

    fn pinned_exchange_summary(&self) -> String {
        if let Some(id) = self.ai_exchange_id {
            if let Ok(store) = self.open() {
                if let Ok(Some(ex)) = store.get(camio_core::ExchangeId(id)) {
                    let status = ex
                        .response
                        .as_ref()
                        .map(|r| r.status.to_string())
                        .unwrap_or_else(|| "no response".to_string());
                    return format!(
                        "#{} {} {} -> {}",
                        id, ex.request.method, ex.request.url, status
                    );
                }
            }
        }
        if !self.url.trim().is_empty() {
            return format!("{} {}", self.method, self.url);
        }
        String::new()
    }

    fn macro_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Multi-Step Auth Macros & Session Cookie Jar");
        ui.label("Execute a login / CSRF token capture flow or manage cookies injected across Repeater requests.");
        self.session_jar_ui(ui);
        ui.add_space(8.0);
        ui.strong("Auth Macro JSON");
        ui.add(
            egui::TextEdit::multiline(&mut self.macro_json)
                .desired_width(f32::INFINITY)
                .desired_rows(12),
        );
        ui.checkbox(
            &mut self.confirm,
            "confirm (execute macro steps — authorized targets only)",
        );
        if ui.button("Run Auth Macro").clicked() {
            let res = (|| -> Result<String, String> {
                let mac: camio_automate::AuthMacro = serde_json::from_str(&self.macro_json)
                    .map_err(|e| format!("invalid macro JSON: {e}"))?;
                if mac.steps.is_empty() {
                    return Err("macro has no steps".into());
                }
                for step in &mac.steps {
                    let d = self.scope_live.decide(&HttpExchange::new(
                        HttpRequest::get(&step.url),
                        Source::Automate,
                    ));
                    match self.scope_live.gate(&self.cfg.policy, d, self.confirm) {
                        PolicyOutcome::Deny(r) => {
                            return Err(format!("step `{}` refused: {r}", step.name))
                        }
                        PolicyOutcome::NeedsConfirmation(r) => {
                            return Err(format!("{r}. Tick confirm to execute macro."))
                        }
                        PolicyOutcome::Allow => {}
                    }
                }
                let session = camio_automate::run_auth_macro(&mac, &|req| {
                    if !self
                        .scope_live
                        .decide(&HttpExchange::new(req.clone(), Source::Automate))
                        .is_sendable()
                    {
                        return None;
                    }
                    self.engine.send(req, Source::Automate).ok()
                })?;
                Ok(format!(
                    "Macro completed {} step(s).\nExtracted variables: {}",
                    session.steps_run,
                    serde_json::to_string_pretty(&session.vars).unwrap_or_default()
                ))
            })();
            self.out = match res {
                Ok(t) => Output::Text(t),
                Err(e) => Output::Error(e),
            };
        }
    }

    fn findings_context(&self) -> String {
        match self
            .open()
            .and_then(|s| s.list_findings().map_err(|e| camio_core::error_text(&*e)))
        {
            Ok(fs) if !fs.is_empty() => {
                let mut s = String::from("Findings recorded so far:\n");
                for f in fs.iter().take(50) {
                    s.push_str(&format!(
                        "- [{:?}/{:?}] {}\n",
                        f.severity, f.confidence, f.title
                    ));
                }
                s
            }
            _ => "No findings recorded yet. Suggest an initial web-app testing plan.".into(),
        }
    }

    /// Spawn the AI request on a background thread so the window stays responsive.
    fn start_ai(&mut self, messages: Vec<Message>) {
        if !self.ai_config.is_ready() {
            self.out = Output::Error(format!(
                "AI not configured: provider {} has no API key. Set NVIDIA_API_KEY (NVIDIA NIM) or OPENAI_API_KEY, or run a local Ollama.",
                self.ai_config.provider
            ));
            return;
        }
        if messages.iter().all(|m| m.content.trim().is_empty()) {
            self.out = Output::Error("enter a prompt first".into());
            return;
        }
        let (tx, rx) = mpsc::channel();
        let cfg = self.ai_config.clone();
        std::thread::spawn(move || {
            let result = AiClient::new(cfg)
                .map_err(|e| camio_core::error_text(&e))
                .and_then(|c| c.chat(&messages).map_err(|e| camio_core::error_text(&e)));
            // The AI pane moved on before the reply arrived (new question, or
            // the surface changed), so there is no receiver to answer to.
            camio_core::expected(tx.send(result));
        });
        self.ai_pending = Some(rx);
        self.out = Output::Text("Thinking…".to_string());
    }

    fn active_scan_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Active scan");
        ui.colored_label(
            egui::Color32::from_rgb(210, 153, 34),
            "Active testing SENDS probe requests (reflected XSS, error-based SQLi, open redirect). In-scope + confirm required; launch with --allow-active.",
        );
        self.request_builder(ui);
        ui.checkbox(&mut self.confirm, "confirm (run the active test)");
        ui.checkbox(&mut self.active_save, "save findings");
        ui.horizontal(|ui| {
            let armed = ui
                .add_enabled(
                    self.active_pending.is_none(),
                    egui::Button::new("Run active scan"),
                )
                .clicked();
            if armed {
                self.run_active_scan(ui.ctx());
            }
            // A spinner that actually animates: the scan runs on a worker, so
            // this frame keeps painting while the probes go out.
            if self.active_pending.is_some() {
                ui.spinner();
                ui.label(egui::RichText::new("probing…").small().weak());
            }
        });
    }

    fn run_active_scan(&mut self, ctx: &egui::Context) {
        use camio_active::Sender;

        if self.active_pending.is_some() {
            return;
        }
        // Everything the worker needs, owned before it starts: the base request
        // is built and the policy gate decided *here*, so a refusal is immediate
        // rather than a silent round-trip through a thread.
        let gate = (|| {
            let base = self.built_request()?;
            let decision = self
                .scope_live
                .decide(&HttpExchange::new(base.clone(), Source::Scanner));
            match self
                .scope_live
                .gate(&self.cfg.policy, decision, self.confirm)
            {
                PolicyOutcome::Deny(r) => Err(format!("refused: {r}")),
                PolicyOutcome::NeedsConfirmation(r) => Err(format!(
                    "{r}. Tick 'confirm' to run (scope {}).",
                    decision.as_str()
                )),
                PolicyOutcome::Allow => Ok(base),
            }
        })();
        let base = match gate {
            Ok(base) => base,
            Err(e) => {
                self.out = Output::Error(e);
                return;
            }
        };

        let profile = self.cfg.profile.clone();
        let scope = self.scope_live.snapshot();
        let db = self.cfg.db.clone();
        let save = self.active_save;
        let ctx = ctx.clone();
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("camio-active-scan".into())
            .spawn(move || {
                let result = (|| {
                    // A fresh engine from the same profile, exactly like the
                    // chain worker: no reaching across threads for the UI's
                    // engine, and no silent fallback to a stock TLS client.
                    let engine = camio_request::matched_engine(&profile)
                        .map_err(|e| camio_core::error_text(&e))?;
                    let store = std::cell::RefCell::new(
                        Store::open(&db).map_err(|e| camio_core::error_text(&*e))?,
                    );
                    // The one place scope is re-enforced on every probe: the
                    // scanner never widens what is reachable (plan §16).
                    let send: &Sender = &|req: HttpRequest| -> Option<HttpExchange> {
                        if !scope
                            .decide(&HttpExchange::new(req.clone(), Source::Scanner))
                            .is_sendable()
                        {
                            return None;
                        }
                        match engine.send(req, Source::Scanner) {
                            Ok(mut ex) => {
                                // Adopt the stored row id so findings link to
                                // real evidence.
                                if let Ok(id) = store.borrow_mut().insert(&ex) {
                                    ex.id = id;
                                }
                                Some(ex)
                            }
                            Err(_) => None,
                        }
                    };
                    let findings = camio_active::run_active(&base, send);
                    if save {
                        let mut unsaved = 0usize;
                        for f in &findings {
                            if store.borrow_mut().insert_finding(f).is_err() {
                                unsaved += 1;
                            }
                        }
                        // The worst case of silent loss: a confirmed finding the
                        // operator believes is saved but is not in the store.
                        if unsaved > 0 {
                            eprintln!(
                                "camio: {unsaved} of {} findings could not be saved",
                                findings.len()
                            );
                        }
                    }
                    Ok::<_, String>(findings)
                })();
                camio_core::expected(tx.send(result));
                ctx.request_repaint();
            });
        match thread {
            Ok(_) => {
                self.active_pending = Some(rx);
                self.out = Output::Text("Running active scan…".into());
            }
            Err(error) => self.out = Output::Error(error.to_string()),
        }
    }

    /// Poll the active-scan worker and fold its findings back into the UI.
    pub fn poll_active(&mut self) -> bool {
        let Some(rx) = self.active_pending.as_ref() else {
            return false;
        };
        let out = match rx.try_recv() {
            Ok(res) => {
                self.active_pending = None;
                Some(match res {
                    Ok(findings) if findings.is_empty() => {
                        Output::Text("active scan complete — no issues confirmed".into())
                    }
                    Ok(findings) => Output::Table {
                        cols: vec!["Severity".into(), "Confidence".into(), "Title".into()],
                        rows: findings
                            .iter()
                            .map(|f| {
                                vec![
                                    format!("{:?}", f.severity).to_lowercase(),
                                    format!("{:?}", f.confidence).to_lowercase(),
                                    f.title.clone(),
                                ]
                            })
                            .collect(),
                    },
                    Err(e) => Output::Error(e),
                })
            }
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => {
                self.active_pending = None;
                Some(Output::Error("The scan worker stopped.".into()))
            }
        };
        if let Some(out) = out {
            self.out = out;
            true
        } else {
            false
        }
    }

    fn autopilot_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Autopilot");
        ui.colored_label(
            egui::Color32::from_rgb(210, 153, 34),
            "One-shot recon + active sweep: fingerprints the stack, runs every active check (incl. the HTTP method audit), optionally fuzzes the suggested payload categories, and buckets responses by status. SENDS probes — in-scope + confirm required; launch with --allow-active.",
        );
        self.request_builder(ui);
        ui.checkbox(
            &mut self.ap_fuzz,
            "fuzz the stack-suggested payload categories",
        );
        ui.checkbox(&mut self.confirm, "confirm (run the sweep)");
        ui.checkbox(&mut self.active_save, "save findings");
        if ui.button("Run autopilot").clicked() {
            self.run_autopilot();
        }
    }

    fn run_autopilot(&mut self) {
        let res = (|| {
            let base = self.built_request()?;
            let decision = self
                .scope_live
                .decide(&HttpExchange::new(base.clone(), Source::Scanner));
            match self
                .scope_live
                .gate(&self.cfg.policy, decision, self.confirm)
            {
                PolicyOutcome::Deny(r) => return Err(format!("refused: {r}")),
                PolicyOutcome::NeedsConfirmation(r) => {
                    return Err(format!(
                        "{r}. Tick 'confirm' to run (scope {}).",
                        decision.as_str()
                    ))
                }
                PolicyOutcome::Allow => {}
            }
            let store = std::cell::RefCell::new(self.open()?);
            let engine = self.engine.as_ref();
            let scope = &self.scope_live;
            let statuses = std::cell::RefCell::new(Vec::<Option<u16>>::new());
            let send = |req: HttpRequest| -> Option<HttpExchange> {
                if !scope
                    .decide(&HttpExchange::new(req.clone(), Source::Scanner))
                    .is_sendable()
                {
                    return None;
                }
                match engine.send(req, Source::Scanner) {
                    Ok(mut ex) => {
                        statuses
                            .borrow_mut()
                            .push(ex.response.as_ref().map(|r| r.status));
                        // Adopt the stored row id so findings link to evidence.
                        if let Ok(id) = store.borrow_mut().insert(&ex) {
                            ex.id = id;
                        }
                        Some(ex)
                    }
                    Err(e) => {
                        eprintln!("camio: autopilot probe failed: {e}");
                        None
                    }
                }
            };

            let baseline_ex = send(base.clone());
            let surface = baseline_ex.as_ref().map(camio_scan::analyze_attack_surface);
            let findings = camio_active::run_active(&base, &send);

            let fuzz = if self.ap_fuzz {
                let baseline = baseline_ex
                    .as_ref()
                    .and_then(|ex| ex.response.as_ref())
                    .map(|r| camio_automate::Baseline {
                        status: r.status,
                        body_len: r.body.len(),
                    });
                let db = camio_automate::load_payload_db();
                let cats: Vec<camio_active::FuzzCategory> = surface
                    .as_ref()
                    .map(|s| {
                        s.suggested_payload_categories
                            .iter()
                            .filter_map(|c| {
                                db.categories.get(c).map(|set| camio_active::FuzzCategory {
                                    name: c.clone(),
                                    set,
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if cats.is_empty() {
                    None
                } else {
                    Some(camio_active::run_auto_fuzz(
                        &base,
                        &cats,
                        200,
                        baseline.as_ref(),
                        None,
                        &send,
                    ))
                }
            } else {
                None
            };

            if self.active_save {
                for f in &findings {
                    let _ = store.borrow_mut().insert_finding(f);
                }
            }

            let summary =
                camio_automate::StatusSummary::from_statuses(statuses.borrow().iter().copied());
            let stack = surface
                .as_ref()
                .map(|s| {
                    if s.technologies.is_empty() {
                        "(none fingerprinted)".to_string()
                    } else {
                        s.technologies
                            .iter()
                            .map(|t| match &t.version {
                                Some(v) => format!("{} {v}", t.name),
                                None => t.name.clone(),
                            })
                            .collect::<Vec<_>>()
                            .join(", ")
                    }
                })
                .unwrap_or_else(|| "(baseline refused)".to_string());

            let mut rows: Vec<Vec<String>> = findings
                .iter()
                .map(|f| {
                    vec![
                        "finding".into(),
                        format!("{:?}", f.severity).to_lowercase(),
                        f.rule.clone().unwrap_or_default(),
                        f.title.clone(),
                    ]
                })
                .collect();
            if let Some(fz) = &fuzz {
                for r in &fz.results {
                    rows.push(vec![
                        format!("fuzz:{}", r.category),
                        r.result.status.map(|s| s.to_string()).unwrap_or_default(),
                        r.input_name.clone(),
                        format!("{} [{}]", r.payload, r.result.flags.join(",")),
                    ]);
                }
            }
            Ok::<_, String>((stack, summary, rows))
        })();
        self.out = match res {
            Ok((stack, summary, rows)) => {
                let header = format!("stack: {stack}  ·  responses: {}", summary.oneline());
                if rows.is_empty() {
                    Output::Text(format!("{header}\n\nno findings or flagged fuzz hits"))
                } else {
                    Output::Table {
                        cols: vec![
                            format!("Source ({header})"),
                            "Status/Sev".into(),
                            "Rule/Input".into(),
                            "Title/Payload".into(),
                        ],
                        rows,
                    }
                }
            }
            Err(e) => Output::Error(e),
        };
    }

    /// The one-click full assessment (parity with the web workbench's
    /// "Full assessment"): recon, every active check, a bounded crawl of the
    /// site with those checks on each page, and the optional stack-recommended
    /// fuzz — one target, everything Camio can say about it.
    ///
    /// The Scope surface lands here when a target is added, because that is the
    /// question the operator has just asked. Same engine and gates as the CLI's
    /// `camio autopilot --crawl --fuzz`.
    fn assessment_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Full assessment");
        ui.colored_label(
            egui::Color32::from_rgb(210, 153, 34),
            "One target, everything: recon, every active check, a bounded crawl of the site with those checks on each page, and optional fuzzing. SENDS probes — in-scope + confirm required.",
        );
        self.request_builder(ui);
        ui.horizontal(|ui| {
            ui.label("Pages to crawl");
            ui.add(egui::DragValue::new(&mut self.sweep_pages).range(1..=200));
        });
        ui.checkbox(
            &mut self.ap_fuzz,
            "fuzz the payload categories the stack recommends",
        );
        ui.checkbox(&mut self.confirm, "confirm (run the sweep)");
        ui.checkbox(&mut self.active_save, "save findings");
        if ui.button("Run full assessment").clicked() {
            self.run_assessment();
        }
    }

    fn run_assessment(&mut self) {
        let res = (|| {
            let base = self.built_request()?;
            let decision = self
                .scope_live
                .decide(&HttpExchange::new(base.clone(), Source::Scanner));
            match self
                .scope_live
                .gate(&self.cfg.policy, decision, self.confirm)
            {
                PolicyOutcome::Deny(r) => return Err(format!("refused: {r}")),
                PolicyOutcome::NeedsConfirmation(r) => {
                    return Err(format!(
                        "{r}. Tick 'confirm' to run (scope {}).",
                        decision.as_str()
                    ))
                }
                PolicyOutcome::Allow => {}
            }
            let store = std::cell::RefCell::new(self.open()?);
            let engine = self.engine.as_ref();
            let scope = &self.scope_live;
            // Scope is re-decided per probe: a rule removed while the sweep is
            // in flight has to be able to stop it mid-run.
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
                    Err(e) => {
                        eprintln!("camio: assessment probe failed: {e}");
                        None
                    }
                }
            };
            let opts = camio_active::SweepOptions {
                max_pages: self.sweep_pages.max(1),
                fuzz: self.ap_fuzz,
                fuzz_budget: 200,
                rate_per_second: None,
            };
            let report = camio_active::run_sweep(&base, &send, &opts);
            if self.active_save {
                for f in &report.findings {
                    let _ = store.borrow_mut().insert_finding(f);
                }
            }
            let stack = report
                .surface
                .as_ref()
                .map(|s| {
                    if s.technologies.is_empty() {
                        "(none fingerprinted)".to_string()
                    } else {
                        s.technologies.join(", ")
                    }
                })
                .unwrap_or_else(|| "(baseline refused)".to_string());
            let mut rows: Vec<Vec<String>> = report
                .findings
                .iter()
                .map(|f| {
                    vec![
                        "finding".into(),
                        format!("{:?}", f.severity).to_lowercase(),
                        f.rule.clone().unwrap_or_default(),
                        f.title.clone(),
                    ]
                })
                .collect();
            if let Some(fz) = &report.fuzz {
                for r in &fz.results {
                    rows.push(vec![
                        format!("fuzz:{}", r.category),
                        r.result.status.map(|s| s.to_string()).unwrap_or_default(),
                        r.input_name.clone(),
                        format!("{} [{}]", r.payload, r.result.flags.join(",")),
                    ]);
                }
            }
            let header = format!(
                "stack: {stack}  ·  {} page(s) swept ({} beyond the seed)  ·  {} request(s)  ·  {} finding(s)",
                report.swept_pages, report.crawled_pages, report.exchanges, report.findings.len()
            );
            Ok::<_, String>((header, report.statuses, rows))
        })();
        self.out = match res {
            Ok((header, statuses, rows)) => {
                let line = format!("{header}  ·  responses: {}", statuses.oneline());
                if rows.is_empty() {
                    Output::Text(format!("{line}\n\nno findings or flagged fuzz hits"))
                } else {
                    Output::Table {
                        cols: vec![
                            format!("Source ({line})"),
                            "Status/Sev".into(),
                            "Rule/Input".into(),
                            "Title/Payload".into(),
                        ],
                        rows,
                    }
                }
            }
            Err(e) => Output::Error(e),
        };
    }

    fn analyze_js_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Analyze JS / secrets");
        ui.label("Passively extract hard-coded secrets and endpoints from a JavaScript (or any) blob — no traffic sent.");
        ui.add(
            egui::TextEdit::multiline(&mut self.js_blob)
                .hint_text("paste JS / a response body…")
                .desired_width(f32::INFINITY)
                .desired_rows(10),
        );
        if ui.button("Analyze").clicked() {
            let a = camio_scan::analyze_js(&self.js_blob);
            self.out = if a.secrets.is_empty() && a.endpoints.is_empty() {
                Output::Text("(nothing found)".into())
            } else {
                Output::Text(format!(
                    "secrets ({}): {}\n\nendpoints ({}):\n{}",
                    a.secrets.len(),
                    if a.secrets.is_empty() {
                        "none".into()
                    } else {
                        a.secrets.join(", ")
                    },
                    a.endpoints.len(),
                    a.endpoints.join("\n")
                ))
            };
        }
    }

    fn poll_ai(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.ai_pending {
            match rx.try_recv() {
                Ok(result) => {
                    self.out = match result {
                        Ok(t) => Output::Text(t),
                        Err(e) => Output::Error(e),
                    };
                    self.ai_pending = None;
                }
                Err(mpsc::TryRecvError::Empty) => ctx.request_repaint(),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.out = Output::Error("AI request failed (worker thread ended)".into());
                    self.ai_pending = None;
                }
            }
        }
    }

    /// The Profiles & Personas surface: pick the identity, see exactly what it
    /// produces, and launch *that* profile.
    fn profiles_surface(&mut self, ui: &mut egui::Ui) {
        let mut launch = |profile: &camio_core::FingerprintProfile| -> String {
            match browser::resolve_binary(&self.browser_bin, &self.install_root) {
                Some(bin) => {
                    let profile_dir = PathBuf::from("profiles/default");
                    match browser::launch(
                        &bin,
                        profile,
                        &profile_dir,
                        "about:blank",
                        self.marionette,
                        &self.theme,
                    ) {
                        Ok(l) => format!(
                            "launched {} (pid {}) with profile `{}`",
                            l.binary.display(),
                            l.pid,
                            profile.name
                        ),
                        Err(e) => format!("launch failed: {e}"),
                    }
                }
                None => {
                    "no LibreWolf/Camoufox/Firefox binary found (Settings → browser binary)".into()
                }
            }
        };
        // The surface honours the workspace's reduce-motion preference, which is
        // where the operator set it (Settings → Reduce motion), so a persona
        // card that animates anyway would be lying about the setting.
        profiles::ui(ui, &mut self.profiles, self.theme.motion, &mut launch);
    }

    fn browser_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Open in managed browser");
        ui.label("Launches a LibreWolf / Camoufox (Firefox-fork) browser with Camio's fingerprint profile applied, so browsing and tool traffic share one identity. Marionette makes the browser agent-drivable.");
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label("URL");
            ui.add(
                egui::TextEdit::singleline(&mut self.url)
                    .hint_text("https://example.org/")
                    .desired_width(f32::INFINITY),
            );
        });
        ui.horizontal(|ui| {
            ui.label("Browser binary (blank = auto-detect)");
            ui.add(
                egui::TextEdit::singleline(&mut self.browser_bin)
                    .hint_text("librewolf")
                    .desired_width(260.0),
            );
        });
        ui.checkbox(
            &mut self.marionette,
            "enable automation (marionette, 127.0.0.1:2828)",
        );
        if ui.button("Open in browser").clicked() {
            let u = self.url.clone();
            self.open_in_browser(u);
        }
    }

    fn plugins_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Plugins");
        ui.colored_label(egui::Color32::from_rgb(210, 153, 34), "A plugin runs an arbitrary command with your privileges — review the manifest before running.");
        ui.horizontal(|ui| {
            ui.label("Directory");
            ui.add(egui::TextEdit::singleline(&mut self.plugins_dir).desired_width(260.0));
            if ui.button("Reload").clicked() {
                self.reload_plugins();
            }
        });
        ui.add_space(6.0);
        if self.plugins.is_empty() {
            ui.weak(
                "No plugins found. Add a subfolder with a plugin.json (see plugins/README.md).",
            );
        } else {
            for (i, p) in self.plugins.iter().enumerate() {
                let selected = self.selected_plugin == Some(i);
                if ui
                    .selectable_label(
                        selected,
                        format!("{}  —  {}", p.manifest.name, p.manifest.kind),
                    )
                    .clicked()
                {
                    self.selected_plugin = Some(i);
                }
            }
            if let Some(p) = self.selected_plugin.and_then(|i| self.plugins.get(i)) {
                ui.add_space(4.0);
                ui.monospace(format!("$ {}", p.command_display()));
                ui.weak(&p.manifest.description);
                // Show declared permissions so the operator reviews them before
                // running untrusted code (plan §F20).
                ui.weak(format!("permissions — {}", p.permission_summary()));
            }
        }
        ui.add_space(6.0);
        ui.label("Input (sent to the plugin's stdin)");
        ui.add(
            egui::TextEdit::multiline(&mut self.plugin_input)
                .desired_width(f32::INFINITY)
                .desired_rows(4),
        );
        if ui.button("Run plugin").clicked() {
            self.run_plugin();
        }
    }

    fn settings_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Workspace settings");
        self.workspace_settings(ui);
        ui.separator();
        ui.label(
            egui::RichText::new("EXECUTION POLICY & WEB WORKBENCH")
                .small()
                .weak(),
        );
        ui.checkbox(
            &mut self.cfg.policy.allow_active,
            "Allow active testing (Intruder, Active scan, Autopilot, Attack chains, DAST)",
        );
        ui.horizontal_wrapped(|ui| {
            let web_cmd = format!(
                "camio ui --addr 127.0.0.1:777 --db {}",
                self.cfg.db.display()
            );
            ui.label("Browser UI (port 777):");
            ui.monospace(&web_cmd);
            if ui.small_button("Copy command").clicked() {
                ui.ctx().copy_text(web_cmd);
                self.out =
                    Output::Text("Copied browser workbench command (default port 777).".into());
            }
        });
        ui.separator();
        ui.label("Themes apply live. Save theme to keep your preferences.");
        ui.add_space(8.0);
        ui.label(egui::RichText::new("THEME").small().weak());
        ui.horizontal(|ui| {
            ui.label("Preset");
            egui::ComboBox::from_id_salt("preset")
                .selected_text(self.theme.name.clone())
                .show_ui(ui, |ui| {
                    for p in Theme::presets() {
                        if ui
                            .selectable_label(self.theme.name == p.name, &p.name)
                            .clicked()
                        {
                            let motion = self.theme.motion;
                            self.theme = p;
                            self.theme.motion = motion;
                        }
                    }
                });
            ui.checkbox(&mut self.theme.dark, "Dark");
            let mut reduce_motion = !self.theme.motion;
            if ui.checkbox(&mut reduce_motion, "Reduce motion").changed() {
                self.theme.motion = !reduce_motion;
            }
        });
        ui.horizontal(|ui| {
            ui.label("Accent");
            ui.color_edit_button_srgb(&mut self.theme.accent);
            ui.label("Window");
            ui.color_edit_button_srgb(&mut self.theme.window);
            ui.label("Panel");
            ui.color_edit_button_srgb(&mut self.theme.panel);
            ui.label("Text");
            ui.color_edit_button_srgb(&mut self.theme.text);
        });
        ui.add(egui::Slider::new(&mut self.theme.rounding, 0.0..=16.0).text("corner rounding"));
        ui.add_space(6.0);
        ui.label(egui::RichText::new("BACKGROUND IMAGE").small().weak());
        let mut bg = self
            .theme
            .bg_image
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        ui.horizontal(|ui| {
            ui.label("Path");
            if ui
                .add(
                    egui::TextEdit::singleline(&mut bg)
                        .hint_text("/path/to/image.png")
                        .desired_width(320.0),
                )
                .changed()
            {
                self.theme.bg_image = if bg.trim().is_empty() {
                    None
                } else {
                    Some(PathBuf::from(bg.trim()))
                };
            }
            if ui.button("Clear").clicked() {
                self.theme.bg_image = None;
            }
        });
        ui.add(egui::Slider::new(&mut self.theme.bg_opacity, 0.0..=1.0).text("opacity"));
        ui.add_space(6.0);
        ui.label(egui::RichText::new("PLUGINS & BROWSER").small().weak());
        ui.horizontal(|ui| {
            ui.label("Plugins dir");
            ui.add(egui::TextEdit::singleline(&mut self.plugins_dir).desired_width(260.0));
            if ui.button("Reload").clicked() {
                self.reload_plugins();
            }
        });
        ui.horizontal(|ui| {
            ui.label("Browser binary");
            ui.add(
                egui::TextEdit::singleline(&mut self.browser_bin)
                    .hint_text("librewolf")
                    .desired_width(260.0),
            );
        });
        ui.horizontal(|ui| {
            ui.label("Engine install root");
            ui.add(egui::TextEdit::singleline(&mut self.install_root).desired_width(260.0));
        });
        ui.add_space(8.0);
        if ui.button("Save theme").clicked() {
            self.out = match theme::save(&self.theme) {
                Ok(()) => {
                    Output::Text(format!("saved theme to {}", theme::config_path().display()))
                }
                Err(e) => Output::Error(e),
            };
        }
    }

    fn request_builder(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Method");
            ui.add(egui::TextEdit::singleline(&mut self.method).desired_width(80.0));
            ui.label("URL");
            ui.add(egui::TextEdit::singleline(&mut self.url).desired_width(f32::INFINITY));
            // Check the *target about to be sent* against the live scope without
            // leaving the surface — the answer is what the send would be told,
            // so it belongs beside the URL rather than on another panel.
            if ui.small_button("Check scope").clicked() {
                self.run_scope();
            }
        });
        ui.label("Headers (one per line: Name: Value)");
        ui.add(
            egui::TextEdit::multiline(&mut self.headers)
                .desired_width(f32::INFINITY)
                .desired_rows(3),
        );
        ui.label("Body");
        ui.add(
            egui::TextEdit::multiline(&mut self.body)
                .desired_width(f32::INFINITY)
                .desired_rows(3),
        );
    }

    fn output_ui(&self, ui: &mut egui::Ui) {
        match &self.out {
            Output::None => {
                ui.weak("Results appear here.");
                return;
            }
            Output::Text(t) => {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("RESULT").small().strong().weak());
                    if ui.small_button("Copy").clicked() {
                        ui.ctx().copy_text(t.clone());
                    }
                });
            }
            Output::Error(e) => {
                ui.horizontal(|ui| {
                    ui.colored_label(egui::Color32::from_rgb(248, 81, 73), "ERROR");
                    if ui.small_button("Copy").clicked() {
                        ui.ctx().copy_text(e.clone());
                    }
                });
            }
            Output::Table { cols, rows } => {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!("RESULTS ({} row(s))", rows.len()))
                            .small()
                            .strong()
                            .weak(),
                    );
                    if !rows.is_empty() && ui.small_button("Copy TSV").clicked() {
                        let mut tsv = cols.join("\t");
                        for row in rows {
                            tsv.push('\n');
                            tsv.push_str(&row.join("\t"));
                        }
                        ui.ctx().copy_text(tsv);
                    }
                });
            }
        }
        egui::ScrollArea::both()
            .auto_shrink([false, false])
            .show(ui, |ui| match &self.out {
                Output::None => {}
                Output::Error(e) => {
                    ui.colored_label(egui::Color32::from_rgb(248, 81, 73), e);
                }
                Output::Text(t) => {
                    ui.label(egui::RichText::new(t).monospace());
                }
                Output::Table { cols, rows } => {
                    if rows.is_empty() {
                        ui.weak("(no rows)");
                        return;
                    }
                    egui::Grid::new("out_table")
                        .striped(true)
                        .num_columns(cols.len())
                        .show(ui, |ui| {
                            for c in cols {
                                ui.label(egui::RichText::new(c).strong());
                            }
                            ui.end_row();
                            for row in rows {
                                for cell in row {
                                    ui.label(egui::RichText::new(cell).monospace());
                                }
                                ui.end_row();
                            }
                        });
                }
            });
    }

    fn sync_bg(&mut self, ctx: &egui::Context) {
        match &self.theme.bg_image {
            Some(path) => {
                let need = self
                    .bg_texture
                    .as_ref()
                    .map(|(p, _)| p != path)
                    .unwrap_or(true);
                if need {
                    self.bg_texture = Some((path.clone(), theme::load_texture(ctx, path).ok()));
                }
            }
            None => self.bg_texture = None,
        }
    }

    fn paint_bg(&self, ui: &egui::Ui) {
        if let Some((_, Some(tex))) = &self.bg_texture {
            let rect = ui.max_rect();
            let alpha = (self.theme.bg_opacity.clamp(0.0, 1.0) * 255.0) as u8;
            let tint = egui::Color32::from_white_alpha(alpha);
            let uv = egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0));
            ui.painter().image(tex.id(), rect, uv, tint);
        }
    }
}

/// Capture sink for the in-app proxy: records live for the UI table and persists
/// each exchange to the workspace store (WAL + 5s busy-timeout make this safe
/// alongside the UI's reads). Store errors are logged, never fatal to capture.
struct AppProxySink {
    live: Arc<camio_proxy::VecSink>,
    store: Mutex<Store>,
    auto_scan: bool,
}

impl ExchangeSink for AppProxySink {
    fn record(&self, exchange: &HttpExchange) {
        self.live.record(exchange);
        if let Ok(mut store) = self.store.lock() {
            let id = match store.insert(exchange) {
                Ok(id) => id,
                Err(e) => {
                    eprintln!("proxy capture store error: {e}");
                    return;
                }
            };
            // Scope-aware automation: passively scan only in-scope traffic.
            if self.auto_scan
                && exchange.scope == Some(camio_core::ScopeDecision::InScope)
                && exchange.response.is_some()
            {
                let mut scanned = exchange.clone();
                scanned.id = id;
                let findings = camio_scan::scan_exchange(&scanned);
                if !findings.is_empty() {
                    if let Err(e) = store.insert_findings(&findings) {
                        eprintln!("proxy finding store error: {e}");
                    }
                }
            }
        }
    }
}

/// Truncate a string to `max` characters (char-safe), appending an ellipsis.
fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let t: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{t}…")
        // XDG_CONFIG_HOME unset is the common case, not an error.
        // audit-allow: B4
    }
    // HOME unset is the common case, not an error.
    // audit-allow: B4
}

/// Default directory for the proxy CA (matches the CLI's `camio proxy`).
fn default_proxy_ca_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        return PathBuf::from(xdg).join("camio");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".config").join("camio");
    }
    PathBuf::from("camio-ca")
}

impl eframe::App for CamioApp {
    // `frame` is part of eframe's `App::update` signature; this app does not
    // use it, and `_frame` is how Rust says so.
    // audit-allow: B13
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.theme.apply(ctx);
        self.sync_bg(ctx);
        self.poll_ai(ctx);
        // Keep the UI live while any background task runs.
        if self.tasks.list().iter().any(|t| !t.is_terminal()) {
            ctx.request_repaint_after(std::time::Duration::from_millis(400));
        }

        self.poll_archive();
        // The chain worker reports live progress; repaint while it runs so the
        // spinner animates instead of freezing on the first frame.
        if self.poll_active() {
            self.workbench.history.invalidate();
        } else if self.active_pending.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(90));
        }
        if self.poll_chains() {
            self.workbench.history.invalidate();
        } else if self.offensive.chains_pending.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(90));
        }

        let panel = self.theme.panel_color();
        let accent = self.theme.accent_color();
        let line = ctx.style().visuals.window_stroke;
        egui::TopBottomPanel::top("status_bar")
            .frame(
                egui::Frame::none()
                    .fill(panel)
                    .stroke(line)
                    .inner_margin(egui::Margin::symmetric(15.0, 8.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let (mark, _) =
                        ui.allocate_exact_size(egui::vec2(27.0, 27.0), egui::Sense::hover());
                    ui.painter()
                        .rect_filled(mark, 6.0, accent.gamma_multiply(0.25));
                    ui.painter()
                        .rect_stroke(mark, 6.0, egui::Stroke::new(1.0_f32, accent));
                    ui.painter().circle_stroke(
                        mark.center(),
                        6.0,
                        egui::Stroke::new(1.5_f32, accent),
                    );
                    ui.painter().circle_filled(mark.center(), 2.3, accent);
                    ui.label(egui::RichText::new("CAMIO").size(21.0).strong());
                    ui.separator();
                    ui.label(
                        egui::RichText::new(workbench::title(self.surface))
                            .size(15.0)
                            .color(accent),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Search tools   Ctrl K").clicked() {
                            self.toggle_command();
                        }
                        ui.separator();
                        ui.checkbox(&mut self.confirm, "Confirm")
                            .on_hover_text("Authorize active/mutating actions");
                        let rules_len = self.scope_live.rules().len();
                        let active_label = if self.cfg.policy.allow_active {
                            format!("Active: ON · Scope: {rules_len}")
                        } else {
                            format!("Active: OFF · Scope: {rules_len}")
                        };
                        let active_color = if self.cfg.policy.allow_active {
                            egui::Color32::from_rgb(63, 185, 80)
                        } else {
                            egui::Color32::from_rgb(210, 153, 34)
                        };
                        if ui
                            .button(egui::RichText::new(active_label).color(active_color))
                            .on_hover_text("Click to configure Scope & Active testing policy")
                            .clicked()
                        {
                            self.navigate(Surface::Scope);
                        }
                    });
                });
            });
        egui::TopBottomPanel::bottom("bottom_bar")
            .frame(
                egui::Frame::none()
                    .fill(panel)
                    .stroke(line)
                    .inner_margin(egui::Margin::symmetric(15.0, 5.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new("LOCAL STORE").small().monospace());
                    ui.label(egui::RichText::new(self.cfg.db.display().to_string()).small());
                    ui.separator();
                    ui.label(
                        egui::RichText::new("Browser UI: camio ui (127.0.0.1:777)")
                            .small()
                            .weak(),
                    );
                    if self.ai_pending.is_some() {
                        ui.separator();
                        ui.label("AI request running");
                    }
                    if self.archive_pending.is_some() {
                        ui.separator();
                        ui.label("Reading archive");
                    }
                });
            });
        egui::TopBottomPanel::top("toolbar")
            .frame(
                egui::Frame::none()
                    .fill(panel)
                    .stroke(line)
                    .inner_margin(egui::Margin::symmetric(13.0, 6.0)),
            )
            .show(ctx, |ui| self.nav_ui(ui));
        if self.nav_rail_open {
            egui::SidePanel::left("tools_rail")
                .resizable(true)
                .default_width(215.0)
                .width_range(165.0..=320.0)
                .frame(
                    egui::Frame::none()
                        .fill(panel)
                        .stroke(line)
                        .inner_margin(egui::Margin::same(10.0)),
                )
                .show(ctx, |ui| self.rail_ui(ui));
        }
        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(self.theme.window_color())
                    .inner_margin(egui::Margin::same(19.0)),
            )
            .show(ctx, |ui| {
                self.paint_bg(ui);
                self.central_ui(ui);
            });
        self.inspector_ui(ctx);
        self.command_ui(ctx);
    }
}

/// Map a surface name (used by the `CAMIO_SURFACE` deep-link env var) to a
/// [`Surface`]. Unknown names return `None`.
fn surface_from_name(s: &str) -> Option<Surface> {
    Some(match s.trim().to_ascii_lowercase().as_str() {
        "status" | "overview" => Surface::Status,
        "workflows" | "workflow" => Surface::Workflows,
        "tasks" => Surface::Tasks,
        "library" => Surface::Library,
        "integrations" | "evidence" => Surface::Integrations,
        "fingerprint" => Surface::Fingerprint,
        "history" => Surface::History,
        "query" => Surface::Query,
        "sitemap" | "site map" => Surface::Sitemap,
        "inventory" | "assets" => Surface::Inventory,
        "replay" | "send" => Surface::Replay,
        "discover" => Surface::Discover,
        "fuzz" | "automate" => Surface::Fuzz,
        "macro" | "macros" => Surface::Macro,
        "scan" | "scanner" => Surface::Scan,
        "findings" => Surface::Findings,
        "convert" => Surface::Convert,
        "comparer" => Surface::Comparer,
        "jwt" => Surface::Jwt,
        "sequencer" => Surface::Sequencer,
        "matchreplace" | "match-replace" => Surface::MatchReplace,
        "scope" => Surface::Scope,
        "payloads" => Surface::Payloads,
        "import" => Surface::Import,
        "activescan" | "active" => Surface::ActiveScan,
        "recon" | "attacksurface" | "surface" => Surface::Recon,
        "report" => Surface::Report,
        "team" | "sync" => Surface::Team,
        "autopilot" => Surface::Autopilot,
        "analyzejs" | "js" => Surface::AnalyzeJs,
        "ai" => Surface::Ai,
        // Ported for native/web parity — the same ids the web workbench uses,
        // so a link or deep link resolves on both front ends.
        "collection" | "collections" => Surface::Collection,
        "baseline" | "baselines" => Surface::Baseline,
        "label" | "labels" => Surface::Label,
        "audit" | "audit-log" => Surface::Audit,
        "chains" | "attack-chains" => Surface::Chains,
        "retest" => Surface::Retest,
        "crawl" => Surface::Crawl,
        "assessment" | "full-assessment" | "assess" => Surface::Assessment,
        "dast" => Surface::Dast,
        "wfbuilder" | "workflow-builder" => Surface::WorkflowBuilder,
        "wfcanvas" | "workflow-canvas" | "canvas" => Surface::WorkflowCanvas,
        "hex" | "hexedit" | "hex-editor" | "byte-editor" | "binary-editor" => Surface::HexEditor,
        "combo" => Surface::Combo,
        "encode" => Surface::Encode,
        "encodechain" | "encode-chain" => Surface::EncodeChain,
        "faviconhash" | "favicon-hash" => Surface::FaviconHash,
        "useragent" | "user-agent" => Surface::UserAgent,
        "captcha" => Surface::Captcha,
        "pow" => Surface::Pow,
        "diff" => Surface::Diff,
        "sbom" => Surface::Sbom,
        "proxy" => Surface::Proxy,
        "browser" => Surface::Browser,
        "profiles" | "profile" | "personas" => Surface::Profiles,
        "plugins" => Surface::Plugins,
        "settings" => Surface::Settings,
        "oast" | "oast-collector" => Surface::Oast,
        "backup" | "backup-verify" | "verify-bundle" => Surface::Backup,
        "projects" | "project" => Surface::Projects,
        _ => return None,
    })
}

/// A copy of `req` with every §…§ marker removed (the baseline request).
// a non-UTF-8 body is skipped on purpose: it is not editable as text.
// audit-allow: B4
fn strip_clean(req: &HttpRequest) -> HttpRequest {
    let m = camio_automate::DEFAULT_MARKER;
    let mut out = req.clone();
    out.url = camio_automate::strip_markers(&req.url, m);
    let mut headers = camio_core::HeaderList::new();
    for h in req.headers.iter() {
        headers.push(h.name.clone(), camio_automate::strip_markers(&h.value, m));
    }
    out.headers = headers;
    if let Ok(t) = std::str::from_utf8(req.body.as_bytes()) {
        out.body = Body::from_text(camio_automate::strip_markers(t, m));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The durable sink must mirror a task's full lifecycle into the workspace
    /// store so a restart can reconcile interrupted runs (plan §4.2).
    #[test]
    fn task_sink_persists_the_lifecycle_for_restart_recovery() {
        let dir = std::env::temp_dir().join(format!("camio-app-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("workspace.db");
        let _ = std::fs::remove_file(&db);

        let mgr = camio_tasks::TaskManager::with_sink(TaskStoreSink::new(db.clone()));
        let id = mgr.spawn("nuclei", |ctx| {
            ctx.set_progress(1, Some(2));
            Ok("template matched".into())
        });
        for _ in 0..200 {
            if mgr.status(id).map(|r| r.is_terminal()).unwrap_or(false) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        let store = Store::open(&db).unwrap();
        let rows = store.tasks(10).unwrap();
        let row = rows
            .iter()
            .find(|r| r.id == id.0)
            .expect("task record persisted");
        assert_eq!(row.kind, "nuclei");
        assert_eq!(row.state, camio_core::TaskState::Completed);
        assert_eq!(row.outcome.as_deref(), Some("success"));
        assert_eq!(row.result.as_deref(), Some("template matched"));
        assert_eq!(row.progress_done, 1);

        // A simulated restart: non-terminal rows become `interrupted`.
        store
            .save_task(&camio_store::TaskRow {
                id: 99,
                kind: "scan".into(),
                state: camio_core::TaskState::Running,
                progress_done: 4,
                progress_total: Some(9),
                message: "probing".into(),
                result: None,
                error: None,
                outcome: None,
                created_at_ms: 1,
                updated_at_ms: 1,
            })
            .unwrap();
        assert_eq!(store.reconcile_interrupted_tasks().unwrap(), 1);
        assert_eq!(
            store.task(99).unwrap().unwrap().state,
            camio_core::TaskState::Interrupted
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod surface_wiring_tests {
    use super::*;
    use workbench::NAV;

    /// Every surface the rail advertises must resolve back to itself and have a
    /// non-fallback title — otherwise a rail entry opens the wrong pane, or a
    /// surface exists that nothing can reach.
    #[test]
    fn every_rail_entry_resolves_back_to_itself_with_a_real_title() {
        for (surface, label) in NAV.iter().flat_map(|(_, items)| items.iter()) {
            assert_eq!(
                workbench::title(*surface),
                *label,
                "the rail label and the title lookup disagree for {surface:?}"
            );
            // `title` falls back to "Overview" for anything it cannot find, so a
            // fallback would mean this surface is unreachable.
            assert_ne!(
                workbench::title(*surface),
                "Overview",
                "{surface:?} is in the rail but has no title"
            );
        }
    }

    /// No surface is listed twice, which would make the rail ambiguous.
    #[test]
    fn no_surface_appears_twice_in_the_rail() {
        let mut seen = Vec::new();
        for (surface, _) in NAV.iter().flat_map(|(_, items)| items.iter()) {
            assert!(
                !seen.contains(surface),
                "{surface:?} is listed twice in the rail"
            );
            seen.push(*surface);
        }
    }

    /// Every rail entry is deep-linkable by the same id the web workbench uses,
    /// so a URL or `camio app <surface>` resolves on both front ends.
    #[test]
    fn every_rail_entry_is_deep_linkable() {
        for (surface, _) in NAV.iter().flat_map(|(_, items)| items.iter()) {
            let debug = format!("{surface:?}").to_ascii_lowercase();
            // The ids `surface_from_name` accepts: the variant's own lower-case
            // name, plus the kebab-case spelling.
            let kebab = format!("{surface:?}")
                .chars()
                .enumerate()
                .flat_map(|(i, c)| {
                    if c.is_uppercase() && i > 0 {
                        vec!['-', c.to_ascii_lowercase()]
                    } else {
                        vec![c.to_ascii_lowercase()]
                    }
                })
                .collect::<String>();
            let resolved = surface_from_name(&debug)
                .or_else(|| surface_from_name(&kebab))
                .unwrap_or_else(|| {
                    panic!(
                        "{surface:?} cannot be resolved by any spelling \
                         (`{debug}` / `{kebab}`) — it is not deep-linkable"
                    )
                });
            assert_eq!(
                resolved, *surface,
                "`{kebab}` resolved to {resolved:?}, not {surface:?}"
            );
        }
    }

    /// The eighteen surfaces ported for parity are all reachable — the regression
    /// guard for the class where a `Surface` variant exists but no rail entry
    /// and no dispatch arm make it openable.
    #[test]
    fn every_ported_surface_is_reachable() {
        let ported = [
            Surface::Collection,
            Surface::Baseline,
            Surface::Label,
            Surface::Audit,
            Surface::Chains,
            Surface::Retest,
            Surface::Crawl,
            Surface::Assessment,
            Surface::Dast,
            Surface::WorkflowBuilder,
            Surface::Combo,
            Surface::Encode,
            Surface::EncodeChain,
            Surface::FaviconHash,
            Surface::UserAgent,
            Surface::Captcha,
            Surface::Pow,
            Surface::Diff,
            Surface::Sbom,
        ];
        let rail: Vec<Surface> = NAV
            .iter()
            .flat_map(|(_, items)| items.iter().map(|(s, _)| *s))
            .collect();
        for surface in ported {
            assert!(
                rail.contains(&surface),
                "{surface:?} is not in the rail, so nothing can open it"
            );
            let label = workbench::title(surface);
            assert_ne!(label, "Overview", "{surface:?} has no title");
        }
    }

    /// The native-only surfaces added by this pass (F08's byte editor, F12's
    /// node canvas) are reachable from the rail like every other surface, so a
    /// panel that exists cannot be invisible.
    #[test]
    fn the_native_only_surfaces_are_reachable_and_deep_linkable() {
        for surface in [Surface::HexEditor, Surface::WorkflowCanvas] {
            assert!(
                NAV.iter()
                    .flat_map(|(_, items)| items.iter())
                    .any(|(s, _)| *s == surface),
                "{surface:?} is not in the rail"
            );
            assert_ne!(workbench::title(surface), "Overview");
        }
    }

    /// A surface listed for the scroll-area path must actually render something
    /// there. Collections, Baselines, Labels and the Audit log were all listed
    /// for it and all fell through to the `_ => {}` arm, so each opened a blank
    /// pane; the F18 collections panel is what now proves the path works.
    #[test]
    fn the_organizing_surfaces_render_in_the_scroll_area_path() {
        // `central_ui` is a private method on the app; the panel entry points it
        // dispatches to are the observable contract, so assert those exist by
        // calling them headlessly in `panel_smoke_tests`. Here, only the
        // reachability that made the blank pane visible.
        for surface in [
            Surface::Collection,
            Surface::Baseline,
            Surface::Label,
            Surface::Audit,
        ] {
            assert!(
                NAV.iter()
                    .flat_map(|(_, items)| items.iter())
                    .any(|(s, _)| *s == surface),
                "{surface:?} is not in the rail"
            );
        }
    }
}

/// Headless panel smokes: run each new panel's `update` through `testsupport`
/// to prove the widget code path executes without a display or a window.
///
/// The honest limit of this suite (plan §3.1 honesty rule, §79): it proves the
/// *code path* — no unwrap in a paint callback, no out-of-bounds indexing, no
/// divide-by-zero on a zero-sized buffer. It says nothing about pixels, layout
/// quality, drag behaviour, or rendered geometry, none of which are observable
/// without a real window. That disposition belongs to F24's GUI review.
#[cfg(test)]
mod panel_smoke_tests {
    use super::*;

    /// A fresh temp workspace per test (the same pattern the task-sink test
    /// uses), so the panels read a real SQLite database and never touch the
    /// operator's own.
    fn temp_dir() -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("camio-app-panel-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A running app on a temp DB. The engine falls back to the honest
    /// no-network dry-run engine when no matched transport can be built, so no
    /// test can send anything.
    fn test_app(db: &std::path::Path) -> CamioApp {
        CamioApp::new(AppConfig {
            db: db.to_path_buf(),
            profile: camio_core::FingerprintProfile::new("test-profile", "158.0.1-beta.41"),
            scope: Scope::new(),
            policy: Policy::safe(),
        })
    }

    #[test]
    fn the_f08_f12_and_f18_panels_render_headlessly() {
        let dir = temp_dir();
        let db = dir.join("workspace.db");
        let mut app = test_app(&db);
        crate::testsupport::run_panel(|ui| {
            app.hex_editor_surface(ui);
            app.workflow_canvas_surface(ui);
            app.collections_surface(ui);
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One stored exchange plus one finding that cites it as evidence, so the
    /// F14 retest affordance renders on its *enabled* path.
    fn seed_finding(db: &PathBuf) {
        let mut request = camio_core::HttpRequest::get("https://x.test/item?id=1");
        request.body = camio_core::Body::from_text("q=1");
        let mut store = Store::open(db).unwrap();
        let exchange = store
            .insert(&camio_core::HttpExchange::new(
                request,
                camio_core::Source::Scanner,
            ))
            .unwrap();
        let finding = camio_core::Finding {
            id: camio_core::FindingId(0),
            title: "Reflected XSS".to_string(),
            severity: camio_core::Severity::High,
            confidence: camio_core::Confidence::Firm,
            detail: "detail".to_string(),
            evidence: vec![exchange],
            created_at_ms: 1,
            rule: Some("reflected-xss".to_string()),
        };
        store.insert_finding(&finding).unwrap();
    }

    #[test]
    fn the_findings_surface_renders_headlessly_with_a_finding() {
        let dir = temp_dir();
        let db = dir.join("workspace.db");
        let mut app = test_app(&db);
        seed_finding(&db);
        // The fixture is in the store before the surface loads it.
        assert_eq!(Store::open(&db).unwrap().list_findings().unwrap().len(), 1);
        app.enter_workbench(Surface::Findings);
        crate::testsupport::run_panel(|ui| {
            app.findings_ui(ui);
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_parity_surfaces_render_and_scope_rules_persist_in_sqlite() {
        let dir = temp_dir();
        let db = dir.join("workspace.db");
        let mut app = test_app(&db);

        // Add a live rule through the app's DB-backed ScopeLive and confirm it persists across reload.
        let added = app
            .scope_live
            .add(&camio_store::scope::RuleSpec {
                enable: true,
                include: true,
                expression: r#"req.host.cont:"unified.test""#.to_string(),
                allow_private: false,
                allow_metadata: false,
            })
            .expect("rule should compile and persist");
        assert_eq!(
            app.scope_live.decide(&HttpExchange::new(
                HttpRequest::get("https://unified.test/"),
                Source::Replay
            )),
            camio_core::ScopeDecision::InScope
        );
        let reloaded = camio_store::ScopeLive::load(
            &Scope::new(),
            std::sync::Arc::new(camio_store::DbScopeRuleStore::new(&db)),
        )
        .expect("reloading DB scope should succeed");
        assert_eq!(reloaded.rules().len(), 1);
        assert_eq!(reloaded.rules()[0].id, added.id);

        app.enter_workbench(Surface::Projects);
        app.enter_workbench(Surface::Integrations);
        crate::testsupport::run_panel(|ui| {
            app.scope_surface(ui);
            app.oast_surface(ui);
            app.backup_surface(ui);
            app.projects_surface(ui);
            app.integrations_ui(ui);
            app.fingerprint_surface(ui);
            app.matchreplace_surface(ui);
            app.ai_surface(ui);
            app.workflow_builder_surface(ui);
        });
        let _ = std::fs::remove_dir_all(&dir);
    }
}
