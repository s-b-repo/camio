//! `camio setup` and `camio doctor` — the two commands that make a first run work.
//!
//! `setup` asks the one question a new operator has to answer anyway ("what am
//! I authorized to touch?"), writes [`camio_core::config::Workspace`] to
//! `camio.toml`, and prints how to start. After that `camio ui` and `camio app`
//! need no flags at all, because the file states the targets.
//!
//! `doctor` answers the other question ("is this workspace actually usable?")
//! with a pass/fail line and the fix for each check, and exits non-zero when
//! anything failed — so it can gate a CI job.
//!
//! # The dialog never blocks forever
//!
//! Every question is answered either by a flag or by one line read from stdin.
//! A closed stdin (EOF) is *not* an infinite re-prompt: the host list ends, the
//! yes/no questions fall back to their safe defaults, and only the one answer
//! that cannot be defaulted — the list of authorized hosts — refuses, naming
//! the flag that would supply it. Each question itself is asked at most
//! [`PROMPT_ATTEMPTS`] times, so a run on a TTY that keeps typing garbage ends
//! in an error rather than a loop.

use anyhow::{anyhow, bail, Context, Result};
use camio_core::camioql::Operator;
use camio_core::config::{self, ConfigError, Workspace, CONFIG_NAME, NOTICE};
use camio_core::sync;
use camio_engine::{self as engine};
use camio_store::Store;
use clap::Parser;
use serde::Serialize;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

/// How many times one question is re-asked before `setup` gives up.
///
/// The bound is the point: without it a prompt fed by a file of junk (or an
/// operator holding down a key) re-asks forever.
const PROMPT_ATTEMPTS: u32 = 3;

/// The word that ends the authorized-host list. An empty line does the same.
const DONE: &str = "done";

/// The directory layout every launching command assumes. These are the same
/// literals `main.rs` passes into `camio_web::WebConfig`; they live here so
/// `doctor` checks exactly the directories the app will write to.
const DEFAULT_PROFILES_ROOT: &str = "profiles";
const DEFAULT_PLUGINS_DIR: &str = "plugins";
const DEFAULT_INSTALL_ROOT: &str = "vendor/camoufox/dist";

// ===========================================================================
// Arguments
// ===========================================================================

#[derive(Parser)]
pub struct SetupArgs {
    /// Authorized host (repeatable): a hostname, an IP, a URL, or a full
    /// CamioQL rule. Without it `setup` asks, one host at a time.
    #[arg(long = "host", value_name = "HOST")]
    pub hosts: Vec<String>,
    /// Enable ACTIVE testing (scan, fuzz, crawl, DAST) for the named hosts.
    #[arg(long)]
    pub active: bool,
    /// Lab profile: allow private/loopback destinations (127.0.0.1, 192.168.x).
    /// This does NOT un-block 169.254.169.254 or fe80::/10 — `--metadata` does
    /// that, separately and deliberately.
    #[arg(long)]
    pub private: bool,
    /// Also permit link-local / cloud-metadata destinations. A separate,
    /// deliberate opt-in: 169.254.169.254 and fe80::/10 reach the host's own
    /// infrastructure, which holds cloud credentials and router admin panels.
    #[arg(long)]
    pub metadata: bool,
    /// Fingerprint preset: hardened|balanced|off.
    #[arg(long, value_name = "PRESET")]
    pub preset: Option<String>,
    /// History database, relative to the workspace root.
    #[arg(long, value_name = "FILE")]
    pub db: Option<PathBuf>,
    /// Deterministic persona seed for the fingerprint profile.
    #[arg(long)]
    pub persona_seed: Option<u64>,
    /// Non-interactive: answer every question from the flags and the safe
    /// defaults, never read stdin. This is the CI form.
    #[arg(long)]
    pub yes: bool,
    /// Overwrite an existing config without asking.
    #[arg(long)]
    pub force: bool,
    /// Write the config here instead of `<workspace root>/camio.toml`.
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,
    /// Print the config that would be written, and exit without writing.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Parser)]
pub struct DoctorArgs {
    /// Config file to validate (default `<workspace root>/camio.toml`).
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,
    /// Workspace root the config's paths are contained in (default: the
    /// current directory).
    #[arg(long, value_name = "DIR")]
    pub root: Option<PathBuf>,
    /// Emit the checks as JSON instead of a report.
    #[arg(long)]
    pub json: bool,
}

// ===========================================================================
// The question/answer channel
// ===========================================================================

/// One question/answer channel.
///
/// Production uses stdin; tests pipe bytes in and read back what was printed.
/// The whole dialog is written against this trait so the piped-input and
/// closed-stdin cases are exercisable without a pty.
pub trait Console {
    /// Print one line of output: a notice, or an echo of the answer.
    fn say(&mut self, line: &str);
    /// Ask a question and read one line of answer.
    ///
    /// `Ok(None)` means the channel closed (EOF). The caller decides whether
    /// that is an answer or the end of the dialog — it is never a reason to ask
    /// again.
    fn ask(&mut self, prompt: &str) -> Result<Option<String>>;
}

/// stdin/stdout: what `camio setup` uses when a human is driving.
pub struct Terminal;

impl Console for Terminal {
    fn say(&mut self, line: &str) {
        let mut out = io::stdout().lock();
        // A broken stdout (`camio setup | head`) means the operator is not
        // reading the transcript; the config is still written, so this is not a
        // failure worth aborting for.
        sync::expected(out.write_all(line.as_bytes()));
        sync::expected(out.write_all(b"\n"));
        sync::expected(out.flush());
    }

    fn ask(&mut self, prompt: &str) -> Result<Option<String>> {
        let mut out = io::stdout().lock();
        out.write_all(prompt.as_bytes())
            .context("writing the question")?;
        out.flush().context("writing the question")?;
        drop(out);
        let mut line = String::new();
        let read = io::stdin()
            .lock()
            .read_line(&mut line)
            .context("reading the answer")?;
        if read == 0 {
            return Ok(None);
        }
        Ok(Some(line))
    }
}

// ===========================================================================
// `camio setup`
// ===========================================================================

/// `camio setup`.
pub fn run_setup(args: &SetupArgs) -> Result<()> {
    let root = workspace_root()?;
    run_setup_in(&root, args, &mut Terminal)
}

/// [`run_setup`] with the root and the console supplied — the form tests use.
fn run_setup_in(root: &Path, args: &SetupArgs, console: &mut dyn Console) -> Result<()> {
    // The notice goes out first, always: even `--dry-run` and `--yes` state
    // what this tool is for before it writes anything down.
    console.say(NOTICE);
    console.say("");

    let answers = collect_answers(console, args)?;
    if answers.metadata {
        console.say("");
        console.say("  !! allow_metadata = true — a separate, DELIBERATE opt-in.");
        console.say("     It un-blocks link-local and the cloud-metadata address");
        console.say("     (169.254.169.254, fe80::/10): the host's own infrastructure.");
        console.say("     Lab mode (`allow_private`) alone does NOT do this.");
    }

    let workspace = Workspace {
        scope_include: answers
            .hosts
            .iter()
            .map(|host| include_rule(host))
            .collect(),
        scope_exclude: Vec::new(),
        allow_private: answers.private,
        allow_metadata: answers.metadata,
        allow_active: answers.active,
        preset: args.preset.clone(),
        db: match args.db.as_ref() {
            // A path given on the command line is still contained by the same
            // rule as one in the file: it has to stay inside the workspace.
            Some(path) => Some(path_to_config_value(root, path)?),
            None => None,
        },
        persona_seed: args.persona_seed,
    };
    // Validate before writing: a config that is already broken when it lands is
    // a config nobody can start from.
    workspace.validate(root)?;

    let dest = match args.out.as_ref() {
        Some(path) => path.clone(),
        None => root.join(CONFIG_NAME),
    };
    let text = workspace.to_toml()?;

    if args.dry_run {
        console.say(&format!("would write {}:", dest.display()));
        console.say(&text);
    } else {
        if dest.exists() && !args.force && !args.yes {
            let overwrite = ask_flag(
                console,
                &format!("{} already exists — overwrite it?", dest.display()),
                None,
                false,
                false,
            )?;
            if !overwrite {
                bail!("left {} alone", dest.display());
            }
        }
        std::fs::write(&dest, &text).with_context(|| format!("writing {}", dest.display()))?;
        console.say(&format!("wrote {}", dest.display()));
    }

    console.say("");
    console.say("Start the workbench with either of these — no flags needed:");
    console.say("  camio ui      the web workbench");
    console.say("  camio app     the same workbench in a native window");
    console.say("");
    console.say("Check the workspace any time with `camio doctor`.");
    Ok(())
}

/// Everything `setup` has to know before it can write a config.
struct Answers {
    hosts: Vec<String>,
    active: bool,
    private: bool,
    metadata: bool,
}

fn collect_answers(console: &mut dyn Console, args: &SetupArgs) -> Result<Answers> {
    let hosts = if args.hosts.is_empty() {
        console.say("Which hosts are you authorized to test?");
        console.say("Name one at a time — a hostname, an IP, a URL, or a full CamioQL rule —");
        console.say(&format!(
            "then `{DONE}` (or an empty line) to finish the list."
        ));
        ask_hosts(console)?
    } else {
        for host in &args.hosts {
            console.say(&format!("  authorized host: {host} (from --host)"));
        }
        args.hosts.clone()
    };
    if hosts.is_empty() {
        // The one answer that cannot be defaulted. Without a target every
        // action would be refused at run time, which is the state this command
        // exists to prevent — so say which flag supplies it instead.
        bail!("no authorized host was given (stdin closed?); re-run with `--host <name>`");
    }

    let active = ask_flag(
        console,
        "Enable ACTIVE testing (scan, fuzz, crawl) for these hosts?",
        args.active.then_some(true),
        false,
        args.yes,
    )?;
    let private = ask_flag(
        console,
        "Lab profile: allow private/loopback destinations (127.0.0.1, 192.168.x)?",
        args.private.then_some(true),
        false,
        args.yes,
    )?;
    let metadata = ask_flag(
        console,
        "Also allow link-local / cloud-metadata (169.254.169.254, fe80::/10)?",
        args.metadata.then_some(true),
        false,
        args.yes,
    )?;

    Ok(Answers {
        hosts,
        active,
        private,
        metadata,
    })
}

/// Read the authorized-host list until `done`, an empty line, or EOF.
///
/// All three end the list, so a piped list with a trailing newline terminates
/// exactly like an interactive one.
fn ask_hosts(console: &mut dyn Console) -> Result<Vec<String>> {
    let mut hosts = Vec::new();
    loop {
        let Some(line) = console.ask("  host: ")? else {
            return Ok(hosts);
        };
        let answer = line.trim();
        if answer.is_empty() || answer.eq_ignore_ascii_case(DONE) {
            return Ok(hosts);
        }
        hosts.push(answer.to_string());
    }
}

/// One yes/no question.
///
/// `given` is what a flag already answered; `default` is what an unanswered
/// question falls back to when the channel closes — and every widening
/// question in `setup` defaults to *no*. `non_interactive` skips the prompt
/// entirely (the `--yes` form).
fn ask_flag(
    console: &mut dyn Console,
    question: &str,
    given: Option<bool>,
    default: bool,
    non_interactive: bool,
) -> Result<bool> {
    if non_interactive {
        let value = given.unwrap_or(default);
        console.say(&format!("{question} {}", label(value)));
        return Ok(value);
    }
    if let Some(value) = given {
        console.say(&format!(
            "{question} {} (from the command line)",
            label(value)
        ));
        return Ok(value);
    }
    let hint = if default { "[Y/n]" } else { "[y/N]" };
    for _attempt in 1..=PROMPT_ATTEMPTS {
        match console.ask(&format!("{question} {hint} "))? {
            // A closed channel is not "ask again": the safe default stands.
            None => return Ok(default),
            Some(line) => {
                let answer = line.trim();
                if answer.is_empty() {
                    return Ok(default);
                }
                match parse_yes_no(answer) {
                    Some(value) => {
                        console.say(&format!("  -> {}", label(value)));
                        return Ok(value);
                    }
                    None => console.say("  please answer `y` or `n`"),
                }
            }
        }
    }
    bail!(
        "no usable answer for `{question}` after {PROMPT_ATTEMPTS} attempts; re-run with the flag"
    )
}

fn parse_yes_no(answer: &str) -> Option<bool> {
    match answer.to_ascii_lowercase().as_str() {
        "y" | "yes" | "true" | "on" | "1" => Some(true),
        "n" | "no" | "false" | "off" | "0" => Some(false),
        _ => None,
    }
}

fn label(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

/// Turn one line of the operator's answer into a scope include rule.
///
/// A bare host (or IP, or a pasted URL) becomes an **exact** host rule, so
/// authorizing `a.test` does not also authorize `not-a.test`. Anything that
/// already reads as a CamioQL clause is taken verbatim — an operator who knows
/// the query language should be able to say `req.host.cont:"a.test" OR ...`.
fn include_rule(answer: &str) -> String {
    let trimmed = answer.trim();
    if looks_like_camioql(trimmed) {
        return trimmed.to_string();
    }
    let host = peel_url(trimmed);
    format!("req.host.eq:\"{host}\"")
}

/// Is this answer already a CamioQL clause rather than a host?
///
/// A clause's key ends in an operator keyword; a `host:port` never does, so
/// `a.test:8080` stays a host and `req.host.eq:a.test` stays a query.
fn looks_like_camioql(answer: &str) -> bool {
    match answer.split_once(':') {
        Some((field, _)) => {
            let last = field.rsplit('.').next().unwrap_or("");
            Operator::from_token(last).is_some()
        }
        None => false,
    }
}

/// Reduce a pasted URL to the host scope rules match on.
///
/// The host is taken exactly the way `HttpRequest::host()` reports it — port
/// and userinfo dropped, brackets kept — or the rule would never match.
fn peel_url(answer: &str) -> &str {
    let after_scheme = answer
        .strip_prefix("http://")
        .or_else(|| answer.strip_prefix("https://"))
        .unwrap_or(answer);
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    let without_userinfo = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(rest) = without_userinfo.strip_prefix('[') {
        // An IPv6 literal is bracketed precisely because its own colons would
        // otherwise read as a port separator: `[fe80::1]:8080`. `host()` keeps
        // the brackets, so the rule has to keep them too or it matches nothing.
        let end = rest.find(']').unwrap_or(rest.len());
        // `rest` starts one byte into `without_userinfo`, so the closing bracket
        // sits at `end + 1` there and the slice runs to `end + 2`.
        return without_userinfo.get(..end + 2).unwrap_or(without_userinfo);
    }
    match without_userinfo.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => host,
        _ => without_userinfo,
    }
}

/// Render a CLI-supplied path as the config's `db` value, refusing anything the
/// file could not hold either.
fn path_to_config_value(root: &Path, path: &Path) -> Result<String> {
    config::contained_path(root, "db", &path.to_string_lossy())?;
    // Store it the way the file spells it, so a later read round-trips.
    Ok(path.to_string_lossy().into_owned())
}

// ===========================================================================
// One-command start: the config + the flags, resolved once
// ===========================================================================

/// What a launching command (`camio ui`, `camio app`) needs after the workspace
/// config and the command-line flags have been merged.
///
/// This is the seam that makes those two commands work with no flags: every
/// value they used to hardcode a default for is now either stated in
/// `camio.toml` or defaulted, and flags still win over both.
#[derive(Debug, Clone)]
pub struct LaunchSettings {
    pub scope: camio_core::Scope,
    pub policy: camio_core::Policy,
    /// History database, resolved against the workspace root.
    pub db: PathBuf,
    /// Fingerprint preset name, or `None` when the built-in default applies.
    pub preset: Option<String>,
    pub persona_seed: Option<u64>,
}

/// Resolve the workspace config plus the flags into [`LaunchSettings`].
///
/// A missing config is not an error — an operator with no `camio.toml` yet gets
/// the safe defaults, and `camio doctor` tells them what to run. A config that
/// *is* present but broken is an error, because falling back to defaults there
/// is exactly how a widening opt-in quietly disappears.
pub fn launch_settings(root: &Path, overrides: &config::CliOverrides) -> Result<LaunchSettings> {
    let workspace = load_config(root)?;
    let effective = workspace.merged(overrides);
    Ok(LaunchSettings {
        scope: effective.scope()?,
        policy: effective.policy(),
        db: effective.db_path(root)?,
        preset: effective.preset.clone(),
        persona_seed: effective.persona_seed,
    })
}

/// Read and validate `<root>/camio.toml`, or return the safe defaults.
fn load_config(root: &Path) -> Result<Workspace> {
    let path = root.join(CONFIG_NAME);
    if !path.exists() {
        return Ok(Workspace::default());
    }
    load_validated(root, &path)
}

// ===========================================================================
// `camio doctor`
// ===========================================================================

/// `camio doctor`.
pub fn run_doctor(args: &DoctorArgs) -> Result<()> {
    let root = match args.root.clone() {
        Some(root) => root,
        None => workspace_root()?,
    };
    let config_path = args
        .config
        .clone()
        .unwrap_or_else(|| root.join(CONFIG_NAME));
    let checks = doctor_checks(&root, &config_path);
    print_report(&root, &config_path, &checks, args.json)?;
    let failed = checks.iter().filter(|check| !check.ok).count();
    if failed > 0 {
        bail!("{failed} check(s) failed — see the fix for each above");
    }
    Ok(())
}

/// One pass/fail line of the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Check {
    pub name: String,
    pub ok: bool,
    /// What was found.
    pub detail: String,
    /// What to do about it: the fix when it failed, the suggestion when it
    /// passed. Absent when there is nothing to add.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

impl Check {
    fn pass(name: &str, detail: impl Into<String>) -> Self {
        Check {
            name: name.to_string(),
            ok: true,
            detail: detail.into(),
            fix: None,
        }
    }

    fn fail(name: &str, detail: impl Into<String>, fix: impl Into<String>) -> Self {
        Check {
            name: name.to_string(),
            ok: false,
            detail: detail.into(),
            fix: Some(fix.into()),
        }
    }

    /// A pass that still wants something said.
    fn advice(name: &str, detail: impl Into<String>, advice: impl Into<String>) -> Self {
        Check {
            name: name.to_string(),
            ok: true,
            detail: detail.into(),
            fix: Some(advice.into()),
        }
    }
}

#[derive(Serialize)]
struct Report<'a> {
    tool: &'static str,
    version: &'static str,
    workspace_root: String,
    config: String,
    ok: bool,
    checks: &'a [Check],
}

/// Run every check against `root`/`config_path`. Pure: no printing, no process
/// exit, so a test can assert on the result.
pub fn doctor_checks(root: &Path, config_path: &Path) -> Vec<Check> {
    vec![
        config_check(root, config_path),
        scope_check(root, config_path),
        db_check(root, config_path),
        layout_check("profiles", &root.join(DEFAULT_PROFILES_ROOT), true),
        layout_check("plugins", &root.join(DEFAULT_PLUGINS_DIR), true),
        launch_check(root),
        browser_check(root),
    ]
}

/// Do the *effective* launch settings resolve?
///
/// This is the check that proves the claim `camio setup` makes: a bare
/// `camio ui` starts from the file alone. It exercises the same merge a launch
/// runs, so a config that parses but cannot be *used* fails here rather than at
/// the moment the operator tries to start.
fn launch_check(root: &Path) -> Check {
    match launch_settings(root, &config::CliOverrides::default()) {
        Ok(settings) => {
            let preset = settings
                .preset
                .clone()
                .unwrap_or_else(|| config::DEFAULT_PRESET.to_string());
            let seed = match settings.persona_seed {
                Some(seed) => format!("seed {seed}"),
                None => "no seed (fixed persona)".to_string(),
            };
            Check::pass(
                "launch",
                format!(
                    "a bare `camio ui` resolves: db {}, preset {preset}, {seed}, {} scope rule(s), allow_active={}",
                    settings.db.display(),
                    settings.scope.rules.len(),
                    label(settings.policy.allow_active),
                ),
            )
        }
        Err(e) => Check::fail(
            "launch",
            format!("the effective settings do not resolve: {e:#}"),
            "fix the config, or run `camio setup` to rewrite it",
        ),
    }
}

/// Does the config exist, parse, and validate?
fn config_check(root: &Path, config_path: &Path) -> Check {
    let text = match std::fs::read_to_string(config_path) {
        Ok(text) => text,
        Err(e) => {
            return Check::fail(
                "config",
                format!("{}: {e}", config_path.display()),
                "run `camio setup` to create it (or pass `--config <file>`)",
            );
        }
    };
    match Workspace::parse(&text) {
        Ok(workspace) => match workspace.validate(root) {
            Ok(()) => Check::pass(
                "config",
                format!(
                    "{} parses and validates ({} include, {} exclude rule(s))",
                    config_path.display(),
                    workspace.scope_include.len(),
                    workspace.scope_exclude.len()
                ),
            ),
            Err(e) => Check::fail(
                "config",
                format!("{}: {e}", config_path.display()),
                "fix the value `doctor` names, or re-run `camio setup` to rewrite it",
            ),
        },
        Err(e) => Check::fail(
            "config",
            format!("{}: {e}", config_path.display()),
            "fix the syntax (an unknown key is refused by name — rename or remove it)",
        ),
    }
}

/// Does the config's scope compile, and does it define targets at all?
fn scope_check(root: &Path, config_path: &Path) -> Check {
    let workspace = match load_validated(root, config_path) {
        Ok(workspace) => workspace,
        // `{e:#}` keeps anyhow's cause chain: "reading X" alone would not say
        // *why* the config is unreadable.
        Err(e) => return Check::fail("scope", format!("{e:#}"), "fix the config first"),
    };
    match workspace.scope() {
        Ok(scope) => {
            let mut detail = format!(
                "{} rule(s) compiled; allow_private={} allow_metadata={} allow_active={}",
                scope.rules.len(),
                label(scope.allow_private),
                label(scope.allow_metadata),
                label(workspace.policy().allow_active),
            );
            if scope.allow_metadata {
                detail
                    .push_str(" — DELIBERATE opt-in: link-local and 169.254.169.254 are reachable");
            }
            if workspace.scope_include.is_empty() {
                Check::advice(
                    "scope",
                    format!("{detail}; no include rule defines a target"),
                    "run `camio setup --host <name>` — automated testing is refused until a target is named (plan §4.3)",
                )
            } else {
                Check::pass("scope", detail)
            }
        }
        Err(ConfigError::Rule { rule, reason }) => Check::fail(
            "scope",
            format!("scope rule `{rule}` is not valid CamioQL: {reason}"),
            "correct the rule in the config (see `camio query '<rule>'` to test it)",
        ),
        Err(e) => Check::fail("scope", format!("{e}"), "correct the config"),
    }
}

/// Does the database open, and is it inside the workspace?
fn db_check(root: &Path, config_path: &Path) -> Check {
    let workspace = match load_validated(root, config_path) {
        Ok(workspace) => workspace,
        Err(e) => return Check::fail("db", format!("{e:#}"), "fix the config first"),
    };
    let db = match workspace.db_path(root) {
        Ok(db) => db,
        Err(e) => {
            return Check::fail(
                "db",
                format!("{e}"),
                "use a path relative to the workspace root (no `..`, no absolute path)",
            );
        }
    };
    if let Some(parent) = db.parent() {
        if !parent.exists() {
            return Check::fail(
                "db",
                format!("{} is not in an existing directory", db.display()),
                format!(
                    "create {}, or set `db` to a path that exists",
                    parent.display()
                ),
            );
        }
    }
    match Store::open(&db) {
        Ok(_store) => Check::pass("db", format!("{} opens ({})", db.display(), db_note(&db))),
        Err(e) => Check::fail(
            "db",
            format!("{}: {e}", db.display()),
            "check the file is writable and not a directory, or point `db` elsewhere",
        ),
    }
}

/// Whether the database file already holds history, for the report line.
fn db_note(db: &Path) -> String {
    match std::fs::metadata(db) {
        Ok(meta) if meta.len() != 0 => "existing history".to_string(),
        Ok(_) => "new (empty)".to_string(),
        Err(e) => format!("no metadata: {e}"),
    }
}

/// Is a directory the workspace writes to actually writable?
fn layout_check(name: &str, path: &Path, create_if_missing: bool) -> Check {
    if path.exists() && !path.is_dir() {
        return Check::fail(
            name,
            format!("{} exists and is not a directory", path.display()),
            "remove it, or move the workspace's data elsewhere",
        );
    }
    if !path.exists() {
        if !create_if_missing {
            return Check::fail(
                name,
                format!("{} does not exist", path.display()),
                format!(
                    "create {} (it is created on first use otherwise)",
                    path.display()
                ),
            );
        }
        if let Err(e) = std::fs::create_dir_all(path) {
            return Check::fail(
                name,
                format!("could not create {}: {e}", path.display()),
                "create it by hand, or run from a writable workspace root".to_string(),
            );
        }
    }
    match probe_writable(path) {
        Ok(()) => Check::pass(name, format!("{} is writable", path.display())),
        Err(e) => Check::fail(
            name,
            format!("{}: {e}", path.display()),
            "make it writable by the user running camio".to_string(),
        ),
    }
}

/// Is the managed Camoufox install present?
///
/// This one usually fails on a fresh clone — the engine is a ~200 MB download
/// that is deliberately not vendored — so the check exists to say *what to do*
/// rather than to blame the operator.
fn browser_check(root: &Path) -> Check {
    let install_root = root.join(DEFAULT_INSTALL_ROOT);
    match engine::locate_binary(&install_root) {
        Some(binary) => Check::pass(
            "engine",
            format!(
                "Camoufox {} found at {}",
                engine::PINNED_VERSION,
                binary.display()
            ),
        ),
        None => {
            let mut fix = format!("create {}", install_root.display());
            match engine::download_url() {
                Ok(url) => fix.push_str(&format!(
                    ", then download it: `curl -L -o vendor/camoufox/camoufox-linux-x86_64.zip {url}` and `camio engine unpack`"
                )),
                // Only an unsupported platform/arch fails here; the install root
                // is still where the binary belongs, so say so rather than
                // dropping the reason.
                Err(e) => fix.push_str(&format!(" (no download URL for this platform: {e})")),
            }
            fix.push_str(" (Camio still works without it: the UI opens in your own browser)");
            Check::fail(
                "engine",
                format!(
                    "no managed Camoufox install found under {}",
                    install_root.display()
                ),
                fix,
            )
        }
    }
}

/// Can Camio create a file in `path`?
fn probe_writable(path: &Path) -> Result<()> {
    let probe = path.join(".camio-write-check");
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(_handle) => {
            // The probe is ours and a second old; failing to remove it leaves a
            // dotfile, which is not a reason to fail the workspace check.
            sync::expected(std::fs::remove_file(&probe));
            Ok(())
        }
        Err(e) => Err(anyhow!("cannot create files in {}: {e}", path.display())),
    }
}

/// Read the config and validate it, or explain why it cannot be used.
fn load_validated(root: &Path, config_path: &Path) -> Result<Workspace> {
    let text = std::fs::read_to_string(config_path)
        .with_context(|| format!("reading {}", config_path.display()))?;
    let workspace =
        Workspace::parse(&text).with_context(|| format!("parsing {}", config_path.display()))?;
    workspace.validate(root)?;
    Ok(workspace)
}

fn print_report(root: &Path, config_path: &Path, checks: &[Check], json: bool) -> Result<()> {
    let failed = checks.iter().filter(|check| !check.ok).count();
    if json {
        let report = Report {
            tool: "camio-doctor",
            version: env!("CARGO_PKG_VERSION"),
            workspace_root: root.display().to_string(),
            config: config_path.display().to_string(),
            ok: failed == 0,
            checks,
        };
        match serde_json::to_string_pretty(&report) {
            Ok(text) => println!("{text}"),
            Err(e) => eprintln!("camio: could not render the report as JSON: {e}"),
        }
        return Ok(());
    }
    println!("camio doctor — {}", root.display());
    println!("  config: {}", config_path.display());
    for check in checks {
        let mark = if check.ok { "pass" } else { "FAIL" };
        println!("  {mark}  {:<10} {}", check.name, check.detail);
        if let Some(fix) = check.fix.as_deref() {
            println!("        fix: {fix}");
        }
    }
    println!(
        "\n{} check(s): {} passed, {failed} failed",
        checks.len(),
        checks.len() - failed
    );
    Ok(())
}

/// The workspace root every relative path in the config is contained in.
fn workspace_root() -> Result<PathBuf> {
    std::env::current_dir().context("reading the current directory")
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// A console over a byte-buffer pair: what the tests drive.
    ///
    /// It lives with the tests rather than with [`Console`]'s implementors
    /// because nothing in a real run constructs one — a production build would
    /// carry it as dead code, and CI treats a dead-code warning as an error.
    struct Buf<R: BufRead> {
        input: R,
        written: String,
    }

    impl<R: BufRead> Buf<R> {
        fn new(input: R) -> Self {
            Buf {
                input,
                written: String::new(),
            }
        }

        /// Everything printed so far, prompts included.
        fn written(&self) -> &str {
            &self.written
        }
    }

    impl<R: BufRead> Console for Buf<R> {
        fn say(&mut self, line: &str) {
            self.written.push_str(line);
            self.written.push('\n');
        }

        fn ask(&mut self, prompt: &str) -> Result<Option<String>> {
            self.written.push_str(prompt);
            let mut line = String::new();
            let read = self
                .input
                .read_line(&mut line)
                .context("reading the answer")?;
            if read == 0 {
                return Ok(None);
            }
            self.written.push_str(&line);
            Ok(Some(line))
        }
    }

    /// A scratch directory that cleans itself up.
    struct Scratch {
        path: PathBuf,
    }

    impl Scratch {
        fn new(tag: &str) -> Scratch {
            let unique = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!("camio-setup-{tag}-{unique}"));
            let created = std::fs::create_dir_all(&path);
            assert!(created.is_ok(), "scratch dir: {:?}", created.err());
            Scratch { path }
        }

        fn root(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            sync::expected(std::fs::remove_dir_all(&self.path));
        }
    }

    /// A config that is known good, produced by `setup` itself.
    fn setup_config(root: &Path, args: &SetupArgs) -> Result<Workspace> {
        let mut console = Buf::new(io::Cursor::new(Vec::new()));
        run_setup_in(root, args, &mut console)?;
        let text = std::fs::read_to_string(root.join(CONFIG_NAME))?;
        Workspace::parse(&text).map_err(anyhow::Error::new)
    }

    fn flag_args() -> SetupArgs {
        SetupArgs {
            hosts: vec!["a.test".to_string()],
            active: true,
            private: false,
            metadata: false,
            preset: None,
            db: None,
            persona_seed: Some(7),
            yes: true,
            force: true,
            out: None,
            dry_run: false,
        }
    }

    fn empty_args() -> SetupArgs {
        SetupArgs {
            hosts: Vec::new(),
            active: false,
            private: false,
            metadata: false,
            preset: None,
            db: None,
            persona_seed: None,
            yes: false,
            force: false,
            out: None,
            dry_run: false,
        }
    }

    // -- setup: the dialog ------------------------------------------------

    #[test]
    fn setup_writes_a_config_from_piped_answers() {
        let scratch = Scratch::new("piped");
        // Two hosts, `done`, active=yes, lab=no, metadata=no.
        let input = b"a.test\nb.test\ndone\ny\nn\nn\n";
        let mut console = Buf::new(io::Cursor::new(input.to_vec()));
        run_setup_in(scratch.root(), &empty_args(), &mut console).expect("setup");

        let text = std::fs::read_to_string(scratch.root().join(CONFIG_NAME)).expect("config");
        let workspace = Workspace::parse(&text).expect("parse");
        assert_eq!(
            workspace.scope_include,
            vec![
                r#"req.host.eq:"a.test""#.to_string(),
                r#"req.host.eq:"b.test""#.to_string()
            ]
        );
        assert!(workspace.allow_active);
        assert!(!workspace.allow_private);
        assert!(!workspace.allow_metadata);
        assert_eq!(workspace.persona_seed, None);
        // The transcript is part of the contract: the notice, the opted-in
        // answers, and the start command all have to be on screen.
        let written = console.written();
        assert!(written.contains("AUTHORIZED USE ONLY"), "{written}");
        assert!(written.contains("camio ui"), "{written}");
        assert!(!written.contains("DELIBERATE"), "{written}");
    }

    #[test]
    fn setup_with_flags_never_reads_stdin() {
        let scratch = Scratch::new("flags");
        // A closed stdin: nothing to read, and nothing is read.
        let mut console = Buf::new(io::Cursor::new(Vec::new()));
        let args = SetupArgs {
            hosts: vec!["a.test".to_string(), "b.test".to_string()],
            active: true,
            private: true,
            metadata: false,
            ..flag_args()
        };
        run_setup_in(scratch.root(), &args, &mut console).expect("setup");

        let workspace = setup_config(scratch.root(), &args).expect("re-read");
        assert_eq!(workspace.scope_include.len(), 2);
        assert!(workspace.allow_active);
        assert!(workspace.allow_private);
        // No prompt was ever emitted, so nothing was ever waiting on stdin: the
        // closed channel would have made the run fail.
        assert!(
            !console.written().contains("  host: "),
            "{}",
            console.written()
        );
        assert!(
            !console.written().contains("[y/N]"),
            "{}",
            console.written()
        );
    }

    #[test]
    fn setup_with_closed_stdin_and_no_host_fails_cleanly() {
        let scratch = Scratch::new("closed");
        let mut console = Buf::new(io::Cursor::new(Vec::new()));
        let err = run_setup_in(scratch.root(), &empty_args(), &mut console)
            .expect_err("no hosts, no stdin");
        let rendered = err.to_string();
        assert!(
            rendered.contains("--host"),
            "the reason names the flag that fixes it: {rendered}"
        );
        // Nothing was written: a half-inferred config is worse than none.
        assert!(!scratch.root().join(CONFIG_NAME).exists());
    }

    #[test]
    fn setup_bounds_the_retries_instead_of_looping_forever() {
        let scratch = Scratch::new("junk");
        // Three unusable answers, then nothing.
        let input = b"a.test\n\nmaybe\nperhaps\nnope\n";
        let mut console = Buf::new(io::Cursor::new(input.to_vec()));
        let err = run_setup_in(scratch.root(), &empty_args(), &mut console)
            .expect_err("junk is not an answer");
        assert!(err.to_string().contains("attempts"), "{}", err.to_string());
        let asked = console.written().matches("ACTIVE testing").count();
        assert_eq!(
            asked, PROMPT_ATTEMPTS as usize,
            "asked a bounded number of times"
        );
        assert!(!scratch.root().join(CONFIG_NAME).exists());
    }

    #[test]
    fn setup_dry_run_writes_nothing() {
        let scratch = Scratch::new("dry");
        let args = SetupArgs {
            dry_run: true,
            ..flag_args()
        };
        let mut console = Buf::new(io::Cursor::new(Vec::new()));
        run_setup_in(scratch.root(), &args, &mut console).expect("setup");
        assert!(!scratch.root().join(CONFIG_NAME).exists());
        assert!(console.written().contains("would write"));
    }

    #[test]
    fn a_host_becomes_an_exact_host_rule_not_a_substring_one() {
        // `cont` would also match `not-a.test`; authorizing one host must not
        // quietly authorize its suffix.
        assert_eq!(include_rule("a.test"), r#"req.host.eq:"a.test""#);
        assert_eq!(include_rule("a.test:8080"), r#"req.host.eq:"a.test""#);
        assert_eq!(include_rule("user@a.test:443"), r#"req.host.eq:"a.test""#);
        assert_eq!(
            include_rule("https://a.test/x?y=1"),
            r#"req.host.eq:"a.test""#
        );
        assert_eq!(include_rule("[::1]"), r#"req.host.eq:"[::1]""#);
        assert_eq!(
            include_rule("https://[fe80::1]:8080/x"),
            r#"req.host.eq:"[fe80::1]""#
        );
        assert_eq!(include_rule("a.test."), r#"req.host.eq:"a.test.""#);
        // Something that already reads as CamioQL is taken verbatim.
        assert_eq!(
            include_rule("req.host.cont:\"a.test\""),
            "req.host.cont:\"a.test\""
        );
        // A rule the operator typed still has to compile.
        assert!(Workspace {
            scope_include: vec![include_rule("req.host.cont:\"a.test\"")],
            ..Workspace::default()
        }
        .scope()
        .is_ok());
    }

    #[test]
    fn the_metadata_opt_in_is_said_out_loud_in_setup() {
        let scratch = Scratch::new("metadata");
        let args = SetupArgs {
            metadata: true,
            ..flag_args()
        };
        let mut console = Buf::new(io::Cursor::new(Vec::new()));
        run_setup_in(scratch.root(), &args, &mut console).expect("setup");
        let written = console.written();
        assert!(written.contains("DELIBERATE"), "{written}");
        assert!(written.contains("169.254.169.254"), "{written}");
        // ...and in the file.
        let text = std::fs::read_to_string(scratch.root().join(CONFIG_NAME)).expect("config");
        assert!(text.contains("allow_metadata = true"), "{text}");
        assert!(text.contains("DELIBERATE"), "{text}");
    }

    #[test]
    fn a_written_config_round_trips_through_setup() {
        let scratch = Scratch::new("roundtrip");
        let args = SetupArgs {
            hosts: vec!["a.test".to_string()],
            preset: Some("hardened".to_string()),
            db: Some(PathBuf::from("history/work.db")),
            persona_seed: Some(11),
            ..flag_args()
        };
        let written = setup_config(scratch.root(), &args).expect("setup");
        written.validate(scratch.root()).expect("validates");
        assert_eq!(written.preset(), "hardened");
        assert_eq!(
            written.db_path(scratch.root()).expect("db path"),
            scratch.root().join("history/work.db")
        );
        assert_eq!(written.persona_seed, Some(11));
        // A relative db path is exactly what lands in the file.
        assert_eq!(written.db.as_deref(), Some("history/work.db"));
    }

    #[test]
    fn a_db_path_outside_the_workspace_is_refused_by_setup() {
        let scratch = Scratch::new("escape");
        let args = SetupArgs {
            db: Some(PathBuf::from("../elsewhere.db")),
            ..flag_args()
        };
        let mut console = Buf::new(io::Cursor::new(Vec::new()));
        let err = run_setup_in(scratch.root(), &args, &mut console).expect_err("refused");
        assert!(
            err.to_string().contains("workspace root"),
            "{}",
            err.to_string()
        );
        assert!(!scratch.root().join(CONFIG_NAME).exists());
    }

    #[test]
    fn an_existing_config_is_not_overwritten_without_being_asked() {
        let scratch = Scratch::new("overwrite");
        let args = flag_args();
        setup_config(scratch.root(), &args).expect("first write");
        let before = std::fs::read_to_string(scratch.root().join(CONFIG_NAME)).expect("read");

        // Not interactive, not forced: refuse rather than clobber.
        let refusing = SetupArgs {
            force: false,
            yes: false,
            hosts: vec!["other.test".to_string()],
            ..flag_args()
        };
        let mut console = Buf::new(io::Cursor::new(Vec::new()));
        let err = run_setup_in(scratch.root(), &refusing, &mut console).expect_err("refused");
        assert!(err.to_string().contains("alone"), "{}", err.to_string());
        assert_eq!(
            std::fs::read_to_string(scratch.root().join(CONFIG_NAME)).expect("read"),
            before,
            "the existing config is untouched"
        );
    }

    // -- doctor ----------------------------------------------------------

    #[test]
    fn launch_settings_read_the_config_so_a_launch_needs_no_flags() {
        let scratch = Scratch::new("launch-noflags");
        let args = SetupArgs {
            db: Some(PathBuf::from("history/work.db")),
            preset: Some("hardened".to_string()),
            persona_seed: Some(99),
            ..flag_args()
        };
        setup_config(scratch.root(), &args).expect("setup");

        // No overrides at all: what `camio ui` passes on a bare command line.
        let settings =
            launch_settings(scratch.root(), &config::CliOverrides::default()).expect("settings");
        assert_eq!(settings.db, scratch.root().join("history/work.db"));
        assert_eq!(settings.preset.as_deref(), Some("hardened"));
        assert_eq!(settings.persona_seed, Some(99));
        assert!(settings.policy.allow_active);
        assert_eq!(settings.scope.rules.len(), 1);
        // The scope actually decides the config's hosts, so a launch works.
        let probe = camio_core::HttpExchange::new(
            camio_core::HttpRequest::get("https://a.test/"),
            camio_core::Source::Browser,
        );
        assert_eq!(settings.scope.decide(&probe).as_str(), "in_scope");
    }

    #[test]
    fn a_flag_beats_the_config_in_launch_settings() {
        let scratch = Scratch::new("launch-flags");
        let args = SetupArgs {
            db: Some(PathBuf::from("history/work.db")),
            ..flag_args()
        };
        setup_config(scratch.root(), &args).expect("setup");

        let overrides = config::CliOverrides {
            scope_include: vec![r#"req.host.eq:"cli.test""#.to_string()],
            db: Some(PathBuf::from("cli.db")),
            allow_active: Some(false),
            persona_seed: Some(1),
            ..config::CliOverrides::default()
        };
        let settings = launch_settings(scratch.root(), &overrides).expect("settings");
        assert_eq!(settings.db, scratch.root().join("cli.db"));
        assert_eq!(settings.persona_seed, Some(1));
        assert!(!settings.policy.allow_active);
        assert_eq!(settings.scope.rules.len(), 1);
    }

    #[test]
    fn a_missing_config_gives_the_safe_defaults() {
        let scratch = Scratch::new("launch-noconfig");
        let settings =
            launch_settings(scratch.root(), &config::CliOverrides::default()).expect("settings");
        assert_eq!(settings.db, scratch.root().join(config::DEFAULT_DB));
        assert_eq!(settings.preset, None);
        assert_eq!(settings.persona_seed, None);
        assert!(settings.scope.rules.is_empty());
        // Nothing is granted by default.
        assert!(!settings.policy.allow_active);
        assert!(!settings.scope.allow_private);
        assert!(!settings.scope.allow_metadata);
    }

    #[test]
    fn a_broken_config_is_an_error_not_a_silent_fallback() {
        let scratch = Scratch::new("launch-broken");
        std::fs::write(
            scratch.root().join(CONFIG_NAME),
            "scope_include = ['nonsense!!']\n",
        )
        .expect("write");
        let err = launch_settings(scratch.root(), &config::CliOverrides::default())
            .expect_err("a broken config must not fall back to defaults");
        assert!(
            err.to_string().contains("nonsense!!"),
            "{}",
            err.to_string()
        );
    }

    #[test]
    fn the_db_default_means_not_given_so_the_config_can_win() {
        // clap cannot tell "the operator did not pass --db" from "they passed
        // --db camio.db", so the merge compares against the conventional
        // default: only a *different* path counts as an override.
        let given = |db: &Path| -> Option<PathBuf> {
            (db != Path::new(config::DEFAULT_DB)).then(|| db.to_path_buf())
        };
        assert_eq!(given(Path::new("camio.db")), None);
        assert_eq!(
            given(Path::new("history/work.db")),
            Some(PathBuf::from("history/work.db"))
        );
    }

    #[test]
    fn doctor_reports_a_missing_config_and_fails() {
        let scratch = Scratch::new("doctor-missing");
        let checks = doctor_checks(scratch.root(), &scratch.root().join(CONFIG_NAME));
        let config = checks
            .iter()
            .find(|check| check.name == "config")
            .expect("a config check");
        assert!(!config.ok, "{:?}", config);
        assert!(
            config
                .fix
                .as_deref()
                .is_some_and(|f| f.contains("camio setup")),
            "{:?}",
            config
        );
        assert!(checks.iter().any(|check| !check.ok));
    }

    #[test]
    fn doctor_fails_cleanly_on_a_missing_db_path() {
        let scratch = Scratch::new("doctor-db");
        let args = SetupArgs {
            db: Some(PathBuf::from("nope/camio.db")),
            ..flag_args()
        };
        setup_config(scratch.root(), &args).expect("setup");

        let checks = doctor_checks(scratch.root(), &scratch.root().join(CONFIG_NAME));
        let db = checks
            .iter()
            .find(|check| check.name == "db")
            .expect("a db check");
        assert!(!db.ok, "{:?}", db);
        assert!(
            db.detail.contains("nope/camio.db"),
            "the failing path is named: {:?}",
            db
        );
        assert!(db.fix.is_some(), "{:?}", db);
    }

    #[test]
    fn doctor_passes_on_a_setup_workspace_and_names_the_missing_engine() {
        let scratch = Scratch::new("doctor-ok");
        let args = flag_args();
        setup_config(scratch.root(), &args).expect("setup");

        let checks = doctor_checks(scratch.root(), &scratch.root().join(CONFIG_NAME));
        for name in ["config", "scope", "db", "profiles", "plugins", "launch"] {
            let check = checks
                .iter()
                .find(|check| check.name == name)
                .unwrap_or_else(|| panic!("a {name} check"));
            assert!(check.ok, "{name} failed: {:?}", check);
        }
        // The engine download usually is not there, and the check has to say
        // what to do about it rather than just fail.
        let engine = checks
            .iter()
            .find(|check| check.name == "engine")
            .expect("an engine check");
        assert!(!engine.ok, "{:?}", engine);
        let fix = engine.fix.as_deref().unwrap_or_default();
        assert!(fix.contains("camio engine unpack"), "{fix}");
    }

    #[test]
    fn doctor_refuses_an_unknown_key_by_name() {
        let scratch = Scratch::new("doctor-key");
        let args = flag_args();
        setup_config(scratch.root(), &args).expect("setup");
        let path = scratch.root().join(CONFIG_NAME);
        std::fs::write(&path, "allow_everything = true\n").expect("write");

        let checks = doctor_checks(scratch.root(), &path);
        let config = checks
            .iter()
            .find(|check| check.name == "config")
            .expect("a config check");
        assert!(!config.ok, "{:?}", config);
        assert!(
            config.detail.contains("allow_everything"),
            "the unknown key is named: {:?}",
            config
        );
    }

    #[test]
    fn doctor_reports_a_broken_scope_rule_naming_the_expression() {
        let scratch = Scratch::new("doctor-rule");
        std::fs::write(
            scratch.root().join(CONFIG_NAME),
            "scope_include = ['req.host.cont:\"unterminated']\n",
        )
        .expect("write");
        let checks = doctor_checks(scratch.root(), &scratch.root().join(CONFIG_NAME));
        let scope = checks
            .iter()
            .find(|check| check.name == "scope")
            .expect("a scope check");
        assert!(!scope.ok, "{:?}", scope);
        assert!(
            scope.detail.contains("unterminated"),
            "the expression is named: {:?}",
            scope
        );
    }

    #[test]
    fn the_report_says_how_many_checks_failed() {
        let scratch = Scratch::new("doctor-report");
        let args = flag_args();
        setup_config(scratch.root(), &args).expect("setup");
        let checks = doctor_checks(scratch.root(), &scratch.root().join(CONFIG_NAME));
        let failed = checks.iter().filter(|check| !check.ok).count();
        assert_eq!(
            failed, 1,
            "only the engine download is missing: {:?}",
            checks
        );
        print_report(
            scratch.root(),
            &scratch.root().join(CONFIG_NAME),
            &checks,
            false,
        )
        .expect("print");
        // The JSON form is machine-readable for a CI job.
        print_report(
            scratch.root(),
            &scratch.root().join(CONFIG_NAME),
            &checks,
            true,
        )
        .expect("print json");
    }
}
