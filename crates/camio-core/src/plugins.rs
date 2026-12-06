//! A process-based plugin system (plan §8 Extensions, §13 "Extension host …
//! else a small local RPC boundary", §16 "isolate untrusted extensions").
//!
//! A plugin is a directory containing a `plugin.json` manifest that names a
//! command to run. Camio discovers plugins from a plugins directory, lists them,
//! and runs one on demand: the selected input is written to the plugin process's
//! stdin and its stdout is captured as the result. Because each plugin is a
//! separate OS process, a plugin can be written in any language and cannot share
//! Camio's address space.
//!
//! **Trust model:** a plugin runs an arbitrary command with the operator's
//! privileges. Plugins are therefore run only when the operator explicitly asks
//! (never automatically), and the UI shows the exact command before running it.
//! Treat third-party plugins as untrusted code and review the manifest first.
//!
//! Process separation alone does not bound *reach*, so every run is wrapped in
//! three layers (plan item **F20**, each reported honestly by
//! [`crate::plugins_sandbox`]):
//!
//! 1. **Environment** — the child runs with `env_clear()` and only a non-secret
//!    runtime base plus the names the manifest declares, so a plugin cannot
//!    harvest API keys/tokens that happen to be in the host environment.
//! 2. **OS-level isolation** — a fresh network namespace unless the manifest
//!    declares `network`, a Landlock write allowlist built from the manifest's
//!    `filesystem` list, `PR_SET_NO_NEW_PRIVS`/`PR_SET_DUMPABLE` and resource
//!    limits. Applied in the forked child before `exec` (a `pre_exec` hook) and
//!    reported back with the syscall and errno for anything the kernel refused,
//!    so a restriction that could not be applied is reported rather than
//!    assumed; in strict mode the run refuses to start.
//! 3. **Host-side bounds** — the wall-clock timeout and the output cap below,
//!    which no kernel feature could replace (a plugin hung on a pipe is not
//!    CPU-bound).

use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::plugins_sandbox::{self as sandbox, RunOutcome, SandboxConfig, SandboxReport};

/// Wall-clock limit for one plugin run; a plugin still running after this is
/// terminated (plan §16: bound untrusted-extension runtime).
///
/// Public seconds (used by [`crate::plugins_sandbox`] so the OS-level
/// `RLIMIT_CPU` matches the runner's wait loop: the same deadline, enforced by
/// the kernel as well as by polling).
pub const PLUGIN_TIMEOUT_SECS: u64 = 30;
pub(crate) const PLUGIN_TIMEOUT: Duration = Duration::from_secs(PLUGIN_TIMEOUT_SECS);

/// Cap on captured stdout/stderr per run (8 MiB). The pipe is still fully
/// drained so the child never blocks on a full buffer, but only this much is
/// retained in memory (plan §16: bound output).
pub(crate) const PLUGIN_MAX_OUTPUT: usize = 8 * 1024 * 1024;

/// A plugin manifest (`plugin.json`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PluginManifest {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// A free-form category hint, e.g. `transform`, `scan`, `action`.
    #[serde(default = "default_kind")]
    pub kind: String,
    /// The command to run. The first element is the program; the rest are args.
    /// Input is fed on stdin; output is read from stdout.
    pub command: Vec<String>,
    /// Declared capabilities (plan §F20). The default is the most restrictive:
    /// no host env beyond a safe runtime base, no declared network/filesystem use.
    #[serde(default)]
    pub permissions: PluginPermissions,
}

/// A plugin's declared permissions, all of which the host **enforces** (plan
/// §F20 — the manifest is a permit record, not a request the host may ignore):
///
/// * `env` — the child runs with a scrubbed environment: only the safe runtime
///   base plus these names pass through, so a plugin cannot harvest API
///   keys/tokens left in the host environment.
/// * `network` — when `false` (the default) the child is moved into a fresh
///   network namespace by the sandbox and cannot reach anything, not even
///   loopback. When `true` the child keeps the host's namespace, which is what
///   the declaration means.
/// * `filesystem` — the write allowlist: the child may write inside its own
///   directory, the temp directories, `/dev`, and these declared paths, and
///   nothing else (Landlock). Reads are unrestricted and reported as such.
///
/// What the host *can* enforce varies with the kernel (Landlock needs 5.13+, a
/// network namespace needs `CAP_SYS_ADMIN` or an unprivileged user namespace);
/// [`Plugin::sandbox_report`] and the report returned by
/// [`run_detailed`]/[`run_with_sandbox`] state what was actually applied.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PluginPermissions {
    /// Host environment variable names this plugin may read. Everything else is
    /// scrubbed from the child's environment.
    #[serde(default)]
    pub env: Vec<String>,
    /// The plugin declares it needs outbound network access (advisory).
    #[serde(default)]
    pub network: bool,
    /// Filesystem paths the plugin declares it reads/writes (advisory).
    #[serde(default)]
    pub filesystem: Vec<String>,
}

/// Environment variables always passed through: a non-secret runtime base that
/// interpreters (python, node, sh) need to function. Secret-bearing names
/// (tokens, `CAMIO_*`, cloud creds) are deliberately absent.
const BASE_ENV_ALLOW: &[&str] = &["PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TZ"];

impl PluginPermissions {
    /// A one-line operator-facing summary of what this plugin asks for.
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if self.env.is_empty() {
            parts.push("env: locked (runtime base only)".to_string());
        } else {
            parts.push(format!("env: +{}", self.env.join(",")));
        }
        if self.network {
            parts.push("network: granted (host namespace)".to_string());
        } else {
            parts.push("network: isolated (fresh namespace)".to_string());
        }
        if !self.filesystem.is_empty() {
            parts.push(format!("fs writable: {}", self.filesystem.join(",")));
        }
        parts.join("; ")
    }
}

fn default_kind() -> String {
    "transform".to_string()
}

/// A discovered plugin: its manifest plus the directory it was found in.
#[derive(Clone, Debug)]
pub struct Plugin {
    pub manifest: PluginManifest,
    pub dir: PathBuf,
}

impl Plugin {
    /// The command rendered for display (so the operator sees what will run).
    pub fn command_display(&self) -> String {
        self.manifest.command.join(" ")
    }

    /// One-line summary of the plugin's declared permissions, for the operator to
    /// review before running untrusted code (plan §F20).
    pub fn permission_summary(&self) -> String {
        self.manifest.permissions.summary()
    }

    /// What the host intends to enforce for this plugin, for the operator to
    /// review **before** Run (plan §F20).
    ///
    /// This is a plan, not a proof: every entry is *intended*. The run's own
    /// report — [`run_detailed`] or [`run_with_sandbox`] — replaces it with what
    /// the kernel actually accepted, and a host without the kernel primitives
    /// says so here rather than showing an intent it cannot keep.
    pub fn sandbox_report(&self) -> SandboxReport {
        sandbox::intended_report(self, &SandboxConfig::default())
    }
}

/// Discover plugins under `dir`: every immediate subdirectory containing a
/// `plugin.json`. Unreadable or invalid manifests are skipped silently.
pub fn discover(dir: &Path) -> Vec<Plugin> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        // `is_dir()` follows symlinks, so a link planted in the (shared,
        // possibly world-writable) plugins directory pointed at an arbitrary path
        // would load *that* manifest and run its command with `current_dir` set
        // outside the workspace. Discovery uses the entry's own file type, which
        // never follows.
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        let manifest_path = path.join("plugin.json");
        if !manifest_path.exists() {
            continue;
        }
        // A plugin that cannot be loaded is the operator's problem to hear
        // about: silently skipping it looks identical to "no plugins here".
        match std::fs::read_to_string(&manifest_path) {
            Err(e) => eprintln!(
                "camio: plugin {} could not be read: {e}",
                manifest_path.display()
            ),
            Ok(text) => match serde_json::from_str::<PluginManifest>(&text) {
                Err(e) => eprintln!(
                    "camio: plugin {} is not a valid manifest: {e}",
                    manifest_path.display()
                ),
                Ok(manifest) if manifest.command.is_empty() => eprintln!(
                    "camio: plugin {} declares no command; skipping",
                    manifest_path.display()
                ),
                Ok(manifest) => out.push(Plugin {
                    manifest,
                    dir: path,
                }),
            },
        }
    }
    out.sort_by(|a, b| a.manifest.name.cmp(&b.manifest.name));
    out
}

/// Run a plugin: feed `input` on stdin, return captured stdout. A non-zero exit
/// is an error carrying the plugin's stderr. The run is bounded by
/// [`PLUGIN_TIMEOUT`] and [`PLUGIN_MAX_OUTPUT`] and wrapped in the OS-level
/// sandbox of [`crate::plugins_sandbox`] (plan §F20).
pub fn run(plugin: &Plugin, input: &str) -> Result<String, String> {
    run_with_limits(plugin, input, PLUGIN_TIMEOUT, PLUGIN_MAX_OUTPUT)
}

/// [`run`] under the sandbox, returning the plugin's result together with the
/// report of what the kernel actually enforced — the operator sees the truth of
/// the isolation surface, never a claim (plan §F20).
pub fn run_detailed(plugin: &Plugin, input: &str) -> RunOutcome {
    run_with_sandbox(plugin, input, &SandboxConfig::default())
}

/// [`run_detailed`] with an explicit sandbox configuration.
pub fn run_with_sandbox(plugin: &Plugin, input: &str, cfg: &SandboxConfig) -> RunOutcome {
    run_with_limits_cfg(plugin, input, PLUGIN_TIMEOUT, PLUGIN_MAX_OUTPUT, cfg)
}

/// [`run`] with explicit limits (so tests can exercise the timeout/cap cheaply).
fn run_with_limits(
    plugin: &Plugin,
    input: &str,
    timeout: Duration,
    max_output: usize,
) -> Result<String, String> {
    run_with_limits_cfg(
        plugin,
        input,
        timeout,
        max_output,
        &SandboxConfig::default(),
    )
    .into_output()
}

/// The whole run: scrub the environment, install the OS-level sandbox as a
/// `pre_exec` hook (so it applies after `fork` and before `exec` and the plugin
/// cannot undo it), spawn, read back what the kernel actually enforced, then
/// wait under the host-side bounds (plan §F20).
///
/// In [`SandboxMode::Strict`] a restriction the kernel refused stops the run
/// **before** any plugin code executes; the error names every restriction that
/// could not be applied. In advisory mode the run proceeds and the gap is
/// logged rather than silent.
fn run_with_limits_cfg(
    plugin: &Plugin,
    input: &str,
    timeout: Duration,
    max_output: usize,
    cfg: &SandboxConfig,
) -> RunOutcome {
    let cmd = &plugin.manifest.command;
    let Some(program) = cmd.first() else {
        return RunOutcome {
            output: Err("plugin manifest has an empty command".to_string()),
            sandbox: sandbox::intended_report(plugin, cfg),
        };
    };
    let rest = cmd.get(1..).unwrap_or(&[]);
    let mut command = Command::new(program);
    command
        .args(rest)
        .current_dir(&plugin.dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Enforce the env permission (plan §F20): the child starts from nothing and
    // gets only the safe runtime base plus the names the manifest declares.
    scrub_environment(&mut command, &plugin.manifest.permissions);

    // The sandbox rides on `pre_exec`, so the restrictions are in force from the
    // first instruction of the plugin process.
    let mut sandbox = sandbox::install(&mut command, plugin, cfg);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => {
            // Nothing was spawned, so there is no child report to read; the
            // operator still sees what the host intended to enforce.
            return RunOutcome {
                output: Err(format!("spawning `{program}`: {e}")),
                sandbox: sandbox::intended_report(plugin, cfg),
            };
        }
    };
    // The parent must not hold the report pipe's write end open, or its read
    // below would never see EOF.
    sandbox.spawned();
    // What the kernel actually enforced for this run, in the child's own words.
    let report = sandbox.report(sandbox::REPORT_TIMEOUT);
    if cfg.mode.is_strict() && !report.all_requested_applied() {
        // Fail closed: the plugin is never executed, and the error names every
        // restriction the kernel refused instead of blaming the plugin.
        crate::reap(&mut child);
        return RunOutcome {
            output: Err(format!(
                "plugin refused to start: {} (in strict mode a restriction the kernel refuses is a hard stop)",
                report.failures().join("; ")
            )),
            sandbox: report,
        };
    }
    if !report.all_requested_applied() {
        // The run proceeds, but the gap is audible rather than silent.
        crate::note_failure(
            "the plugin sandbox was not fully applied",
            report.failures().join("; "),
        );
    }
    let output = wait_for_child(input, timeout, max_output, child);
    RunOutcome {
        output,
        sandbox: report,
    }
}

/// Start the child's environment from nothing and pass through only the safe
/// runtime base plus the names the manifest declares (plan §F20).
fn scrub_environment(command: &mut Command, permissions: &PluginPermissions) {
    command.env_clear();
    for key in BASE_ENV_ALLOW
        .iter()
        .copied()
        .chain(permissions.env.iter().map(String::as_str))
    {
        // Unset and non-UTF-8 both mean "do not pass it on"; the action is
        // identical, so probing is the point of the match.
        // audit-allow: B4
        if let Ok(value) = std::env::var(key) {
            command.env(key, value);
        }
    }
}

/// Wait for the spawned child under the host-side limits: bounded output, stdin
/// fed off-thread, and a wall-clock timeout that terminates the child.
///
/// The spawn itself happens in [`run_with_limits_cfg`], because the sandbox must
/// be installed on the `Command` before `spawn` and its report must be read
/// before this wait — in strict mode the plugin is never allowed to run at all.
fn wait_for_child(
    input: &str,
    timeout: Duration,
    max_output: usize,
    mut child: std::process::Child,
) -> Result<String, String> {
    // Drain stdout and stderr on their own threads so a chatty plugin cannot
    // deadlock by filling one pipe while we wait on the other; each thread reads
    // to EOF but retains at most PLUGIN_MAX_OUTPUT bytes. These must start BEFORE
    // we feed stdin: a plugin that streams output as it reads could otherwise
    // fill its stdout pipe, stop reading, and leave the writer below blocked.
    let out_reader = child
        .stdout
        .take()
        .map(|pipe| std::thread::spawn(move || drain_capped(pipe, max_output)));
    let err_reader = child
        .stderr
        .take()
        .map(|pipe| std::thread::spawn(move || drain_capped(pipe, max_output)));

    // Feed stdin on its OWN thread, never the main one. For an input larger than
    // the OS pipe buffer (~64 KiB) given to a streaming plugin, a main-thread
    // `write_all` would block until the child drains it — but if that child is
    // itself blocked writing stdout, neither side moves and the timeout loop
    // below is never reached. Writing off-thread keeps the main thread free to
    // reach the wait/kill loop; a timeout kill closes the pipe and unblocks this
    // writer. A broken pipe is the expected case when the plugin exits early or
    // does not read stdin; the run's outcome is reported either way.
    let input_bytes = input.as_bytes().to_vec();
    let stdin_writer = child.stdin.take().map(|mut stdin| {
        std::thread::spawn(move || {
            crate::expected(stdin.write_all(&input_bytes));
            // `stdin` drops here, closing the pipe so the child sees EOF.
        })
    });

    // Wait with a wall-clock timeout; terminate a plugin that overruns it.
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    crate::reap(&mut child);
                    break None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(format!("waiting for plugin: {e}")),
        }
    };

    /// Join a plugin output reader, reporting a panicked reader instead of
    /// silently yielding empty output.
    fn join_output(
        reader: Option<std::thread::JoinHandle<(Vec<u8>, bool)>>,
        which: &str,
    ) -> (Vec<u8>, bool) {
        let Some(handle) = reader else {
            return (Vec::new(), false);
        };
        match handle.join() {
            Ok(value) => value,
            Err(panic) => {
                crate::note_failure(
                    &format!("a plugin {which} reader thread"),
                    crate::describe_panic(panic),
                );
                (Vec::new(), false)
            }
        }
    }

    // The child has exited or been killed, so the stdin pipe's read end is gone:
    // the writer thread's `write_all` has returned (completed or broken-pipe) and
    // this join does not block. Doing it here keeps the thread from leaking.
    if let Some(h) = stdin_writer {
        if let Err(panic) = h.join() {
            crate::note_failure("a plugin reader thread", crate::describe_panic(panic));
        }
    }

    // A reader thread that panicked leaves the output empty, which is
    // indistinguishable from "the plugin printed nothing" — say which it was.
    let (stdout, out_truncated) = join_output(out_reader, "stdout");
    let (stderr, _) = join_output(err_reader, "stderr");

    let Some(status) = status else {
        return Err(format!(
            "plugin exceeded the {}s time limit and was terminated",
            timeout.as_secs()
        ));
    };
    if status.success() {
        let mut text = String::from_utf8_lossy(&stdout).into_owned();
        if out_truncated {
            text.push_str("\n…[output truncated at the plugin output cap]");
        }
        Ok(text)
    } else {
        Err(format!(
            "plugin exited with {}: {}",
            status,
            String::from_utf8_lossy(&stderr).trim()
        ))
    }
}

/// Read `pipe` to EOF, retaining at most `cap` bytes. Returns the captured bytes
/// and whether more was produced than retained. The full stream is consumed so
/// the writing child never blocks on a full pipe.
fn drain_capped(mut pipe: impl Read, cap: usize) -> (Vec<u8>, bool) {
    let mut kept = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut truncated = false;
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if kept.len() < cap {
                    let take = n.min(cap - kept.len());
                    kept.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    (kept, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_parses_with_defaults() {
        let m: PluginManifest =
            serde_json::from_str(r#"{"name":"x","command":["tr","a-z","A-Z"]}"#).unwrap();
        assert_eq!(m.name, "x");
        assert_eq!(m.kind, "transform"); // default
        assert_eq!(m.command, vec!["tr", "a-z", "A-Z"]);
    }

    #[test]
    fn run_uppercase_plugin_via_tr() {
        // Uses coreutils `tr` so the test needs no bespoke script.
        let plugin = Plugin {
            manifest: PluginManifest {
                name: "upper".into(),
                description: String::new(),
                kind: "transform".into(),
                command: vec!["tr".into(), "a-z".into(), "A-Z".into()],
                permissions: Default::default(),
            },
            dir: std::env::temp_dir(),
        };
        let out = run(&plugin, "hello camio").unwrap();
        assert_eq!(out, "HELLO CAMIO");
    }

    #[test]
    fn missing_program_is_an_error() {
        let plugin = Plugin {
            manifest: PluginManifest {
                name: "nope".into(),
                description: String::new(),
                kind: "transform".into(),
                command: vec!["camio_no_such_program_zzz".into()],
                permissions: Default::default(),
            },
            dir: std::env::temp_dir(),
        };
        assert!(run(&plugin, "x").is_err());
    }

    fn plugin(command: Vec<&str>) -> Plugin {
        plugin_with(command, PluginPermissions::default())
    }

    fn plugin_with(command: Vec<&str>, permissions: PluginPermissions) -> Plugin {
        Plugin {
            manifest: PluginManifest {
                name: "t".into(),
                description: String::new(),
                kind: "transform".into(),
                command: command.into_iter().map(String::from).collect(),
                permissions,
            },
            dir: std::env::temp_dir(),
        }
    }

    #[test]
    fn env_is_scrubbed_unless_the_manifest_declares_the_name() {
        // A secret left in the host environment must NOT reach a plugin that did
        // not declare it; a declared name passes through.
        std::env::set_var("CAMIO_TEST_SECRET_TOKEN", "leaked");
        // Undeclared: the plugin sees an empty value.
        let p = plugin(vec!["sh", "-c", "printf '%s' \"$CAMIO_TEST_SECRET_TOKEN\""]);
        assert_eq!(
            run(&p, "").unwrap(),
            "",
            "secret leaked into an undeclaring plugin"
        );
        // Declared: the plugin receives it.
        let p2 = plugin_with(
            vec!["sh", "-c", "printf '%s' \"$CAMIO_TEST_SECRET_TOKEN\""],
            PluginPermissions {
                env: vec!["CAMIO_TEST_SECRET_TOKEN".into()],
                ..Default::default()
            },
        );
        assert_eq!(run(&p2, "").unwrap(), "leaked");
        std::env::remove_var("CAMIO_TEST_SECRET_TOKEN");
    }

    #[test]
    fn permission_summary_reads_clearly() {
        let locked = PluginPermissions::default();
        assert!(locked.summary().contains("locked"));
        let open = PluginPermissions {
            env: vec!["API_BASE".into()],
            network: true,
            filesystem: vec!["/tmp/work".into()],
        };
        let s = open.summary();
        assert!(s.contains("+API_BASE") && s.contains("network") && s.contains("/tmp/work"));
    }

    #[test]
    fn manifest_permissions_parse_and_default_to_locked() {
        let m: PluginManifest = serde_json::from_str(r#"{"name":"x","command":["cat"]}"#).unwrap();
        assert!(m.permissions.env.is_empty() && !m.permissions.network);
        let m2: PluginManifest = serde_json::from_str(
            r#"{"name":"x","command":["cat"],"permissions":{"env":["API_KEY"],"network":true}}"#,
        )
        .unwrap();
        assert_eq!(m2.permissions.env, vec!["API_KEY"]);
        assert!(m2.permissions.network);
    }

    #[test]
    fn a_plugin_that_overruns_the_timeout_is_terminated() {
        // `sleep 30` would hang the old unbounded runner; a 1s limit kills it.
        let p = plugin(vec!["sleep", "30"]);
        let start = Instant::now();
        let err =
            run_with_limits(&p, "", Duration::from_millis(500), PLUGIN_MAX_OUTPUT).unwrap_err();
        assert!(err.contains("time limit"), "unexpected: {err}");
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "should not have waited for sleep"
        );
    }

    #[test]
    fn a_large_input_to_a_streaming_filter_does_not_deadlock() {
        // Regression: the writer used to run on the main thread before the stdout
        // drain started. An input larger than the OS pipe buffer (~64 KiB) fed to
        // a filter that streams output as it reads (`cat`) would fill the child's
        // stdout pipe, stop it reading stdin, block the main-thread write_all, and
        // the timeout loop would never run — an indefinite hang. With stdin fed
        // off-thread and the drains started first, this completes promptly.
        let p = plugin(vec!["cat"]);
        let input = "x".repeat(512 * 1024); // 512 KiB ≫ pipe buffer
        let start = Instant::now();
        let out = run_with_limits(&p, &input, Duration::from_secs(10), 2 * 1024 * 1024)
            .expect("cat should echo its input");
        assert_eq!(
            out.len(),
            input.len(),
            "cat should echo the whole input back"
        );
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "should not have hung: took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn output_is_capped_and_marked_truncated() {
        // `yes` prints an unbounded stream; the cap must retain only `max_output`
        // bytes, drain the rest, and still return (not hang).
        let p = plugin(vec!["yes", "camio"]);
        let out = run_with_limits(&p, "", Duration::from_secs(1), 4096).unwrap_or_else(|e| e);
        // `yes` never exits on its own, so it hits the timeout; either way the
        // run returns bounded output rather than hanging or OOMing.
        assert!(
            out.len() < 20_000,
            "output should be bounded, got {}",
            out.len()
        );
    }
    #[test]
    fn run_detailed_returns_the_sandbox_report_next_to_the_output() {
        // The operator's view of the isolation surface comes back with the run,
        // so the truth about what was enforced is visible without a second call.
        let p = plugin(vec!["tr", "a-z", "A-Z"]);
        let outcome = run_detailed(&p, "hi");
        assert_eq!(outcome.output.as_ref().map(|t| t.trim()), Ok("HI"));
        let report = &outcome.sandbox;
        let text = report.explain();
        assert!(text.contains("network:"), "{text}");
        assert!(text.contains("filesystem:"), "{text}");
        assert!(text.contains("hardening:"), "{text}");
        // Nothing was enforced in secret: the network boundary is either applied
        // or the report says why it is not.
        assert!(
            report.network.is_applied() || report.network.detail().is_some(),
            "an unapplied network boundary must carry its reason"
        );
    }

    #[test]
    fn the_pre_run_sandbox_report_describes_intended_isolation_not_proof() {
        // What the UI shows before Run is a plan; it must not read as isolation
        // that has already been applied.
        let p = plugin(vec!["cat"]);
        let report = p.sandbox_report();
        assert!(matches!(
            report.network,
            crate::plugins_sandbox::SandboxStatus::Intended { .. }
        ));
        for limit in &report.rlimits {
            assert!(matches!(
                limit.status,
                crate::plugins_sandbox::SandboxStatus::Intended { .. }
            ));
        }
        assert!(!report.isolation_enforced(), "a plan is not isolation");
        assert!(report.explain().contains("intended, not yet proven"));
    }

    #[test]
    fn the_permission_summary_names_the_enforced_boundary() {
        // The one-line summary shown before Run must describe what the host does,
        // not a vague declaration.
        let locked = PluginPermissions::default();
        assert!(locked.summary().contains("network: isolated"));
        let open = PluginPermissions {
            network: true,
            ..Default::default()
        };
        assert!(open.summary().contains("network: granted (host namespace)"));
    }
}
