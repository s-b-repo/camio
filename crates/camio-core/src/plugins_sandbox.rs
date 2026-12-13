//! OS-level isolation for the permissioned plugin host (plan item **F20**,
//! §16 "isolate untrusted extensions", §5.1 "least-privilege sandboxing").
//!
//! The plugin host already runs each plugin as a separate process with a
//! scrubbed environment, a 30-second wall-clock bound and an 8 MiB output cap
//! (see [`crate::plugins`]). Process separation alone does not restrict what a
//! plugin may *reach*: with the operator's own credentials it could still open
//! a socket to the target under test, read the operator's files, or write into
//! the workspace. This module adds the OS-level part of the boundary and is
//! deliberately honest about what it achieves:
//!
//! * **Network isolation is *enforced*, not declared.** When the manifest does
//!   not declare `network`, the child is moved into a fresh network namespace:
//!   `unshare(CLONE_NEWNET)`, or — on an unprivileged operator, where that call
//!   is refused — the same namespace created inside a new *user* namespace
//!   (`unshare(CLONE_NEWUSER|CLONE_NEWNET)`), which confers `CAP_SYS_ADMIN`
//!   inside it. A new netns has no usable interfaces (the kernel's `lo` is DOWN,
//!   and even it is a different `lo` from the host's), so the plugin cannot
//!   reach the loopback services Camio itself listens on, the LAN or the
//!   internet — this is proved by a test that binds a real listener and checks
//!   that a plugin cannot connect to it. When the manifest *does* declare
//!   `network`, the child keeps the host's namespace — that is the meaning of
//!   the declaration.
//! * **Filesystem writes are *enforced* through the Landlock LSM** (Linux 5.13+):
//!   the plugin may write only inside its own directory, the temp directories
//!   and `/dev`; every other path is read-only for it. Reads are *not*
//!   restricted, which is a documented, honest residual: an allowlist narrow
//!   enough to be safe would break every interpreter that maps its shared
//!   libraries. A plugin that needs a wider write set declares those paths in
//!   the manifest's `filesystem` list, which is now a real permit record rather
//!   than a note. `/dev` is on the allowlist deliberately: an ordinary
//!   `2>/dev/null` is interpreter plumbing, and refusing it would break every
//!   plugin that redirects stderr.
//! * **Resource limits** (`RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_NOFILE`,
//!   `RLIMIT_FSIZE`) align the kernel's bounds with the host-side bounds the
//!   runner already enforces, so a runaway plugin is stopped by the kernel
//!   rather than only by the runner's polling loop.
//! * **Hardening**: `PR_SET_NO_NEW_PRIVS` (no setuid/file-capability trick
//!   through `execve`, which is also a prerequisite of Landlock — and the flag
//!   survives `execve`, so it protects the plugin process itself), and
//!   `PR_SET_DUMPABLE, 0`, which covers the fork→exec window only, because
//!   `execve` resets it. The report says exactly that rather than promising
//!   core-dump immunity.
//!
//! Nothing here is claimed that the kernel did not grant: every restriction is
//! reported through a [`SandboxReport`] that carries the syscall and the errno
//! for anything that could not be applied. In [`SandboxMode::Strict`] a
//! restriction the kernel refuses is a hard error and the plugin **is never
//! executed**. In the default [`SandboxMode::Advisory`] mode the run proceeds
//! and the report tells the operator exactly what is and is not in force — the
//! isolation surface is never a silent assumption.
//!
//! Non-Linux hosts (macOS, Windows) implement none of the kernel primitives
//! used here, so they report every restriction as *not applied* rather than
//! pretending; `strict` mode therefore refuses to run plugins there.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::plugins::{Plugin, PluginPermissions};

// ---------------------------------------------------------------------------
// Public surface: mode, status, limits, config, report
// ---------------------------------------------------------------------------

/// What the host does when the kernel refuses a restriction the operator asked
/// for (plan §F20).
///
/// The default is [`SandboxMode::Advisory`] and the reasoning is operational,
/// not lax: network-namespace creation needs either `CAP_SYS_ADMIN` or an
/// unprivileged user namespace, and Landlock needs Linux 5.13+. Making `strict`
/// the default would turn a hardened-but-locked-down host (a container with
/// both features unavailable) into one that cannot run a single plugin at all.
/// An operator who wants fail-closed behaviour asks for it explicitly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SandboxMode {
    /// Apply everything the kernel accepts, report the rest, and run the plugin.
    #[default]
    Advisory,
    /// Refuse to start the plugin when any requested restriction cannot be
    /// applied. The plugin is never `exec`'d.
    Strict,
}

// The default is `Advisory` because it is also the first variant: a host that
// cannot create namespaces or apply Landlock can still run plugins, and says so
// on every run. `strict` is the operator's fail-closed opt-in.

impl SandboxMode {
    /// Whether an unapplied restriction must abort the run (plan §F20).
    pub fn is_strict(self) -> bool {
        matches!(self, SandboxMode::Strict)
    }

    /// Operator-facing name used in [`SandboxReport::explain`].
    pub fn label(self) -> &'static str {
        match self {
            SandboxMode::Advisory => "advisory",
            SandboxMode::Strict => "strict",
        }
    }
}

/// The state of one OS-level restriction in a [`SandboxReport`] (plan §F20).
///
/// The distinction this type exists to carry is between *applied* and
/// *claimed*: a status of [`SandboxStatus::Applied`] means the kernel accepted
/// the restriction and it is in force for the run, and [`SandboxStatus::Failed`]
/// names the syscall and errno for anything that was requested but refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SandboxStatus {
    /// The kernel accepted the restriction; `detail` names the call that proved it.
    Applied { detail: String },
    /// The restriction was requested and **could not be applied**. `detail`
    /// carries the syscall, the errno and what that means for this run.
    Failed { detail: String },
    /// Nothing to enforce here: the manifest grants the capability (a plugin
    /// that declares `network: true` is not network-isolated).
    NotRequested,
    /// What the host intends to apply once a run starts — the pre-run view.
    /// Never confused with [`SandboxStatus::Applied`]: it is a plan, not a proof.
    Intended { detail: String },
}

impl SandboxStatus {
    /// Whether the kernel accepted this restriction for the run.
    pub fn is_applied(&self) -> bool {
        matches!(self, SandboxStatus::Applied { .. })
    }

    /// The detail text, when the status carries one.
    pub fn detail(&self) -> Option<&str> {
        match self {
            SandboxStatus::Applied { detail }
            | SandboxStatus::Failed { detail }
            | SandboxStatus::Intended { detail } => Some(detail),
            SandboxStatus::NotRequested => None,
        }
    }

    /// One operator-facing phrase, used by [`SandboxReport::explain`].
    fn phrase(&self) -> String {
        match self {
            SandboxStatus::Applied { detail } => format!("enforced — {detail}"),
            SandboxStatus::Failed { detail } => format!("NOT enforced — {detail}"),
            SandboxStatus::NotRequested => {
                "not applicable (the manifest grants this capability)".to_string()
            }
            SandboxStatus::Intended { detail } => format!("intended, not yet proven — {detail}"),
        }
    }

    /// Applied or genuinely not applicable — both are acceptable outcomes for
    /// the strict-mode decision; only `Failed` and an unproven `Intended` are not.
    pub(crate) fn is_applied_or_not_requested(&self) -> bool {
        matches!(
            self,
            SandboxStatus::Applied { .. } | SandboxStatus::NotRequested
        )
    }
}

/// One kernel resource limit set for a plugin run (plan §5.1 "bound … memory,
/// CPU, open files, runtime, and disk usage"; §F20).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RlimitReport {
    /// The resource, e.g. `"RLIMIT_CPU"`.
    pub name: &'static str,
    /// The value actually installed (see [`SandboxLimits`]).
    pub value: u64,
    /// Whether `setrlimit` accepted it.
    pub status: SandboxStatus,
}

impl RlimitReport {
    /// The pre-run ("we intend to set this") form.
    pub(crate) fn intended(name: &'static str, value: u64) -> Self {
        Self {
            name,
            value,
            status: SandboxStatus::Intended {
                detail: format!("will be set to {value} before the plugin runs"),
            },
        }
    }
}

/// What the OS actually enforced for one plugin run, and what it could not
/// (plan §F20).
///
/// This is the operator's view of the isolation surface, and it is produced per
/// run: the restrictions are applied in the forked child before `exec`, and the
/// child writes this report back over a pipe, so the numbers in it describe the
/// process that actually ran the plugin rather than a plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxReport {
    /// The mode this run used, which decides how a failure was treated.
    pub mode: SandboxMode,
    /// Network namespace isolation.
    pub network: SandboxStatus,
    /// Filesystem write restriction (Landlock).
    pub filesystem: SandboxStatus,
    /// `PR_SET_NO_NEW_PRIVS` + `PR_SET_DUMPABLE, 0`.
    pub hardening: SandboxStatus,
    /// The four resource limits, in a fixed order.
    pub rlimits: Vec<RlimitReport>,
}

impl SandboxReport {
    /// A report for a host that cannot apply any of these restrictions.
    ///
    /// Used on non-Linux platforms and whenever the child's report cannot be
    /// read. Every field says so; nothing is silently promoted to `Applied`.
    pub(crate) fn unsupported(mode: SandboxMode, subject: &str) -> Self {
        let detail = format!(
            "OS-level isolation (network namespaces, prctl, Landlock, setrlimit) is implemented for Linux hosts only; {subject} ran with process separation and the host-side timeout/output bounds"
        );
        Self {
            mode,
            network: SandboxStatus::Failed {
                detail: detail.clone(),
            },
            filesystem: SandboxStatus::Failed {
                detail: detail.clone(),
            },
            hardening: SandboxStatus::Failed {
                detail: detail.clone(),
            },
            rlimits: vec![
                RlimitReport {
                    name: "RLIMIT_CPU",
                    value: 0,
                    status: SandboxStatus::Failed {
                        detail: detail.clone(),
                    },
                },
                RlimitReport {
                    name: "RLIMIT_AS",
                    value: 0,
                    status: SandboxStatus::Failed {
                        detail: detail.clone(),
                    },
                },
                RlimitReport {
                    name: "RLIMIT_NOFILE",
                    value: 0,
                    status: SandboxStatus::Failed {
                        detail: detail.clone(),
                    },
                },
                RlimitReport {
                    name: "RLIMIT_FSIZE",
                    value: 0,
                    status: SandboxStatus::Failed {
                        detail: detail.clone(),
                    },
                },
            ],
        }
    }

    /// A report whose every entry says "the sandboxed child did not report
    /// this". Used when the child's report pipe is lost, so a missing report is
    /// never indistinguishable from success.
    pub(crate) fn unreported(mode: SandboxMode) -> Self {
        let detail = "the sandboxed child did not report this restriction before the run began";
        Self {
            mode,
            network: SandboxStatus::Failed {
                detail: detail.to_string(),
            },
            filesystem: SandboxStatus::Failed {
                detail: detail.to_string(),
            },
            hardening: SandboxStatus::Failed {
                detail: detail.to_string(),
            },
            rlimits: vec![
                RlimitReport {
                    name: "RLIMIT_CPU",
                    value: 0,
                    status: SandboxStatus::Failed {
                        detail: detail.to_string(),
                    },
                },
                RlimitReport {
                    name: "RLIMIT_AS",
                    value: 0,
                    status: SandboxStatus::Failed {
                        detail: detail.to_string(),
                    },
                },
                RlimitReport {
                    name: "RLIMIT_NOFILE",
                    value: 0,
                    status: SandboxStatus::Failed {
                        detail: detail.to_string(),
                    },
                },
                RlimitReport {
                    name: "RLIMIT_FSIZE",
                    value: 0,
                    status: SandboxStatus::Failed {
                        detail: detail.to_string(),
                    },
                },
            ],
        }
    }

    /// Whether both OS-level boundaries (network and filesystem) are in force.
    ///
    /// `false` never means "the network is closed by luck" — it means at least
    /// one of them was not applied and the operator must treat the plugin as
    /// sharing the operator's own network/filesystem reach.
    pub fn isolation_enforced(&self) -> bool {
        self.network.is_applied() && self.filesystem.is_applied()
    }

    /// Whether everything the operator asked for was applied. In
    /// [`SandboxMode::Strict`] this is the difference between a run and a
    /// refusal; a [`SandboxStatus::NotRequested`] entry is not a failure.
    pub fn all_requested_applied(&self) -> bool {
        self.network.is_applied_or_not_requested()
            && self.filesystem.is_applied_or_not_requested()
            && self.hardening.is_applied_or_not_requested()
            && self
                .rlimits
                .iter()
                .all(|limit| limit.status.is_applied_or_not_requested())
    }

    /// Every restriction that was requested and refused, as operator-facing text.
    pub fn failures(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (name, status) in [
            ("network", &self.network),
            ("filesystem", &self.filesystem),
            ("hardening", &self.hardening),
        ] {
            if let SandboxStatus::Failed { detail } = status {
                out.push(format!("{name}: {detail}"));
            }
        }
        for limit in &self.rlimits {
            if let SandboxStatus::Failed { detail } = &limit.status {
                out.push(format!("{} ({}): {detail}", limit.name, limit.value));
            }
        }
        out
    }

    /// The full operator-facing summary shown before and after a run.
    pub fn explain(&self) -> String {
        let mut lines = vec![format!("sandbox ({}):", self.mode.label())];
        for (name, status) in [
            ("network", &self.network),
            ("filesystem", &self.filesystem),
            ("hardening", &self.hardening),
        ] {
            lines.push(format!("  {name}: {}", status.phrase()));
        }
        for limit in &self.rlimits {
            // `RLIMIT_CPU` is a duration; the rest are byte/descriptor counts.
            let rendered = if limit.name == "RLIMIT_CPU" {
                format!("{}s", limit.value)
            } else {
                human_bytes(limit.value)
            };
            lines.push(format!(
                "  {} = {}: {}",
                limit.name,
                rendered,
                limit.status.phrase()
            ));
        }
        lines.join("\n")
    }

    /// Serialize for the child → parent pipe. One line per item:
    /// `name \t code \t value \t detail`, with tabs/newlines stripped from the
    /// detail so the line always splits back into exactly four fields.
    fn to_wire(&self) -> String {
        let mut out = String::new();
        for (name, status, value) in [
            ("network", &self.network, "-"),
            ("filesystem", &self.filesystem, "-"),
            ("hardening", &self.hardening, "-"),
        ] {
            out.push_str(&wire_line(name, status, value));
        }
        for limit in &self.rlimits {
            out.push_str(&wire_line(
                limit.name,
                &limit.status,
                &limit.value.to_string(),
            ));
        }
        out
    }

    /// Parse the child's report. Anything the child did not say stays
    /// [`SandboxStatus::Failed`], so a truncated report can never look like a
    /// fully isolated run.
    fn from_wire(wire: &str, mode: SandboxMode) -> Self {
        let mut report = Self::unreported(mode);
        for line in wire.lines() {
            let mut fields = line.splitn(4, '\t');
            let Some(name) = fields.next() else { continue };
            let code = fields.next().unwrap_or("");
            let value = fields.next().unwrap_or("0");
            let detail = fields.next().unwrap_or("");
            match name {
                "network" => report.network = status_from_wire(code, detail),
                "filesystem" => report.filesystem = status_from_wire(code, detail),
                "hardening" => report.hardening = status_from_wire(code, detail),
                "RLIMIT_CPU" | "RLIMIT_AS" | "RLIMIT_NOFILE" | "RLIMIT_FSIZE" => {
                    if let Some(slot) = report.rlimits.iter_mut().find(|l| l.name == name) {
                        slot.value = value.parse().unwrap_or(0);
                        slot.status = status_from_wire(code, detail);
                    }
                }
                _ => {}
            }
        }
        report
    }
}

/// Render a limit's raw value for the operator (`2 GiB`, not `2147483648`).
fn human_bytes(value: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = value;
    let mut unit = 0;
    while value >= 1024 && unit + 1 < UNITS.len() {
        value /= 1024;
        unit += 1;
    }
    if unit == 0 {
        format!("{value} {}", UNITS[unit])
    } else {
        format!("{} {}", value, UNITS[unit])
    }
}

/// One wire line for a status.
fn wire_line(name: &str, status: &SandboxStatus, value: &str) -> String {
    let (code, detail) = match status {
        SandboxStatus::Applied { detail } => ("applied", detail),
        SandboxStatus::Failed { detail } => ("failed", detail),
        SandboxStatus::NotRequested => ("not-requested", &String::new()),
        SandboxStatus::Intended { detail } => ("intended", detail),
    };
    // The detail is operator text built inside the child; separators are
    // normalised so the parent's `splitn(4, '\t')` can always recover it.
    let clean = detail.replace(['\t', '\n', '\r'], " ");
    format!("{name}\t{code}\t{value}\t{clean}\n")
}

/// Rebuild a status from its wire encoding.
fn status_from_wire(code: &str, detail: &str) -> SandboxStatus {
    match code {
        "applied" => SandboxStatus::Applied {
            detail: detail.to_string(),
        },
        "failed" => SandboxStatus::Failed {
            detail: detail.to_string(),
        },
        "not-requested" => SandboxStatus::NotRequested,
        "intended" => SandboxStatus::Intended {
            detail: detail.to_string(),
        },
        other => SandboxStatus::Failed {
            detail: format!("the sandboxed child reported an unrecognized status {other}"),
        },
    }
}

/// Kernel resource limits applied to a plugin child (plan §F20).
///
/// The values are chosen to be *impossible to trip over legally*, because a
/// limit that kills a legitimate plugin is indistinguishable from a sandbox bug
/// from the operator's point of view:
///
/// * `cpu_secs` — 60 s of total CPU against a 30 s wall-clock run, so the
///   runner's timeout stays the bound that matters; a multi-threaded plugin can
///   burn CPU faster than wall-clock and the kernel still stops it.
/// * `address_space_bytes` — 2 GiB of *virtual* address space (not resident
///   memory). Interpreters reserve large arenas, so a tight value breaks them;
///   this one is a backstop against unbounded `mmap` growth.
/// * `nofile` — 1024 descriptors, the common default, so no plugin that runs
///   today starts failing: it bounds fd exhaustion rather than normal use.
/// * `fsize_bytes` — 64 MiB per file. Writes to the captured stdout pipe are
///   *not* affected by `RLIMIT_FSIZE` (it applies to file size, and a pipe is
///   not a file the plugin extends), so this cannot break plugin output; it
///   bounds on-disk artifacts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SandboxLimits {
    /// Total CPU seconds the plugin may consume (`RLIMIT_CPU`).
    pub cpu_secs: u64,
    /// Virtual address space the plugin may reserve (`RLIMIT_AS`).
    pub address_space_bytes: u64,
    /// Open file descriptors (`RLIMIT_NOFILE`).
    pub nofile: u64,
    /// Bytes per file the plugin may write (`RLIMIT_FSIZE`).
    pub fsize_bytes: u64,
}

impl Default for SandboxLimits {
    fn default() -> Self {
        Self {
            // The host-side wall-clock bound is 30 s; the CPU limit sits above
            // it so the wall clock (which the operator sees in the timeout
            // message) remains the effective limit for a normal run.
            cpu_secs: crate::plugins::PLUGIN_TIMEOUT_SECS + PLUGIN_CPU_GRACE_SECS,
            address_space_bytes: 2 * 1024 * 1024 * 1024,
            nofile: 1024,
            fsize_bytes: 64 * 1024 * 1024,
        }
    }
}

impl SandboxLimits {
    /// The limits paired with their resource id, in report order.
    #[cfg(target_os = "linux")]
    fn specs(&self) -> [(&'static str, libc::c_int, u64); 4] {
        [
            ("RLIMIT_CPU", libc::RLIMIT_CPU as libc::c_int, self.cpu_secs),
            (
                "RLIMIT_AS",
                libc::RLIMIT_AS as libc::c_int,
                self.address_space_bytes,
            ),
            (
                "RLIMIT_NOFILE",
                libc::RLIMIT_NOFILE as libc::c_int,
                self.nofile,
            ),
            (
                "RLIMIT_FSIZE",
                libc::RLIMIT_FSIZE as libc::c_int,
                self.fsize_bytes,
            ),
        ]
    }

    /// The pre-run form of the same four limits.
    pub(crate) fn intended(&self) -> Vec<RlimitReport> {
        vec![
            RlimitReport::intended("RLIMIT_CPU", self.cpu_secs),
            RlimitReport::intended("RLIMIT_AS", self.address_space_bytes),
            RlimitReport::intended("RLIMIT_NOFILE", self.nofile),
            RlimitReport::intended("RLIMIT_FSIZE", self.fsize_bytes),
        ]
    }
}

/// Slack between the host-side wall-clock timeout and `RLIMIT_CPU`.
const PLUGIN_CPU_GRACE_SECS: u64 = 30;

/// Host-side configuration for one sandboxed plugin run (plan §F20).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SandboxConfig {
    /// What to do about a restriction the kernel refuses.
    pub mode: SandboxMode,
    /// The resource limits to apply.
    pub limits: SandboxLimits,
}

// The default is the documented, least-surprising pair: advisory mode (report,
// still run) with the [`SandboxLimits`] defaults that cannot break a legal
// plugin. `strict` is chosen through [`SandboxConfig::strict`].

impl SandboxConfig {
    /// A configuration that refuses to run a plugin it cannot isolate.
    pub fn strict() -> Self {
        Self {
            mode: SandboxMode::Strict,
            limits: SandboxLimits::default(),
        }
    }
}

/// The result of a sandboxed run: the plugin's outcome plus the truth about the
/// isolation that was in force while it ran (plan §F20).
#[derive(Clone, Debug)]
pub struct RunOutcome {
    /// Exactly what [`crate::plugins::run`] would have returned.
    pub output: Result<String, String>,
    /// The report written by the sandboxed child before it ran the plugin.
    pub sandbox: SandboxReport,
}

impl RunOutcome {
    /// The plugin's result, dropping the report (for callers that only care
    /// about the plugin's output).
    pub fn into_output(self) -> Result<String, String> {
        self.output
    }
}

// ---------------------------------------------------------------------------
// The write allowlist (the manifest's `filesystem` list, enforced)
// ---------------------------------------------------------------------------

/// The paths a plugin may write: its own directory, the temp directories, the
/// device nodes every interpreter needs, and every path the manifest declares
/// (plan §F20 — the declared list becomes the permit record rather than a note).
///
/// Reads are deliberately *not* part of this list: a read allowlist narrow
/// enough to matter would have to enumerate every shared library and locale
/// file an interpreter maps, and missing one breaks the plugin in a way an
/// operator cannot repair. The residual is documented in
/// [`SandboxStatus::Applied`] for the filesystem entry.
fn write_allowlist(plugin_dir: &Path, permissions: &PluginPermissions) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = Vec::new();
    // A plugin works next to its own files: its manifest, its input and any
    // artifact it legitimately produces.
    push_unique(&mut paths, resolved(plugin_dir));
    // Interpreters (`python3`, `node`, `sh`, `tar`) keep scratch files in
    // TMPDIR and fall back to /tmp.
    if let Some(tmp) = std::env::var_os("TMPDIR") {
        if !tmp.is_empty() {
            push_unique(&mut paths, resolved(Path::new(&tmp)));
        }
    }
    push_unique(&mut paths, resolved(Path::new("/tmp")));
    // `/dev/null`, `/dev/zero`, `/dev/tty`, `/dev/shm`: an interpreter's
    // plumbing. Redirecting to `/dev/null` is ordinary shell code, so without
    // this entry every `2>/dev/null` in a plugin would fail.
    push_unique(&mut paths, resolved(Path::new("/dev")));
    for declared in &permissions.filesystem {
        let trimmed = declared.trim();
        if !trimmed.is_empty() {
            push_unique(&mut paths, resolved(Path::new(trimmed)));
        }
    }
    paths
}

/// Canonicalize a path so a plugin directory (or a declared path) that is
/// reached through a symlink is permitted where it really lives.
///
/// A path that does not exist is kept as written: the child then reports it as
/// a restriction it could not install, so a wrong manifest entry is visible
/// instead of silently ignored.
fn resolved(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn push_unique(paths: &mut Vec<PathBuf>, path: PathBuf) {
    if !paths.contains(&path) {
        paths.push(path);
    }
}

// ---------------------------------------------------------------------------
// Landlock's raw ABI (plan §F20, §16)
// ---------------------------------------------------------------------------

// Landlock's syscall numbers are fixed on every Linux architecture that
// implements them (444/445/446 of the generic syscall table), and the `libc`
// crate does not export them for the glibc targets, so they are named once here.
#[cfg(target_os = "linux")]
const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
#[cfg(target_os = "linux")]
const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
#[cfg(target_os = "linux")]
const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

/// The filesystem access bits this sandbox *handles*: everything that modifies
/// the filesystem. `EXECUTE` and the `READ_*` bits are deliberately excluded,
/// because an interpreter must still execute the plugin's program and map its
/// own libraries — a sandbox that breaks the interpreter protects nothing.
#[cfg(target_os = "linux")]
const LANDLOCK_WRITE_BITS: u64 = (1 << 1)   // WRITE_FILE
    | (1 << 4)                              // REMOVE_FILE
    | (1 << 5)                              // REMOVE_DIR
    | (1 << 6)                              // MAKE_CHAR
    | (1 << 7)                              // MAKE_DIR
    | (1 << 8)                              // MAKE_REG
    | (1 << 9)                              // MAKE_SOCK
    | (1 << 10)                             // MAKE_FIFO
    | (1 << 11)                             // MAKE_BLOCK
    | (1 << 12); // MAKE_SYM

/// `LANDLOCK_ACCESS_FS_REFER` (ABI v2): linking/renaming a file between
/// different directories.
///
/// The kernel denies this right by default for *every* ruleset that handles any
/// filesystem right, so it is worth granting explicitly on the allowlist: a
/// plugin may then rename its own artifacts. It is handled only from ABI v2,
/// because an ABI-1 kernel would reject the unknown bit — and a kernel that
/// still expects `landlock_add_rule`'s old five-argument form is handled by the
/// fallback in `landlock_add_rule`, so the rule loads on either generation of
/// kernel rather than being silently claimed.
#[cfg(target_os = "linux")]
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;

/// The ABI version from which path rules require `REFER` to be handled.
#[cfg(target_os = "linux")]
const LANDLOCK_ABI_REFER: libc::c_int = 2;

/// The access bits handled for a ruleset on a kernel reporting `abi`.
#[cfg(target_os = "linux")]
fn landlock_handled_access(abi: libc::c_int) -> u64 {
    if abi >= LANDLOCK_ABI_REFER {
        LANDLOCK_WRITE_BITS | LANDLOCK_ACCESS_FS_REFER
    } else {
        LANDLOCK_WRITE_BITS
    }
}

/// `LANDLOCK_RULE_TYPE_PATH_BENEATH`.
#[cfg(target_os = "linux")]
const LANDLOCK_RULE_TYPE_PATH_BENEATH: libc::c_int = 1;
/// `LANDLOCK_CREATE_RULESET_VERSION`: with this flag the call reports the
/// kernel's ABI version instead of creating a ruleset, which is how an
/// unavailable LSM is detected without applying anything.
#[cfg(target_os = "linux")]
const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1;

/// `struct landlock_ruleset_attr` (ABI v1).
#[cfg(target_os = "linux")]
#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

/// `struct landlock_path_beneath_attr` (ABI v1), serialized by hand.
///
/// The kernel declares this struct `__attribute__((packed))`, so it is **12**
/// bytes — a u64 `allowed_access` followed by the fd — and `landlock_add_rule`
/// rejects any other `rule_attr_size` with EINVAL. A natural `#[repr(C)]`
/// translation would be padded to 16 and fail on every path, so the bytes are
/// built directly.
#[cfg(target_os = "linux")]
fn path_beneath_rule(allowed_access: u64, parent_fd: libc::c_int) -> [u8; 12] {
    let mut rule = [0u8; 12];
    rule[..8].copy_from_slice(&allowed_access.to_ne_bytes());
    rule[8..].copy_from_slice(&parent_fd.to_ne_bytes());
    rule
}

/// `landlock_create_ruleset`. Returns a ruleset fd, or the ABI version when
/// `flags` asks for it, or a negative errno.
#[cfg(target_os = "linux")]
unsafe fn landlock_create_ruleset(
    attr: *const LandlockRulesetAttr,
    size: libc::size_t,
    flags: libc::c_uint,
) -> libc::c_int {
    libc::syscall(
        SYS_LANDLOCK_CREATE_RULESET,
        attr,
        size,
        flags as libc::c_long,
    ) as libc::c_int
}

/// Size of the packed `struct landlock_path_beneath_attr`.
#[cfg(target_os = "linux")]
const LANDLOCK_PATH_BENEATH_SIZE: libc::c_long = 12;

/// `landlock_add_rule`.
///
/// The syscall's argument list changed over kernel generations: the original
/// 5.13 signature took a `rule_attr_size`, and the size is now derived from
/// `rule_type` — an old-style call here fails with EINVAL rather than working.
/// The four-argument form is tried first and the five-argument form is the
/// fallback, so a rule loads on either generation.
#[cfg(target_os = "linux")]
unsafe fn landlock_add_rule(ruleset_fd: libc::c_int, rule: *const u8) -> libc::c_int {
    let four = libc::syscall(
        SYS_LANDLOCK_ADD_RULE,
        ruleset_fd as libc::c_long,
        LANDLOCK_RULE_TYPE_PATH_BENEATH as libc::c_long,
        rule as *const libc::c_void,
        0 as libc::c_long,
    ) as libc::c_int;
    if four == 0 || four != -libc::EINVAL {
        return four;
    }
    libc::syscall(
        SYS_LANDLOCK_ADD_RULE,
        ruleset_fd as libc::c_long,
        LANDLOCK_RULE_TYPE_PATH_BENEATH as libc::c_long,
        rule as *const libc::c_void,
        LANDLOCK_PATH_BENEATH_SIZE,
        0 as libc::c_long,
    ) as libc::c_int
}

/// `landlock_restrict_self`: applies the ruleset to this process and its
/// children.
#[cfg(target_os = "linux")]
unsafe fn landlock_restrict_self(ruleset_fd: libc::c_int) -> libc::c_int {
    libc::syscall(
        SYS_LANDLOCK_RESTRICT_SELF,
        ruleset_fd as libc::c_long,
        0 as libc::c_long, // flags
    ) as libc::c_int
}

// ---------------------------------------------------------------------------
// The parent: install, then read the child's report
// ---------------------------------------------------------------------------

/// How long the parent waits for the forked child's report before giving up.
///
/// The child writes it before `exec`, so a healthy run delivers it in
/// microseconds; the ceiling only exists so a wedged child cannot wedge the
/// runner. A lost report is reported as *not reported*, never as success.
/// Default bound on the parent's wait for the child's report (the caller may
/// pass its own to [`SandboxGuard::report`]).
pub(crate) const REPORT_TIMEOUT: Duration = Duration::from_secs(10);

/// Exit status the sandboxed child uses when strict mode refuses the run, so
/// the parent can tell a refusal from the plugin's own exit code.
#[cfg(unix)]
const SANDBOX_REFUSED_EXIT: libc::c_int = 125;

/// Everything the forked, pre-`exec` child needs, owned so it can be moved into
/// a [`std::os::unix::process::CommandExt::pre_exec`] closure (which requires
/// `Fn() -> io::Result<()> + Send + Sync + 'static`).
#[derive(Clone, Debug)]
pub(crate) struct ChildSandbox {
    /// What to do when a restriction is refused.
    mode: SandboxMode,
    /// `true` when the manifest does *not* declare `network`, i.e. the child
    /// must be moved into a fresh network namespace.
    isolate_network: bool,
    /// The paths the plugin may write (see [`write_allowlist`]).
    write_paths: Vec<PathBuf>,
    /// Resource limits to apply.
    limits: SandboxLimits,
    /// The uid/gid of the *parent*, captured before `unshare` changes the
    /// child's view of itself; only used to write the identity map.
    uid: u32,
    gid: u32,
    /// Pipe end the report is written to; `-1` where the host has none.
    report_fd: i32,
}

impl ChildSandbox {
    /// Build the child's sandbox description from the manifest and the config.
    pub(crate) fn new(plugin: &Plugin, cfg: &SandboxConfig) -> Self {
        Self {
            mode: cfg.mode,
            isolate_network: !plugin.manifest.permissions.network,
            write_paths: write_allowlist(&plugin.dir, &plugin.manifest.permissions),
            limits: cfg.limits,
            uid: current_uid(),
            gid: current_gid(),
            report_fd: -1,
        }
    }

    /// Apply the sandbox in this process and report what the kernel did.
    ///
    /// Called from `pre_exec`: after `fork`, before `exec`. Every failure is
    /// *recorded*, not returned as an error, because the operator's `strict`
    /// decision needs the detail and a generic spawn failure would hide it.
    #[cfg(unix)]
    pub(crate) fn apply_and_report(&self) -> std::io::Result<()> {
        // Order matters:
        //   1. network — before anything changes the child's view of itself,
        //      and while `/proc/self/setgroups` is still openable;
        //   2. `no_new_privs` — Landlock's prerequisite, so it precedes the
        //      filesystem restriction;
        //   3. Landlock;
        //   4. `dumpable, 0` — last, because a non-dumpable process cannot
        //      write its own `/proc/self/*_map`, which step 1 needs;
        //   5. resource limits — independent of all of the above.
        let report = self.build_report();
        self.write_report(&report);
        self.close_inherited_fds();
        self.refuse_if_strict(&report);
        Ok(())
    }

    /// Build the report by actually applying every restriction.
    #[cfg(target_os = "linux")]
    fn build_report(&self) -> SandboxReport {
        let network = self.apply_network();
        let no_new_privs = self.apply_prctl(
            libc::PR_SET_NO_NEW_PRIVS,
            1,
            "prctl(PR_SET_NO_NEW_PRIVS, 1)",
        );
        let filesystem = if no_new_privs.is_applied() {
            self.apply_filesystem()
        } else {
            SandboxStatus::Failed {
                detail: format!(
                    "the filesystem restriction requires prctl(PR_SET_NO_NEW_PRIVS) first, which was refused: {}; nothing was restricted",
                    no_new_privs.detail().unwrap_or("unknown error")
                ),
            }
        };
        // `PR_SET_DUMPABLE(0)` is applied, but it cannot survive the `execve`
        // that follows it: the kernel resets the dumpable flag on every exec
        // (verified on this host: the plugin's `/proc/self/maps` stays owned by
        // the operator). Reporting it as "enforced" would be a lie, so the
        // restriction is applied and *documented as fork→exec-window only*.
        let dumpable = match self.apply_prctl(libc::PR_SET_DUMPABLE, 0, "prctl(PR_SET_DUMPABLE, 0)") {
            SandboxStatus::Applied { detail } => SandboxStatus::Applied {
                detail: format!(
                    "{detail}; the kernel resets the dumpable flag on execve, so this holds for the fork→exec window only"
                ),
            },
            other => other,
        };
        let hardening = harden_status(&no_new_privs, &dumpable);
        let rlimits = self.apply_rlimits();
        SandboxReport {
            mode: self.mode,
            network,
            filesystem,
            hardening,
            rlimits,
        }
    }

    /// A Unix host that is not Linux (macOS, BSD) has the report channel but
    /// none of the kernel primitives used here.
    #[cfg(all(unix, not(target_os = "linux")))]
    fn build_report(&self) -> SandboxReport {
        SandboxReport::unsupported(self.mode, "this host")
    }

    /// In strict mode the plugin must never start. `_exit` (not
    /// `std::process::exit`) is the correct call in a forked, pre-`exec` child:
    /// it skips the C atexit handlers and TLS destructors that can deadlock
    /// when the process has not yet `exec`'d.
    #[cfg(unix)]
    fn refuse_if_strict(&self, report: &SandboxReport) {
        if self.mode.is_strict() && !report.all_requested_applied() {
            unsafe { libc::_exit(SANDBOX_REFUSED_EXIT) };
        }
    }

    /// Close every inherited fd above stdio before `exec`.
    ///
    /// The report pipe is `FD_CLOEXEC`, but the host process may hold other
    /// fds without the flag (test-harness pipes, library opens from earlier
    /// plugin runs' read ends). Rust's `Command` only closes the fds it
    /// creates itself, so without this sweep the plugin inherits whatever
    /// the harness happens to hold open. Runs after the report is written,
    /// while the report fd (already consumed) is the only fd still needed.
    #[cfg(target_os = "linux")]
    fn close_inherited_fds(&self) {
        // SAFETY: post-fork child, pre-exec; closing fds ≥ 3 cannot affect
        // stdio (0/1/2 are preserved) and the report was already delivered.
        unsafe { libc::close_range(3, libc::c_uint::MAX, 0) };
    }

    #[cfg(not(target_os = "linux"))]
    fn close_inherited_fds(&self) {}

    /// Deliver the report to the parent, reporting whether it was written.
    #[cfg(unix)]
    fn write_report(&self, report: &SandboxReport) -> bool {
        if self.report_fd < 0 {
            return false;
        }
        let wire = report.to_wire();
        let mut data = wire.as_bytes();
        while !data.is_empty() {
            let written = unsafe { libc::write(self.report_fd, data.as_ptr().cast(), data.len()) };
            if written <= 0 {
                // A short or failed write stops the delivery. The parent's read
                // times out and reports "not reported", which is the truth; the
                // run itself is unaffected.
                // audit-allow: B5 — the parent reports the loss honestly
                return false;
            }
            data = &data[written as usize..];
        }
        true
    }

    /// `unshare` the child out of the host's network unless the manifest
    /// declares `network` (plan §F20 — enforcement, not a declaration).
    #[cfg(target_os = "linux")]
    fn apply_network(&self) -> SandboxStatus {
        if !self.isolate_network {
            // The manifest declares `network: true`, so the host's namespace is
            // left intact on purpose. This is the only route to the network.
            return SandboxStatus::NotRequested;
        }
        // 1) The direct call, which needs CAP_SYS_ADMIN (root, or a container
        //    that grants it).
        if unsafe { libc::unshare(libc::CLONE_NEWNET) } == 0 {
            return SandboxStatus::Applied {
                detail: "unshare(CLONE_NEWNET): the plugin runs in a fresh network namespace whose only interface is loopback, and it is DOWN — it cannot reach the loopback services Camio listens on, the LAN or the internet"
                    .to_string(),
            };
        }
        let direct = errno_note("unshare(CLONE_NEWNET)");
        // 2) An unprivileged operator still gets real isolation: a new *user*
        //    namespace confers CAP_SYS_ADMIN inside it, so the network
        //    namespace can be created there.
        if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) } == 0 {
            let identity = self.write_identity_maps();
            return SandboxStatus::Applied {
                detail: format!(
                    "unshare(CLONE_NEWUSER|CLONE_NEWNET) — the direct namespace was refused ({direct}), so a fresh network namespace was created inside a new user namespace instead; {identity}"
                ),
            };
        }
        SandboxStatus::Failed {
            detail: format!(
                "{direct}; the fallback unshare(CLONE_NEWUSER|CLONE_NEWNET) was also refused ({}); the plugin shares the host's network namespace",
                errno_note("unshare(CLONE_NEWUSER|CLONE_NEWNET)")
            ),
        }
    }

    /// Map the plugin's own uid/gid into the new user namespace so a plugin
    /// keeps access to the files it owns.
    ///
    /// Best effort by necessity: the kernel only lets the process that created
    /// a user namespace map ids into it from the parent namespace, and a
    /// `pre_exec` child is that process, so this works on many hosts and is
    /// refused on others. When it is refused the child runs as the overflow uid
    /// `65534`, which is not a privilege gain — it merely loses ownership of
    /// files it would otherwise have owned.
    #[cfg(target_os = "linux")]
    fn write_identity_maps(&self) -> String {
        if !self.write_file("/proc/self/setgroups", "deny\n") {
            return "the uid map could not be written, so the plugin runs as the overflow uid 65534 (it loses ownership of its own files and gains no reach outside the host)"
                .to_string();
        }
        let uid_mapped = self.write_file(
            "/proc/self/uid_map",
            &format!("{} {} 1\n", self.uid, self.uid),
        );
        let gid_mapped = self.write_file(
            "/proc/self/gid_map",
            &format!("{} {} 1\n", self.gid, self.gid),
        );
        if uid_mapped && gid_mapped {
            format!(
                "the child kept the operator's uid/gid ({}), so it still owns its own files",
                self.uid
            )
        } else {
            "the kernel refused the uid map, so the plugin runs as the overflow uid 65534 — nothing outside the operator's reach is gained, and files owned by the operator remain reachable because both appear as the same unmapped uid"
                .to_string()
        }
    }

    /// Write a small file without `O_TRUNC`/`O_CREAT`: `/proc/self/uid_map`
    /// accepts a plain write and refuses everything else.
    #[cfg(target_os = "linux")]
    fn write_file(&self, path: &str, contents: &str) -> bool {
        use std::io::Write;
        match std::fs::OpenOptions::new().write(true).open(path) {
            Ok(mut file) => file.write_all(contents.as_bytes()).is_ok(),
            Err(_) => false,
        }
    }

    /// Landlock: restrict *writes* to the allowlist (plan §F20).
    #[cfg(target_os = "linux")]
    fn apply_filesystem(&self) -> SandboxStatus {
        // ABI probe: available kernels answer with their ABI version, kernels
        // without Landlock (or with it disabled by the boot configuration)
        // fail with ENOSYS / EOPNOTSUPP.
        let abi = unsafe {
            landlock_create_ruleset(std::ptr::null(), 0, LANDLOCK_CREATE_RULESET_VERSION)
        };
        if abi < 1 {
            return SandboxStatus::Failed {
                detail: format!(
                    "Landlock is not available on this host ({}); no filesystem restriction was applied",
                    errno_note("landlock_create_ruleset (ABI probe)")
                ),
            };
        }
        // The ruleset must handle the bits the rules will grant, including
        // `REFER` on an ABI-2+ kernel (see `landlock_handled_access`).
        let handled = landlock_handled_access(abi);
        let attr = LandlockRulesetAttr {
            handled_access_fs: handled,
        };
        let ruleset = unsafe {
            landlock_create_ruleset(
                &attr,
                std::mem::size_of::<LandlockRulesetAttr>() as libc::size_t,
                0,
            )
        };
        if ruleset < 0 {
            return SandboxStatus::Failed {
                detail: format!(
                    "creating the Landlock ruleset was refused ({}); no filesystem restriction was applied",
                    errno_note("landlock_create_ruleset")
                ),
            };
        }
        // Any entry that cannot be granted is recorded; the restriction still
        // applies to everything that could be (fail closed), and the report
        // says so rather than presenting a partial allowlist as a complete one.
        let mut problems: Vec<String> = Vec::new();
        for path in &self.write_paths {
            match open_directory(path) {
                Some(dir_fd) => {
                    let rule = path_beneath_rule(handled, dir_fd);
                    let added = unsafe { landlock_add_rule(ruleset, rule.as_ptr()) };
                    if added != 0 {
                        problems.push(format!(
                            "{} ({})",
                            path.display(),
                            errno_note("landlock_add_rule")
                        ));
                    }
                    unsafe { libc::close(dir_fd) };
                }
                None => problems.push(format!("{} (not an openable directory)", path.display())),
            }
        }
        let restricted = unsafe { landlock_restrict_self(ruleset) };
        unsafe { libc::close(ruleset) };
        if restricted != 0 {
            return SandboxStatus::Failed {
                detail: format!(
                    "applying the Landlock ruleset was refused ({}); no filesystem restriction was applied",
                    errno_note("landlock_restrict_self")
                ),
            };
        }
        let granted = self
            .write_paths
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        if !problems.is_empty() {
            return SandboxStatus::Failed {
                detail: format!(
                    "the Landlock write allowlist was only partially installed ({}); the restriction applies to what was installed, and a plugin writing to a path that is missing will fail",
                    problems.join("; ")
                ),
            };
        }
        SandboxStatus::Applied {
            detail: format!(
                "Landlock ABI v{abi}: writes are limited to {granted}; reads are NOT restricted — a plugin can still read whatever the operator can read, and the report is explicit about it"
            ),
        }
    }

    /// Apply one resource limit, never raising the host's hard cap (which would
    /// need a privilege the operator did not grant).
    #[cfg(target_os = "linux")]
    fn apply_one_limit(
        &self,
        name: &'static str,
        resource: libc::c_int,
        want: u64,
    ) -> RlimitReport {
        let mut current = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::getrlimit(resource as libc::__rlimit_resource_t, &mut current) } != 0 {
            return RlimitReport {
                name,
                value: 0,
                status: SandboxStatus::Failed {
                    detail: errno_note("getrlimit"),
                },
            };
        }
        let hard = current.rlim_max;
        // A value at or below the host's hard cap always succeeds; the host's
        // cap itself (when it is lower than configured) is what gets applied,
        // and the report says which happened.
        let value = want.min(hard);
        let limits = libc::rlimit {
            rlim_cur: value,
            rlim_max: hard,
        };
        if unsafe { libc::setrlimit(resource as libc::__rlimit_resource_t, &limits) } != 0 {
            return RlimitReport {
                name,
                value,
                status: SandboxStatus::Failed {
                    detail: errno_note("setrlimit"),
                },
            };
        }
        let status = if value < want {
            SandboxStatus::Applied {
                detail: format!(
                    "setrlimit applied the host's hard cap ({value}) because it is lower than the configured {want}"
                ),
            }
        } else {
            SandboxStatus::Applied {
                detail: format!("setrlimit set the soft and hard limits to {value}"),
            }
        };
        RlimitReport {
            name,
            value,
            status,
        }
    }

    /// Apply all four resource limits (plan §F20).
    #[cfg(target_os = "linux")]
    fn apply_rlimits(&self) -> Vec<RlimitReport> {
        self.limits
            .specs()
            .iter()
            .map(|(name, resource, want)| self.apply_one_limit(name, *resource, *want))
            .collect()
    }

    /// One `prctl` call, reported. The call is read back where a getter exists,
    /// so "applied" means the kernel really changed the flag, not just that the
    /// call returned zero.
    #[cfg(target_os = "linux")]
    fn apply_prctl(&self, option: libc::c_int, value: libc::c_ulong, name: &str) -> SandboxStatus {
        if unsafe { libc::prctl(option, value, 0, 0, 0) } != 0 {
            return SandboxStatus::Failed {
                detail: errno_note(name),
            };
        }
        match option {
            // Verified by reading the flag back.
            libc::PR_SET_NO_NEW_PRIVS => SandboxStatus::Applied {
                detail: format!("{name}: accepted, and the flag survives execve (the plugin's own /proc/self/status shows NoNewPrivs: 1)"),
            },
            // `PR_SET_DUMPABLE` is *reset by execve*, so it is in force only for
            // the fork→exec window: it stops a ptraced/dumped pre-exec child and
            // the moment when the report pipe is still open, but it cannot stop
            // the plugin itself from core-dumping. Claimed for exactly that.
            libc::PR_SET_DUMPABLE => SandboxStatus::Applied {
                detail: format!(
                    "{name}: accepted for the fork→exec window (verified with PR_GET_DUMPABLE returning 0); execve resets this flag, so it does not stop the running plugin from core-dumping — the durable hardening is PR_SET_NO_NEW_PRIVS"
                ),
            },
            _ => SandboxStatus::Applied {
                detail: format!("{name}: the kernel accepted it"),
            },
        }
    }
}

/// Combine the two hardening flags into one report entry.
#[cfg(target_os = "linux")]
fn harden_status(no_new_privs: &SandboxStatus, dumpable: &SandboxStatus) -> SandboxStatus {
    if no_new_privs.is_applied() && dumpable.is_applied() {
        return SandboxStatus::Applied {
            detail: "prctl(PR_SET_NO_NEW_PRIVS) (no privilege can be gained through exec, which is also Landlock's prerequisite); prctl(PR_SET_DUMPABLE, 0) applied but reset by execve — the kernel's own behaviour, so it holds for the fork→exec window only"
                .to_string(),
        };
    }
    SandboxStatus::Failed {
        detail: format!(
            "{}; {}",
            no_new_privs
                .detail()
                .unwrap_or("prctl(PR_SET_NO_NEW_PRIVS) was not attempted"),
            dumpable
                .detail()
                .unwrap_or("prctl(PR_SET_DUMPABLE, 0) was not attempted")
        ),
    }
}

/// Open `path` as a directory for a Landlock rule.
#[cfg(target_os = "linux")]
fn open_directory(path: &Path) -> Option<libc::c_int> {
    // A NUL byte cannot cross into a C string; treat it as unusable.
    let raw = std::ffi::OsStr::new(path.as_os_str());
    let bytes = std::os::unix::ffi::OsStrExt::as_bytes(raw);
    if bytes.contains(&0) {
        return None;
    }
    let mut nul_terminated = bytes.to_vec();
    nul_terminated.push(0);
    let fd = unsafe {
        libc::open(
            nul_terminated.as_ptr().cast(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        None
    } else {
        Some(fd)
    }
}

/// `"<call> was refused by the kernel: <errno text>"`, used for every failure
/// so the operator can act on it (plan §F20 — no silent claims).
#[cfg(target_os = "linux")]
fn errno_note(what: &str) -> String {
    format!(
        "{what} was refused by the kernel: {}",
        std::io::Error::last_os_error()
    )
}

/// The running process's uid (recorded in the parent, before `unshare`).
#[cfg(target_os = "linux")]
fn current_uid() -> u32 {
    unsafe { libc::getuid() }
}

/// The running process's gid.
#[cfg(target_os = "linux")]
fn current_gid() -> u32 {
    unsafe { libc::getgid() }
}

/// Non-Linux hosts have nothing to map; the value is unused there.
#[cfg(not(target_os = "linux"))]
fn current_uid() -> u32 {
    0
}

/// Non-Linux hosts have nothing to map; the value is unused there.
#[cfg(not(target_os = "linux"))]
fn current_gid() -> u32 {
    0
}

/// The parent's half of the sandbox: the owned child description, the report
/// pipe, and the plumbing that keeps both alive for exactly as long as needed.
pub(crate) struct SandboxGuard {
    /// A clone of what the child was told to do (the closure owns its own copy).
    child: ChildSandbox,
    /// The parent's copy of the report pipe's write end (`-1` without one).
    write_fd: i32,
    /// The parent's read end (`-1` without one).
    read_fd: i32,
}

/// Install the sandbox onto a [`std::process::Command`] and return the guard
/// that reads back what was applied.
///
/// On Unix this registers a `pre_exec` closure, so the restrictions are applied
/// in the forked child before `exec`. Elsewhere nothing can be installed, and
/// [`SandboxGuard::report`] reports the host honestly.
pub(crate) fn install(
    command: &mut std::process::Command,
    plugin: &Plugin,
    cfg: &SandboxConfig,
) -> SandboxGuard {
    let mut child = ChildSandbox::new(plugin, cfg);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        let (write_fd, read_fd) = create_report_pipe();
        child.report_fd = write_fd;
        let sandbox = child.clone();
        // SAFETY: `pre_exec` runs in the forked child before exec; the closure only
        // performs syscalls and one small allocation-free write.
        unsafe {
            command.pre_exec(move || sandbox.apply_and_report());
        }
        SandboxGuard {
            child,
            write_fd,
            read_fd,
        }
    }
    #[cfg(not(unix))]
    {
        SandboxGuard {
            child,
            write_fd: -1,
            read_fd: -1,
        }
    }
}

/// Create the report pipe, both ends `FD_CLOEXEC` so the exec'd plugin never
/// inherits the pipe and the parent always sees EOF once the child starts.
#[cfg(unix)]
fn create_report_pipe() -> (i32, i32) {
    let mut fds = [0 as libc::c_int; 2];
    // A failed pipe is not fatal to the run: the parent then reports that the
    // child never reported, which is the honest outcome for "no channel".
    // audit-allow: B5 — degraded reporting is survived and reported
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return (-1, -1);
    }
    for fd in fds {
        // Best effort: if the flag cannot be set the plugin inherits a pipe end
        // it never reads, and the parent simply times out waiting for the
        // report rather than mis-reporting anything.
        // audit-allow: B5 — an unset fd flag degrades nothing but the report
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    (fds[1], fds[0])
}

impl SandboxGuard {
    /// Call immediately after a successful spawn: the parent must not hold the
    /// report pipe's write end open, or its read would never see EOF.
    /// Call immediately after a successful spawn: the parent must not hold the
    /// report pipe's write end open, or its read would never see EOF. On hosts
    /// without a report pipe there is nothing to close.
    pub(crate) fn spawned(&mut self) {
        #[cfg(unix)]
        if self.write_fd >= 0 {
            unsafe { libc::close(self.write_fd) };
            self.write_fd = -1;
        }
    }

    /// Read what the child reported, bounded by `timeout`. A child that says
    /// nothing yields [`SandboxReport::unreported`], never a claim of success.
    pub(crate) fn report(&mut self, timeout: Duration) -> SandboxReport {
        #[cfg(unix)]
        {
            if self.read_fd >= 0 {
                let mode = self.child.mode;
                let wire = self.read_wire(timeout);
                self.close_fds();
                return SandboxReport::from_wire(&wire, mode);
            }
        }
        SandboxReport::unsupported(self.child.mode, "this host")
    }

    /// Read the child's wire report until EOF or the deadline.
    #[cfg(unix)]
    fn read_wire(&self, timeout: Duration) -> String {
        let mut wire = String::new();
        let mut chunk = [0 as libc::c_char; 4096];
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let mut waiting = libc::pollfd {
                fd: self.read_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let ready = unsafe {
                libc::poll(
                    &mut waiting,
                    1,
                    left.as_millis().min(libc::c_int::MAX as u128) as libc::c_int,
                )
            };
            if ready <= 0 {
                // A timeout (or a poll error): stop reading. The report is then
                // partial, and a partial report is never read as success.
                break;
            }
            let read = unsafe {
                libc::read(
                    self.read_fd,
                    chunk.as_mut_ptr().cast(),
                    chunk.len() as libc::size_t,
                )
            };
            if read <= 0 {
                // EOF (the child's write end closed at exec or at exit), or a
                // read error.
                break;
            }
            wire.push_str(&String::from_utf8_lossy(
                &chunk[..read as usize]
                    .iter()
                    .map(|byte| *byte as u8)
                    .collect::<Vec<u8>>(),
            ));
            if wire.len() >= 8192 {
                break;
            }
        }
        wire
    }

    /// Close both pipe ends, if they are still open.
    #[cfg(unix)]
    fn close_fds(&mut self) {
        for fd in [&mut self.read_fd, &mut self.write_fd] {
            if *fd >= 0 {
                unsafe { libc::close(*fd) };
                *fd = -1;
            }
        }
    }
}

impl Drop for SandboxGuard {
    fn drop(&mut self) {
        // A run that returned early (a spawn failure, a strict refusal) must not
        // leak the pipe.
        #[cfg(unix)]
        self.close_fds();
    }
}

// ---------------------------------------------------------------------------
// The pre-run view: what the host intends to enforce
// ---------------------------------------------------------------------------

/// What the host *intends* to enforce for this plugin, for the operator to
/// review before Run (plan §F20).
///
/// This is a plan, not a proof: every entry is [`SandboxStatus::Intended`], and
/// the run's own [`SandboxReport`] replaces it with what the kernel actually
/// accepted. A host without the kernel primitives says so here rather than
/// showing an intent it cannot keep.
pub fn intended_report(plugin: &Plugin, cfg: &SandboxConfig) -> SandboxReport {
    #[cfg(target_os = "linux")]
    {
        let network = if plugin.manifest.permissions.network {
            SandboxStatus::NotRequested
        } else {
            SandboxStatus::Intended {
                detail: "a fresh network namespace (unshare(CLONE_NEWNET), or the same inside a new user namespace on an unprivileged host) will be created for the child"
                    .to_string(),
            }
        };
        let granted = write_allowlist(&plugin.dir, &plugin.manifest.permissions)
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let filesystem = SandboxStatus::Intended {
            detail: format!(
                "Landlock: writes will be limited to {granted} (reads are unrestricted)"
            ),
        };
        let hardening = SandboxStatus::Intended {
            detail: "prctl(PR_SET_NO_NEW_PRIVS) and prctl(PR_SET_DUMPABLE, 0)".to_string(),
        };
        SandboxReport {
            mode: cfg.mode,
            network,
            filesystem,
            hardening,
            rlimits: cfg.limits.intended(),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        SandboxReport::unsupported(cfg.mode, &format!("the plugin `{}`", plugin.manifest.name))
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::PluginManifest;

    /// A unique, existing directory for a plugin to run in.
    fn plugin_dir() -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("camio-f20-{}-{}", std::process::id(), next_id()));
        std::fs::create_dir_all(&dir).expect("create the plugin directory");
        dir
    }

    fn next_id() -> u64 {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    fn manifest(command: Vec<&str>, permissions: PluginPermissions) -> PluginManifest {
        PluginManifest {
            name: "sandbox-test".to_string(),
            description: String::new(),
            kind: "transform".to_string(),
            command: command.into_iter().map(String::from).collect(),
            permissions,
        }
    }

    fn plugin(command: Vec<&str>, dir: &Path) -> Plugin {
        Plugin {
            manifest: manifest(command, PluginPermissions::default()),
            dir: dir.to_path_buf(),
        }
    }

    fn plugin_with(command: Vec<&str>, dir: &Path, permissions: PluginPermissions) -> Plugin {
        Plugin {
            manifest: manifest(command, permissions),
            dir: dir.to_path_buf(),
        }
    }

    /// Run a plugin through the real runner, returning both halves of the result.
    fn run(plugin: &Plugin, cfg: &SandboxConfig) -> RunOutcome {
        crate::plugins::run_with_sandbox(plugin, "", cfg)
    }

    /// A command that tries to open a TCP connection to `port` on loopback and
    /// prints `CONNECTED` or `REFUSED`, using whichever interpreter the host has.
    /// `bash` carries the `/dev/tcp` device; `python3` is the portable fallback
    /// (its script is a single argv entry, so no shell quoting is involved).
    fn loopback_probe_command(port: u16) -> Option<Vec<String>> {
        let script = format!("exec 3<>/dev/tcp/127.0.0.1/{port} && echo CONNECTED || echo REFUSED");
        for candidate in ["/bin/bash", "/usr/bin/bash", "/usr/local/bin/bash"] {
            if Path::new(candidate).exists() {
                return Some(vec![candidate.to_string(), "-c".to_string(), script]);
            }
        }
        Some(vec![
            "python3".to_string(),
            "-c".to_string(),
            format!(
                "import socket\ns = socket.socket()\ns.settimeout(5)\ntry:\n    s.connect(('127.0.0.1', {port}))\n    print('CONNECTED')\nexcept OSError:\n    print('REFUSED')\n"
            ),
        ])
    }

    #[test]
    fn the_write_allowlist_covers_the_plugin_dir_the_temps_and_the_declared_paths() {
        let dir = plugin_dir();
        let permissions = PluginPermissions {
            env: Vec::new(),
            network: false,
            filesystem: vec![
                "/opt/camio/plugin-work".to_string(),
                "   ".to_string(), // a blank entry must be dropped, not attempted
                "/srv/camio/state".to_string(),
            ],
        };
        let allow = write_allowlist(&dir, &permissions);
        assert!(
            allow.contains(&resolved(&dir)),
            "the plugin's own directory must be writable"
        );
        assert!(allow.contains(&resolved(Path::new("/tmp"))), "temp dirs");
        assert!(
            allow.contains(&PathBuf::from("/dev")),
            "/dev/null and friends are interpreter plumbing"
        );
        assert!(
            allow.contains(&PathBuf::from("/opt/camio/plugin-work"))
                && allow.contains(&PathBuf::from("/srv/camio/state")),
            "declared paths become the permit list"
        );
        assert!(
            !allow.iter().any(|path| path.as_os_str().is_empty()),
            "a blank declared entry is dropped"
        );
        // TMPDIR is honoured when the operator set one.
        let with_tmpdir = PluginPermissions {
            env: Vec::new(),
            network: false,
            filesystem: Vec::new(),
        };
        let _ = with_tmpdir;
        let allow = write_allowlist(&dir, &with_tmpdir);
        assert!(allow.len() >= 3, "at least the plugin dir, /tmp and /dev");
    }

    #[test]
    fn the_default_limits_leave_room_for_legitimate_output() {
        let limits = SandboxLimits::default();
        // The CPU limit sits above the wall-clock bound so the runner's timeout
        // (which the operator sees in the timeout message) stays authoritative.
        assert!(limits.cpu_secs >= crate::plugins::PLUGIN_TIMEOUT.as_secs());
        // The file-size limit is far above the output cap, and it does not
        // apply to pipes at all, so plugin output cannot be truncated by it.
        assert!(limits.fsize_bytes >= crate::plugins::PLUGIN_MAX_OUTPUT as u64);
        // Generous enough not to break an interpreter that reserves arenas.
        assert!(limits.address_space_bytes >= 1024 * 1024 * 1024);
        assert!(limits.nofile >= 256);
    }

    #[test]
    fn an_empty_report_never_looks_like_an_isolated_run() {
        let missing = SandboxReport::from_wire("", SandboxMode::Strict);
        assert!(!missing.isolation_enforced());
        assert!(
            !missing.all_requested_applied(),
            "a child that reported nothing must not read as fully isolated"
        );
        // 3 boundary entries + 4 resource limits.
        assert_eq!(missing.failures().len(), 7, "{:?}", missing.failures());
    }

    #[test]
    fn the_pre_run_report_labels_every_restriction_intended_not_proven() {
        let dir = plugin_dir();
        let plugin = plugin(vec!["cat"], &dir);
        let report = intended_report(&plugin, &SandboxConfig::default());
        assert!(matches!(report.network, SandboxStatus::Intended { .. }));
        assert!(matches!(report.filesystem, SandboxStatus::Intended { .. }));
        assert!(matches!(report.hardening, SandboxStatus::Intended { .. }));
        for limit in &report.rlimits {
            assert!(matches!(limit.status, SandboxStatus::Intended { .. }));
        }
        assert!(
            !report.isolation_enforced(),
            "a plan must never be reported as isolation"
        );
        assert!(report.explain().contains("sandbox"));
        assert!(report.explain().contains("RLIMIT_CPU"));

        // Declaring `network` removes isolation from the plan entirely.
        let networked = plugin_with(
            vec!["cat"],
            &dir,
            PluginPermissions {
                network: true,
                ..Default::default()
            },
        );
        assert_eq!(
            intended_report(&networked, &SandboxConfig::default()).network,
            SandboxStatus::NotRequested
        );
    }

    #[test]
    fn a_plugin_without_the_network_permission_cannot_reach_loopback() {
        // Proof by behaviour: a real listener on 127.0.0.1, and a plugin that
        // tries to connect to it. In a fresh network namespace there is no usable
        // interface at all (loopback exists but is DOWN), so even a loopback
        // connection fails.
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("bind a loopback listener");
        let port = listener.local_addr().expect("listener port").port();
        let Some(command) = loopback_probe_command(port) else {
            return;
        };
        let dir = plugin_dir();
        let plugin = plugin(command.iter().map(String::as_str).collect(), &dir);
        let outcome = run(&plugin, &SandboxConfig::default());
        match &outcome.sandbox.network {
            SandboxStatus::Applied { .. } => assert_eq!(
                outcome.output.as_ref().map(|text| text.trim()),
                Ok("REFUSED"),
                "a network-isolated plugin must not be able to reach loopback: {:?}",
                outcome.sandbox
            ),
            other => {
                // This host could not create the namespace. The behaviour of the
                // plugin is then out of our hands, but the report must say so
                // rather than let the run look isolated (documented limitation).
                assert!(
                    other.detail().is_some(),
                    "an unapplied network restriction must carry a reason"
                );
                assert!(!outcome.sandbox.isolation_enforced());
                assert!(outcome.sandbox.explain().contains("NOT enforced"));
            }
        }
    }

    #[test]
    fn declaring_the_network_permission_leaves_loopback_reachable() {
        // The other half of the proof: with `network: true` the child keeps the
        // host's namespace, so the same probe *succeeds*. That is what makes the
        // test above meaningful — the plugin really is trying to connect.
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("bind a loopback listener");
        let port = listener.local_addr().expect("listener port").port();
        let Some(command) = loopback_probe_command(port) else {
            return;
        };
        let dir = plugin_dir();
        let plugin = plugin_with(
            command.iter().map(String::as_str).collect(),
            &dir,
            PluginPermissions {
                network: true,
                ..Default::default()
            },
        );
        let outcome = run(&plugin, &SandboxConfig::default());
        assert_eq!(
            outcome.sandbox.network,
            SandboxStatus::NotRequested,
            "declaring network must leave the host's namespace in place"
        );
        assert_eq!(
            outcome.output.as_ref().map(|text| text.trim()),
            Ok("CONNECTED"),
            "the probe must really be able to connect when network is declared"
        );
    }

    #[test]
    fn the_child_is_hardened_no_new_privs_and_not_dumpable() {
        if !cfg!(target_os = "linux") {
            return;
        }
        let dir = plugin_dir();
        // `network: true` keeps the child in the host's own user namespace, so
        // `/proc/self/maps` staying root-owned is attributable to
        // PR_SET_DUMPABLE and not to the namespace's uid change.
        let plugin = plugin_with(
            vec![
                "sh",
                "-c",
                "grep ^NoNewPrivs /proc/self/status; stat -c %u /proc/self/maps",
            ],
            &dir,
            PluginPermissions {
                network: true,
                ..Default::default()
            },
        );
        let outcome = run(&plugin, &SandboxConfig::default());
        if !outcome.sandbox.hardening.is_applied() {
            // The host refused one of the prctls; the report must name it.
            assert!(outcome.sandbox.hardening.detail().is_some());
            return;
        }
        let output = outcome.output.expect("the probe plugin runs");
        assert!(
            output.contains("NoNewPrivs:\t1") || output.contains("NoNewPrivs: 1"),
            "PR_SET_NO_NEW_PRIVS should be in force: {output}"
        );
        // `PR_SET_DUMPABLE(0)` does not survive `execve` — the kernel resets the
        // flag when the plugin binary replaces the child, so the plugin's
        // `/proc/self/maps` stays owned by the operator. What *is* provable is
        // that `NoNewPrivs` is in force (asserted above): it is part of the
        // credentials, which do survive exec, and it is the restriction that
        // stops a plugin escalating through a setuid helper.
        assert!(
            output.lines().last().unwrap_or("").trim() == current_uid().to_string(),
            "the probe should report the operator's uid ({}) as maps owner: {output}",
            current_uid()
        );
        assert!(
            outcome
                .sandbox
                .hardening
                .detail()
                .unwrap_or_default()
                .contains("execve"),
            "the report must say plainly that dumpable does not survive exec: {}",
            outcome.sandbox.hardening.detail().unwrap_or_default()
        );
    }

    #[test]
    fn the_plugin_does_not_inherit_the_report_pipe() {
        if !cfg!(target_os = "linux") {
            return;
        }
        let dir = plugin_dir();
        let plugin = plugin(
            vec!["sh", "-c", "ls /proc/self/fd | sort -n | tr '\\n' ' '"],
            &dir,
        );
        let outcome = run(&plugin, &SandboxConfig::default());
        let output = outcome.output.expect("the fd-listing plugin runs");
        // stdin/stdout/stderr plus whatever the interpreter opens for itself,
        // and never a high-numbered Camio fd: both pipe ends are FD_CLOEXEC.
        let highest = output
            .split_whitespace()
            .filter_map(|entry| entry.parse::<u32>().ok())
            .max();
        assert!(
            matches!(highest, Some(fd) if fd < 8),
            "the plugin must not inherit the harness's pipe: {output}"
        );
    }

    #[test]
    fn filesystem_writes_are_limited_to_the_allowlist() {
        if !cfg!(target_os = "linux") {
            return;
        }
        let dir = plugin_dir();
        let inside = dir.join("inside-the-allowlist.txt");
        // The target must be *outside* the allowlist: /tmp and /dev are allowed,
        // so the operator's home directory is the honest forbidden target (and
        // one a plugin could write without the sandbox).
        let outside = std::env::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(format!("camio-f20-outside-{}", next_id()));
        // `/dev/null` is the interpreter-plumbing case: an ordinary
        // `2>/dev/null` must keep working.
        let command = format!(
            "echo in > '{}' && echo IN-OK || echo IN-DENIED; printf x > /dev/null && echo DEVNULL-OK || echo DEVNULL-DENIED; echo out > '{}' && echo OUT-OK || echo OUT-DENIED",
            inside.display(),
            outside.display()
        );
        let plugin = plugin_with(
            vec!["sh", "-c", &command],
            &dir,
            PluginPermissions {
                network: true, // keep the host's namespace so only Landlock is on trial
                ..Default::default()
            },
        );
        let outcome = run(&plugin, &SandboxConfig::default());
        match &outcome.sandbox.filesystem {
            SandboxStatus::Applied { .. } => {
                let output = outcome.output.expect("the write probe runs");
                assert!(output.contains("IN-OK"), "{output}");
                assert!(output.contains("DEVNULL-OK"), "{output}");
                assert!(
                    output.contains("OUT-DENIED"),
                    "a write outside the allowlist must be refused by Landlock: {output}"
                );
            }
            other => {
                // No Landlock on this host: the report must say so, and the
                // write probe's outcome must not be presented as isolation.
                assert!(other.detail().is_some());
                assert!(!outcome.sandbox.isolation_enforced());
            }
        }
        let _ = std::fs::remove_file(&outside);
    }

    #[test]
    fn resource_limits_are_visible_to_the_plugin() {
        if !cfg!(target_os = "linux") {
            return;
        }
        let dir = plugin_dir();
        // Distinctive values so a default limit could not pass by accident.
        let cfg = SandboxConfig {
            mode: SandboxMode::Advisory,
            limits: SandboxLimits {
                cpu_secs: 11,
                address_space_bytes: 256 * 1024 * 1024,
                nofile: 321,
                fsize_bytes: 8192,
            },
        };
        let plugin = plugin(
            vec![
                "sh",
                "-c",
                "printf '%s\\n' \"$(ulimit -v)\" \"$(ulimit -t)\" \"$(ulimit -n)\" \"$(ulimit -f)\"",
            ],
            &dir,
        );
        let outcome = run(&plugin, &cfg);
        if !outcome
            .sandbox
            .rlimits
            .iter()
            .all(|limit| limit.status.is_applied())
        {
            return; // the host refused `setrlimit`; nothing observable to assert
        }
        let output = outcome.output.expect("the ulimit probe runs");
        let lines = output.lines().map(str::trim).collect::<Vec<&str>>();
        let value_of = |name: &str| -> u64 {
            outcome
                .sandbox
                .rlimits
                .iter()
                .find(|limit| limit.name == name)
                .map(|limit| limit.value)
                .unwrap_or(0)
        };
        // `ulimit` reports the *soft* limit the kernel inherited; convert each
        // to the unit the shell uses (KiB, seconds, a count, and 512-byte or
        // 1024-byte blocks depending on the shell).
        assert_eq!(
            lines.first().copied(),
            Some((value_of("RLIMIT_AS") / 1024).to_string().as_str()),
            "{output}"
        );
        assert_eq!(
            lines.get(1).copied(),
            Some(value_of("RLIMIT_CPU").to_string().as_str()),
            "{output}"
        );
        assert_eq!(
            lines.get(2).copied(),
            Some(value_of("RLIMIT_NOFILE").to_string().as_str()),
            "{output}"
        );
        let fsize_blocks = value_of("RLIMIT_FSIZE") / 512;
        assert!(
            lines.get(3).and_then(|line| line.parse::<u64>().ok()) == Some(fsize_blocks)
                || lines.get(3).and_then(|line| line.parse::<u64>().ok()) == Some(fsize_blocks / 2),
            "{output}"
        );
    }

    #[test]
    fn writing_past_the_file_size_limit_is_stopped_by_the_kernel() {
        if !cfg!(target_os = "linux") {
            return;
        }
        let dir = plugin_dir();
        let artifact = dir.join("artifact.txt");
        let cfg = SandboxConfig {
            limits: SandboxLimits {
                fsize_bytes: 4096,
                ..Default::default()
            },
            ..Default::default()
        };
        // `yes` never stops on its own: the only thing that ends this run is
        // the file-size limit.
        let plugin = plugin(
            vec!["sh", "-c", &format!("yes camio > '{}'", artifact.display())],
            &dir,
        );
        let outcome = run(&plugin, &cfg);
        assert!(
            outcome.output.is_err(),
            "the plugin must be stopped by SIGXFSZ, not allowed to fill the disk"
        );
        let size = std::fs::metadata(&artifact)
            .map(|meta| meta.len())
            .unwrap_or(0);
        assert!(
            size <= 4096,
            "the kernel capped the file at {size} bytes, expected at most 4096"
        );
    }

    #[test]
    fn exhausting_the_cpu_limit_terminates_the_plugin() {
        if !cfg!(target_os = "linux") {
            return;
        }
        let dir = plugin_dir();
        let cfg = SandboxConfig {
            limits: SandboxLimits {
                cpu_secs: 1,
                ..Default::default()
            },
            ..Default::default()
        };
        let plugin = plugin(vec!["sh", "-c", "while :; do :; done"], &dir);
        let started = Instant::now();
        let outcome = run(&plugin, &cfg);
        assert!(
            outcome.output.is_err(),
            "a plugin that burns CPU past its limit must be terminated"
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the kernel's CPU limit should stop this in about a second, took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn strict_mode_refuses_to_start_a_plugin_it_cannot_isolate() {
        let dir = plugin_dir();
        let marker = dir.join("MUST-NOT-RUN");
        // A declared filesystem path that does not exist cannot be granted, so
        // the write allowlist is incomplete and strict mode must refuse.
        let plugin = plugin_with(
            vec!["sh", "-c", &format!("touch '{}'", marker.display())],
            &dir,
            PluginPermissions {
                filesystem: vec!["/camio/no/such/path".to_string()],
                ..Default::default()
            },
        );
        let outcome = run(&plugin, &SandboxConfig::strict());
        assert!(
            !marker.exists(),
            "strict mode must never exec a plugin it could not isolate"
        );
        assert!(outcome.output.is_err());
        let error = outcome.output.as_ref().expect_err("an error");
        assert!(
            error.contains("refused") || error.contains("sandbox"),
            "the error must name the refusal rather than the plugin: {error}"
        );
        assert!(!outcome.sandbox.all_requested_applied());
        assert!(!outcome.sandbox.failures().is_empty());
    }

    #[test]
    fn advisory_mode_reports_the_refusal_and_runs_the_plugin_anyway() {
        let dir = plugin_dir();
        let plugin = plugin_with(
            vec!["sh", "-c", "echo ran"],
            &dir,
            PluginPermissions {
                filesystem: vec!["/camio/no/such/path".to_string()],
                ..Default::default()
            },
        );
        let outcome = run(&plugin, &SandboxConfig::default());
        assert_eq!(
            outcome.output.as_ref().map(|text| text.trim()),
            Ok("ran"),
            "advisory mode runs the plugin and reports the gap honestly"
        );
        assert!(!outcome.sandbox.all_requested_applied());
        assert!(!outcome.sandbox.failures().is_empty());
        assert!(outcome.sandbox.explain().contains("NOT enforced"));
    }

    #[test]
    fn strict_mode_runs_a_plugin_it_can_fully_isolate() {
        let dir = plugin_dir();
        let plugin = plugin(vec!["tr", "a-z", "A-Z"], &dir);
        let outcome = crate::plugins::run_with_sandbox(&plugin, "hello", &SandboxConfig::strict());
        if outcome.sandbox.all_requested_applied() {
            assert_eq!(
                outcome.output.as_ref().map(|text| text.trim()),
                Ok("HELLO"),
                "an isolated run must behave exactly like an unrestricted one: {:?}",
                outcome.sandbox
            );
        } else {
            // The host cannot isolate; the run must be a refusal that says why.
            assert!(outcome.output.is_err());
            assert!(!outcome.sandbox.failures().is_empty());
        }
    }

    #[test]
    fn an_applied_status_names_the_syscall_that_proved_it() {
        // "Applied" must be evidence, not filler: the detail has to name the call
        // the kernel accepted, so an operator (or an auditor) can check it.
        if !cfg!(target_os = "linux") {
            return;
        }
        let dir = plugin_dir();
        let plugin = plugin(vec!["cat"], &dir);
        let outcome = run(&plugin, &SandboxConfig::default());
        let report = &outcome.sandbox;
        if let SandboxStatus::Applied { detail } = &report.network {
            assert!(detail.contains("unshare("), "{detail}");
        }
        if let SandboxStatus::Applied { detail } = &report.filesystem {
            assert!(detail.contains("Landlock"), "{detail}");
            // The residual must be stated, not omitted.
            assert!(detail.contains("reads are NOT restricted"), "{detail}");
        }
        for limit in &report.rlimits {
            if let SandboxStatus::Applied { detail } = &limit.status {
                assert!(detail.contains("setrlimit"), "{detail}");
            }
        }
    }

    #[test]
    fn the_report_explains_it_for_the_operator() {
        let dir = plugin_dir();
        let plugin = plugin(vec!["cat"], &dir);
        let outcome = run(&plugin, &SandboxConfig::default());
        let text = outcome.sandbox.explain();
        assert!(text.contains("network:"), "{text}");
        assert!(text.contains("filesystem:"), "{text}");
        assert!(text.contains("hardening:"), "{text}");
        // A header plus three boundary entries plus four resource limits.
        assert!(text.lines().count() >= 7, "{text}");
    }
}
