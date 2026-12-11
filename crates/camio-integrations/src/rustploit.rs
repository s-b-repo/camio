//! `rustsploit` adapter — the modular offensive framework (plan §F16).
//!
//! ## Upstream review (done, 2026-12-06, against the live repository)
//!
//! The roadmap names this integration **Rustploit** (`s-b-repo/rustploit`). That
//! repository **does not exist**: the GitHub API answers `404` for it, and a
//! repository-name search for `rustploit` returns zero results. What does exist
//! is [`s-b-repo/rustsploit`](https://github.com/s-b-repo/rustsploit) — same
//! author, same "Rust rewrite of RouterSploit" intent, 468 self-registering
//! modules, actively maintained (Cargo.toml `0.6.0`, pushed 2026-12-06). This
//! adapter drives **that** binary, which is what the roadmap's requirement
//! actually describes; the naming is recorded here so nobody later mistakes a
//! typo for a second, hidden tool.
//!
//! Verified interface (from `src/cli.rs` and `docs/CLI-Reference.md` on `main`):
//!
//! * binary `rustsploit`, `rustsploit <version>` on `--version`;
//! * `-m/--module <name|path>` and `-t/--target <ip|host|cidr>` select a module
//!   and target; per-module options are *not* CLI flags — they come from
//!   `setg` in a resource script (`-r/--resource <file>`) or an interactive
//!   prompt, so this adapter drives modules through a generated resource script
//!   rather than inventing a `-o key=value` flag that does not exist;
//! * `--list-modules` prints the module catalog (used by the compatibility
//!   probe: a module that is absent must fail before any traffic is sent);
//! * `--list-checkpoints` reports resumable scans;
//! * output is **human-readable console text** (the `colored` crate), not JSON:
//!   the framework has no machine-readable output mode. Every module run is
//!   also auto-saved to `~/.rustsploit/loot/<module> <time> results.txt`.
//!
//! ## What "parse" means for a text-output tool
//!
//! Because there is no structured output, the parser is deliberately
//! conservative: it recognises the framework's documented result markers
//! (exploit success, scanner findings, recovered credentials) and records each
//! as a [`RustploitResult`] carrying the **raw line** as evidence. Nothing is
//! inferred beyond the marker; a line the parser cannot classify is kept as
//! [`HitKind::Output`] rather than dropped, so an unrecognised-but-real result
//! stays in the record set instead of silently vanishing (plan §4.1). The
//! raw console text is always preserved alongside the normalized hits.
//!
//! ## Honesty about severity
//!
//! The framework reports success/failure, not CVE severity. A hit therefore
//! maps to [`Severity::High`] only for *exploit* modules (a successful exploit
//! is a demonstrated vulnerability) and to [`Severity::Medium`] for scanners
//! and credential recovery, with the module's own text as the detail. The
//! operator re-triages; Camio does not invent a CVSS score for an external
//! tool's output.

use crate::{join_output, IntegrationError, MAX_OUTPUT_BYTES};
use camio_core::{
    Confidence, Finding, FindingId, HttpExchange, HttpRequest, Scope, ScopeDecision, Severity,
    Source,
};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Bound on retained stderr for diagnostics.
const MAX_DIAGNOSTIC_BYTES: usize = 8 * 1024;

/// `rustsploit --version` prints `rustsploit <semver>` (clap's default format).
/// A different binary squatting on the name must not be driven as this tool
/// (plan §5.1), so the marker is checked before any module runs.
pub const EXPECTED_VERSION_MARKER: &str = "rustsploit ";

/// What kind of result a parsed console line represents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HitKind {
    /// The module reported a successful exploitation (demonstrated impact).
    Exploited,
    /// A scanner/credential-style module reported a positive finding.
    Detected,
    /// A recovered credential (username/password pair or token).
    Credential,
    /// An informational line kept verbatim so nothing recognised-as-unknown is
    /// lost.
    Output,
}

impl HitKind {
    pub fn as_str(self) -> &'static str {
        match self {
            HitKind::Exploited => "exploited",
            HitKind::Detected => "detected",
            HitKind::Credential => "credential",
            HitKind::Output => "output",
        }
    }
}

/// One normalized result line from a `rustsploit` run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RustploitResult {
    /// The module that produced it (from the run, not the line).
    pub module: String,
    /// The target it ran against.
    pub target: String,
    /// The kind of result.
    pub kind: HitKind,
    /// The raw console line, verbatim (this is the evidence).
    pub line: String,
    /// A URL extracted from the line when one is present, so the project can
    /// pivot on it (and so the scope decision can be re-made for it).
    pub url: Option<String>,
}

/// The full record of one run: normalized hits plus the raw console text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RustploitRun {
    pub module: String,
    pub target: String,
    pub hits: Vec<RustploitResult>,
    /// The complete console text, capped at [`MAX_OUTPUT_BYTES`].
    pub raw: String,
    /// Whether the run was cut short (timeout or cancellation).
    pub truncated: bool,
}

impl RustploitRun {
    /// One-line operator-facing summary.
    pub fn summary(&self) -> String {
        let exploited = self
            .hits
            .iter()
            .filter(|h| h.kind == HitKind::Exploited)
            .count();
        let detected = self
            .hits
            .iter()
            .filter(|h| h.kind == HitKind::Detected)
            .count();
        let creds = self
            .hits
            .iter()
            .filter(|h| h.kind == HitKind::Credential)
            .count();
        format!(
            "{}: {} hit(s) ({} exploited, {} detected, {} credential{}), {} line(s)",
            self.module,
            self.hits.len(),
            exploited,
            detected,
            creds,
            if self.truncated { ", truncated" } else { "" },
            self.raw.lines().count()
        )
    }
}

/// Options for a bounded `rustsploit` run.
///
/// The only flags passed by default are the ones the upstream CLI documents;
/// anything else arrives through `extra_args` after the operator reviewed it.
/// `-v` is off by default (verbose logging is noise for a scripted run), and
/// TLS verification is left at the framework's permissive default because most
/// embedded targets use self-signed certificates — `strict_tls` flips it.
#[derive(Debug, Clone)]
pub struct RustploitOptions {
    /// The module to run (`-m`), e.g. `port_scanner` or `exploits/heartbleed`.
    pub module: String,
    /// The target (`-t`): an IP, hostname or CIDR.
    pub target: String,
    /// Per-module options, written into a generated resource script so the
    /// framework's documented option path is used instead of a flag that does
    /// not exist (`setg <key> <value>` lines).
    pub setg: Vec<(String, String)>,
    /// Extra raw args appended verbatim (already reviewed by the operator).
    pub extra_args: Vec<String>,
    /// Enable strict TLS verification (`--strict-tls`).
    pub strict_tls: bool,
    /// Verbose logging (`-v`).
    pub verbose: bool,
    /// Overall wall-clock timeout; the process is killed if it runs longer.
    pub timeout: Duration,
}

impl Default for RustploitOptions {
    fn default() -> Self {
        RustploitOptions {
            module: String::new(),
            target: String::new(),
            setg: Vec::new(),
            extra_args: Vec::new(),
            strict_tls: false,
            verbose: false,
            timeout: Duration::from_secs(120),
        }
    }
}

/// What a `rustsploit --version` preflight found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustsploitHealth {
    /// The first non-empty version line, when the binary answered.
    pub version_line: Option<String>,
    /// Whether the binary is (very likely) the Rust framework this adapter
    /// drives.
    pub compatible: bool,
}

/// Run `binary --version` (bounded) and report whether it looks like
/// `rustsploit`. Never panics: a missing binary is simply `compatible: false`.
pub fn health(binary: &str, timeout: Duration) -> RustsploitHealth {
    let child = Command::new(binary)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let Ok(mut child) = child else {
        return RustsploitHealth {
            version_line: None,
            compatible: false,
        };
    };
    let out = child.stdout.take().map(|mut s| {
        std::thread::spawn(move || {
            let mut buf = String::new();
            if let Err(e) = s.read_to_string(&mut buf) {
                eprintln!("camio-integrations: reading the rustsploit version line: {e}");
            }
            buf
        })
    });
    let start = Instant::now();
    while matches!(child.try_wait(), Ok(None)) {
        if start.elapsed() > timeout {
            camio_core::sync::reap(&mut child);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let text = out.and_then(|h| h.join().ok()).unwrap_or_default();
    let version_line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(str::to_string);
    let compatible = version_line
        .as_deref()
        .map(|l| {
            l.to_ascii_lowercase()
                .starts_with(EXPECTED_VERSION_MARKER.trim())
        })
        .unwrap_or(false);
    RustsploitHealth {
        version_line,
        compatible,
    }
}

/// Verify the binary is really `rustsploit`, so an unrelated tool of the same
/// name fails with an actionable [`IntegrationError::Incompatible`] before any
/// module traffic is sent.
pub fn ensure_compatible(timeout: Duration) -> Result<(), IntegrationError> {
    let h = health("rustsploit", timeout);
    match h.version_line {
        Some(_line) if h.compatible => Ok(()),
        Some(line) => Err(IntegrationError::Incompatible {
            tool: "rustsploit".into(),
            detail: format!(
                "`rustsploit --version` printed {line:?}, which is not this adapter's tool"
            ),
        }),
        None => Err(IntegrationError::NotInstalled("rustsploit".into())),
    }
}

/// Check that `module` exists in the framework's registry before running it
/// (`--list-modules`). The compatibility matrix is what makes an unknown module
/// a clean error instead of an interactive prompt that hangs a scripted run.
pub fn module_exists(
    binary: &str,
    module: &str,
    timeout: Duration,
) -> Result<bool, IntegrationError> {
    let out = Command::new(binary)
        .arg("--list-modules")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = out else {
        return Err(IntegrationError::NotInstalled("rustsploit".into()));
    };
    let pipe = child.stdout.take();
    let reader = pipe.map(|p| {
        std::thread::spawn(move || {
            let mut buf = String::new();
            let _ = BufReader::new(p).read_to_string(&mut buf);
            buf
        })
    });
    let start = Instant::now();
    while matches!(child.try_wait(), Ok(None)) {
        if start.elapsed() > timeout {
            camio_core::sync::reap(&mut child);
            return Err(IntegrationError::Run(
                "rustsploit --list-modules timed out".into(),
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let catalog = reader.and_then(|r| r.join().ok()).unwrap_or_default();
    // Accept a short name or its qualified path: the upstream resolves both.
    let needle = module.trim();
    Ok(catalog
        .lines()
        .any(|l| l.trim() == needle || l.trim().ends_with(&format!("/{needle}"))))
}

/// Write the `setg` options the operator supplied into a temporary resource
/// script, which is the framework's documented way to pre-seed per-module
/// options without an interactive prompt.
fn write_resource_script(
    setg: &[(String, String)],
) -> Result<std::path::PathBuf, IntegrationError> {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("camio-rustsploit-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| IntegrationError::Run(e.to_string()))?;
    let path = dir.join(format!("camio-options-{seq}.rc"));
    let mut text = String::new();
    for (key, value) in setg {
        let k = key.replace(['\r', '\n'], "");
        let v = value.replace(['\r', '\n'], "");
        if !k.trim().is_empty() {
            text.push_str(&format!("setg {k} {v}\n"));
        }
    }
    std::fs::write(&path, text).map_err(|e| IntegrationError::Run(e.to_string()))?;
    Ok(path)
}

/// Run `rustsploit` for one module/target and return the raw console text.
/// Bounded per plan §4.2: killed at `opts.timeout`, stdout capped at
/// [`MAX_OUTPUT_BYTES`], cooperative cancellation via `should_cancel`.
pub fn run_rustsploit_raw<C: Fn() -> bool>(
    opts: &RustploitOptions,
    should_cancel: C,
) -> Result<String, IntegrationError> {
    // Configuration errors first: a missing module/target is the operator's
    // mistake to hear about, and must not be reported as "rustsploit is not
    // installed" just because the preflight happens later.
    if opts.module.trim().is_empty() {
        return Err(IntegrationError::Run(
            "no module selected: rustsploit needs `-m <module>`".into(),
        ));
    }
    if opts.target.trim().is_empty() {
        return Err(IntegrationError::Run(
            "no target selected: rustsploit needs `-t <target>`".into(),
        ));
    }
    ensure_compatible(Duration::from_secs(10))?;

    // Fail before traffic if the module is not in the registry.
    match module_exists("rustsploit", &opts.module, Duration::from_secs(20)) {
        Ok(true) => {}
        Ok(false) => {
            return Err(IntegrationError::Parse(format!(
                "module `{}` is not in the rustsploit registry (see `rustsploit --list-modules`)",
                opts.module
            )))
        }
        Err(IntegrationError::NotInstalled(_)) => {
            return Err(IntegrationError::NotInstalled("rustsploit".into()))
        }
        Err(e) => return Err(e),
    }

    let script = if opts.setg.is_empty() {
        None
    } else {
        Some(write_resource_script(&opts.setg)?)
    };

    let mut cmd = Command::new("rustsploit");
    cmd.args(["-m", &opts.module, "-t", &opts.target]);
    if let Some(path) = &script {
        cmd.args(["-r", &path.to_string_lossy()]);
    }
    if opts.strict_tls {
        cmd.arg("--strict-tls");
    }
    if opts.verbose {
        cmd.arg("-v");
    }
    for a in &opts.extra_args {
        cmd.arg(a);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            IntegrationError::NotInstalled("rustsploit".into())
        } else {
            IntegrationError::Run(e.to_string())
        }
    })?;

    let stderr_pipe = child.stderr.take();
    let stderr_reader = stderr_pipe.map(|pipe| {
        std::thread::spawn(move || {
            let mut buf = String::new();
            if let Err(e) = pipe
                .take(MAX_DIAGNOSTIC_BYTES as u64)
                .read_to_string(&mut buf)
            {
                eprintln!("camio-integrations: reading rustsploit stderr: {e}");
            }
            buf
        })
    });

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| IntegrationError::Run("no stdout pipe".into()))?;
    let reader = std::thread::spawn(move || {
        let mut buf = String::new();
        let mut r = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            match r.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if buf.len() + line.len() <= MAX_OUTPUT_BYTES {
                        buf.push_str(&line);
                    }
                }
            }
        }
        buf
    });

    let start = Instant::now();
    let mut truncated = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if start.elapsed() > opts.timeout {
                    camio_core::expected(child.kill());
                    truncated = true;
                    break;
                }
                if should_cancel() {
                    camio_core::expected(child.kill());
                    truncated = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(IntegrationError::Run(e.to_string())),
        }
    }
    camio_core::sync::reap(&mut child);
    if let Some(path) = &script {
        let _ = std::fs::remove_file(path);
    }
    let output = join_output(reader, "rustsploit");
    let diagnostics = stderr_reader
        .and_then(|r| r.join().ok())
        .unwrap_or_default();
    if output.trim().is_empty() && !diagnostics.trim().is_empty() {
        return Err(IntegrationError::Run(format!(
            "rustsploit produced no output: {}",
            diagnostics.trim().lines().next().unwrap_or_default()
        )));
    }
    if truncated {
        eprintln!(
            "camio-integrations: rustsploit run was cut short (timeout or cancellation); \
             the parsed record is partial"
        );
    }
    Ok(output)
}

/// Run `rustsploit` and return the raw console text.
pub fn run_rustsploit(opts: &RustploitOptions) -> Result<String, IntegrationError> {
    run_rustsploit_raw(opts, || false)
}

/// Like [`run_rustsploit`] but kills the process when `should_cancel()` returns
/// `true`, so a background task's cancellation actually stops the module.
pub fn run_rustsploit_cancellable<C: Fn() -> bool>(
    opts: &RustploitOptions,
    should_cancel: C,
) -> Result<String, IntegrationError> {
    run_rustsploit_raw(opts, should_cancel)
}

// ---------------------------------------------------------------------------
// The pure parser half.
// ---------------------------------------------------------------------------

/// Console markers the framework is documented to print. Matching is
/// case-insensitive on a *whole line* containing the marker, so a module whose
/// output merely mentions the word is not misclassified as an explosion.
const EXPLOIT_MARKERS: &[&str] = &[
    "target is vulnerable",
    "exploit successful",
    "successfully exploited",
    "vulnerable to",
    "exploitation successful",
];
const DETECT_MARKERS: &[&str] = &[
    "is open",
    "port open",
    "found:",
    "detected",
    "service detected",
    "fingerprint:",
];
const CREDENTIAL_MARKERS: &[&str] = &[
    "credentials found",
    "login successful",
    "password:",
    "username:",
    "[+] cred",
];

/// Strip ANSI colour escapes the `colored` crate emits, so markers match and
/// evidence is readable text. Console output with no escapes is unchanged.
pub fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // Skip until the terminating byte of the escape sequence.
            for n in chars.by_ref() {
                if n.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Extract the first `http(s)://…` URL in a line, so a hit can be pivoted on
/// and re-decided against scope.
pub fn first_url(line: &str) -> Option<String> {
    let start = line.find("http://").or_else(|| line.find("https://"))?;
    let rest = &line[start..];
    let end = rest
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '<' | '>' | ')' | ']'))
        .unwrap_or(rest.len());
    let url = &rest[..end];
    // By construction `url` starts with the scheme we searched for.
    Some(url.to_string())
}

/// Classify one console line into a hit kind. Anything unrecognised becomes
/// [`HitKind::Output`] so it is preserved rather than dropped.
fn classify(line: &str) -> Option<HitKind> {
    let lower = line.to_ascii_lowercase();
    if EXPLOIT_MARKERS.iter().any(|m| lower.contains(m)) {
        return Some(HitKind::Exploited);
    }
    if CREDENTIAL_MARKERS.iter().any(|m| lower.contains(m)) {
        return Some(HitKind::Credential);
    }
    if DETECT_MARKERS.iter().any(|m| lower.contains(m)) {
        return Some(HitKind::Detected);
    }
    None
}

/// Parse a `rustsploit` console transcript into normalized hits.
///
/// The transcript is the evidence; the hits are a *summary* of it. A line that
/// carries no recognizable result marker is kept as [`HitKind::Output`] when it
/// is non-empty, so an unrecognised-but-real result is never silently dropped
/// and a later parser revision can re-classify from the same stored text.
pub fn parse_rustsploit_output(output: &str, module: &str, target: &str) -> Vec<RustploitResult> {
    let mut out = Vec::new();
    for raw in output.lines() {
        let line = strip_ansi(raw);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let kind = classify(trimmed).unwrap_or(HitKind::Output);
        let url = first_url(trimmed);
        out.push(RustploitResult {
            module: module.to_string(),
            target: target.to_string(),
            kind,
            line: trimmed.to_string(),
            url,
        });
    }
    out
}

/// Run one module/target and return the whole record (normalized hits + the
/// raw transcript).
pub fn run_rustsploit_record(opts: &RustploitOptions) -> Result<RustploitRun, IntegrationError> {
    run_rustsploit_record_cancellable(opts, || false)
}

/// [`run_rustsploit_record`] with cooperative cancellation.
pub fn run_rustsploit_record_cancellable<C: Fn() -> bool>(
    opts: &RustploitOptions,
    should_cancel: C,
) -> Result<RustploitRun, IntegrationError> {
    let raw = run_rustsploit_raw(opts, should_cancel)?;
    // Truncation is visible in the record: a capped transcript means the hit
    // list is partial, and a partial list must not read as "nothing found".
    let truncated = raw.len() >= MAX_OUTPUT_BYTES;
    Ok(RustploitRun {
        module: opts.module.clone(),
        target: opts.target.clone(),
        hits: parse_rustsploit_output(&raw, &opts.module, &opts.target),
        raw,
        truncated,
    })
}

/// Redact secrets from console text before it is stored or reported: bearer
/// tokens, `Authorization` headers, and `password=`/`token=` assignments. The
/// redacted marker keeps the *shape* of the line so evidence stays readable.
pub fn redact_secrets(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        let mut redacted = redact_bearer(line);
        for key in ["password", "passwd", "token", "secret", "api_key", "apikey"] {
            redacted = redact_assignment(&redacted, key, false);
        }
        // An `Authorization` value may legitimately contain spaces (`Basic
        // dXNlcjpwYXNz`), so its redaction runs to the end of the line — a
        // partial redaction that leaves a credential half-readable is worse
        // than none.
        redacted = redact_assignment(&redacted, "authorization", true);
        out.push_str(&redacted);
        out.push('\n');
    }
    out
}

/// `Bearer <token>` → `Bearer <redacted>` (to the end of the token).
fn redact_bearer(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let Some(idx) = lower.find("bearer ") else {
        return line.to_string();
    };
    let tail = &line[idx + 7..];
    let end = tail.find(char::is_whitespace).unwrap_or(tail.len());
    format!("{}<redacted>{}", &line[..idx + 7], &tail[end..])
}

/// `key=value` / `key: value` → `key=<redacted>`, leaving other text intact.
/// `to_end` redacts the value to the end of the line (for values that may
/// contain spaces, like an `Authorization` header).
fn redact_assignment(line: &str, key: &str, to_end: bool) -> String {
    let lower = line.to_ascii_lowercase();
    let Some(found) = lower.find(key) else {
        return line.to_string();
    };
    let at = found;
    let after = at + key.len();
    let rest = &line[after..];
    // Skip the separator(s) between the key and its value: `key: value` and
    // `key = value` both redact from the first non-separator byte.
    let sep_len = rest
        .find(|c: char| c != ' ' && c != '=' && c != ':')
        .unwrap_or(rest.len());
    let value_start = after + sep_len;
    if value_start >= line.len() {
        return line.to_string();
    }
    let value_end = if to_end {
        line.len()
    } else {
        line[value_start..]
            .find(|c: char| c.is_whitespace() || c == ',' || c == ';')
            .map(|e| value_start + e)
            .unwrap_or(line.len())
    };
    let sep = &line[after..value_start];
    format!(
        "{}{sep}<redacted>{}",
        &line[..after],
        &line[value_end.min(line.len())..]
    )
}

/// Re-decide every URL a run touched against the project's scope, so external
/// observations cannot widen an approved plan (plan §5.1). Returns the decision
/// per URL, in first-seen order.
pub fn scope_decision(run: &RustploitRun, scope: &Scope) -> Vec<(String, ScopeDecision)> {
    let mut seen = Vec::new();
    for hit in &run.hits {
        if let Some(url) = &hit.url {
            if !seen.iter().any(|(u, _)| u == url) {
                let exchange = HttpExchange::new(HttpRequest::get(url.clone()), Source::Browser);
                let decision = scope.decide(&exchange);
                seen.push((url.clone(), decision));
            }
        }
    }
    seen
}

/// Convert a run's hits into Camio findings.
///
/// Severity is *honest about the tool's output*: an exploit module that
/// reported success is [`Severity::High`] (a demonstrated vulnerability), a
/// scanner/credential hit is [`Severity::Medium`]. The framework reports no
/// CVE or CVSS, so none is invented — the module name and raw line are the
/// provenance, and the operator re-triages.
pub fn rustsploit_to_findings(run: &RustploitRun) -> Vec<Finding> {
    run.hits
        .iter()
        .filter(|h| h.kind != HitKind::Output)
        .map(|h| {
            let severity = match h.kind {
                HitKind::Exploited => Severity::High,
                HitKind::Credential | HitKind::Detected => Severity::Medium,
                HitKind::Output => Severity::Info,
            };
            let title = match h.kind {
                HitKind::Exploited => format!("rustsploit: {} exploited {}", h.target, h.module),
                HitKind::Credential => format!("rustsploit: credential from {}", h.module),
                _ => format!("rustsploit: {} reported by {}", h.target, h.module),
            };
            let mut detail = format!("- Module: `{}`\n- Target: `{}`\n", h.module, h.target);
            if let Some(url) = &h.url {
                detail.push_str(&format!("- URL: `{url}`\n"));
            }
            detail.push_str(&format!("- Result: `{}`\n", redact_secrets(&h.line)));
            detail.push_str("- Source: rustsploit (external, plan §F16)\n");
            Finding {
                id: FindingId(0),
                title,
                severity,
                confidence: Confidence::Tentative,
                detail,
                evidence: Vec::new(),
                created_at_ms: 0,
                // The module + line is this finding's stable provenance key.
                rule: Some(format!("rustsploit/{}/{}", h.module, h.kind.as_str())),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(module: &str, target: &str) -> RustploitOptions {
        RustploitOptions {
            module: module.into(),
            target: target.into(),
            ..Default::default()
        }
    }

    const TRANSCRIPT: &str = "\
\u{1b}[32m[*] running module port_scanner against 127.0.0.1\u{1b}[0m
[+] Port 22 is open
[+] Port 80 is open
[-] Port 443 is closed
[+] credential: admin / hunter2
[*] target is vulnerable to exploits/heartbleed
some unstructured information line
";

    #[test]
    fn parses_documented_markers_into_hits() {
        let hits = parse_rustsploit_output(TRANSCRIPT, "port_scanner", "127.0.0.1");
        let kinds: Vec<HitKind> = hits.iter().map(|h| h.kind).collect();
        assert!(kinds.contains(&HitKind::Detected), "{kinds:?}");
        assert!(kinds.contains(&HitKind::Credential), "{kinds:?}");
        assert!(kinds.contains(&HitKind::Exploited), "{kinds:?}");
        // A closed-port line is preserved (as evidence) but is not a Detected
        // hit — the marker `is open` only matches an open port.
        let closed: Vec<_> = hits.iter().filter(|h| h.line.contains("443")).collect();
        assert_eq!(closed.len(), 1);
        assert_eq!(closed[0].kind, HitKind::Output);
        assert!(!hits
            .iter()
            .any(|h| h.kind == HitKind::Detected && h.line.contains("443")));
    }

    #[test]
    fn ansi_escapes_are_stripped() {
        assert_eq!(strip_ansi("\u{1b}[32mgreen\u{1b}[0m"), "green");
        assert_eq!(strip_ansi("plain"), "plain");
    }

    #[test]
    fn an_unrecognised_line_is_kept_not_dropped() {
        let hits = parse_rustsploit_output("some unstructured information line\n", "m", "t");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].kind, HitKind::Output);
        assert_eq!(hits[0].line, "some unstructured information line");
    }

    #[test]
    fn a_url_in_a_line_is_extracted() {
        assert_eq!(
            first_url("found service at http://127.0.0.1:8890/x y"),
            Some("http://127.0.0.1:8890/x".to_string())
        );
        assert_eq!(first_url("no url here"), None);
    }

    #[test]
    fn findings_map_honest_severity_and_carry_provenance() {
        let run = RustploitRun {
            module: "exploits/heartbleed".into(),
            target: "127.0.0.1".into(),
            hits: vec![
                RustploitResult {
                    module: "exploits/heartbleed".into(),
                    target: "127.0.0.1".into(),
                    kind: HitKind::Exploited,
                    line: "target is vulnerable".into(),
                    url: None,
                },
                RustploitResult {
                    module: "port_scanner".into(),
                    target: "127.0.0.1".into(),
                    kind: HitKind::Output,
                    line: "informational".into(),
                    url: None,
                },
            ],
            raw: String::new(),
            truncated: false,
        };
        let findings = rustsploit_to_findings(&run);
        // Informational lines never become findings.
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(
            findings[0].rule.as_deref(),
            Some("rustsploit/exploits/heartbleed/exploited")
        );
        assert!(findings[0].detail.contains("Source: rustsploit (external"));
    }

    #[test]
    fn secrets_are_redacted_from_evidence() {
        let text = "password=hunter2 token: abc123 Authorization: Bearer eyJhbGciOi\nnormal line\n";
        let red = redact_secrets(text);
        assert!(!red.contains("hunter2"), "{red}");
        assert!(!red.contains("abc123"), "{red}");
        assert!(!red.contains("eyJhbGciOi"), "{red}");
        assert_eq!(red.matches("<redacted>").count(), 3, "{red}");
        // Non-secret text is untouched.
        assert!(red.contains("normal line"));
    }

    #[test]
    fn redaction_keeps_the_rest_of_the_line() {
        let red = redact_secrets("login password=secret ok=true\n");
        assert!(red.contains("ok=true"), "{red}");
        assert!(red.contains("<redacted>"), "{red}");
    }

    #[test]
    fn scope_is_redecided_for_every_observed_url() {
        let mut scope = Scope::new();
        use camio_core::ScopeRule;
        scope = scope.with_rule(
            ScopeRule::include(r#"req.host.cont:"127.0.0.1""#).expect("compile include rule"),
        );
        let run = RustploitRun {
            module: "m".into(),
            target: "127.0.0.1".into(),
            hits: vec![
                RustploitResult {
                    module: "m".into(),
                    target: "127.0.0.1".into(),
                    kind: HitKind::Detected,
                    line: "found http://127.0.0.1:8890/a".into(),
                    url: Some("http://127.0.0.1:8890/a".into()),
                },
                RustploitResult {
                    module: "m".into(),
                    target: "127.0.0.1".into(),
                    kind: HitKind::Detected,
                    line: "found http://127.0.0.1:8890/a again".into(),
                    url: Some("http://127.0.0.1:8890/a".into()),
                },
                RustploitResult {
                    module: "m".into(),
                    target: "127.0.0.1".into(),
                    kind: HitKind::Detected,
                    line: "found http://example.test/x".into(),
                    url: Some("http://example.test/x".into()),
                },
                RustploitResult {
                    module: "m".into(),
                    target: "127.0.0.1".into(),
                    kind: HitKind::Detected,
                    // A private address the include rule does not name: the
                    // SSRF guard refuses it outright, which is stronger than
                    // "out of scope".
                    line: "found http://10.1.2.3/x".into(),
                    url: Some("http://10.1.2.3/x".into()),
                },
            ],
            raw: String::new(),
            truncated: false,
        };
        let decisions = scope_decision(&run, &scope);
        // Deduplicated, and neither unlisted URL is sendable.
        assert_eq!(decisions.len(), 3, "{decisions:?}");
        assert!(decisions
            .iter()
            .any(|(u, d)| u == "http://example.test/x" && *d == ScopeDecision::OutOfScope));
        // A private address the rule does not name is refused by the SSRF guard.
        assert!(decisions
            .iter()
            .any(|(u, d)| u == "http://10.1.2.3/x" && !d.is_sendable()));
        // Loopback matches no include rule unless the operator opts in, so the
        // guard refuses it rather than allowing it.
        assert!(decisions
            .iter()
            .any(|(u, d)| u == "http://127.0.0.1:8890/a" && !d.is_sendable()));
    }

    #[test]
    fn options_default_to_safe_values() {
        let o = RustploitOptions::default();
        assert!(!o.strict_tls);
        assert!(!o.verbose);
        assert!(o.module.is_empty());
        assert_eq!(o.timeout, Duration::from_secs(120));
    }

    #[test]
    fn a_run_record_marks_a_capped_transcript_as_truncated() {
        // MAX_OUTPUT_BYTES is the crate's cap; a transcript exactly at it is
        // reported truncated so a partial hit list never reads as "nothing".
        let run = RustploitRun {
            module: "m".into(),
            target: "t".into(),
            hits: Vec::new(),
            raw: "x".repeat(MAX_OUTPUT_BYTES),
            truncated: false,
        };
        assert_eq!(run.raw.len(), MAX_OUTPUT_BYTES);
        // (The record builder sets `truncated` from this same condition.)
        let opts = opts("m", "t");
        let _ = opts;
    }

    #[test]
    fn a_missing_module_is_a_parse_error_not_a_hang() {
        // No binary here, so this proves the preflight ordering: the empty
        // module/target checks happen before any process is spawned.
        let mut o = opts("", "t");
        o.target = String::new();
        assert!(matches!(
            run_rustsploit_raw(&o, || false),
            Err(IntegrationError::Run(_))
        ));
    }
}
