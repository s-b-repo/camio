//! Bridge to the optional private `camio-pro` binary extension.
//!
//! Open-source Camio keeps local technical/documentation reports (Markdown,
//! JSON, HTML, SARIF) free and built-in. Commercial extensions — **Management
//! PDF reports** and **LAN P2P Team Sync** — live in a separate private binary
//! (`camio-pro`) gated by an Ed25519-signed license key.

use crate::model::{Confidence, HttpExchange, Severity};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::process::{Command, Stdio};

const MAX_PRO_OUTPUT_BYTES: usize = 32 * 1024 * 1024;

/// Wall-clock budget for one `camio-pro ipc` call. A hung child used to block
/// the calling thread forever — the UI and MCP server both call in from their
/// own single thread, so a hang froze the surface with no way out.
const PRO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProStatus {
    pub available: bool,
    pub binary_path: Option<String>,
    pub licensed: bool,
    pub licensee: Option<String>,
    pub entitlements: Vec<String>,
    pub expires_at_ms: Option<i64>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PdfFindingItem {
    pub id: i64,
    pub title: String,
    pub rule: Option<String>,
    pub severity: Severity,
    pub confidence: Confidence,
    pub review_state: String,
    pub detail: String,
    pub evidence_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PdfChainItem {
    pub name: String,
    pub severity: String,
    pub rationale: String,
    pub steps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagementPdfRequest {
    pub project_name: String,
    pub generated_at_ms: i64,
    pub scope_summary: String,
    pub executive_note: String,
    pub findings: Vec<PdfFindingItem>,
    pub attack_chains: Vec<PdfChainItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncedFinding {
    pub sync_key: String,
    pub title: String,
    pub rule: Option<String>,
    pub severity: Severity,
    pub confidence: Confidence,
    pub detail: String,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncedReview {
    pub sync_key: String,
    pub state: String,
    pub note: String,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TeamSnapshot {
    pub project_name: String,
    pub peer_id: String,
    pub updated_at_ms: i64,
    pub findings: Vec<SyncedFinding>,
    pub reviews: Vec<SyncedReview>,
    pub scope_includes: Vec<String>,
    pub scope_excludes: Vec<String>,
    pub shared_exchanges: Vec<HttpExchange>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamPeer {
    pub peer_id: String,
    pub project_name: String,
    pub addr: String,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamSyncOutcome {
    pub merged: TeamSnapshot,
    pub sent_items: usize,
    pub received_items: usize,
    pub peer_id: String,
}

/// Locate the external `camio-pro` binary if installed.
pub fn find_pro_binary() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("CAMIO_PRO_BIN") {
        let p = PathBuf::from(explicit.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("camio-pro");
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let local = PathBuf::from(home).join(".local/bin/camio-pro");
        if local.is_file() {
            return Some(local);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("camio-pro");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Resolve the paid license key from an explicit override, `CAMIO_PRO_LICENSE`,
/// or `~/.config/camio/license.key`.
pub fn resolve_license_key(explicit: Option<&str>) -> Option<String> {
    if let Some(k) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(k.to_string());
    }
    if let Ok(env_key) = std::env::var("CAMIO_PRO_LICENSE") {
        let t = env_key.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let path = PathBuf::from(home).join(".config/camio/license.key");
        if let Ok(raw) = std::fs::read_to_string(path) {
            let t = raw.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    None
}

fn invoke_pro(payload: &Value) -> Result<Value, String> {
    let bin = find_pro_binary().ok_or_else(|| {
        "camio-pro extension binary not found (install camio-pro or set CAMIO_PRO_BIN; \
         Markdown .md technical reports remain free and built-in)"
            .to_string()
    })?;
    let mut child = Command::new(&bin)
        .arg("ipc")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("launching {}: {e}", bin.display()))?;

    let input = serde_json::to_vec(payload).map_err(|e| crate::error_text(&e))?;
    let stdin = child.stdin.take();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let (out_bytes, out_truncated, err_bytes) = std::thread::scope(|s| {
        let in_handle = s.spawn(move || {
            if let Some(mut pipe) = stdin {
                // audit-allow: B5 — write failure surfaces via child status/stdout
                let _ = pipe.write_all(&input);
            }
        });
        let err_handle = s.spawn(move || -> Vec<u8> {
            let mut buf = Vec::new();
            if let Some(pipe) = stderr {
                // audit-allow: B5 — best-effort stderr diagnostic read
                let _ = pipe.take(64 * 1024).read_to_end(&mut buf);
            }
            buf
        });
        let out_handle = s.spawn(move || -> (Vec<u8>, bool) {
            let mut out = Vec::new();
            let Some(pipe) = stdout else {
                return (out, false);
            };
            // `Take::limit()` reports the **remaining** allowance, not what was used:
            // `Read::read` decrements it, so a *successful* read of output
            // smaller than the cap leaves `limit() > 0`, and a child that hits
            // the cap leaves `limit() == 0`.
            //
            // The test is therefore `== 0`, and it was inverted. That was a
            // two-sided bug: every successful `camio-pro` call reported
            // "produced more than 32 MiB bytes of output" and failed
            // (`pro_status`, `generate_management_pdf`, `team_discover`,
            // `team_sync`), while genuinely oversized output reported *no*
            // truncation and a **truncated JSON document was silently parsed** —
            // the exact failure the flag exists to prevent.
            //
            // The pipe is then drained: `take` stops at the cap and returns,
            // leaving the child blocked writing into a full pipe until the
            // 120 s reap kills it (see `drain_after_cap`).
            let mut limited = pipe.take(MAX_PRO_OUTPUT_BYTES as u64);
            // audit-allow: B5 — a read failure leaves `out` short, which the
            // truncation flag and the parse below both catch.
            let _ = limited.read_to_end(&mut out);
            let truncated = limited.limit() == 0;
            if truncated {
                // Keep reading and discard: the child must be able to finish
                // writing so it exits on its own instead of hanging for the
                // full timeout. `plugins::drain_capped` already does this.
                let mut sink = Vec::new();
                let _ = limited.take(64 * 1024 * 1024).read_to_end(&mut sink);
            }
            (out, truncated)
        });
        // audit-allow: B5
        let _ = in_handle.join();
        let err = err_handle.join().unwrap_or_default();
        let (out, truncated) = out_handle.join().unwrap_or_default();
        (out, truncated, err)
    });

    // Wait with a wall-clock budget instead of blocking forever: a child that
    // hangs (or never closes its stdout) used to pin this thread permanently.
    let start = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if start.elapsed() >= PRO_TIMEOUT {
                    crate::reap(&mut child);
                    break None;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(e) => return Err(format!("waiting on camio-pro: {e}")),
        }
    };
    if out_truncated {
        return Err(format!(
            "camio-pro produced more than {MAX_PRO_OUTPUT_BYTES} bytes of output"
        ));
    }
    let status = match status {
        Some(status) => status,
        None => {
            return Err(format!(
                "camio-pro did not finish within {}s and was terminated",
                PRO_TIMEOUT.as_secs()
            ));
        }
    };
    let parsed: Value = serde_json::from_slice(&out_bytes).map_err(|_| {
        let err_msg = String::from_utf8_lossy(&err_bytes).trim().to_string();
        if err_msg.is_empty() {
            format!("camio-pro exited with {status}")
        } else {
            format!("camio-pro error ({status}): {err_msg}")
        }
    })?;
    if !status.success() || parsed.get("ok").and_then(Value::as_bool) != Some(true) {
        let msg = parsed
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("camio-pro rejected the request");
        return Err(msg.to_string());
    }
    Ok(parsed)
}

/// Inspect whether `camio-pro` is installed and currently licensed.
pub fn pro_status(explicit_license: Option<&str>) -> ProStatus {
    let Some(bin) = find_pro_binary() else {
        return ProStatus {
            available: false,
            binary_path: None,
            licensed: false,
            licensee: None,
            entitlements: Vec::new(),
            expires_at_ms: None,
            note: "camio-pro binary not installed; Markdown (.md) reports are free, \
                   Management PDF & LAN P2P Team Sync require camio-pro + a valid license."
                .to_string(),
        };
    };
    let license_key = resolve_license_key(explicit_license);
    let req = json!({
        "cmd": "status",
        "license_key": license_key,
    });
    match invoke_pro(&req) {
        Ok(v) => ProStatus {
            available: true,
            binary_path: Some(bin.display().to_string()),
            licensed: v.get("licensed").and_then(Value::as_bool).unwrap_or(false),
            licensee: v
                .get("licensee")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            entitlements: v
                .get("entitlements")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default(),
            expires_at_ms: v.get("expires_at_ms").and_then(Value::as_i64),
            note: v
                .get("note")
                .and_then(Value::as_str)
                .unwrap_or("camio-pro ready")
                .to_string(),
        },
        Err(e) => ProStatus {
            available: true,
            binary_path: Some(bin.display().to_string()),
            licensed: false,
            licensee: None,
            entitlements: Vec::new(),
            expires_at_ms: None,
            note: e,
        },
    }
}

/// Generate a Management PDF report via the licensed `camio-pro` binary.
pub fn generate_management_pdf(
    explicit_license: Option<&str>,
    request: &ManagementPdfRequest,
) -> Result<Vec<u8>, String> {
    let license_key = resolve_license_key(explicit_license).ok_or_else(|| {
        "Management PDF export is a paid Pro feature. Set CAMIO_PRO_LICENSE or save a key to \
         ~/.config/camio/license.key (docs/technical .md reports remain free)."
            .to_string()
    })?;
    let resp = invoke_pro(&json!({
        "cmd": "pdf_report",
        "license_key": license_key,
        "request": request,
    }))?;
    let b64 = resp
        .get("pdf_base64")
        .and_then(Value::as_str)
        .ok_or("camio-pro response missing pdf_base64")?;
    base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| format!("decoding PDF bytes from camio-pro: {e}"))
}

/// Discover LAN P2P team peers via the licensed `camio-pro` binary.
pub fn team_discover(
    explicit_license: Option<&str>,
    timeout_ms: u64,
) -> Result<Vec<TeamPeer>, String> {
    let license_key = resolve_license_key(explicit_license).ok_or_else(|| {
        "LAN P2P Team Sync is a paid Pro feature. Set CAMIO_PRO_LICENSE first.".to_string()
    })?;
    let resp = invoke_pro(&json!({
        "cmd": "team_discover",
        "license_key": license_key,
        "timeout_ms": timeout_ms.clamp(200, 10_000),
    }))?;
    serde_json::from_value(resp.get("peers").cloned().unwrap_or_else(|| json!([])))
        .map_err(|e| format!("parsing discovered peers: {e}"))
}

/// Sync local project snapshot with a LAN peer via encrypted P2P in `camio-pro`.
pub fn team_sync(
    explicit_license: Option<&str>,
    peer_addr: &str,
    team_secret: &str,
    local: &TeamSnapshot,
) -> Result<TeamSyncOutcome, String> {
    let license_key = resolve_license_key(explicit_license).ok_or_else(|| {
        "LAN P2P Team Sync is a paid Pro feature. Set CAMIO_PRO_LICENSE first.".to_string()
    })?;
    let resp = invoke_pro(&json!({
        "cmd": "team_sync",
        "license_key": license_key,
        "peer_addr": peer_addr,
        "team_secret": team_secret,
        "snapshot": local,
    }))?;
    serde_json::from_value(resp.get("outcome").cloned().unwrap_or(Value::Null))
        .map_err(|e| format!("parsing team sync outcome: {e}"))
}

/// Start an encrypted LAN P2P team host process via `camio-pro host`.
pub fn run_team_host(
    explicit_license: Option<&str>,
    bind: &str,
    project: &str,
    team_secret: &str,
    snapshot: &TeamSnapshot,
    snapshot_path: &std::path::Path,
) -> Result<(), String> {
    let bin = find_pro_binary().ok_or_else(|| {
        "camio-pro binary not found. Install camio-pro or set CAMIO_PRO_BIN.".to_string()
    })?;
    let license_key = resolve_license_key(explicit_license).ok_or_else(|| {
        "LAN P2P Team Host is a paid Pro feature. Set CAMIO_PRO_LICENSE first.".to_string()
    })?;
    let json_bytes = serde_json::to_vec_pretty(snapshot)
        .map_err(|e| format!("serializing initial team snapshot: {e}"))?;
    std::fs::write(snapshot_path, &json_bytes)
        .map_err(|e| format!("writing team snapshot {}: {e}", snapshot_path.display()))?;

    let status = Command::new(&bin)
        .arg("host")
        .arg(bind)
        .arg(project)
        .arg(team_secret)
        .arg(snapshot_path)
        .env("CAMIO_PRO_LICENSE", license_key)
        .status()
        .map_err(|e| format!("starting camio-pro host {}: {e}", bin.display()))?;
    if !status.success() {
        return Err(format!("camio-pro host exited with {status}"));
    }
    Ok(())
}

/// Merge two [`TeamSnapshot`]s using deterministic Last-Writer-Wins semantics.
pub fn merge_snapshots(local: &TeamSnapshot, remote: &TeamSnapshot) -> TeamSnapshot {
    use std::collections::BTreeMap;

    let mut findings: BTreeMap<String, SyncedFinding> = BTreeMap::new();
    for f in local.findings.iter().chain(remote.findings.iter()) {
        findings
            .entry(f.sync_key.clone())
            .and_modify(|cur| {
                if f.updated_at_ms > cur.updated_at_ms {
                    *cur = f.clone();
                }
            })
            .or_insert_with(|| f.clone());
    }

    let mut reviews: BTreeMap<String, SyncedReview> = BTreeMap::new();
    for r in local.reviews.iter().chain(remote.reviews.iter()) {
        reviews
            .entry(r.sync_key.clone())
            .and_modify(|cur| {
                if r.updated_at_ms > cur.updated_at_ms {
                    *cur = r.clone();
                }
            })
            .or_insert_with(|| r.clone());
    }

    let mut scope_includes = local.scope_includes.clone();
    for rule in &remote.scope_includes {
        if !scope_includes.contains(rule) {
            scope_includes.push(rule.clone());
        }
    }
    let mut scope_excludes = local.scope_excludes.clone();
    for rule in &remote.scope_excludes {
        if !scope_excludes.contains(rule) {
            scope_excludes.push(rule.clone());
        }
    }

    let mut seen_ex: std::collections::BTreeSet<(String, String, i64)> =
        std::collections::BTreeSet::new();
    let mut shared_exchanges = Vec::new();
    for ex in local
        .shared_exchanges
        .iter()
        .chain(remote.shared_exchanges.iter())
    {
        let key = (
            ex.request.method.clone(),
            ex.request.url.clone(),
            ex.created_at_ms,
        );
        if seen_ex.insert(key) {
            shared_exchanges.push(ex.clone());
        }
    }

    TeamSnapshot {
        project_name: if local.project_name.is_empty() {
            remote.project_name.clone()
        } else {
            local.project_name.clone()
        },
        peer_id: local.peer_id.clone(),
        updated_at_ms: local.updated_at_ms.max(remote.updated_at_ms),
        findings: findings.into_values().collect(),
        reviews: reviews.into_values().collect(),
        scope_includes,
        scope_excludes,
        shared_exchanges,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_snapshots_prefers_newer_lww_and_dedups_scope() {
        let local = TeamSnapshot {
            project_name: "eng".into(),
            peer_id: "a".into(),
            updated_at_ms: 100,
            findings: vec![SyncedFinding {
                sync_key: "k1".into(),
                title: "Old".into(),
                rule: Some("xss".into()),
                severity: Severity::Medium,
                confidence: Confidence::Tentative,
                detail: "old".into(),
                updated_at_ms: 50,
            }],
            reviews: vec![],
            scope_includes: vec!["https://a.test".into()],
            scope_excludes: vec![],
            shared_exchanges: vec![],
        };
        let remote = TeamSnapshot {
            project_name: "eng".into(),
            peer_id: "b".into(),
            updated_at_ms: 200,
            findings: vec![SyncedFinding {
                sync_key: "k1".into(),
                title: "Confirmed XSS".into(),
                rule: Some("xss".into()),
                severity: Severity::High,
                confidence: Confidence::Firm,
                detail: "new".into(),
                updated_at_ms: 150,
            }],
            reviews: vec![SyncedReview {
                sync_key: "k1".into(),
                state: "confirmed".into(),
                note: "reproduced".into(),
                updated_at_ms: 160,
            }],
            scope_includes: vec!["https://a.test".into(), "https://b.test".into()],
            scope_excludes: vec![],
            shared_exchanges: vec![],
        };
        let merged = merge_snapshots(&local, &remote);
        assert_eq!(merged.findings.len(), 1);
        assert_eq!(merged.findings[0].title, "Confirmed XSS");
        assert_eq!(merged.reviews.len(), 1);
        assert_eq!(merged.scope_includes.len(), 2);
    }
}
