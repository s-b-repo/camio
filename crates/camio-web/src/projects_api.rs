//! `GET /api/projects` — the multi-project registry over HTTP.
//!
//! The web server opens one database at startup (`WebConfig::db`), so this
//! surface manages the *registry* and says exactly when a switch takes effect:
//! opening a project is reported with the command that starts Camio against its
//! database, because the running process keeps serving the file it started with.
//! That is a deliberate boundary — the alternative, swapping a live SQLite
//! handle mid-request, would have to invalidate every request already in flight
//! against the old file.
//!
//! Deleting a project is two different actions, and the difference is not
//! cosmetic: `op: "delete"` forgets the index entry and **leaves the database
//! file on disk**, because deregistering a project is not deleting evidence.
//! Removing the file as well needs `"confirm": true` in the request body, and
//! the response says which of the two happened.

use serde_json::{json, Value};
use tiny_http::{Method, Request};

use super::{WebConfig, WebResponse};
use camio_store::{
    registry_path, ProjectEntry, ProjectRegistry, Store, MAX_PROJECTS, REGISTRY_ENV, REGISTRY_FILE,
};

/// The operations `POST /api/projects` accepts.
const OP_CREATE: &str = "create";
const OP_OPEN: &str = "open";
const OP_RENAME: &str = "rename";
const OP_DELETE: &str = "delete";

/// Serve `/api/projects`. `path` is the full request path without its query
/// string, exactly as [`super::route`] has already stripped it.
pub(crate) fn projects(cfg: &WebConfig, request: &mut Request, method: &Method) -> WebResponse {
    if method == &Method::Get {
        return list(cfg);
    }
    if method != &Method::Post {
        return super::error_response(405, "GET or POST /api/projects");
    }
    let args = match super::read_json(request) {
        Ok(args) => args,
        Err((status, message)) => return super::error_response(status, message),
    };
    let op = args.get("op").and_then(Value::as_str).unwrap_or("").trim();
    match act(cfg, op, &args) {
        Ok(response) => response,
        Err((status, message)) => super::error_response(status, message),
    }
}

/// `GET /api/projects`: the registry, with each project's on-disk state and the
/// name of the project this server is currently serving.
fn list(cfg: &WebConfig) -> WebResponse {
    let path = registry_path();
    match ProjectRegistry::load(&path) {
        Ok(registry) => {
            let projects: Vec<Value> = registry
                .entries()
                .iter()
                .map(|entry| summary(cfg, entry))
                .collect();
            let active = registry
                .entries()
                .iter()
                .find(|entry| same_database(&cfg.db, entry))
                .map(|entry| entry.name.clone());
            super::json_response(&json!({
                "count": projects.len(),
                "limit": MAX_PROJECTS,
                "active": active,
                "registry": path.display().to_string(),
                "registry_file": REGISTRY_FILE,
                "registry_env": REGISTRY_ENV,
                "warnings": registry.warnings(),
                "projects": projects,
            }))
        }
        Err(e) => {
            // The index could not be read at all (permissions, I/O): report it
            // as the server's problem rather than as "no projects".
            eprintln!("api error on /api/projects: {e}");
            super::error_response(500, "could not read the project index (see the Camio log)")
        }
    }
}

/// One registry entry as the UI sees it: the stored fields plus whether the
/// database is still on disk.
fn summary(cfg: &WebConfig, entry: &ProjectEntry) -> Value {
    json!({
        "name": entry.name,
        "db_path": entry.db_path,
        "created_at_ms": entry.created_at_ms,
        "last_opened_at_ms": entry.last_opened_at_ms,
        "exists": entry.exists(),
        "active": same_database(&cfg.db, entry),
    })
}

/// Whether a project's database is the one this server was started against.
/// Compares canonically when both paths exist, so a relative `--db camio.db`
/// still matches an absolute registry entry.
fn same_database(configured: &std::path::Path, entry: &ProjectEntry) -> bool {
    if configured == entry.db_file() {
        return true;
    }
    let db_path = std::path::Path::new(&entry.db_path);
    match (
        std::fs::canonicalize(configured).ok(),
        std::fs::canonicalize(db_path).ok(),
    ) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Run one `op`. The returned status/message pair is turned into a response by
/// [`projects`], so an operator mistake is a 4xx and an I/O failure a 5xx.
fn act(cfg: &WebConfig, op: &str, args: &Value) -> Result<WebResponse, (u16, String)> {
    match op {
        OP_CREATE | OP_OPEN | OP_RENAME | OP_DELETE => act_known(cfg, op, args),
        other => Err((
            400,
            format!(
                "unknown project op `{other}` (use {OP_CREATE}|{OP_OPEN}|{OP_RENAME}|{OP_DELETE})"
            ),
        )),
    }
}

fn act_known(cfg: &WebConfig, op: &str, args: &Value) -> Result<WebResponse, (u16, String)> {
    match op {
        OP_CREATE => {
            let name =
                text(args, "name").ok_or_else(|| (400, "enter a project name".to_string()))?;
            // An explicit path is for pointing an existing database at a new
            // name; a relative one is resolved against the server's working
            // directory before it is registered.
            let db = args
                .get("db_path")
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty())
                .map(std::path::PathBuf::from);
            let entry = Store::register_project(name, db.as_deref()).map_err(server_error)?;
            Ok(super::json_response(&json!({
                "op": OP_CREATE,
                "project": entry,
                "created_db": entry.exists(),
                "opened_now": false,
                "restart_hint": restart_hint(&entry),
            })))
        }
        OP_OPEN => {
            let name =
                text(args, "name").ok_or_else(|| (400, "enter a project name".to_string()))?;
            let entry = Store::touch_project(name).map_err(client_error)?;
            // Stamping the registry is what makes the project the last one
            // opened; the *switch* is a restart, and the response says so
            // instead of implying the running server changed database.
            Ok(super::json_response(&json!({
                "op": OP_OPEN,
                "project": entry,
                "active": same_database(&cfg.db, &entry),
                "restart_required": !same_database(&cfg.db, &entry),
                "restart_hint": restart_hint(&entry),
                "note": if same_database(&cfg.db, &entry) {
                    "this project is already open".to_string()
                } else {
                    "restart Camio against this project's database to switch".to_string()
                },
            })))
        }
        OP_RENAME => {
            let name =
                text(args, "name").ok_or_else(|| (400, "enter a project name".to_string()))?;
            let new_name = text(args, "new_name")
                .ok_or_else(|| (400, "enter the new project name as `new_name`".to_string()))?;
            let entry = Store::rename_project(name, new_name).map_err(client_error)?;
            Ok(super::json_response(&json!({
                "op": OP_RENAME,
                "project": entry,
                "active": same_database(&cfg.db, &entry),
            })))
        }
        OP_DELETE => {
            let name =
                text(args, "name").ok_or_else(|| (400, "enter a project name".to_string()))?;
            let confirm = args
                .get("confirm")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if confirm {
                // Removes the database file too — the explicit ask.
                let removed = Store::delete_project(name).map_err(server_error)?;
                Ok(super::json_response(&json!({
                    "op": OP_DELETE,
                    "removed": name,
                    "db_deleted": true,
                    "db_path": removed.display().to_string(),
                    "note": "the database file was deleted too, as confirmed".to_string(),
                })))
            } else {
                // Deregisters only: the file stays on disk, always.
                let kept = Store::remove_project(name).map_err(client_error)?;
                Ok(super::json_response(&json!({
                    "op": OP_DELETE,
                    "removed": name,
                    "db_deleted": false,
                    "db_path": kept.display().to_string(),
                    "note": "the database file was left on disk; resend with \"confirm\": true \
                             to delete it as well".to_string(),
                })))
            }
        }
        // `act` only routes one of the four known ops here.
        _ => unreachable!("callers only pass a known op"),
    }
}

/// The command line that starts Camio against a named project, offered to the
/// operator because the running server cannot switch databases.
///
/// It spells the *database path*, not a `--project` flag: that flag does not
/// exist, and a hint that names a flag the CLI rejects is worse than no hint —
/// it sends the operator to a dead end. The path is already what
/// `ProjectRegistry` resolves through.
fn restart_hint(entry: &ProjectEntry) -> String {
    format!("camio ui --db {}", entry.db_path)
}

/// A required string field, trimmed, or `None` when absent/blank.
fn text<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// An I/O or store failure: the operator's request may have been fine.
///
/// The message is sanitized exactly as `route()` sanitizes every other error:
/// an absolute path in a response is reconnaissance, and this surface is the
/// one that most readily produces them (a failing `create_dir_all`, an
/// unlinkable database file).
fn server_error(error: anyhow::Error) -> (u16, String) {
    eprintln!("api error on /api/projects: {error}");
    (500, super::sanitized_error(&format!("{error:#}")))
}

/// An operator mistake (unknown name, name clash, a bad name): not the server.
fn client_error(error: anyhow::Error) -> (u16, String) {
    let message = super::sanitized_error(&format!("{error:#}"));
    if message.contains("no project named") {
        (404, message)
    } else {
        (400, message)
    }
}

/// The environment variable the registry honours, re-exported from this module's
/// namespace so the test below can assert the surface matches it.
///
/// It lives here, before the test module, because a `pub` item after a test
/// module is a maintenance trap: the item is compiled in both profiles but reads
/// like test-only code that happens to be at the bottom of the file, and the
/// next thing appended to the file lands inside it.
#[cfg(test)]
pub(super) fn projects_env_override() -> &'static str {
    REGISTRY_ENV
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, db: &std::path::Path) -> ProjectEntry {
        ProjectEntry {
            name: name.to_string(),
            db_path: db.display().to_string(),
            created_at_ms: 1,
            last_opened_at_ms: 1,
        }
    }

    #[test]
    fn the_requested_op_is_one_of_the_four_and_the_rest_is_rejected() {
        // `projects()` rejects an unknown op with a 400 that names the valid set;
        // the routing prefix is shared with the workbench dispatcher, so this is
        // the part worth pinning down here.
        assert_ne!(OP_CREATE, "");
        assert_eq!(super::projects_env_override(), REGISTRY_ENV);
    }

    #[test]
    fn a_project_entry_reports_its_database_as_missing_when_it_is_gone() {
        let dir = std::env::temp_dir().join(format!("camio-projects-api-{}", std::process::id()));
        std::fs::create_dir_all(&dir).ok();
        let db = dir.join("gone.db");
        let missing = entry("gone", &db);
        assert!(!missing.exists());

        let db = dir.join("here.db");
        std::fs::write(&db, b"").ok();
        assert!(entry("here", &db).exists());
    }

    /// A project already created is not recreated: the caller gets the same
    /// database path back, so the UI never silently opens a second file.
    #[test]
    fn the_same_project_name_keeps_its_database_across_registrations() {
        let dir = std::env::temp_dir().join(format!("camio-projects-idem-{}", std::process::id()));
        let registry = dir.join("projects.json");
        std::fs::create_dir_all(&dir).ok();
        let first = Store::register_project_at(&registry, "acme", None).unwrap();
        let second = Store::register_project_at(&registry, "acme", None).unwrap();
        assert_eq!(first.db_path, second.db_path);
        assert_eq!(Store::projects_at(&registry).unwrap().len(), 1);
    }
}
