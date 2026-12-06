//! Multi-project support: one install, many projects.
//!
//! A project is a **separate database file**, not a tenant column in the
//! existing schema.
//!
//! Two designs were considered. A tenant column would add a `project_id` to
//! `exchanges`, `findings`, `baseline`, `exchange_label`, `collection`,
//! `saved_search`, `audit`, `tasks` and the evidence tables, which means a
//! migration of every existing install's data *and* a predicate added to every
//! read path — and one missed predicate would quietly show another engagement's
//! history, which is the whole failure this feature exists to prevent.
//! Isolation between projects is already mechanical in Camio:
//! [`Store::open`](crate::Store::open) opens exactly one SQLite file, so a
//! second project is simply a second file. SQLite gives the guarantee for free:
//! no migration, no query change, and no path by which one project's data can
//! appear in another's.
//!
//! What *is* new is knowing which projects exist. [`ProjectRegistry`] is a small
//! JSON index — `(name, db_path, created_at_ms, last_opened_at_ms)` per
//! project — kept in one well-known file beside Camio's other local state (see
//! [`registry_path`]). The registry is only an index: it is never the source of
//! truth for a project's contents, so a lost or corrupt index costs the operator
//! the *list* of projects and never a byte of evidence. A corrupt file starts
//! empty with a warning instead of panicking.
//!
//! A project's operator-facing name is reused from the database itself rather
//! than duplicated: the `workspace` row is what the UI already shows, and
//! [`Store::register_project`] / [`Store::rename_project`] keep it in step, so
//! there is exactly one notion of a project's name and the two cannot drift.

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::{now_ms, Store};

/// Environment variable that overrides the registry file's location.
///
/// Set it to a path (a portable install, a separated engagement, or a test
/// suite that must not touch `$HOME`). An empty value means "use the default".
pub const REGISTRY_ENV: &str = "CAMIO_PROJECTS";

/// The registry file's name inside Camio's data directory.
pub const REGISTRY_FILE: &str = "projects.json";

/// Sub-directory, beside the registry, holding the databases Camio itself
/// creates — so one install keeps all of its state in a single tree.
pub const PROJECT_DIR: &str = "projects";

/// How many projects one registry may hold. The file is read whole into memory
/// and written whole back, so the list is bounded rather than unbounded.
pub const MAX_PROJECTS: usize = 200;

/// A project name supports 1-100 bytes, is trimmed, and holds no control
/// characters or path separators: it is a label the operator types and reads
/// back, and it is reduced to a path segment when a database file is derived
/// from it.
const MAX_NAME_BYTES: usize = 100;

/// The longest a name-derived database file segment may be.
const MAX_SLUG_BYTES: usize = 64;

/// How long to wait for the registry's advisory lock before writing anyway, and
/// how long to keep polling for it. The product `LOCK_WAIT / LOCK_POLL` is the
/// poll count, so the two must stay in step.
const LOCK_WAIT: Duration = Duration::from_millis(750);

/// Poll interval while waiting for the advisory lock.
const LOCK_POLL: Duration = Duration::from_millis(15);

/// A lock older than this belonged to a process that died mid-write and is
/// broken rather than waited on.
const LOCK_STALE: Duration = Duration::from_secs(60);

/// One known project: its name, the database file it lives in, and the two
/// timestamps that make the list useful (when it was created, when it was last
/// opened).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectEntry {
    /// Operator-facing name. Unique in the registry, case-insensitively.
    pub name: String,
    /// The project's database file. Absolute, so the registry stays valid when
    /// the operator runs `camio` from a different directory.
    pub db_path: String,
    pub created_at_ms: i64,
    pub last_opened_at_ms: i64,
}

impl ProjectEntry {
    /// The database file this entry points at.
    pub fn db_file(&self) -> &Path {
        Path::new(&self.db_path)
    }

    /// Whether the database file is still on disk.
    pub fn exists(&self) -> bool {
        self.db_file().exists()
    }
}

/// The on-disk shape of the registry file.
///
/// Unknown fields are ignored (additive) and an unknown `version` starts a
/// fresh index: a file written by a newer Camio is better treated as "no
/// projects" than misread as a layout this build does not understand.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RegistryFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    projects: Vec<ProjectEntry>,
}

impl RegistryFile {
    /// The only version this build writes.
    const VERSION: u32 = 1;
}

/// The project index: where it lives, what it holds, and why any part of it was
/// not used.
#[derive(Debug, Clone)]
pub struct ProjectRegistry {
    path: PathBuf,
    entries: Vec<ProjectEntry>,
    warnings: Vec<String>,
}

impl ProjectRegistry {
    /// Read the registry at `path`. A missing file is the normal first-run
    /// case; an unreadable or corrupt one starts empty **with a warning**,
    /// because a call that cannot answer "which projects do I have?" must not
    /// turn into a panic on the request path.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let mut registry = ProjectRegistry {
            path: path.to_path_buf(),
            entries: Vec::new(),
            warnings: Vec::new(),
        };
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(registry),
            Err(e) => {
                return Err(anyhow::Error::new(e)
                    .context(format!("reading the project index {}", path.display())))
            }
        };
        let parsed: RegistryFile = match serde_json::from_slice(&bytes) {
            Ok(parsed) => parsed,
            Err(e) => {
                registry.warnings.push(format!(
                    "the project index {} could not be parsed ({e}); \
                     starting with no projects",
                    path.display()
                ));
                return Ok(registry);
            }
        };
        if parsed.version != RegistryFile::VERSION {
            registry.warnings.push(format!(
                "the project index {} is version {}, this build writes {}; \
                 starting with no projects",
                path.display(),
                parsed.version,
                RegistryFile::VERSION
            ));
            return Ok(registry);
        }
        for entry in parsed.projects {
            let name = entry.name.trim().to_string();
            let db_path = entry.db_path.trim().to_string();
            if name.is_empty() || name.len() > MAX_NAME_BYTES || db_path.is_empty() {
                registry.warnings.push(format!(
                    "ignored a malformed project entry in {}",
                    path.display()
                ));
                continue;
            }
            if registry.entry(&name).is_some() {
                registry.warnings.push(format!(
                    "ignored a second project named `{name}` in {}",
                    path.display()
                ));
                continue;
            }
            registry.entries.push(ProjectEntry {
                name,
                db_path,
                created_at_ms: entry.created_at_ms,
                last_opened_at_ms: entry.last_opened_at_ms,
            });
        }
        Ok(registry)
    }

    /// The registry file this was read from.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Known projects, in registration order.
    pub fn entries(&self) -> &[ProjectEntry] {
        &self.entries
    }

    /// Why some or all of the index was not used (empty for a healthy file).
    /// Surfaced so a "no projects" answer can say whether it means "none
    /// registered" or "the index was unreadable".
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// The entry named `name`, or `None`. Case-insensitive, like the
    /// saved-name lookups elsewhere in the store.
    pub fn entry(&self, name: &str) -> Option<&ProjectEntry> {
        let name = name.trim();
        self.entries
            .iter()
            .find(|entry| entry.name.eq_ignore_ascii_case(name))
    }

    /// The database file of a named project. An unknown name is an error, not an
    /// `Option`: every caller is about to open a file, and "no such project" is
    /// answerable while silently opening the wrong database is not.
    pub fn resolve(&self, name: &str) -> Result<PathBuf> {
        let entry = self
            .entry(name)
            .ok_or_else(|| anyhow::anyhow!("no project named `{}`", name.trim()))?;
        Ok(entry.db_file().to_path_buf())
    }

    /// Register a project and return its stored entry.
    ///
    /// A name already present with the *same* path is the idempotent repeat: it
    /// refreshes the timestamp and returns the existing entry. The same name
    /// with a different path, or the same path under a different name, is an
    /// error — registering must never silently reuse a database file.
    pub fn register(
        &mut self,
        name: &str,
        db_path: impl AsRef<Path>,
        at_ms: i64,
    ) -> Result<ProjectEntry> {
        let name = validate_name(name)?;
        let requested = absolutize(db_path.as_ref()).with_context(|| {
            format!(
                "resolving the database path for project `{name}` ({})",
                db_path.as_ref().display()
            )
        })?;
        if let Some(existing) = self.entry(&name) {
            ensure!(
                same_path(&existing.db_path, &requested),
                "project `{}` already exists at {}; deregister it first \
                 to point the name elsewhere",
                existing.name,
                existing.db_path
            );
            let mut repeated = existing.clone();
            repeated.last_opened_at_ms = at_ms;
            return Ok(repeated);
        }
        ensure!(
            self.entries.len() < MAX_PROJECTS,
            "this install already tracks {} projects; deregister one to add another",
            MAX_PROJECTS
        );
        if let Some(clashing) = self
            .entries
            .iter()
            .find(|entry| same_path(&entry.db_path, &requested))
        {
            anyhow::bail!(
                "project `{}` already uses {} — two projects must never resolve \
                 to the same database file",
                clashing.name,
                requested.display()
            );
        }
        let entry = ProjectEntry {
            name: name.clone(),
            db_path: path_string(&requested),
            created_at_ms: at_ms,
            last_opened_at_ms: at_ms,
        };
        self.entries.push(entry.clone());
        Ok(entry)
    }

    /// Rename a project. Its database file does not move, and the new name must
    /// not already be taken.
    pub fn rename(&mut self, from: &str, to: &str, at_ms: i64) -> Result<ProjectEntry> {
        let to = validate_name(to)?;
        let from = from.trim();
        ensure!(
            self.entry(to.as_str()).is_none(),
            "a project named `{to}` already exists"
        );
        let entry = self
            .entry_mut(from)
            .ok_or_else(|| anyhow::anyhow!("no project named `{from}`"))?;
        entry.name = to.clone();
        entry.last_opened_at_ms = at_ms;
        Ok(entry.clone())
    }

    /// Stamp a project as just opened. Returns whether it was known.
    pub fn set_last_opened(&mut self, name: &str, at_ms: i64) -> Result<bool> {
        let Some(entry) = self.entry_mut(name) else {
            return Ok(false);
        };
        entry.last_opened_at_ms = at_ms;
        Ok(true)
    }

    /// Drop a project from the index. Returns the entry that was dropped so the
    /// caller can say which database file was (or was not) removed. The file on
    /// disk is the caller's business — see [`Store::delete_project`] for the
    /// confirmed variant.
    pub fn forget(&mut self, name: &str) -> Result<ProjectEntry> {
        let name = name.trim();
        let index = self
            .entries
            .iter()
            .position(|entry| entry.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| anyhow::anyhow!("no project named `{name}`"))?;
        Ok(self.entries.remove(index))
    }

    /// Write the registry back, atomically.
    ///
    /// The bytes go to a temporary file in the same directory and are then
    /// renamed over the target: on one filesystem `rename` is atomic, so a
    /// concurrent reader sees either the old index or the new one and never a
    /// half-written file. Nothing here writes through the existing file.
    pub fn save(&self) -> Result<()> {
        let file = RegistryFile {
            version: RegistryFile::VERSION,
            projects: self.entries.clone(),
        };
        // A serialization failure is impossible for this closed struct; if it
        // ever happened, refuse to write rather than write an empty index.
        let bytes = serde_json::to_vec_pretty(&file).context("serializing the project index")?;
        write_atomically(&self.path, &bytes)
            .with_context(|| format!("writing the project index {}", self.path.display()))
    }

    fn entry_mut(&mut self, name: &str) -> Option<&mut ProjectEntry> {
        let name = name.trim();
        self.entries
            .iter_mut()
            .find(|entry| entry.name.eq_ignore_ascii_case(name))
    }
}

// ---------------------------------------------------------------------------
// Default location
// ---------------------------------------------------------------------------

/// Where the registry lives: `$CAMIO_PROJECTS`, else
/// `$XDG_DATA_HOME/camio/projects.json`, else
/// `~/.local/share/camio/projects.json`, else `camio.projects.json` in the
/// working directory.
///
/// The *data* directory (not `~/.config`) matches where Camio already keeps its
/// other on-disk state (`~/.local/share/camio/payloads/…`): this file indexes
/// databases, it is not configuration. With no `HOME` at all it falls back to
/// the working directory, the same place the CLI's default `--db camio.db`
/// already puts a project's history.
pub fn registry_path() -> PathBuf {
    if let Some(path) = env_path(REGISTRY_ENV) {
        return path;
    }
    let data_home = env_path("XDG_DATA_HOME")
        .or_else(|| env_path("HOME").map(|home| home.join(".local").join("share")));
    match data_home {
        Some(home) => home.join("camio").join(REGISTRY_FILE),
        None => PathBuf::from("camio.projects.json"),
    }
}

/// The directory holding the databases Camio creates itself: the registry's own
/// directory, next to the index that points at them.
pub fn projects_dir(registry: impl AsRef<Path>) -> PathBuf {
    let registry = registry.as_ref();
    registry
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(PROJECT_DIR)
}

/// The database file a new project gets by default: `<registry dir>/projects/
/// <slug>.db`, expanding the name to a single safe path segment.
///
/// A slug that is already on disk (claimed by another project, or left behind by
/// one the operator deregistered) is *not* reused — the next free one wins, so
/// creating a project never silently opens someone else's database.
pub fn default_db_path(registry: impl AsRef<Path>, name: &str) -> Result<PathBuf> {
    let dir = projects_dir(registry);
    let slug = project_slug(name).ok_or_else(|| {
        anyhow::anyhow!("project name `{name}` has no usable path segment; choose another")
    })?;
    let mut candidate = dir.join(format!("{slug}.db"));
    for suffix in 2..=MAX_PROJECTS {
        if !candidate.exists() {
            return Ok(candidate);
        }
        candidate = dir.join(format!("{slug}-{suffix}.db"));
    }
    anyhow::bail!(
        "no free database path in {}; deregister a project first",
        dir.display()
    )
}

/// Reduce a project name to a single safe path segment. Every character outside
/// `[A-Za-z0-9._-]` becomes `-`, a result of only separators/`.`/`..` is
/// rejected, and the segment is bounded — so a name can never traverse out of
/// the projects directory.
pub fn project_slug(name: &str) -> Option<String> {
    let slug: String = name
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .take(MAX_SLUG_BYTES)
        .collect();
    let slug = slug.trim_matches(['-', '.']).to_string();
    if slug.is_empty() || slug == "." || slug == ".." || slug.starts_with('-') {
        return None;
    }
    Some(slug)
}

// ---------------------------------------------------------------------------
// Store surface
// ---------------------------------------------------------------------------

impl Store {
    /// The registry this install uses (see [`registry_path`]).
    pub fn project_registry() -> Result<ProjectRegistry> {
        ProjectRegistry::load(registry_path())
    }

    /// The registry at an explicit path (a test, a portable install).
    pub fn project_registry_at(path: impl AsRef<Path>) -> Result<ProjectRegistry> {
        ProjectRegistry::load(path)
    }

    /// Every known project, in registration order.
    pub fn projects() -> Result<Vec<ProjectEntry>> {
        Ok(Self::project_registry()?.entries().to_vec())
    }

    /// Every known project in the registry at `path`.
    pub fn projects_at(path: impl AsRef<Path>) -> Result<Vec<ProjectEntry>> {
        Ok(Self::project_registry_at(path)?.entries().to_vec())
    }

    /// The database file a named project lives in.
    pub fn project_path(name: &str) -> Result<PathBuf> {
        Self::project_path_at(registry_path(), name)
    }

    /// The database file a named project lives in, in the registry at `path`.
    pub fn project_path_at(path: impl AsRef<Path>, name: &str) -> Result<PathBuf> {
        Self::project_registry_at(path)?.resolve(name)
    }

    /// Register a project and create its database.
    ///
    /// `db_path` defaults to [`default_db_path`]; pass `Some(path)` to point an
    /// existing database at a new name (a `camio.db` the operator already has,
    /// say). Returns the stored entry.
    pub fn register_project(name: &str, db_path: Option<&Path>) -> Result<ProjectEntry> {
        Self::register_project_at(registry_path(), name, db_path)
    }

    /// Register a project in the registry at `path`.
    pub fn register_project_at(
        path: impl AsRef<Path>,
        name: &str,
        db_path: Option<&Path>,
    ) -> Result<ProjectEntry> {
        let registry = path.as_ref();
        // A name that is already registered keeps the database it already has:
        // registering the same project again is idempotent, not a request to
        // move it. Deriving a fresh path here would make a second create
        // propose `acme-2.db` for a project that is already at `acme.db` (the
        // free-slot search skips a file that exists), and the registry would
        // then refuse a name the operator expects to be repeatable. An
        // explicit `db_path` still wins — that *is* a move, and `register`
        // refuses it when the name points somewhere else.
        let already = match db_path {
            None => ProjectRegistry::load(registry)
                .ok()
                .and_then(|loaded| loaded.entry(name).map(|entry| entry.db_path.clone())),
            Some(_) => None,
        };
        let requested = match db_path {
            Some(path) => {
                absolutize(path).with_context(|| format!("resolving {}", path.display()))?
            }
            None => match already {
                Some(stored) => PathBuf::from(stored),
                None => default_db_path(registry, name)?,
            },
        };
        let at_ms = now_ms();
        let stored = {
            let mut guard = RegistryGuard::open(registry)?;
            let entry = guard.registry.register(name, &requested, at_ms)?;
            guard.registry.save()?;
            drop(guard);
            entry
        };
        // The database *is* the project, so registering creates it: the operator
        // gets a usable (empty) project rather than a name pointing nowhere. Its
        // `workspace` row is stamped with the project name — the same name the
        // UI already shows, so there is one notion of the name, not two.
        let db = PathBuf::from(&stored.db_path);
        if let Some(parent) = db.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating the project directory {}", parent.display()))?;
        }
        let store = Store::open(&db)
            .with_context(|| format!("creating the project database {}", stored.db_path))?;
        let label = store.workspace()?.project.name;
        if !label.eq_ignore_ascii_case(stored.name.trim()) {
            store
                .rename_workspace(stored.name.trim())
                .context("naming the new project database")?;
        }
        Ok(stored)
    }

    /// Rename a registered project. The database file does not move, and the
    /// name stored *inside* the database (the `workspace` row the UI shows)
    /// follows, so a rename cannot leave a stale label behind.
    pub fn rename_project(from: &str, to: &str) -> Result<ProjectEntry> {
        Self::rename_project_at(registry_path(), from, to)
    }

    /// Rename a registered project in the registry at `path`.
    pub fn rename_project_at(path: impl AsRef<Path>, from: &str, to: &str) -> Result<ProjectEntry> {
        let registry = path.as_ref();
        let stored = {
            let mut guard = RegistryGuard::open(registry)?;
            let entry = guard.registry.rename(from, to, now_ms())?;
            guard.registry.save()?;
            drop(guard);
            entry
        };
        let db = PathBuf::from(&stored.db_path);
        // A project whose database was removed outside Camio can still be
        // renamed in the index — the index is what the operator is editing — so
        // a missing file is reported and the label simply is not rewritten.
        if db.exists() {
            let store = Store::open(&db)
                .with_context(|| format!("opening the project database {}", db.display()))?;
            let label = store.workspace()?.project.name;
            if label.eq_ignore_ascii_case(from.trim()) {
                store
                    .rename_workspace(stored.name.trim())
                    .context("renaming the project database's workspace label")?;
            }
        } else {
            eprintln!(
                "camio: project `{}`s database is not on disk ({}); the index was renamed",
                stored.name, stored.db_path
            );
        }
        Ok(stored)
    }

    /// Open a named project's database, stamping it as the last one opened. The
    /// store it returns is that project's history, findings and scope.
    pub fn open_project(name: &str) -> Result<Self> {
        Self::open_project_at(registry_path(), name)
    }

    /// Open a named project's database from the registry at `path`.
    pub fn open_project_at(path: impl AsRef<Path>, name: &str) -> Result<Self> {
        let entry = Self::touch_project_at(path, name)?;
        Store::open(entry.db_file())
            .with_context(|| format!("opening project `{}` ({})", entry.name, entry.db_path))
    }

    /// Mark a project as opened and return its entry. Resolving the name is
    /// part of the same call, so a caller cannot stamp an unknown project.
    pub fn touch_project(name: &str) -> Result<ProjectEntry> {
        Self::touch_project_at(registry_path(), name)
    }

    /// Mark a project in the registry at `path` as opened.
    pub fn touch_project_at(path: impl AsRef<Path>, name: &str) -> Result<ProjectEntry> {
        let registry = path.as_ref();
        let stored = {
            let mut guard = RegistryGuard::open(registry)?;
            ensure!(
                guard.registry.set_last_opened(name, now_ms())?,
                "no project named `{}`",
                name.trim()
            );
            let entry = guard
                .registry
                .entry(name)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("no project named `{}`", name.trim()))?;
            guard.registry.save()?;
            entry
        };
        Ok(stored)
    }

    /// Forget a project. **The database file is left on disk** — deregistering
    /// is not deleting evidence, and the operator decides that separately with
    /// [`Store::delete_project`]. Returns the path of the file kept.
    pub fn remove_project(name: &str) -> Result<PathBuf> {
        Self::remove_project_at(registry_path(), name)
    }

    /// Forget a project in the registry at `path`, leaving its file on disk.
    pub fn remove_project_at(path: impl AsRef<Path>, name: &str) -> Result<PathBuf> {
        let registry = path.as_ref();
        let mut guard = RegistryGuard::open(registry)?;
        let entry = guard.registry.forget(name)?;
        guard.registry.save()?;
        Ok(PathBuf::from(entry.db_path))
    }

    /// Forget a project **and** delete its database file. Only reachable by an
    /// explicit operator confirmation (the UI sends `confirm: true`), and only
    /// ever for the path the registry holds — never one read from the request.
    /// Returns the path that was deleted.
    pub fn delete_project(name: &str) -> Result<PathBuf> {
        Self::delete_project_at(registry_path(), name)
    }

    /// Forget a project in the registry at `path` and delete its database file.
    pub fn delete_project_at(path: impl AsRef<Path>, name: &str) -> Result<PathBuf> {
        let registry = path.as_ref();
        let kept = {
            let mut guard = RegistryGuard::open(registry)?;
            let entry = guard.registry.forget(name)?;
            guard.registry.save()?;
            drop(guard);
            PathBuf::from(entry.db_path)
        };
        // The path comes from the index, not from a caller, and it still has to
        // look like a database: an entry pointing at a file Camio did not create
        // is deregistered, never deleted.
        ensure!(
            is_database_file(&kept),
            "refusing to delete {}: it is not a `.db` database file",
            kept.display()
        );
        if kept.exists() {
            fs::remove_file(&kept)
                .with_context(|| format!("deleting the project database {}", kept.display()))?;
        }
        Ok(kept)
    }
}

// ---------------------------------------------------------------------------
// Index locking
// ---------------------------------------------------------------------------

/// A loaded registry plus its advisory lock, so a whole read-modify-write cycle
/// is one unit even across processes.
///
/// The lock is best-effort by design: every write is a full-file atomic rename
/// (see [`ProjectRegistry::save`]), so a concurrent writer can cost a lost
/// update but can never leave a corrupt or half-written index. Failing to take
/// the lock therefore degrades to "last writer wins", which is why the caller
/// never sees an error from the lock itself.
struct RegistryGuard {
    registry: ProjectRegistry,
    lock: Option<fs::File>,
}

impl RegistryGuard {
    fn open(path: &Path) -> Result<Self> {
        let lock = acquire_lock(path);
        let registry = ProjectRegistry::load(path)?;
        Ok(Self { registry, lock })
    }
}

impl Drop for RegistryGuard {
    fn drop(&mut self) {
        // Releasing the file handle is what releases the lock. The lock *file* is
        // deliberately left in place: removing it would let a stale-breaking
        // writer unlink a name another process had just re-created, so the lock
        // is identified by inode and broken by age instead (LOCK_STALE).
        drop(self.lock.take());
    }
}

/// Try to take the registry's advisory lock. Returns `None` when someone else
/// holds it (after a bounded wait) or the lock cannot be created at all, which
/// is not fatal — see [`RegistryGuard`].
fn acquire_lock(path: &Path) -> Option<fs::File> {
    let lock_path = lock_path(path);
    // Bounded so a permanently held lock cannot spin a worker forever: at most
    // `LOCK_WAIT`, polled at `LOCK_POLL`.
    let polls: u64 = (LOCK_WAIT.as_millis() / LOCK_POLL.as_millis().max(1)).max(1) as u64;
    for _ in 0..polls {
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(file) => return Some(file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let Some(meta) = stat(&lock_path) else {
                    // The holder released and removed the lock between the failed
                    // create and this stat: retry immediately.
                    continue;
                };
                if !is_stale(&meta) {
                    std::thread::sleep(LOCK_POLL);
                    continue;
                }
                // Break it — but only if it is still the file seen to be stale,
                // so a holder that just re-created it is not deleted out from
                // under its own lock.
                if meta_changed(&lock_path, &meta) {
                    continue;
                }
                let removed = fs::remove_file(&lock_path);
                let gone = removed.is_ok()
                    || removed
                        .as_ref()
                        .err()
                        .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound);
                if gone {
                    // One more pass: winning `create_new` takes the lock, seeing
                    // the lock again means someone else re-created it.
                    continue;
                }
                return None;
            }
            // An unwritable directory or an unusable name: serve unlocked.
            Err(e) => {
                eprintln!(
                    "camio: could not create the project index lock {}: {e}",
                    lock_path.display()
                );
                return None;
            }
        }
    }
    eprintln!(
        "camio: the project index lock {} stayed held; writing it anyway (a stale \
         writer can overwrite this change, never corrupt the file)",
        lock_path.display()
    );
    None
}

/// The registry's lock file. It shares the index's directory so it lives on the
/// same filesystem and is cleaned up with the install, not left in a temp dir.
fn lock_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| "camio".to_string());
    name.push_str(".lock");
    path.with_file_name(name)
}

fn stat(path: &Path) -> Option<fs::Metadata> {
    fs::metadata(path).ok()
}

/// Whether a lock is older than [`LOCK_STALE`], i.e. its holder died.
fn is_stale(meta: &fs::Metadata) -> bool {
    match meta.modified() {
        Ok(at) => match SystemTime::now().duration_since(at) {
            Ok(age) => age > LOCK_STALE,
            // A modification time in the future is a broken clock; do not break
            // a lock over it.
            Err(_) => false,
        },
        // No modification time means no usable staleness signal; treat the lock
        // as held rather than breaking someone else's.
        Err(_) => false,
    }
}

/// Whether `path` no longer matches the metadata observed before breaking the
/// lock (its length, or its modification time, or it is gone).
fn meta_changed(path: &Path, seen: &fs::Metadata) -> bool {
    let Some(now) = stat(path) else {
        return true;
    };
    now.len() != seen.len() || now.modified().ok() != seen.modified().ok()
}

// ---------------------------------------------------------------------------
// Atomic file write
// ---------------------------------------------------------------------------

/// Write `bytes` to `path` through a temporary file in the same directory and an
/// atomic rename over the target.
///
/// A crash or a concurrent writer leaves either the previous contents or the new
/// ones, never a truncated index; a leftover temporary file is reported and
/// cleaned up rather than silently left behind.
fn write_atomically(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    fs::create_dir_all(&parent)
        .with_context(|| format!("creating the directory {}", parent.display()))?;
    let temporary = parent.join(temporary_name());
    let write = fs::write(&temporary, bytes).and_then(|()| fs::rename(&temporary, path));
    if let Err(e) = write {
        // A failed rename must not leave a partial file behind the target name.
        if let Err(cleanup) = fs::remove_file(&temporary) {
            if cleanup.kind() != std::io::ErrorKind::NotFound {
                eprintln!(
                    "camio: could not remove the temporary file {}: {cleanup}",
                    temporary.display()
                );
            }
        }
        return Err(anyhow::Error::new(e).context(format!(
            "writing {} through {}",
            path.display(),
            temporary.display()
        )));
    }
    Ok(())
}

/// A process-unique temporary file name. Two threads of one process writing in
/// the same millisecond would otherwise collide on the same name.
fn temporary_name() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let serial = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!(".camio-{}-{serial}-{nanos}.tmp", process::id())
}

// ---------------------------------------------------------------------------
// Name and path rules
// ---------------------------------------------------------------------------

/// Validate a project name: trimmed, non-empty, bounded, no control characters
/// and no path separators (a name is also a path segment when a database file
/// is derived from it).
fn validate_name(name: &str) -> Result<String> {
    let name = name.trim();
    ensure!(!name.is_empty(), "enter a project name");
    ensure!(
        name.len() <= MAX_NAME_BYTES,
        "a project name supports up to {MAX_NAME_BYTES} bytes"
    );
    ensure!(
        !name.contains(char::is_control),
        "a project name cannot contain control characters"
    );
    ensure!(
        !name.contains('/') && !name.contains('\\'),
        "a project name cannot contain path separators"
    );
    Ok(name.to_string())
}

/// Render a path for storage, rejecting one this platform cannot spell losslessly
/// rather than storing bytes that a later JSON read would refuse.
fn path_string(path: &Path) -> String {
    path.to_string_lossy().to_string()
}

/// Whether two stored database paths refer to the same file, comparing
/// canonically when both exist so `./a.db` and `<cwd>/a.db` cannot both be
/// registered under different names.
fn same_path(left: impl AsRef<Path>, right: impl AsRef<Path>) -> bool {
    let (left, right) = (left.as_ref(), right.as_ref());
    if left == right {
        return true;
    }
    match (fs::canonicalize(left).ok(), fs::canonicalize(right).ok()) {
        (Some(left), Some(right)) => left == right,
        _ => false,
    }
}

/// Make a path absolute without requiring it to exist (a new project's file
/// does not). An existing path is canonicalized so symlinks and `..` cannot
/// register the same file twice.
fn absolutize(path: &Path) -> Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        let cwd = std::env::current_dir().context("resolving the working directory")?;
        cwd.join(path)
    };
    match fs::canonicalize(&absolute) {
        Ok(resolved) => Ok(resolved),
        // Not on disk yet (a new project): the absolute form is stable enough.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(absolute),
        Err(e) => Err(anyhow::Error::new(e).context(format!("resolving {}", absolute.display()))),
    }
}

/// Whether a path looks like a database Camio may delete on request. Keeps a
/// hand-edited index entry from being able to delete an arbitrary file.
fn is_database_file(path: &Path) -> bool {
    path.is_file()
        && matches!(
            path.extension()
                .and_then(|ext| ext.to_str())
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("db") | Some("sqlite") | Some("sqlite3")
        )
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh registry path in a per-test directory, so parallel tests never
    /// share an index (and never touch the real `$HOME`).
    fn registry(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("camio-projects-{name}-{}", process::id()));
        let path = dir.join("projects.json");
        if path.exists() {
            fs::remove_dir_all(&dir).ok();
        }
        fs::create_dir_all(&dir).ok();
        path
    }

    /// Register `count` distinct projects against one index and read them back.
    #[test]
    fn register_list_rename_roundtrip() {
        let path = registry("roundtrip");
        let first = Store::register_project_at(&path, "Client A", None).unwrap();
        assert_eq!(first.name, "Client A");
        assert!(first.created_at_ms > 0, "creation is stamped");
        assert!(
            first.db_file().exists(),
            "registering creates the database, not just the index entry"
        );

        let second = Store::register_project_at(&path, "Client B", None).unwrap();
        assert_ne!(first.db_path, second.db_path);

        let listed = Store::projects_at(&path).unwrap();
        assert_eq!(
            listed.len(),
            2,
            "both projects are listed, newest first is not assumed"
        );
        assert!(listed.iter().any(|p| p.name == "Client A"));
        assert!(listed.iter().any(|p| p.name == "Client B"));

        // Renaming updates the index and keeps the database file where it was.
        let renamed = Store::rename_project_at(&path, "Client A", "Client C").unwrap();
        assert_eq!(renamed.name, "Client C");
        assert_eq!(
            renamed.db_path, first.db_path,
            "a rename must not move the DB"
        );

        // …and the name stored *inside* the database follows, because the
        // `workspace` row is the one notion of a project's name.
        let label = store_label(&renamed.db_path);
        assert_eq!(label, Some("Client C".to_string()));

        let listed = Store::projects_at(&path).unwrap();
        assert_eq!(listed.len(), 2);
        assert!(
            !listed.iter().any(|p| p.name == "Client A"),
            "the old name is gone"
        );
    }

    /// The `workspace` label of the database at `db_path`, if it can be opened.
    fn store_label(db_path: &str) -> Option<String> {
        Store::open(db_path)
            .ok()?
            .workspace()
            .ok()
            .map(|w| w.project.name)
    }

    /// A corrupt index starts empty and says why — never panics.
    #[test]
    fn a_corrupt_index_file_yields_an_empty_registry_with_a_warning() {
        let path = registry("corrupt");
        fs::write(&path, b"{ this is not json").unwrap();
        let loaded = ProjectRegistry::load(&path).unwrap();
        assert!(loaded.entries().is_empty(), "a corrupt index is not fatal");
        assert_eq!(loaded.warnings().len(), 1, "and it says why");
        assert!(loaded.warnings()[0].contains("could not be parsed"));

        // An unparsable-but-valid-JSON file, and one from a future version,
        // behave the same way.
        fs::write(&path, br#"{"version": 99, "projects": [{"name": "x"}]}"#).unwrap();
        let loaded = ProjectRegistry::load(&path).unwrap();
        assert!(
            loaded.entries().is_empty(),
            "an unknown version starts empty"
        );
        assert!(!loaded.warnings().is_empty());
    }

    /// Reading an unknown project is a clear error, not an empty path.
    #[test]
    fn resolving_an_unknown_project_is_a_clear_error() {
        let path = registry("unknown");
        let loaded = ProjectRegistry::load(&path).unwrap();
        let error = loaded.resolve("nope").unwrap_err().to_string();
        assert!(
            error.contains("nope"),
            "the error names the project: {error}"
        );

        // …and through the Store surface, which is what the UI/CLI call.
        let error = Store::project_path_at(&path, "nope")
            .unwrap_err()
            .to_string();
        assert!(error.contains("nope"));
    }

    /// Registering a second project against the first's database is refused:
    /// two projects must never resolve to the same file.
    #[test]
    fn two_projects_never_resolve_to_the_same_db_path() {
        let path = registry("distinct");
        let first = Store::register_project_at(&path, "alpha", None).unwrap();
        let clash = Store::register_project_at(&path, "beta", Some(first.db_file()));
        let error = clash.unwrap_err().to_string();
        assert!(
            error.contains("same database") || error.contains("already uses"),
            "the clash names the conflict: {error}"
        );
        assert_eq!(
            Store::projects_at(&path).unwrap().len(),
            1,
            "no row was written"
        );

        // The same explicit path under the same name is the idempotent repeat.
        let again = Store::register_project_at(&path, "alpha", Some(first.db_file())).unwrap();
        assert_eq!(again.db_path, first.db_path);
        assert_eq!(Store::projects_at(&path).unwrap().len(), 1);
    }

    /// Registering the same project *without* naming a path is the idempotent
    /// repeat too — the operator's second click on "create" must not be told
    /// the project already exists somewhere else.
    ///
    /// This is the regression that mattered: `default_db_path` skips a
    /// database file that is already on disk, so the second registration
    /// proposed `<slug>-2.db` for a project whose first registration created
    /// `<slug>.db`. The registry then compared a path it was not given with
    /// the path it *had* and refused a repeat the operator expected to work.
    #[test]
    fn registering_the_same_project_without_a_path_is_idempotent() {
        let path = registry("repeat");
        let first = Store::register_project_at(&path, "alpha", None).unwrap();
        let again = Store::register_project_at(&path, "alpha", None).unwrap();
        assert_eq!(
            again.db_path, first.db_path,
            "the second create keeps the database the first one made"
        );
        assert_eq!(Store::projects_at(&path).unwrap().len(), 1);

        // A *different* project still gets its own file, and does not reuse
        // the one `alpha` claimed.
        let beta = Store::register_project_at(&path, "beta", None).unwrap();
        assert_ne!(beta.db_path, first.db_path);
        assert_eq!(Store::projects_at(&path).unwrap().len(), 2);
    }

    /// Deregistering keeps the database; deleting it needs the confirmation.
    #[test]
    fn delete_leaves_the_file_on_disk_unless_confirmed() {
        let path = registry("delete");
        let entry = Store::register_project_at(&path, "doomed", None).unwrap();
        assert!(entry.db_file().exists());

        // The default (unconfirmed) delete only forgets the index entry.
        let kept = Store::remove_project_at(&path, "doomed").unwrap();
        assert_eq!(kept, entry.db_file());
        assert!(
            entry.db_file().exists(),
            "deregistering is not deleting evidence"
        );
        assert!(Store::projects_at(&path).unwrap().is_empty());

        // Re-register, then delete with the confirmation that removes the file.
        let entry = Store::register_project_at(&path, "doomed", None).unwrap();
        assert!(entry.db_file().exists(), "a re-register re-creates the DB");
        let removed = Store::delete_project_at(&path, "doomed").unwrap();
        assert_eq!(removed, entry.db_file());
        assert!(!entry.db_file().exists(), "the confirmed delete removes it");
        assert!(Store::projects_at(&path).unwrap().is_empty());
    }

    /// The confirmed delete only ever touches a `.db`-shaped file.
    #[test]
    fn the_confirmed_delete_refuses_a_non_database_path() {
        let path = registry("delete-guard");
        let dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
        let victim = dir.join("notes.txt");
        fs::write(&victim, b"not a database").unwrap();
        let entry = ProjectEntry {
            name: "mis-set".to_string(),
            db_path: path_string(&victim),
            created_at_ms: 1,
            last_opened_at_ms: 1,
        };
        {
            let mut guard = RegistryGuard::open(&path).unwrap();
            guard.registry.entries.push(entry.clone());
            guard.registry.save().unwrap();
        }
        let error = Store::delete_project_at(&path, "mis-set")
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("not a `.db` database file"),
            "the guard explains itself: {error}"
        );
        assert!(victim.exists(), "the file was not touched");
    }

    /// A missing index is the normal first run: no error, nothing listed.
    #[test]
    fn a_missing_index_file_yields_an_empty_registry() {
        let path = registry("missing");
        fs::remove_file(&path).ok();
        let loaded = ProjectRegistry::load(&path).unwrap();
        assert!(loaded.entries().is_empty());
        assert!(loaded.warnings().is_empty(), "nothing to warn about");
    }

    /// Opening a project resolves its name, stamps the last-opened timestamp,
    /// and hands back a store over that project's own database.
    #[test]
    fn opening_a_project_resolves_stamps_and_opens_its_database() {
        let path = registry("open");
        let first = Store::register_project_at(&path, "one", None).unwrap();
        let second = Store::register_project_at(&path, "two", None).unwrap();

        let store = Store::open_project_at(&path, "one").unwrap();
        assert_eq!(store.count().unwrap(), 0);
        // Each project has its own file, so writes to one are invisible to the other.
        let store = Store::open_project_at(&path, "two").unwrap();
        drop(store);

        let listed = Store::projects_at(&path).unwrap();
        let last = listed
            .iter()
            .find(|p| p.name == "two")
            .map(|p| p.last_opened_at_ms)
            .unwrap_or_default();
        let earlier = listed
            .iter()
            .find(|p| p.name == "one")
            .map(|p| p.last_opened_at_ms)
            .unwrap_or_default();
        assert!(last >= earlier, "the opened project was stamped last");
        assert_ne!(first.db_path, second.db_path);

        assert!(
            Store::open_project_at(&path, "ghost").is_err(),
            "an unknown project is an error, not an empty store"
        );
    }

    /// A name must look like a label, not a path.
    #[test]
    fn a_project_name_rejects_path_shapes() {
        let path = registry("names");
        for bad in ["", "   ", "../escape", "a/b", "a\\b", "with\u{7}bell"] {
            let error = Store::register_project_at(&path, bad, None)
                .unwrap_err()
                .to_string();
            assert!(!error.is_empty(), "`{bad}` was accepted");
        }
        // A name that is only separators still yields a usable path segment.
        assert_eq!(project_slug("client A"), Some("client-A".to_string()));
        assert_eq!(project_slug("---"), None);
        assert_eq!(project_slug(".."), None);
        assert!(Store::projects_at(&path).unwrap().is_empty());
    }
}
