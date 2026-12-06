//! The persisted workspace configuration — `camio.toml` in the workspace root.
//!
//! Before this file existed the only way to state project targets was the
//! `--scope-include` launch flag, which meant a new operator had to know it or
//! every active action was permanently refused with no way out — and the flags
//! had to be remembered on every launch. The file records the same facts;
//! explicit flags still win, so the file can never silently override a decision
//! made on the command line (see [`CliOverrides`] and [`Workspace::merged`]).
//!
//! # Parsing is untrusted input
//!
//! This file can *widen* scope, so nothing in it is inferred:
//!
//! * an unknown key is refused **by name** rather than ignored — a silently
//!   dropped key is how a widening setting disappears;
//! * a rule that is not valid CamioQL is refused **naming the expression**,
//!   never treated as "matches nothing" (or worse, "matches everything");
//! * every path must resolve inside the workspace root;
//! * `allow_metadata` is a separate, deliberate opt-in that has to be visible
//!   in the file, in `setup`'s output, and in `doctor`'s report.

use crate::camioql::ParseError;
use crate::error_text;
use crate::policy::Policy;
use crate::scope::{Scope, ScopeRule};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Component, Path, PathBuf};

/// The conventional config file name, resolved against the workspace root.
///
/// It lives beside the database, the profiles and `plugins/` — everything the
/// workspace owns — rather than in a per-user config directory, because scope
/// authorization is a property of the *project*, not of the account that
/// happens to be logged in.
pub const CONFIG_NAME: &str = "camio.toml";

/// The fingerprint presets this file may name — the CLI's `--preset` values.
pub const PRESETS: [&str; 3] = ["hardened", "balanced", "off"];

/// The preset used when neither the file nor a flag names one.
pub const DEFAULT_PRESET: &str = "balanced";

/// The history database used when neither the file nor a flag names one.
pub const DEFAULT_DB: &str = "camio.db";

/// The authorized-use notice `camio setup` prints and every config file carries.
pub const NOTICE: &str = "\
AUTHORIZED USE ONLY.

Camio sends real requests to every host named in this workspace. Use it only
against systems you own, or against which you hold explicit written permission
to test. Every gated action is recorded in the durable audit log — what was
attempted, against what, by which session, and whether it was allowed.

Nothing here is inferred: with no configuration at all Camio refuses active
actions rather than guessing what you are permitted to do.
";

/// The comment block every written config starts with.
const HEADER: &str = "\
# Camio workspace configuration — written by `camio setup`.
# AUTHORIZED USE ONLY: state the targets you are permitted to test, and nothing else.
# Explicit command-line flags always override this file.
";

/// The warning appended to a file that un-blocks the host's own infrastructure.
///
/// `allow_metadata` is the one setting whose blast radius is *outside* the
/// operator's stated targets, so it has to be impossible to miss in the file
/// as well as on the console.
const METADATA_WARNING: &str = "\
# !! allow_metadata = true — a separate, DELIBERATE opt-in.
# It un-blocks link-local and the cloud-metadata address (169.254.169.254,
# fe80::/10): the host's own infrastructure, which holds cloud credentials and
# router admin panels. Lab mode (`allow_private`) alone does NOT do this.
# Leave it false unless you are explicitly authorized to test those.
";

/// Why a config document was refused.
///
/// A typed enum rather than a `String` so a caller can branch on the kind: the
/// CLI renders [`ConfigError::Rule`] as a message naming the expression, and
/// `doctor` renders [`ConfigError::Path`] as "here is the fix". Every `Display`
/// already names the offending key, rule, value or path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// The document is not TOML, a value has the wrong type, or a key is not
    /// one this file understands. `message` is the parse error rendered with
    /// its cause chain ([`error_text`]), which names the key and its line.
    Syntax { message: String },
    /// A scope rule that is not valid CamioQL.
    Rule { rule: String, reason: String },
    /// A path that does not resolve inside the workspace root.
    Path {
        field: &'static str,
        value: String,
        reason: &'static str,
    },
    /// A value outside the set the file accepts.
    Value {
        field: &'static str,
        value: String,
        allowed: &'static str,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Syntax { message } => write!(f, "{message}"),
            ConfigError::Rule { rule, reason } => {
                write!(f, "scope rule `{rule}` is not valid CamioQL: {reason}")
            }
            ConfigError::Path {
                field,
                value,
                reason,
            } => write!(
                f,
                "`{field}` = `{value}` does not stay inside the workspace root ({reason})"
            ),
            ConfigError::Value {
                field,
                value,
                allowed,
            } => write!(f, "`{field}` = `{value}` is not one of {allowed}"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Resolve a config-declared path against the workspace root.
///
/// Only a relative path of ordinary components is accepted: an absolute path,
/// or one with a `..` segment, points somewhere the workspace does not own, and
/// a config that could name `/etc/passwd` or `../other-workspace/camio.db` is a
/// path a config must never be able to write to. The result is therefore always
/// lexically inside `root` — no symlink resolution is needed to know that.
pub fn contained_path(root: &Path, field: &'static str, raw: &str) -> Result<PathBuf, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::Path {
            field,
            value: raw.to_string(),
            reason: "an empty path",
        });
    }
    let candidate = Path::new(trimmed);
    if candidate.is_absolute() {
        return Err(ConfigError::Path {
            field,
            value: raw.to_string(),
            reason: "it is absolute; use a path relative to the workspace root",
        });
    }
    let mut resolved = PathBuf::from(root);
    for part in candidate.components() {
        match part {
            Component::Normal(segment) => resolved.push(segment),
            // `./camio.db` and `camio.db` are the same file; keep the first.
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(ConfigError::Path {
                    field,
                    value: raw.to_string(),
                    reason: "`..` would leave the workspace root",
                })
            }
            // Covered by the `is_absolute` check above; a `Component::Prefix`
            // cannot appear on a non-absolute path.
            Component::RootDir | Component::Prefix(_) => {
                return Err(ConfigError::Path {
                    field,
                    value: raw.to_string(),
                    reason: "it is absolute; use a path relative to the workspace root",
                })
            }
        }
    }
    Ok(resolved)
}

/// A persisted workspace.
///
/// Every field mirrors a flag, and an absent field means "not set" so the
/// precedence flag > file > default is unambiguous. `deny_unknown_fields` is
/// load-bearing: a typed field that silently ignores a misspelled key is how a
/// widening setting disappears, and this file can widen scope.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workspace {
    /// CamioQL include rules — the project's targets. Automated testing is
    /// refused until at least one exists (plan §4.3).
    #[serde(default)]
    pub scope_include: Vec<String>,
    /// CamioQL exclude rules, which always beat includes.
    #[serde(default)]
    pub scope_exclude: Vec<String>,
    /// Allow private/loopback destinations (lab profile).
    #[serde(default)]
    pub allow_private: bool,
    /// Additionally allow link-local / cloud-metadata destinations. Lab mode
    /// alone never un-blocks 169.254.169.254 or fe80::/10 — see
    /// [`crate::scope::Scope::allow_metadata`].
    #[serde(default)]
    pub allow_metadata: bool,
    /// Allow active actions (fuzz, active scan, crawl, DAST). Off by default.
    #[serde(default)]
    pub allow_active: bool,
    /// The fingerprint preset: one of [`PRESETS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    /// The history database, relative to the workspace root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db: Option<String>,
    /// A deterministic persona seed for the fingerprint profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persona_seed: Option<u64>,
}

impl Workspace {
    /// Parse a config document. Unknown keys are an error, not a silently
    /// dropped setting.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        toml::from_str(text).map_err(|e| ConfigError::Syntax {
            message: error_text(&e),
        })
    }

    /// A commented starting point for `camio setup`, covering every field.
    ///
    /// It parses, so a new operator who types it in by hand lands in a working
    /// state rather than a dead end.
    pub fn template() -> &'static str {
        "# Camio workspace configuration\n\
         # AUTHORIZED USE ONLY: state the targets you are permitted to test.\n\
         # Explicit command-line flags always override this file.\n\
         \n\
         # CamioQL include rules — the project's targets. At least one is required\n\
         # before automated testing (fuzz, active scan, crawl, DAST) is allowed.\n\
         scope_include = ['req.host.eq:\"example.com\"']\n\
         \n\
         # Exclude rules always beat includes.\n\
         # scope_exclude = ['req.path.cont:\"/logout\"']\n\
         \n\
         # Lab profile: allow private/loopback destinations. This does NOT un-block\n\
         # 169.254.169.254 or fe80::/10 — allow_metadata does that, separately.\n\
         # allow_private = false\n\
         # allow_metadata = false\n\
         \n\
         # Permit active actions. Off by default.\n\
         # allow_active = false\n\
         \n\
         # Fingerprint preset: hardened | balanced | off\n\
         # preset = \"balanced\"\n\
         \n\
         # The history database, relative to this directory.\n\
         # db = \"camio.db\"\n\
         \n\
         # Deterministic persona seed for the fingerprint profile.\n\
         # persona_seed = 424242\n"
    }

    /// Render this config as the document `camio setup` writes.
    ///
    /// The header and (when set) the metadata warning are part of the file: a
    /// widening opt-in that only exists in a console line nobody keeps is not
    /// a deliberate decision, it is a rumour.
    pub fn to_toml(&self) -> Result<String, ConfigError> {
        let body = toml::to_string(self).map_err(|e| ConfigError::Syntax {
            message: error_text(&e),
        })?;
        let mut out = String::from(HEADER);
        out.push('\n');
        out.push_str(&body);
        if self.allow_metadata {
            out.push_str(METADATA_WARNING);
        }
        Ok(out)
    }

    /// The fingerprint preset this workspace names, or [`DEFAULT_PRESET`].
    pub fn preset(&self) -> &str {
        self.preset.as_deref().unwrap_or(DEFAULT_PRESET)
    }

    /// Compile every scope rule into a [`Scope`].
    ///
    /// A rule that does not compile is an error naming it — the alternative is
    /// a rule that quietly matches nothing, which reads downstream as "no
    /// targets configured" and sends an operator hunting for the wrong bug.
    pub fn scope(&self) -> Result<Scope, ConfigError> {
        let mut scope = Scope::new();
        if self.allow_private {
            scope = scope.allowing_private();
        }
        if self.allow_metadata {
            scope = scope.allowing_metadata();
        }
        for rule in &self.scope_include {
            // An empty (or all-whitespace) include rule compiles to
            // `Expr::True`, matches *every* exchange, and makes
            // `has_explicit_targets()` return true — so
            // `scope_include = ['']` in a `camio.toml` silently disabled the
            // plan §4.3 protection ("an empty include list is not permission to
            // discover or scan") while `doctor` and `setup` happily reported a
            // configured target. Refuse it the same way an unparseable rule is
            // refused, and name the expression so the operator can find it.
            if rule.trim().is_empty() {
                return Err(ConfigError::Rule {
                    rule: rule.clone(),
                    reason: "an include rule may not be empty: it would match every host and \
                             satisfy the explicit-targets check without naming one"
                        .to_string(),
                });
            }
            let compiled = ScopeRule::include(rule).map_err(|e: ParseError| ConfigError::Rule {
                rule: rule.clone(),
                reason: error_text(&e),
            })?;
            scope = scope.with_rule(compiled);
        }
        for rule in &self.scope_exclude {
            if rule.trim().is_empty() {
                return Err(ConfigError::Rule {
                    rule: rule.clone(),
                    reason: "an exclude rule may not be empty".to_string(),
                });
            }
            let compiled = ScopeRule::exclude(rule).map_err(|e: ParseError| ConfigError::Rule {
                rule: rule.clone(),
                reason: error_text(&e),
            })?;
            scope = scope.with_rule(compiled);
        }
        Ok(scope)
    }

    /// The authorization posture this workspace grants. `allow_destructive` is
    /// never set by a config file: a destructive action is authorized per
    /// target, per run, on the command line.
    pub fn policy(&self) -> Policy {
        Policy {
            allow_active: self.allow_active,
            ..Policy::safe()
        }
    }

    /// The history database, resolved inside `root`.
    pub fn db_path(&self, root: &Path) -> Result<PathBuf, ConfigError> {
        let raw = self.db.as_deref().unwrap_or(DEFAULT_DB);
        contained_path(root, "db", raw)
    }

    /// Check everything that is not a structural parse: the preset, the
    /// database path, and every scope rule.
    ///
    /// [`Workspace::parse`] answers "is this TOML"; this answers "is this safe
    /// to act on". Callers that widen scope from a file must run both.
    pub fn validate(&self, root: &Path) -> Result<(), ConfigError> {
        if let Some(preset) = self.preset.as_deref() {
            if !PRESETS.contains(&preset) {
                return Err(ConfigError::Value {
                    field: "preset",
                    value: preset.to_string(),
                    allowed: "hardened|balanced|off",
                });
            }
        }
        self.db_path(root)?;
        self.scope()?;
        Ok(())
    }

    /// Apply command-line values over the file: a flag that was actually given
    /// wins, and everything else falls through to the file, and the file falls
    /// through to [`DEFAULT_PRESET`]/[`DEFAULT_DB`].
    ///
    /// An empty `scope_include` in `cli` means "not given" (clap's default for
    /// a repeatable flag), and a `None` override likewise. The file can widen
    /// scope, but it can never *narrow* or override something said on the
    /// command line.
    pub fn merged(&self, cli: &CliOverrides) -> Workspace {
        Workspace {
            scope_include: if cli.scope_include.is_empty() {
                self.scope_include.clone()
            } else {
                cli.scope_include.clone()
            },
            scope_exclude: if cli.scope_exclude.is_empty() {
                self.scope_exclude.clone()
            } else {
                cli.scope_exclude.clone()
            },
            allow_private: cli.allow_private.unwrap_or(self.allow_private),
            allow_metadata: cli.allow_metadata.unwrap_or(self.allow_metadata),
            allow_active: cli.allow_active.unwrap_or(self.allow_active),
            preset: cli.preset.clone().or_else(|| self.preset.clone()),
            db: match cli.db.as_ref() {
                Some(path) => Some(path.display().to_string()),
                None => self.db.clone(),
            },
            persona_seed: cli.persona_seed.or(self.persona_seed),
        }
    }
}

/// Command-line values that override the config file.
///
/// `None` (or an empty rule list) means "not given", so the file's value
/// survives. This is the type that makes the precedence testable without a
/// process: build one, merge it, assert the result.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliOverrides {
    pub scope_include: Vec<String>,
    pub scope_exclude: Vec<String>,
    pub allow_private: Option<bool>,
    pub allow_metadata: Option<bool>,
    pub allow_active: Option<bool>,
    pub preset: Option<String>,
    pub db: Option<PathBuf>,
    pub persona_seed: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace() -> Workspace {
        Workspace {
            scope_include: vec![r#"req.host.eq:"a.test""#.into()],
            scope_exclude: vec![r#"req.path.cont:"/x""#.into()],
            allow_private: true,
            allow_metadata: false,
            allow_active: true,
            preset: Some("balanced".into()),
            db: Some("work.db".into()),
            persona_seed: Some(424_242),
        }
    }

    /// An empty include rule compiles to `Expr::True`, matches every exchange,
    /// and satisfies `has_explicit_targets()` — silently disabling the explicit
    /// targets protection while `doctor` reports a configured target.
    #[test]
    fn an_empty_include_rule_is_refused_not_matched_everything() {
        let ws = Workspace {
            scope_include: vec![String::new()],
            ..Workspace::default()
        };
        let err = ws.scope().expect_err("an empty include rule is refused");
        match &err {
            ConfigError::Rule { reason, .. } => {
                assert!(
                    reason.contains("may not be empty"),
                    "the reason names the problem: {reason}"
                );
            }
            other => panic!("expected a rule error, got {other:?}"),
        }
        // Whitespace-only is the same rule written differently.
        let ws = Workspace {
            scope_include: vec!["   ".to_string()],
            ..Workspace::default()
        };
        assert!(
            ws.scope().is_err(),
            "a whitespace include rule is refused too"
        );
        // A real rule still works, and the scope it builds has explicit targets.
        let ws = Workspace {
            scope_include: vec![r#"req.host.cont:"target.test""#.to_string()],
            ..Workspace::default()
        };
        let scope = ws.scope().expect("a real include rule compiles");
        assert!(scope.has_explicit_targets(), "the rule names a target");
    }

    #[test]
    fn a_full_config_round_trips() {
        let original = workspace();
        let text = original.to_toml().expect("serialize");
        assert_eq!(Workspace::parse(&text), Ok(original.clone()));
    }

    #[test]
    fn the_template_itself_parses() {
        // A template that fails to parse would send every new operator into a
        // dead end on their first launch.
        assert!(Workspace::parse(Workspace::template()).is_ok());
    }

    #[test]
    fn an_unknown_key_is_refused_by_name_rather_than_ignored() {
        // A silently-ignored key is how a widening setting disappears.
        let err = Workspace::parse("allow_everything = true\n").expect_err("refused");
        let rendered = err.to_string();
        assert!(
            rendered.contains("allow_everything"),
            "the reason names the key: {rendered}"
        );
        assert!(matches!(err, ConfigError::Syntax { .. }));
    }

    #[test]
    fn a_wrong_type_is_refused_naming_the_key() {
        // `allow_private` is a widening switch; it must not accept "yes".
        let err = Workspace::parse("allow_private = \"yes\"\n").expect_err("refused");
        assert!(
            err.to_string().contains("allow_private"),
            "the reason names the key: {}",
            err
        );
    }

    /// The config can widen scope, so a rule that does not compile must be
    /// refused *naming the expression*, never treated as "match nothing" or,
    /// worse, "match everything".
    #[test]
    fn a_rule_that_is_not_camioql_is_refused_naming_it() {
        let broken = Workspace::parse("scope_include = ['req.host.cont:\"unterminated']\n")
            .expect("the file parses; rule checking is the caller's job");
        let err = broken.scope().expect_err("a broken rule is refused");
        match &err {
            ConfigError::Rule { rule, .. } => {
                assert!(
                    rule.contains("unterminated"),
                    "the error names the expression: {rule}"
                );
            }
            other => panic!("expected a Rule error, got {other}"),
        }
    }

    #[test]
    fn an_empty_config_is_all_defaults_not_allow_everything() {
        assert_eq!(Workspace::parse(""), Ok(Workspace::default()));
        // Nothing in a default config grants anything.
        let empty = Workspace::parse("").expect("parse");
        assert!(empty.scope_include.is_empty());
        assert!(!empty.allow_private);
        assert!(!empty.allow_metadata);
        assert!(!empty.allow_active);
        assert_eq!(empty.preset(), DEFAULT_PRESET);
        assert!(!empty.policy().allow_active);
    }

    #[test]
    fn a_path_outside_the_workspace_root_is_refused() {
        let root = Path::new("/tmp/workspace");
        // A relative path that walks out.
        let err = contained_path(root, "db", "../other/camio.db").expect_err("refused");
        assert!(matches!(err, ConfigError::Path { .. }));
        assert!(err.to_string().contains(".."), "{}", err);
        // An absolute path is outside the workspace by definition.
        let err = contained_path(root, "db", "/etc/camio.db").expect_err("refused");
        assert!(matches!(err, ConfigError::Path { .. }));
        // ...and through the whole-workspace validation path.
        let ws = Workspace {
            db: Some("../escape.db".into()),
            ..workspace()
        };
        assert!(ws.validate(root).is_err());
        // A plain relative name is contained.
        let ok = contained_path(root, "db", "camio.db").expect("contained");
        assert_eq!(ok, root.join("camio.db"));
        // So is a nested one.
        let nested = contained_path(root, "db", "history/camio.db").expect("contained");
        assert_eq!(nested, root.join("history/camio.db"));
    }

    #[test]
    fn a_written_config_validates_against_the_workspace_root() {
        let ws = workspace();
        let text = ws.to_toml().expect("render");
        let parsed = Workspace::parse(&text).expect("parse");
        parsed
            .validate(Path::new("/tmp/workspace"))
            .expect("a config we wrote is valid where we wrote it");
    }

    #[test]
    fn a_preset_outside_the_set_is_refused_by_name() {
        let ws = Workspace {
            preset: Some("turbo".into()),
            ..workspace()
        };
        let err = ws
            .validate(Path::new("/tmp/workspace"))
            .expect_err("refused");
        assert!(
            err.to_string().contains("turbo"),
            "the reason names the value: {}",
            err
        );
    }

    #[test]
    fn a_cli_flag_beats_the_file_and_the_file_beats_the_default() {
        let file = Workspace {
            preset: Some("hardened".into()),
            db: Some("work.db".into()),
            persona_seed: Some(11),
            ..workspace()
        };
        // Nothing given: the file survives untouched.
        assert_eq!(file.merged(&CliOverrides::default()), file);

        // A flag given wins over the file.
        let mut cli = CliOverrides {
            preset: Some("off".into()),
            db: Some(PathBuf::from("cli.db")),
            persona_seed: Some(42),
            scope_include: vec![r#"req.host.eq:"cli.test""#.into()],
            allow_active: Some(false),
            ..CliOverrides::default()
        };
        let merged = file.merged(&cli);
        assert_eq!(merged.preset(), "off");
        assert_eq!(merged.db.as_deref(), Some("cli.db"));
        assert_eq!(merged.persona_seed, Some(42));
        assert_eq!(
            merged.scope_include,
            vec![r#"req.host.eq:"cli.test""#.to_string()]
        );
        // A flag can switch an opt-in *off*, not only on.
        assert!(!merged.allow_active);

        // The file still supplies what the flag did not.
        cli.preset = None;
        cli.db = None;
        cli.persona_seed = None;
        cli.scope_include = Vec::new();
        let merged = file.merged(&cli);
        assert_eq!(merged.preset(), "hardened");
        assert_eq!(merged.db.as_deref(), Some("work.db"));
        assert_eq!(merged.persona_seed, Some(11));

        // With neither file nor flag, the defaults apply.
        assert_eq!(
            Workspace::default()
                .merged(&CliOverrides::default())
                .preset(),
            DEFAULT_PRESET
        );
        let dflt = Workspace::default()
            .merged(&CliOverrides::default())
            .db_path(Path::new("/tmp/workspace"))
            .expect("a default db path resolves");
        assert_eq!(dflt, Path::new("/tmp/workspace").join(DEFAULT_DB));
    }

    #[test]
    fn the_metadata_opt_in_is_visible_in_the_file() {
        // Off by default, and said so.
        let quiet = workspace().to_toml().expect("render");
        assert!(!quiet.contains("allow_metadata = true"), "{quiet}");

        let loud = Workspace {
            allow_metadata: true,
            ..workspace()
        };
        let rendered = loud.to_toml().expect("render");
        assert!(rendered.contains("allow_metadata = true"), "{rendered}");
        assert!(
            rendered.contains("DELIBERATE") && rendered.contains("169.254.169.254"),
            "the opt-in is explained, not just set: {rendered}"
        );
        // ...and it still round-trips.
        assert_eq!(Workspace::parse(&rendered), Ok(loud));
    }

    #[test]
    fn the_scope_carries_both_opt_ins_separately() {
        let lab = workspace().scope().expect("scope");
        assert!(lab.allow_private);
        // The two are not the same switch: `allow_private` alone does not
        // un-block the metadata address.
        assert!(!lab.allow_metadata);

        let wide = Workspace {
            allow_metadata: true,
            ..workspace()
        }
        .scope()
        .expect("scope");
        assert!(wide.allow_metadata);
        assert_eq!(wide.rules.len(), 2);
    }
}
