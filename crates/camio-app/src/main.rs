//! Standalone launcher for the Camio native desktop app (`camio-app`, also
//! launched via `camio native`).
//!
//! Reads `camio.toml` in the working directory when present, merges any CLI
//! overrides (`--db`, `--preset`, `--os`, `--scope-include`, `--allow-active`,
//! ...), and opens the native egui workbench.

use camio_app::{run, AppConfig};
use camio_core::config::CliOverrides;
use camio_core::{Policy, Preset, Workspace, CONFIG_NAME};
use clap::{Parser, ValueEnum};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum CliPreset {
    Off,
    Balanced,
    Hardened,
    Stealth,
}

impl CliPreset {
    fn as_str(self) -> &'static str {
        match self {
            CliPreset::Off => "off",
            CliPreset::Balanced => "balanced",
            CliPreset::Hardened => "hardened",
            CliPreset::Stealth => "stealth",
        }
    }
}

#[derive(Parser, Debug)]
#[command(name = "camio-app", about = "Camio native desktop workbench")]
struct NativeCli {
    #[arg(long)]
    db: Option<PathBuf>,
    #[arg(long, value_enum)]
    preset: Option<CliPreset>,
    #[arg(long)]
    os: Option<String>,
    #[arg(long)]
    persona_seed: Option<u64>,
    #[arg(long = "scope-include")]
    scope_include: Vec<String>,
    #[arg(long = "scope-exclude")]
    scope_exclude: Vec<String>,
    #[arg(long)]
    allow_private: bool,
    #[arg(long)]
    allow_metadata: bool,
    #[arg(long)]
    allow_active: bool,
}

fn load_config(cli: NativeCli) -> anyhow::Result<AppConfig> {
    let config_path = Path::new(CONFIG_NAME);
    let file_ws = if config_path.exists() {
        let text = std::fs::read_to_string(config_path)?;
        Workspace::parse(&text)?
    } else {
        Workspace::default()
    };

    let overrides = CliOverrides {
        scope_include: cli.scope_include,
        scope_exclude: cli.scope_exclude,
        allow_private: cli.allow_private.then_some(true),
        allow_metadata: cli.allow_metadata.then_some(true),
        allow_active: cli.allow_active.then_some(true),
        preset: cli.preset.map(|p| p.as_str().to_string()),
        db: cli.db,
        persona_seed: cli.persona_seed,
    };
    let merged = file_ws.merged(&overrides);
    let scope = merged.scope()?;
    let policy = Policy {
        allow_active: merged.allow_active,
        ..Policy::safe()
    };
    let db = merged
        .db
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("camio.db"));
    let preset = match merged.preset() {
        "off" => Preset::Off,
        "hardened" => Preset::Hardened,
        "stealth" => Preset::Stealth,
        _ => Preset::Balanced,
    };
    let os = match cli.os.as_deref() {
        Some(raw) => Some(
            camio_core::parse_persona_os(raw)
                .ok_or_else(|| anyhow::anyhow!("unknown --os `{raw}` (use windows|macos|linux)"))?,
        ),
        None => None,
    };
    let profile = camio_core::profile_for_persona(preset, os, merged.persona_seed);
    Ok(AppConfig {
        db,
        profile,
        scope,
        policy,
    })
}

fn main() {
    let cli = NativeCli::parse();
    let cfg = match load_config(cli) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("camio-app: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = run(cfg) {
        eprintln!("camio-app: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_cli_parses_and_builds_config() {
        let cli = NativeCli::try_parse_from([
            "camio-app",
            "--db",
            "work.db",
            "--preset",
            "stealth",
            "--os",
            "linux",
            "--allow-active",
            "--allow-private",
            "--scope-include",
            "req.host.eq:\"app.test\"",
        ])
        .expect("camio-app flags parse");
        let cfg = load_config(cli).expect("config loads");
        assert_eq!(cfg.db, PathBuf::from("work.db"));
        assert!(cfg.policy.allow_active);
        assert!(cfg.scope.allow_private);
        assert!(cfg.scope.has_explicit_targets());
    }
}
