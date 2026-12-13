//! Pure-Rust Camio Browser rebranding helper (mirrors `browser/rebrand.sh`).
//!
//! Converts an extracted LibreWolf, Camoufox, or Firefox distribution directory
//! into a Camio-branded installation by staging Sentinel Blue stylesheets
//! (`camio-userChrome.css`, `camio-userContent.css`), the hardened `camio-user.js`,
//! `newtab.html`, desktop icon, autoconfig sandbox loader, and `application.ini`
//! / `platform.ini` `Name=Camio Browser` rewrites.

use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

pub const USER_CHROME_CSS: &str = include_str!("../../../browser/branding/userChrome.css");
pub const USER_CONTENT_CSS: &str = include_str!("../../../browser/branding/userContent.css");
pub const USER_JS: &str = include_str!("../../../browser/branding/camio-user.js");
pub const CAMIO_CFG: &str = include_str!("../../../browser/branding/camio.cfg");
pub const NEWTAB_HTML: &str = include_str!("../../../browser/branding/newtab.html");
pub const BROWSER_ICON_SVG: &str = include_str!("../../../browser/branding/camio-browser.svg");

const CFG_HOOK_MARKER: &str = "camio-userContent.css";
const CFG_SYNC_HOOK: &str = r#"
// ===== Camio rebrand: sync userChrome.css + userContent.css + camio-user.js =====
lockPref("toolkit.legacyUserProfileCustomizations.stylesheets", true);
lockPref("dom.webdriver.enabled", false);
try {
  var _profD = Services.dirsvc.get("ProfD", Components.interfaces.nsIFile);
  var _appD  = Services.dirsvc.get("GreD",  Components.interfaces.nsIFile);
  var _chromeDir = _profD.clone(); _chromeDir.append("chrome");
  if (!_chromeDir.exists())
    _chromeDir.create(Components.interfaces.nsIFile.DIRECTORY_TYPE, 0o755);
  function _camioCopy(name, intoDir, asName) {
    var _src = _appD.clone(); _src.append(name);
    var _dst = intoDir.clone(); _dst.append(asName || name);
    if (_src.exists()) {
      if (_dst.exists()) _dst.remove(false);
      _src.copyTo(intoDir, asName || name);
    }
  }
  _camioCopy("camio-userChrome.css", _chromeDir, "userChrome.css");
  _camioCopy("camio-userContent.css", _chromeDir, "userContent.css");
  _camioCopy("camio-user.js", _profD, "user.js");
} catch (e) { try { Components.utils.reportError(e); } catch (_e) {} }
"#;

/// Summary of actions applied by [`rebrand_app_dir`].
#[derive(Debug, Clone, Default)]
pub struct RebrandSummary {
    pub renamed_manifests: Vec<PathBuf>,
    pub staged_files: Vec<PathBuf>,
    pub autoconfig_target: PathBuf,
    pub launcher_symlink: Option<PathBuf>,
}

/// Apply Camio Browser branding assets and autoconfig profile sync to an
/// unpacked Firefox/LibreWolf/Camoufox application directory. Idempotent.
pub fn rebrand_app_dir(app_dir: &Path) -> Result<RebrandSummary> {
    if !app_dir.is_dir() {
        bail!("browser directory does not exist: {}", app_dir.display());
    }

    let mut summary = RebrandSummary::default();

    for rel in ["application.ini", "platform.ini", "browser/application.ini"] {
        let p = app_dir.join(rel);
        if !p.is_file() {
            continue;
        }
        let orig = fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
        let mut changed = false;
        let mut out_lines = Vec::new();
        for line in orig.lines() {
            if matches!(
                line.trim(),
                "Name=LibreWolf" | "Name=Firefox" | "Name=Camoufox"
            ) {
                out_lines.push("Name=Camio Browser");
                changed = true;
            } else {
                out_lines.push(line);
            }
        }
        if changed {
            let mut next = out_lines.join("\n");
            if orig.ends_with('\n') {
                next.push('\n');
            }
            fs::write(&p, next).with_context(|| format!("updating {}", p.display()))?;
            summary.renamed_manifests.push(p);
        }
    }

    let assets: &[(&str, &str)] = &[
        ("camio-userChrome.css", USER_CHROME_CSS),
        ("camio-userContent.css", USER_CONTENT_CSS),
        ("camio-user.js", USER_JS),
        ("newtab.html", NEWTAB_HTML),
        (
            "browser/chrome/icons/default/camio-browser.svg",
            BROWSER_ICON_SVG,
        ),
    ];
    for (rel, content) in assets {
        let dest = app_dir.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dest, content).with_context(|| format!("writing {}", dest.display()))?;
        summary.staged_files.push(dest);
    }

    let cfg_path = if app_dir.join("librewolf.cfg").is_file() {
        app_dir.join("librewolf.cfg")
    } else {
        app_dir.join("camio.cfg")
    };
    let mut cfg_text = if cfg_path.is_file() {
        fs::read_to_string(&cfg_path).with_context(|| format!("reading {}", cfg_path.display()))?
    } else {
        CAMIO_CFG.to_string()
    };
    if !cfg_text.contains(CFG_HOOK_MARKER) {
        if !cfg_text.ends_with('\n') {
            cfg_text.push('\n');
        }
        cfg_text.push_str(CFG_SYNC_HOOK);
    }
    fs::write(&cfg_path, cfg_text).with_context(|| format!("writing {}", cfg_path.display()))?;
    summary.autoconfig_target = cfg_path.clone();

    let cfg_name = cfg_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("camio.cfg");
    let pref_dir = app_dir.join("defaults/pref");
    fs::create_dir_all(&pref_dir)?;
    let autoconfig = pref_dir.join("camio-autoconfig.js");
    fs::write(
        &autoconfig,
        format!(
            "pref(\"general.config.filename\", \"{cfg_name}\");\n\
             pref(\"general.config.obscure_value\", 0);\n\
             pref(\"general.config.sandbox_enabled\", false);\n"
        ),
    )?;
    summary.staged_files.push(autoconfig);

    #[cfg(unix)]
    {
        for bin in ["librewolf", "camoufox", "firefox"] {
            let src = app_dir.join(bin);
            let dst = app_dir.join("camio-browser");
            if src.is_file() && !dst.exists() {
                std::os::unix::fs::symlink(bin, &dst)
                    .with_context(|| format!("symlinking {}", dst.display()))?;
                summary.launcher_symlink = Some(dst);
                break;
            }
        }
    }

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rebrand_app_dir_stages_assets_and_is_idempotent() {
        let dir = std::env::temp_dir().join(format!("camio-rebrand-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("application.ini"),
            "[App]\nVendor=LibreWolf\nName=LibreWolf\nVersion=153.0\n",
        )
        .unwrap();
        fs::write(dir.join("librewolf"), "#!/bin/sh\n").unwrap();

        let first = rebrand_app_dir(&dir).expect("first rebrand pass succeeds");
        assert_eq!(first.renamed_manifests.len(), 1);
        assert!(dir.join("camio-userChrome.css").is_file());
        assert!(dir.join("camio-userContent.css").is_file());
        assert!(dir.join("camio-user.js").is_file());
        assert!(dir.join("newtab.html").is_file());
        assert!(dir.join("defaults/pref/camio-autoconfig.js").is_file());

        let ini = fs::read_to_string(dir.join("application.ini")).unwrap();
        assert!(ini.contains("Name=Camio Browser"));
        assert!(!ini.contains("Name=LibreWolf"));

        let cfg = fs::read_to_string(dir.join("camio.cfg")).unwrap();
        let hook_count = cfg.matches(CFG_HOOK_MARKER).count();
        assert_eq!(hook_count, 1, "exactly one hook on first pass");

        // Running a second pass must not duplicate the autoconfig hook.
        let second = rebrand_app_dir(&dir).expect("second rebrand pass succeeds");
        assert!(second.renamed_manifests.is_empty());
        let cfg2 = fs::read_to_string(dir.join("camio.cfg")).unwrap();
        assert_eq!(cfg2, cfg);

        // And when `librewolf.cfg` already exists, the hook appends there cleanly.
        fs::write(dir.join("librewolf.cfg"), "// lw\n").unwrap();
        let third = rebrand_app_dir(&dir).expect("librewolf.cfg rebrand pass succeeds");
        assert_eq!(third.autoconfig_target, dir.join("librewolf.cfg"));
        let lw_cfg = fs::read_to_string(dir.join("librewolf.cfg")).unwrap();
        assert!(lw_cfg.contains(CFG_HOOK_MARKER));

        let _ = fs::remove_dir_all(&dir);
    }
}
