//! Launching the user's managed browser (plan §6.2, §9).
//!
//! The managed browser is a Firefox-family fork — **LibreWolf** or **Camoufox**
//! (both privacy/anti-detect Firefox forks) — launched with Camio's fingerprint
//! profile applied. Camio **ports the Camoufox fingerprint onto whatever binary
//! is used**: it writes the profile's `user.js` (the `about:config` preference
//! layer) into the browser profile and passes Camoufox's engine-level config
//! through the same `CAMOU_CONFIG_*` environment variables the engine reads, so
//! the browser and the matched request engine share one identity (plan §6.3).
//!
//! The browser is launched **automation-ready** (`-marionette`, Firefox's remote
//! control protocol on 127.0.0.1:2828) so it can be driven by an agent — the
//! WebDriver-BiDi/Marionette control frontier the plan reserves (§9, §18). Camio
//! enables the channel and hides the `navigator.webdriver` tell via the profile;
//! a full agent-control layer over that channel is future work.

use camio_core::FingerprintProfile;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Candidate Firefox-family binary names, in preference order. Camio's own fork
/// (`camio-browser`, installed from the `.deb` to `/usr/bin/camio-browser`) wins
/// when present, then LibreWolf, then Camoufox, then stock Firefox.
pub const CANDIDATES: &[&str] = &[
    "camio-browser",
    "librewolf",
    "camoufox",
    "camoufox-bin",
    "firefox",
];

/// Resolve the browser binary: an explicit path if given and present, else the
/// first candidate found on `PATH`, else a vendored Camoufox under the engine
/// install root.
pub fn resolve_binary(explicit: &str, install_root: &str) -> Option<PathBuf> {
    let explicit = explicit.trim();
    if !explicit.is_empty() {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
    }
    for name in CANDIDATES {
        if let Some(p) = which(name) {
            return Some(p);
        }
    }
    camio_engine::locate_binary(Path::new(install_root.trim()))
}

fn which(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join(name))
            .find(|p| p.is_file())
    })
}

/// A launched browser process.
pub struct Launched {
    pub pid: u32,
    pub binary: PathBuf,
    pub marionette: bool,
}

/// Launch `binary` with Camio's fingerprint profile applied to `profile_dir`,
/// opening `url`. When `marionette` is set, the browser's remote-automation
/// channel is enabled so an agent can drive it.
/// Camio's browser chrome baseline (userChrome.css): black toolbars, light text
/// and the `#83bcff` sky-blue accent of the app's default "Sentinel Blue" theme
/// on the URL bar, selected tab, buttons, popups and sidebar.
///
/// This is the *structural* layer plus the default palette; the palette the
/// operator actually picked is layered on top by [`themed_userchrome`], so a
/// non-default theme recolours the browser without duplicating the rules. Kept
/// byte-for-byte in sync with `browser/branding/userChrome.css`, which the
/// baked-in `camio-browser` fork ships, so a stock LibreWolf or Camoufox Camio
/// launches gets the same chrome as the fork does.
pub const CAMIO_USERCHROME_CSS: &str = include_str!("../../../browser/branding/userChrome.css");

/// In-page content CSS for internal pages (`about:newtab`, `about:preferences`,
/// `about:addons`, `about:config`, `about:support`), styled in Camio Sentinel Blue.
pub const CAMIO_USERCONTENT_CSS: &str = include_str!("../../../browser/branding/userContent.css");

/// Write the launched profile's files: the fingerprint `user.js` (with legacy
/// stylesheets enabled) and the Camio `chrome/userChrome.css` + `chrome/userContent.css`.
///
/// `theme` is the app's *current* theme, and its palette is written into the
/// browser's chrome: pick "Matrix" in the GUI and the browser's toolbars and
/// accent follow. One product, one look — the browser is the app's window onto
/// the target, not a second product with its own identity (plan §7.1
/// "consistency").
///
/// Split out from [`launch`] so it is testable without spawning a browser.
pub fn write_profile(
    profile_dir: &Path,
    profile: &FingerprintProfile,
    theme: &crate::theme::Theme,
) -> Result<(), String> {
    std::fs::create_dir_all(profile_dir)
        .map_err(|e| format!("creating profile dir {}: {e}", profile_dir.display()))?;
    // Port the Camoufox fingerprint (about:config layer) + enable userChrome.css.
    let mut user_js = profile.to_user_js();
    user_js.push_str("\n// Camio browser theme (matches the app theme).\n");
    user_js.push_str("user_pref(\"toolkit.legacyUserProfileCustomizations.stylesheets\", true);\n");
    std::fs::write(profile_dir.join("user.js"), user_js)
        .map_err(|e| format!("writing user.js: {e}"))?;

    let chrome = profile_dir.join("chrome");
    std::fs::create_dir_all(&chrome).map_err(|e| format!("creating {}: {e}", chrome.display()))?;
    std::fs::write(chrome.join("userChrome.css"), themed_userchrome(theme))
        .map_err(|e| format!("writing userChrome.css: {e}"))?;
    std::fs::write(chrome.join("userContent.css"), themed_usercontent(theme))
        .map_err(|e| format!("writing userContent.css: {e}"))?;
    Ok(())
}

/// Render [`CAMIO_USERCONTENT_CSS`] with the active [`Theme`]'s palette variables.
pub fn themed_usercontent(theme: &crate::theme::Theme) -> String {
    let mut out = String::with_capacity(CAMIO_USERCONTENT_CSS.len() + 384);
    out.push_str(CAMIO_USERCONTENT_CSS);
    out.push_str("\n/* ---- Camio app theme override for content pages ---- */\n:root {\n");
    out.push_str(&format!("  --camio-ink: {};\n", hex(theme.window)));
    out.push_str(&format!("  --camio-ink-2: {};\n", hex(theme.window)));
    out.push_str(&format!("  --camio-surface: {};\n", hex(theme.panel)));
    out.push_str(&format!("  --camio-text: {};\n", hex(theme.text)));
    out.push_str(&format!("  --camio-accent: {};\n", hex(theme.accent)));
    let deep = [
        (theme.accent[0] as u16 * 3 / 4) as u8,
        (theme.accent[1] as u16 * 3 / 4) as u8,
        (theme.accent[2] as u16 * 3 / 4) as u8,
    ];
    out.push_str(&format!("  --camio-accent-deep: {};\n", hex(deep)));
    out.push_str("}\n");
    if !theme.dark {
        out.push_str(":root { color-scheme: light; }\n");
    }
    out
}

/// Render a hex `#rrggbb` literal for the browser CSS.
fn hex(rgb: [u8; 3]) -> String {
    format!("#{:02x}{:02x}{:02x}", rgb[0], rgb[1], rgb[2])
}

/// The browser chrome CSS: the Camio baseline plus a theme override block that
/// re-points the `--camio-*` variables at the app theme's own palette.
///
/// The override is a thin layer *after* the baseline rather than a rewrite of
/// it, so the structural rules (toolbar, tab strip, urlbar, popups) stay in one
/// audited place and only the colour source changes. A light theme also flips
/// `color-scheme`, or the browser would draw dark form controls on a light
/// toolbar.
pub fn themed_userchrome(theme: &crate::theme::Theme) -> String {
    let mut out = String::with_capacity(CAMIO_USERCHROME_CSS.len() + 512);
    out.push_str(CAMIO_USERCHROME_CSS);
    out.push_str("\n\n/* ---- Camio app theme override ---------------------------------------\n");
    out.push_str(&format!(
        " * Generated from the app's `{}` theme. The baseline above stays the\n          * structural layer; only the colour source is re-pointed here, so a\n          * theme change cannot break the chrome rules. */\n",
        theme.name
    ));
    out.push_str(":root {\n");
    out.push_str(&format!("  --camio-ink: {};\n", hex(theme.window)));
    out.push_str(&format!("  --camio-surface: {};\n", hex(theme.panel)));
    out.push_str(&format!("  --camio-text: {};\n", hex(theme.text)));
    out.push_str(&format!("  --camio-accent: {};\n", hex(theme.accent)));
    // A slightly darker accent for hover/pressed states, derived from the
    // theme's own accent rather than hardcoded, so a light theme's hover is
    // still distinguishable from its base.
    let deep = [
        (theme.accent[0] as u16 * 3 / 4) as u8,
        (theme.accent[1] as u16 * 3 / 4) as u8,
        (theme.accent[2] as u16 * 3 / 4) as u8,
    ];
    out.push_str(&format!("  --camio-accent-deep: {};\n", hex(deep)));
    out.push_str(&format!(
        "  --camio-radius: {}px;\n",
        (theme.rounding as i64).clamp(0, 12)
    ));
    out.push_str("}\n");
    if !theme.dark {
        out.push_str(
            ":root { color-scheme: light; }\n             /* Form controls and scrollbars follow the toolbar's colour scheme. */\n             #urlbar, #searchbar, menupopup, panel { color-scheme: light; }\n",
        );
    }
    out
}

pub fn launch(
    binary: &Path,
    profile: &FingerprintProfile,
    profile_dir: &Path,
    url: &str,
    marionette: bool,
    theme: &crate::theme::Theme,
) -> Result<Launched, String> {
    write_profile(profile_dir, profile, theme)?;

    let mut cmd = Command::new(binary);
    cmd.arg("-profile")
        .arg(profile_dir)
        .arg("-no-remote")
        .arg("-new-instance");
    if marionette {
        cmd.arg("-marionette");
    }
    if !url.trim().is_empty() {
        cmd.arg(url.trim());
    }
    // ...and the engine-level overrides (navigator/screen/WebGL/timezone), via the
    // same chunked env protocol Camoufox reads. A plain LibreWolf/Firefox ignores
    // these; Camoufox applies them — either way the about:config layer still lands.
    for (k, v) in camio_engine::config_env_vars(&profile.to_camoufox_config()) {
        cmd.env(k, v);
    }
    cmd.env("TZ", &profile.persona.timezone);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("launching {}: {e}", binary.display()))?;
    let pid = child.id();
    // Reap the browser child process on a background thread so exiting a
    // launched browser never leaves a zombie process in long-lived `camio-app`.
    std::thread::spawn(move || {
        // audit-allow: B5 — background child reaper, exit status is intentionally ignored
        let _ = child.wait();
    });
    Ok(Launched {
        pid,
        binary: binary.to_path_buf(),
        marionette,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use camio_core::FingerprintProfile;

    /// The browser's chrome follows the app theme: the override block must
    /// re-point the palette variables at the theme's own colours, so picking a
    /// theme in the GUI recolours the browser too (one product, one look).
    #[test]
    fn themed_userchrome_repoints_the_app_palette() {
        let theme = crate::theme::Theme {
            name: "Matrix".into(),
            accent: [80, 240, 120],
            window: [6, 12, 8],
            panel: [12, 22, 14],
            text: [180, 240, 190],
            ..crate::theme::Theme::default()
        };
        let css = super::themed_userchrome(&theme);
        // The baseline structure survives.
        assert!(css.contains("#navigator-toolbox"));
        // ...and the palette is the theme's, not the hardcoded default.
        assert!(css.contains("--camio-accent: #50f078"), "accent not themed");
        assert!(css.contains("--camio-ink: #060c08"), "window not themed");
        assert!(css.contains("--camio-text: #b4f0be"), "text not themed");
        assert!(
            css.contains("Matrix"),
            "the theme name is recorded for debugging"
        );
        // A dark theme must not emit the light-mode form-control override.
        assert!(!css.contains("color-scheme: light"));
    }

    #[test]
    fn a_light_theme_also_flips_the_browser_form_controls() {
        let theme = crate::theme::Theme {
            dark: false,
            ..crate::theme::Theme::default()
        };
        let css = super::themed_userchrome(&theme);
        assert!(css.contains("color-scheme: light"));
        assert!(css.contains("#urlbar"));
    }

    #[test]
    fn write_profile_emits_user_js_and_blue_userchrome() {
        let dir = std::env::temp_dir().join(format!("camio-prof-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let profile = FingerprintProfile::new("t", "158.0.1-beta.41");
        let theme = crate::theme::Theme::default();
        write_profile(&dir, &profile, &theme).unwrap();

        let user_js = std::fs::read_to_string(dir.join("user.js")).unwrap();
        assert!(user_js.contains("general.useragent.override"));
        assert!(user_js.contains("legacyUserProfileCustomizations.stylesheets"));

        let css = std::fs::read_to_string(dir.join("chrome").join("userChrome.css")).unwrap();
        assert!(css.contains("#83bcff")); // the Cyber Sec "Sentinel Blue" accent
        assert!(css.contains("#navigator-toolbox"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
