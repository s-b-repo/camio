#!/usr/bin/env bash
# rebrand.sh — swap LibreWolf product strings for Camio in an unpacked fork tree.
#
# build.sh does the heavy lifting (fetch LibreWolf, apply Camoufox patches when
# a mirror is set, compile, package, bake userChrome + .cfg + .deb). This
# script covers the string-swap layer the main build doesn't touch: the few
# user-visible places where "LibreWolf" still appears after a vanilla package
# is extracted — about:support's "Application Basics > Name", the default
# window title on first run, and the application.ini / platform.ini stamps
# that `--help` / `--version` print.
#
# It operates on an already-unpacked "camio-browser" app directory (the one
# build.sh renames from "librewolf" to "camio-browser"), is idempotent, and
# does NOT touch files outside that directory.
#
# Usage: ./rebrand.sh <camio-browser-dir>

set -euo pipefail

APP="${1:-}"
if [ -z "$APP" ] || [ ! -d "$APP" ]; then
  echo "usage: $0 <camio-browser-dir>" >&2
  exit 2
fi

echo "==> rebranding product strings in $APP"

# application.ini / platform.ini set the Name shown in about:support and in
# some crash-report UI. We flip Name=LibreWolf to Name=Camio Browser, keeping
# the Vendor/CodeName untouched (those affect the on-disk profile path and
# changing them silently orphans existing profiles).
for ini in "$APP/application.ini" "$APP/platform.ini" "$APP/browser/application.ini"; do
  [ -f "$ini" ] || continue
  # Only replace an EXACT "Name=LibreWolf" line (avoid stray substring matches).
  if grep -qE '^Name=LibreWolf$' "$ini"; then
    sed -i -E 's/^Name=LibreWolf$/Name=Camio Browser/' "$ini"
    echo "    renamed in $(basename "$ini")"
  fi
done

# omni.ja holds the compiled-in brand strings (brand.ftl / brand.properties)
# that the About dialog, window title and menus read. For a FROM-SOURCE build
# these are already "Camio Browser" (build.sh injects branding/brand.* before
# compile). For a PREBUILT LibreWolf tarball there is no compile step, so swap
# the brand-term *values* inside each omni.ja here. omni.ja is a zip stored
# with no compression and no extra fields (`zip -X -0`); we preserve that so
# Firefox still maps it. Best-effort: needs unzip+zip, and clears startupCache
# so the edited strings take effect.
rebrand_omni() {
  local jar="$1"
  command -v unzip >/dev/null 2>&1 && command -v zip >/dev/null 2>&1 || {
    echo "    skipped $(basename "$jar") (need unzip+zip to rebrand a prebuilt jar)"
    return 0
  }
  local work; work="$(mktemp -d)"
  # Mozilla omni.ja uses MOZJAR layout (extra bytes before the central directory),
  # which makes Info-ZIP `unzip` exit 1 (warning) even when extraction succeeded.
  local rc=0
  unzip -q "$jar" -d "$work" 2>/dev/null || rc=$?
  if [ "$rc" -gt 1 ]; then
    echo "    skipped $(basename "$jar") (not an unzippable omni.ja)"; rm -rf "$work"; return 0
  fi
  # Rewrite brand-term VALUES wherever a brand.ftl / brand.properties lives.
  # Match the term, keep the key, replace only the human-readable value.
  local changed=0
  while IFS= read -r bf; do
    if grep -qE '^(-brand-shorter-name|-brand-short-name|-brand-full-name|-brand-product-name|-vendor-short-name) =' "$bf"; then
      sed -i -E \
        -e 's/(-brand-shorter-name =).*/\1 Camio/' \
        -e 's/(-brand-short-name =).*/\1 Camio Browser/' \
        -e 's/(-brand-full-name =).*/\1 Camio Browser/' \
        -e 's/(-brand-product-name =).*/\1 Camio Browser/' \
        -e 's/(-vendor-short-name =).*/\1 Camio/' "$bf"
      changed=1
    fi
  done < <(find "$work" -name brand.ftl 2>/dev/null)
  while IFS= read -r bp; do
    if grep -qE '^(brandShorterName|brandShortName|brandFullName|vendorShortName)=' "$bp"; then
      sed -i -E \
        -e 's/^(brandShorterName=).*/\1Camio/' \
        -e 's/^(brandShortName=).*/\1Camio Browser/' \
        -e 's/^(brandFullName=).*/\1Camio Browser/' \
        -e 's/^(vendorShortName=).*/\1Camio/' "$bp"
      changed=1
    fi
  done < <(find "$work" -name brand.properties 2>/dev/null)
  if [ "$changed" -eq 1 ]; then
    ( cd "$work" && zip -q -r -X -0 "../omni.rebuilt" . ) && mv "$work/../omni.rebuilt" "$jar" \
      && echo "    rebranded brand strings in $(basename "$jar")"
  else
    echo "    no brand.* files found in $(basename "$jar") (skipped)"
  fi
  rm -rf "$work"
}
for f in "$APP/browser/omni.ja" "$APP/omni.ja"; do
  [ -f "$f" ] || continue
  rebrand_omni "$f"
done
# Clear the startup cache so edited omni.ja strings are re-read, not served
# from a stale precompiled cache.
rm -rf "$APP/browser/startupCache" "$APP/startupCache" 2>/dev/null || true

# Launcher: build.sh writes /usr/bin/camio-browser already. For a bare
# tarball install we also drop a shim inside the app dir so people running
# the extracted tree directly get the right argv0, which some fingerprinting
# sites read via process name.
if [ -f "$APP/librewolf" ] && [ ! -f "$APP/camio-browser" ]; then
  ( cd "$APP" && ln -sf librewolf camio-browser )
  echo "    added 'camio-browser' launcher symlink next to 'librewolf'"
fi

# Drop the newtab page, icons, chrome CSS, user.js baseline, and autoconfig so
# any unpacked tarball (pre-built LibreWolf / Camoufox / Firefox) gets the
# complete Camio Browser look + hardening on first run.
BRANDING_DIR="$(cd "$(dirname "$0")" && pwd)/branding"
if [ -f "$BRANDING_DIR/newtab.html" ]; then
  install -m 0644 "$BRANDING_DIR/newtab.html" "$APP/newtab.html"
  # Self-hosted Cyber Sec webfonts next to newtab.html (its @font-face uses fonts/).
  if [ -d "$BRANDING_DIR/fonts" ]; then
    mkdir -p "$APP/fonts"
    install -m 0644 "$BRANDING_DIR/fonts/"*.woff2 "$APP/fonts/" 2>/dev/null || true
  fi
  echo "    staged newtab.html (+ fonts) at $APP/newtab.html"
fi

if [ -f "$BRANDING_DIR/userChrome.css" ]; then
  install -m 0644 "$BRANDING_DIR/userChrome.css" "$APP/camio-userChrome.css"
  echo "    staged camio-userChrome.css at $APP/camio-userChrome.css"
fi
if [ -f "$BRANDING_DIR/userContent.css" ]; then
  install -m 0644 "$BRANDING_DIR/userContent.css" "$APP/camio-userContent.css"
  echo "    staged camio-userContent.css at $APP/camio-userContent.css"
fi
if [ -f "$BRANDING_DIR/camio-browser.svg" ]; then
  mkdir -p "$APP/browser/chrome/icons/default"
  install -m 0644 "$BRANDING_DIR/camio-browser.svg" "$APP/browser/chrome/icons/default/camio-browser.svg"
fi

# Bake the user.js baseline at the app root. Firefox doesn't auto-load this,
# so we also stage defaults/pref/camio-autoconfig.js + autoconfig snippet below
# to copy userChrome.css, userContent.css, and user.js into new profiles.
if [ -f "$BRANDING_DIR/camio-user.js" ]; then
  install -m 0644 "$BRANDING_DIR/camio-user.js" "$APP/camio-user.js"
  echo "    staged camio-user.js at $APP/camio-user.js"
fi

CFG_TARGET="$APP/librewolf.cfg"
[ -f "$CFG_TARGET" ] || CFG_TARGET="$APP/camio.cfg"
mkdir -p "$APP/defaults/pref"
CFG_NAME="$(basename "$CFG_TARGET")"
cat > "$APP/defaults/pref/camio-autoconfig.js" <<EOF
pref("general.config.filename", "${CFG_NAME}");
pref("general.config.obscure_value", 0);
pref("general.config.sandbox_enabled", false);
EOF
if [ ! -f "$CFG_TARGET" ] && [ -f "$BRANDING_DIR/camio.cfg" ]; then
  install -m 0644 "$BRANDING_DIR/camio.cfg" "$CFG_TARGET"
fi
if [ -f "$CFG_TARGET" ] && ! grep -q "camio-userContent.css" "$CFG_TARGET"; then
  cat >> "$CFG_TARGET" <<'CAMIOHOOK'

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
CAMIOHOOK
  echo "    wired autoconfig profile sync in $(basename "$CFG_TARGET")"
fi

echo "==> rebrand pass complete."
