"use strict";

const S = Object.create(null);
const $ = id => document.getElementById(id);
const v = id => $(id)?.value ?? "";
const ck = id => Boolean($(id)?.checked);
const esc = value => String(value ?? "").replace(/[&<>"']/g, char => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
})[char]);
const titleCase = value => String(value).replace(/^\w/, letter => letter.toUpperCase());
const bytes = value => value === null || value === undefined ? "—" : Number(value).toLocaleString() + " B";
const out = (id, html) => { if ($(id)) $(id).innerHTML = html; };
const err = (id, error) => out(id, '<p class="err" role="alert">' + esc(error.message || error) + "</p>");
const output = (id, value) => { if ($(id)) $(id).textContent = value; };
const announce = message => output("announcer", message);
const button = (label, attrs, kind = "ghost") => '<button type="button" class="' + kind + '" ' + attrs + ">" + esc(label) + "</button>";
const badge = state => '<span class="badge state-' + esc(state) + '">' + esc(titleCase(state)) + "</span>";
const keyval = (key, value) => "<dt>" + esc(key) + "</dt><dd>" + esc(value) + "</dd>";
/// A numeric field read as a clamped integer. An empty field yields `fallback`,
/// not 0 — a 0 that reaches the server as `Some(0)` walks past every
/// `unwrap_or(default)` and quietly means "none".
const num = (id, fallback, min = 1, max = Number.MAX_SAFE_INTEGER) => {
  const parsed = Number(v(id));
  if (!Number.isFinite(parsed) || parsed === 0) return fallback;
  return Math.min(max, Math.max(min, Math.round(parsed)));
};
const sevClass = value => "sev-" + (["critical", "high", "medium", "low", "info"].includes(value) ? value : "info");
const loading = '<p class="statusline" role="status">Loading…</p>';
// A skeleton block: the surface's shape is drawn in placeholder form while the
// request is in flight. A spinner says "something is happening"; a skeleton
// says "this is *what* is happening", which is the difference between waiting
// and watching (plan §7.1 "progressive disclosure").
const skeleton = (rows = 6) => '<div class="skel" aria-hidden="true">'
  + '<div class="skel-row"></div>'.repeat(rows) + "</div>";
// A pulsing dot that marks live state without a second request.
const dot = () => '<span class="live-dot" aria-hidden="true"></span>';
const statuses = ["open", "confirmed", "resolved", "dismissed"];
const stateOptions = (selected, all = false) => (all ? '<option value="">All statuses</option>' : "")
  + statuses.map(state => '<option value="' + state + '"' + (selected === state ? " selected" : "") + ">" + titleCase(state) + "</option>").join("");

const pageHead = (title, hint = "", badges = "") =>
  '<div class="page-head"><div class="page-head-copy"><h1 tabindex="-1">' + esc(title) + '</h1>'
  + (hint ? '<p class="hint">' + hint + "</p>" : "")
  + '</div>' + (badges ? '<div class="page-head-badges">' + badges + "</div>" : "") + "</div>";

const ICONS = {
  grid: '<rect x="2" y="2" width="5" height="5" rx="1"/><rect x="9" y="2" width="5" height="5" rx="1"/><rect x="2" y="9" width="5" height="5" rx="1"/><rect x="9" y="9" width="5" height="5" rx="1"/>',
  workflow: '<circle cx="4" cy="4" r="2"/><circle cx="12" cy="12" r="2"/><path d="M6 4h3a3 3 0 0 1 3 3v3"/>',
  clock: '<circle cx="8" cy="8" r="5.5"/><path d="M8 5v3.2l2.2 1.3"/>',
  bookmark: '<path d="M4 2.5h8v11l-4-2.5-4 2.5z"/>',
  layers: '<path d="M8 2L2.5 5 8 8l5.5-3z"/><path d="M2.5 8L8 11l5.5-3"/><path d="M2.5 11L8 14l5.5-3"/>',
  baseline: '<path d="M3 5h10M3 8h6M3 11h10"/>',
  tag: '<path d="M2.5 8V3.5A1 1 0 0 1 3.5 2.5H8l5.5 5.5-5.5 5.5z"/><circle cx="5.5" cy="5.5" r=".7"/>',
  list: '<path d="M5 4h8M5 8h8M5 12h8"/><circle cx="2.5" cy="4" r=".6"/><circle cx="2.5" cy="8" r=".6"/><circle cx="2.5" cy="12" r=".6"/>',
  sync: '<path d="M3 6h9l-2.5-2.5M13 10H4l2.5 2.5"/>',
  search: '<circle cx="7" cy="7" r="4.5"/><path d="M10.5 10.5L14 14"/>',
  sitemap: '<rect x="6" y="2" width="4" height="3" rx=".7"/><rect x="2" y="11" width="4" height="3" rx=".7"/><rect x="10" y="11" width="4" height="3" rx=".7"/><path d="M8 5v3M4 11V8h8v3"/>',
  box: '<path d="M8 2l5.5 3v6L8 14l-5.5-3V5z"/><path d="M2.5 5L8 8l5.5-3M8 8v6"/>',
  send: '<path d="M13.5 2.5L7 9"/><path d="M13.5 2.5L9.5 13.5 7 9 2.5 6.5z"/>',
  target: '<circle cx="8" cy="8" r="5.5"/><circle cx="8" cy="8" r="2.2"/><path d="M8 1.5v2M8 12.5v2M1.5 8h2M12.5 8h2"/>',
  diff: '<path d="M5 3v4M3 5h4M3 11h4M10 4v8"/>',
  globe: '<circle cx="8" cy="8" r="5.5"/><path d="M2.5 8h11M8 2.5a8 8 0 0 1 0 11M8 2.5a8 8 0 0 0 0 11"/>',
  radar: '<circle cx="8" cy="8" r="5.5"/><path d="M8 8l3.5-3.5"/><circle cx="8" cy="8" r="1.2"/>',
  shield: '<path d="M8 2l5 2v4c0 3.2-2.1 5.1-5 6-2.9-.9-5-2.8-5-6V4z"/>',
  alert: '<path d="M8 2.5L14 13H2z"/><path d="M8 6.5v3"/><circle cx="8" cy="11.3" r=".5"/>',
  chain: '<path d="M6.5 9.5l3-3"/><path d="M5.5 7L4 8.5a2.1 2.1 0 0 0 3 3L8.5 10M10.5 9L12 7.5a2.1 2.1 0 0 0-3-3L7.5 6"/>',
  refresh: '<path d="M13 6A5.2 5.2 0 0 0 3.5 5M3 10a5.2 5.2 0 0 0 9.5 1"/><path d="M13 2.5V6h-3.5M3 13.5V10h3.5"/>',
  doc: '<path d="M4 2.5h5.5L12.5 5.5v8h-8.5z"/><path d="M9.5 2.5v3h3"/>',
  download: '<path d="M8 2.5v7.5M5 7.5L8 10.5l3-3M3 13h10"/>',
  plug: '<path d="M6 2.5v3M10 2.5v3M4.5 5.5h7v2.5a3.5 3.5 0 0 1-7 0zM8 11.5V14"/>',
  zap: '<path d="M9 2L3.5 9H8l-1 5 5.5-7H8z"/>',
  cpu: '<rect x="4.5" y="4.5" width="7" height="7" rx="1"/><path d="M6.5 2v2.5M9.5 2v2.5M6.5 11.5V14M9.5 11.5V14M2 6.5h2.5M2 9.5h2.5M11.5 6.5H14M11.5 9.5H14"/>',
  key: '<circle cx="5.5" cy="8" r="2.8"/><path d="M8.3 8H14M12 8v2"/>',
  sparkles: '<path d="M8 2l1.2 3.8L13 7l-3.8 1.2L8 12l-1.2-3.8L3 7l3.8-1.2z"/>',
  bot: '<rect x="3" y="5" width="10" height="7.5" rx="2"/><path d="M8 2.5V5M6 8.5h.1M10 8.5h.1M6 10.8h4"/>',
  scale: '<path d="M8 2.5v11M4 4.5h8M3 9.5l1.5-5 1.5 5a1.5 1.5 0 0 1-3 0zM10 9.5l1.5-5 1.5 5a1.5 1.5 0 0 1-3 0z"/>',
  code: '<path d="M5.5 4.5L2 8l3.5 3.5M10.5 4.5L14 8l-3.5 3.5M9 3.5l-2 9"/>',
  wave: '<path d="M2 8c1.5-3 3-3 4.5 0s3 3 4.5 0 2-2 3-1"/>',
  database: '<ellipse cx="8" cy="4" rx="4.5" ry="1.8"/><path d="M3.5 4v8c0 1 2 1.8 4.5 1.8s4.5-.8 4.5-1.8V4M3.5 8c0 1 2 1.8 4.5 1.8s4.5-.8 4.5-1.8"/>',
  hash: '<path d="M3.5 6h9M3.5 10h9M6.5 3l-1 10M10.5 3l-1 10"/>',
  user: '<circle cx="8" cy="5.5" r="2.5"/><path d="M3.5 13.5a4.5 4.5 0 0 1 9 0"/>',
  lock: '<rect x="3.5" y="7" width="9" height="6.5" rx="1.2"/><path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2"/>',
  sliders: '<path d="M3 4.5h10M3 8h10M3 11.5h10"/><circle cx="5.5" cy="4.5" r="1.2"/><circle cx="10.5" cy="8" r="1.2"/><circle cx="6.5" cy="11.5" r="1.2"/>',
  package: '<path d="M8 2l5 2.7v6.6L8 14l-5-2.7V4.7z"/><path d="M3 4.7L8 7.5l5-2.8M8 7.5V14"/>',
  chevron: '<path d="M4.5 6L8 9.5 11.5 6"/>'
};
const iconSvg = name => '<svg class="ico" viewBox="0 0 16 16" aria-hidden="true">' + (ICONS[name] || ICONS.grid) + "</svg>";

/* ---- Shared byte / hex helpers (F08) --------------------------------------
   The server carries a request body as a JSON string, and `Body::from_text`
   stores the UTF-8 bytes of that string. So the browser ↔ server contract is
   "UTF-8 text", and a hex editor that edits raw bytes can only promise
   byte-fidelity for bodies that are valid UTF-8. These helpers make that
   boundary explicit instead of silently substituting U+FFFD. */
const utf8Of = text => new TextEncoder().encode(text);
const textOf = bytes => new TextDecoder().decode(bytes);
const isUtf8 = bytes => {
  try { new TextDecoder("utf-8", { fatal: true }).decode(bytes); return true; }
  catch (_) { return false; }
};
/// Hex string of a byte array ("de 0b ad..."), the form /api/convert speaks.
const hexOf = bytes => Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join(" ");
/// Parse a hex string. Whitespace anywhere is ignored (the server's hex-decode
/// accepts it too); an odd digit count or a non-hex character is an error
/// rather than a silent truncation, because a truncated body is a different
/// request.
function bytesFromHex(text) {
  const clean = String(text).replace(/[\s,:]/g, "");
  if (!clean) return new Uint8Array(0);
  if (!/^[0-9a-fA-F]+$/.test(clean)) throw new Error("hex input contains a character that is not a hex digit");
  if (clean.length % 2) throw new Error("hex input has an odd number of digits — a byte is two digits");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}
const latin1Of = bytes => { let s = ""; for (const b of bytes) s += String.fromCharCode(b); return s; };
const bytesOfLatin1 = text => { const out = new Uint8Array(text.length); for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i) & 0xff; return out; };
/// One printable character for the ASCII pane; control bytes show as "." so a
/// binary body never renders as terminal escape sequences.
const asciiChar = byte => byte >= 0x20 && byte < 0x7f ? String.fromCharCode(byte) : ".";
const debounce = (fn, ms) => { let timer = 0; return (...args) => { clearTimeout(timer); timer = setTimeout(() => fn(...args), ms); }; };
/// A byte range, as [start, end) — the cursor/selection model the hex editor
/// and the copy buttons share.
const selectionRange = state => state.anchor === null || state.anchor === state.cursor
  ? null
  : [Math.min(state.anchor, state.cursor), Math.max(state.anchor, state.cursor)];

/* ---- F08: the two-pane hex / binary editor --------------------------------
   One byte buffer, three columns (offset · hex · ASCII) split into two
   focusable textboxes that share the cursor and selection. Both panes are
   reachable with Tab; every editing key has a button equivalent, so nothing
   here is mouse-only. Heavy bodies are truncated in the *view* (with a visible
   notice) rather than silently dropped from the buffer. */
const HEX_RENDER_CAP = 64 * 1024;
function hexEditor(host, options = {}) {
  const limit = options.limit ?? HEX_RENDER_CAP;
  const state = { bytes: options.bytes ? options.bytes.slice() : new Uint8Array(0), cursor: 0, nibble: 0, anchor: null, insert: false };
  const label = options.label || "message";
  const root = document.createElement("div");
  root.className = "hex-editor";
  root.setAttribute("role", "group");
  root.setAttribute("aria-label", label + " hex editor");
  const hexPane = document.createElement("div");
  hexPane.className = "hex-pane";
  hexPane.tabIndex = 0;
  hexPane.setAttribute("role", "textbox");
  hexPane.setAttribute("aria-label", label + " — hex bytes");
  const asciiPane = document.createElement("div");
  asciiPane.className = "hex-pane hex-ascii";
  asciiPane.tabIndex = 0;
  asciiPane.setAttribute("role", "textbox");
  asciiPane.setAttribute("aria-label", label + " — ASCII byte view");
  const helpId = "hex-help-" + Math.random().toString(36).slice(2, 8);
  for (const pane of [hexPane, asciiPane]) pane.setAttribute("aria-describedby", helpId);
  root.append(hexPane, asciiPane);
  host.replaceChildren(root);
  let statusEl = null, onChange = options.onChange;
  let lastStatus = "";

  function cellClass(index, kind) {
    const range = selectionRange(state);
    const classes = [kind === "hex" ? "hex-cell" : "hex-char"];
    if (range && index >= range[0] && index < range[1]) classes.push("is-sel");
    if (index === state.cursor) classes.push("is-cursor");
    return classes.join(" ");
  }
  function render() {
    const total = state.bytes.length;
    const shown = Math.min(total, limit);
    let hex = "", ascii = "";
    for (let row = 0; row < shown; row += 16) {
      const end = Math.min(row + 16, shown);
      let cells = "", chars = "";
      for (let i = row; i < end; i++) {
        const byte = state.bytes[i];
        cells += '<span class="' + cellClass(i, "hex") + '">' + byte.toString(16).padStart(2, "0") + "</span>"
          + (i + 1 < end && (i - row) % 8 === 7 ? " " : " ");
        chars += '<span class="' + cellClass(i, "ascii") + '">' + esc(asciiChar(byte)) + "</span>";
      }
      hex += '<div class="hex-row"><span class="hex-off">' + row.toString(16).padStart(8, "0") + "</span>"
        + '<span class="hex-cells">' + cells + "</span></div>";
      ascii += '<div class="hex-row"><span class="hex-ascii-cells">' + chars + "</span></div>";
    }
    if (total > shown) {
      const note = "… " + (total - shown).toLocaleString() + " further byte(s) not rendered (this view is capped at "
        + limit.toLocaleString() + "); copy/export still covers the whole buffer";
      hex += '<div class="hex-row"><span class="hex-off">…</span><span class="hex-cells">' + esc(note) + "</span></div>";
    }
    hexPane.innerHTML = hex || '<div class="hex-row"><span class="hex-off">00000000</span><span class="hex-cells">(empty)</span></div>';
    asciiPane.innerHTML = ascii || '<div class="hex-row"><span class="hex-ascii-cells">(empty)</span></div>';
    publishStatus();
    if (onChange) onChange(state.bytes);
  }
  function publishStatus() {
    if (!statusEl) return;
    const range = selectionRange(state);
    const byte = state.bytes[state.cursor];
    const text = state.bytes.length.toLocaleString() + " byte(s) · offset 0x" + state.cursor.toString(16).padStart(4, "0")
      + (byte === undefined ? " · past the end" : " · byte 0x" + byte.toString(16).padStart(2, "0") + " (" + asciiChar(byte) + ")")
      + (range ? " · " + (range[1] - range[0]).toLocaleString() + " byte(s) selected" : "")
      + (state.insert ? " · insert" : " · overwrite");
    if (text !== lastStatus) { lastStatus = text; statusEl.textContent = text; }
  }
  function clamp() {
    state.cursor = Math.max(0, Math.min(state.cursor, state.bytes.length));
    state.nibble = state.cursor >= state.bytes.length ? 0 : state.nibble;
    if (state.anchor !== null) state.anchor = Math.max(0, Math.min(state.anchor, state.bytes.length));
  }
  function moveCursor(to, extend) {
    clamp();
    if (extend) { if (state.anchor === null) state.anchor = state.cursor; }
    else state.anchor = null;
    state.cursor = Math.max(0, Math.min(to, state.bytes.length));
    render();
  }
  /// Move by `bytes` whole bytes, or (hex pane, no Ctrl) by nibbles inside the
  /// current byte — the classic hex-editor cursor granularity.
  function step(deltaBytes, event) {
    const byNibble = event.currentPane === "hex" && !event.ctrlKey && !event.metaKey;
    if (byNibble && deltaBytes !== 0) {
      if (deltaBytes > 0 && state.nibble === 0 && state.cursor < state.bytes.length) { state.nibble = 1; }
      else if (deltaBytes < 0 && state.nibble === 1) { state.nibble = 0; }
      else { state.cursor += deltaBytes; state.nibble = deltaBytes > 0 ? 0 : 1; }
      clamp();
      render();
      return;
    }
    moveCursor(state.cursor + deltaBytes, event.shiftKey);
  }
  function deleteSelection() {
    const range = selectionRange(state);
    if (!range) return false;
    state.bytes = new Uint8Array([...state.bytes.slice(0, range[0]), ...state.bytes.slice(range[1])]);
    state.cursor = range[0];
    state.anchor = null;
    render();
    return true;
  }
  function onKey(event, pane) {
    event.currentPane = pane;
    const key = event.key;
    if ((event.ctrlKey || event.metaKey) && key.toLowerCase() === "c") {
      event.preventDefault();
      copySelection(pane);
      return;
    }
    if ((event.ctrlKey || event.metaKey) && key.toLowerCase() === "a") {
      event.preventDefault();
      state.anchor = 0;
      state.cursor = state.bytes.length;
      render();
      return;
    }
    if (key === "Tab") return; // let Tab walk to the other pane / toolbar
    if (key === "Escape") { state.anchor = null; render(); return; }
    if (key === "Insert") { event.preventDefault(); state.insert = !state.insert; render(); return; }
    if (key === "ArrowLeft") { event.preventDefault(); step(-1, event); return; }
    if (key === "ArrowRight") { event.preventDefault(); step(1, event); return; }
    if (key === "ArrowUp") { event.preventDefault(); moveCursor(state.cursor - 16, event.shiftKey); return; }
    if (key === "ArrowDown") { event.preventDefault(); moveCursor(state.cursor + 16, event.shiftKey); return; }
    if (key === "Home") { event.preventDefault(); moveCursor(state.cursor - (state.cursor % 16), event.shiftKey); return; }
    if (key === "End") { event.preventDefault(); moveCursor(state.cursor - (state.cursor % 16) + 15, event.shiftKey); return; }
    if (key === "PageUp") { event.preventDefault(); moveCursor(Math.max(0, state.cursor - 256), event.shiftKey); return; }
    if (key === "PageDown") { event.preventDefault(); moveCursor(Math.min(state.bytes.length, state.cursor + 256), event.shiftKey); return; }
    if (key === "Backspace" || key === "Delete") {
      event.preventDefault();
      if (deleteSelection()) return;
      if (!state.bytes.length) return;
      if (key === "Backspace") {
        if (state.cursor === 0) return;
        state.bytes = new Uint8Array([...state.bytes.slice(0, state.cursor - 1), ...state.bytes.slice(state.cursor)]);
        state.cursor -= 1;
      } else {
        if (state.cursor >= state.bytes.length) return;
        state.bytes = new Uint8Array([...state.bytes.slice(0, state.cursor), ...state.bytes.slice(state.cursor + 1)]);
      }
      state.nibble = 0;
      render();
      return;
    }
    if (pane === "hex" && /^[0-9a-fA-F]$/.test(key) && !event.ctrlKey && !event.metaKey && !event.altKey) {
      event.preventDefault();
      const value = parseInt(key, 16);
      if (state.cursor >= state.bytes.length) {
        // Typing past the last byte appends one — a hex editor that refused to
        // grow could never build a body from scratch.
        state.bytes = new Uint8Array([...state.bytes, state.nibble === 0 ? value << 4 : value]);
      } else {
        const next = state.bytes.slice();
        next[state.cursor] = state.nibble === 0 ? (next[state.cursor] & 0x0f) | (value << 4) : (next[state.cursor] & 0xf0) | value;
        state.bytes = next;
      }
      if (state.nibble === 0 && state.cursor < state.bytes.length) state.nibble = 1;
      else { state.nibble = 0; state.cursor = Math.min(state.cursor + 1, state.bytes.length); }
      state.anchor = null;
      render();
      return;
    }
    if (pane === "ascii" && key.length === 1 && !event.ctrlKey && !event.metaKey && !event.altKey) {
      event.preventDefault();
      // A typed character becomes its UTF-8 bytes — the same bytes the send
      // path would produce for that text.
      const encoded = utf8Of(key);
      deleteSelection();
      const at = state.cursor;
      const head = state.bytes.slice(0, at);
      const tail = state.bytes.slice(state.insert ? at : Math.min(at + encoded.length, state.bytes.length));
      state.bytes = new Uint8Array([...head, ...encoded, ...tail]);
      state.cursor = at + encoded.length;
      state.nibble = 0;
      render();
      return;
    }
  }
  function copySelection(pane) {
    const range = selectionRange(state) || [state.cursor, state.cursor + 1];
    const slice = state.bytes.slice(range[0], Math.min(range[1], state.bytes.length));
    if (!slice.length) { announce("Nothing selected to copy"); return; }
    const text = pane === "hex" ? hexOf(slice) : latin1Of(slice);
    copyText(text, null);
  }
  hexPane.addEventListener("keydown", event => onKey(event, "hex"));
  asciiPane.addEventListener("keydown", event => onKey(event, "ascii"));
  // The two panes share one scroll position: rows are line-aligned, so moving
  // one must move the other or the hex/ASCII pairings drift apart.
  let syncing = false;
  for (const [source, other] of [[hexPane, asciiPane], [asciiPane, hexPane]]) {
    source.addEventListener("scroll", () => {
      if (syncing) return;
      syncing = true;
      other.scrollTop = source.scrollTop;
      syncing = false;
    });
  }

  render();
  return {
    el: root,
    get bytes() { return state.bytes; },
    set(bytes) { state.bytes = bytes.slice(); state.cursor = 0; state.anchor = null; render(); },
    status(el) { statusEl = el; publishStatus(); },
    focus(pane = "hex") { (pane === "ascii" ? asciiPane : hexPane).focus(); },
    pane: () => (document.activeElement === asciiPane ? "ascii" : "hex"),
    copySelection,
    destroy() { host.replaceChildren(); }
  };
}

const NAV = [
  ["Workspace", [
    ["status", "Overview", "grid"],
    ["projects", "Projects", "layers"],
    ["tasks", "Passive scan runs", "clock"],
    ["workflows", "Saved scan plans", "workflow"],
    ["library", "Library", "bookmark"],
    ["collection", "Collections", "layers"],
    ["baseline", "Baselines", "baseline"],
    ["label", "Labels", "tag"],
    ["audit", "Audit log", "list"],
    ["team", "Team P2P Sync", "sync"]
  ]],
  ["Target", [
    ["sitemap", "Site map", "sitemap"],
    ["inventory", "Asset inventory", "box"],
    ["discover", "Discover inputs", "target"],
    ["crawl", "Crawl", "globe"],
    ["scope", "Scope", "shield"]
  ]],
  ["Proxy & Capture", [
    ["proxy", "Proxy", "shield"],
    ["history", "History", "list"],
    ["query", "CamioQL", "search"],
    ["matchreplace", "Match & Replace", "diff"],
    ["browser", "Browser", "globe"],
    ["profiles", "Profiles & personas", "shield"],
    ["diff", "Diff", "diff"],
    ["oast", "OAST collector", "target"]
  ]],
  ["Attack & Automation", [
    ["replay", "Repeater", "send"],
    ["fuzz", "Automate / Fuzz", "zap"],
    ["macro", "Auth Macros", "key"],
    ["sequencer", "Sequencer", "wave"],
    ["chains", "Attack chains", "chain"],
    ["retest", "Retest finding", "refresh"],
    ["wfbuilder", "Workflow builder", "workflow"]
  ]],
  ["Scanner & Findings", [
    ["assessment", "Full assessment", "sparkles"],
    ["scan", "Passive scan", "radar"],
    ["surface", "Recon & surface", "shield"],
    ["activescan", "Active scan", "target"],
    ["autopilot", "Quick check", "zap"],
    ["dast", "CI scan", "cpu"],
    ["findings", "Findings", "alert"],
    ["report", "Report export", "doc"],
    ["import", "Import traffic", "download"],
    ["integrations", "Integrations & Evidence", "plug"]
  ]],
  ["Utilities", [
    ["convert", "Convert", "sync"],
    ["hexeditor", "Hex editor", "hash"],
    ["comparer", "Comparer", "scale"],
    ["jwt", "JWT decode", "code"],
    ["analyze", "Analyze JS", "code"],
    ["payloads", "Payloads", "database"],
    ["combo", "Combo", "layers"],
    ["encode", "Encode", "hash"],
    ["encodechain", "Encode chain", "chain"],
    ["faviconhash", "Favicon hash", "hash"],
    ["useragent", "User-Agent", "user"],
    ["captcha", "CAPTCHA detect", "lock"],
    ["pow", "PoW detect", "cpu"],
    ["copilot", "AI Copilot", "bot"]
  ]],
  ["Settings", [
    ["fingerprint", "Transport & Policy", "globe"],
    ["plugins", "Plugins", "plug"],
    ["backup", "Backup & verify", "package"],
    ["sbom", "SBOM", "package"],
    ["settings", "Workspace settings", "sliders"]
  ]]
];
const ALIASES = {
  teamapi: "team",
  analyzejs: "analyze",
  macros: "macro",
  libraryapi: "library",
  recon: "surface",
  policy: "fingerprint"
};
const resolveSurface = id => ALIASES[id] || id;
const TOOLS = NAV.flatMap(([group, items]) => items.map(([id, label, icon]) => [id, label, icon, group]));
const LABELS = Object.fromEntries(TOOLS.map(([id, label]) => [id, label]));

let current = null;
let sessionKey = "";
let meta = null;
let workspace = null;
let inspector = null;
let inspectorSide = "request";
let inspectorView = "structured";
let collapsedGroups = new Set();
let paletteIndex = 0;

function connection(state, warning = "") {
  $("connection").dataset.state = state;
  $("connection-label").textContent = ({ connecting: "Connecting", connected: "Local session", offline: "Offline" })[state];
  $("session-message").hidden = !warning;
  $("session-message").textContent = warning;
}
async function api(path, payload) {
  let response;
  try {
    response = await fetch("/api/" + path.replace(/^\/api\//, ""), {
      method: payload === undefined ? "GET" : "POST",
      headers: { "Authorization": "Bearer " + sessionKey, "Content-Type": "application/json" },
      body: payload === undefined ? undefined : JSON.stringify(payload),
      cache: "no-store"
    });
  } catch (error) {
    connection("offline", "The local Camio process is unreachable.");
    throw error;
  }
  // A failure that is not JSON (an intermediary's HTML error page, a rewritten
  // 413/415) must still surface the server's message rather than a
  // `SyntaxError` that names no cause.
  let result = {};
  try { result = await response.json(); }
  catch (_) { result = { error: "HTTP " + response.status + " (non-JSON response)" }; }
  if (response.status === 401) connection("offline", "Open the full session link printed by Camio to connect to this workspace.");
  else connection("connected");
  if (!response.ok || result.error) throw new Error(result.error || ("HTTP " + response.status));
  return result;
}
function download(filename, text) {
  const link = document.createElement("a");
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
  link.href = url;
  link.download = filename;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 2000);
}
async function copyText(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
    if (btn) {
      const prev = btn.textContent;
      btn.textContent = "Copied";
      window.setTimeout(() => { btn.textContent = prev; }, 1200);
    }
    announce("Copied to clipboard");
  } catch (_) {
    announce("Clipboard unavailable");
  }
}
async function selectedText(fileInput, textInput) {
  const file = $(fileInput).files[0];
  if (file?.size > 4 * 1024 * 1024) throw new Error("Select a file of up to 4 MiB.");
  const text = file ? new TextDecoder("utf-8", {fatal:true, ignoreBOM:true}).decode(await file.arrayBuffer()) : v(textInput);
  if (!text.trim()) throw new Error("Select a file or paste its contents.");
  return text;
}

function exchangeTable(rows, sort = null) {
  if (!rows.length) return '<div class="empty"><p>No exchanges on this page.</p></div>';
  const columns = [["id", "ID"], ["method", "Method"], ["status", "Status"], ["source", "Source"], ["url", "URL"], ["resp_len", "Size"]];
  const heading = columns.map(([key, label]) => {
    if (!sort) return '<th scope="col">' + label + "</th>";
    const direction = sort.key === key ? (sort.asc ? "ascending" : "descending") : "none";
    return '<th scope="col" aria-sort="' + direction + '">' + button(label + (direction === "none" ? "" : sort.asc ? " ↑" : " ↓"),
      'data-sort="' + key + '"', "") + "</th>";
  }).join("");
  return '<div class="tablewrap"><table><thead><tr>' + heading + "</tr></thead><tbody>"
    + rows.map(row => '<tr' + (inspector?.id === row.id ? ' class="is-selected"' : '') + '><td>' + button("#" + row.id, 'data-exchange="' + esc(row.id) + '"', "text-button mono")
      + '</td><td><span class="method" data-method="' + esc(row.method) + '">' + esc(row.method) + '</span></td><td><span class="code" data-status="' + esc(row.status) + '">'
      + esc(row.status ?? "—") + '</span></td><td><span class="badge">' + esc(row.source) + '</span></td><td class="mono"><span class="table-url">'
      + esc(row.url) + "</span></td><td class=\"mono\">" + esc(bytes(row.resp_len)) + "</td></tr>").join("") + "</tbody></table></div>";
}
function evidenceButtons(ids) {
  if (!ids?.length) return '<p class="hint">No linked exchanges.</p>';
  return '<div class="evidence-list">' + ids.map(id => button("Exchange #" + id, 'data-exchange="' + esc(id) + '"', "ghost small")).join("") + "</div>";
}
function findingTable(rows) {
  if (!rows.length) return '<div class="empty"><p>No findings on this page.</p></div>';
  return '<div class="tablewrap"><table><thead><tr><th>Severity</th><th>Confidence</th><th>Check</th><th>Finding</th><th>Status</th></tr></thead><tbody>'
    + rows.map(row => '<tr><td><span class="badge ' + sevClass(row.severity) + '">' + esc(titleCase(row.severity))
      + "</span></td><td>" + esc(titleCase(row.confidence)) + '</td><td class="mono">' + esc(row.rule || "—")
      + "</td><td><details><summary>" + esc(row.title) + "</summary>"
      + '<p>' + esc(row.detail) + "</p>" + evidenceButtons(row.evidence)
      + '<div class="evidence-list">'
      + (row.id ? button("Retest #" + row.id, 'data-retest-finding="' + esc(row.id) + '" aria-label="Retest finding #' + esc(row.id) + '"', "go small") : "")
      + (row.state ? button("Triage finding #" + row.id, 'data-finding="' + esc(row.id) + '"', "ghost small") : "")
      + "</div>"
      + "</details></td><td>" + (row.state ? badge(row.state) : row.id ? "Saved" : "Preview")
      + "</td></tr>").join("") + "</tbody></table></div>";
}

S.sitemap = {
  html: pageHead("Site map", "Origin → path tree built from stored history.")
    + '<div class="card"><label for="sm_q">Filter (CamioQL, optional)</label>'
    + '<div class="row"><div class="grow"><input id="sm_q" class="mono" list="query-examples" placeholder="(all)"></div>'
    + '<div class="btn-row-end"><button class="go" data-action="sitemap.run">Build tree</button></div></div></div>'
    + '<pre class="out" id="o_sitemap" hidden></pre>',
  async run(){ try{
    const j=await api("/api/sitemap",{query:v("sm_q")});
    $("o_sitemap").hidden = false;
    out("o_sitemap",esc(j.tree||"(empty)")+"\n— "+j.origin_count+" origin(s), "+j.url_count+" URL(s)");
  }catch(e){ $("o_sitemap").hidden = false; err("o_sitemap",e); } }
};

S.replay = {
  html: pageHead("Repeater", "Multi-tab request workbench · <kbd>Ctrl</kbd>+<kbd>Enter</kbd> to send.")
    + '<div class="tab-bar" id="replay-tabs"></div>'
    + '<div class="split-pane">'
    + '<div class="pane-box">'
    + '<h2 class="sub"><span>Request</span><span class="inline">'
    + '<button class="ghost small" data-action="replay.toActive">→ Active Scan</button>'
    + '<button class="ghost small" data-action="replay.toFuzz">→ Fuzz</button>'
    + '<button class="ghost small" data-action="replay.toMatchReplace">→ M&amp;R</button>'
    + '<button class="ghost small" data-action="replay.toComparerA">→ Comparer A</button>'
    + '<button class="ghost small" data-action="replay.toCopilot">→ Copilot</button>'
    + '</span></h2>'
    + '<div class="url-bar"><input id="r_m" class="url-method" value="GET" aria-label="HTTP Method"><input id="r_url" class="url-input" placeholder="https://example.org/" aria-label="Request URL"><button class="go" data-action="replay.run">Send</button></div>'
    + '<label for="r_h">Headers (Name: Value)</label><textarea id="r_h" rows="6" class="mono" spellcheck="false" placeholder="Accept: application/json"></textarea>'
    + '<label id="r_b_label" for="r_b">Body</label>'
    + '<div class="segmented" role="group" aria-label="Body editor mode">'
    + '<button type="button" data-replay-body-mode="text" aria-pressed="true">Text</button>'
    + '<button type="button" data-replay-body-mode="hex" aria-pressed="false">Hex</button></div>'
    + '<textarea id="r_b" rows="8" class="mono" spellcheck="false"></textarea>'
    + '<div id="replay-hex-host" hidden></div>'
    + '<div id="replay-hex-warning"></div>'
    + '<p class="hint" id="replay-hex-note" hidden>The hex editor edits the exact bytes of this body. A request body travels as text, so bytes that are not valid UTF-8 are re-encoded through the replacement character on send — switch back to Text to see precisely what will be sent.</p>'
    + '<div class="chk-stack">'
    + '<label class="chk"><input type="checkbox" id="r_follow"> Follow redirects (each hop re-checked against scope)</label>'
    + '<div class="narrow"><label for="r_maxred">Max hops</label><input id="r_maxred" type="number" value="5" min="1" max="20"></div>'
    + '<label class="chk"><input type="checkbox" id="r_sess"> Use Session Cookie Jar (inject matching cookies + capture Set-Cookie)</label>'
    + '<label class="chk"><input type="checkbox" id="r_c"> Confirm (actually send over transport)</label>'
    + '<label for="r_rewrites">Match & Replace rules</label>'
    + '<input id="r_rewrites" class="mono" placeholder="header=X-Test|1|2,method|GET|POST,url|/a|/b">'
    + '<p class="hint">Applied before the scope decision, so a rewrite cannot smuggle a destination change past the gate.</p>'
    + '</div>'
    + '<div class="toolbar"><button class="ghost small" data-action="replay.newTab">+ New tab</button>'
    + '<button class="ghost small" data-action="replay.copyCurl">Copy cURL</button>'
    + '<button class="ghost small" data-action="replay.copyPython">Copy Python</button></div>'
    + '</div>'
    + '<div class="pane-box">'
    + '<h2 class="sub"><span>Response</span><span id="replay-resp-actions"></span></h2>'
    + '<div id="o_replay"><p class="hint">Send a request to inspect its status, headers, timing, and body side-by-side.</p></div>'
    + '</div></div>',
  tabs: [{ title: "Tab 1", method: "GET", url: "", headers: "", body: "", follow: false, html: '<p class="hint">Send a request to inspect its status, headers, timing, and body side-by-side.</p>', rawBody: "", bodyMode: "text", bodyHex: null }],
  active: 0,
  hexEditor: null,
  _saveActive() {
    const t = this.tabs[this.active];
    if (!t || !$("r_m")) return;
    t.method = v("r_m");
    t.url = v("r_url");
    t.headers = v("r_h");
    // In hex mode the widget holds the bytes: keep the tab's text field in step
    // so the send path (and a switch back to Text) uses exactly those bytes.
    if (t.bodyMode === "hex" && this.hexEditor) {
      t.bodyHex = this.hexEditor.bytes.slice();
      t.body = textOf(t.bodyHex);
      if (!isUtf8(t.bodyHex)) {
        out("replay-hex-warning", '<p class="notice-inline" role="alert">These bytes are not valid UTF-8, and the body is sent as text — the U+FFFD replacement characters will be sent instead of the bytes you typed.</p>');
      } else out("replay-hex-warning", "");
    } else {
      t.body = v("r_b");
      t.bodyHex = null;
      out("replay-hex-warning", "");
    }
    t.follow = ck("r_follow");
    if ($("o_replay")) t.html = $("o_replay").innerHTML;
  },
  _loadActive() {
    const t = this.tabs[this.active];
    if (!t || !$("r_m")) return;
    $("r_m").value = t.method || "GET";
    $("r_url").value = t.url || "";
    $("r_h").value = t.headers || "";
    $("r_b").value = t.body || "";
    $("r_follow").checked = Boolean(t.follow);
    this.setBodyMode(t.bodyMode || "text", { silent: true });
    out("o_replay", t.html || '<p class="hint">Send a request to inspect its response side-by-side.</p>');
    out("replay-resp-actions", t.rawBody ? button("Copy body", 'data-copy-replay="body"', "ghost small") : "");
    this._renderTabs();
  },
  /// Switch the request body between the text field and the hex widget. Both
  /// are views of the same bytes; the conversion is UTF-8 in both directions,
  /// and the one case where that is lossy (binary bytes in a text body) is
  /// reported rather than papered over.
  setBodyMode(mode, options = {}) {
    const t = this.tabs[this.active];
    if (!t || !$("r_b")) return; // the Repeater section is not rendered yet
    if (mode === "hex") {
      $("r_b").hidden = true;
      const host = $("replay-hex-host");
      if (host) host.hidden = false;
      const note = $("replay-hex-note");
      if (note) note.hidden = false;
      if (!this.hexEditor) {
        this.hexEditor = hexEditor($("replay-hex-host"), { bytes: t.bodyHex || utf8Of(t.body || ""), label: "request body" });
      } else this.hexEditor.set(t.bodyHex || utf8Of(t.body || ""));
      t.bodyMode = "hex";
      t.bodyHex = this.hexEditor.bytes.slice();
    } else {
      if (this.hexEditor) {
        const bytes = this.hexEditor.bytes;
        t.bodyHex = bytes.slice();
        $("r_b").value = textOf(bytes);
        if (!isUtf8(bytes)) {
          out("replay-hex-warning", '<p class="notice-inline" role="alert">These bytes are not valid UTF-8: the text field shows the replacement character, and that is what will be sent. Switch back to Hex to edit the raw bytes.</p>');
        } else out("replay-hex-warning", "");
      }
      $("r_b").hidden = false;
      const host = $("replay-hex-host");
      if (host) host.hidden = true;
      const note = $("replay-hex-note");
      if (note) note.hidden = true;
      t.bodyMode = "text";
    }
    for (const el of document.querySelectorAll("[data-replay-body-mode]")) {
      el.setAttribute("aria-pressed", String(el.dataset.replayBodyMode === t.bodyMode));
    }
    if (!options.silent) {
      announce(t.bodyMode === "hex" ? "Body editor: hex" : "Body editor: text");
      if (t.bodyMode === "hex" && this.hexEditor) this.hexEditor.focus("hex");
      else $("r_b").focus();
    }
  },
  /// Open (or focus) a tab with a binary body, in hex mode — the hand-off from
  /// the standalone hex editor.
  openHex(bytes) {
    const existing = this.tabs.findIndex(tab => tab.title === "Binary body");
    if (existing >= 0) {
      this.switchTab(existing);
      this.tabs[existing].bodyHex = bytes.slice();
      this.tabs[existing].body = textOf(bytes);
    } else {
      this._saveActive();
      this.tabs.push({ title: "Binary body", method: "POST", url: v("r_url") || "https://x.test/", headers: v("r_h"), body: textOf(bytes), follow: false, html: '<p class="hint">Ready.</p>', rawBody: "", bodyMode: "hex", bodyHex: bytes.slice() });
      this.active = this.tabs.length - 1;
      this._loadActive();
    }
    this.setBodyMode("hex", { silent: true });
    if (this.hexEditor) this.hexEditor.set(bytes);
    if (this.hexEditor) this.hexEditor.focus("hex");
    announce("Opened a binary body in the Repeater (" + bytes.length + " bytes)");
  },
  _renderTabs() {
    if (!$("replay-tabs")) return;
    out("replay-tabs", this.tabs.map((t, i) =>
      '<span class="tab-pill" role="tab" aria-selected="' + (i === this.active ? "true" : "false") + '">'
      + button(t.title, 'data-replay-tab="' + i + '"', "text-button")
      + (this.tabs.length > 1 ? '<button type="button" class="tab-close" aria-label="Close tab" data-replay-close="' + i + '">×</button>' : "")
      + '</span>'
    ).join("") + button("+ Tab", 'data-action="replay.newTab"', "ghost small"));
  },
  enter() { this._loadActive(); },
  newTab(prefill) {
    this._saveActive();
    const n = this.tabs.length + 1;
    this.tabs.push(Object.assign({ title: "Tab " + n, method: "GET", url: "", headers: "", body: "", follow: false, html: '<p class="hint">Ready.</p>', rawBody: "", bodyMode: "text", bodyHex: null }, prefill || {}));
    this.active = this.tabs.length - 1;
    if (current === "replay") this._loadActive();
  },
  switchTab(i) {
    if (i < 0 || i >= this.tabs.length) return;
    this._saveActive();
    this.active = i;
    this._loadActive();
  },
  closeTab(i) {
    if (this.tabs.length <= 1) return;
    this.tabs.splice(i, 1);
    if (this.active >= this.tabs.length) this.active = this.tabs.length - 1;
    this._loadActive();
  },
  sendFromExchange(ex) {
    const hdrs = (ex.request.headers || []).map(h => h.name + ": " + h.value).join("\n");
    let bodyText = "";
    try { bodyText = new TextDecoder().decode(Uint8Array.from(atob(ex.request.body || ""), c => c.charCodeAt(0))); } catch (_) {}
    const shortUrl = String(ex.request.url || "").replace(/^https?:\/\/[^/]+/, "").slice(0, 18) || "Req";
    this.newTab({ title: ex.request.method + " " + shortUrl, method: ex.request.method, url: ex.request.url, headers: hdrs, body: bodyText });
    show("replay");
  },
  toActive() {
    this._saveActive();
    show("activescan");
    if ($("as_url")) $("as_url").value = v("r_url");
  },
  toFuzz() {
    this._saveActive();
    show("fuzz");
    if ($("f_m")) $("f_m").value = v("r_m");
    if ($("f_url")) $("f_url").value = v("r_url");
    if ($("f_h")) $("f_h").value = v("r_h");
    if ($("f_b")) $("f_b").value = v("r_b");
  },
  toMatchReplace() {
    this._saveActive();
    show("matchreplace");
    if ($("mr_m")) $("mr_m").value = v("r_m");
    if ($("mr_url")) $("mr_url").value = v("r_url");
    if ($("mr_h")) $("mr_h").value = v("r_h");
    if ($("mr_b")) $("mr_b").value = v("r_b");
  },
  toComparerA() {
    this._saveActive();
    const raw = this.tabs[this.active]?.rawBody || v("r_b") || "";
    show("comparer");
    if ($("cmp-a")) $("cmp-a").value = raw;
  },
  async copyCurl() {
    this._saveActive();
    const t = this.tabs[this.active];
    const j = await api("/api/snippet", { method: v("r_m"), url: v("r_url"), headers: v("r_h"), body: t?.body || v("r_b"), format: "curl" });
    await copyText(j.snippet || "", null);
    announce("Copied cURL snippet");
  },
  async copyPython() {
    this._saveActive();
    const t = this.tabs[this.active];
    const j = await api("/api/snippet", { method: v("r_m"), url: v("r_url"), headers: v("r_h"), body: t?.body || v("r_b"), format: "python" });
    await copyText(j.snippet || "", null);
    announce("Copied Python requests snippet");
  },
  toCopilot() {
    this._saveActive();
    show("copilot");
    if ($("cp_ctx")) $("cp_ctx").value = v("r_m") + " " + v("r_url") + "\n" + v("r_h") + "\n\n" + v("r_b").slice(0, 800);
  },
  async run(){ try{
    this._saveActive();
    // Read the body from the tab, not the textarea: in hex mode the widget
    // holds the bytes and the textarea is only a rendered copy of them.
    const t = this.tabs[this.active];
    const j=await api("/api/send",{url:v("r_url"),method:v("r_m"),headers:v("r_h"),body:t.body,confirm:ck("r_c"),use_session:ck("r_sess"),follow_redirects:ck("r_follow"),max_redirects:Math.min(20,Math.max(1,Number(v("r_maxred"))||5)),rewrites:v("r_rewrites").trim()||undefined});
    if(j.status==="confirmation_required"){ out("o_replay",'<div class="err">'+esc(j.reason)+'</div><pre class="out">'+esc(JSON.stringify(j.preview,null,2))+'</pre>'); this._saveActive(); return; }
    this.tabs[this.active].rawBody = j.response_body || "";
    this.tabs[this.active].lastResp = j;
    this.tabs[this.active].respView = this.tabs[this.active].respView || "pretty";
    this._renderResponse();
    this._saveActive();
    S.history.result = null; S.query.result = null;
  }catch(e){err("o_replay",e);} },
  _renderResponse() {
    const t = this.tabs[this.active];
    const j = t?.lastResp;
    if (!j) return;
    const mode = t.respView || "pretty";
    out("replay-resp-actions", button("Copy body", 'data-copy-replay="body"', "ghost small"));
    let h='<div class="response-meta">'
      + '<span class="method" data-method="'+esc(j.method)+'">'+esc(j.method)+'</span>'
      + '<span class="code" data-status="'+esc(j.status)+'">'+esc(j.status)+'</span>'
      + '<span class="badge">'+esc(bytes(j.resp_len))+'</span>'
      + '<span class="badge">'+esc(j.roundtrip_ms)+' ms</span>'
      + '<span class="badge">#'+esc(j.stored_id)+'</span>'
      + (j.redirects_followed?'<span class="badge">'+esc(j.redirects_followed)+' redirect(s)</span>':'')
      + (j.captured_cookies?'<span class="badge ok">+'+esc(j.captured_cookies)+' cookie(s)</span>':'')
      + '</div>';
    h += '<div class="segmented" role="group" aria-label="Response view">'
      + ['pretty','raw','hex','headers'].map(m => '<button type="button" data-replay-resp-view="'+m+'" aria-pressed="'+String(mode===m)+'">'+esc(titleCase(m))+'</button>').join("")
      + '</div>';
    if (mode === "headers") {
      const rows = j.response_headers || [];
      h += rows.length
        ? '<div class="tablewrap"><table><thead><tr><th>Header</th><th>Value</th></tr></thead><tbody>'
          + rows.map(x => '<tr><td class="mono">'+esc(x[0])+'</td><td class="mono">'+esc(x[1])+'</td></tr>').join("") + '</tbody></table></div>'
        : '<p class="hint">No response headers.</p>';
    } else if (mode === "hex") {
      h += '<pre class="out mono">' + esc(hexOf(utf8Of(j.response_body || ""))) + '</pre>';
    } else if (mode === "pretty") {
      let formatted = j.response_body || "(empty)";
      try { formatted = JSON.stringify(JSON.parse(formatted), null, 2); } catch (_) {}
      if (j.response_headers && j.response_headers.length) {
        h += '<details><summary>Response headers ('+j.response_headers.length+')</summary><pre class="out">'+j.response_headers.map(x=>esc(x[0]+": "+x[1])).join("\n")+'</pre></details>';
      }
      h += '<pre class="out mono">' + esc(formatted) + '</pre>';
    } else {
      if (j.response_headers && j.response_headers.length) {
        h += '<details open><summary>Response headers ('+j.response_headers.length+')</summary><pre class="out">'+j.response_headers.map(x=>esc(x[0]+": "+x[1])).join("\n")+'</pre></details>';
      }
      h += '<pre class="out mono">' + esc(j.response_body || "(empty)") + '</pre>';
    }
    out("o_replay", h);
  },
  setRespView(mode) {
    const t = this.tabs[this.active];
    if (!t) return;
    t.respView = mode;
    this._renderResponse();
    this._saveActive();
  }
};

S.discover = {
  html: pageHead("Discover inputs", "Enumerate injectable HTTP parameters (query/form/cookies/JSON/XML) and WebSocket frame inputs (JSON paths, embedded query params, token keys).")
    + '<div class="split-pane">'
    + '<div class="pane-box"><h2 class="sub">HTTP Request Discovery</h2>'
    + '<div class="row"><div class="narrow"><label for="d_m">Method</label><input id="d_m" value="GET"></div>'
    + '<div class="wide"><label for="d_url">URL</label><input id="d_url" class="mono" placeholder="https://x.test/s?q=1&id=2"></div></div>'
    + '<label for="d_h">Headers</label><textarea id="d_h" placeholder="Cookie: sid=abc"></textarea>'
    + '<label for="d_b">Body</label><textarea id="d_b"></textarea>'
    + '<div class="toolbar"><button class="go" data-action="discover.run">Discover HTTP inputs</button></div><div class="out" id="o_discover"></div></div>'
    + '<div class="pane-box"><h2 class="sub">WebSocket Frame Discovery (F10)</h2>'
    + '<label for="d_ws">WebSocket message payload</label>'
    + '<textarea id="d_ws" rows="6" class="mono" placeholder=\'{"action":"join","token":"abc","meta":{"path":"/v1?id=4"}}\'></textarea>'
    + '<label class="chk"><input type="checkbox" id="d_ws_srv"> Server-to-client frame</label>'
    + '<div class="toolbar"><button class="go" data-action="discover.runWs">Discover WS inputs</button></div><div class="out" id="o_discover_ws"></div></div>'
    + '</div>',
  async run(){ try{const j=await api("/api/discover",{url:v("d_url"),method:v("d_m"),headers:v("d_h"),body:v("d_b")});
    let h='<p class="hint">'+j.count+' input(s) found</p><div class="tablewrap"><table><thead><tr><th>Kind</th><th>Name</th><th>Value</th></tr></thead><tbody>';
    for(const i of j.inputs){ h+='<tr><td><span class="badge">'+esc(i.kind)+'</span></td><td class="mono">'+esc(i.name)+'</td><td class="mono">'+esc(i.value)+'</td></tr>'; }
    out("o_discover",h+'</tbody></table></div>'); }catch(e){err("o_discover",e);} },
  async runWs(){ try{const j=await api("/api/ws_discover",{payload:v("d_ws"),from_server:ck("d_ws_srv")});
    let h='<p class="hint">'+j.count+' WS input(s) found</p><div class="tablewrap"><table><thead><tr><th>Kind</th><th>Path</th><th>Context</th><th>Value</th></tr></thead><tbody>';
    for(const i of (j.inputs||[])){ h+='<tr><td><span class="badge">'+esc(i.kind)+'</span></td><td class="mono">'+esc(i.path||"(raw)")+'</td><td class="mono">'+esc(i.context)+'</td><td class="mono">'+esc(i.sample)+'</td></tr>'; }
    out("o_discover_ws",h+'</tbody></table></div>'); }catch(e){err("o_discover_ws",e);} }
};

/* ---- F12: the drag-and-drop workflow canvas --------------------------------
   The typed JSON document stays the single source of truth (it is what the
   server validates and what `camio workflow` executes), and the canvas is a
   live *view* of it: every drag, drop, move and delete rewrites the document,
   and every keystroke in the JSON re-renders the canvas. Node positions are a
   local layout concern, so they live in localStorage and never enter the
   document — a workflow file must stay portable.

   The canvas is deliberately not the only way to drive this surface: the
   palette buttons add steps, the connections table adds edges, and each node
   carries Move / Edit / Delete buttons, so a keyboard-only operator can build
   the same graph. Arrow keys move focus between nodes (roving tabindex) and
   Ctrl+arrows reposition the focused node. */
const WF_NODE_W = 212;
const WF_NODE_H = 120;
const WF_STEP = 16;
/// The palette: one template per workflow action. `make` receives the id the
/// builder minted and the document it is being added to, so a new step's
/// default reference points at a step that actually exists.
const WF_TEMPLATES = {
  request: {
    label: "request",
    hint: "Send an HTTP request (scope-gated at execution time).",
    make: (id, doc) => ({ id, action: "request", url: "https://x.test/", method: "GET" })
  },
  passive_scan: {
    label: "passive_scan",
    hint: "Run the passive checks over an earlier request step's response.",
    make: (id, doc) => ({ id, action: "passive_scan", on: wfFirstRequestId(doc) || "seed" })
  },
  active_scan: {
    label: "active_scan",
    hint: "Run the active checks against a URL.",
    make: (id, doc) => ({ id, action: "active_scan", url: "https://x.test/" })
  },
  transform: {
    label: "transform",
    hint: "Apply a convert transform (base64, hex, url…) to a literal or $step.field.",
    make: (id, doc) => ({ id, action: "transform", input: "$" + (wfFirstRequestId(doc) || "seed") + ".status", op: "base64-encode" })
  }
};
/// Which steps a new step may connect *from*: passive_scan consumes a request
/// step; transform consumes any earlier step's output field.
const WF_IN_FIELDS = { request: ["status", "body", "url"], transform: ["value"] };
function wfFirstRequestId(doc) {
  const step = (doc && doc.steps || []).find(s => s.action === "request");
  return step ? step.id : "";
}
/// The edges a document *implies*: `passive_scan.on` names a step, and a
/// `transform.input` starting with `$id.` references one. Dangling references
/// are validation errors, so they are listed rather than drawn.
function wfEdges(doc) {
  const steps = (doc && doc.steps) || [];
  const edges = [];
  for (const step of steps) {
    if (step.action === "passive_scan" && typeof step.on === "string" && step.on) {
      edges.push({ from: step.on.trim(), to: step.id, kind: "on" });
    } else if (step.action === "transform" && typeof step.input === "string") {
      const match = /^\$([^.]+)\./.exec(step.input.trim());
      if (match) edges.push({ from: match[1], to: step.id, kind: "ref" });
    }
  }
  return edges.filter(edge => steps.some(s => s.id === edge.from) && steps.some(s => s.id === edge.to));
}
function wfStepSummary(step) {
  if (!step) return "";
  switch (step.action) {
    case "request": return (step.method || "GET") + " " + (step.url || "");
    case "passive_scan": return "on " + (step.on || "?");
    case "active_scan": return step.url || "";
    case "transform": return (step.input || "") + " → " + (step.op || "");
    default: return "";
  }
}
function wfStepPorts(step) {
  const input = step.action === "passive_scan" || step.action === "transform";
  const output = step.action === "request" || step.action === "transform";
  return { input, output };
}

S.wfbuilder = {
  html: pageHead("Workflow builder", "Compose a typed <b>F12</b> workflow from request / passive_scan / active_scan / transform steps, then validate it against the same server-side validator the CLI runs. The JSON document below is the source of truth — the canvas is a live view of it, and every canvas edit rewrites the JSON.")
    + '<div class="card"><h2 class="sub">Step palette</h2>'
    + '<div class="wf-palette" role="group" aria-label="Step templates — drag onto the canvas, or activate to add">'
    + Object.keys(WF_TEMPLATES).map(kind =>
        '<button type="button" class="ghost small" draggable="true" data-wf-palette="' + kind + '" '
        + 'title="' + esc(WF_TEMPLATES[kind].hint) + '">+ ' + WF_TEMPLATES[kind].label + "</button>").join("")
    + '<button type="button" class="ghost small" data-action="wfbuilder.starter">Load starter</button>'
    + "</div>"
    + '<p class="hint">Drag a template onto the canvas (or activate it to append the step at the next free position). Everything drag-and-drop can do here can also be done from the keyboard: the palette buttons add steps, the connections table adds edges, and each node carries <b>Move</b>, <b>Edit in JSON</b> and <b>Delete</b> buttons.</p>'
    + '<div class="wf-canvas" id="wf-canvas" role="list" aria-label="Workflow steps" aria-describedby="wf-canvas-help">'
    + '<div class="wf-node wf-node-empty" role="listitem" tabindex="-1" aria-label="No steps yet">'
    + '<p class="wf-node-meta">No steps yet — drag a template from the palette, or press <b>Load starter</b>.</p></div></div>'
    + '<p class="wf-legend" id="wf-canvas-help" aria-live="polite">'
    + '<span><span class="wf-port in" aria-hidden="true"></span>input port</span>'
    + '<span><span class="wf-port out" aria-hidden="true"></span>output port</span>'
    + '<span><svg class="ico" viewBox="0 0 24 8" aria-hidden="true" width="24" height="8"><path class="wf-edge is-on" d="M0 4h18"/><circle class="wf-edge-dot" cx="22" cy="4" r="2" fill="var(--accent)"/></svg>on reference</span>'
    + '<span><svg class="ico" viewBox="0 0 24 8" aria-hidden="true" width="24" height="8"><path class="wf-edge is-ref" d="M0 4h18"/><circle class="wf-edge-dot" cx="22" cy="4" r="2" fill="var(--accent-2)"/></svg>$step.field reference</span>'
    + "</p>"
    + '<p class="hint">Keyboard: <kbd>Tab</kbd> reaches the first node, <kbd>Up</kbd>/<kbd>Down</kbd> move between nodes, <kbd>Ctrl</kbd>+<kbd>Up</kbd>/<kbd>Down</kbd>/<kbd>Left</kbd>/<kbd>Right</kbd> reposition, <kbd>Enter</kbd> opens the step in the JSON, <kbd>Delete</kbd> removes it.</p>'
    + '<div id="wf-canvas-status" class="statusline" role="status" aria-live="polite"></div>'
    + "</div>"
    + '<div class="card"><h2 class="sub">Connections</h2>'
    + '<p class="hint">The typed document has no edge list — a connection <em>is</em> a reference. <code>passive_scan</code> takes <code>on</code> as a bare step id (no <code>$</code>, no field); <code>transform</code> takes <code>input</code> as <code>$step_id.field</code> (a request step exposes <code>status</code>/<code>body</code>/<code>url</code>, a transform step exposes <code>value</code>).</p>'
    + '<div id="wf-edges"></div>'
    + '<div class="row"><div><label for="wf_edge_from">From step</label><select id="wf_edge_from"></select></div>'
    + '<div><label for="wf_edge_to">To step</label><select id="wf_edge_to"></select></div>'
    + '<div class="narrow"><label for="wf_edge_field">Field</label><select id="wf_edge_field"></select></div>'
    + '<div class="btn-row-end"><button class="go" data-action="wfbuilder.addEdge">Add connection</button></div></div>'
    + "</div>"
    + '<div class="card">'
    + '<label for="wf_doc">Workflow document (JSON) — the live mirror</label>'
    + '<textarea id="wf_doc" rows="16" class="mono" spellcheck="false" placeholder=\'{ "name": "my-workflow", "steps": [] }\'></textarea>'
    + '<label class="chk"><input type="checkbox" id="wf_c"> Confirm (execute network steps against authorized targets)</label>'
    + '<div class="toolbar"><button class="go" data-action="wfbuilder.validate">Validate workflow</button>'
    + '<button class="ghost" data-action="wfbuilder.run">Run workflow</button>'
    + '<button class="ghost" data-action="wfbuilder.starter">Load starter</button></div></div>'
    + '<div class="out" id="o_wfbuilder" role="status" aria-live="polite"></div>',
  doc: null,
  layout: {},
  errors: [],
  selected: null,
  activeNode: null,
  _loadLayout() {
    try { this.layout = JSON.parse(localStorage.getItem("camio-wf-layout") || "{}") || {}; }
    catch (_) { this.layout = {}; }
  },
  _saveLayout() {
    try { localStorage.setItem("camio-wf-layout", JSON.stringify(this.layout)); } catch (_) {}
  },
  _slot(index) {
    const column = index % 3, row = Math.floor(index / 3);
    return { x: 20 + column * (WF_NODE_W + 40), y: 20 + row * (WF_NODE_H + 36) };
  },
  /// Positions for every step, minting a deterministic grid slot for a step
  /// that has never been placed (so a shared document opens reproducibly).
  _positions(doc) {
    const out = {};
    (doc.steps || []).forEach((step, index) => {
      const saved = this.layout[step.id];
      out[step.id] = saved && Number.isFinite(saved.x) && Number.isFinite(saved.y)
        ? saved
        : this._slot(index);
    });
    for (const id of Object.keys(this.layout)) if (!(id in out)) delete this.layout[id];
    return out;
  },
  _parse(){ try{ return JSON.parse(v("wf_doc")||"{}"); }catch(e){ return null; } },
  _write(doc){ const el=document.getElementById("wf_doc"); if (el) el.value=JSON.stringify(doc,null,2); },
  _nextId(doc,base){ let n=1; const ids=new Set((doc.steps||[]).map(s=>s.id)); while(ids.has(base+n)) n++; return base+n; },
  _status(message) { const el=$("wf-canvas-status"); if (el) { el.textContent = message; } announce(message); },
  /// Draw every edge from the nodes' *current* DOM boxes, so a drag in flight
  /// keeps its edges attached without a full re-render.
  _drawEdges(doc) {
    const svg = $("wf-edges-svg");
    if (!svg) return;
    const canvas = $("wf-canvas");
    const width = Math.max(canvas.scrollWidth, canvas.clientWidth);
    const height = Math.max(canvas.scrollHeight, canvas.clientHeight);
    svg.setAttribute("viewBox", "0 0 " + width + " " + height);
    svg.setAttribute("width", String(width));
    svg.setAttribute("height", String(height));
    let paths = "";
    for (const edge of wfEdges(doc)) {
      const from = canvas.querySelector('[data-wf-node="' + CSS.escape(edge.from) + '"]');
      const to = canvas.querySelector('[data-wf-node="' + CSS.escape(edge.to) + '"]');
      if (!from || !to) continue;
      const x1 = from.offsetLeft + from.offsetWidth, y1 = from.offsetTop + from.offsetHeight / 2;
      const x2 = to.offsetLeft, y2 = to.offsetTop + to.offsetHeight / 2;
      const bend = Math.max(30, Math.abs(x2 - x1) / 2);
      paths += '<path class="wf-edge ' + (edge.kind === "on" ? "is-on" : "is-ref") + '" d="M' + x1 + " " + y1
        + " C" + (x1 + bend) + " " + y1 + ", " + (x2 - bend) + " " + y2 + ", " + x2 + " " + y2 + '"/>'
        + '<circle class="wf-edge-dot" cx="' + x1 + '" cy="' + y1 + '" r="3" fill="' + (edge.kind === "on" ? "var(--accent)" : "var(--accent-2)") + '"/>'
        + '<circle class="wf-edge-dot" cx="' + x2 + '" cy="' + y2 + '" r="3" fill="' + (edge.kind === "on" ? "var(--accent)" : "var(--accent-2)") + '"/>';
    }
    svg.innerHTML = paths;
  },
  _render() {
    const doc = this.doc;
    const canvas = $("wf-canvas");
    if (!doc || !canvas) return;
    this._wire();
    const positions = this._positions(doc);
    const steps = doc.steps || [];
    let nodes = "";
    if (!steps.length) {
      // An empty `role="list"` fails an ARIA required-children check, and an
      // empty canvas tells the operator nothing. One listitem that says what
      // to do satisfies both.
      nodes = '<div class="wf-node wf-node-empty" role="listitem" tabindex="-1" aria-label="No steps yet">'
        + '<p class="wf-node-meta">No steps yet — drag a template from the palette, or press <b>Load starter</b>.</p></div>';
    }
    steps.forEach((step, index) => {
      const place = positions[step.id] || this._slot(index);
      const ports = wfStepPorts(step);
      const mine = this.errors.filter(e => e.step === step.id);
      const label = "Step " + step.id + ", " + step.action + ", " + wfStepSummary(step)
        + (mine.length ? ", " + mine.length + " validation problem(s)" : "");
      nodes += '<div class="wf-node' + (this.selected === step.id ? " is-selected" : "") + (mine.length ? " has-error" : "") + '"'
        + ' role="listitem" tabindex="' + (this.activeNode === step.id || (this.activeNode === null && index === 0) ? "0" : "-1") + '"'
        + ' data-wf-node="' + esc(step.id) + '" aria-label="' + esc(label) + '"'
        + ' style="left:' + place.x + "px;top:" + place.y + 'px">'
        + '<div class="wf-node-head"><span class="wf-node-kind">' + esc(step.action) + '</span><span class="wf-node-id">' + esc(step.id) + "</span></div>"
        + '<p class="wf-node-meta">' + esc(wfStepSummary(step)) + "</p>"
        + (mine.length ? '<p class="wf-node-err">✗ ' + esc(mine[0].message) + "</p>" : "")
        + '<div class="wf-node-ports">' + (ports.input ? '<span class="wf-port in" aria-hidden="true"></span>' : "<span></span>")
        + (ports.output ? '<span class="wf-port out" aria-hidden="true"></span>' : "<span></span>") + "</div>"
        + '<div class="wf-node-actions">'
        + button("Move ←", 'data-wf-move="' + esc(step.id) + '|left" aria-label="Move step ' + esc(step.id) + ' left"', "ghost small")
        + button("→", 'data-wf-move="' + esc(step.id) + '|right" aria-label="Move step ' + esc(step.id) + ' right"', "ghost small")
        + button("↑", 'data-wf-move="' + esc(step.id) + '|up" aria-label="Move step ' + esc(step.id) + ' up"', "ghost small")
        + button("↓", 'data-wf-move="' + esc(step.id) + '|down" aria-label="Move step ' + esc(step.id) + ' down"', "ghost small")
        + button("Edit in JSON", 'data-wf-edit="' + esc(step.id) + '"', "ghost small")
        + button("Delete", 'data-wf-delete="' + esc(step.id) + '"', "ghost small")
        + "</div></div>";
    });
    canvas.innerHTML = '<svg class="wf-edges" id="wf-edges-svg" aria-hidden="true" focusable="false"></svg>' + nodes;
    this._drawEdges(doc);
    this._renderEdges(doc);
    for (const node of canvas.querySelectorAll("[data-wf-node]")) {
      const id = node.dataset.wfNode;
      this._bindNodeDrag(node, id);
      this._bindNodeKeys(node, id, steps.findIndex(step => step.id === id));
    }
    // The palette drag source is bound with the canvas, once.
  },
  /// The accessible twin of the SVG: a table of the document's connections,
  /// because an SVG path carries no information to a screen reader.
  _renderEdges(doc) {
    const host = $("wf-edges");
    if (!host) return;
    const edges = wfEdges(doc);
    const dangling = [];
    for (const step of (doc.steps || [])) {
      if (step.action === "passive_scan" && step.on && !(doc.steps || []).some(s => s.id === step.on.trim())) dangling.push(step.on);
      if (step.action === "transform" && typeof step.input === "string") {
        const match = /^\$([^.]+)\./.exec(step.input.trim());
        if (match && !(doc.steps || []).some(s => s.id === match[1])) dangling.push(match[1]);
      }
    }
    let html = edges.length
      ? '<div class="tablewrap"><table><caption class="sr-only">Connections between workflow steps</caption><thead><tr><th>From</th><th>To</th><th>Via</th><th>Remove</th></tr></thead><tbody>'
        + edges.map(edge => "<tr><td class=\"mono\">" + esc(edge.from) + '</td><td class="mono">' + esc(edge.to)
          + '</td><td><span class="badge">' + (edge.kind === "on" ? "on" : "$ref") + "</span></td><td>"
          + button("Remove", 'data-wf-unlink="' + esc(edge.to) + '"', "ghost small") + "</td></tr>").join("")
        + "</tbody></table></div>"
      : '<p class="hint">No connections yet — a passive_scan or transform step creates one.</p>';
    if (dangling.length) {
      html += '<p class="notice-inline" role="alert">Dangling reference(s): '
        + [...new Set(dangling)].map(esc).join(", ") + " — no step with that id exists, so no edge is drawn.</p>";
    }
    out("wf-edges", html);
    // The "add a connection" form: options come from the document itself.
    const steps = doc.steps || [];
    const from = $("wf_edge_from"), to = $("wf_edge_to"), field = $("wf_edge_field");
    if (from) out("wf_edge_from", steps.map(s => '<option value="' + esc(s.id) + '">' + esc(s.id) + " (" + esc(s.action) + ")</option>").join(""));
    if (to) out("wf_edge_to", steps.map(s => '<option value="' + esc(s.id) + '">' + esc(s.id) + " (" + esc(s.action) + ")</option>").join(""));
    if (field) {
      const sourceId = from ? from.value : "";
      const source = steps.find(s => s.id === sourceId);
      const fields = source ? (WF_IN_FIELDS[source.action] || ["value"]) : ["value"];
      out("wf_edge_field", fields.map(f => '<option value="' + f + '">' + f + "</option>").join(""));
    }
  },
  /// Re-render from the textarea. An invalid document is not silently dropped:
  /// the canvas keeps the last valid document and says so.
  _syncFromJson() {
    const doc = this._parse();
    if (!doc || !Array.isArray(doc.steps)) {
      this._status("The JSON has a syntax error — the canvas still shows the last valid document.");
      return;
    }
    const changed = JSON.stringify(doc) !== JSON.stringify(this.doc);
    this.doc = doc;
    this.selected = (doc.steps || []).some(s => s.id === this.selected) ? this.selected : null;
    this.activeNode = (doc.steps || []).some(s => s.id === this.activeNode) ? this.activeNode : null;
    this._render();
    if (changed) this._soon();
  },
  /// Rewrite the document from a canvas edit, then mirror + re-validate.
  _commit(doc, message) {
    this.doc = doc;
    this._write(doc);
    this._render();
    if (message) this._status(message);
    this._soon();
  },
  addStep(kind, at) {
    const doc = this.doc || this._parse() || { name: "workflow", version: 1, steps: [] };
    if (!Array.isArray(doc.steps)) doc.steps = [];
    const template = WF_TEMPLATES[kind];
    if (!template) return;
    const id = this._nextId(doc, kind.slice(0, 4));
    const step = template.make(id, doc);
    doc.steps.push(step);
    if (at) this.layout[id] = at;
    else this.layout[id] = this._slot(doc.steps.length - 1);
    this.selected = id;
    this.activeNode = id;
    this._commit(doc, "Added step " + id + " (" + step.action + ")");
  },
  moveNode(id, direction) {
    const place = this._positions(this.doc)[id];
    if (!place) return;
    const delta = { left: [-WF_STEP, 0], right: [WF_STEP, 0], up: [0, -WF_STEP], down: [0, WF_STEP] }[direction];
    if (!delta) return;
    this.layout[id] = { x: Math.max(0, place.x + delta[0]), y: Math.max(0, place.y + delta[1]) };
    this._saveLayout();
    this._render();
    this._status("Moved step " + id + " " + direction);
  },
  deleteNode(id) {
    const doc = this.doc;
    if (!doc) return;
    doc.steps = (doc.steps || []).filter(step => step.id !== id);
    delete this.layout[id];
    if (this.selected === id) this.selected = null;
    if (this.activeNode === id) this.activeNode = doc.steps.length ? doc.steps[0].id : null;
    this._saveLayout();
    this._commit(doc, "Deleted step " + id);
  },
  editNode(id) {
    const step = (this.doc && this.doc.steps || []).find(s => s.id === id);
    if (!step) return;
    const textarea = $("wf_doc");
    const json = JSON.stringify(this.doc, null, 2);
    const at = json.indexOf('"' + id + '"');
    textarea.focus();
    if (at >= 0) textarea.setSelectionRange(at, at + id.length + 2);
    this._status("Opened step " + id + " in the JSON mirror");
  },
  unlink(id) {
    const doc = this.doc;
    const step = (doc && doc.steps || []).find(s => s.id === id);
    if (!step) return;
    if (step.action === "passive_scan") delete step.on;
    if (step.action === "transform") step.input = "";
    this._commit(doc, "Removed the connection into " + id);
  },
  addEdge() {
    const doc = this.doc;
    if (!doc) return;
    const from = v("wf_edge_from"), to = v("wf_edge_to"), field = v("wf_edge_field") || "value";
    const target = (doc.steps || []).find(s => s.id === to);
    const source = (doc.steps || []).find(s => s.id === from);
    if (!target || !source || source === target) { this._status("Pick two different steps."); return; }
    if (target.action === "passive_scan") {
      if (source.action !== "request") { this._status("passive_scan can only read a request step's response."); return; }
      target.on = source.id;
    } else if (target.action === "transform") {
      target.input = "$" + source.id + "." + field;
    } else {
      this._status("A " + target.action + " step takes no input — only passive_scan and transform do.");
      return;
    }
    this._commit(doc, "Connected " + source.id + " → " + target.id);
  },
  addRequest(){ this.addStep("request"); },
  addPassive(){ this.addStep("passive_scan"); },
  addActive(){ this.addStep("active_scan"); },
  addTransform(){ this.addStep("transform"); },
  starter(){ this._write({name:"recon-pipeline",version:1,steps:[
    {id:"seed",action:"request",url:"https://x.test/"},
    {id:"passive",action:"passive_scan",on:"seed"},
    {id:"enc",action:"transform",input:"$seed.status",op:"base64-encode"}]});
    this._loadLayout(); this._syncFromJson(); },
  /// Group the server's error strings by the step they name ("step `id`: …"),
  /// so each node can show its own problems inline instead of only a list.
  _groupErrors(list) {
    return (list || []).map(message => {
      const match = /step `([^`]+)`/.exec(message);
      return { step: match ? match[1] : null, message };
    });
  },
  async validate(){ const doc=this.doc || this._parse(); if(!doc){ err("o_wfbuilder",new Error("document is not valid JSON")); return; }
    let j;
    try { j = await api("/api/workflow_validate",{doc}); }
    catch (e) {
      this.errors = [];
      out("o_wfbuilder", '<p class="err" role="alert">' + esc(e.message || String(e)) + " — the document was not checked.</p>");
      return;
    }
    this.errors = this._groupErrors(j.errors);
    let h = j.valid
      ? '<p class="statusline"><span class="badge ok">Valid</span> ' + esc(j.name || "") + " · " + (j.steps || []).length + " step(s) — the server-side validator accepted this document.</p>"
      : '<div class="err" role="alert">✗ invalid — ' + (j.errors || []).length + " problem(s) to fix</div>";
    if ((j.steps || []).length) {
      h += '<div class="tablewrap"><table><caption class="sr-only">Validated steps</caption><thead><tr><th>#</th><th>Action</th><th>Id</th></tr></thead><tbody>'
        + j.steps.map((s, i) => "<tr><td>" + (i + 1) + '</td><td><span class="badge">' + esc(s.action) + '</span></td><td class="mono">' + esc(s.id) + "</td></tr>").join("")
        + "</tbody></table></div>";
    }
    if (!j.valid && (j.errors || []).length) {
      h += '<ul class="variant-list">' + j.errors.map(e => "<li>" + esc(e) + "</li>").join("") + "</ul>";
    }
    out("o_wfbuilder", h);
    this._render();
    this._status(j.valid
      ? "Valid workflow: " + (j.steps || []).length + " step(s)."
      : "Validation found " + (j.errors || []).length + " problem(s) — see the list.");
  },
  async run(){
    const doc = this.doc || this._parse();
    if (!doc) { err("o_wfbuilder", new Error("document is not valid JSON")); return; }
    try {
      const j = await api("/api/workflow_run", { doc, confirm: ck("wf_c"), save: true });
      if (j.status === "confirmation_required") {
        out("o_wfbuilder", '<p class="notice">' + esc(j.reason) + " — tick <b>Confirm</b> and press <b>Run workflow</b>.</p>");
        return;
      }
      S.history.result = null; S.query.result = null;
      let h = '<div class="card"><p class="ok">Workflow <b>' + esc(j.name || "") + "</b> completed · "
        + esc(j.steps_run) + " step(s) · " + esc(j.finding_count) + " finding(s) (" + esc(j.saved_findings) + " saved)</p>";
      if ((j.steps || []).length) {
        h += '<div class="tablewrap"><table><thead><tr><th>Step</th><th>Action</th><th>Result</th></tr></thead><tbody>'
          + j.steps.map(s => '<tr><td class="mono">' + esc(s.id) + '</td><td><span class="badge">' + esc(s.action) + "</span></td><td>" + esc(s.detail || "") + "</td></tr>").join("")
          + "</tbody></table></div>";
      }
      h += "</div>";
      out("o_wfbuilder", h);
    } catch (e) { err("o_wfbuilder", e); }
  },
  _validateSoon: null,
  /// The debounced re-validation, created on first use rather than only in
  /// `enter()` — a canvas edit can arrive before that hook has ever run (the
  /// palette button, a JSON keystroke in a restored session).
  _soon() { if (!this._validateSoon) this._validateSoon = debounce(() => this.validate(), 450); return this._validateSoon(); },
  enter() {
    this._loadLayout();
    if (!this.doc) {
      if (!v("wf_doc")) this.starter();
      else this._syncFromJson();
    } else this._render();
    const doc = this.doc;
    this._renderEdges(doc);
  },
  /// Everything that can happen before `enter()` runs (an offline boot, a
  /// restored section) funnels through here, so the canvas is never blank.
  _ensure() {
    if (!this.doc) {
      if (!v("wf_doc")) this.starter();
      else this._syncFromJson();
    }
    this._render();
  },
  /// One-time wiring for the parts that live outside a node's own element: the
  /// HTML5 drag-and-drop surface (palette → canvas) and the drop target. Node
  /// drag and keys are bound per node in `_render`, because `_render` replaces
  /// the nodes wholesale.
  _wire() {
    const canvas = $("wf-canvas");
    if (!canvas || canvas.dataset.wfReady) return;
    canvas.dataset.wfReady = "1";
    canvas.addEventListener("dragover", event => {
      if (!event.dataTransfer.types.includes("application/x-camio-step")) return;
      event.preventDefault();
      event.dataTransfer.dropEffect = "copy";
      canvas.classList.add("is-dragover");
    });
    canvas.addEventListener("dragleave", () => canvas.classList.remove("is-dragover"));
    canvas.addEventListener("drop", event => {
      canvas.classList.remove("is-dragover");
      const kind = event.dataTransfer.getData("application/x-camio-step");
      if (!WF_TEMPLATES[kind]) return;
      event.preventDefault();
      const box = canvas.getBoundingClientRect();
      // Drop point lands where the pointer is, minus half a node so the node
      // centres on the cursor instead of starting at it.
      this.addStep(kind, {
        x: Math.max(0, Math.round(event.clientX - box.left + canvas.scrollLeft - WF_NODE_W / 2)),
        y: Math.max(0, Math.round(event.clientY - box.top + canvas.scrollTop - WF_NODE_H / 2))
      });
      this._status("Dropped a " + kind + " step onto the canvas");
    });
    for (const palette of document.querySelectorAll("[data-wf-palette]")) {
      palette.addEventListener("dragstart", event => {
        event.dataTransfer.setData("application/x-camio-step", palette.dataset.wfPalette);
        event.dataTransfer.effectAllowed = "copy";
      });
    }
  },
  /// Pointer drag-to-reposition for one node element. Bound per node.
  _bindNodeDrag(node, id) {
    node.addEventListener("pointerdown", event => {
      if (event.button !== 0) return;
      if (event.target.closest("button")) return; // a node action, not a drag
      const canvas = $("wf-canvas");
      const box = canvas.getBoundingClientRect();
      const startX = event.clientX, startY = event.clientY;
      const originX = node.offsetLeft, originY = node.offsetTop;
      let moved = false;
      node.setPointerCapture(event.pointerId);
      const onMove = move => {
        if (!moved && Math.abs(move.clientX - startX) + Math.abs(move.clientY - startY) < 3) return;
        moved = true;
        node.style.left = Math.max(0, originX + move.clientX - startX) + "px";
        node.style.top = Math.max(0, originY + move.clientY - startY) + "px";
        this._drawEdges(this.doc);
      };
      const onUp = () => {
        node.removeEventListener("pointermove", onMove);
        node.removeEventListener("pointerup", onUp);
        node.removeEventListener("pointercancel", onUp);
        if (!moved) return;
        this.selected = id;
        this.layout[id] = { x: node.offsetLeft, y: node.offsetTop };
        this._saveLayout();
        this._render();
        this._status("Moved step " + id + " to " + this.layout[id].x + ", " + this.layout[id].y);
      };
      node.addEventListener("pointermove", onMove);
      node.addEventListener("pointerup", onUp);
      node.addEventListener("pointercancel", onUp);
    });
  },
  /// Keyboard operation for one node element: roving tabindex navigation,
  /// Ctrl+arrows to reposition, Enter to open in the JSON, Delete to remove.
  _bindNodeKeys(node, id, index) {
    node.addEventListener("focus", () => { this.activeNode = id; });
    node.addEventListener("keydown", event => {
      const steps = (this.doc && this.doc.steps) || [];
      const at = steps.findIndex(step => step.id === id);
      if (event.key === "ArrowDown" && !event.ctrlKey && !event.metaKey && !event.shiftKey) {
        event.preventDefault();
        const next = steps[Math.min(steps.length - 1, at + 1)];
        if (next) { this.activeNode = next.id; this._render(); this._focusNode(next.id); }
        return;
      }
      if (event.key === "ArrowUp" && !event.ctrlKey && !event.metaKey && !event.shiftKey) {
        event.preventDefault();
        const prev = steps[Math.max(0, at - 1)];
        if (prev) { this.activeNode = prev.id; this._render(); this._focusNode(prev.id); }
        return;
      }
      if ((event.ctrlKey || event.metaKey) && event.key.startsWith("Arrow")) {
        event.preventDefault();
        this.moveNode(id, event.key.replace("Arrow", "").toLowerCase());
        this._focusNode(id);
        return;
      }
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        this.editNode(id);
        return;
      }
      if ((event.key === "Delete" || event.key === "Backspace") && event.target === node) {
        event.preventDefault();
        this.deleteNode(id);
        return;
      }
      if (event.key === "Escape") { this.selected = null; this._render(); return; }
    });
  },
  _focusNode(id) {
    const node = $("wf-canvas") && $("wf-canvas").querySelector('[data-wf-node="' + CSS.escape(id) + '"]');
    if (node) node.focus();
  },
  _append(step){ const doc=this.doc || this._parse(); if(!doc){ err("o_wfbuilder",new Error("the current JSON is invalid — fix it or click starter")); return; }
    doc.name=doc.name||"workflow"; doc.steps=doc.steps||[];
    doc.steps.push(Object.assign({id:this._nextId(doc,step.action.slice(0,4))},step)); this._write(doc); this._syncFromJson(); }
};

/// Debounced JSON-mirror → canvas sync, shared by the textarea listener.
const wfSync = debounce(() => S.wfbuilder._syncFromJson(), 250);
S.fuzz = {
  html: pageHead("Automate / Fuzz", "Mark insertion points with <code>§…§</code> (e.g. <code>id=§1§</code>). <b>Plan</b> previews count; <b>Run</b> executes.", '<span class="badge state-open">Active</span>')
    + '<div class="card"><div class="row"><div class="narrow"><label for="f_m">Method</label><input id="f_m" value="GET"></div>'
    + '<div class="wide"><label for="f_url">URL</label><input id="f_url" class="mono" placeholder="https://example.org/item?id=§1§"></div></div>'
    + '<label for="f_h">Headers</label><textarea id="f_h"></textarea><label for="f_b">Body</label><textarea id="f_b"></textarea>'
    + '<div class="row">'
    + '<div><label for="f_a">Attack mode</label><select id="f_a"><option>sniper</option><option>battering_ram</option><option>pitchfork</option><option>cluster_bomb</option></select></div>'
    + '<div><label for="f_p">Payload packs (comma)</label><input id="f_p" class="mono" placeholder="sqli,xss"></div>'
    + '<div><label for="f_grep">Grep-Extract (regex, optional)</label><input id="f_grep" class="mono" placeholder="token=([a-z0-9_]+)"></div>'
    + '<div><label for="f_budget">Budget</label><input id="f_budget" type="number" value="200"></div>'
    + '</div>'
    + '<label class="chk"><input type="checkbox" id="f_c"> Confirm (run the active test)</label>'
    + '<div class="toolbar"><button class="go" data-action="fuzz.plan">Plan</button><button class="ghost" data-action="fuzz.run">Run fuzz</button></div></div><div class="out" id="o_fuzz"></div>',
  approval: null,
  packs(){ return v("f_p").split(",").map(s=>s.trim()).filter(Boolean); },
  body(){ const b = {url:v("f_url"),method:v("f_m"),headers:v("f_h"),body:v("f_b"),attack:v("f_a"),payloads:this.packs(),budget:num("f_budget",200,1)}; const gp=v("f_grep").trim(); if(gp) b.grep=gp; return b; },
  async plan(){ try{const j=await api("/api/fuzz_plan",this.body());
    this.approval = j.plan_hash || null;
    out("o_fuzz",'<pre class="out">'+esc(JSON.stringify(j,null,2))+'</pre>'); }catch(e){err("o_fuzz",e);} },
  async run(){ try{const b=this.body(); b.confirm=ck("f_c"); if(this.approval) b.approval=this.approval;
    const j=await api("/api/fuzz_run",b);
    if(j.status==="confirmation_required"){ this.approval=j.plan_hash||null; out("o_fuzz",'<div class="err">'+esc(j.reason)+'</div><pre class="out">'+esc(JSON.stringify(j.plan,null,2))+'</pre>'); return; }
    if(j.status==="approval_required"){ this.approval=j.plan_hash||null; out("o_fuzz",'<div class="notice">Plan approval hash ready: <code>'+esc(j.plan_hash)+'</code>. Click <b>Run fuzz</b> again (with confirm checked) to execute.</div><pre class="out">'+esc(JSON.stringify(j.plan,null,2))+'</pre>'); return; }
    let h='<p class="hint">Sent '+j.sent+' request(s)</p>';
    const clusters = j.clusters || [];
    if (clusters.length) {
      h += '<div class="card"><h2 class="sub">Anomaly clusters (rarest first)</h2><div class="pack-samples">';
      for (const c of clusters.slice(0, 12)) {
        h += '<span class="pill mono">count=' + esc(c.count) + ' · ' + esc(c.status ?? "-") + ' · ~' + esc(c.len_bucket) + 'B' + (c.flags && c.flags.length ? ' · ' + esc(c.flags.join(",")) : '') + '</span>';
      }
      h += '</div></div>';
    }
    const greps = Array.isArray(j.grep) ? j.grep : null;
    h+='<div class="tablewrap"><table><thead><tr><th>Code</th><th>Len</th><th>Flags</th>' + (greps ? '<th>Grep</th>' : '') + '<th>Payload</th></tr></thead><tbody>';
    (j.results||[]).forEach((r, idx) => { h+='<tr><td><span class="code" data-status="'+esc(r.status)+'">'+esc(r.status??"-")+'</span></td><td class="mono">'+esc(r.body_len??"-")+'</td><td>'+(r.flags||[]).map(f=>'<span class="pill">'+esc(f)+'</span>').join("")+'</td>' + (greps ? '<td class="mono">'+esc(greps[idx] || "—")+'</td>' : '') + '<td class="mono">'+esc((r.payloads||[]).join(" | "))+'</td></tr>'; });
    out("o_fuzz",h+'</tbody></table></div>'); S.history.result=null; S.query.result=null; }catch(e){err("o_fuzz",e);} }
};

S.convert = {
  html: pageHead("Convert", 'Pipeline runs left→right, e.g. <code>base64,gzip</code> or <code>base64-decode</code>. <span id="tx_hint"></span>')
    + '<div class="card"><label for="cv_in">Input</label><textarea id="cv_in" class="tall"></textarea>'
    + '<div class="row"><div class="grow"><label for="cv_steps">Steps (comma-separated)</label><input id="cv_steps" class="mono" placeholder="base64"></div>'
    + '<div class="btn-row-end"><button class="go" data-action="convert.run">Apply pipeline</button></div></div></div><div class="out" id="o_convert"></div>',
  enter(){ if(meta && $("tx_hint")) output("tx_hint", "Available: " + meta.transforms.join(", ")); },
  async run(){ try{const j=await api("/api/convert",{input:v("cv_in"),steps:v("cv_steps")});
    out("o_convert",'<div class="card"><p class="hint">'+j.output_len+' bytes · '+esc(j.steps.join(" → "))+'</p><label>Text output</label><pre class="out">'+esc(j.output_text)+'</pre><label>Hex output</label><pre class="out">'+esc(j.output_hex)+'</pre></div>'); }catch(e){err("o_convert",e);} }
};

/* F08 — the shared binary editor. It edits raw bytes, and every import/export
   goes through `/api/convert` (the same transform pipeline the CLI, the MCP
   server and F12 workflows use), so what it shows and what Camio sends are the
   same bytes by construction, not by a second code path. */
S.hexeditor = {
  html: pageHead("Hex editor", "A two-pane hex + ASCII editor for binary message bodies. Load and export through the shared <code>/api/convert</code> transforms (<code>hex</code>, <code>base64</code>) — the same pipeline the CLI and workflows use. Use <b>Send to Repeater</b> to carry the bytes into a request.")
    + '<div class="card"><div class="hex-toolbar">'
    + button("Load hex", 'data-action="hexeditor.loadHex"', "ghost small")
    + button("Load base64", 'data-action="hexeditor.loadBase64"', "ghost small")
    + button("Export hex", 'data-action="hexeditor.exportHex"')
    + button("Export base64", 'data-action="hexeditor.exportBase64"')
    + '<span class="spacer"></span>'
    + button("Copy hex", 'data-action="hexeditor.copyHex"', "ghost small")
    + button("Copy as text", 'data-action="hexeditor.copyText"', "ghost small")
    + button("Send to Repeater", 'data-action="hexeditor.toRepeater"', "go small")
    + "</div>"
    + '<div id="hex-editor-host"></div>'
    + '<p class="hex-status" id="hex-editor-status" role="status" aria-live="polite"></p>'
    + '<p class="hint" id="hex-editor-help">Keyboard: <kbd>Tab</kbd> between the hex and ASCII panes · <kbd>0</kbd>–<kbd>9</kbd>/<kbd>a</kbd>–<kbd>f</kbd> set a nibble · typing in the ASCII pane writes that character\'s bytes · arrows move the cursor (<kbd>Shift</kbd> extends the selection, <kbd>Ctrl</kbd>+arrows move a whole byte) · <kbd>Home</kbd>/<kbd>End</kbd> jump the row · <kbd>Backspace</kbd>/<kbd>Delete</kbd> remove · <kbd>Insert</kbd> inserts · <kbd>Ctrl</kbd>+<kbd>C</kbd> copies the selection.</p>'
    + "</div>"
    + '<div class="card"><label for="hx_in">Paste hex or base64 to load</label>'
    + '<textarea id="hx_in" rows="4" class="mono" spellcheck="false" placeholder="64 65 6c 6c 6f   (hex — spaces and newlines are ignored)"></textarea>'
    + '<p class="hint">Loading runs the text through the server transform, so the bytes you get are the bytes Camio\'s own decoder produces.</p>'
    + '<div class="out" id="o_hexeditor"></div></div>',
  editor: null,
  enter() {
    if (!this.editor) {
      this.editor = hexEditor($("hex-editor-host"), { bytes: utf8Of("Hello, Camio"), label: "message" });
      this.editor.status($("hex-editor-status"));
    }
    this.editor.focus("hex");
  },
  bytes() { return this.editor ? this.editor.bytes : new Uint8Array(0); },
  async loadHex() {
    try {
      const j = await api("/api/convert", { input: v("hx_in"), steps: "hex-decode" });
      const bytes = bytesFromHex(j.output_hex);
      this.editor.set(bytes);
      out("o_hexeditor", '<p class="hint">Loaded ' + bytes.length.toLocaleString() + " byte(s) through hex-decode (server round-trip: " + esc(j.steps.join(" → ")) + ").</p>");
      announce("Loaded " + bytes.length + " bytes from hex");
    } catch (e) { err("o_hexeditor", e); }
  },
  async loadBase64() {
    try {
      const j = await api("/api/convert", { input: v("hx_in").trim(), steps: "base64-decode" });
      const bytes = bytesFromHex(j.output_hex);
      this.editor.set(bytes);
      out("o_hexeditor", '<p class="hint">Loaded ' + bytes.length.toLocaleString() + " byte(s) through base64-decode.</p>");
      announce("Loaded " + bytes.length + " bytes from base64");
    } catch (e) { err("o_hexeditor", e); }
  },
  async exportHex() {
    try {
      // A byte-level round-trip through the shared pipeline: the hex goes in,
      // the server decodes it to bytes and re-encodes it, and the output has to
      // match what the editor holds. (Encoding the *text* with a bare `hex`
      // step would only prove the transform runs, not that the bytes agree —
      // so this composes hex-decode + hex.) The server emits no separators, so
      // both sides are compared without them.
      const hex = hexOf(this.bytes()).replace(/\s+/g, "");
      const j = await api("/api/convert", { input: hex, steps: "hex-decode,hex" });
      const back = String(j.output_text || "").replace(/\s+/g, "");
      const verdict = back === hex
        ? "byte-identical round-trip"
        : "MISMATCH — the server decoded these bytes differently; do not trust the export";
      out("o_hexeditor", '<div class="card"><p class="hint">' + this.bytes().length.toLocaleString() + " byte(s) · " + esc(j.steps.join(" → ")) + " · " + esc(verdict) + "</p>"
        + '<label for="hx_out">Hex</label><textarea id="hx_out" rows="6" class="mono" spellcheck="false">' + esc(j.output_text) + "</textarea>"
        + '<div class="toolbar"><button class="ghost small" data-action="hexeditor.copyOut">Copy hex</button></div></div>');
    } catch (e) { err("o_hexeditor", e); }
  },
  async exportBase64() {
    try {
      const j = await api("/api/convert", { input: hexOf(this.bytes()), steps: "hex-decode,base64" });
      out("o_hexeditor", '<div class="card"><p class="hint">' + this.bytes().length.toLocaleString() + " byte(s) · " + esc(j.steps.join(" → ")) + "</p>"
        + '<label for="hx_out">Base64</label><textarea id="hx_out" rows="6" class="mono" spellcheck="false">' + esc(j.output_text) + "</textarea>"
        + '<div class="toolbar"><button class="ghost small" data-action="hexeditor.copyOut">Copy output</button></div></div>');
    } catch (e) { err("o_hexeditor", e); }
  },
  copyHex() { copyText(hexOf(this.bytes()), null); },
  copyText() { copyText(textOf(this.bytes()), null); },
  copyOut() { copyText(v("hx_out"), null); },
  toRepeater() {
    const bytes = this.bytes();
    if (!isUtf8(bytes)) {
      out("o_hexeditor", '<p class="notice-inline" role="alert">These bytes are not valid UTF-8, and a request body travels as text: '
        + "the U+FFFD replacement characters shown in the Repeater are what will be sent, not these bytes. "
        + "Send the payload URL- or base64-encoded if the target needs the exact bytes.</p>");
    }
    // The Repeater section must exist before the tab is loaded into it, or the
    // body-editor hand-off has no DOM to land in.
    show("replay");
    S.replay.openHex(bytes);
  }
};

S.jwt = {
  html: pageHead("JWT", "Decode header and payload locally, or audit the token for common weaknesses (jwt_tool-style). Decoding never verifies a signature.")
    + '<div class="card"><label for="jw_t">Token</label><textarea id="jw_t" placeholder="eyJhbGciOi..."></textarea>'
    + '<label for="jw_wordlist">Secret candidates (one per line, optional)</label>'
    + '<textarea id="jw_wordlist" rows="3" class="mono" placeholder="secret&#10;your-256-bit-secret"></textarea>'
    + '<p class="hint">Offline HMAC secret-guessing against your list, plus a built-in list of common defaults. A hit means the token is forgeable.</p>'
    + '<div class="toolbar"><button class="go" data-action="jwt.run">Decode token</button>'
    + '<button data-action="jwt.analyze">Audit for weaknesses</button></div></div><div class="out" id="o_jwt"></div>',
  async run(){ try{const j=await api("/api/jwt",{token:v("jw_t").trim()});
    out("o_jwt",'<div class="split-pane"><div class="pane-box"><h2 class="sub">Header</h2><pre class="out">'+esc(j.header)+'</pre></div><div class="pane-box"><h2 class="sub">Payload <span class="badge state-open">Unverified</span></h2><pre class="out">'+esc(j.payload)+'</pre></div></div>'); }catch(e){err("o_jwt",e);} },
  async analyze(){
    const j = await api("/api/jwt",{op:"analyze",token:v("jw_t").trim(),wordlist:v("jw_wordlist")||undefined});
    let h = '<p class="statusline">Algorithm <b class="mono">'+esc(j.alg||"—")+'</b> · '
      + esc(j.note||"")+'</p>';
    if (j.cracked_secret) h += '<p class="err">HMAC secret <b class="mono">'+esc(j.cracked_secret)+'</b> verified this signature — the token is forgeable.</p>';
    const issues = j.issues || [];
    h += issues.length ? '<div class="tablewrap"><table><thead><tr><th>Severity</th><th>Weakness</th><th>Detail</th></tr></thead><tbody>'
      + issues.map(i=>'<tr><td><span class="pill '+sevClass(String(i.severity).toLowerCase())+'">'+esc(i.severity)+'</span></td><td>'+esc(i.title)+'</td><td>'+esc(i.detail)+'</td></tr>').join("")
      + '</tbody></table></div>' : '<p class="ok">No weaknesses found from this analysis.</p>';
    h += '<div class="split-pane"><div class="pane-box"><h2 class="sub">Header</h2><pre class="out">'+esc(j.header)+'</pre></div><div class="pane-box"><h2 class="sub">Payload</h2><pre class="out">'+esc(j.payload)+'</pre></div></div>';
    out("o_jwt", h);
  }
};

S.sequencer = {
  html: pageHead("Sequencer", "Entropy estimate for session tokens (one per line). Statistical estimate, not a proof.")
    + '<div class="card"><label for="sq_t">Token samples</label><textarea id="sq_t" class="tall" placeholder="Paste one token per line…"></textarea>'
    + '<div class="toolbar"><button class="go" data-action="sequencer.run">Analyze entropy</button></div></div>'
    + '<pre class="out" id="o_sequencer" hidden></pre>',
  async run(){ try{
    const j=await api("/api/sequencer",{text:v("sq_t")});
    $("o_sequencer").hidden = false;
    out("o_sequencer",esc(JSON.stringify(j,null,2)));
  }catch(e){ $("o_sequencer").hidden = false; err("o_sequencer",e); } }
};

/// The host a stored rule expression names, so a rule row can offer "test now".
///
/// The normalizer emits more shapes than one: `req.host.eq:"h"`, a subdomain
/// pair `(req.host.eq:"h" OR req.host.like:"%.h")`, and a port-qualified
/// `(req.host.eq:"127.0.0.1" AND req.port.eq:8080)`. Matching only the bare
/// shape would silently hide the button on exactly the rules the Scope surface
/// just created — the ones the operator most wants to act on. Anything that is
/// not a single host (a CIDR, a path predicate) yields "" and no button, rather
/// than guessing a host the rule was not about.
function hostFromRule(expression) {
  const found = /req\.host\.(?:eq|cont|like)\s*:\s*"([^"\\]+)"/.exec(String(expression || ""));
  return found ? found[1].replace(/^%\./, "").replace(/^\./, "") : "";
}

/// A browsable URL for a target or rule expression, so a sweep has something to
/// send that is the site the operator meant. The rule's host is what matters:
/// `req.host.cont:"golecloud.co.za"` and `golecloud.co.za/app` are the same
/// target to a person.
function urlOfTarget(expression) {
  const host = hostFromRule(expression);
  if (host) return "https://" + host + "/";
  const text = String(expression || "").trim().replace(/^\/\//, "https://");
  if (/^https?:\/\//i.test(text)) return text;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) return "";
  return text ? "https://" + text + "/" : "";
}

/// The URL a target an operator *typed* should be assessed at. A pasted URL
/// keeps its scheme — `http://127.0.0.1:7781/` must not be silently upgraded to
/// https, which would answer nothing and read as "the sweep found nothing" —
/// while a bare host is left to the seed URLs the normalizer derived.
function urlOfTypedTarget(typed) {
  const text = String(typed || "").trim().replace(/^\/\//, "https://");
  return /^https?:\/\//i.test(text) ? text : "";
}

S.scope = {
  html: pageHead("Scope", "The one shared scope path. Rules set here are persisted in the workspace database and in force for the very next request — no restart — and every active action checks the same live scope. The SSRF/safety guard runs first and always wins.")
    + '<div class="notice"><b>Scope is live and persisted.</b> Rules added here take effect immediately for Repeater, Fuzz, Full assessment, Quick check, CI scan, Active scan, Crawl, Retest, Integrations, and the proxy. Lab posture is carried per rule: an include may open private/link-local hosts for that rule only, and <code>169.254.169.254</code> / <code>fe80::/10</code> stay blocked unless a rule explicitly asks for metadata.</div>'
    + '<div class="card"><h2 class="sub">Add a target</h2>'
    + '<label for="sp_target">Target host or URL (paste it as you have it)</label>'
    + '<input id="sp_target" class="mono" placeholder="golecloud.co.za  or  https://golecloud.co.za/app" autocomplete="off" spellcheck="false">'
    + '<div class="row"><div class="grow"><label class="chk"><input type="checkbox" id="sp_subs" checked> Match subdomains too (<code>golecloud.co.za</code> also covers <code>app.golecloud.co.za</code>)</label></div>'
    + '<div class="narrow"><label for="sp_mode">Kind</label><select id="sp_mode" aria-label="Rule mode"><option value="include">include</option><option value="exclude">exclude</option></select></div></div>'
    + '<div class="chk-stack">'
    + '<label class="chk"><input type="checkbox" id="sp_lab"> Allow private/loopback targets for this rule (lab mode)</label>'
    + '<label class="chk"><input type="checkbox" id="sp_meta"> Allow link-local / cloud metadata (<code>169.254.169.254</code>, <code>fe80::/10</code>)</label>'
    + '</div>'
    + '<details class="adv"><summary>Write the rule as CamioQL instead</summary>'
    + '<label for="sp_new">CamioQL expression</label>'
    + '<div class="row"><div class="grow"><input id="sp_new" class="mono" placeholder=\'req.host.cont:"target.example.com"\'></div>'
    + '<button data-action="scope.add" class="go">Add rule</button></div>'
    + '<p class="hint">A CamioQL expression the rule matches, e.g. <code>req.host.eq:"a.test"</code>. Exclude always wins over include. Adding a target above writes the matching rule for you.</p></details>'
    + '<div class="toolbar"><button class="go" data-action="scope.addTarget">Add target to scope & test it</button></div>'
    + '<div class="out" id="o_scope_add" role="status" aria-live="polite"></div></div>'
    + '<div class="card"><h2 class="sub">Execution policy</h2><div id="o_policy"></div>'
    + '<p class="hint">Active testing must be on for this workspace before probes are sent. It is seeded from your launch flags or <code>camio.toml</code>; you can turn it on here without restarting.</p></div>'
    + '<div class="toolbar"><button data-action="scope.reload">Refresh rules</button><span class="grow"></span><span class="hint" id="sp_count"></span></div>'
    + '<div class="out" id="o_rules"></div>'
    + '<div class="card"><label for="sp_url">Check a URL against the rules in force</label>'
    + '<div class="row"><div class="grow"><input id="sp_url" class="mono" placeholder="https://example.org/"></div>'
    + '<div class="btn-row-end"><button class="go" data-action="scope.run">Check scope</button></div></div></div><div class="out" id="o_scope"></div>',
  async enter(){
    try{ await this.reload(); }catch(e){err("o_rules",e);}
    try{ await this.policy(); }catch(e){ err("o_policy", e); }
  },
  async reload(){
    const j = await api("/api/scope_rules", {op:"list"});
    let h = "";
    const rules = j.rules || [];
    if(!rules.length){
      h = '<p class="hint">No rules yet. Add a target above to define what Camio may actively test, or leave it empty for Burp-style default-allow passive use.</p>';
    } else {
      h = '<div class="tablewrap"><table class="tbl"><thead><tr><th>id</th><th>kind</th>'
        + '<th>expression</th><th>lab posture</th><th>state</th><th>action</th></tr></thead><tbody>';
      for(const r of rules){
        const lab = [];
        if(r.allow_private) lab.push("private");
        if(r.allow_metadata) lab.push("metadata");
        const disabled = r.enable === false;
        const host = hostFromRule(r.expression);
        h += '<tr'+(disabled?' class="muted"':"")+'><td>'+esc(r.id)+'</td>'
          + '<td><span class="badge '+(r.include?"ok":"bad")+'">'+(r.include?"include":"exclude")+'</span></td>'
          + '<td class="mono">'+esc(r.expression)+'</td>'
          + '<td>'+(lab.length?lab.map(l=>'<span class="pill">'+esc(l)+'</span>').join(" "):'<span class="hint">none</span>')+'</td>'
          + '<td>'+(disabled?'<span class="badge muted">disabled</span>':'<span class="badge ok">enabled</span>')+'</td>'
          + '<td>'+(r.include&&host?'<button class="link" data-test-rule="'+esc(r.id)+'" data-test-url="'+esc("https://"+host+"/")+'">test now</button> ':"")
          + '<button class="link" data-toggle-scope="'+esc(r.id)+'" data-toggle-enable="'+esc(disabled?"true":"false")+'">'+(disabled?"enable":"disable")+'</button> '
          + '<button class="link" data-remove-scope="'+esc(r.id)+'">remove</button></td></tr>';
      }
      h += '</tbody></table></div>';
      if(rules.some(r=>r.include)) h += '<p class="hint">“Test now” runs a full assessment of that host: recon, active checks, a crawl of the site, and optional fuzzing.</p>';
    }
    out("o_rules", h);
    $("sp_count").textContent = rules.length + " / " + (j.max_rules ?? "?") + " rules (" + (j.store || "store") + ")";
    return j;
  },
  /// The execution posture in force, plus the one switch that matters. This is
  /// the same control the desktop app's Scope surface has; without it a GUI
  /// launched without `--allow-active` could only ever refuse active work.
  async policy(){
    const j = await api("policy", undefined);
    const on = j.allow_active === true;
    out("o_policy",
      '<p class="statusline">Active testing <span class="badge '+(on?"ok":"bad")+'">'+(on?"on":"off")+'</span>'
      + (j.require_confirmation?" · per-run confirmation required":"")+'</p>'
      + (on
        ? '<p class="hint">'+esc(j.note||"")+'</p>'
        : '<div class="toolbar"><button class="go" data-action="scope.allowActive">Turn active testing on</button></div>'
          + '<p class="hint">'+esc(j.note||"")+' Turning it on lets confirmed, in-scope probes leave this machine — only do it for a target you are authorized to test.</p>'));
    return j;
  },
  async allowActive(){
    const j = await api("policy", {op:"set", allow_active:true});
    const msg = '<p class="ok">Active testing is on for this workspace. Run the assessment again to start the sweep.</p>';
    // Write where the operator is standing: this button is offered from the
    // Scope surface *and* from the assessment's "active testing is off"
    // refusal, and a confirmation rendered somewhere they cannot see is not a
    // confirmation.
    if (current === "assessment") out("o_assessment", ($("o_assessment").innerHTML || "") + msg);
    else out("o_scope_add", msg);
    if ($("o_policy")) await this.policy();
    return j;
  },
  /// The one-click entry point: add the target, then test it.
  ///
  /// Auto-starting is the whole point — an operator who has just typed a
  /// hostname should not have to know that the next three clicks are on three
  /// other surfaces. The authorization that makes that safe is the one they
  /// just gave: the target is now in scope, and every probe is re-decided
  /// against the live scope mid-sweep, plus the workspace's active-testing
  /// posture. The server normalizes the input (domain, wildcard, IP, CIDR, URL,
  /// or CamioQL) so this form and the desktop app's cannot disagree about what
  /// `golecloud.co.za` means.
  async addTarget(){
    const target = v("sp_target").trim();
    if(!target){ err("o_scope_add","Enter a target host or URL, e.g. golecloud.co.za."); return; }
    const include = $("sp_mode").value !== "exclude";
    let added;
    try{
      added = await api("/api/scope_rules", {
        op: "add_target",
        target,
        include,
        include_subdomains: ck("sp_subs"),
        enable: true,
        allow_private: ck("sp_lab"),
        allow_metadata: ck("sp_meta"),
      });
    }catch(e){ err("o_scope_add", e); return; }
    await this.reload();
    const rule = added.added || {};
    const expression = rule.expression || target;
    if(!rule.include){
      out("o_scope_add", '<p class="ok">'+esc(expression)+' is excluded — Camio will not test it.</p>');
      return;
    }
    const seeds = added.seed_urls || [];
    // A pasted URL keeps its scheme (http://127.0.0.1:7781 must not become
    // https); a bare host takes the https seed the normalizer derived.
    const url = urlOfTypedTarget(target) || seeds[0] || urlOfTarget(expression);
    out("o_scope_add",
      '<p class="ok"><span class="mono">'+esc(expression)+'</span> is in scope and in force. Testing it now…</p>'
      + '<div class="statusline" role="status">Recon, every active check, and a crawl of the site — findings land in triage as they are confirmed.</div>');
    show("assessment", {push:false});
    await S.assessment.run(url, {fromScope:true});
  },
  async add(){
    const expr = v("sp_new").trim();
    if(!expr){ err("o_rules","Enter a CamioQL expression the rule should match."); return; }
    const include = $("sp_mode").value !== "exclude";
    await api("/api/scope_rules", {
      op: "add",
      expression: expr,
      include,
      enable: true,
      allow_private: ck("sp_lab"),
      allow_metadata: ck("sp_meta"),
    });
    out("o_rules", '<p class="ok">Rule '+esc(expr)+' added and in force.</p>');
    await this.reload();
  },
  async toggle(id, enable){
    await api("/api/scope_rules", {op:"toggle", id:Number(id), enable:Boolean(enable)});
    await this.reload();
  },
  async remove(id){
    await api("/api/scope_rules", {op:"remove", id:Number(id)});
    await this.reload();
  },
  async run(){
    const url = v("sp_url").trim();
    if(!url){ err("o_scope","Enter the URL to check."); return; }
    try{
      const j=await api("/api/scope",{url});
      const cls = j.decision==="in_scope"?"ok":"bad";
      const why = {blocked:"Blocked by the SSRF/safety guard — loopback, private or link-local destinations need allow_private, and 169.254.169.254 / fe80::/10 need allow_metadata.",
        out_of_scope:"Out of scope — no include rule covers this host. Active actions against it will be refused until you add one.",
        in_scope:"In scope. This host is covered by an include rule and may receive active testing."}[j.decision] || "";
      out("o_scope",'<div class="card"><p class="statusline"><span class="mono">'+esc(j.url)+'</span> → <span class="badge '+cls+'">'+esc(j.decision)+'</span></p>'
        + (why?'<p class="hint">'+esc(why)+'</p>':'')+'</div>');
    }catch(e){err("o_scope",e);}
  }
};

S.matchreplace = {
  html: pageHead("Match &amp; Replace", "Preview request rewrite rules (<code>PART|FIND|REPLACE</code>) against a request before sending, and apply the rewritten request directly into Repeater.")
    + '<div class="card"><div class="row"><div class="narrow"><label for="mr_m">Method</label><input id="mr_m" value="GET"></div>'
    + '<div class="wide"><label for="mr_url">URL</label><input id="mr_url" class="mono" placeholder="https://example.org/api/v1/items"></div></div>'
    + '<label for="mr_h">Headers (Name: Value)</label><textarea id="mr_h" rows="3" class="mono" placeholder="User-Agent: curl/8.0"></textarea>'
    + '<label for="mr_b">Body</label><textarea id="mr_b" rows="3" class="mono"></textarea>'
    + '<div class="row"><div class="narrow"><label for="mr_part">Part</label><select id="mr_part"><option value="url">url</option><option value="method">method</option><option value="body">body</option><option value="header">header</option></select></div>'
    + '<div class="narrow"><label for="mr_hdr">Header name (if header)</label><input id="mr_hdr" class="mono" placeholder="X-Test"></div>'
    + '<div class="grow"><label for="mr_find">Find</label><input id="mr_find" class="mono"></div>'
    + '<div class="grow"><label for="mr_rep">Replace</label><input id="mr_rep" class="mono"></div></div>'
    + '<div class="toolbar"><button class="go" data-action="matchreplace.run">Preview rewrite</button>'
    + '<button class="ghost" data-action="matchreplace.toRepeater">Apply &amp; send to Repeater</button></div></div><div class="out" id="o_matchreplace"></div>',
  _last: null,
  _ruleSpec() {
    const part = v("mr_part");
    const target = part === "header" ? ("header=" + v("mr_hdr").trim()) : part;
    return target + "|" + v("mr_find") + "|" + v("mr_rep");
  },
  async run(){
    try {
      const j = await api("/api/match_replace", {
        method: v("mr_m"), url: v("mr_url"), headers: v("mr_h"), body: v("mr_b"),
        rewrites: this._ruleSpec()
      });
      this._last = j.request || null;
      out("o_matchreplace", '<div class="card"><p class="hint">Applied <b>' + esc(j.applied) + "</b> rule(s)</p>"
        + '<div class="split-pane"><div class="pane-box"><h2 class="sub">Before</h2><pre class="out mono">' + esc(j.before || "") + "</pre></div>"
        + '<div class="pane-box"><h2 class="sub">After</h2><pre class="out mono">' + esc(j.after || "") + "</pre></div></div></div>");
    } catch (e) { err("o_matchreplace", e); }
  },
  async toRepeater(){
    if (!this._last) await this.run();
    if (!this._last) return;
    S.replay.newTab({
      title: this._last.method + " rewritten",
      method: this._last.method,
      url: this._last.url,
      headers: this._last.headers,
      body: this._last.body
    });
    show("replay");
  }
};

S.payloads = {
  html: pageHead("Payloads", "Browse the built-in packs and the full payload database. For authorized testing only.", '<span class="badge state-completed">Reference</span>')
    + '<div class="toolbar"><button class="go" data-action="payloads.run">Load payloads</button></div><div class="out" id="o_payloads"></div>'
    + '<div class="card"><label for="pl_category">Browse a database category</label>'
    + '<div class="row"><div class="grow"><input id="pl_category" class="mono" list="pl-cats" placeholder="sqli"></div>'
    + '<datalist id="pl-cats"></datalist>'
    + '<div class="narrow"><label for="pl_limit">Max shown</label><input id="pl_limit" type="number" value="200" min="1" max="2000"></div>'
    + '<div class="btn-row-end"><button class="go" data-action="payloads.category">Show contents</button></div></div></div><div class="out" id="o_payload_category"></div>',
  async run(){ try{
    const j=await api("/api/payloads",{});
    let h='<div class="pack-grid">';
    for(const p of j.packs){
      h+='<div class="pack-card"><div class="pack-card-head"><strong>'+esc(p.name)+'</strong><span class="badge">'+esc(p.size)+' items</span></div>'
        +'<div class="pack-samples">'+(p.sample||[]).map(s=>'<span class="pill mono">'+esc(s)+'</span>').join("")+'</div></div>';
    }
    // The database catalogue, with each category's size so an operator can pick
    // one without opening it first.
    const cats = j.categories || [];
    h += '</div><h2 class="sub">Payload database</h2><p class="hint">'+esc(j.category_count)+' categor'
      + (j.category_count===1?"y":"ies")+' · '+Number(j.db_payloads||0).toLocaleString()+' base payload(s)</p><div class="pack-grid">';
    for(const c of cats){
      h+='<div class="pack-card"><div class="pack-card-head"><strong>'+esc(c.name)+'</strong><span class="badge">'+esc(c.size)+' items</span></div>'
        +'<div class="pack-samples">'+(c.sample||[]).map(s=>'<span class="pill mono">'+esc(s)+'</span>').join("")+'</div>'
        +'<div class="toolbar"><button class="ghost small" data-payload-cat="'+esc(c.name)+'">Show all</button></div></div>';
    }
    out("o_payloads",h+'</div>');
    const list=$("pl-cats");
    if(list) list.innerHTML = cats.map(c=>'<option value="'+esc(c.name)+'"></option>').join("");
  }catch(e){err("o_payloads",e);} },
  async category(){
    const name=v("pl_category").trim();
    if(!name){ err("o_payload_category","Enter a category name."); return; }
    const j=await api("/api/payloads",{category:name,limit:num("pl_limit",200,1,2000)});
    if(j.unknown_category){ err("o_payload_category",new Error("No category named "+name+".")); return; }
    let h='<p class="hint">'+esc(name)+' · '+esc(j.category_size)+' payload(s)'
      +(j.truncated?' (showing the first '+esc(j.returned)+')':'')+'</p>';
    h+='<div class="toolbar"><button class="ghost" data-action="payloads.copy">Copy all shown</button></div>';
    h+='<pre class="out mono pre-scroll">'+(j.payloads||[]).map(esc).join("\n")+'</pre>';
    out("o_payload_category",h);
  },
  async copy(){
    const pre = $("o_payload_category")?.querySelector("pre");
    if (!pre) { err("o_payload_category", new Error("Load a category first.")); return; }
    try { await navigator.clipboard.writeText(pre.textContent || ""); announce("Copied the payload list."); }
    catch (_) { err("o_payload_category", new Error("The clipboard is unavailable; select the text and copy it.")); }
  },
};

S.surface = {
  html: pageHead("Attack surface, Recon &amp; Clickjacking", "Fuse tech + WAF + takeover recon from a stored exchange, or generate a local Clickjacking PoC checking X-Frame-Options and CSP frame-ancestors.", '<span class="badge state-completed">Passive</span>')
    + '<div class="card"><label for="as_q">CamioQL filter (optional — analyzes the newest matching exchange)</label>'
    + '<div class="row"><div class="grow"><input id="as_q" class="mono" list="query-examples" placeholder=\'req.host.cont:"example.com"\'></div>'
    + '<div class="btn-row-end"><button class="go" data-action="surface.run">Analyze surface</button>'
    + '<button class="ghost" data-action="surface.reconReport">Raw recon report</button></div></div></div><div class="out" id="o_surface"></div>'
    + '<div class="card"><h2 class="sub">Clickjacking Framing Check &amp; PoC (F23)</h2>'
    + '<div class="row"><div class="grow"><label for="cj_target">Exchange ID or Target URL</label><input id="cj_target" class="mono" placeholder="12 or https://target.example/account"></div>'
    + '<div class="grow"><label for="cj_label">Decoy button text</label><input id="cj_label" value="Confirm Action"></div>'
    + '<div class="btn-row-end"><button class="go" data-action="surface.clickjack">Generate Clickjacking PoC</button></div></div>'
    + '<div class="out" id="o_clickjack"></div></div>',
  _lastPoc: null,
  async run(){ try{const j=await api("/api/attack_surface",{query:v("as_q")});
    let h='<div class="card"><p class="hint">Host: <b>'+esc(j.host||"—")+'</b></p>';
    if(j.technologies.length){ h+='<p><b>Detected stack</b><br>'+j.technologies.map(t=>'<span class="pill mono">'+esc(t.name)+(t.version?' '+esc(t.version):'')+(t.implied?' (implied)':'')+'</span>').join(" ")+'</p>'; } else h+='<p class="hint">No technologies fingerprinted.</p>';
    if(j.wafs.length) h+='<p><b>WAF/CDN:</b> '+j.wafs.map(esc).join(", ")+'</p>';
    if(j.takeover_candidate) h+='<p><span class="badge bad">Takeover candidate: '+esc(j.takeover_candidate)+'</span></p>';
    h+='<p><b>Suggested payload categories</b><br>'+(j.suggested_payload_categories||[]).map(c=>'<span class="pill mono">'+esc(c)+'</span>').join(" ")+'</p>';
    if((j.suggested_evasion_encodings||[]).length) h+='<p><b>Evasion encodings</b> (WAF present)<br>'+j.suggested_evasion_encodings.map(e=>'<span class="pill mono">'+esc(e)+'</span>').join(" ")+'</p>';
    if(j.suggested_scope_rule) h+='<p><b>Scope rule:</b> <code>'+esc(j.suggested_scope_rule)+'</code></p>';
    h+=(j.notes||[]).map(n=>'<p class="hint">'+esc(n)+'</p>').join("")+'</div>';
    out("o_surface",h); }catch(e){err("o_surface",e);} },
  async reconReport(){ try{
    const j = await api("recon", { query: v("as_q") });
    out("o_surface", '<p class="hint">Newest matching exchange recon report</p><pre class="out mono">' + esc(j.report || "(empty report)") + "</pre>");
  }catch(e){err("o_surface",e);} },
  async clickjack(){ try{
    const raw = v("cj_target").trim();
    if(!raw){ err("o_clickjack", new Error("Enter an exchange ID or target URL.")); return; }
    const payload = /^\d+$/.test(raw) ? { exchange_id: Number(raw), label: v("cj_label") } : { url: raw, label: v("cj_label") };
    const j = await api("/api/clickjack_poc", payload);
    this._lastPoc = j.poc_html || "";
    const p = j.posture || {};
    const cls = p.verdict === "framable" ? "bad" : p.verdict === "protected" ? "ok" : "warn";
    out("o_clickjack", '<div class="card"><p class="statusline"><span class="mono">'+esc(p.target_url)+'</span> → <span class="badge '+cls+'">'+esc(p.verdict)+'</span></p>'
      + '<p class="hint">'+esc(p.reason)+'</p>'
      + '<div class="toolbar"><button class="go small" data-action="surface.downloadPoc">Download clickjack-poc.html</button></div>'
      + '<details><summary>PoC HTML</summary><pre class="out mono">'+esc(j.poc_html)+'</pre></details></div>');
  }catch(e){err("o_clickjack",e);} },
  downloadPoc(){ if(this._lastPoc) download("clickjack-poc.html", this._lastPoc); }
};

S.report = {
  html: pageHead("Report export", "Export technical documentation reports locally or generate executive PDFs via <code>camio-pro</code>.")
    + '<div class="split-pane">'
    + '<div class="pane-box">'
    + '<h2 class="sub"><span>Docs &amp; Technical Reports</span><span class="badge state-confirmed">Free · Open Source</span></h2>'
    + '<p class="hint">Export technical reports in Markdown (<code>.md</code>), JSON, HTML, or SARIF locally.</p>'
    + '<div class="row"><div><label for="rp_format">Format</label><select id="rp_format"><option value="markdown">Markdown (.md)</option><option value="json">JSON</option><option value="html">HTML</option><option value="sarif">SARIF</option></select></div>'
    + '<div><label for="rp_status">Status</label><select id="rp_status">' + stateOptions("", true) + '</select></div>'
    + '<div><label for="rp_failon">Gate on severity (CI --fail-on)</label><select id="rp_failon"><option value="">no floor</option><option value="info">Info</option><option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option><option value="critical">Critical</option></select></div></div>'
    + '<div class="toolbar"><button class="go" data-action="report.run">Build report</button> <button class="ghost" data-action="report.download">Download</button></div>'
    + '<div class="out" id="o_report"></div>'
    + '</div>'
    + '<div class="pane-box">'
    + '<h2 class="sub"><span>Management PDF Report</span><span class="badge pro">Pro · Licensed</span></h2>'
    + '<p class="hint">Executive risk posture, attack-chain impact narratives, and prioritized remediation PDF via <code>camio-pro</code>.</p>'
    + '<div id="pro-license-status" class="statusline">Checking camio-pro status…</div>'
    + '<label for="rp_license">License key (optional if CAMIO_PRO_LICENSE / ~/.config/camio/license.key is set)</label>'
    + '<input id="rp_license" class="mono" placeholder="CAMIO-PRO.…">'
    + '<label for="rp_exec_note">Executive note (optional)</label>'
    + '<textarea id="rp_exec_note" rows="3" placeholder="Assessment scope &amp; executive takeaways…"></textarea>'
    + '<div class="toolbar"><button class="go" data-action="report.pdf">Export Management PDF</button><button class="ghost" data-action="report.checkPro">Check license</button></div>'
    + '<div class="out" id="o_report_pdf"></div>'
    + '</div>'
    + '</div>',
  last:null,
  async enter(){ await this.checkPro(); },
  async checkPro(){
    try{
      const j=await api("/api/pro_status",{license_key:v("rp_license")||null});
      output("pro-license-status", j.licensed ? ("Licensed to " + (j.licensee||"Pro") + " · " + (j.entitlements||[]).join(", ")) : (j.note || "Not licensed"));
    }catch(e){ output("pro-license-status", e.message || String(e)); }
  },
  async run(){ const fmt=v("rp_format"); const fail=v("rp_failon"); const j=await api("/api/report",{format:fmt,status:v("rp_status"),fail_on:fail||undefined});
    this.last={text:j.report,format:fmt};
    // The gate status is what a CI operator is deciding on, so it is shown
    // next to the report rather than left implicit in a severity floor.
    const gate = j.fail_on ? '<p class="' + (j.gate_passed ? "ok" : "err") + '">' + esc(j.gate_note || "") + '</p>' : "";
    out("o_report",'<p class="hint">'+esc(j.format)+' · '+j.count+' finding(s)</p>'+gate+'<pre class="mono pre-scroll">'+esc(j.report)+'</pre>'); },
  async download(){ if(!this.last){ throw new Error("Build the report first."); }
    const ext={markdown:"md",json:"json",html:"html",sarif:"sarif"}[this.last.format]||"txt";
    download("camio-findings."+ext, this.last.text); },
  async pdf(){
    try{
      const j=await api("/api/report_pdf",{license_key:v("rp_license")||null,status:v("rp_status"),executive_note:v("rp_exec_note")});
      const raw=Uint8Array.from(atob(j.pdf_base64),c=>c.charCodeAt(0));
      const link=document.createElement("a");
      const url=URL.createObjectURL(new Blob([raw],{type:"application/pdf"}));
      link.href=url; link.download=j.filename||"camio-management-report.pdf"; link.click();
      window.setTimeout(()=>URL.revokeObjectURL(url),2000);
      out("o_report_pdf",'<p class="hint">Downloaded <code>'+esc(j.filename)+'</code> ('+j.count+' finding(s)).</p>');
    }catch(e){ err("o_report_pdf",e); }
  }
};

S.team = {
  html: pageHead("LAN P2P Team Sync", "Share findings, review states, notes, and scope rules across your LAN team over encrypted peer-to-peer sync.", '<span class="badge pro">Pro · X25519/ChaCha20</span>')
    + '<div class="card">'
    + '<div id="team-pro-status" class="statusline">Checking camio-pro status…</div>'
    + '<div class="row">'
    + '<div><label for="tm_license">Pro license key (optional override)</label><input id="tm_license" class="mono" placeholder="CAMIO-PRO.…"></div>'
    + '<div><label for="tm_secret">Shared team secret (≥8 chars)</label><input id="tm_secret" type="password" placeholder="shared-engagement-secret"></div>'
    + '</div>'
    + '<div class="row">'
    + '<div><label for="tm_peer">Peer address (host:port)</label><input id="tm_peer" class="mono" placeholder="192.168.1.42:47892"></div>'
    + '<div class="btn-row-end"><button class="ghost" data-action="team.discover">Discover LAN peers</button><button class="go" data-action="team.sync">Sync with peer</button></div>'
    + '</div></div>'
    + '<div class="out" id="o_team"></div>',
  async enter(){
    try{
      const j=await api("/api/pro_status",{license_key:v("tm_license")||null});
      output("team-pro-status", j.licensed ? ("Licensed to " + (j.licensee||"Pro")) : (j.note || "Unlicensed"));
    }catch(e){ output("team-pro-status", e.message||String(e)); }
  },
  async discover(){
    try{
      const j=await api("/api/team_discover",{license_key:v("tm_license")||null,timeout_ms:1500});
      if(!(j.peers||[]).length){ out("o_team",'<p class="hint">No LAN peers announced in the last 1.5s. Ensure a teammate is running <code>camio-pro host</code> or enter their IP:port directly.</p>'); return; }
      out("o_team",'<div class="tablewrap"><table><thead><tr><th>Peer</th><th>Project</th><th>Address</th><th>Action</th></tr></thead><tbody>'
        + j.peers.map(p=>'<tr><td class="mono">'+esc(p.peer_id)+'</td><td>'+esc(p.project_name)+'</td><td class="mono">'+esc(p.addr)+'</td><td>'+button("Select",'data-team-addr="'+esc(p.addr)+'"',"ghost small")+'</td></tr>').join("")
        + '</tbody></table></div>');
    }catch(e){ err("o_team",e); }
  },
  async sync(){
    try{
      const j=await api("/api/team_sync",{license_key:v("tm_license")||null,peer_addr:v("tm_peer"),team_secret:v("tm_secret")});
      out("o_team",'<div class="card"><p>Synced with peer <code>'+esc(j.peer_id)+'</code>: sent '+j.sent_items+' item(s), received '+j.received_items+', imported <b>'+j.imported_findings+'</b> new finding(s) (merged total '+j.merged_findings+').</p></div>');
    }catch(e){ err("o_team",e); }
  }
};

S.copilot = {
  html: pageHead("AI assistant", "Context-aware assistant wired to your active exchange and stored findings, plus the structured tasks the CLI exposes behind <code>--task</code>. Uses a BYO-key LLM when configured, or deterministic offline guidance.")
    + '<div class="notice">Optional and BYO: set <code>NVIDIA_API_KEY</code> (NVIDIA NIM), <code>OPENAI_API_KEY</code>, or run a local Ollama. No telemetry; the key is read from the environment and never logged. Prompts built from captured traffic are treated as untrusted data.</div>'
    + '<div class="split-pane">'
    + '<div class="pane-box">'
    + '<h2 class="sub">Context</h2>'
    + '<label for="cp_ex">Exchange ID (optional)</label><input id="cp_ex" type="number" min="1" placeholder="e.g. 42">'
    + '<label for="cp_ctx">Or inline request / context snippet</label><textarea id="cp_ctx" rows="6" class="mono"></textarea>'
    + '<label for="cp_q">Goal, payload, or question</label><textarea id="cp_q" rows="4" placeholder="What high-signal tests, auth bypasses, or payload mutations should I try next?"></textarea>'
    + '<h2 class="sub">Task</h2>'
    + '<label for="cp_task">Mode</label><select id="cp_task">'
    + '<option value="copilot">Copilot — free guidance from your context</option>'
    + '<option value="attack-plan">Attack plan — a prioritised multi-step plan</option>'
    + '<option value="payload-mutations">Payload mutations — encoded/obfuscated variants</option>'
    + '<option value="triage">Triage — triage advice from a findings summary</option>'
    + '<option value="waf-bypass">WAF bypass — mutations around a blocked payload</option>'
    + '<option value="camioql">CamioQL — natural language to a CamioQL query</option>'
    + '</select>'
    + '<div class="row"><div><label for="cp_provider">Provider</label><select id="cp_provider"><option value="">from environment</option><option value="nvidia-nim">NVIDIA NIM</option><option value="openai">OpenAI</option><option value="ollama">Ollama (local)</option></select></div>'
    + '<div class="grow"><label for="cp_model">Model (optional)</label><input id="cp_model" class="mono" placeholder="provider default"></div></div>'
    + '<div class="row"><div class="grow"><label for="cp_waf">WAF vendor (bypass task)</label><input id="cp_waf" placeholder="cloudflare"></div>'
    + '<div class="narrow"><label for="cp_blocked">Blocked status</label><input id="cp_blocked" type="number" value="403" min="100" max="599"></div></div>'
    + '<label for="cp_hint">Context hint (payload/triage tasks)</label><input id="cp_hint" placeholder="SQLi in a JSON body, MySQL backend">'
    + '<div class="toolbar"><button class="go" data-action="copilot.run">Run</button></div>'
    + '</div>'
    + '<div class="pane-box">'
    + '<h2 class="sub">Result</h2>'
    + '<div id="o_copilot"><p class="hint">Choose a mode and run it.</p></div>'
    + '</div></div>',
  async run(){
    try {
      const eid = v("cp_ex").trim() ? Number(v("cp_ex")) : null;
      const payload = {
        exchange_id: eid,
        request_summary: v("cp_ctx"),
        question: v("cp_q"),
        task: v("cp_task"),
      };
      const provider = v("cp_provider");
      if (provider) payload.provider = provider;
      const model = v("cp_model").trim();
      if (model) payload.model = model;
      const waf = v("cp_waf").trim();
      if (waf) payload.waf_vendor = waf;
      const hint = v("cp_hint").trim();
      if (hint) payload.context = hint;
      const blocked = Number(v("cp_blocked"));
      if (Number.isFinite(blocked) && blocked !== 403) payload.blocked_status = blocked;
      const j = await api("/api/copilot", payload);
      out("o_copilot", this.render(j));
    } catch (e) { err("o_copilot", e); }
  },
  render(j){
    if (j.mode !== "ai") {
      return '<p class="hint">Mode: <span class="badge">' + esc(j.mode) + '</span></p><pre class="out pre-wrap">' + esc(j.answer) + "</pre>";
    }
    const task = j.task || "copilot";
    let h = '<p class="hint">Task <span class="badge ok">' + esc(task) + "</span></p>";
    // A list-shaped answer renders as a list; prose renders as prose. Flattening
    // a mutation set into one <pre> would make each variant un-copyable.
    if (j.variants) {
      h += '<ol class="variant-list">' + j.variants.map(x => "<li>" + esc(x) + "</li>").join("") + "</ol>";
      h += '<p class="hint">' + Number(j.count || j.variants.length) + " variant(s).</p>";
    } else if (j.query !== undefined) {
      h += '<div class="card"><p class="hint">Generated CamioQL</p><pre class="out mono">' + esc(j.query) + "</pre></div>";
    } else if (j.plan) {
      h += '<pre class="out pre-wrap">' + esc(j.plan) + "</pre>";
    } else if (j.triage) {
      h += '<pre class="out pre-wrap">' + esc(j.triage) + "</pre>";
    } else {
      h += '<pre class="out pre-wrap">' + esc(j.answer) + "</pre>";
    }
    return h;
  }
};

S.macro = {
  html: pageHead("Auth Macros &amp; Session Cookie Jar", "Multi-step login/CSRF macro runner plus a shared Cookie Jar (tick Use Session Cookie Jar in Repeater to auto-inject &amp; capture Set-Cookie).", '<span class="badge state-open">Scope &amp; Policy Gated</span>')
    + '<div class="card"><h2 class="sub">Session Cookie Jar</h2>'
    + '<div class="row">'
    + '<div><label for="jar_dom">Domain</label><input id="jar_dom" class="mono" placeholder="example.com"></div>'
    + '<div><label for="jar_name">Cookie name</label><input id="jar_name" class="mono" placeholder="session"></div>'
    + '<div class="grow"><label for="jar_val">Value</label><input id="jar_val" class="mono" placeholder="abc123"></div>'
    + '<div><label for="jar_ex">Capture from #id</label><input id="jar_ex" type="number" placeholder="1"></div>'
    + '</div><div class="toolbar">'
    + '<button class="go small" data-action="macro.jarSet">Set cookie</button>'
    + '<button class="ghost small" data-action="macro.jarCapture">Capture Set-Cookie</button>'
    + '<button class="ghost small" data-action="macro.jarRefresh">Refresh</button>'
    + '<button class="ghost small" data-action="macro.jarClear">Clear jar</button>'
    + '</div><div id="o_jar"></div></div>'
    + '<div class="card"><div class="toolbar"><button class="ghost small" data-action="macro.starter">Load starter macro</button></div>'
    + '<label for="mc_doc">Macro definition (JSON)</label>'
    + '<textarea id="mc_doc" rows="13" class="mono" spellcheck="false"></textarea>'
    + '<label class="chk"><input type="checkbox" id="mc_c"> Confirm (actually send macro steps)</label>'
    + '<div class="toolbar"><button class="go" data-action="macro.run">Run macro</button></div></div><div class="out" id="o_macro"></div>',
  async enter(){ try{ await this.jarRefresh(); }catch(_){} },
  _renderJar(j){
    const cookies = j.cookies || [];
    if(!cookies.length){ out("o_jar", '<p class="hint">Cookie jar is empty.</p>'); return; }
    out("o_jar", '<div class="tablewrap"><table><thead><tr><th>Domain</th><th>Path</th><th>Name</th><th>Value</th><th>Flags</th><th></th></tr></thead><tbody>'
      + cookies.map(c => '<tr><td class="mono">'+esc(c.domain)+'</td><td class="mono">'+esc(c.path)+'</td><td class="mono">'+esc(c.name)+'</td><td class="mono">'+esc(c.value)+'</td><td>'+((c.secure?'Secure ':'')+(c.http_only?'HttpOnly':''))+'</td><td>'+button("Remove",'data-jar-rm="'+esc(c.domain)+'|'+esc(c.name)+'"',"ghost small")+'</td></tr>').join("")
      + '</tbody></table></div>');
  },
  async jarRefresh(){ const j = await api("/api/session", undefined); this._renderJar(j); },
  async jarSet(){ const j = await api("/api/session", {op:"set", domain:v("jar_dom"), name:v("jar_name"), value:v("jar_val")}); this._renderJar(j); },
  async jarCapture(){ const j = await api("/api/session", {op:"capture", exchange_id:Number(v("jar_ex"))}); this._renderJar(j); },
  async jarClear(){ const j = await api("/api/session", {op:"clear"}); this._renderJar(j); },
  async jarRemove(domain, name){ const j = await api("/api/session", {op:"remove", domain, name}); this._renderJar(j); },
  starter(){
    if($("mc_doc")) $("mc_doc").value = JSON.stringify({
      name: "login-macro",
      steps: [{ name: "csrf", method: "GET", url: "https://example.org/login", headers: [], body: "", extract: [{ kind: "set_cookie", var: "sid", cookie: "session" }] }],
      inject: [{ kind: "cookie", var: "sid", cookie: "session" }]
    }, null, 2);
  },
  async run(){
    try{
      let doc; try{ doc = JSON.parse(v("mc_doc")||"{}"); }catch(_){ throw new Error("Macro JSON is invalid"); }
      const j = await api("/api/macro_run",{macro:doc,confirm:ck("mc_c")});
      if(j.status==="confirmation_required"){ out("o_macro",'<div class="err">'+esc(j.reason)+'</div>'); return; }
      out("o_macro",'<p class="hint">Ran '+j.steps_run+' step(s) · extracted vars: '+esc((j.extracted_vars||[]).join(", ")||"none")+'</p><pre class="out">'+esc(JSON.stringify(j.session,null,2))+'</pre>');
    }catch(e){ err("o_macro",e); }
  }
};

S.autopilot = {
  html: pageHead("Quick check", "One URL, one shot: fingerprint the stack, run the active checks, optionally fuzz what the stack suggests, and bucket the responses. For a whole site — crawl included — use <b>Full assessment</b>.", '<span class="badge state-open">Active</span>')
    + '<div class="card"><div class="row"><div class="grow"><label for="ap_url">Target URL</label><input id="ap_url" class="mono" placeholder="https://app.example.com/path?q=1"></div>'
    + '<div class="narrow"><label for="ap_budget">Budget (≤2000)</label><input id="ap_budget" type="number" value="200" min="1" max="2000"></div></div>'
    + '<div class="chk-stack">'
    + '<label class="chk"><input type="checkbox" id="ap_fuzz"> Fuzz the suggested payload categories</label>'
    + '<label class="chk"><input type="checkbox" id="ap_c"> Confirm (actually send probes — authorized targets only)</label>'
    + '</div>'
    + '<div class="toolbar"><button class="go" data-action="autopilot.run">Run quick check</button></div></div><div class="out" id="o_autopilot"></div>',
  async run(){ const j=await api("/api/autopilot",{url:v("ap_url"),fuzz:ck("ap_fuzz"),fuzz_budget:Number(v("ap_budget"))||200,confirm:ck("ap_c")});
    if(j.status==="confirmation_required"){ out("o_autopilot",'<p class="notice">'+esc(j.reason)+' (scope '+esc(j.scope)+'). Tick <b>Confirm</b> and run again.</p>'); return; }
    let h='<div class="card"><p class="hint">Scope: <span class="badge '+(j.scope==="in_scope"?"ok":"bad")+'">'+esc(j.scope)+'</span></p>';
    const s=j.attack_surface;
    if(s){ if((s.technologies||[]).length) h+='<p><b>Stack</b><br>'+s.technologies.map(t=>'<span class="pill mono">'+esc(t.name)+(t.version?' '+esc(t.version):'')+'</span>').join(" ")+'</p>';
      if((s.wafs||[]).length) h+='<p><b>WAF/CDN:</b> '+s.wafs.map(esc).join(", ")+'</p>'; }
    const sum=j.status_summary||{}; const parts=[];
    for(const pair of [["informational","1xx"],["success","2xx"],["redirect","3xx"],["client_error","4xx"],["server_error","5xx"],["no_response","no-resp"]]) if(sum[pair[0]]) parts.push(pair[1]+":"+sum[pair[0]]);
    h+='<p><b>Responses by status:</b> '+(parts.join(" ")||"none")+'</p><p><b>'+(j.finding_count||0)+' finding(s)</b></p></div>';
    if((j.findings||[]).length) h+='<div class="tablewrap"><table><thead><tr><th>Severity</th><th>Rule</th><th>Title</th></tr></thead><tbody>'+j.findings.map(f=>'<tr><td class="'+sevClass(f.severity)+'">'+esc(titleCase(f.severity))+'</td><td class="mono">'+esc(f.rule||"—")+'</td><td>'+esc(f.title)+'</td></tr>').join("")+'</tbody></table></div>';
    if(j.fuzz&&(j.fuzz.results||[]).length) h+='<p class="hint"><b>Fuzz hits</b> ('+j.fuzz.sent+' sent)</p><div class="tablewrap"><table><thead><tr><th>Category</th><th>Input</th><th>Payload</th><th>Status</th><th>Flags</th></tr></thead><tbody>'+j.fuzz.results.map(r=>'<tr><td class="mono">'+esc(r.category)+'</td><td class="mono">'+esc(r.input_name)+'</td><td class="mono">'+esc(r.payload)+'</td><td>'+esc(r.result.status??"—")+'</td><td>'+esc((r.result.flags||[]).join(","))+'</td></tr>').join("")+'</tbody></table></div>';
    else if(j.fuzz) h+='<p class="hint">Fuzz: '+(j.fuzz.sent||0)+' sent, no flagged hits.</p>';
    out("o_autopilot",h); S.history.result=null; S.query.result=null; }
};

S.combo = {
  html: pageHead("Combo", "Combine two or more payload-DB categories using <code>parallel</code>, <code>chain</code>, or <code>cross-product</code>.")
    + '<div class="card"><label for="cb_cats">Categories (comma-separated, ≥2)</label><input id="cb_cats" class="mono" placeholder="xss,sqli">'
    + '<div class="row">'
    + '<div><label for="cb_mode">Mode</label><select id="cb_mode"><option value="parallel">parallel</option><option value="chain">chain</option><option value="cross-product">cross-product</option></select></div>'
    + '<div><label for="cb_join">Join</label><input id="cb_join" class="mono" value=";"></div>'
    + '<div><label for="cb_limit">Limit</label><input id="cb_limit" type="number" value="50" min="1" max="5000"></div>'
    + '</div><div class="toolbar"><button class="go" data-action="combo.run">Combine</button></div></div><div class="out" id="o_combo"></div>',
  async run(){ try{const j=await api("/api/combo",{categories:v("cb_cats"),mode:v("cb_mode"),join:v("cb_join"),limit:Number(v("cb_limit"))||50});
    let h='<p class="hint">'+esc(j.name||"combo")+' · '+j.count+' payload(s)'+(j.truncated?' (showing first '+(j.payloads||[]).length+')':'')+'</p>';
    h+='<pre class="out">'+(j.payloads||[]).map(esc).join("\n")+'</pre>';
    out("o_combo",h); }catch(e){err("o_combo",e);} }
};

S.encode = {
  html: pageHead("Encode", "Expand payloads through an explicit encoding list (<code>raw</code>, <code>url</code>, <code>url-double</code>, <code>html</code>, <code>b64</code>), deduped by output.")
    + '<div class="card"><label for="en_p">Payloads (one per line)</label><textarea id="en_p" class="tall" spellcheck="false" placeholder="&lt;script&gt;alert(1)&lt;/script&gt;"></textarea>'
    + '<div class="row"><div class="grow"><label for="en_e">Encodings (comma-separated)</label><input id="en_e" class="mono" placeholder="raw,url,url-double,html,b64"></div>'
    + '<div class="btn-row-end"><button class="go" data-action="encode.run">Encode</button></div></div></div><div class="out" id="o_encode"></div>',
  async run(){ try{const j=await api("/api/encode",{payloads:v("en_p"),encodings:v("en_e")});
    let h='<p class="hint">'+j.count+' encoded payload(s)'+(j.truncated?' (showing first '+(j.encoded||[]).length+')':'')+'</p>';
    h+='<div class="tablewrap"><table><thead><tr><th>Encoding</th><th>Payload</th></tr></thead><tbody>';
    for(const e of (j.encoded||[])){ h+='<tr><td><span class="badge mono">'+esc(e.encoding)+'</span></td><td class="mono">'+esc(e.body)+'</td></tr>'; }
    out("o_encode",h+'</tbody></table></div>'); }catch(e){err("o_encode",e);} }
};

S.faviconhash = {
  html: pageHead("Favicon hash", "MurmurHash3 of a base64 favicon (Shodan-compatible) to pivot across org assets and CDN-hidden origins.")
    + '<div class="card"><label for="fh_b64">Favicon (standard base64)</label><textarea id="fh_b64" class="tall" spellcheck="false"></textarea>'
    + '<div class="toolbar"><button class="go" data-action="faviconhash.run">Compute hash</button></div></div><div class="out" id="o_faviconhash"></div>',
  async run(){ try{const j=await api("/api/faviconhash",{b64:v("fh_b64")});
    out("o_faviconhash",'<div class="card"><label>MurmurHash3</label><pre class="out">'+esc(j.hash)+'</pre><label>Shodan / Censys pivot</label><pre class="out">'+esc(j.shodan_query)+'</pre></div>'); }catch(e){err("o_faviconhash",e);} }
};

S.useragent = {
  html: pageHead("User-Agent", "Generate realistic User-Agents weighted by real-world market share — or restrict the pool to one browser family. A fixed seed makes the set reproducible.", '<span class="badge state-completed">Passive</span>')
    + '<div class="card"><div class="row">'
    + '<div><label for="ua_count">Count (≤50)</label><input id="ua_count" type="number" value="5" min="1" max="50"></div>'
    + '<div><label for="ua_seed">Seed (optional, u64)</label><input id="ua_seed" class="mono" placeholder="(fresh entropy)"></div>'
    + '<div><label for="ua_family">Family</label><select id="ua_family"><option value="">Any (weighted)</option><option value="firefox">Firefox</option><option value="chrome">Chrome</option><option value="safari">Safari</option><option value="edge">Edge</option></select></div>'
    + '<div class="btn-row-end"><button class="go" data-action="useragent.run">Generate</button></div>'
    + '</div></div><div class="out" id="o_useragent"></div>',
  async run(){
    try {
      const seed = v("ua_seed").trim();
      const payload = {count: num("ua_count", 5, 1, 50)};
      if (seed !== "") payload.seed = Number(seed);
      const family = v("ua_family");
      if (family) payload.family = family;
      const j = await api("/api/useragent", payload);
      const rows = j.entries || [];
      let h = '<p class="hint">' + esc(j.note || "") + "</p>";
      h += '<div class="tablewrap"><table><thead><tr><th>Family</th><th>OS</th><th>Version</th><th>User-Agent</th></tr></thead><tbody>';
      h += (j.user_agents || []).map((string, i) => {
        const row = rows[i] && !rows[i].string ? null : rows[i];
        return '<tr><td>' + esc(row ? row.family : "—") + '</td><td>' + esc(row ? row.os : "—")
          + '</td><td>' + esc(row ? row.major_version : "—") + '</td><td class="mono">' + esc(string) + "</td></tr>";
      }).join("");
      out("o_useragent", h + "</tbody></table></div>");
    } catch (e) { err("o_useragent", e); }
  }
};

S.captcha = {
  html: pageHead("CAPTCHA", "Detect CAPTCHA widgets in HTML, or solve a local image CAPTCHA with the OCR backend. Detection is passive; solving is local and never sends the image anywhere.", '<span class="badge state-completed">Passive</span>')
    + '<div class="card"><h2 class="sub">Detect</h2><label for="cap_body">Response / HTML</label><textarea id="cap_body" class="tall"></textarea>'
    + '<div class="toolbar"><button class="go" data-action="captcha.run">Detect CAPTCHA</button></div></div><div class="out" id="o_captcha"></div>'
    + '<div class="card"><h2 class="sub">Solve an image CAPTCHA</h2>'
    + '<label for="cap_img">Image file</label><input id="cap_img" type="file" accept="image/*">'
    + '<div class="row"><div><label for="cap_alpha">Alphabet</label><select id="cap_alpha"><option value="digits">digits</option><option value="alphanum" selected>alphanum</option></select></div>'
    + '<div><label for="cap_backend">Backend</label><select id="cap_backend"><option value="builtin">builtin (no tesseract)</option><option value="tesseract">tesseract</option></select></div></div>'
    + '<div class="toolbar"><button data-action="captcha.solve">Solve locally</button></div>'
    + '<p class="hint">The image is read in the browser and sent base64 to the local server; it is never uploaded anywhere else.</p></div><div class="out" id="o_captcha_solve"></div>',
  async run(){ try{const j=await api("/api/captcha",{body:v("cap_body")});
    if(!j.detections.length){ out("o_captcha",'<p class="hint">No CAPTCHA widgets detected.</p>'); return; }
    out("o_captcha", '<div class="card">' + j.detections.map(d=>'<p><span class="badge">'+esc(d.kind)+'</span><br><span class="hint">'+esc(d.evidence)+'</span></p>').join("") + '</div>'); }catch(e){err("o_captcha",e);} },
  async solve(){
    const file = $("cap_img").files && $("cap_img").files[0];
    if (!file) { err("o_captcha_solve", new Error("Choose the CAPTCHA image first.")); return; }
    const encoded = await new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const text = String(reader.result || "");
        resolve(text.includes(",") ? text.slice(text.indexOf(",") + 1) : text);
      };
      reader.onerror = () => reject(new Error("could not read the image"));
      reader.readAsDataURL(file);
    });
    const j = await api("/api/captcha",{op:"solve",image_b64:encoded,alphabet:v("cap_alpha"),backend:v("cap_backend")});
    out("o_captcha_solve", '<div class="card"><dl class="kv">'
      + keyval("Recognized text", j.text || "—") + keyval("Confidence", String(j.confidence ?? "—"))
      + '</dl><p class="hint">A heuristic estimate, not ground truth — try another backend or alphabet if the text looks wrong.</p></div>');
  }
};

S.pow = {
  html: pageHead("PoW", "Detect anti-bot proof-of-work walls from a response, or solve a known challenge locally. Detection is passive; solving is pure local arithmetic.", '<span class="badge state-completed">Passive</span>')
    + '<div class="card"><h2 class="sub">Detect</h2><label for="pow_body">Response / HTML</label><textarea id="pow_body" class="tall"></textarea>'
    + '<div class="row"><div class="grow"><label for="pow_server">Server header (optional)</label><input id="pow_server" placeholder="anubis"></div>'
    + '<div class="grow"><label for="pow_by">X-Powered-By (optional)</label><input id="pow_by"></div></div>'
    + '<p class="hint">Some walls are only identifiable by their headers.</p>'
    + '<div class="toolbar"><button class="go" data-action="pow.run">Detect PoW</button></div></div><div class="out" id="o_pow"></div>'
    + '<div class="card"><h2 class="sub">Solve</h2><label for="pow_ch">Challenge</label><input id="pow_ch" class="mono">'
    + '<div class="row"><div class="narrow"><label for="pow_diff">Difficulty</label><input id="pow_diff" type="number" value="4" min="1" max="32"></div>'
    + '<div class="btn-row-end"><label class="chk"><input type="checkbox" id="pow_hashcash"> Hashcash grammar</label></div></div>'
    + '<div class="toolbar"><button data-action="pow.solve">Solve locally</button></div></div><div class="out" id="o_pow_solve"></div>',
  async run(){ try{const j=await api("/api/pow",{body:v("pow_body"),server:v("pow_server")||undefined,powered_by:v("pow_by")||undefined});
    if(!j.detected){ out("o_pow",'<p class="hint">No proof-of-work wall detected.</p>'); return; }
    out("o_pow", '<div class="card">' + (j.systems||[{kind:j.kind,detail:j.detail}]).map(s=>'<p><span class="badge bad">'+esc(s.kind)+'</span><br><span class="hint">'+esc(s.detail)+'</span></p>').join("") + '</div>'); }catch(e){err("o_pow",e);} },
  async solve(){
    const j = await api("/api/pow",{op:"solve",challenge:v("pow_ch").trim(),difficulty:num("pow_diff",4,1,32),hashcash:ck("pow_hashcash")});
    out("o_pow_solve", '<div class="card"><dl class="kv">'
      + keyval("Nonce", String(j.nonce ?? "—")) + keyval("Hash", j.hash_hex || "—")
      + keyval("Iterations", Number(j.iterations??0).toLocaleString())
      + keyval("Verified", j.verified ? "yes — satisfies the difficulty" : "no")
      + '</dl><p class="hint">Echo <code>'+esc(j.nonce_string||"")+'</code> back in the same field the server expects.</p></div>');
  }
};

S.diff = {
  html: pageHead("Diff", "Unified diff of two stored exchanges (responses by default). Pure read of the local store.")
    + '<div class="card"><div class="row"><div><label for="df_id1">Exchange A id</label><input id="df_id1" type="number" min="1" placeholder="1"></div>'
    + '<div><label for="df_id2">Exchange B id</label><input id="df_id2" type="number" min="1" placeholder="2"></div>'
    + '<div><label for="df_ctx">Context lines</label><input id="df_ctx" type="number" min="0" value="3"></div></div>'
    + '<label class="chk"><input type="checkbox" id="df_req"> Diff the requests instead of the responses</label>'
    + '<div class="toolbar"><button class="go" data-action="diff.run">Compute diff</button></div></div><div class="out" id="o_diff"></div>',
  async run(){ try{const j=await api("/api/diff",{id1:Number(v("df_id1")),id2:Number(v("df_id2")),request:ck("df_req"),context:Number(v("df_ctx")||3)});
    if(j.identical){ out("o_diff",'<p class="statusline">Identical — the two exchanges match.</p>'); return; }
    const nl=String.fromCharCode(10);
    const lines=j.diff.split(nl).map(line=>{const style=line.startsWith("+")?"diff-insert":line.startsWith("-")?"diff-delete":"";return '<span class="'+style+'">'+esc(line)+"</span>";}).join(nl);
    out("o_diff",'<pre class="out">'+lines+'</pre>'); }catch(e){err("o_diff",e);} }
};

S.sbom = {
  html: pageHead("SBOM", "CycloneDX software bill of materials of this build's dependency graph with package URLs and SHA-256 hashes.")
    + '<div class="card"><div class="toolbar"><button class="go" data-action="sbom.run">Generate SBOM</button>'
    + '<button class="ghost" data-action="sbom.save">Download .cdx.json</button></div></div><div class="out" id="o_sbom"></div>',
  _last:null,
  async run(){ try{ const j=await api("/api/sbom",{}); this._last=j;
    out("o_sbom",'<p class="hint">CycloneDX '+esc(j.specVersion)+' · '+(j.components||[]).length+' component(s) · subject '+esc(j.metadata.component.name)+' '+esc(j.metadata.component.version)+'</p><pre class="out">'+esc(JSON.stringify(j,null,2).slice(0,4000))+'\n…</pre>'); }catch(e){err("o_sbom",e);} },
  save(){ if(!this._last){ err("o_sbom",new Error("generate the SBOM first")); return; } download("camio.cdx.json", JSON.stringify(this._last,null,2)); }
};

/* F14 — finding retest. The button on the Findings surface (and in the triage
   editor) carries the finding id here; the send still needs the operator's
   Confirm, because the server gates it exactly like the CLI — a retest is real
   traffic against a scope-decided target, not a read. */
S.retest = {
  html: pageHead("Retest finding", "Replays a finding's evidence request and re-runs the active + passive checks to verify whether it still reproduces.", '<span class="badge state-open">Active</span>')
    + '<div class="card"><label for="rt_id">Finding id</label><input id="rt_id" type="number" min="1" placeholder="e.g. 12">'
    + '<div class="chk-stack">'
    + '<label class="chk"><input type="checkbox" id="rt_mark"> Set the finding status from the result (confirmed / fixed)</label>'
    + '<label class="chk"><input type="checkbox" id="rt_c"> Confirm (re-send the request — authorized targets only)</label>'
    + '</div>'
    + '<div class="toolbar"><button class="go" data-action="retest.run">Retest finding</button></div>'
    + '<p class="hint">The outcome is a verdict, not a colour: <b>STILL PRESENT</b> means the same rule fired again on the replayed evidence request; <b>Not reproduced</b> means it did not. A retest whose probes were never answered cannot conclude anything, and marking is refused in that case rather than reported as fixed.</p>'
    + '</div><div class="out" id="o_retest" role="status" aria-live="polite"></div>',
  /// Arriving from the Findings surface with a specific finding: fill the id,
  /// leave Confirm unticked so the send is still an explicit decision, and put
  /// focus on the control that starts it.
  openFor(id) {
    if (!Number.isFinite(id) || id <= 0) return;
    show("retest", { enter: false });
    if ($("rt_id")) $("rt_id").value = String(id);
    if ($("rt_c")) $("rt_c").checked = false;
    const confirmBox = $("rt_c");
    if (confirmBox) confirmBox.focus();
    const runButton = document.querySelector('[data-action="retest.run"]');
    if (runButton) runButton.focus();
    output("o_retest", '<p class="notice">Finding #' + esc(id) + " loaded. Tick <b>Confirm (re-send the request)</b> and press <b>Retest finding</b> — a retest is real traffic to a scope-decided target.</p>");
  },
  async run(){ try{ const j=await api("/api/retest",{finding_id:Number(v("rt_id")),mark:ck("rt_mark"),confirm:ck("rt_c")});
    if(j.status==="confirmation_required"){ out("o_retest",'<p class="notice">'+esc(j.reason)+' — would replay '+esc(j.preview.method)+' '+esc(j.preview.url)+' (scope '+esc(j.scope)+'). Tick <b>Confirm</b> and run again.</p>'); return; }
    const cls=j.still_present?"bad":"ok";
    const verdict=j.still_present?"STILL PRESENT":"Not reproduced";
    out("o_retest",'<div class="card"><p>Finding #'+esc(j.finding_id)+' (<span class="mono">'+esc(j.rule||j.title)+'</span>) → <span class="badge '+cls+'">'+verdict+'</span>'+(j.marked?' · status set to <b>'+esc(j.marked)+'</b>':'')+'</p>'
      + '<p class="hint">'+esc(j.engine||"")+(j.fingerprint_matched?" (fingerprint-matched)":"")+' · '+(j.probes_answered||0)+' probe(s) answered'+(j.probes_refused?' · '+esc(j.probes_refused)+' refused':"")+'</p></div>');
    announce("Retest of finding #"+j.finding_id+": "+verdict);
  }catch(e){err("o_retest",e);} }
};

S.dast = {
  html: pageHead("CI scan", "Baseline + active + passive sweep of one URL, emitting a machine-readable contract with a severity gate — built for a pipeline rather than a person.", '<span class="badge state-open">Active</span>')
    + '<div class="card"><label for="ds_url">Target URL</label><input id="ds_url" class="mono" placeholder="https://app.example.com/path?q=1">'
    + '<div class="row"><div><label for="ds_m">Method</label><input id="ds_m" value="GET"></div>'
    + '<div><label for="ds_fail">Fail at ≥ severity</label><select id="ds_fail"><option value="">(never)</option><option>info</option><option>low</option><option>medium</option><option>high</option><option>critical</option></select></div></div>'
    + '<label class="chk"><input type="checkbox" id="ds_c"> Confirm (actually send — authorized targets only)</label>'
    + '<div class="toolbar"><button class="go" data-action="dast.run">Run CI scan</button></div></div><div class="out" id="o_dast"></div>',
  async run(){ try{ const j=await api("/api/dast",{url:v("ds_url"),method:v("ds_m")||"GET",fail_on:v("ds_fail")||null,confirm:ck("ds_c")});
    if(j.status==="confirmation_required"){ out("o_dast",'<p class="notice">'+esc(j.reason)+' (scope '+esc(j.scope)+'). Tick <b>Confirm</b> and run again.</p>'); return; }
    const g=j.gate||{}; const gcls=g.passed?"ok":"bad";
    let h='<p>Scope <span class="badge '+(j.scope_decision==="in_scope"?"ok":"bad")+'">'+esc(j.scope_decision)+'</span> · '+j.exchanges_sent+' sent · '+j.total_findings+' finding(s) · gate <span class="badge '+gcls+'">'+(g.passed?"passed":"over ("+g.over_threshold+" ≥ "+esc(g.threshold)+")")+'</span></p>';
    h+='<div class="tablewrap"><table><thead><tr><th>Severity</th><th>Count</th></tr></thead><tbody>'+(j.severity_breakdown||[]).map(s=>'<tr><td class="'+sevClass(s.severity)+'">'+esc(titleCase(s.severity))+'</td><td>'+s.count+'</td></tr>').join("")+'</tbody></table></div>';
    h+='<p class="hint">Engine: '+esc(j.engine)+' (fingerprint-matched: '+j.fingerprint_matched+')</p>';
    out("o_dast",h); S.history.result=null; S.query.result=null; }catch(e){err("o_dast",e);} }
};

S.activescan = {
  html: pageHead("Active scan", "Run opt-in active checks (reflected XSS, error-based SQLi, open redirect, HTTP method audit) against a request.", '<span class="badge state-open">Active</span>')
    + '<div class="card"><label for="as_url">Target URL</label><input id="as_url" class="mono" placeholder="https://app.example.com/path?q=1">'
    + '<div class="row"><div><label for="as_only">Only checks (comma)</label><input id="as_only" class="mono" placeholder="(all)"></div>'
    + '<div><label for="as_excl">Exclude checks</label><input id="as_excl" class="mono" placeholder="(none)"></div></div>'
    + '<label class="chk"><input type="checkbox" id="as_c"> Confirm (actually send probes — authorized targets only)</label>'
    + '<div class="toolbar"><button class="go" data-action="activescan.run">Run active scan</button></div></div><div class="out" id="o_activescan"></div>',
  async run(){ try{ const j=await api("/api/activescan",{url:v("as_url"),only:v("as_only"),exclude:v("as_excl"),confirm:ck("as_c")});
    if(j.status==="confirmation_required"){ out("o_activescan",'<p class="notice">'+esc(j.reason)+' (scope '+esc(j.scope)+'). Tick <b>Confirm</b> and run again.</p>'); return; }
    let h='<p>Scope <span class="badge '+(j.scope==="in_scope"?"ok":"bad")+'">'+esc(j.scope)+'</span> · <b>'+j.count+' finding(s)</b></p>';
    if((j.findings||[]).length) h+='<div class="tablewrap"><table><thead><tr><th>Severity</th><th>Rule</th><th>Title</th></tr></thead><tbody>'+j.findings.map(f=>'<tr><td class="'+sevClass(f.severity)+'">'+esc(titleCase(f.severity))+'</td><td class="mono">'+esc(f.rule||"—")+'</td><td>'+esc(f.title)+'</td></tr>').join("")+'</tbody></table></div>';
    out("o_activescan",h); S.history.result=null; S.query.result=null; }catch(e){err("o_activescan",e);} }
};

/* F08 — the full assessment: one target, everything Camio can say about it.

   This is the surface the Scope page lands on when a target is added, because
   that is the question an operator has just asked ("I have put this in scope —
   now tell me what it is"). It runs recon, every active check, a bounded crawl
   of the site with those checks run per page, and optionally the payload fuzz
   the stack recommends — the same chain as the CLI's
   `camio autopilot --crawl --fuzz`, so nothing here is web-only. */
S.assessment = {
  html: pageHead("Full assessment", "One target, everything: recon, every active check, a bounded crawl of the site with those checks on each page, and an optional stack-recommended fuzz. Everything is scope-decided and policy-gated.", '<span class="badge state-open">Active</span>')
    + '<div class="card"><div class="row"><div class="grow"><label for="ae_url">Target URL</label><input id="ae_url" class="mono" placeholder="https://golecloud.co.za/"></div>'
    + '<div class="narrow"><label for="ae_pages">Pages to crawl (≤200)</label><input id="ae_pages" type="number" value="50" min="1" max="200"></div></div>'
    + '<div class="chk-stack">'
    + '<label class="chk"><input type="checkbox" id="ae_fuzz"> Also fuzz the payload categories the stack recommends</label>'
    + '<div class="row"><div class="narrow"><label for="ae_budget">Fuzz budget (≤2000)</label><input id="ae_budget" type="number" value="200" min="1" max="2000"></div>'
    + '<div class="grow"><label class="chk"><input type="checkbox" id="ae_c"> Confirm (this sends probes to the target)</label></div></div>'
    + '</div>'
    + '<div class="toolbar"><button class="go" data-action="assessment.run">Run full assessment</button></div></div><div class="out" id="o_assessment" role="status" aria-live="polite"></div>',
  /// Run a sweep. `fromScope` is set when the Scope surface just added the
  /// target: the operator authorized it by putting the host in scope, so the
  /// request carries `confirm:true` and there is nothing to tick. The server
  /// still gates it — scope first, then the workspace's active-testing posture
  /// — and a refusal is reported here, not hidden.
  async run(url, {fromScope = false, confirm = null} = {}) {
    const target = url || v("ae_url");
    if(!target){ err("o_assessment","Enter a target URL."); return; }
    const payload = {
      url: target,
      max_pages: num("ae_pages", 50, 1, 200),
      fuzz: ck("ae_fuzz"),
      fuzz_budget: num("ae_budget", 200, 1, 2000),
      confirm: confirm === null ? ck("ae_c") : confirm
    };
    if(fromScope) payload.confirm = true;
    out("o_assessment", '<div class="card">' + skeleton() + '<p class="statusline" role="status">Assessing <span class="mono">' + esc(target) + '</span>… recon, active checks, then a crawl of the site.</p></div>');
    let j;
    try {
      j = await api("/api/assessment", payload);
    } catch (e) {
      err("o_assessment", e);
      // The one refusal that has a button attached to it: a workspace that has
      // never enabled active testing. Turning it on is the fix, and the operator
      // should not have to leave this surface to press it.
      if(/active testing is disabled|enable it for this project/i.test(String(e.message||e))) {
        out("o_assessment", (($("o_assessment").innerHTML) || "")
          + '<div class="toolbar"><button class="go" data-action="scope.allowActive">Enable active testing for this workspace</button></div>'
          + '<p class="hint">Active testing is a workspace-wide setting, seeded from your launch flags or <code>camio.toml</code>. Turn it on once here and every confirmed, in-scope probe is allowed.</p>');
      }
      return;
    }
    if(j.status === "confirmation_required"){
      out("o_assessment", '<div class="notice">'+esc(j.reason)+' (scope '+esc(j.scope)+'). Tick <b>Confirm</b> and run again.</div>');
      return;
    }
    this.report = j;
    out("o_assessment", assessmentReport(j));
    announce("Assessment of " + target + ": " + (j.finding_count || 0) + " finding(s)");
  },
  report: null
};

/// The rendered result of one assessment. The shape is a *report of what was
/// tested*, not just a findings table: an empty sweep and a blocked target are
/// different answers, and only one of them is "clean".
function assessmentReport(j) {
  let h = '<div class="card">';
  const scopeCls = (j.scope === "in_scope") ? "ok" : "bad";
  h += '<p class="statusline">Scope <span class="badge ' + scopeCls + '">' + esc(j.scope || "?") + '</span>'
    + ' · <b>' + (j.swept_pages || 0) + '</b> page(s) swept'
    + (j.crawled_pages ? ' (' + j.crawled_pages + ' beyond the seed)' : '')
    + ' · ' + (j.exchanges || 0) + ' request(s) sent'
    + ' · <b>' + (j.finding_count || 0) + '</b> finding(s)' + (j.saved ? ' (' + j.saved + ' saved to triage)' : '') + '</p>';
  const sum = j.status_summary || {};
  const buckets = [["informational","1xx"],["success","2xx"],["redirect","3xx"],["client_error","4xx"],["server_error","5xx"],["no_response","no-resp"]];
  const parts = buckets.filter(([k]) => sum[k]).map(([k, label]) => label + ":" + sum[k]);
  h += '<p class="hint">Responses ' + (parts.length ? parts.join(" ") : "none") + '</p>';
  if(j.host) {
    const host = j.host;
    h += '<dl class="kv">';
    if((host.technologies||[]).length) h += keyval("Stack", host.technologies.join(", "));
    if((host.wafs||[]).length) h += keyval("WAF / CDN", host.wafs.join(", "));
    if(host.takeover) h += keyval("Possible takeover", host.takeover);
    h += '</dl>';
  }
  h += '</div>';
  if(!j.finding_count) {
    h += '<div class="empty"><p>' + (j.exchanges > 0
      ? "No findings. That means the checks that ran did not fire — not that nothing is wrong."
      : "Nothing was tested: no request was answered. Check that the target is reachable and in scope.") + '</p></div>';
  } else {
    h += '<div class="tablewrap"><table><thead><tr><th>Severity</th><th>Rule</th><th>Title</th></tr></thead><tbody>'
      + (j.findings||[]).map(f => '<tr><td class="' + sevClass(f.severity) + '">' + esc(titleCase(f.severity)) + '</td>'
      + '<td class="mono">' + esc(f.rule || "—") + '</td><td>' + esc(f.title) + '</td></tr>').join("") + '</tbody></table></div>';
  }
  if(j.fuzz && (j.fuzz.results||[]).length) {
    h += '<p class="hint"><b>Fuzz hits</b> (' + j.fuzz.sent + ' sent)</p>'
      + '<div class="tablewrap"><table><thead><tr><th>Category</th><th>Input</th><th>Payload</th><th>Status</th><th>Flags</th></tr></thead><tbody>'
      + (j.fuzz.results||[]).map(r => '<tr><td class="mono">' + esc(r.category) + '</td><td class="mono">' + esc(r.input_name) + '</td>'
      + '<td class="mono">' + esc(r.payload) + '</td><td>' + esc(r.result.status ?? "—") + '</td><td>' + esc((r.result.flags||[]).join(",")) + '</td></tr>').join("")
      + '</tbody></table></div>';
  } else if(j.fuzz) {
    h += '<p class="hint">Fuzz: ' + (j.fuzz.sent || 0) + ' sent, no flagged hits.</p>';
  } else if(j.fuzz_note) {
    h += '<p class="hint">' + esc(j.fuzz_note) + '</p>';
  }
  h += '<div class="toolbar"><button class="ghost" data-go="findings">Open findings</button>'
    + '<button class="ghost" data-go="history">Open history</button></div>';
  return h;
}

S.crawl = {
  html: pageHead("Crawl", "Live, bounded, same-origin crawl from a seed URL through the matched engine — fetched pages land in History.", '<span class="badge state-open">Active</span>')
    + '<div class="card"><div class="row"><div class="grow"><label for="cr_seed">Seed URL</label><input id="cr_seed" class="mono" placeholder="https://app.example.com/"></div>'
    + '<div class="narrow"><label for="cr_max">Max pages (≤500)</label><input id="cr_max" type="number" value="50" min="1" max="500"></div></div>'
    + '<label class="chk"><input type="checkbox" id="cr_c"> Confirm (actually fetch — authorized targets only)</label>'
    + '<label class="chk"><input type="checkbox" id="cr_xo"> Cross-origin (follow links off the seed origin — a much larger blast radius; every hop is still scope-decided)</label>'
    + '<div class="toolbar"><button class="go" data-action="crawl.run">Start crawl</button></div></div><div class="out" id="o_crawl"></div>',
  async run(){ try{ const j=await api("/api/crawl",{seed:v("cr_seed"),max_pages:num("cr_max",50,1,500),confirm:ck("cr_c"),cross_origin:ck("cr_xo")});
    if(j.status==="confirmation_required"){ out("o_crawl",'<p class="notice">'+esc(j.reason)+' (scope '+esc(j.scope)+'). Tick <b>Confirm</b> and run again.</p>'); return; }
    let h='<p>Scope <span class="badge '+(j.scope==="in_scope"?"ok":"bad")+'">'+esc(j.scope)+'</span> · fetched <b>'+j.pages_fetched+'</b> page(s) · '+(j.discovered||[]).length+' link(s) discovered · '+j.skipped+' skipped</p>';
    h+='<p class="hint">Fetched exchange IDs: '+esc((j.fetched||[]).join(", "))+'</p>';
    if((j.discovered||[]).length) h+='<pre class="out">'+(j.discovered||[]).slice(0,200).map(esc).join("\n")+'</pre>';
    out("o_crawl",h); S.history.result=null; S.query.result=null; }catch(e){err("o_crawl",e);} }
};

S.proxy = {
  html: pageHead("Proxy", "The intercepting HTTP/HTTPS proxy. Point a browser's HTTP and HTTPS proxy at the listening address; every request is scope-decided and policy-gated through the same path as the CLI, and captured into this workspace.", '<span class="badge state-open">Capture</span>')
    + '<div class="card"><div class="row"><div class="grow"><label for="px_listen">Listen address</label><input id="px_listen" class="mono" value="127.0.0.1:8080" placeholder="127.0.0.1:8080"></div>'
    + '<div class="btn-row-end"><label class="chk"><input type="checkbox" id="px_c"> Confirm (this opens a listening socket)</label></div></div>'
    + '<div class="row"><label class="chk"><input type="checkbox" id="px_tls"> TLS interception (decrypt in-scope HTTPS — fingerprint-CHANGING)</label>'
    + '<label class="chk"><input type="checkbox" id="px_autoscan"> Auto-scan in-scope capture (passive)</label>'
    + '<label class="chk"><input type="checkbox" id="px_intercept"> Hold traffic for editing</label></div>'
    + '<div class="row"><div class="grow"><label for="px_rewrites">Match & Replace rules (comma-separated <code>PART|FIND|REPLACE</code>)</label>'
    + '<input id="px_rewrites" class="mono" placeholder="header=X-Test|1|2,resp-header=Content-Security-Policy|*|"></div></div>'
    + '<div class="toolbar"><button class="go" data-action="proxy.start">Start proxy</button>'
    + '<button data-action="proxy.stop">Stop</button><span class="grow"></span>'
    + '<button data-action="proxy.status">Refresh</button>'
    + '<button data-action="proxy.exportCa">Export CA</button></div></div>'
    + '<div class="out" id="o_proxy_status"></div>'
    + '<div class="card"><h2 class="sub">Intercept queue</h2>'
    + '<p class="hint">A held request can be edited before it is forwarded, or dropped. Responses must be enabled at start to be held.</p>'
    + '<div class="toolbar"><button data-action="proxy.peek">Show held</button>'
    + '<button data-action="proxy.forward">Forward</button><button data-action="proxy.drop">Drop</button>'
    + '<span class="grow"></span><label class="chk"><input type="checkbox" id="px_hold"> Hold requests</label>'
    + '<label class="chk"><input type="checkbox" id="px_hold_resp"> Hold responses too</label>'
    + '<button data-action="proxy.hold">Apply</button></div>'
    + '<div class="out" id="o_proxy_queue"></div></div>',
  async enter(){ try{ await this.status(); }catch(e){err("o_proxy_status",e);} },
  async status(){
    const j = await api("/api/proxy", undefined);
    const running = j.running === true;
    let h = '<dl class="kv">';
    h += keyval("State", running ? "Running" : "Stopped");
    h += keyval("Listening", j.listen || "—");
    h += keyval("Engine posture", (j.tls_intercept ? "TLS interception ON (fingerprint-changing)" : "Blind relay (fingerprint-true)"));
    h += keyval("Auto-scan", j.auto_scan ? "on — passive checks on in-scope capture" : "off");
    h += keyval("Intercept", j.intercept_active ? "holding traffic" : "pass-through");
    h += keyval("Held messages", String(j.pending ?? 0));
    h += keyval("CA directory", j.ca_dir || "—");
    h += keyval("CA present", j.ca_present ? "yes" : "not yet minted");
    h += "</dl>";
    if (running) h += '<p class="ok">Point your browser HTTP and HTTPS proxy at <b>' + esc(j.listen) + "</b>.</p>";
    out("o_proxy_status", h);
    return j;
  },
  async start(){
    const confirm = ck("px_c");
    const j = await api("/api/proxy", {
      op: "start",
      confirm,
      listen: v("px_listen").trim() || "127.0.0.1:8080",
      tls_intercept: ck("px_tls"),
      auto_scan: ck("px_autoscan"),
      intercept: ck("px_intercept"),
      rewrites: v("px_rewrites").trim(),
    });
    out("o_proxy_status", '<p class="ok">Proxy listening on <b>' + esc(j.listen) + "</b>. "
      + (j.tls_intercept ? "TLS interception is ON — the browser must trust Camio's CA first." : "HTTPS is blind-relayed, so the browser's own fingerprint is preserved.") + "</p>");
    await this.status();
  },
  async stop(){ const j = await api("/api/proxy", {op:"stop"}); out("o_proxy_status",'<p>'+esc(j.stopped?"Proxy stopped.":"Already stopped.")+'</p>'); await this.status(); },
  async exportCa(){
    const j = await api("/api/proxy/ca", {op:"export"});
    out("o_proxy_status", '<div class="card"><h2 class="sub">Intercept CA certificate</h2>'
      + '<p class="hint">' + esc(j.import_hint || "") + "</p>"
      + '<button class="ghost" data-action="proxy.downloadCa">Download camio-ca.pem</button>'
      + '<pre class="out mono small">' + esc(j.pem || "") + "</pre></div>");
  },
  async downloadCa(){
    const j = await api("/api/proxy/ca", {op:"export"});
    download("camio-ca.pem", j.pem || "");
    announce("Exported the intercept CA certificate.");
  },
  async peek(){
    const j = await api("/api/proxy/queue", undefined);
    const p = j.pending;
    if (!p) { out("o_proxy_queue", '<p class="hint">Nothing is being held (' + esc(String(j.count ?? 0)) + ' queued).</p>'); return; }
    let h = '<div class="card"><p><b>' + esc(p.kind === "request" ? "Held request" : "Held response") + '</b> <span class="pill">#' + esc(p.id) + '</span></p>';
    if (p.kind === "request") {
      h += '<div class="row"><div class="grow"><label for="pq_method">Method</label><input id="pq_method" value="' + esc(p.method || "") + '"></div>'
        + '<div class="grow"><label for="pq_url">URL</label><input id="pq_url" class="mono" value="' + esc(p.url || "") + '"></div></div>';
      h += '<label for="pq_body">Body</label><textarea id="pq_body" rows="3">' + esc(p.body || "") + "</textarea>";
      h += '<label for="pq_headers">Headers (one <code>Name: value</code> per line)</label><textarea id="pq_headers" rows="4">'
        + esc((p.headers || []).map(([n, val]) => n + ": " + val).join("\n")) + "</textarea>";
    } else {
      h += '<p class="statusline">Status <b>' + esc(p.status) + '</b> for <span class="mono">' + esc(p.for || "") + "</span></p>";
      h += '<label for="pq_body">Response body</label><textarea id="pq_body" rows="6">' + esc(p.body || "") + "</textarea>";
    }
    h += "</div>";
    out("o_proxy_queue", h);
  },
  async forward(){
    const pending = (await api("/api/proxy/queue", undefined)).pending;
    if (!pending) { err("o_proxy_queue", new Error("Nothing is being held.")); return; }
    const edit = pending.kind === "request" ? {
      method: v("pq_method").trim() || undefined,
      url: v("pq_url").trim() || undefined,
      body: $("pq_body") ? v("pq_body") : undefined,
      headers: $("pq_headers") ? v("pq_headers").split("\n") : undefined,
    } : undefined;
    const j = await api("/api/proxy/queue", {id: pending.id, edit});
    out("o_proxy_queue", '<p class="ok">Forwarded ' + esc(pending.kind) + " #" + esc(j.resolved) + ".</p>");
  },
  async drop(){
    const pending = (await api("/api/proxy/queue", undefined)).pending;
    if (!pending) { err("o_proxy_queue", new Error("Nothing is being held.")); return; }
    const j = await api("/api/proxy/queue", {id: pending.id, drop: true});
    out("o_proxy_queue", '<p class="bad">Dropped ' + esc(pending.kind) + " #" + esc(j.resolved) + ".</p>");
  },
  async hold(){
    const j = await api("/api/proxy", {op:"intercept", active: ck("px_hold"), responses: ck("px_hold_resp")});
    out("o_proxy_status", '<p>Intercept ' + (j.intercept_active ? "holding traffic." : "pass-through.") + "</p>");
  }
};

S.oast = {
  html: pageHead("OAST collector", "Self-hosted out-of-band callback collection — a local, free analog of a cloud collaborator. Mint a token, plant its callback URL in a payload, and read the hit that ties back to it.", '<span class="badge state-open">Local</span>')
    + '<div class="card"><div class="row"><div class="grow"><label for="oa_listen">Listen address</label><input id="oa_listen" class="mono" value="0.0.0.0:8888" placeholder="0.0.0.0:8888"></div>'
    + '<div class="grow"><label for="oa_base">Callback base (what the target reaches)</label><input id="oa_base" class="mono" placeholder="oast.example.com:8888"></div>'
    + '<div class="btn-row-end"><label class="chk"><input type="checkbox" id="oa_c"> Confirm (this opens a listening socket)</label></div></div>'
    + '<div class="toolbar"><button class="go" data-action="oast.start">Start collector</button>'
    + '<button data-action="oast.stop">Stop</button><span class="grow"></span>'
    + '<button data-action="oast.mint">Mint token</button>'
    + '<button data-action="oast.interactions">Read interactions</button></div></div>'
    + '<div class="out" id="o_oast_status"></div><div class="out" id="o_oast"></div>',
  async enter(){ try{ await this.status(); }catch(e){err("o_oast_status",e);} },
  async status(){
    const j = await api("/api/oast", undefined);
    let h = '<dl class="kv">';
    h += keyval("State", j.running ? "Running" : "Stopped");
    h += keyval("Listening", j.listen || "—");
    h += keyval("Callback base", j.base || "—");
    h += keyval("Interactions", String(j.interactions ?? 0));
    h += keyval("Durable", j.durable ? "yes — kept in the workspace" : "in memory for this session");
    h += "</dl>";
    if (!j.running) h += '<p class="hint">Start the collector, then mint a token to plant in a payload.</p>';
    out("o_oast_status", h);
    return j;
  },
  async start(){
    const j = await api("/api/oast", {
      op: "start",
      confirm: ck("oa_c"),
      listen: v("oa_listen").trim() || "0.0.0.0:8888",
      base: v("oa_base").trim() || null,
    });
    out("o_oast_status", '<p class="ok">Collector listening on <b>' + esc(j.listen) + "</b> with base <b>" + esc(j.base) + "</b>.</p>");
    await this.status();
  },
  async stop(){ const j = await api("/api/oast", {op:"stop"}); out("o_oast_status",'<p>Collector stopped.</p>'); await this.status(); },
  async mint(){
    const j = await api("/api/oast", {op:"mint"});
    this.token = j.token;
    let h = '<div class="card"><p><b>Token</b> <span class="pill mono">' + esc(j.token) + "</span></p>";
    h += '<p class="statusline"><span class="mono">' + esc(j.callback_url) + "</span></p>";
    h += '<p class="statusline"><span class="mono">' + esc(j.dns_callback_url) + "</span></p>";
    h += '<p class="hint">' + esc(j.note || "") + "</p>";
    h += '<div class="toolbar"><button class="ghost" data-action="oast.check">Check this token</button></div></div>';
    out("o_oast", h);
  },
  async interactions(){
    // Every recorded interaction. A per-token view comes from the Check button
    // on a minted token, which is the correlation an operator actually wants.
    return this.check(null);
  },
  async check(token){
    const payload = token === this.token ? {token} : (token ? {token} : {});
    const j = await api("/api/oast/interactions", payload);
    const rows = j.interactions || [];
    if (!rows.length) { out("o_oast", '<p class="hint">No interactions recorded yet.</p>'); return; }
    let h = '<p class="hint">' + esc(String(j.count)) + " interaction(s).</p>";
    h += '<div class="tablewrap"><table><thead><tr><th>#</th><th>Token</th><th>Method</th><th>Target</th><th>Host</th><th>Source</th><th>At</th></tr></thead><tbody>';
    h += rows.map(r => '<tr><td>' + esc(r.id ?? "") + '</td><td class="mono">' + esc(r.token || "—") + '</td><td>' + esc(r.method || "")
      + '</td><td class="mono">' + esc(r.target || "") + '</td><td>' + esc(r.host || "—") + '</td><td class="mono">' + esc(r.source || "")
      + "</td><td>" + esc(new Date(Number(r.at_ms || 0)).toLocaleString()) + "</td></tr>").join("");
    out("o_oast", h + "</tbody></table></div>");
  }
};

S.backup = {
  html: pageHead("Backup and verify", "Take a consistent copy of the workspace database, or verify an exported evidence bundle's checksums. Both travel as base64 downloads: the workbench never names a file on your disk.")
    + '<div class="card"><h2 class="sub">Backup</h2>'
    + '<p class="hint">A sealed backup is XChaCha20-Poly1305 with a key derived from <code>$CAMIO_BACKUP_PASSPHRASE</code> — read from the environment, exactly as the CLI does, so it never appears in a request body.</p>'
    + '<label class="chk"><input type="checkbox" id="bk_seal"> Seal the backup with the passphrase</label>'
    + '<div class="toolbar"><button class="go" data-action="backup.run">Make backup</button></div></div><div class="out" id="o_backup"></div>'
    + '<div class="card"><h2 class="sub">Verify an evidence bundle</h2>'
    + '<label for="bk_bundle">Exported bundle JSON</label><textarea id="bk_bundle" rows="6" class="mono" placeholder=\'{"schema_version":1,"report":…}\'></textarea>'
    + '<div class="toolbar"><button class="go" data-action="backup.verify">Verify checksums</button></div></div><div class="out" id="o_verify"></div>',
  async run(){
    const seal = ck("bk_seal");
    const j = await api("/api/backup", {op:"backup", encrypt:seal});
    const bytes = j.sealed_base64 || j.backup_base64 || "";
    const name = j.filename || (seal ? "camio-backup.sealed" : "camio-backup.db");
    out("o_backup", '<p class="ok">Backup ready — ' + Number(j.bytes).toLocaleString() + ' byte(s), '
      + (j.encrypted ? "sealed." : "plain SQLite.") + "</p>"
      + '<div class="toolbar"><button class="ghost" data-action="backup.download">Download ' + esc(name) + "</button></div>"
      + (j.encrypted ? '<p class="hint">' + esc(j.note || "") + "</p>" : ""));
    this.pending = {name, text:bytes};
  },
  async download(){
    const pending = this.pending;
    if (!pending) { err("o_backup", new Error("Make a backup first.")); return; }
    // The bytes are binary (a SQLite file, or a sealed container of one), so
    // they go through a blob rather than the text downloader.
    const raw = Uint8Array.from(atob(pending.text), character => character.charCodeAt(0));
    const link = document.createElement("a");
    const url = URL.createObjectURL(new Blob([raw]));
    link.href = url;
    link.download = pending.name;
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 2000);
    announce("Downloaded " + pending.name);
  },
  async verify(){
    const raw = v("bk_bundle").trim();
    if (!raw) { err("o_verify", new Error("Paste the exported bundle JSON first.")); return; }
    const encoded = btoa(unescape(encodeURIComponent(raw)));
    const j = await api("/api/verify_bundle", {bundle_b64: encoded});
    out("o_verify", '<p class="ok">Bundle verified.</p><dl class="kv">'
      + keyval("Evidence exchanges", String(j.exchanges ?? 0))
      + keyval("Unavailable evidence", String((j.unavailable || []).length))
      + keyval("Schema version", String(j.schema_version ?? "—")) + "</dl>");
  }
};

S.audit = {
  html: pageHead("Audit log", "Durable record of gated actions — actor, action class, target, and policy decision.")
    + '<div class="card"><div class="row"><div><label for="au_class">Action class</label><select id="au_class"><option value="">All</option><option>PASSIVE</option><option>ACTIVE</option><option>DESTRUCTIVE</option></select></div>'
    + '<div><label for="au_limit">Limit</label><input id="au_limit" type="number" value="100" min="1" max="1000"></div>'
    + '<div class="btn-row-end"><button class="go" data-action="audit.run">Refresh log</button></div></div></div><div class="out" id="o_audit"></div>',
  async run(){ try{ const j=await api("/api/audit",{class:v("au_class"),limit:Number(v("au_limit"))||100});
    if(!j.rows.length){ out("o_audit",'<p class="hint">No audit entries ('+j.total+' total).</p>'); return; }
    let h='<p class="hint">'+j.total+' total</p><div class="tablewrap"><table><thead><tr><th>#</th><th>Actor</th><th>Class</th><th>Action</th><th>Decision</th><th>Target</th><th>Detail</th></tr></thead><tbody>';
    h+=j.rows.map(r=>'<tr><td>'+esc(r.id)+'</td><td>'+esc(r.actor)+'</td><td class="mono">'+esc(r.class)+'</td><td>'+esc(r.action)+'</td><td><span class="badge">'+esc(r.decision)+'</span></td><td class="mono">'+esc(r.target||"—")+'</td><td>'+esc(r.detail||"")+'</td></tr>').join("");
    out("o_audit",h+'</tbody></table></div>'); }catch(e){err("o_audit",e);} }
};

/* F18 — collections: named groups that span exchanges, findings and tasks.
   Wired to the existing `/api/collection` ops (list / show / add / remove /
   delete). One gap is reported rather than faked: that endpoint has **no
   create op** — it deliberately resolves instead of minting, so a typo'd name
   cannot silently absorb an item (the CLI and this UI agree on that). The
   Create button therefore names the missing server capability and gives the
   CLI command that works today, instead of pretending a collection appeared. */
S.collection = {
  html: pageHead("Collections", "Named groups spanning exchanges, findings, and tasks — the cross-cutting unit above a label. Deleting a collection never touches the referenced rows.")
    + '<div class="card"><div class="row"><div class="grow"><label for="co_name">Collection name</label>'
    + '<input id="co_name" list="co_names" placeholder="idor-on-orders" autocomplete="off"><datalist id="co_names"></datalist></div>'
    + '<div><label for="co_kind">Member kind</label><select id="co_kind"><option>exchange</option><option>finding</option><option>task</option></select></div>'
    + '<div class="narrow"><label for="co_id">Item id</label><input id="co_id" type="number" min="1" placeholder="12"></div></div>'
    + '<div class="toolbar">'
    + button("List collections", 'data-action="collection.run"', "go small")
    + button("Show members", 'data-action="collection.show"', "ghost small")
    + button("Add member", 'data-action="collection.add"', "ghost small")
    + button("Create collection", 'data-action="collection.create"', "ghost small")
    + button("Delete collection", 'data-action="collection.del" id="co-delete"', "ghost small")
    + "</div>"
    + '<p class="hint">Members are added by kind + id. <b>Create</b> tells you if this workbench\'s API cannot mint one yet; <b>Delete</b> asks twice before it removes a collection (its rows are never touched).</p>'
    + '<p class="statusline" id="co_status" role="status" aria-live="polite"></p></div>'
    + '<div class="out" id="o_collection" role="region" aria-label="Collections"></div>',
  armedDelete: null,
  _status(message) { const el = $("co_status"); if (el) el.textContent = message; announce(message); },
  async run() {
    // A refresh also disarms: an armed delete whose collection has already
    // gone must not stay in the "press again to delete" state.
    if (this.armedDelete) this._armDelete(this.armedDelete, false);
    this.armedDelete = null;
    try {
      const j = await api("/api/collection", { op: "list" });
      const names = j.collections.map(c => c.name);
      out("co_names", names.map(name => '<option value="' + esc(name) + '"></option>').join(""));
      if (!j.collections.length) { out("o_collection", '<p class="hint">No collections yet.</p>'); return; }
      out("o_collection", '<div class="tablewrap"><table><caption class="sr-only">Collections with member counts</caption><thead><tr><th>#</th><th>Name</th><th>Members</th><th>Open</th><th>Delete</th></tr></thead><tbody>'
        + j.collections.map(c => '<tr><td>' + esc(c.id) + '</td><td class="mono">' + esc(c.name) + '</td><td>' + esc(c.item_count) + "</td><td>"
          + button("Members", 'data-collection-show="' + esc(c.name) + '" aria-label="Show members of ' + esc(c.name) + '"', "ghost small") + "</td><td>"
          + button("Delete", 'data-collection-delete="' + esc(c.name) + '" aria-label="Delete collection ' + esc(c.name) + '"', "ghost small")
          + "</td></tr>").join("") + "</tbody></table></div>");
      this._status(j.collections.length + " collection(s).");
    } catch (e) { err("o_collection", e); }
  },
  async show(name = v("co_name")) {
    if (!name.trim()) { this._status("Enter a collection name first."); return; }
    try {
      const j = await api("/api/collection", { op: "show", name });
      const openers = { exchange: "exchange", finding: "finding", task: "task" };
      const rows = j.items.map(item => {
        const kind = esc(item.kind), ref = esc(item.ref_id);
        const opener = openers[item.kind] === "exchange" ? button("Open exchange", 'data-exchange="' + ref + '"', "ghost small")
          : openers[item.kind] === "finding" ? button("Triage finding", 'data-finding="' + ref + '"', "ghost small")
          : button("Open task", 'data-task="' + ref + '"', "ghost small");
        return '<tr><td><span class="collection-member-kind">' + kind + '</span></td><td class="mono">#' + ref + "</td><td>" + opener + "</td><td>"
          + button("Remove", 'data-collection-remove="' + esc(name) + '" data-collection-kind="' + kind + '" data-collection-id="' + ref + '"', "ghost small") + "</td></tr>";
      }).join("");
      out("o_collection", '<h2 class="sub">' + esc(name) + "</h2>"
        + (j.items.length
          ? '<div class="tablewrap"><table><caption class="sr-only">Members of ' + esc(name) + '</caption><thead><tr><th>Kind</th><th>Item</th><th>Open</th><th>Remove</th></tr></thead><tbody>' + rows + "</tbody></table></div>"
          : '<p class="hint">This collection is empty — add a member above.</p>')
        + '<div class="toolbar"><button class="ghost small" data-action="collection.run">Back to the list</button></div>');
      this._status(name + " has " + j.items.length + " member(s).");
    } catch (e) { err("o_collection", e); }
  },
  async add() {
    const name = v("co_name").trim();
    if (!name) { this._status("Enter a collection name first."); return; }
    const id = Number(v("co_id"));
    if (!id) { this._status("Enter the item id to add."); return; }
    try {
      const j = await api("/api/collection", { op: "add", name, kind: v("co_kind"), id });
      this._status((j.added ? "Added " : "Already in the collection: ") + v("co_kind") + " #" + id);
      await this.show(name);
    } catch (e) { err("o_collection", e); }
  },
  async removeMember(name, kind, id) {
    try {
      await api("/api/collection", { op: "remove", name, kind, id });
      this._status("Removed " + kind + " #" + id + " from " + name);
      await this.show(name);
    } catch (e) { err("o_collection", e); }
  },
  /// Two-step delete: the first press arms every delete control for that
  /// collection (visible label change + status line), the second press
  /// executes. Naming the collection in the armed label is what makes the
  /// confirmation meaningful rather than a generic dialog.
  _deleteButtons(name) {
    const all = Array.from(document.querySelectorAll("[data-collection-delete]"));
    const matches = all.filter(button => button.dataset.collectionDelete === name);
    if (!$("co-delete") || v("co_name").trim() === name) matches.push($("co-delete"));
    return matches;
  },
  _armDelete(name, armed) {
    for (const button of this._deleteButtons(name)) {
      if (armed) {
        if (!button.dataset.idleLabel) button.dataset.idleLabel = button.textContent.trim();
        button.textContent = "Confirm delete " + name + "?";
        button.setAttribute("aria-describedby", "co_status");
      } else {
        button.textContent = button.dataset.idleLabel || "Delete";
        button.removeAttribute("aria-describedby");
        delete button.dataset.idleLabel;
      }
      button.classList.toggle("collection-arm", armed);
    }
  },
  async del(name = v("co_name")) {
    if (!name.trim()) { this._status("Enter a collection name to delete."); return; }
    if (this.armedDelete !== name) {
      this.armedDelete = name;
      this._armDelete(name, true);
      this._status("Press Delete again to remove the collection " + name + " — its exchanges, findings and tasks are never touched.");
      return;
    }
    try {
      await api("/api/collection", { op: "delete", name });
      this.armedDelete = null;
      this._armDelete(name, false);
      this._status("Deleted collection " + name + ".");
      await this.run();
    } catch (e) { this._armDelete(name, false); err("o_collection", e); }
  },
  /// Honest missing-capability path: this endpoint resolves names and refuses
  /// to mint one, and there is no create op to call. Say so, and name the
  /// command that does the job today.
  async create() {
    const name = v("co_name").trim();
    if (!name) { this._status("Enter a name for the new collection."); return; }
    try {
      const j = await api("/api/collection", { op: "create", name });
      this._status("Collection `" + (j.name || name) + "` ready (#" + esc(j.id) + ").");
      await this.run();
    } catch (e) { err("o_collection", e); }
  },
  async enter() { await this.run(); }
};
S.baseline = {
  html: pageHead("Baselines", "Pin a stored exchange as a baseline, then diff later exchanges against it to see what changed.")
    + '<div class="card"><div class="row"><div><label for="bl_name">Name</label><input id="bl_name" placeholder="prod"></div>'
    + '<div><label for="bl_id">Exchange id</label><input id="bl_id" type="number" min="1"></div>'
    + '<div><label for="bl_ctx">Context</label><input id="bl_ctx" type="number" value="3" min="0"></div></div>'
    + '<label class="chk"><input type="checkbox" id="bl_req"> Diff requests instead of responses</label>'
    + '<div class="toolbar"><button class="go" data-action="baseline.run">List</button>'
    + '<button class="ghost" data-action="baseline.set">Set baseline</button>'
    + '<button class="ghost" data-action="baseline.diff">Diff</button>'
    + '<button class="ghost" data-action="baseline.rm">Remove</button></div></div><div class="out" id="o_baseline"></div>',
  async run(){ try{ const j=await api("/api/baseline",{op:"list"});
    out("o_baseline", j.baselines.length?'<div class="tablewrap"><table><thead><tr><th>Name</th><th>Exchange</th></tr></thead><tbody>'+j.baselines.map(b=>'<tr><td>'+esc(b.name)+'</td><td>#'+esc(b.exchange_id)+'</td></tr>').join("")+'</tbody></table></div>':'<p class="hint">No baselines.</p>'); }catch(e){err("o_baseline",e);} },
  async set(){ try{ await api("/api/baseline",{op:"set",name:v("bl_name"),exchange_id:Number(v("bl_id"))}); this.run(); }catch(e){err("o_baseline",e);} },
  async diff(){ try{ const j=await api("/api/baseline",{op:"diff",name:v("bl_name"),exchange_id:Number(v("bl_id")),request:ck("bl_req"),context:Number(v("bl_ctx")||3)});
    if(j.identical){ out("o_baseline",'<p class="statusline">Identical to baseline #'+esc(j.baseline_id)+'.</p>'); return; }
    const nl=String.fromCharCode(10);
    out("o_baseline",'<pre class="out">'+j.diff.split(nl).map(l=>'<span class="'+(l.startsWith("+")?"diff-insert":l.startsWith("-")?"diff-delete":"")+'">'+esc(l)+'</span>').join(nl)+'</pre>'); }catch(e){err("o_baseline",e);} },
  async rm(){ try{ await api("/api/baseline",{op:"rm",name:v("bl_name")}); this.run(); }catch(e){err("o_baseline",e);} }
};

S.label = {
  html: pageHead("Labels", "Organizer labels on exchanges. List all, or show/add/remove labels for one exchange.")
    + '<div class="card"><div class="row"><div><label for="lb_id">Exchange id</label><input id="lb_id" type="number" min="1"></div>'
    + '<div><label for="lb_label">Label</label><input id="lb_label" placeholder="triage"></div></div>'
    + '<div class="toolbar"><button class="go" data-action="label.run">List all</button>'
    + '<button class="ghost" data-action="label.show">Show</button>'
    + '<button class="ghost" data-action="label.add">Add</button>'
    + '<button class="ghost" data-action="label.rm">Remove</button></div></div><div class="out" id="o_label"></div>',
  async run(){ try{ const j=await api("/api/label",{op:"list"});
    out("o_label", j.labels.length?'<div class="tablewrap"><table><thead><tr><th>Label</th><th>Count</th></tr></thead><tbody>'+j.labels.map(l=>'<tr><td><span class="pill">'+esc(l.label)+'</span></td><td>'+esc(l.count)+'</td></tr>').join("")+'</tbody></table></div>':'<p class="hint">No labels.</p>'); }catch(e){err("o_label",e);} },
  async show(){ try{ const j=await api("/api/label",{op:"show",id:Number(v("lb_id"))});
    out("o_label",'<p class="hint">exchange #'+esc(v("lb_id"))+': '+(j.labels.length?j.labels.map(esc).join(", "):"(no labels)")+'</p>'); }catch(e){err("o_label",e);} },
  async add(){ try{ await api("/api/label",{op:"add",id:Number(v("lb_id")),label:v("lb_label")}); this.show(); }catch(e){err("o_label",e);} },
  async rm(){ try{ await api("/api/label",{op:"remove",id:Number(v("lb_id")),label:v("lb_label")}); this.show(); }catch(e){err("o_label",e);} }
};

S.encodechain = {
  html: pageHead("Encode chain", "Compose encodings in sequence for WAF evasion — e.g. <code>url&gt;url</code> or <code>html&gt;url</code>.")
    + '<div class="card"><label for="ec_p">Payloads (one per line)</label><textarea id="ec_p" class="tall" spellcheck="false" placeholder="&lt;script&gt;alert(1)&lt;/script&gt;"></textarea>'
    + '<div class="row"><div class="grow"><label for="ec_chain">Chain (encodings separated by &gt;)</label><input id="ec_chain" class="mono" placeholder="url>url"></div>'
    + '<div class="btn-row-end"><button class="go" data-action="encodechain.run">Run chain</button></div></div></div><div class="out" id="o_encodechain"></div>',
  async run(){ try{ const j=await api("/api/encode_chain",{payloads:v("ec_p"),chain:v("ec_chain")});
    out("o_encodechain",'<p class="hint">'+j.count+' payload(s) · chain=['+esc(j.chain)+']'+(j.truncated?' (first '+(j.payloads||[]).length+')':'')+'</p><pre class="out">'+(j.payloads||[]).map(esc).join("\n")+'</pre>'); }catch(e){err("o_encodechain",e);} }
};

S.chains = {
  html: pageHead("Attack chains", "Multi-step exploitation paths composed from stored findings — and the executable versions, where step 2 is built from step 1's response.")
    + '<div class="toolbar"><button class="go" data-action="chains.run">Suggest attack chains</button>'
    + '<button data-action="chains.plan">Plan executable chains</button>'
    + '<button data-action="chains.execute">Run executable chain (sends)</button></div>'
    + '<div class="card"><div class="row">'
    + '<div class="grow"><label for="ch_url">Base URL</label><input id="ch_url" class="mono" placeholder="https://target/search?q=hi"></div>'
    + '<div><label for="ch_oast">OAST base (optional)</label><input id="ch_oast" class="mono" placeholder="https://oast.example/tok"></div>'
    + '<label class="inline" for="ch_body"><input id="ch_body" type="checkbox"> inject into body</label>'
    + '</div><p class="hint">A chain builds its requests from one base request. Every step is scope re-checked '
    + 'as it runs, because a step\'s URL can be produced by the previous step\'s response.</p></div>'
    + '<div class="out" id="o_chains"></div>',
  async run(){ try{ const j=await api("/api/attack_chains",{});
    if(!(j.chains||[]).length){ out("o_chains",'<p class="hint">No multi-step chains from '+j.finding_count+' finding(s).</p>'); return; }
    let h='<p class="hint">'+j.chains.length+' chain(s) from '+j.finding_count+' finding(s)</p>';
    h+=j.chains.map(c=>'<div class="chain-card"><p><b>'+esc(c.name)+'</b> <span class="badge '+sevClass(c.severity)+'">'+esc(titleCase(c.severity))+'</span></p><ol>'+(c.steps||[]).map(s=>'<li>'+esc(s)+'</li>').join("")+'</ol><p class="hint">'+esc(c.rationale)+'</p></div>').join("");
    out("o_chains",h); }catch(e){err("o_chains",e);} },
  // The shared POST body of the plan/execute handlers, so the two cannot drift
  // on what they send.
  payload() {
    return {
      url: v("ch_url").trim(),
      oast: v("ch_oast").trim() || null,
      body_site: $("#ch_body") ? $("#ch_body").checked : false
    };
  },
  renderPlan(j) {
    let h = '<p class="hint">' + (j.chains || []).length + ' executable chain(s) · ' + esc(j.note || "") + '</p>';
    h += (j.chains || []).map(c => '<div class="chain-card"><p><b>' + esc(c.name) + '</b> '
      + '<span class="badge ' + sevClass(c.severity) + '">' + esc(titleCase(c.severity)) + '</span> '
      + '<span class="badge state-running">' + esc(c.projected_requests) + ' request(s)</span></p>'
      + '<ol>' + (c.steps || []).map(s => '<li>' + esc(s) + '</li>').join("") + '</ol>'
      + '<p class="hint">plan: ' + esc(c.summary) + '</p>'
      + '<p class="hint">gated on ' + esc((c.rules || []).join(" + ")) + ' · ' + esc(c.rationale) + '</p>'
      + (c.skipped || []).length ? '<p class="hint">will be skipped: '
        + c.skipped.map(([label, why]) => esc(label) + ' (' + esc(why) + ')').join(", ") + '</p>' : ''
      + (c.conditional || []).length ? '<p class="hint">runtime-conditional: '
        + c.conditional.map(([label, why]) => esc(label) + ' (' + esc(why) + ')').join(", ") + '</p>' : ''
      + '</div>').join("");
    return h;
  },
  renderRun(j) {
    let h = '<p class="statusline">' + badge(j.status === "ran" ? "ran" : "planned") + ' ' + esc(j.scope || "")
      + ' · ' + esc(j.engine || "") + (j.fingerprint_matched ? " (fingerprint-matched)" : "") + '</p>';
    h += (j.chains || []).map(c => {
      let rows = (c.steps || []).map(s => {
        const status = s.status === null || s.status === undefined ? "no response" : s.status;
        const payload = s.payload ? ' payload=<span class="mono">' + esc(s.payload) + '</span>' : '';
        const error = s.error ? ' <span class="badge bad">' + esc(s.error) + '</span>' : '';
        const extracted = (s.extracted || []).length
          ? '<ul class="hint">' + s.extracted.map(([k, val]) => '<li>' + esc(k) + ' = <span class="mono">' + esc(val) + '</span></li>').join("") + '</ul>'
          : '';
        return '<li>' + esc(s.label) + payload + ' → ' + esc(String(status)) + error + extracted + '</li>';
      }).join("");
      const skipped = (c.skipped || []).length
        ? '<p class="hint">skipped: ' + c.skipped.map(([label, why]) => esc(label) + ' (' + esc(why) + ')').join(", ") + '</p>' : '';
      const signals = (c.signals || []).length
        ? '<ul class="hint">' + c.signals.map(sig => '<li>' + esc(sig) + '</li>').join("") + '</ul>' : '';
      const aborted = c.aborted ? '<p class="badge bad">aborted: ' + esc(c.aborted) + '</p>' : '';
      return '<div class="chain-card"><p><b>' + esc(c.name) + '</b> '
        + '<span class="badge state-running">' + esc(c.requests_sent) + ' request(s)</span></p>'
        + '<ol>' + rows + '</ol>' + skipped + signals + aborted + '</div>';
    }).join("");
    if (j.passive_findings) h += '<p class="statusline">' + badge("passive") + ' ' + j.passive_findings + ' finding(s) from the chain\'s traffic.</p>';
    return h;
  },
  async plan() {
    const payload = this.payload();
    if (!payload.url) { err("o_chains", new Error("enter the base URL the chain builds from")); return; }
    out("o_chains", loading);
    try { out("o_chains", this.renderPlan(await api("chain_run", payload))); }
    catch (e) { err("o_chains", e); }
  },
  async execute() {
    const payload = this.payload();
    if (!payload.url) { err("o_chains", new Error("enter the base URL the chain builds from")); return; }
    out("o_chains", loading);
    try {
      const j = await api("chain_run", { ...payload, confirm: true });
      out("o_chains", this.renderRun(j));
      announce("Chain run finished: " + (j.chains || []).length + " chain(s).");
    } catch (e) { err("o_chains", e); }
  }
};

S.status = {
  html: [
    '<div class="hero-compact"><div>',
    '<div class="eyebrow"><span class="pulse" aria-hidden="true"></span>Workspace overview</div>',
    '<h1 id="overview-name" tabindex="-1">Local workspace</h1><p class="hint" id="overview-hint">Review traffic and evidence stored in this project.</p>',
    '<div class="hero-actions"><button class="go" data-go="assessment">Assess a target</button><button class="ghost" data-go="import">Import traffic</button><button class="ghost" data-go="replay">Open Repeater</button><button class="ghost" data-go="history">Browse history <svg class="ico arrow" viewBox="0 0 16 16" aria-hidden="true" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><path d="M3 8h9M9 5l3 3-3 3"/></svg></button></div></div>',
    '<div class="instrument"><div class="term-bar"><span></span><span></span><span></span><i>Request transport</i></div><dl id="overview-transport"><dt>Status</dt><dd>Connecting…</dd></dl></div></div>',
    '<div class="metrics" id="metrics" role="group" aria-label="Workspace totals"></div>',
    '<div id="overview-severity" role="group" aria-label="Findings by severity"></div>',
    '<div class="dashboard-lower"><div class="panel"><div class="panel-head"><h2>Recent traffic</h2><button class="ghost small" data-go="history">View history</button></div><div id="overview-traffic"></div></div>',
    '<div class="panel"><div class="panel-head"><h2>Passive scan runs</h2><button class="ghost small" data-go="tasks">View runs</button></div><div class="panel-body task-list" id="overview-tasks"></div></div></div>'
  ].join(""),
  async enter() {
    if (meta) this.transport();
    try {
      const data = await api("workspace", {});
      setWorkspace(data.workspace);
      output("overview-name", workspace.project.name);
      output("overview-hint", workspace.exchanges
        ? "Review captured exchanges and track the findings they support."
        : "Import a capture to start reviewing traffic and evidence.");
      out("metrics", [
        ["history", "Exchanges", workspace.exchanges, "list"],
        ["findings", "Open findings", workspace.open_findings, "alert"],
        ["integrations", "Imported artifacts", workspace.artifacts, "plug"],
        ["library", "Saved exchanges", workspace.saved_exchanges, "bookmark"]
      ].map(([view, label, count, ico]) =>
        '<button class="metric" data-go="' + view + '"><span class="metric-head">' + iconSvg(ico) + '<svg class="ico arrow" viewBox="0 0 16 16" aria-hidden="true" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><path d="M5 11L11 5M6 5h5v5"/></svg></span>'
        + "<strong>" + Number(count).toLocaleString() + "</strong><small>" + label + "</small></button>").join(""));
      const sev = data.severity_counts || [];
      out("overview-severity", sev.length
        ? '<div class="severity-strip"><span class="severity-strip-label">Findings by severity</span>' + sev.map(row => '<button class="pill ' + sevClass(row[0]) + '" data-go="findings">' + esc(titleCase(row[0])) + ": " + Number(row[1]).toLocaleString() + "</button>").join("") + "</div>"
        : "");
      out("overview-traffic", data.exchanges.length ? exchangeTable(data.exchanges) : '<div class="empty"><p>No traffic has been recorded here.</p><button class="ghost small" data-go="import">Import a HAR or Burp archive</button></div>');
      out("overview-tasks", data.tasks.length ? taskLinks(data.tasks) : '<div class="empty"><p>Passive scan runs will appear here.</p><button class="ghost small" data-go="scan">Run a passive scan</button></div>');
    } catch (error) {
      if (sessionKey) {
        // Clear the tiles a failed refresh could not replace, so a mid-session
        // failure does not leave the previous load's numbers on screen next to
        // the error as if they were still current.
        out("metrics", "");
        out("overview-severity", "");
        out("overview-tasks", "");
        err("overview-traffic", error);
      }
    }
  },
  transport() {
    out("overview-transport", "<dt>Engine</dt><dd>" + esc(meta.engine) + "</dd><dt>Profile</dt><dd>" + esc(meta.profile)
      + "</dd><dt>Target</dt><dd>" + esc(meta.fingerprint_target) + "</dd><dt>Parity</dt><dd>"
      + esc(meta.fingerprint_matched ? "Matched preset" : (meta.parity_note || "Approximation (unmeasured)")) + "</dd>");
  }
};
function setWorkspace(value) {
  workspace = value;
  output("workspace-name", workspace.project.name);
  // Fill an empty field only: overwriting a name the operator is typing would
  // discard their edit when another tab (or the CLI) renames the project.
  if ($("workspace-input") && !v("workspace-input")) $("workspace-input").value = workspace.project.name;
}

function historySurface(search) {
  const id = search ? "query" : "history";
  const target = "o_" + id;
  const chips = [
    ["All", ""],
    ["4xx / 5xx", "resp.code.gte:400"],
    ["5xx", "resp.code.gte:500"],
    ["GET", "req.method.eq:GET"],
    ["POST", "req.method.eq:POST"],
    ["Large (>10KB)", "resp.len.gt:10240"],
    ["Imported", "source.eq:import"]
  ];
  return {
    html: pageHead(search ? "CamioQL" : "History", search ? "Filter stored exchanges by method, URL, status, headers, or body text." : "Inspect stored exchanges and save evidence to the library.")
      + '<div class="card"><div class="row"><div class="grow"><label for="' + id + '_q">CamioQL filter</label><input class="mono" id="' + id
      + '_q" maxlength="1024" list="query-examples" placeholder="resp.code.gte:400"></div><div class="narrow"><label for="' + id
      + '_limit">Page size</label><select id="' + id + '_limit"><option>25</option><option selected>50</option><option>100</option><option>200</option></select></div></div>'
      + '<div class="quick-chips">' + chips.map(([lbl, q]) => '<button type="button" class="chip-btn" data-chip-query="' + esc(q) + '">' + esc(lbl) + "</button>").join("") + '</div>'
      + '<div class="toolbar"><button class="go" data-action="' + id + '.reset">Apply filter</button><button class="ghost" data-action="' + id + '.clear">Clear</button>'
      + '<label class="sr-only" for="' + id + '_saved">Saved queries</label><select class="toolbar-select" id="' + id + '_saved"><option value="">Saved queries</option></select>'
      + '<button class="ghost" data-action="' + id + '.useSaved">Load saved</button></div><details><summary>Save current query</summary>'
      + '<div class="row"><div class="grow"><label for="' + id + '_name">Query name</label><input id="' + id + '_name" maxlength="100"></div>'
      + '<div class="btn-row-end"><button class="ghost" data-action="' + id + '.save">Save query</button></div></div>'
      + '</details></div><div class="out" id="' + target + '"></div>',
    cursors: [null],
    sort: { key: "id", asc: false },
    filter: "",
    limit: 50,
    result: null,
    requestId: 0,
    async enter() {
      await Promise.all([this.result ? Promise.resolve() : this.reset(), this.loadSaved()]);
    },
    async reset() {
      this.filter = v(id + "_q").trim();
      this.limit = Number(v(id + "_limit"));
      this.cursors = [null];
      await this.load();
    },
    async clear() {
      $(id + "_q").value = "";
      await this.reset();
    },
    async next() {
      this.cursors.push(this.result.next_before);
      await this.load();
    },
    async previous() {
      this.cursors.pop();
      await this.load();
    },
    async load() {
      const requestId = ++this.requestId;
      out(target, loading);
      try {
        const result = await api("query", { query: this.filter, before: this.cursors.at(-1), limit: this.limit });
        if (requestId !== this.requestId) return;
        this.result = result;
        this.render();
        announce(this.result.count + " exchanges on page " + this.cursors.length);
      } catch (error) { if (requestId === this.requestId) err(target, error); }
    },
    render() {
      const rows = [...this.result.exchanges];
      const {key, asc} = this.sort;
      rows.sort((left, right) => {
        const a = left[key] ?? "", b = right[key] ?? "";
        const cmp = typeof a === "number" && typeof b === "number" ? a - b : String(a).localeCompare(String(b));
        return asc ? cmp : -cmp;
      });
      out(target, '<div class="toolbar"><span class="statusline">' + rows.length + " exchanges · Page " + this.cursors.length
        + (this.result.skipped_large ? " · " + this.result.skipped_large + " oversized exchanges skipped in body search" : "")
        + '</span><span class="spacer"></span>'
        + (this.cursors.length > 1 ? button("Previous", 'data-action="' + id + '.previous"') : "")
        + (this.result.next_before ? button("Next", 'data-action="' + id + '.next"') : "")
        + "</div>" + exchangeTable(rows, this.sort));
    },
    async loadSaved() {
      try {
        const result = await api("queries", {});
        const select = $(id + "_saved");
        select.replaceChildren(new Option("Saved queries", ""));
        for (const query of result.queries) select.add(new Option(query.name, query.expression));
      } catch (error) { if (!this.result && sessionKey) err(target, error); }
    },
    async useSaved() {
      if (v(id + "_saved")) {
        $(id + "_q").value = v(id + "_saved");
        await this.reset();
      }
    },
    async save() {
      await api("queries/save", { name: v(id + "_name"), expression: v(id + "_q") });
      await this.loadSaved();
      announce("Saved query " + v(id + "_name"));
      $(id + "_name").value = "";
    }
  };
}
S.history = historySurface(false);
S.query = historySurface(true);

S.scan = {
  html: pageHead("Passive scan", "Passive checks over traffic you already have — nothing is sent. Every finding links directly to the exchange that justified it.", '<span class="badge state-completed">Passive</span>')
    + '<div class="card"><div class="row"><div class="grow"><label for="sc_q">CamioQL filter</label><input id="sc_q" class="mono" list="query-examples" maxlength="1024" placeholder="Every exchange in the review window"></div>'
    + '<div><label for="sc_limit">Exchanges to examine</label><input id="sc_limit" type="number" min="1" max="1000" value="200"></div></div>'
    + '<label class="chk"><input type="checkbox" id="sc_save" checked> Add findings to triage</label><div class="toolbar"><button class="go" data-action="scan.run">Run passive scan</button>'
    + '<button class="ghost" data-go="tasks">View tasks</button></div></div><div id="o_scan"></div>'
    + '<div class="card"><h2 class="sub">One-shot scan</h2>'
    + '<p class="hint">A synchronous scan that answers in the page. The run above is a durable, cancellable task you can come back to; this one answers immediately and can be narrowed by check.</p>'
    + '<div class="row"><div class="grow"><label for="sc_only">Only these checks (comma-separated ids)</label><input id="sc_only" class="mono" placeholder="missing-security-headers,sensitive-path-exposure"></div>'
    + '<div class="grow"><label for="sc_exclude">Exclude these checks</label><input id="sc_exclude" class="mono"></div>'
    + '<div><label for="sc_minsev">Minimum severity</label><select id="sc_minsev"><option value="info">Info</option><option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option><option value="critical">Critical</option></select></div></div>'
    + '<div class="toolbar"><button data-action="scan.oneshot">Run scan now (no background task)</button>'
    + '<button class="ghost" data-go="findings">Open findings</button></div></div><div id="o_scan_oneshot"></div>',
  async oneshot(){
    try {
      const j = await api("/api/scan", {
        query: v("sc_q"),
        limit: num("sc_limit", 200, 1, 1000),
        save: ck("sc_save"),
        only: v("sc_only").trim() || undefined,
        exclude: v("sc_exclude").trim() || undefined,
        min_severity: v("sc_minsev"),
      });
      if (!j.finding_count) { out("o_scan_oneshot", '<p class="ok">' + j.exchanges_scanned + ' exchange(s) scanned, ' + j.checks_run + ' check(s) run — no findings.</p>'); return; }
      let h = '<p class="statusline">' + j.exchanges_scanned + ' exchange(s) · ' + j.checks_run + ' check(s) · '
        + '<b>' + j.finding_count + '</b> finding(s)' + (j.saved ? ' saved to triage' : '') + '</p>';
      h += findingTable(j.findings);
      out("o_scan_oneshot", h);
    } catch (e) { err("o_scan_oneshot", e); }
  },
  async run() {
    try {
      const result = await api("review/start", { query: v("sc_q"), limit: num("sc_limit", 200, 1, 1000), save: ck("sc_save") });
      S.tasks.selected = result.id;
      S.tasks.offset = 0;
      show("tasks");
      announce("Started review " + result.id);
    } catch (error) { err("o_scan", error); }
  }
};
function taskLinks(tasks) {
  return tasks.map(job => '<button type="button" class="task-link" data-task="' + esc(job.id) + '"><span><strong>' + esc(job.workflow?.name || "Passive review") + ' #' + esc(job.id)
    + '</strong><small>' + esc(job.scanned) + " scanned · " + esc(job.findings) + "</small></span>" + badge(job.state) + "</button>").join("");
}
function archiveDetails(archive, active) {
  if (!archive) return "";
  let text = active ? "Importing archive" : "Import incomplete";
  if (archive.imported !== null) {
    const exchanges = archive.imported === 1 ? " exchange " : " exchanges ";
    const warnings = archive.warning_count === 1 ? " warning" : " warnings";
    text = archive.imported + exchanges + (archive.reused ? "reused" : "imported") + " · " + archive.warning_count + warnings;
  }
  return '<p class="statusline">' + esc(archive.name) + ' · ' + esc(text) + '</p>'
    + (archive.sha256 ? '<p class="statusline mono archive-digest">SHA-256 ' + esc(archive.sha256) + '</p>' : '')
    + (archive.warnings?.length ? '<details><summary>Import warnings</summary><ul>'
      + archive.warnings.map(warning => '<li>' + esc(warning) + '</li>').join('') + '</ul></details>' : '');
}
S.tasks = {
  html: pageHead("Passive scan runs", "Progress, stop controls, and saved results for passive scans of stored traffic.")
    + '<div class="toolbar"><button class="go" data-go="scan">New passive review</button>'
    + '<button class="ghost" data-action="tasks.enter">Refresh</button></div><div class="task-list" id="task-list"></div>'
    + '<div class="toolbar" id="task-controls" hidden><button class="ghost" data-action="tasks.cancel" id="cancel-review">Cancel review</button>'
    + '<button class="ghost" data-action="tasks.previous" id="previous-review-results">Previous results</button><button class="ghost" data-action="tasks.next" id="next-review-results">Next results</button></div>'
    + '<div class="toolbar" id="task-report-controls" hidden><label class="sr-only" for="task-report-format">Review report format</label><select id="task-report-format" class="toolbar-select">'
    + '<option value="markdown">Markdown</option><option value="json">JSON</option><option value="html">HTML</option><option value="sarif">SARIF</option></select>'
    + '<button class="ghost" data-action="tasks.report">Export run report</button><button class="ghost" data-action="tasks.bundle">Export evidence bundle</button>'
    + '<span id="task-report-feedback" role="status"></span></div>'
    + '<p class="statusline" id="task-live" role="status" aria-live="polite"></p><div class="out" id="o_tasks"></div>',
  selected: null,
  offset: 0,
  nextOffset: null,
  active: false,
  polling: false,
  async enter() {
    if (this.polling) return;
    this.polling = true;
    try {
      const data = await api("review/tasks", {});
      const wasActive = this.active;
      this.active = data.tasks.some(task => ["pending", "running"].includes(task.state));
      // Announce a *transition*, not every poll: a live region that restates
      // "running, 3 of 12" every 1.2 s is noise, and one that never speaks
      // hides the only moment that matters.
      if (wasActive !== undefined && wasActive !== this.active) {
        const label = this.active ? "A review is running." : "No review is running.";
        const live = $("task-live");
        if (live) live.textContent = label;
        announce(label);
      }
      const listing = data.tasks.length ? taskLinks(data.tasks) : '<div class="empty"><p>No review runs yet.</p></div>';
      if (listing !== this.lastListing) {
        out("task-list", listing);
        this.lastListing = listing;
      }
      this.selected ??= data.tasks[0]?.id;
      if (this.selected) await this.details();
    } catch (error) { err("o_tasks", error); }
    finally { this.polling = false; }
  },
  async details() {
    const id = this.selected, offset = this.offset;
    const {task, findings, next_offset} = await api("review/task", { id, offset });
    if (id !== this.selected || offset !== this.offset) return;
    this.nextOffset = next_offset;
    const active = ["pending", "running"].includes(task.state);
    $("task-controls").hidden = false;
    $("cancel-review").hidden = !active;
    $("task-report-controls").hidden = active;
    $("previous-review-results").hidden = this.offset === 0;
    $("next-review-results").hidden = next_offset === null;
    const details = '<div class="card"><h2 class="sub">Passive review #' + esc(task.id) + " " + badge(task.state) + "</h2>"
      + '<progress aria-label="Exchanges examined" max="' + esc(task.limit) + '" value="' + esc(task.examined) + '"></progress><p class="statusline">'
      + esc(task.examined) + " examined · " + esc(task.scanned) + " matched · " + esc(task.findings) + " findings"
      + (task.skipped_large ? " · " + task.skipped_large + " oversized exchanges skipped" : "")
      + (task.omitted ? " · " + task.omitted + " candidates above per-exchange limit" : "")
      + (task.save ? " · Findings saved to triage" : " · Findings kept with the task") + "</p>"
      + (task.workflow ? '<p class="statusline">' + esc(task.workflow.name) + " · Version " + esc(task.workflow.version) + "</p>" : "")
      + archiveDetails(task.archive, active)
      + (task.query ? '<p class="mono">' + esc(task.query) + "</p>" : "")
      + (task.error ? '<p class="err">' + esc(task.error) + "</p>" : "") + "</div>" + findingTable(findings);
    if (this.lastDetails !== details) {
      out("o_tasks", details);
      this.lastDetails = details;
    }
    if (task.archive?.sha256 && !task.archive.reused && this.importRefreshedFor !== id) {
      this.importRefreshedFor = id;
      S.history.result = null;
      S.query.result = null;
    }
  },
  async report() {
    await this.exportFile("report", {format: v("task-report-format")}, "Run report downloaded.");
  },
  async bundle() {
    await this.exportFile("bundle", {}, "Evidence bundle downloaded.");
  },
  async exportFile(kind, options, notice) {
    try {
      const result = await api("review/" + kind, {id: this.selected, ...options});
      download(result.filename, result.content);
      output("task-report-feedback", notice);
    } catch (error) { err("task-report-feedback", error); }
  },
  async cancel() {
    const result = await api("review/cancel", { id: this.selected });
    announce(result.cancelled ? "Review cancelled" : "The review already ended");
    await this.enter();
  },
  async next() { this.offset = this.nextOffset; await this.details(); },
  async previous() { this.offset = Math.max(0, this.offset - 50); await this.details(); }
};

S.workflows = {
  html: pageHead("Saved scan plans", "A versioned passive scan you can repeat: the same filter, the same checks, the same limits.")
    + '<div class="card"><div class="row"><div><label for="workflow-select">Saved workflow</label><select id="workflow-select"><option value="">New workflow</option></select></div>'
    + '<div><label for="workflow-version">Version</label><select id="workflow-version" disabled><option value="">New draft</option></select></div></div>'
    + '<div class="row"><div class="grow"><label for="workflow-name">Workflow name</label><input id="workflow-name" maxlength="100" placeholder="Weekly header review"></div>'
    + '<div><label for="workflow-limit">Recent exchanges to examine</label><input id="workflow-limit" type="number" min="1" max="1000" value="200"></div></div>'
    + '<label for="workflow-query">CamioQL filter</label><input id="workflow-query" class="mono" list="query-examples" maxlength="1024" placeholder="Every exchange in the review window">'
    + '<label class="chk"><input type="checkbox" id="workflow-save" checked> Add findings to triage</label>'
    + '<details><summary id="workflow-check-summary">Passive checks</summary><div class="toolbar">'
    + '<button class="ghost small" data-action="workflows.selectAllChecks">Select all checks</button><button class="ghost small" data-action="workflows.clearChecks">Clear checks</button>'
    + '</div><div class="check-options" id="workflow-check-options"></div></details>'
    + '<label for="workflow-archive">Capture archive (optional)</label><input id="workflow-archive" type="file" accept=".har,.json,.xml,application/json,text/xml,application/xml">'
    + '<p class="statusline" id="workflow-source"></p>'
    + '<ol class="workflow-steps" aria-label="Review steps"><li><strong id="workflow-planned-source">Stored traffic</strong><small id="workflow-planned-limit"></small></li>'
    + '<li><strong>CamioQL filter</strong><small id="workflow-planned-query"></small></li><li><strong>Passive checks</strong><small id="workflow-planned-checks">All built-in checks</small></li>'
    + '<li><strong>Findings</strong><small id="workflow-planned-output"></small></li></ol>'
    + '<div class="toolbar"><button class="go" data-action="workflows.save">Save workflow version</button>'
    + '<button class="ghost" id="workflow-run" data-action="workflows.run" disabled>Run saved version</button><button class="ghost" id="workflow-clear-archive" data-action="workflows.clearArchive" hidden>Clear archive</button><span id="workflow-state" class="statusline" role="status"></span></div>'
    + '<details><summary>Plan JSON</summary><label for="workflow-json">Plan document</label><textarea id="workflow-json" class="tall" spellcheck="false"></textarea>'
    + '<div class="toolbar"><button class="ghost" data-action="workflows.applyJson">Apply JSON to draft</button>'
    + '<button class="ghost" data-action="workflows.download">Download plan JSON</button></div></details></div><div id="o_workflows"></div>',
  saved: null,
  availableChecks: [],
  checkIds: null,
  jsonDirty: false,
  selectionRequest: 0,
  async enter() {
    try {
      const [, catalog] = await Promise.all([this.list(), api("review/checks", {})]);
      this.availableChecks = catalog.checks;
      this.renderChecks();
      this.sync();
    } catch (error) { err("o_workflows", error); }
  },
  async list() {
    const {workflows} = await api("workflows", {});
    const select = $("workflow-select");
    select.replaceChildren(new Option("New workflow", ""));
    for (const flow of workflows) select.add(new Option(flow.name, String(flow.id)));
    select.value = this.saved ? String(this.saved.id) : "";
  },
  async select(id, version) {
    const request = ++this.selectionRequest;
    try {
      if (!id) this.populate(null, []);
      else {
        const data = await api("workflows/get", {id: Number(id), version: version ? Number(version) : null});
        if (request !== this.selectionRequest) return;
        this.populate(data.workflow, data.versions);
      }
      out("o_workflows", "");
    } catch (error) { if (request === this.selectionRequest) err("o_workflows", error); }
  },
  populate(workflow, versions) {
    this.saved = workflow;
    this.jsonDirty = false;
    const plan = workflow?.plan || {query: "", limit: 200, save: true};
    this.checkIds = plan.check_ids ?? null;
    $("workflow-name").value = workflow?.name || "";
    $("workflow-query").value = plan.query;
    $("workflow-limit").value = plan.limit;
    $("workflow-save").checked = plan.save;
    const select = $("workflow-version");
    select.replaceChildren();
    for (const revision of versions) select.add(new Option("Version " + revision.version, String(revision.version)));
    if (!workflow) select.add(new Option("New draft", ""));
    else select.value = String(workflow.version);
    select.disabled = !workflow;
    $("workflow-select").value = workflow ? String(workflow.id) : "";
    this.renderChecks();
    this.sync();
  },
  plan() {
    const draft = {schema_version: this.checkIds === null ? 1 : 2, query: v("workflow-query").trim(),
      limit: num("workflow-limit", 200, 1, 1000), save: ck("workflow-save")};
    if (this.checkIds !== null) draft.check_ids = [...this.checkIds].sort();
    return draft;
  },
  isSaved(plan) {
    return !this.jsonDirty && this.saved?.name === v("workflow-name").trim() && this.saved.plan.query === plan.query
      && this.saved.plan.limit === plan.limit && this.saved.plan.save === plan.save
      && this.saved.plan.schema_version === plan.schema_version
      && JSON.stringify(this.saved.plan.check_ids) === JSON.stringify(plan.check_ids);
  },
  sync() {
    const plan = this.plan();
    const saved = this.isSaved(plan);
    const archive = $("workflow-archive").files[0];
    output("workflow-source", archive ? "Review input · " + archive.name : "Review input · Stored history");
    output("workflow-planned-source", archive ? "Import capture" : "Stored traffic");
    $("workflow-clear-archive").hidden = !archive;
    output("workflow-planned-limit", plan.limit > 0 ? "Up to " + plan.limit + " exchanges" : "Choose an exchange limit");
    output("workflow-planned-query", plan.query || "All in review window");
    const checkCount = this.checkIds?.length ?? this.availableChecks.length;
    output("workflow-check-summary", "Passive checks · " + checkCount + " selected");
    output("workflow-planned-checks", this.checkIds === null ? "All built-in checks" : checkCount + " selected");
    output("workflow-planned-output", plan.save ? "Save to triage" : "Keep in task results");
    output("workflow-state", this.jsonDirty ? "Apply JSON edits to the draft" : saved ? "Saved version " + this.saved.version
      : this.checkIds?.length === 0 ? "Select a passive check" : "Draft");
    output("workflow-run", saved ? "Run version " + this.saved.version + (archive ? " on archive" : "") : "Run saved version");
    $("workflow-run").disabled = !saved;
    if (!this.jsonDirty) $("workflow-json").value = JSON.stringify(plan, null, 2);
  },
  renderChecks() {
    out("workflow-check-options", this.availableChecks.map(check => '<label class="chk">'
      + '<input type="checkbox" data-review-check value="' + esc(check.id) + '"'
      + (this.checkIds === null || this.checkIds.includes(check.id) ? " checked" : "")
      + '>' + esc(check.title) + '</label>').join(""));
  },
  selectAllChecks() { this.checkIds = null; this.renderChecks(); this.sync(); },
  clearChecks() { this.checkIds = []; this.renderChecks(); this.sync(); },
  changeChecks() {
    const selected = Array.from($("workflow-check-options").querySelectorAll("input:checked"), element => element.value);
    this.checkIds = selected.length === this.availableChecks.length ? null : selected;
    this.sync();
  },
  applyJson() {
    const plan = JSON.parse(v("workflow-json"));
    const fields = plan?.schema_version === 1 ? "limit,query,save,schema_version" : "check_ids,limit,query,save,schema_version";
    if (!plan || ![1, 2].includes(plan.schema_version) || typeof plan.query !== "string" || typeof plan.save !== "boolean"
      || !Number.isInteger(plan.limit) || plan.limit < 1 || plan.limit > 1000 || Object.keys(plan).sort().join(",") !== fields) {
      throw new Error("Use a version 1 plan or a version 2 plan with check_ids.");
    }
    if (plan.schema_version === 2 && (!Array.isArray(plan.check_ids) || !plan.check_ids.length
      || new Set(plan.check_ids).size !== plan.check_ids.length
      || !plan.check_ids.every(id => this.availableChecks.some(check => check.id === id)))) {
      throw new Error("Choose one or more distinct passive check IDs from the catalog.");
    }
    $("workflow-query").value = plan.query;
    $("workflow-limit").value = plan.limit;
    $("workflow-save").checked = plan.save;
    this.checkIds = plan.check_ids ?? null;
    this.jsonDirty = false;
    this.renderChecks();
    this.sync();
    out("o_workflows", "");
    announce("JSON plan applied to the draft");
  },
  download() {
    download("camio-review-plan.json", v("workflow-json") + "\n");
  },
  clearArchive() {
    $("workflow-archive").value = "";
    this.sync();
  },
  async save() {
    if (this.jsonDirty) throw new Error("Apply JSON edits to the draft before saving.");
    const data = await api("workflows/save", {name: v("workflow-name"), plan: this.plan()});
    this.saved = data.workflow;
    await this.list();
    this.populate(data.workflow, data.versions);
    out("o_workflows", "");
    announce("Saved workflow version " + data.workflow.version);
  },
  async run() {
    if (!this.isSaved(this.plan())) throw new Error("Save the draft before running it.");
    const file = $("workflow-archive").files[0];
    const args = {id: this.saved.id, version: this.saved.version};
    if (file) args.archive = {name: file.name, content: await selectedText("workflow-archive", null)};
    const {id} = await api("workflows/start", args);
    S.tasks.selected = id;
    S.tasks.offset = 0;
    show("tasks");
    announce("Started review " + id);
  }
};

S.findings = {
  html: pageHead("Findings", "Review severity, triage notes, and linked exchange evidence.")
    + '<div class="card"><div class="toolbar"><label for="f_state">Status</label><select class="toolbar-select" id="f_state">' + stateOptions(null, true) + '</select>'
    + '<button class="ghost" data-action="findings.reset">Filter</button><span class="spacer"></span><label class="sr-only" for="report-format">Report format</label>'
    + '<select id="report-format" class="toolbar-select"><option value="markdown">Markdown</option><option value="json">JSON</option><option value="html">HTML</option><option value="sarif">SARIF</option></select>'
    + '<button class="ghost" data-action="findings.report">Export report</button></div></div><div id="finding-editor" hidden></div><div id="o_findings"></div>',
  rows: [],
  offset: 0,
  async enter() { await this.load(); },
  async reset() { this.offset = 0; await this.load(); },
  async next() { this.offset += 50; await this.load(); },
  async previous() { this.offset = Math.max(0, this.offset - 50); await this.load(); },
  async load() {
    out("o_findings", loading);
    try {
      const data = await api("findings", { state: v("f_state") || null, offset: this.offset });
      this.rows = data.findings;
      out("o_findings", findingTable(this.rows) + '<div class="toolbar">'
        + (this.offset ? button("Previous", 'data-action="findings.previous"') : "")
        + (data.next_offset ? button("Next", 'data-action="findings.next"') : "") + "</div>");
    } catch (error) { err("o_findings", error); }
  },
  edit(id) {
    const finding = this.rows.find(row => row.id === id);
    if (!finding) return;
    this.selected = id;
    $("finding-editor").hidden = false;
    out("finding-editor", '<div class="card"><h2 class="sub">Triage #' + esc(id) + " · " + esc(finding.title) + '</h2><label for="edit-state">Status</label>'
      + '<select id="edit-state">' + stateOptions(finding.state) + '</select><label for="edit-note">Review notes</label><textarea id="edit-note" maxlength="4096">'
      + esc(finding.note) + '</textarea><div class="toolbar"><button class="go" data-action="findings.save">Save triage</button>'
      + '<button class="ghost" data-retest-finding="' + esc(id) + '">Retest this finding</button>'
      + '<button class="ghost" data-action="findings.close">Close</button></div><div id="triage-status" role="status"></div></div>');
    $("edit-state").focus();
  },
  close() { $("finding-editor").hidden = true; this.selected = null; },
  async save() {
    const id = this.selected;
    await api("findings/review", { id, state: v("edit-state"), note: v("edit-note") });
    output("triage-status", "Triage saved.");
    await this.load();
    // Re-render the editor from what the server now holds. Without this the
    // form keeps showing the pre-save values beside a badge that shows the new
    // ones, and a second Save re-submits the stale pair — silently reverting
    // the triage decision the operator just made.
    if (id !== null) this.edit(id);
  },
  async report() {
    const report = await api("findings/report", { state: v("f_state") || null, format: v("report-format") });
    download(report.filename, report.content);
  }
};

S.import = {
  html: pageHead("Import traffic", "Add exchanges from a HAR / Burp items archive, or generate requests from an OpenAPI or GraphQL schema.")
    + '<div class="card"><div class="row"><div><label for="im_format">Source</label><select id="im_format"><option value="auto">HAR / Burp (auto)</option><option value="openapi">OpenAPI / Swagger</option><option value="graphql">GraphQL introspection</option></select></div>'
    + '<div><label for="im_base">Base / endpoint (OpenAPI origin override, or GraphQL endpoint URL)</label><input id="im_base" class="mono" placeholder="https://api.example.com"></div></div>'
    + '<label for="im_file">File</label><input type="file" id="im_file" accept=".har,.json,.xml,application/json,text/xml,application/xml">'
    + '<label for="im_content">Or paste contents</label><textarea class="tall" id="im_content"></textarea>'
    + '<div class="toolbar"><button class="ghost" data-action="import.preview">Preview</button><button class="go" data-action="import.save">Import exchanges</button></div></div><div class="out" id="o_import"></div>',
  async submit(save) {
    try {
      const content = await selectedText("im_file", "im_content");
      out("o_import", loading);
      const result = await api("import", { content, save, format: v("im_format"), base: v("im_base") });
      out("o_import", '<div class="card"><h2 class="sub">' + esc(result.format) + " · " + esc(result.imported) + " exchanges</h2><p>" + (save ? result.stored + " stored" : "Preview")
        + "</p>" + (result.warnings.length ? "<ul>" + result.warnings.map(warning => "<li>" + esc(warning) + "</li>").join("") + "</ul>" : "") + "</div>");
      if (save) { S.history.result = null; S.query.result = null; }
      announce(save ? result.stored + " exchanges imported" : "Archive preview loaded");
    } catch (error) { err("o_import", error); }
  },
  async preview() { await this.submit(false); },
  async save() { await this.submit(true); }
};

function observationTable(records) {
  if (!records.length) return '<p class="hint">No structured observations for this file.</p>';
  return '<div class="tablewrap"><table><thead><tr><th>Line</th><th>Observed location</th><th>Result</th><th>Metadata</th></tr></thead><tbody>'
    + records.map(row => "<tr><td>" + esc(row.line) + '</td><td class="mono">' + esc(row.location) + "</td><td>"
      + esc([row.status, row.severity, row.outcome].filter(Boolean).join(" · ")) + "</td><td>"
      + esc([row.title, row.template, row.matcher, row.server, row.content_type,
        row.content_length === null ? null : bytes(row.content_length), ...(row.technologies || [])].filter(Boolean).join(" · "))
      + "</td></tr>").join("") + "</tbody></table></div>";
}
S.integrations = {
  html: pageHead("Integrations &amp; Evidence", "Probe external adapters (httpx, Nuclei, subfinder, rustsploit), run bounded scans, and import/inspect stored tool artifacts.")
    + '<div class="card"><div class="toolbar"><h2 class="sub">External adapters</h2><span class="spacer"></span>'
    + '<button class="ghost small" data-action="integrations.probe">Check installed tools</button></div>'
    + '<div id="integrations-registry"><p class="hint">Checking adapters…</p></div>'
    + '<div class="row">'
    + '<div><label for="in_tool">Adapter</label><select id="in_tool"><option value="nuclei">nuclei</option><option value="httpx">httpx</option><option value="subfinder">subfinder</option><option value="rustsploit">rustsploit</option></select></div>'
    + '<div class="grow"><label for="in_target">Target (URL, host, or domain)</label><input id="in_target" class="mono" placeholder="https://example.org/"></div>'
    + '<div><label for="in_module">Module (rustsploit)</label><input id="in_module" class="mono" placeholder="port_scanner"></div>'
    + '</div>'
    + '<label class="chk"><input type="checkbox" id="in_c"> Confirm (execute external tool against an in-scope target)</label>'
    + '<div class="toolbar"><button class="go" data-action="integrations.runTool">Run adapter</button></div>'
    + '<div class="out" id="o_integrations_run"></div></div>'
    + '<div class="card"><h2 class="sub">Import evidence</h2>'
    + '<div class="row"><div><label for="tool-format">Format</label><select id="tool-format"><option value="httpx">ProjectDiscovery httpx JSONL</option>'
    + '<option value="nuclei">Nuclei JSONL</option><option value="raw">Raw evidence (text)</option></select></div>'
    + '<div><label for="tool-version">Tool version (optional)</label><input id="tool-version" maxlength="120"></div></div>'
    + '<label for="tool-file">Evidence file</label><input type="file" id="tool-file"><label for="tool-content">Or paste evidence</label><textarea id="tool-content"></textarea>'
    + '<div class="toolbar"><button class="ghost" data-action="integrations.preview">Preview evidence</button><button class="go" data-action="integrations.save">Store evidence</button></div></div>'
    + '<div class="out" id="o_integrations"></div><div class="out" id="artifact-list"></div><div class="out" id="artifact-details"></div>',
  selected: null,
  cursor: null,
  before: null,
  async enter() {
    await Promise.all([this.probe(), this.list().catch(error => err("artifact-list", error))]);
  },
  async probe() {
    try {
      const j = await api("integrations/status");
      const tools = j.tools || [];
      out("integrations-registry", '<div class="tablewrap"><table><thead><tr><th>Tool</th><th>Purpose</th><th>Status</th><th>Version</th></tr></thead><tbody>'
        + tools.map(t => '<tr><td class="mono">' + esc(t.name) + '</td><td>' + esc(t.purpose) + '</td><td>'
          + badge(t.installed ? "installed" : "missing") + '</td><td class="mono">' + esc(t.version || "—") + "</td></tr>").join("")
        + "</tbody></table></div>");
    } catch (error) { err("integrations-registry", error); }
  },
  async runTool() {
    try {
      const j = await api("/api/integrations/run", {
        tool: v("in_tool"),
        target: v("in_target").trim(),
        module: v("in_module").trim() || undefined,
        confirm: ck("in_c"),
      });
      if (j.status === "confirmation_required") {
        out("o_integrations_run", '<p class="notice">' + esc(j.reason) + " — tick <b>Confirm</b> and press <b>Run adapter</b>.</p>");
        return;
      }
      out("o_integrations_run", '<div class="card"><p class="ok">Ran <b>' + esc(j.tool) + "</b> against <span class=\"mono\">" + esc(j.target)
        + '</span></p><pre class="out mono small">' + esc(JSON.stringify(j, null, 2)) + "</pre></div>");
    } catch (error) { err("o_integrations_run", error); }
  },
  async submit(save) {
    const content = await selectedText("tool-file", "tool-content");
    out("o_integrations", loading);
    const result = await api("artifacts/import", { format: v("tool-format"), version: v("tool-version") || null, content, save });
    out("o_integrations", '<div class="card"><h2 class="sub">' + esc(titleCase(result.format)) + " evidence</h2><p>" + result.records + " records · " + result.skipped + " skipped"
      + (result.existing ? " · Already stored" : result.artifact_id ? " · Stored" : " · Preview") + '</p><p class="mono hint">SHA-256 ' + esc(result.sha256) + "</p>"
      + (result.warnings.length ? "<ul>" + result.warnings.map(warning => "<li>" + esc(warning) + "</li>").join("") + "</ul>" : "")
      + (result.sample.length ? observationTable(result.sample) : "") + "</div>");
    if (save) { this.before = null; await this.list(); }
  },
  async preview() { await this.submit(false); },
  async save() { await this.submit(true); },
  async list() {
    const result = await api("artifacts", { before: this.before });
    this.next = result.next_before;
    out("artifact-list", '<div class="panel"><div class="panel-head"><h2>Stored artifacts</h2></div>'
      + (result.artifacts.length
        ? '<div class="tablewrap"><table><thead><tr><th>ID</th><th>Source</th><th>Version</th><th>Records</th><th>Skipped</th></tr></thead><tbody>'
          + result.artifacts.map(row => "<tr><td>" + button("Artifact #" + row.id, 'data-artifact="' + esc(row.id) + '"', "text-button")
            + "</td><td>" + esc(titleCase(row.format)) + "</td><td>" + esc(row.version || "Unknown")
            + "</td><td>" + row.records + "</td><td>" + row.skipped + "</td></tr>").join("") + "</tbody></table></div>"
        : '<div class="empty">No artifacts on this page.</div>') + '</div><div class="toolbar">'
      + (this.before ? button("Newest artifacts", 'data-action="integrations.newest"') : "") + (this.next ? button("Older artifacts", 'data-action="integrations.older"') : "") + "</div>");
  },
  async newest() { this.before = null; await this.list(); },
  async older() { this.before = this.next; await this.list(); },
  async open(id) {
    this.selected = id;
    this.cursor = null;
    await this.details();
    $("artifact-details").scrollIntoView({ block: "nearest" });
  },
  async details() {
    const result = await api("artifacts/observations", { id: this.selected, before: this.cursor });
    this.nextObservation = result.next_before;
    out("artifact-details", '<div class="card"><h2 class="sub">Artifact #' + esc(this.selected) + '</h2><div class="toolbar">'
      + button("Download original", 'data-action="integrations.raw"')
      + (this.cursor ? button("Newest observations", 'data-action="integrations.latestObservations"') : "")
      + (result.next_before ? button("Older observations", 'data-action="integrations.moreObservations"') : "")
      + "</div>" + observationTable(result.observations) + "</div>");
  },
  async latestObservations() { this.cursor = null; await this.details(); },
  async moreObservations() { this.cursor = this.nextObservation; await this.details(); },
  async raw() {
    const original = await api("artifacts/raw", { id: this.selected });
    download("camio-artifact-" + this.selected + ".txt", original.content);
  }
};

function inventoryTable(rows, endpoints) {
  if (!rows.length) return '<div class="empty">No recorded ' + (endpoints ? "endpoints" : "assets") + " on this page.</div>";
  return '<div class="tablewrap"><table><thead><tr><th scope="col">' + (endpoints ? "Endpoint" : "Origin")
    + '</th><th scope="col">Captured</th><th scope="col">httpx</th><th scope="col">Nuclei</th><th scope="col">Last recorded</th></tr></thead><tbody>'
    + rows.map(row => {
      const value = endpoints ? row.location : row.origin;
      const action = endpoints ? 'data-asset-endpoint' : 'data-asset-origin';
      return '<tr><td><span class="mono">' + button(value, action + '="' + esc(value) + '"', "text-button")
        + '</span>' + (row.label ? '<small class="inventory-label">' + esc(row.label) + '</small>' : "")
        + (!endpoints ? '<small class="inventory-label">' + row.endpoints + (row.endpoints === 1 ? " endpoint" : " endpoints") + "</small>" : "")
        + "</td><td>" + esc(row.captured) + "</td><td>" + esc(row.httpx) + "</td><td>" + esc(row.nuclei)
        + '</td><td class="mono">' + esc(new Date(row.last_seen_at_ms).toLocaleString()) + "</td></tr>";
    }).join("") + "</tbody></table></div>";
}

S.inventory = {
  html: pageHead("Asset inventory", "Captured traffic and imported observations grouped by origin and endpoint.")
    + '<div class="card"><div class="toolbar"><label for="asset-filter" class="sr-only">Filter origins</label><input class="mono inventory-filter" id="asset-filter" type="search" maxlength="256" placeholder="Filter origins">'
    + '<button class="go" id="asset-search" data-action="inventory.search">Filter</button><button class="ghost" data-action="inventory.enter">Refresh</button></div></div>'
    + '<div class="panel inventory-panel" id="inventory-list"></div><div id="o_inventory"></div>'
    + '<div class="out" id="inventory-asset"></div><div class="out" id="inventory-notes"></div><div class="out" id="inventory-evidence"></div>',
  filter: "",
  cursors: [null],
  next: null,
  origin: null,
  endpointAfter: null,
  nextEndpoint: null,
  endpoint: null,
  evidenceBefore: null,
  nextEvidence: null,
  selectionId: 0,
  async enter() {
    try { await this.list(); }
    catch (error) { err("o_inventory", error); }
  },
  async search() {
    this.filter = v("asset-filter").trim();
    this.cursors = [null];
    await this.list();
  },
  async list() {
    const page = await api("inventory", {filter: this.filter, after: this.cursors.at(-1)});
    this.next = page.next_after;
    out("inventory-list", '<div class="panel-head"><h2>Origins</h2><div class="inline">'
      + (this.cursors.length > 1 ? button("Previous", 'data-action="inventory.previous"', "ghost small") : "")
      + (this.next ? button("Next", 'data-action="inventory.older"', "ghost small") : "")
      + '</div></div>' + inventoryTable(page.assets, false));
    out("o_inventory", "");
  },
  async previous() { this.cursors.pop(); await this.list(); },
  async older() { this.cursors.push(this.next); await this.list(); },
  async open(origin) {
    this.origin = origin;
    this.endpointAfter = null;
    this.endpoint = null;
    out("inventory-asset", loading);
    out("inventory-evidence", "");
    out("inventory-notes", "");
    await this.asset(true);
    $("inventory-asset").scrollIntoView({block: "nearest"});
  },
  async asset(resetNotes = false) {
    const request = ++this.selectionId;
    const result = await api("inventory/asset", {origin: this.origin, after: this.endpointAfter});
    if (request !== this.selectionId) return;
    const {asset, note, endpoints, next_after} = result;
    this.nextEndpoint = next_after;
    out("inventory-asset", '<div class="panel inventory-panel"><div class="panel-head"><div><h2>Endpoints</h2>'
      + '<span class="mono inventory-location">' + esc(asset.origin) + '</span></div><div class="inline">'
      + (this.endpointAfter ? button("First endpoints", 'data-action="inventory.firstEndpoints"', "ghost small") : "")
      + (this.nextEndpoint ? button("More endpoints", 'data-action="inventory.moreEndpoints"', "ghost small") : "")
      + '</div></div>' + inventoryTable(endpoints, true) + '</div>');
    if (resetNotes) {
      out("inventory-notes", '<div class="card"><details><summary>Asset notes</summary><label for="asset-label">Label</label>'
        + '<input id="asset-label" maxlength="120" value="' + esc(note.label) + '"><label for="asset-note">Note</label>'
        + '<textarea id="asset-note" maxlength="4096">' + esc(note.note) + '</textarea>'
        + '<div class="toolbar"><button class="go" data-action="inventory.saveNote">Save asset note</button><span id="asset-note-status" role="status"></span></div>'
        + '</details></div>');
    }
  },
  async firstEndpoints() { this.endpointAfter = null; await this.asset(); },
  async moreEndpoints() { this.endpointAfter = this.nextEndpoint; await this.asset(); },
  async saveNote() {
    const origin = this.origin;
    try {
      await api("inventory/note", {origin, label: v("asset-label"), note: v("asset-note")});
      if (origin === this.origin) output("asset-note-status", "Asset note saved.");
      await this.list();
    } catch (error) { err("asset-note-status", error); }
  },
  async selectEndpoint(location) {
    this.endpoint = location;
    this.evidenceBefore = null;
    await this.evidence();
    $("inventory-evidence").scrollIntoView({block: "nearest"});
  },
  async firstEvidence() { this.evidenceBefore = null; await this.evidence(); },
  async moreEvidence() { this.evidenceBefore = this.nextEvidence; await this.evidence(); },
  async evidence() {
    const endpoint = this.endpoint;
    const page = await api("inventory/evidence", {location: endpoint, before: this.evidenceBefore});
    if (endpoint !== this.endpoint) return;
    this.nextEvidence = page.next_before;
    const rows = page.records.map(record => {
      const link = record.exchange_id
        ? button("Exchange #" + record.exchange_id, 'data-exchange="' + esc(record.exchange_id) + '"', "text-button")
        : button("Artifact #" + record.artifact_id + " · Line " + record.line, 'data-inventory-artifact="' + esc(record.artifact_id) + '"', "text-button");
      return "<tr><td>" + link + '</td><td><span class="badge">' + esc(record.source) + "</span></td><td>"
        + esc([record.status, record.outcome, record.description].filter(Boolean).join(" · ") || "—") + "</td></tr>";
    }).join("");
    out("inventory-evidence", '<div class="panel inventory-panel"><div class="panel-head"><div><h2>Endpoint evidence</h2><span class="mono inventory-location">'
      + esc(page.location) + '</span></div><div class="inline">'
      + (this.evidenceBefore ? button("Newest evidence", 'data-action="inventory.firstEvidence"', "ghost small") : "")
      + (this.nextEvidence ? button("Older evidence", 'data-action="inventory.moreEvidence"', "ghost small") : "")
      + '</div></div>' + (rows
        ? '<div class="tablewrap"><table><thead><tr><th scope="col">Source record</th><th scope="col">Type</th><th scope="col">Observation</th></tr></thead><tbody>'
          + rows + "</tbody></table></div>"
        : '<div class="empty">No evidence on this page.</div>') + "</div>");
  }
};

S.library = {
  html: pageHead("Library", "Saved exchanges and saved CamioQL queries.")
    + '<div class="card"><h2 class="sub">Save an exchange</h2><div class="row">'
    + '<div class="narrow"><label for="sv_id">Exchange id</label><input id="sv_id" type="number" min="1" placeholder="42"></div>'
    + '<div><label for="sv_label">Label</label><input id="sv_label" maxlength="120" placeholder="auth-bypass"></div>'
    + '<div><label for="sv_note">Note</label><input id="sv_note" maxlength="4096" placeholder="why this exchange matters"></div></div>'
    + '<div class="toolbar"><button class="go" data-action="library.save">Save exchange</button>'
    + '<button class="ghost" data-action="library.enter">Refresh</button></div><div class="out" id="o_library_form"></div></div>'
    + '<div id="o_library"></div>',
  offset: 0,
  async enter() {
    try {
      const data = await api("library", { offset: this.offset });
      out("o_library", '<div class="panel"><div class="panel-head"><h2>Saved exchanges</h2></div>' + (data.exchanges.length
        ? '<div class="tablewrap"><table><thead><tr><th>Exchange</th><th>Label</th><th>Notes</th><th>URL</th><th></th></tr></thead><tbody>'
          + data.exchanges.map(item => "<tr><td>" + button("#" + item.id, 'data-exchange="' + esc(item.id) + '"', "text-button")
            + "</td><td>" + esc(item.label || "—") + "</td><td>" + esc(item.note || "—") + '</td><td class="mono">' + esc(item.url) + "</td><td>"
            + button("Remove", 'data-library-unsave="' + esc(item.id) + '"', "ghost small") + "</td></tr>").join("")
          + "</tbody></table></div>" : '<div class="empty">Save an exchange above or from its inspector to see it here.</div>') + '</div><div class="toolbar">'
        + (this.offset ? button("Previous", 'data-action="library.previous"') : "") + (data.next_offset ? button("Next", 'data-action="library.next"') : "")
        + '</div><div class="panel"><div class="panel-head"><h2>Saved queries</h2></div><div class="panel-body">'
        + (data.queries.length ? data.queries.map(item => '<div class="toolbar"><span>' + esc(item.name) + '</span><code>' + esc(item.expression)
          + '</code><span class="spacer"></span>' + button("Run", 'data-query="' + esc(item.expression) + '"', "ghost small") + button("Remove", 'data-delete-query="' + esc(item.name) + '"', "ghost small") + "</div>").join("")
          : '<p class="hint">Save filters from the History or CamioQL view.</p>') + "</div></div>");
    } catch (error) { err("o_library", error); }
  },
  async save() {
    try {
      const j = await api("library/save", { id: Number(v("sv_id")), label: v("sv_label"), note: v("sv_note") });
      out("o_library_form", '<p class="hint">Saved exchange #' + esc(j.saved ?? v("sv_id")) + ".</p>");
      await this.enter();
    } catch (e) { err("o_library_form", e); }
  },
  async unsave(id) {
    try {
      await api("library/unsave", { id });
      announce("Removed saved exchange " + id);
      await this.enter();
    } catch (e) { err("o_library_form", e); }
  },
  async previous() { this.offset = Math.max(0, this.offset - 100); await this.enter(); },
  async next() { this.offset += 100; await this.enter(); },
  async remove(name) {
    await api("queries/delete", {name});
    announce("Removed saved query " + name);
    await this.enter();
  }
};

S.comparer = {
  html: pageHead("Comparer", "Compare two local messages byte-for-byte and line-by-line.")
    + '<div class="card"><div class="files"><div><label for="cmp-a">Message A</label>'
    + '<textarea class="tall" id="cmp-a"></textarea></div><div><label for="cmp-b">Message B</label><textarea class="tall" id="cmp-b"></textarea></div></div>'
    + '<div class="toolbar"><button class="go" data-action="comparer.run">Compare</button></div></div><div class="out" id="o_comparer"></div>',
  async run() {
    const diff = await api("compare", {a:v("cmp-a"),b:v("cmp-b")});
    const lineBreak = String.fromCharCode(10);
    const lines = diff.lines.split(lineBreak).map(line => {
      const style = line.startsWith("+") ? "diff-insert" : line.startsWith("-") ? "diff-delete" : "";
      return '<span class="' + style + '">' + esc(line) + "</span>";
    }).join(lineBreak);
    out("o_comparer", '<p class="statusline">' + (diff.bytes.equal ? "Identical" : "First difference at byte " + diff.bytes.first_diff_offset)
      + " · A " + esc(bytes(diff.bytes.a_len)) + " · B " + esc(bytes(diff.bytes.b_len)) + '</p><pre class="out">' + (lines.trim() ? lines : "No line changes.") + "</pre>");
  }
};
S.analyze = {
  html: pageHead("Analyze JavaScript", "Inspect local source for secret categories and referenced endpoint paths.")
    + '<div class="card"><label for="js-source">JavaScript source</label><textarea class="tall" id="js-source"></textarea>'
    + '<div class="toolbar"><button class="go" data-action="analyze.run">Analyze source</button></div></div><div class="out" id="o_analyze"></div>',
  async run() {
    const result = await api("analyze-js", { code: v("js-source") });
    const items = values => values.length ? "<ul>" + values.map(value => "<li>" + esc(value) + "</li>").join("") + "</ul>" : '<p class="hint">None detected.</p>';
    out("o_analyze", '<div class="split-pane"><div class="pane-box"><h2 class="sub">Secret categories</h2>' + items(result.secrets) + '</div><div class="pane-box"><h2 class="sub">Referenced paths</h2>' + items(result.endpoints) + "</div></div>");
  }
};

function detailRows(rows) {
  return rows.map(([label, value]) => "<dt>" + esc(label) + "</dt><dd>" + esc(value ?? "—") + "</dd>").join("");
}
S.fingerprint = {
  html: pageHead("Transport &amp; Fingerprint Policy", "Configured engine identity, live parity measurement, anti-detection policy rendering (<code>user.js</code> / Camoufox / JSON), and random persona pools.")
    + '<div class="card" id="o_fingerprint"></div>'
    + '<div class="card"><h2 class="sub">Measure live TLS / HTTP-2 parity</h2>'
    + '<p class="hint">Sends one GET through the matched engine to an echo endpoint (default <code>https://tls.peet.ws/api/all</code>) — requires Confirm and an in-scope destination.</p>'
    + '<div class="row"><div class="grow"><label for="fp_echo_url">Echo URL</label><input id="fp_echo_url" class="mono" value="https://tls.peet.ws/api/all"></div>'
    + '<div class="btn-row-end"><label class="chk"><input type="checkbox" id="fp_c"> Confirm (sends 1 probe)</label>'
    + '<button class="go" data-action="fingerprint.measure">Measure engine parity</button></div></div>'
    + '<div class="out" id="o_fp_measure"></div></div>'
    + '<div class="card"><h2 class="sub">Render fingerprint policy</h2><div class="row">'
    + '<div><label for="fp_preset">Preset</label><select id="fp_preset"><option value="balanced" selected>balanced</option><option value="stealth">stealth</option><option value="hardened">hardened</option><option value="off">off</option></select></div>'
    + '<div><label for="fp_format">Render as</label><select id="fp_format"><option value="user-js" selected>Firefox prefs (user.js)</option><option value="camoufox">Camoufox engine config</option><option value="json">Full profile (JSON)</option></select></div>'
    + '<div><label for="fp_os">OS persona</label><select id="fp_os"><option value="">default (windows)</option><option value="windows">windows</option><option value="macos">macos</option><option value="linux">linux</option></select></div>'
    + '<div class="btn-row-end"><button class="go" data-action="fingerprint.run">Render policy</button></div></div></div><div class="out" id="o_policy"></div>'
    + '<div class="card"><h2 class="sub">Random persona pool</h2>'
    + '<p class="hint">A coherent OS, GPU, hardware and screen drawn from real-world distributions. A fixed seed reproduces the same identities; without one each run is a fresh, unpredictable set.</p>'
    + '<div class="row"><div><label for="fp_count">Count (≤50)</label><input id="fp_count" type="number" value="3" min="1" max="50"></div>'
    + '<div><label for="fp_seed">Seed (optional)</label><input id="fp_seed" class="mono"></div>'
    + '<div class="btn-row-end"><button data-action="fingerprint.personas">Generate personas</button></div></div></div><div class="out" id="o_policy_personas"></div>',
  enter() {
    if (!meta) return;
    out("o_fingerprint", '<dl class="kv">' + detailRows([
      ["Profile", meta.profile], ["Camoufox build", meta.camoufox_build], ["Engine", meta.engine], ["Fingerprint target", meta.fingerprint_target],
      ["Emulation", meta.fingerprint_matched ? "Matched preset" : "Approximation / Dry run"], ["User agent", meta.user_agent]
    ]) + "</dl>" + (meta.parity_note ? '<p class="notice">' + esc(meta.parity_note) + "</p>" : ""));
  },
  async measure() {
    try {
      const j = await api("/api/fingerprint", { op: "measure", url: v("fp_echo_url").trim(), confirm: ck("fp_c") });
      if (j.status === "confirmation_required") {
        out("o_fp_measure", '<p class="notice">' + esc(j.reason) + " — tick <b>Confirm</b> and press <b>Measure engine parity</b>.</p>");
        return;
      }
      const r = j.reading || {};
      out("o_fp_measure", '<dl class="kv">' + detailRows([
        ["HTTP version", r.http_version], ["JA3", r.ja3], ["JA3N", r.ja3n], ["JA4", r.ja4],
        ["Akamai HTTP/2", r.akamai_fp], ["ALPN", r.alpn], ["Cipher", r.cipher], ["User-Agent", r.user_agent]
      ]) + "</dl>" + (j.parity_note ? '<p class="hint">' + esc(j.parity_note) + "</p>" : ""));
    } catch (e) { err("o_fp_measure", e); }
  },
  async run(){
    try {
      const j = await api("/api/fingerprint", {
        op: "show",
        preset: v("fp_preset"),
        format: v("fp_format"),
        os: v("fp_os") || null,
      });
      if (j.user_js !== undefined) {
        out("o_policy", '<p class="hint">' + esc(j.note || "") + '</p><pre class="out mono small">' + esc(j.user_js) + "</pre>");
      } else {
        out("o_policy", '<p class="hint">' + esc(j.note || "") + '</p><pre class="out mono small">'
          + esc(JSON.stringify(j.config || j.profile, null, 2)) + "</pre>");
      }
    } catch (e) { err("o_policy", e); }
  },
  async personas(){
    try {
      const seed = v("fp_seed").trim();
      const payload = {op:"random", count: num("fp_count", 3, 1, 50)};
      if (seed !== "") payload.seed = Number(seed);
      const j = await api("/api/fingerprint", payload);
      const rows = j.personas || [];
      let h = '<p class="hint">Seed <span class="mono">' + esc(j.seed) + "</span> · " + esc(j.note || "") + "</p>";
      h += '<div class="tablewrap"><table><thead><tr><th>Platform</th><th>Screen</th><th>Hardware</th><th>Timezone</th><th>User-Agent</th></tr></thead><tbody>';
      h += rows.map(p => '<tr><td class="mono">' + esc(p.platform || "—") + '</td><td>'
        + esc(p.screen ? (p.screen.width + "×" + p.screen.height + " @ " + p.screen.color_depth + "-bit") : "—") + '</td><td>'
        + esc(p.hardware_concurrency ?? "—") + " cores / " + esc(p.device_memory ?? "—") + " GiB</td><td>"
        + esc(p.timezone || "—") + '</td><td class="mono">' + esc(p.user_agent || "—") + '</td></tr>').join("");
      out("o_policy_personas", h + "</tbody></table></div>");
    } catch (e) { err("o_policy_personas", e); }
  }
};
S.projects = {
  html: pageHead("Projects", "Named workspaces, each with its own database. Opening one is a restart with its database path — the running workbench cannot swap the file it started with.")
    + '<div class="card"><div class="row"><div class="grow"><label for="pj_name">New project name</label><input id="pj_name" placeholder="engagement-2026"></div>'
    + '<div class="btn-row-end"><label class="chk"><input type="checkbox" id="pj_del"> Delete the database file (not just the entry)</label></div></div>'
    + '<div class="toolbar"><button class="go" data-action="projects.create">Create</button><span class="grow"></span>'
    + '<button data-action="projects.reload">Refresh</button></div></div><div class="out" id="o_projects"></div>',
  async enter(){ try{ await this.reload(); }catch(e){err("o_projects",e);} },
  async reload(){
    const j = await api("/api/projects", undefined);
    let h = '<p class="hint">' + j.count + ' project(s) tracked · limit ' + (j.limit ?? "?") + '</p>';
    if (!j.projects.length) h += '<p>No projects yet. Create one to start a separate workspace.</p>';
    else {
      h += '<div class="tablewrap"><table><thead><tr><th>Name</th><th>Database</th><th>State</th><th>Last opened</th><th></th></tr></thead><tbody>';
      h += j.projects.map(p => {
        const active = p.active === true;
        return '<tr' + (p.exists ? "" : ' class="muted"') + '><td>' + esc(p.name)
          + (active ? ' <span class="badge ok">open</span>' : "") + '</td><td class="mono">' + esc(p.db_path)
          + '</td><td>' + (p.exists ? '<span class="badge ok">on disk</span>' : '<span class="badge bad">missing</span>')
          + '</td><td>' + esc(new Date(Number(p.last_opened_at_ms || 0)).toLocaleString()) + '</td>'
          + '<td>' + (active ? "" : '<button class="link" data-project-open="' + esc(p.name) + '">open</button> ')
          + '<button class="link" data-remove-project="' + esc(p.name) + '">forget</button></td></tr>';
      }).join("");
      h += '</tbody></table></div>';
      h += '<p class="hint">Forgetting a project leaves its database on disk — deregistering is not deleting evidence. Tick the box above to remove the file as well.</p>';
    }
    out("o_projects", h);
  },
  async create(){
    const name = v("pj_name").trim();
    if (!name) { err("o_projects", new Error("Enter a project name.")); return; }
    const j = await api("/api/projects", {op:"create", name});
    out("o_projects", '<p class="ok">Project <b>' + esc(name) + '</b> created at <span class="mono">' + esc(j.project.db_path) + '</span>.</p>'
      + '<p class="hint">To switch to it, restart Camio with:</p>'
      + '<pre class="out mono small">' + esc(j.restart_hint || "") + "</pre>");
    await this.reload();
  },
  async remove(name){
    const confirmed = ck("pj_del");
    const j = await api("/api/projects", {op:"remove", name, confirm:confirmed});
    out("o_projects", '<p>' + (j.db_deleted
      ? 'Removed <b>' + esc(name) + '</b> and deleted its database.'
      : 'Forgot <b>' + esc(name) + '</b> — the database file is still on disk.') + '</p>');
    await this.reload();
  },
  async open(name){
    const j = await api("/api/projects", {op:"open", name});
    out("o_projects", '<p class="ok">' + esc(j.note || "") + '</p>'
      + (j.restart_required ? '<p class="hint">Restart Camio with:</p><pre class="out mono small">' + esc(j.restart_hint || "") + "</pre>" : ""));
    await this.reload();
  }
};

S.settings = {
  html: pageHead("Workspace settings", "Manage project identity, interface density, motion preferences, and local storage.")
    + '<div class="card"><h2 class="sub">Project</h2><label for="workspace-input">Workspace name</label>'
    + '<div class="row"><div class="grow"><input id="workspace-input" maxlength="120"></div>'
    + '<div class="btn-row-end"><button class="go" data-action="settings.rename">Save name</button></div></div><div class="out" id="o_settings"></div></div>'
    + '<div class="card"><h2 class="sub">Interface</h2><div class="chk-stack">'
    + '<label class="chk"><input id="reduce-motion" type="checkbox"> Reduce motion (disables background animation &amp; transitions)</label>'
    + '<label class="chk"><input id="compact-density" type="checkbox"> Compact density (tighter padding for high-volume tables)</label>'
    + '</div></div>'
    + '<div class="card"><h2 class="sub">Local store</h2><div class="mono" id="settings-db">Connecting…</div></div>',
  async enter() {
    $("reduce-motion").checked = document.documentElement.dataset.motion === "reduced";
    $("compact-density").checked = document.documentElement.dataset.density === "compact";
    if (meta) output("settings-db", meta.db);
    if (!workspace) {
      try { setWorkspace((await api("workspace", {})).workspace); } catch (error) { err("o_settings", error); }
    } else if (!v("workspace-input")) {
      // Re-read the name each time the surface opens: a rename made in another
      // tab (or by the CLI) must not leave this form showing a stale name that
      // "Save name" would then write straight back.
      $("workspace-input").value = workspace.project.name;
    }
  },
  async rename() {
    await api("workspace/rename", {name:v("workspace-input")});
    setWorkspace((await api("workspace", {})).workspace);
    output("o_settings", "Workspace name saved.");
  }
};

const VERSIONS = { http10:"HTTP/1.0", http11:"HTTP/1.1", h2:"HTTP/2", h3:"HTTP/3" };
function messageSection(title, rows) {
  if (!rows.length) return "";
  return '<h3 class="inspector-section">' + esc(title) + "</h3>"
    + '<div class="tablewrap"><table><thead><tr><th>Name</th><th>Value</th></tr></thead><tbody>'
    + rows.map(([name, value]) => '<tr><td class="mono">' + esc(name) + '</td><td class="mono">' + esc(value) + "</td></tr>").join("")
    + "</tbody></table></div>";
}
function urlDecode(s) {
  try { return decodeURIComponent(String(s).replace(/\+/g, " ")); } catch (_e) { return String(s); }
}
function queryParams(url) {
  const query = String(url).split("#")[0].split("?").slice(1).join("?");
  if (!query) return [];
  return query.split("&").filter(Boolean).map(pair => {
    const eq = pair.indexOf("=");
    return eq < 0 ? [urlDecode(pair), ""] : [urlDecode(pair.slice(0, eq)), urlDecode(pair.slice(eq + 1))];
  });
}
function cookiePairs(headers, isRequest) {
  const outPairs = [];
  for (const [name, value] of headers) {
    const lower = name.toLowerCase();
    if (isRequest && lower === "cookie") {
      for (const part of value.split(";")) {
        const eq = part.indexOf("=");
        if (eq > 0) outPairs.push([part.slice(0, eq).trim(), part.slice(eq + 1).trim()]);
      }
    } else if (!isRequest && lower === "set-cookie") {
      const first = value.split(";")[0];
      const eq = first.indexOf("=");
      if (eq > 0) outPairs.push([first.slice(0, eq).trim(), first.slice(eq + 1).trim()]);
    }
  }
  return outPairs;
}
function bodyStructured(contentType, text) {
  if (!text) return '<h3 class="inspector-section">Body</h3><p class="hint">(empty body)</p>';
  const ct = String(contentType).toLowerCase();
  if (ct.includes("application/json") || ct.includes("+json")) {
    try {
      const pretty = JSON.stringify(JSON.parse(text), null, 2);
      return '<h3 class="inspector-section">Body · JSON</h3><pre class="message-preview">' + esc(pretty) + "</pre>";
    } catch (_e) { /* fall through to raw */ }
  }
  if (ct.includes("application/x-www-form-urlencoded")) {
    const rows = queryParams("?" + text);
    if (rows.length) return messageSection("Body · form fields", rows);
  }
  return '<h3 class="inspector-section">Body</h3><pre class="message-preview">' + esc(text) + "</pre>";
}

function buildRawMessage(isRequest, message) {
  const version = VERSIONS[message.version] || message.version || "";
  const start = isRequest ? message.method + " " + message.url + " " + version : [version, message.status, message.reason].filter(Boolean).join(" ");
  const headers = (message.headers || []).map(({name,value}) => [name, value]);
  let buffer;
  try { buffer = Uint8Array.from(atob(message.body || ""), character => character.charCodeAt(0)); } catch (_) { buffer = new Uint8Array(0); }
  return [start, ...headers.map(parts => parts.join(": ")), "", new TextDecoder().decode(buffer)].join("\r\n");
}

function showMessage() {
  if (!inspector?.preview) return;
  const {exchange, req_len, resp_len} = inspector.preview;
  if (inspectorSide === "response" && !exchange.response) inspectorSide = "request";
  const isRequest = inspectorSide === "request";
  const message = isRequest ? exchange.request : exchange.response;
  for (const el of document.querySelectorAll("[data-msg-side]")) {
    el.setAttribute("aria-pressed", el.dataset.msgSide === inspectorSide ? "true" : "false");
  }
  for (const el of document.querySelectorAll("[data-msg-view]")) {
    el.setAttribute("aria-pressed", el.dataset.msgView === inspectorView ? "true" : "false");
  }
  const target = $("message-output");
  if (!message) {
    target.replaceChildren();
    target.textContent = "This exchange has no stored response.";
    output("message-bytes", "");
    return;
  }
  let buffer;
  let bodyDecoded = true;
  try {
    buffer = Uint8Array.from(atob(message.body || ""), character => character.charCodeAt(0));
  } catch (_error) {
    buffer = new Uint8Array(0);
    bodyDecoded = false;
  }
  const count = isRequest ? req_len : resp_len;
  output(
    "message-bytes",
    bodyDecoded
      ? (buffer.length < count ? "Showing " + bytes(buffer.length) + " of " + bytes(count) : bytes(count))
      : "(body could not be decoded)"
  );
  const version = VERSIONS[message.version] || message.version || "";
  const start = isRequest ? message.method + " " + message.url + " " + version : [version, message.status, message.reason].filter(Boolean).join(" ");
  const headers = (message.headers || []).map(({name,value}) => [name, value]);
  if (inspectorView === "structured") {
    const ctype = (headers.find(([name]) => name.toLowerCase() === "content-type") || [])[1] || "";
    const bodyText = new TextDecoder().decode(buffer);
    let html = '<p class="mono inspector-subtitle">' + esc(start) + "</p>";
    html += headers.length ? messageSection("Headers", headers) : '<p class="hint">No stored headers.</p>';
    if (isRequest) {
      const params = queryParams(message.url);
      if (params.length) html += messageSection("Query parameters", params);
    }
    const cookies = cookiePairs(headers, isRequest);
    if (cookies.length) html += messageSection(isRequest ? "Cookies" : "Set-Cookie", cookies);
    html += bodyStructured(ctype, bodyText);
    out("message-output", html);
  } else {
    let text;
    if (inspectorView === "hex") {
      const lines = [];
      for (let index = 0; index < buffer.length; index += 16) {
        const value = Array.from(buffer.slice(index, index + 16), byte => byte.toString(16).padStart(2, "0")).join(" ");
        lines.push(index.toString(16).padStart(6, "0") + "  " + value);
      }
      text = lines.join("\n") || "(empty body)";
    } else {
      text = [start, ...headers.map(parts => parts.join(": ")), "", new TextDecoder().decode(buffer)].join("\r\n");
    }
    out("message-output", '<pre class="message-preview" id="message-body"></pre>');
    output("message-body", text);
  }
}

async function inspect(id) {
  const dialog = $("inspector");
  const selection = {id};
  inspector = selection;
  if (!dialog.open) dialog.showModal();
  output("inspector-title", "Exchange #" + id);
  out("inspector-badge", "");
  out("inspector-content", loading);
  try {
    const result = await api("exchange", {id});
    if (inspector !== selection) return;
    Object.assign(inspector, result);
    const {exchange} = result.preview;
    const statusHtml = exchange.response
      ? '<span class="method" data-method="' + esc(exchange.request.method) + '">' + esc(exchange.request.method) + '</span> <span class="code" data-status="' + esc(exchange.response.status) + '">' + esc(exchange.response.status) + '</span>'
      : '<span class="method" data-method="' + esc(exchange.request.method) + '">' + esc(exchange.request.method) + '</span>';
    out("inspector-badge", statusHtml);
    out("inspector-content", '<div class="quick-bar">'
      + button("→ Send to Repeater", 'data-send-repeater="' + esc(id) + '"', "go small")
      + button("→ Fuzz", 'data-send-fuzz="' + esc(id) + '"', "ghost small")
      + button("→ Match & Replace", 'data-send-mr="' + esc(id) + '"', "ghost small")
      + button("→ Comparer A", 'data-send-comparer="' + esc(id) + '"', "ghost small")
      + button("→ Active Scan", 'data-send-activescan="' + esc(exchange.request.url) + '"', "ghost small")
      + button("→ Ask Copilot", 'data-send-copilot="' + esc(id) + '"', "ghost small")
      + button("Copy cURL", 'data-copy-inspector="curl"', "ghost small")
      + button("Copy Python", 'data-copy-inspector="python"', "ghost small")
      + button("Copy URL", 'data-copy-inspector="url"', "ghost small")
      + button("Copy raw", 'data-copy-inspector="raw"', "ghost small")
      + '</div><p class="mono inspector-subtitle">' + esc(exchange.request.url) + '</p>'
      + '<details><summary>Quick decode (Base64 / URL / Hex / JWT)</summary>'
      + '<div class="row"><div class="grow"><input id="insp_dec_in" class="mono" placeholder="Paste token or encoded string"></div>'
      + '<div><select id="insp_dec_step"><option value="base64-decode">base64-decode</option><option value="url-decode">url-decode</option><option value="hex-decode">hex-decode</option><option value="base64url-decode">base64url-decode</option><option value="sha256">sha256</option></select></div>'
      + '<div class="btn-row-end"><button type="button" class="ghost small" data-insp-decode="1">Decode</button></div></div>'
      + '<pre class="out mono" id="insp_dec_out" hidden></pre></details>'
      + '<div class="inspector-toolbar"><div class="inline">'
      + '<div class="segmented" role="group" aria-label="Message side">'
      + '<button type="button" data-msg-side="request" aria-pressed="true">Request</button>'
      + (exchange.response ? '<button type="button" data-msg-side="response" aria-pressed="false">Response</button>' : "")
      + '</div>'
      + '<div class="segmented" role="group" aria-label="Message format">'
      + '<button type="button" data-msg-view="structured" aria-pressed="true">Structured</button>'
      + '<button type="button" data-msg-view="raw" aria-pressed="false">Raw</button>'
      + '<button type="button" data-msg-view="hex" aria-pressed="false">Hex</button>'
      + '</div></div><span class="statusline" id="message-bytes"></span></div>'
      + '<div id="message-output"></div>'
      + '<details><summary>Save to library</summary><label for="bookmark-label">Label</label><input id="bookmark-label" maxlength="120" value="' + esc(result.saved?.label)
      + '"><label for="bookmark-note">Notes</label><textarea class="compact" id="bookmark-note" maxlength="4096">'
      + esc(result.saved?.note) + '</textarea><div class="toolbar"><button class="go" data-bookmark="save">Save exchange</button>'
      + '<button class="ghost" data-bookmark="delete"' + (result.saved ? "" : " hidden") + '>Remove saved exchange</button></div><div id="bookmark-status" role="status"></div></details>');
    showMessage();
  } catch (error) { err("inspector-content", error); }
}

async function bookmark(action) {
  const id = inspector.id;
  const payload = {id};
  if (action === "save") Object.assign(payload, {label:v("bookmark-label"), note:v("bookmark-note")});
  // Report the failure. `/api/library/save` legitimately answers 404 when the
  // id is wrong, and without a catch the rejection was unhandled: the status
  // line never updated, the inspector kept its pre-save state, and the only
  // trace was a console message the operator was never meant to see.
  try {
    await api("library/" + action, payload);
  } catch (e) {
    err("bookmark-status", e);
    return;
  }
  output("bookmark-status", action === "save" ? "Saved to the library." : "Removed from the library.");
  document.querySelector('[data-bookmark="delete"]').hidden = action !== "save";
  if (current === "library") await S.library.enter();
}

function renderNav(filterText = "") {
  const q = filterText.trim().toLowerCase();
  const groups = NAV.map(([group, items]) => {
    const matched = q
      ? items.filter(([id, label]) => (label + " " + id + " " + group).toLowerCase().includes(q))
      : items;
    if (!matched.length) return "";
    const collapsed = !q && collapsedGroups.has(group);
    return '<div class="nav-group' + (collapsed ? " is-collapsed" : "") + '" data-group="' + esc(group) + '">'
      + '<button type="button" class="group-toggle" data-group-toggle="' + esc(group) + '" aria-expanded="' + (!collapsed) + '">'
      + '<span>' + esc(group) + '</span>'
      + '<span class="group-meta"><span class="group-count">' + matched.length + '</span>' + iconSvg("chevron").replace('class="ico"', 'class="ico group-chevron"') + '</span></button>'
      + '<div class="nav-items">'
      + matched.map(([id, label, icon]) =>
        '<button type="button" class="nav-item" data-go="' + id + '"' + (current === id ? ' aria-current="page"' : "") + '>'
        + iconSvg(icon) + "<span>" + esc(label) + "</span></button>"
      ).join("")
      + "</div></div>";
  }).join("");
  out("nav", groups || '<div class="nav-empty">No tools match “' + esc(filterText) + '”.</div>');
}

/// Every Confirm checkbox with the surface that owns it, as `[id, surface]`.
///
/// One map, because clearing the wrong one is the difference between "a stale
/// tick on a surface you left" and "the tick you just made disappearing".
const CONFIRM_BOXES = [
  ["r_c", "replay"],
  ["f_c", "fuzz"],
  ["ap_c", "autopilot"],
  ["ae_c", "assessment"],
  ["rt_c", "retest"],
  ["ds_c", "dast"],
  ["as_c", "activescan"],
  ["cr_c", "crawl"],
  ["mc_c", "macro"],
  ["wf_c", "wfbuilder"],
  ["in_c", "integrations"],
  ["fp_c", "fingerprint"],
  // Both open a listening socket, so the tick is the operator agreeing to a
  // new port on their machine, exactly as the server requires.
  ["px_c", "proxy"],
  ["oa_c", "oast"]
];

function show(id, { push = true, focus = true, enter = true } = {}) {
  id = resolveSurface(id);
  if (!Object.hasOwn(S, id)) return;
  const switched = current !== id;
  current = id;
  for (const section of $("panels").children) section.hidden = section.id !== "sec_" + id;
  for (const entry of $("nav").querySelectorAll("button[data-go]")) {
    if (entry.dataset.go === id) entry.setAttribute("aria-current", "page");
    else entry.removeAttribute("aria-current");
  }
  output("current-page", LABELS[id]);
  document.title = LABELS[id] + " · Camio";
  let section = $("sec_" + id);
  if (!section) {
    section = document.createElement("section");
    section.className = "surface section-shell" + (["status", "history", "query", "tasks", "findings", "inventory", "replay", "report", "copilot", "team", "macro", "surface", "integrations", "library", "proxy", "oast", "scope", "backup", "projects", "fingerprint", "matchreplace", "assessment"].includes(id) ? " wide-view" : "");
    section.id = "sec_" + id;
    section.innerHTML = S[id].html;
    $("panels").appendChild(section);
  }
  section.hidden = false;
  if (push && switched) history.pushState(null, "", "#" + id);
  if (switched) {
    // Clear a *leaving* surface's Confirm, but never the one you are arriving
    // at. The old loop cleared all nine boxes unconditionally, so "tick Confirm
    // on Fuzz, glance at History, come back" silently lost the tick and the run
    // was refused again — which reads as "approving doesn't work".
    for (const [box, owner] of CONFIRM_BOXES) {
      if (owner !== id && $(box)) $(box).checked = false;
    }
    window.scrollTo(0, 0);
  }
  if (focus) {
    const heading = section.querySelector("h1, h2");
    if (heading) { heading.tabIndex = -1; heading.focus({preventScroll:true}); }
  }
  $("rail").classList.remove("is-open");
  $("nav-toggle").setAttribute("aria-expanded", "false");
  if (enter && S[id].enter) S[id].enter();
}

function updatePaletteActive() {
  const items = Array.from($("tool-results").querySelectorAll(".command-item"));
  if (!items.length) return;
  paletteIndex = Math.max(0, Math.min(paletteIndex, items.length - 1));
  items.forEach((item, idx) => {
    const active = idx === paletteIndex;
    item.classList.toggle("is-active", active);
    item.setAttribute("aria-selected", String(active));
    if (active) item.scrollIntoView({ block: "nearest" });
  });
}

function searchTools() {
  const query = v("tool-search").trim().toLowerCase();
  const tools = TOOLS.filter(([id, label, , group]) => (label + " " + id + " " + group).toLowerCase().includes(query));
  paletteIndex = 0;
  out("tool-results", tools.length ? tools.map(([id, label, icon, group], idx) =>
    '<button type="button" class="command-item' + (idx === 0 ? " is-active" : "") + '" role="option" aria-selected="' + (idx === 0) + '" data-go="' + id + '">'
    + '<span class="command-item-label">' + iconSvg(icon) + '<span>' + esc(label) + '</span></span>'
    + '<span class="command-item-group">' + esc(group) + '</span></button>'
  ).join("") : '<p class="hint">No tools match.</p>');
}

function openSearch() {
  const dialog = $("command-menu");
  if (dialog.open || $("inspector").open) return;
  $("tool-search").value = "";
  searchTools();
  dialog.showModal();
  $("tool-search").focus();
}

async function act(target, run, errorId) {
  // Restore whatever the button *was*, not "enabled": some surfaces disable a
  // control until a precondition holds (a saved workflow, a ticked Confirm), and
  // re-enabling it after a failed run would let the next click send an
  // unconfirmed action the surface was holding back.
  const wasDisabled = target.disabled;
  target.disabled = true;
  // Mark it so the busy shimmer runs: a disabled button alone looks like a
  // broken surface rather than one that is working.
  target.dataset.busy = "1";
  try { await run(); }
  catch (error) { err(errorId, error); announce(error.message || String(error)); }
  finally {
    target.disabled = wasDisabled;
    delete target.dataset.busy;
  }
}

document.addEventListener("click", event => {
  // The skip link must move focus, not navigate: `#main` is also the app's hash
  // namespace, so following the href hands the router a hash that names no
  // surface and it "helpfully" bounces the operator back to Overview — the one
  // panel the skip link was trying to get them out from behind.
  const skip = event.target.closest("a.skip");
  if (skip) {
    event.preventDefault();
    const main = $("main");
    if (main) { main.focus({ preventScroll: true }); window.scrollTo(0, 0); }
    return;
  }
  const target = event.target.closest("button");
  if (!target) return;
  const data = target.dataset;
  if (data.go) {
    if ($("command-menu").open) $("command-menu").close();
    show(data.go);
  } else if (data.close) {
    $(data.close).close();
  } else if (data.groupToggle) {
    const group = data.groupToggle;
    if (collapsedGroups.has(group)) collapsedGroups.delete(group);
    else collapsedGroups.add(group);
    try { localStorage.setItem("camio-collapsed-groups", JSON.stringify([...collapsedGroups])); } catch (_) {}
    renderNav(v("nav-filter"));
  } else if (data.chipQuery !== undefined && S[current]?.reset) {
    const input = $(current + "_q");
    if (input) {
      input.value = data.chipQuery;
      S[current].reset();
    }
  } else if (data.msgSide) {
    inspectorSide = data.msgSide;
    showMessage();
  } else if (data.msgView) {
    inspectorView = data.msgView;
    showMessage();
  } else if (data.copyInspector) {
    const ex = inspector?.preview?.exchange;
    if (!ex) return;
    if (data.copyInspector === "url") copyText(ex.request.url || "", target);
    else if (data.copyInspector === "curl" || data.copyInspector === "python") {
      act(target, async () => {
        const j = await api("/api/snippet", { exchange_id: Number(inspector.id), format: data.copyInspector });
        await copyText(j.snippet || "", target);
        announce("Copied " + data.copyInspector + " snippet");
      }, "inspector-badge");
    } else {
      const isReq = inspectorSide === "request" || !ex.response;
      copyText(buildRawMessage(isReq, isReq ? ex.request : ex.response), target);
    }
  } else if (data.inspDecode) {
    act(target, async () => {
      const j = await api("/api/convert", { input: v("insp_dec_in"), steps: v("insp_dec_step") });
      const el = $("insp_dec_out");
      if (el) { el.hidden = false; el.textContent = j.output_text || j.output_hex || ""; }
    }, "insp_dec_out");
  } else if (data.replayRespView) {
    S.replay.setRespView(data.replayRespView);
  } else if (data.jarRm) {
    const [domain, name] = data.jarRm.split("|");
    act(target, () => S.macro.jarRemove(domain, name), "o_jar");
  } else if (data.copyReplay === "body") {
    const t = S.replay.tabs[S.replay.active];
    if (t) copyText(t.rawBody || "", target);
  } else if (data.action) {
    const [view, method] = data.action.split(".");
    const handler = S[view];
    if (handler && Object.hasOwn(handler, method) && typeof handler[method] === "function") {
      act(target, () => handler[method](), view === "findings" && method === "save" ? "triage-status" : "o_" + view);
    }
  } else if (data.exchange) {
    inspect(Number(data.exchange));
  } else if (data.task) {
    S.tasks.selected = Number(data.task);
    S.tasks.offset = 0;
    if (current === "tasks") act(target, () => S.tasks.details(), "o_tasks");
    else show("tasks");
  } else if (data.finding) {
    S.findings.edit(Number(data.finding));
  } else if (data.bookmark) {
    act(target, () => bookmark(data.bookmark), "bookmark-status");
  } else if (data.sort && S[current]?.result) {
    const surface = S[current];
    surface.sort = { key: data.sort, asc: surface.sort.key !== data.sort || !surface.sort.asc };
    surface.render();
    $("o_" + current).querySelector('[data-sort="' + data.sort + '"]')?.focus();
  } else if (data.artifact) {
    act(target, () => S.integrations.open(Number(data.artifact)), "artifact-details");
  } else if (data.assetOrigin) {
    act(target, () => S.inventory.open(data.assetOrigin), "inventory-asset");
  } else if (data.assetEndpoint) {
    act(target, () => S.inventory.selectEndpoint(data.assetEndpoint), "inventory-evidence");
  } else if (data.inventoryArtifact) {
    show("integrations");
    act(target, () => S.integrations.open(Number(data.inventoryArtifact)), "artifact-details");
  } else if (data.query) {
    show("query", {enter:false});
    $("query_q").value = data.query;
    S.query.reset();
    S.query.loadSaved();
  } else if (data.deleteQuery) {
    act(target, () => S.library.remove(data.deleteQuery), "o_library");
  } else if (data.replayTab !== undefined) {
    S.replay.switchTab(Number(data.replayTab));
  } else if (data.replayClose !== undefined) {
    S.replay.closeTab(Number(data.replayClose));
  } else if (data.teamAddr) {
    const peer = $("tp_addr") || $("tm_peer");
    if (peer) peer.value = data.teamAddr;
  } else if (data.browserProfile) {
    if ($("br_profile")) $("br_profile").value = data.browserProfile;
  } else if (data.projectOpen !== undefined) {
    act(target, () => S.projects.open(data.projectOpen), "o_projects");
  } else if (data.projectRemove !== undefined) {
    act(target, () => S.projects.remove(data.projectRemove), "o_projects");
  } else if (data.payloadCat !== undefined) {
    if ($("pl_category")) $("pl_category").value = data.payloadCat;
    if (current === "payloads") act(target, () => S.payloads.category(), "o_payload_category");
    else { show("payloads"); S.payloads.category(); }
  } else if (data.oastToken !== undefined) {
    act(target, () => S.oast.check(data.oastToken), "o_oast");
  } else if (data.toggleScope !== undefined) {
    const row = data.toggleScope;
    const enable = data.toggleEnable === "true";
    const toggle = () => S.scope.toggle(row, enable);
    if (current === "scope") act(target, toggle, "o_rules");
    else { show("scope"); toggle(); }
  } else if (data.removeScope !== undefined) {
    const row = data.removeScope;
    const remove = () => S.scope.remove(row);
    if (current === "scope") act(target, remove, "o_rules");
    else { show("scope"); remove(); }
    // "Test now" on a rule row: the host is already in scope, so this is the
    // same sweep the Scope page starts when a target is added — reached from
    // the rule rather than from the add form.
  } else if (data.testRule !== undefined) {
    const url = data.testUrl || "";
    const test = () => S.assessment.run(url, {fromScope: true});
    if (current === "assessment") act(target, test, "o_assessment");
    else { show("assessment", {push: false}); act(target, test, "o_assessment"); }
  } else if (data.pluginPick) {
    if ($("pg_name")) $("pg_name").value = data.pluginPick;
    announce("Selected plugin " + data.pluginPick);
  } else if (data.libraryUnsave) {
    act(target, () => S.library.unsave(Number(data.libraryUnsave)), "o_library");
  } else if (data.libraryDelquery) {
    act(target, () => S.library.remove(data.libraryDelquery), "o_library");
  } else if (data.sendRepeater) {
    const ex = inspector?.preview?.exchange;
    if (ex) { $("inspector").close(); S.replay.sendFromExchange(ex); }
  } else if (data.sendFuzz) {
    const ex = inspector?.preview?.exchange;
    if (ex) {
      $("inspector").close(); show("fuzz");
      const hdrs = (ex.request.headers || []).map(h => h.name + ": " + h.value).join("\n");
      let bodyText = "";
      try { bodyText = new TextDecoder().decode(Uint8Array.from(atob(ex.request.body || ""), c => c.charCodeAt(0))); } catch (_) {}
      if ($("f_m")) $("f_m").value = ex.request.method || "GET";
      if ($("f_url")) $("f_url").value = ex.request.url || "";
      if ($("f_h")) $("f_h").value = hdrs;
      if ($("f_b")) $("f_b").value = bodyText;
    }
  } else if (data.sendMr) {
    const ex = inspector?.preview?.exchange;
    if (ex) {
      $("inspector").close(); show("matchreplace");
      const hdrs = (ex.request.headers || []).map(h => h.name + ": " + h.value).join("\n");
      let bodyText = "";
      try { bodyText = new TextDecoder().decode(Uint8Array.from(atob(ex.request.body || ""), c => c.charCodeAt(0))); } catch (_) {}
      if ($("mr_m")) $("mr_m").value = ex.request.method || "GET";
      if ($("mr_url")) $("mr_url").value = ex.request.url || "";
      if ($("mr_h")) $("mr_h").value = hdrs;
      if ($("mr_b")) $("mr_b").value = bodyText;
    }
  } else if (data.sendComparer) {
    const ex = inspector?.preview?.exchange;
    if (ex) {
      $("inspector").close(); show("comparer");
      if ($("cmp-a")) $("cmp-a").value = buildRawMessage(!ex.response, ex.response || ex.request);
    }
  } else if (data.sendActivescan) {
    $("inspector").close(); show("activescan"); if ($("as_url")) $("as_url").value = data.sendActivescan;
  } else if (data.sendCopilot) {
    $("inspector").close(); show("copilot"); if ($("cp_ex")) $("cp_ex").value = data.sendCopilot;
  } else if (data.wfPalette) {
    // The keyboard path of the palette: activate = append at the next free
    // slot. The drag path is handled by the canvas drop listener.
    S.wfbuilder._ensure();
    S.wfbuilder.addStep(data.wfPalette);
  } else if (data.wfMove) {
    const [id, direction] = data.wfMove.split("|");
    S.wfbuilder.moveNode(id, direction);
  } else if (data.wfDelete) {
    S.wfbuilder.deleteNode(data.wfDelete);
  } else if (data.wfEdit) {
    S.wfbuilder.editNode(data.wfEdit);
  } else if (data.wfUnlink) {
    S.wfbuilder.unlink(data.wfUnlink);
  } else if (data.collectionShow) {
    $("co_name").value = data.collectionShow;
    S.collection.show();
  } else if (data.collectionDelete) {
    S.collection.del(data.collectionDelete);
  } else if (data.collectionRemove) {
    S.collection.removeMember(data.collectionRemove, data.collectionKind, Number(data.collectionId));
  } else if (data.retestFinding) {
    // The findings → retest hand-off: carry the id, then let the operator make
    // the send decision on the retest surface (the server requires confirm).
    S.retest.openFor(Number(data.retestFinding));
  } else if (data.replayBodyMode) {
    S.replay.setBodyMode(data.replayBodyMode);
  }
});

document.addEventListener("change", event => {
  if (event.target.id === "wf_edge_from" && S.wfbuilder.doc) S.wfbuilder._renderEdges(S.wfbuilder.doc);
  if (event.target.id === "workflow-select") S.workflows.select(v("workflow-select"));
  if (event.target.id === "workflow-version") S.workflows.select(v("workflow-select"), v("workflow-version"));
  if (event.target.id === "workflow-archive") S.workflows.sync();
  if (event.target.matches("[data-review-check]")) S.workflows.changeChecks();
  if (event.target.id === "mx_run_c") { const run = $("mx_run"); if (run) run.disabled = !event.target.checked; }
  if (event.target.id === "reduce-motion") {
    const preference = event.target.checked ? "reduced" : "system";
    document.documentElement.dataset.motion = preference;
    try { localStorage.setItem("camio-motion", preference); } catch (_) {}
  }
  if (event.target.id === "compact-density") {
    const preference = event.target.checked ? "compact" : "comfortable";
    document.documentElement.dataset.density = preference;
    try { localStorage.setItem("camio-density", preference); } catch (_) {}
  }
});

document.addEventListener("input", event => {
  if (event.target.id === "nav-filter") {
    renderNav(event.target.value);
  }
  // The JSON mirror drives the canvas, so a keystroke there re-renders it —
  // debounced, because a paste of a large document is one event, not sixty.
  if (event.target.id === "wf_doc") { if (S.wfbuilder.doc) wfSync(); else S.wfbuilder._ensure(); }
  if (event.target.id === "workflow-json") {
    S.workflows.jsonDirty = true;
    S.workflows.sync();
  }
  if (["workflow-name", "workflow-query", "workflow-limit", "workflow-save"].includes(event.target.id)) {
    S.workflows.sync();
  }
});

document.addEventListener("keydown", event => {
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
    event.preventDefault();
    openSearch();
  } else if ((event.ctrlKey || event.metaKey) && event.key === "Enter" && current === "replay") {
    event.preventDefault();
    S.replay.run();
  } else if ($("command-menu").open && event.key === "ArrowDown") {
    event.preventDefault();
    paletteIndex++;
    updatePaletteActive();
  } else if ($("command-menu").open && event.key === "ArrowUp") {
    event.preventDefault();
    paletteIndex--;
    updatePaletteActive();
  } else if (event.key === "Enter" && event.target.id === "tool-search") {
    event.preventDefault();
    const items = $("tool-results").querySelectorAll(".command-item");
    (items[paletteIndex] || items[0])?.click();
  } else if (event.key === "Enter" && ["history_q", "query_q"].includes(event.target.id)) {
    S[current].reset();
  } else if (event.key === "Enter" && event.target.id === "rc_q") {
    S.recon.run();
  } else if (event.key === "Enter" && event.target.id === "asset-filter") {
    $("asset-search").click();
  }
});

$("command-trigger").addEventListener("click", openSearch);
$("tool-search").addEventListener("input", searchTools);
$("nav-toggle").addEventListener("click", () => {
  const opened = $("rail").classList.toggle("is-open");
  $("nav-toggle").setAttribute("aria-expanded", String(opened));
});
$("inspector").addEventListener("close", () => { inspector = null; out("inspector-content", ""); });
window.addEventListener("popstate", () => {
  // A hash naming a surface that no longer exists must still land somewhere:
  // matching neither branch left the URL disagreeing with the view and made
  // Back look dead because nothing had been pushed in the first place.
  const id = resolveSurface(location.hash.slice(1));
  if (Object.hasOwn(S, id)) show(id, {push:false});
  else { history.replaceState(null, "", "#status"); show("status", {push:false}); }
});
window.setInterval(() => {
  if (!document.hidden && current === "tasks" && S.tasks.active) S.tasks.enter();
}, 1200);

/* ---- Local API surfaces: browser, plugins, recon, team, analyze JS, macros, library ---- */

const ulList = values => values.length ? "<ul>" + values.map(value => "<li>" + esc(value) + "</li>").join("") + "</ul>" : '<p class="hint">None detected.</p>';

S.profiles = {
  html: pageHead("Profiles & personas",
      "The identity the managed browser and the matched engine share. Parity is measured, not asserted — Camio never claims undetectability.",
      '<span class="badge state-open">Local</span>')
    + '<div class="card"><div class="statusline" id="prof-status">' + dot() + ' Checking browser…</div>'
    + '<div class="row">'
    + '<div><label for="pf_preset">Anti-detect preset</label><select id="pf_preset">'
    + '<option value="stealth">stealth — everything on</option>'
    + '<option value="hardened">hardened — maximum protection</option>'
    + '<option value="balanced" selected>balanced — stock-like (default)</option>'
    + '<option value="off">off — plain browser</option></select></div>'
    + '<div><label for="pf_os">Identity</label><select id="pf_os">'
    + '<option value="">seeded random</option>'
    + '<option value="windows" selected>windows persona</option>'
    + '<option value="macos">macos persona</option>'
    + '<option value="linux">linux persona</option></select></div>'
    + '<div><label for="pf_seed">Seed (reproducible)</label><input id="pf_seed" class="mono" placeholder="random"></div>'
    + '<div class="btn-row-end"><button data-action="profiles.roll">Roll seed</button>'
    + '<button class="go" data-action="profiles.preview">Preview profile</button></div></div>'
    + '<p class="hint">A seeded persona is reproducible: the same seed rebuilds the same identity, so a session can be re-run or shared. Without one, each roll is a fresh, unpredictable one — the same identity twice is a pattern.</p>'
    + '</div>'
    + '<div class="card"><h2 class="sub">Profile</h2><div id="prof-preview">' + loading + '</div></div>'
    + '<div class="card"><h2 class="sub">Launch</h2><div class="row">'
    + '<div class="grow"><label for="prof_url">URL</label><input id="prof_url" class="mono" placeholder="https://app.example.com/"></div>'
    + '<div class="narrow"><label for="prof_name">Profile dir</label><input id="prof_name" class="mono" value="default"></div>'
    + '<div class="btn-row-end"><button class="go" data-action="profiles.launch">Launch with this identity</button></div></div>'
    + '<p class="hint">The browser opens with exactly the profile previewed above — the same <code>camio-core</code> builder the CLI and the desktop app use, so the three cannot drift.</p></div>'
    + '<div class="out" id="o_profiles"></div>',
  async enter() {
    out("prof-status", dot() + " " + skeleton(2));
    await this.status();
    await this.preview();
  },
  async status() {
    try {
      const j = await api("browser/status");
      out("prof-status", badge(j.installed ? "installed" : "missing") + " · install root <code>" + esc(j.install_root)
        + "</code> · pinned <code>" + esc(j.pinned_version || "—") + "</code>"
        + (j.note ? ' <span class="hint">' + esc(j.note) + "</span>" : ""));
    } catch (e) { err("prof-status", e); }
  },
  async roll() {
    // A one-off identity from entropy: this is what "blend in" means.
    let seed = "";
    const bytes = new Uint32Array(2);
    (self.crypto || self.msCrypto).getRandomValues(bytes);
    seed = (bytes[0] * 4294967296 + bytes[1]).toString(36);
    document.getElementById("pf_seed").value = seed;
    await this.preview();
  },
  async preview() {
    const box = document.getElementById("prof-preview");
    box.innerHTML = loading;
    try {
      const os = v("pf_os") || null;
      const seed = v("pf_seed").trim();
      const j = await api("/api/fingerprint", {
        op: "show", preset: v("pf_preset"), format: "json", os
      });
      const p = j.profile || {};
      const persona = p.persona || {};
      const screen = persona.screen || {};
      const rows = [
        ["Profile", p.name], ["Persona", os ? os + " persona" : "seeded random" + (seed ? " (" + seed + ")" : "")],
        ["Policy", v("pf_preset")], ["User agent", persona.user_agent],
        ["Platform", persona.platform], ["Locale", persona.locale], ["Timezone", persona.timezone],
        ["Screen", screen.width ? (screen.width + "×" + screen.height + " @ " + screen.color_depth + "-bit") : null],
        ["WebGL", persona.webgl_renderer],
        ["Hardware", (persona.hardware_concurrency ?? "—") + " cores / " + (persona.device_memory ?? "—") + " GiB"]
      ];
      box.innerHTML = '<dl class="kv">' + detailRows(rows) + "</dl>"
        + '<p class="hint">Rendered from <code>camio-core</code>: the browser prefs, the Camoufox engine config and the matched request engine all read this one profile.</p>';
    } catch (e) {
      box.innerHTML = "";
      err("o_profiles", e);
    }
  },
  async launch() {
    const url = v("prof_url").trim();
    if (!url) { err("o_profiles", new Error("enter the URL to open in the browser")); return; }
    const os = v("pf_os") || null;
    const seed = v("pf_seed").trim();
    try {
      const j = await api("browser/launch", {
        url, profile: v("prof_name") || "default",
        preset: v("pf_preset"), os,
        seed: seed === "" ? null : Number(seed)
      });
      out("o_profiles", '<p class="statusline">' + badge("launched") + " pid <span class=mono>" + esc(j.pid ?? "—")
        + "</span> · " + esc(j.url) + "</p>");
      announce("Managed browser launched with the selected identity.");
    } catch (e) { err("o_profiles", e); }
  }
};

S.browser = {
  html: pageHead("Browser", "Launch the managed browser in a named profile — the SSRF / scope guard runs before every launch.", '<span class="badge state-open">Local</span>')
    + '<div class="card"><div class="statusline" id="browser-status">Checking browser status…</div>'
    + '<div id="browser-profiles">Loading profiles…</div>'
    + '<div class="row"><div class="grow"><label for="br_url">URL</label><input id="br_url" class="mono" placeholder="https://app.example.com/"></div>'
    + '<div class="narrow"><label for="br_profile">Profile</label><input id="br_profile" class="mono" placeholder="default"></div>'
    + '<div class="btn-row-end"><button class="go" data-action="browser.open">Open in browser</button></div></div></div>'
    + '<div class="out" id="o_browser"></div>',
  async enter() { await Promise.all([this.status(), this.profiles()]); },
  async status() {
    try {
      const j = await api("browser/status");
      out("browser-status", '<p class="statusline">' + badge(j.installed ? "installed" : "missing") + " · install root <code>" + esc(j.install_root)
        + "</code> · profiles <code>" + esc(j.profiles_root) + "</code> · pinned <code>" + esc(j.pinned_version || "—") + "</code></p>"
        + (j.note ? '<p class="hint">' + esc(j.note) + "</p>" : ""));
    } catch (e) { err("browser-status", e); }
  },
  async profiles() {
    try {
      const names = (await api("browser/profiles")).profiles || [];
      out("browser-profiles", names.length
        ? '<p class="hint">' + names.length + " profile(s) — click one to use it:</p>" + names.map(name => button(name, 'data-browser-profile="' + esc(name) + '"', "pill")).join(" ")
        : '<p class="hint">No profile directories yet — the first launch creates one.</p>');
    } catch (e) { err("browser-profiles", e); }
  },
  async open() {
    const profile = v("br_profile").trim() || "default";
    const j = await api("browser/launch", { url: v("br_url"), profile });
    out("o_browser", '<p class="statusline">Launched <code>' + esc(j.url || v("br_url")) + "</code> on profile <code>" + esc(profile) + "</code>"
      + (j.pid ? " · pid " + esc(j.pid) : "") + "</p>");
  }
};

S.plugins = {
  html: pageHead("Plugins", "Plugin commands discovered in the local plugins directory — the same catalog the CLI and MCP server see.")
    + '<div class="notice">⚠ A plugin is an <b>arbitrary command</b> from the plugins directory: it runs with your user privileges, can read this workspace, and can reach the network. Only run plugins you have read and trust.</div>'
    + '<div class="card"><div class="toolbar"><button class="go" data-action="plugins.list">Refresh plugins</button>'
    + '<span class="spacer"></span><span class="statusline" id="plugins-dir"></span></div><div id="o_plugins"></div></div>'
    + '<div class="card"><label for="pg_name">Selected plugin</label><input id="pg_name" class="mono" placeholder="plugin-name">'
    + '<label for="pg_input">Plugin input (piped to the command on stdin)</label><textarea id="pg_input" rows="6" class="mono" spellcheck="false"></textarea>'
    + '<div class="toolbar"><button class="go" data-action="plugins.run">Run plugin</button></div></div><div class="out" id="o_plugins_run"></div>',
  async enter() { await this.list(); },
  async list() {
    out("o_plugins", loading);
    try {
      const j = await api("plugins");
      output("plugins-dir", j.dir || "");
      out("o_plugins", (j.plugins || []).length
        ? '<div class="tablewrap"><table><thead><tr><th>Name</th><th>Kind</th><th>Command</th><th>Permissions</th><th>Directory</th><th></th></tr></thead><tbody>'
          + j.plugins.map(p => '<tr><td class="mono">' + esc(p.name) + '</td><td><span class="badge">' + esc(p.kind || "—") + "</span></td><td class=\"mono\">"
            + esc(p.command || "—") + "</td><td>" + esc(p.permissions || "—") + '</td><td class="mono">' + esc(p.dir || "—") + "</td><td>"
            + button("Select", 'data-plugin-pick="' + esc(p.name) + '"', "ghost small") + "</td></tr>").join("") + "</tbody></table></div>"
        : '<div class="empty"><p>No plugins in <code>' + esc(j.dir || "the plugins directory") + "</code>.</p></div>");
    } catch (e) { err("o_plugins", e); }
  },
  async run() {
    out("o_plugins_run", loading);
    try {
      const name = v("pg_name").trim();
      const j = await api("plugins/run", { name, input: v("pg_input") });
      out("o_plugins_run", '<p class="hint">Output of <code>' + esc(name) + "</code></p><pre class=\"out\">" + esc(j.output || "") + "</pre>");
    } catch (e) { err("o_plugins_run", e); }
  }
};

async function boot() {
  const match = /^#session=([a-f0-9]{64})$/.exec(location.hash);
  if (match) {
    sessionKey = match[1];
    history.replaceState(null, "", location.pathname + "#status");
  }
  try {
    if (sessionKey) sessionStorage.setItem("camio-session", sessionKey);
    else sessionKey = sessionStorage.getItem("camio-session") || "";
    document.documentElement.dataset.motion = localStorage.getItem("camio-motion") || "system";
    document.documentElement.dataset.density = localStorage.getItem("camio-density") || "comfortable";
    const savedCollapsed = JSON.parse(localStorage.getItem("camio-collapsed-groups") || "[]");
    if (Array.isArray(savedCollapsed)) collapsedGroups = new Set(savedCollapsed);
  } catch (_) {}
  renderNav();
  const examples = document.createElement("datalist");
  examples.id = "query-examples";
  examples.innerHTML = ['resp.code.gte:400','req.method.eq:GET','req.host.cont:"example"','resp.len.gt:1024','source.eq:import'].map(value => '<option value="' + esc(value) + '"></option>').join("");
  document.body.appendChild(examples);
  const initial = resolveSurface(location.hash.slice(1));
  // Rewrite a hash that names no surface, so the first history entry is one
  // Back can act on — otherwise the URL keeps a value nothing matches.
  if (initial && !Object.hasOwn(S, initial)) history.replaceState(null, "", "#status");
  show(Object.hasOwn(S, initial) ? initial : "status", { push:false, focus:false, enter:false });
  if (!sessionKey) {
    connection("offline", "Open the full session link printed by Camio to connect to this workspace.");
    out("overview-transport", "<dt>Status</dt><dd>Waiting for a local session.</dd>");
    return;
  }
  try {
    meta = await api("meta");
    if (S[current].enter) await S[current].enter();
    if ($("tx_hint")) output("tx_hint", "Available: " + meta.transforms.join(", "));
  } catch (error) {
    if ($("overview-transport")) out("overview-transport", "<dt>Status</dt><dd>" + esc(error.message) + "</dd>");
  }
}
boot();

/* Subtle animated globe + ambient wave field */
(function () {
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)");
  const globe = $("globe-canvas");
  const gctx = globe && globe.getContext("2d");
  const bg = $("bg-canvas");
  const bctx = bg && bg.getContext("2d");
  let W = 0, H = 0, elapsed = 0, last = 0, frame = 0;

  function sizeBg() {
    if (!bctx) return;
    const ratio = Math.min(window.devicePixelRatio || 1, 2);
    W = window.innerWidth; H = window.innerHeight;
    bg.width = Math.round(W * ratio); bg.height = Math.round(H * ratio);
    bctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  }
  function drawGlobe() {
    if (!gctx) return;
    const r = 10.5, c = 16;
    gctx.clearRect(0, 0, 32, 32);
    gctx.lineWidth = 1; gctx.strokeStyle = "#83bcff";
    gctx.beginPath(); gctx.arc(c, c, r, 0, Math.PI * 2); gctx.stroke();
    gctx.strokeStyle = "rgba(131,188,255,.52)"; gctx.beginPath();
    for (let ring = 0; ring < 3; ring++) {
      const a = elapsed / 3900 + ring * Math.PI / 3;
      const rad = Math.max(.2, Math.abs(Math.cos(a)) * r);
      gctx.moveTo(c + rad, c); gctx.ellipse(c, c, rad, r, 0, 0, Math.PI * 2);
    }
    for (let ln = -1; ln <= 1; ln++) {
      const y = ln * 4.8, span = Math.sqrt(Math.max(0, r * r - y * y));
      gctx.moveTo(c - span, c + y); gctx.quadraticCurveTo(c, c + y + 2.5, c + span, c + y);
    }
    gctx.stroke();
  }
  function drawWaves() {
    if (!bctx) return;
    bctx.clearRect(0, 0, W, H);
    for (let line = 0; line < 3; line++) {
      bctx.beginPath();
      for (let x = 0; x <= W + 6; x += 8) {
        const y = H * (.28 + line * .2) + Math.sin(x * .0045 + elapsed * .00035 + line * .9) * (14 + line * 7);
        x === 0 ? bctx.moveTo(x, y) : bctx.lineTo(x, y);
      }
      bctx.strokeStyle = "rgba(103,174,255," + (.075 - line * .014) + ")";
      bctx.lineWidth = 1; bctx.stroke();
    }
  }
  function loop(now) {
    const d = last ? now - last : 34;
    if (d >= 30) { elapsed += Math.min(d, 50); last = now; drawGlobe(); drawWaves(); }
    frame = requestAnimationFrame(loop);
  }
  function start() {
    cancelAnimationFrame(frame); frame = 0; last = 0;
    sizeBg(); drawGlobe();
    if (!reduce.matches && !document.hidden) frame = requestAnimationFrame(loop);
    else drawWaves();
  }
  window.addEventListener("resize", start);
  document.addEventListener("visibilitychange", start);
  if (reduce.addEventListener) reduce.addEventListener("change", start);
  start();
})();
