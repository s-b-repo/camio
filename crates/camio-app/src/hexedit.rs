//! In-place hex / binary message editor (plan §F08: "shared raw/structured/binary
//! message editor and protocol-aware inspector").
//!
//! The plan's gap here is explicit (§3.1 F08): the binary-edit *primitive* ships
//! in `camio-convert` (hex-encode/hex-decode round-trip losslessly), but an
//! interactive in-place editor widget is GUI work. This module supplies that
//! widget for the native app, built as two cleanly separated halves:
//!
//! * [`HexEditor`] — a pure byte-editor state machine: cursor, nibble-level
//!   editing, insert/overwrite, selection, delete/insert, and a lossless
//!   round-trip through text. It has no egui dependency at all, so every edit
//!   operation is unit-tested directly (see the tests below), including the
//!   boundaries that a rendered widget could never reach deterministically.
//! * [`HexEditor::show`] — the thin egui interaction layer: it paints the grid,
//!   maps pointer/key/clipboard events onto the state machine's operations, and
//!   nothing else. A bug in either half is therefore attributable.
//!
//! **Encoding parity with `camio-convert`.** The text round-trip does not
//! re-implement hex: it calls the same [`Transform::HexEncode`] /
//! [`Transform::HexDecode`] / [`Transform::Base64Encode`] /
//! [`Transform::Base64Decode`] operations the CLI, the web workbench, MCP and
//! the F12 workflow `transform` step use. The editor cannot therefore disagree
//! with `camio convert` about what bytes a hex string means — which is the whole
//! point of the shared transform, and is asserted by a test that round-trips all
//! 256 byte values through both paths.
//!
//! **Keyboard accessibility** (plan §F24) lives in the state machine, not in the
//! renderer: arrow keys move the caret (with nibble granularity), `Home`/`End`
//! go to the row edges, `PageUp`/`PageDown` move a screen, `Shift` extends a
//! selection, `Backspace`/`Delete` edit, and `Ctrl/⌘+A` selects all. The render
//! layer installs egui's exclusive arrow-key filter so those keys reach the grid
//! and `Tab` still moves focus to the next control.

use super::Output;
use camio_convert::{ConvertError, Transform};
use egui::{RichText, Rounding};

/// Bytes rendered per row (the classic 16-byte hexdump line).
pub const BYTES_PER_ROW: usize = 16;

/// Rows the grid moves per `PageUp`/`PageDown`.
pub const PAGE_ROWS: usize = 16;

/// Default number of visible rows, used for paging and caret visibility before
/// the first frame measures the widget's height.
pub const DEFAULT_VISIBLE_ROWS: usize = 20;

/// Which half of the addressed byte the caret sits at.
///
/// The caret is a position *inside* the hex text of the buffer: offset
/// `2 * byte + 0` is the high nibble, `2 * byte + 1` the low one. Editing is
/// nibble-addressable in both directions regardless of insert mode, so a byte
/// that is half-typed is a real state — not an artifact of the widget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nibble {
    /// The high nibble of [`HexEditor::cursor`].
    High,
    /// The low nibble of [`HexEditor::cursor`].
    Low,
}

impl Nibble {
    /// Offset of this nibble within its byte's hex text.
    pub fn offset(self) -> usize {
        match self {
            Nibble::High => 0,
            Nibble::Low => 1,
        }
    }

    /// Nibble at `index` within a byte (0 = high, 1 = low).
    pub fn from_offset(index: usize) -> Self {
        if index % 2 == 0 {
            Nibble::High
        } else {
            Nibble::Low
        }
    }
}

/// A byte-editing failure. Data, never a panic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HexError {
    /// The character typed in the hex pane was not a hex digit.
    NotHexDigit(char),
    /// The character typed in the ASCII pane is not a single ASCII byte.
    NotAscii(char),
    /// The shared `camio-convert` codec refused pasted text. Carrying the real
    /// error keeps the widget and the transform pipeline reporting the same
    /// reason for the same bytes.
    Convert(ConvertError),
}

impl std::fmt::Display for HexError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HexError::NotHexDigit(c) => write!(f, "`{c}` is not a hex digit"),
            HexError::NotAscii(c) => write!(f, "`{c}` is not a single ASCII byte"),
            HexError::Convert(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for HexError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            HexError::Convert(e) => Some(e),
            _ => None,
        }
    }
}

/// One hex digit's value, upper- and lower-case alike.
pub fn hex_digit_value(c: char) -> Option<u8> {
    match c {
        '0'..='9' => Some(c as u8 - b'0'),
        'a'..='f' => Some(c as u8 - b'a' + 10),
        'A'..='F' => Some(c as u8 - b'A' + 10),
        _ => None,
    }
}

/// The ASCII-pane glyph for one byte: printable ASCII as itself, everything else
/// as `.`, matching the hexdump convention the web inspector already uses.
pub fn ascii_glyph(byte: u8) -> char {
    if (0x20..=0x7e).contains(&byte) {
        byte as char
    } else {
        '.'
    }
}

/// Hex text of some bytes, exactly as `camio convert`'s `hex` step emits it.
pub fn to_hex_text(data: &[u8]) -> String {
    Transform::HexEncode
        .apply(data)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_default()
}

/// Bytes from hex text, exactly as `camio convert`'s `hex-decode` step parses
/// it: whitespace-tolerant, case-insensitive, and an odd digit count is an error
/// rather than a silently dropped nibble.
pub fn from_hex_text(text: &str) -> Result<Vec<u8>, HexError> {
    Transform::HexDecode
        .apply(text.as_bytes())
        .map_err(HexError::Convert)
}

/// A byte editor's state: the buffer, the caret, the selection, and the scroll.
///
/// The buffer is edited in place and is never silently rewritten: overwriting a
/// nibble leaves the other nibble of that byte exactly as it was, and every edit
/// keeps the buffer whole-byte sized (a half-typed byte is caret state, not a
/// half-byte in the data).
#[derive(Debug, Clone)]
pub struct HexEditor {
    data: Vec<u8>,
    cursor: usize,
    nibble: Nibble,
    /// Selection as `(anchor, head)` byte offsets. Not normalized on storage —
    /// a drag can leave the head before the anchor.
    selection: Option<(usize, usize)>,
    /// Insert mode (a true byte insert) versus overwrite mode.
    insert: bool,
    row_bytes: usize,
    top_row: usize,
    visible_rows: usize,
    drag_anchor: Option<usize>,
}

impl Default for HexEditor {
    fn default() -> Self {
        HexEditor {
            data: Vec::new(),
            cursor: 0,
            nibble: Nibble::High,
            selection: None,
            insert: false,
            row_bytes: BYTES_PER_ROW,
            top_row: 0,
            visible_rows: DEFAULT_VISIBLE_ROWS,
            drag_anchor: None,
        }
    }
}

// audit-allow: C1
#[allow(dead_code)] // the widget's full editing surface, used by the pane that renders it
impl HexEditor {
    /// An editor over `data`, caret at the start, no selection.
    pub fn new(data: Vec<u8>) -> Self {
        HexEditor {
            data,
            ..HexEditor::default()
        }
    }

    /// An editor parsed from hex text (the lossless text → bytes path).
    pub fn from_hex(text: &str) -> Result<Self, HexError> {
        Ok(HexEditor::new(from_hex_text(text)?))
    }

    /// An editor parsed from base64 text, through the same `camio-convert`
    /// operation every other front end uses.
    pub fn from_base64(text: &str) -> Result<Self, HexError> {
        let bytes = Transform::Base64Decode
            .apply(text.as_bytes())
            .map_err(HexError::Convert)?;
        Ok(HexEditor::new(bytes))
    }

    // --- reads ------------------------------------------------------------

    /// The edited bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.data
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// The addressed byte.
    pub fn cursor(&self) -> usize {
        self.cursor
    }

    /// Which half of the addressed byte the caret sits at.
    pub fn nibble(&self) -> Nibble {
        self.nibble
    }

    /// The caret as an offset into the buffer's hex text (`2 * byte + nibble`).
    pub fn caret_offset(&self) -> usize {
        self.cursor * 2 + self.nibble.offset()
    }

    /// Whether typing inserts rather than overwrites.
    pub fn insert_mode(&self) -> bool {
        self.insert
    }

    pub fn set_insert_mode(&mut self, insert: bool) {
        self.insert = insert;
    }

    /// Bytes per rendered row.
    pub fn row_bytes(&self) -> usize {
        self.row_bytes
    }

    /// Rows the widget shows at once; drives paging and caret visibility.
    pub fn visible_rows(&self) -> usize {
        self.visible_rows
    }

    pub fn set_visible_rows(&mut self, rows: usize) {
        self.visible_rows = rows.max(1);
    }

    /// The first rendered row (a pure scroll offset, so scrolling is testable).
    pub fn top_row(&self) -> usize {
        self.top_row
    }

    pub fn set_top_row(&mut self, row: usize) {
        // Clamp so the viewport stays full: the last row is only ever the
        // *bottom* row, never the top one, unless the buffer is shorter than a
        // viewport (then the top row is 0).
        let max_top = self.row_count().saturating_sub(self.visible_rows);
        self.top_row = row.min(max_top);
    }

    /// Scroll by `rows` (negative scrolls up), clamped to the buffer.
    pub fn scroll_by(&mut self, rows: isize) {
        let top = self.top_row as isize + rows;
        self.set_top_row(top.max(0) as usize);
    }

    /// Rows the buffer needs, counting a partial last row.
    pub fn row_count(&self) -> usize {
        self.data.len().div_ceil(self.row_bytes)
    }

    /// The row the caret is on.
    pub fn caret_row(&self) -> usize {
        self.cursor / self.row_bytes
    }

    /// Scroll just enough that the caret's row is visible.
    pub fn ensure_caret_visible(&mut self) {
        let row = self.caret_row();
        if row < self.top_row {
            self.top_row = row;
        } else if row >= self.top_row + self.visible_rows {
            // Never scroll past the last row: a buffer that fits entirely in
            // the viewport must not be scrolled (an invariant the pane relies
            // on so blank rows are never rendered as data).
            let max_top = self.row_count().saturating_sub(self.visible_rows);
            self.top_row = (row + 1 - self.visible_rows).min(max_top);
        }
    }

    // --- selection --------------------------------------------------------

    /// The selection as a normalized `(start, end)` byte range, `end` exclusive.
    pub fn selected_range(&self) -> Option<(usize, usize)> {
        let (anchor, head) = self.selection?;
        Some((anchor.min(head), anchor.max(head)))
    }

    pub fn has_selection(&self) -> bool {
        // A range whose ends coincide selects nothing (the caret is parked on
        // its own anchor), so it must not count as a selection.
        self.selected_range().map(|(a, b)| b > a).unwrap_or(false)
    }

    /// The selected bytes, or an empty vec when nothing is selected.
    pub fn selected_bytes(&self) -> Vec<u8> {
        match self.selected_range() {
            Some((start, end)) => self.data[start..end].to_vec(),
            None => Vec::new(),
        }
    }

    /// Select the whole buffer.
    pub fn select_all(&mut self) {
        self.selection = Some((0, self.data.len()));
    }

    /// Select `start..=end` byte offsets (normalized, clamped to the buffer).
    pub fn set_selection(&mut self, start: usize, end: usize) {
        let len = self.data.len();
        let start = start.min(len);
        let end = end.min(len);
        self.selection = Some((start, end));
    }

    /// Start a selection anchored at the caret.
    pub fn begin_selection(&mut self) {
        self.selection = Some((self.cursor, self.cursor));
    }

    pub fn clear_selection(&mut self) {
        self.selection = None;
    }

    /// The selected range as hex text, for the clipboard.
    pub fn copy_selection_hex(&self) -> Option<String> {
        self.selected_range()
            .map(|(s, e)| to_hex_text(&self.data[s..e]))
    }

    /// The selected range as ASCII text (bytes are copied verbatim; the caller
    /// decides how to render them).
    pub fn copy_selection_ascii(&self) -> Option<String> {
        let (start, end) = self.selected_range()?;
        Some(
            self.data[start..end]
                .iter()
                .map(|&b| ascii_glyph(b))
                .collect(),
        )
    }

    // --- caret movement ---------------------------------------------------

    /// Move the caret to `byte` (high nibble). `extend` grows a selection
    /// instead of dropping one.
    pub fn move_to(&mut self, byte: usize, extend: bool) {
        let byte = byte.min(self.data.len());
        let origin = self.cursor;
        if extend {
            let anchor = self.selection.map_or(origin, |(a, _)| a);
            self.selection = Some((anchor, byte));
        } else {
            self.selection = None;
        }
        self.cursor = byte;
        self.nibble = Nibble::High;
        self.ensure_caret_visible();
    }

    /// Move the caret one nibble left. At the start of the buffer this is a
    /// no-op rather than an error: a hexdump cursor has nothing before it.
    pub fn move_left(&mut self, extend: bool) {
        let caret = self.caret_offset();
        let origin = self.cursor;
        if caret == 0 {
            if extend {
                self.extend_caret_to(0, origin);
            }
            return;
        }
        self.set_caret_offset(caret - 1);
        self.finish_move(extend, origin);
    }

    /// Move the caret one nibble right, clamped to the end of the buffer.
    pub fn move_right(&mut self, extend: bool) {
        let caret = self.caret_offset();
        if caret >= 2 * self.data.len() {
            if extend {
                let origin = self.cursor;
                self.extend_caret_to(self.data.len(), origin);
            }
            return;
        }
        let origin = self.cursor;
        self.set_caret_offset(caret + 1);
        self.finish_move(extend, origin);
    }

    /// Move the caret one row up, keeping the addressed nibble.
    pub fn move_up(&mut self, extend: bool) {
        self.move_rows(-(self.row_bytes as isize), extend);
    }

    /// Move the caret one row down, keeping the addressed nibble.
    pub fn move_down(&mut self, extend: bool) {
        self.move_rows(self.row_bytes as isize, extend);
    }

    /// Move the caret a screen up.
    pub fn page_up(&mut self, extend: bool) {
        self.move_rows(-((PAGE_ROWS * self.row_bytes) as isize), extend);
    }

    /// Move the caret a screen down.
    pub fn page_down(&mut self, extend: bool) {
        self.move_rows((PAGE_ROWS * self.row_bytes) as isize, extend);
    }

    /// Move the caret to the start of its row.
    pub fn home(&mut self, extend: bool) {
        let row_start = self.cursor - self.cursor % self.row_bytes;
        self.move_to(row_start, extend);
    }

    /// Move the caret to the end of its row (the last byte of the row, or the
    /// end of the buffer on a short final row).
    pub fn end(&mut self, extend: bool) {
        let row = self.cursor / self.row_bytes;
        let row_start = row * self.row_bytes;
        // The last byte *in* the row (or the buffer's last byte on a short
        // final row) — the caret addresses a byte, so it never rests one past
        // the end of the row.
        let last = (row_start + self.row_bytes - 1).min(self.data.len().saturating_sub(1));
        self.move_to(last, extend);
    }

    fn move_rows(&mut self, delta: isize, extend: bool) {
        let origin = self.cursor;
        let target = self.cursor as isize + delta;
        // Navigation lands on the LAST byte, never one past it: a caret at
        // `data.len()` is the append position, which is reached by typing, not
        // by paging (paging past the end silently parked the caret off-buffer).
        let byte = target.clamp(0, self.data.len().saturating_sub(1) as isize) as usize;
        if extend {
            let anchor = self.selection.map_or(origin, |(a, _)| a);
            self.selection = Some((anchor, byte));
        } else {
            self.selection = None;
        }
        // The addressed nibble is preserved: a vertical move stays within the
        // half-byte the caret was on.
        self.cursor = byte;
        self.ensure_caret_visible();
    }

    fn extend_caret_to(&mut self, byte: usize, origin: usize) {
        let anchor = self.selection.map_or(origin, |(a, _)| a);
        let byte = byte.min(self.data.len());
        self.selection = Some((anchor, byte));
    }

    /// `origin` is the byte the caret was on *before* the move: it is the
    /// anchor a shift-move extends from (the head is the caret's new byte).
    fn finish_move(&mut self, extend: bool, origin: usize) {
        if extend {
            self.extend_caret_to(self.cursor, origin);
        } else {
            self.selection = None;
        }
    }

    /// Place the caret at a hex-text offset, clamped to the buffer.
    fn set_caret_offset(&mut self, offset: usize) {
        let byte = (offset / 2).min(self.data.len());
        self.cursor = byte;
        self.nibble = Nibble::from_offset(offset);
        if byte == self.data.len() {
            // The end of the buffer is only addressable at a high nibble.
            self.nibble = Nibble::High;
        }
        self.ensure_caret_visible();
    }

    // --- editing ----------------------------------------------------------

    /// Replace the whole buffer, clamping the caret and dropping any selection.
    pub fn set_data(&mut self, data: Vec<u8>) {
        self.data = data;
        self.cursor = 0;
        self.nibble = Nibble::High;
        self.clear_selection();
        self.top_row = 0;
    }

    /// Type one hex digit.
    ///
    /// Overwrite mode replaces only the addressed nibble, leaving the other half
    /// of the byte untouched. Insert mode inserts a whole byte, taking the typed
    /// digit as its high nibble, so the buffer is always whole-byte sized and the
    /// caret sits on the low nibble of the freshly inserted byte ready for the
    /// second digit. At the end of the buffer a digit always opens a new byte.
    pub fn type_hex(&mut self, c: char) -> Result<(), HexError> {
        let value = hex_digit_value(c).ok_or(HexError::NotHexDigit(c))?;
        let caret = self.caret_offset();
        if caret >= 2 * self.data.len() {
            self.data.push(value << 4);
        } else if self.insert && self.nibble == Nibble::High {
            self.data.insert(self.cursor, value << 4);
        } else {
            let byte = &mut self.data[self.cursor];
            if self.nibble == Nibble::High {
                *byte = (*byte & 0x0f) | (value << 4);
            } else {
                *byte = (*byte & 0xf0) | value;
            }
        }
        self.set_caret_offset(caret + 1);
        self.clear_selection();
        Ok(())
    }

    /// Type one byte through the ASCII pane. Overwrite mode replaces the
    /// addressed byte; insert mode inserts it. A non-ASCII character is refused
    /// rather than truncated to its low byte, which would silently lie about
    /// what the buffer now contains.
    pub fn type_ascii(&mut self, c: char) -> Result<(), HexError> {
        if !c.is_ascii() {
            return Err(HexError::NotAscii(c));
        }
        let byte = c as u8;
        if self.insert || self.cursor == self.data.len() {
            self.data.insert(self.cursor, byte);
        } else {
            self.data[self.cursor] = byte;
        }
        self.cursor += 1;
        self.nibble = Nibble::High;
        self.clear_selection();
        self.ensure_caret_visible();
        Ok(())
    }

    /// Insert bytes at the caret (replacing the selection when there is one).
    /// Returns how many bytes were inserted.
    pub fn insert_bytes(&mut self, bytes: &[u8]) -> usize {
        if bytes.is_empty() {
            return 0;
        }
        if let Some((start, end)) = self.selected_range() {
            self.data.splice(start..end, bytes.iter().copied());
            self.cursor = start + bytes.len();
        } else {
            let at = self.cursor;
            self.data.splice(at..at, bytes.iter().copied());
            self.cursor = at + bytes.len();
        }
        self.nibble = Nibble::High;
        self.clear_selection();
        self.ensure_caret_visible();
        bytes.len()
    }

    /// Paste hex text at the caret (replacing the selection when there is one),
    /// through the shared `camio-convert` decoder.
    pub fn paste_hex(&mut self, text: &str) -> Result<usize, HexError> {
        let bytes = from_hex_text(text)?;
        Ok(self.insert_bytes(&bytes))
    }

    /// Paste base64 text at the caret, through the shared decoder.
    pub fn paste_base64(&mut self, text: &str) -> Result<usize, HexError> {
        let bytes = Transform::Base64Decode
            .apply(text.as_bytes())
            .map_err(HexError::Convert)?;
        Ok(self.insert_bytes(&bytes))
    }

    /// Backspace: delete the byte the caret is on when the caret is mid-byte
    /// (a half-typed byte), or the byte before the caret when it sits on a byte
    /// boundary. With a selection, the selection goes instead.
    pub fn backspace(&mut self) {
        if self.take_selection_deleted() {
            return;
        }
        let caret = self.caret_offset();
        if caret == 0 {
            return;
        }
        if self.nibble == Nibble::Low {
            // The caret is mid-byte, so the byte it is writing is the one that
            // goes: the caret lands on that byte's position, which now holds
            // what used to follow it.
            let byte = self.cursor;
            self.data.remove(byte);
            self.set_caret_offset(byte * 2);
        } else {
            let byte = self.cursor - 1;
            self.data.remove(byte);
            self.set_caret_offset(byte * 2);
        }
        self.clear_selection();
    }

    /// Delete: remove the byte the caret addresses (the caret's nibble position
    /// is preserved). With a selection, the selection goes instead.
    pub fn delete(&mut self) {
        if self.take_selection_deleted() {
            return;
        }
        if self.cursor < self.data.len() {
            self.data.remove(self.cursor);
            self.ensure_caret_visible();
        }
    }

    /// Remove the selected bytes, putting the caret at the start of the hole.
    /// Returns whether anything was deleted.
    pub fn delete_selection(&mut self) -> bool {
        let Some((start, end)) = self.selected_range() else {
            return false;
        };
        if end > start {
            self.data.drain(start..end);
        }
        self.cursor = start;
        self.nibble = Nibble::High;
        self.clear_selection();
        self.ensure_caret_visible();
        true
    }

    /// Whether a selection existed and was deleted (shared by backspace and
    /// delete, so the two keys agree on what "delete the selection" means).
    fn take_selection_deleted(&mut self) -> bool {
        if !self.has_selection() {
            return false;
        }
        self.delete_selection()
    }

    /// Append bytes to the end of the buffer.
    pub fn append(&mut self, bytes: &[u8]) {
        self.data.extend_from_slice(bytes);
    }

    /// Keep only the first `len` bytes. A selection that reached past the new
    /// end is dropped rather than silently re-pointed at a byte that is gone.
    pub fn truncate(&mut self, len: usize) {
        self.data.truncate(len);
        let caret = self.caret_offset().min(self.data.len() * 2);
        self.set_caret_offset(caret);
        let selection = self.selection;
        if let Some((anchor, head)) = selection {
            if anchor > self.data.len() || head > self.data.len() {
                self.clear_selection();
            }
        }
    }

    /// Empty the buffer.
    pub fn clear(&mut self) {
        self.data.clear();
        self.cursor = 0;
        self.nibble = Nibble::High;
        self.clear_selection();
        self.top_row = 0;
    }

    // --- text round-trip --------------------------------------------------

    /// The buffer as hex text, byte-identical to `camio convert`'s `hex` output.
    pub fn to_hex(&self) -> String {
        to_hex_text(&self.data)
    }

    /// The buffer as base64 text.
    pub fn to_base64(&self) -> String {
        Transform::Base64Encode
            .apply(&self.data)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .unwrap_or_default()
    }

    // --- rendering helpers (pure) -----------------------------------------

    /// The offset label for a row: eight lowercase hex digits, like every
    /// classic hexdump.
    pub fn offset_label(&self, row: usize) -> String {
        format!("{:08x}", row * self.row_bytes)
    }

    /// One row of the hex pane: bytes separated by spaces, a short final row
    /// padded so the ASCII column stays aligned.
    pub fn hex_row(&self, row: usize) -> String {
        let start = row * self.row_bytes;
        let mut out = String::new();
        for index in 0..self.row_bytes {
            if index > 0 {
                out.push(' ');
            }
            match self.data.get(start + index) {
                Some(byte) => out.push_str(&format!("{byte:02x}")),
                None => out.push_str("  "),
            }
        }
        out
    }

    /// One row of the ASCII pane: printable bytes as themselves, the rest as `.`.
    pub fn ascii_row(&self, row: usize) -> String {
        let start = row * self.row_bytes;
        (0..self.row_bytes)
            .map(|index| {
                self.data
                    .get(start + index)
                    .map_or(' ', |b| ascii_glyph(*b))
            })
            .collect()
    }

    /// A one-line caret summary for the status bar.
    pub fn caret_summary(&self) -> String {
        let selection = match self.selected_range() {
            Some((start, end)) if end > start => format!(
                " · {}-{} selected ({})",
                start,
                end - 1,
                to_hex_text(&self.data[start..end])
            ),
            _ => String::new(),
        };
        format!(
            "{} byte(s) · caret {:#06x}{} · {}",
            self.data.len(),
            self.cursor,
            selection,
            if self.insert { "insert" } else { "overwrite" }
        )
    }
}

// ---------------------------------------------------------------------------
// egui interaction layer
// ---------------------------------------------------------------------------

/// Which pane typed text goes into. The hex pane takes hex digits, the ASCII
/// pane takes keyboard characters one byte at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TypedPane {
    /// The hex column: typing a hex digit edits half a byte.
    #[default]
    Hex,
    /// The ASCII column: typing a character edits a whole byte.
    Ascii,
}

impl TypedPane {
    /// Palette label for the pane switch.
    pub fn label(self) -> &'static str {
        match self {
            TypedPane::Hex => "hex",
            TypedPane::Ascii => "ASCII",
        }
    }
}

/// Which byte a pointer press landed on, and in which column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hit {
    /// The byte under the pointer (clamped to the buffer).
    pub byte: usize,
    /// The column the pointer is in.
    pub pane: TypedPane,
}

/// The monospace metrics the grid paints with. Derived once per frame from the
/// context's fonts, because egui exposes no widget-level text metrics.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GridMetrics {
    /// Height of one row, in points.
    pub row_height: f32,
    /// Advance of one character, in points (a monospace font is square).
    pub char_width: f32,
}

impl GridMetrics {
    /// Metrics for the editor's current font.
    pub fn new(ctx: &egui::Context, font: &egui::FontId) -> Self {
        let (row_height, char_width) =
            ctx.fonts(|fonts| (fonts.row_height(font), fonts.glyph_width(font, '0')));
        GridMetrics {
            row_height: row_height + 6.0,
            char_width,
        }
    }

    /// X of the offset gutter.
    pub fn offset_width(&self) -> f32 {
        self.char_width * 10.0 + 8.0
    }

    /// X of the hex column's first byte.
    pub fn hex_x(&self) -> f32 {
        self.offset_width()
    }

    /// X of the ASCII column's first character.
    pub fn ascii_x(&self, hex_width: f32) -> f32 {
        self.hex_x() + hex_width + 24.0
    }

    /// Full grid width for a hex column of `hex_width`.
    pub fn width(&self, hex_width: f32) -> f32 {
        self.ascii_x(hex_width) + self.char_width * BYTES_PER_ROW as f32
    }
}

impl HexEditor {
    /// Render the grid and handle pointer/key/clipboard input.
    ///
    /// The renderer does exactly one thing beyond painting: it maps input onto
    /// this state machine's operations. It makes no decisions about what the
    /// bytes mean.
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        font: &egui::FontId,
        typed: &mut TypedPane,
        max_rows: usize,
    ) -> egui::Response {
        self.set_visible_rows(max_rows.max(1));
        let metrics = GridMetrics::new(ui.ctx(), font);
        let hex_width = metrics.char_width * (3.0 * self.row_bytes as f32 + 1.0);
        // A nibble cell is half a byte, so the caret is half a byte wide.
        let cell = metrics.char_width;
        let rows = self.row_count().max(1);
        let height =
            (metrics.row_height * rows.min(self.visible_rows) as f32).max(metrics.row_height);
        let desired = egui::vec2(metrics.width(hex_width).max(200.0), height);
        let (rect, response) = ui.allocate_at_least(desired, egui::Sense::click_and_drag());
        if response.clicked() {
            // Focus without consuming the click: egui's Tab order still moves
            // focus away from the grid, which is the accessible behaviour.
            response.request_focus();
        }
        let origin = rect.left_top();

        // --- paint ---------------------------------------------------------
        // The colours are read out before the painter is created: the panel
        // borrows `ui` immutably for them and this keeps the per-frame copy of
        // the whole `Visuals` struct out of the render path.
        let panel = ui.style().visuals.extreme_bg_color;
        let band = ui.style().visuals.faint_bg_color;
        let ink = ui.style().visuals.text_color();
        let dim = ui.style().visuals.weak_text_color();
        let theme_selection = ui.style().visuals.selection;
        let painter = ui.painter().with_clip_rect(rect);
        painter.rect_filled(rect, Rounding::same(4.0), panel);
        let selected = self.selected_range();
        let visible_end = (self.top_row + self.visible_rows).min(self.row_count());
        for row in self.top_row..visible_end {
            let row_top = origin.y + (row - self.top_row) as f32 * metrics.row_height;
            if row % 2 == 1 {
                painter.rect_filled(
                    egui::Rect::from_min_size(
                        egui::pos2(origin.x, row_top),
                        egui::vec2(metrics.width(hex_width), metrics.row_height),
                    ),
                    Rounding::ZERO,
                    band,
                );
            }
            let text_top = egui::pos2(origin.x + 4.0, row_top + 3.0);
            painter.text(
                text_top,
                egui::Align2::LEFT_TOP,
                self.offset_label(row),
                font.clone(),
                dim,
            );
            painter.text(
                egui::pos2(origin.x + metrics.hex_x(), text_top.y),
                egui::Align2::LEFT_TOP,
                self.hex_row(row),
                font.clone(),
                ink,
            );
            painter.text(
                egui::pos2(origin.x + metrics.ascii_x(hex_width), text_top.y),
                egui::Align2::LEFT_TOP,
                self.ascii_row(row),
                font.clone(),
                ink,
            );
            if let Some((start, end)) = selected {
                if end > start {
                    let first = start.max(row * self.row_bytes);
                    let last = end.min((row + 1) * self.row_bytes);
                    if first < last {
                        // Three cells per byte in the hex column ("hh "), so a
                        // byte's box starts at `3 * index` cells.
                        let x = origin.x
                            + metrics.hex_x()
                            + (first - row * self.row_bytes) as f32 * 3.0 * metrics.char_width;
                        let w = (last - first) as f32 * 3.0 * metrics.char_width;
                        painter.rect_filled(
                            egui::Rect::from_min_size(
                                egui::pos2(x, row_top),
                                egui::vec2(w, metrics.row_height),
                            ),
                            Rounding::ZERO,
                            theme_selection.bg_fill.gamma_multiply(0.35),
                        );
                        let ax = origin.x
                            + metrics.ascii_x(hex_width)
                            + (first - row * self.row_bytes) as f32 * metrics.char_width;
                        let aw = (last - first) as f32 * metrics.char_width;
                        painter.rect_filled(
                            egui::Rect::from_min_size(
                                egui::pos2(ax, row_top),
                                egui::vec2(aw, metrics.row_height),
                            ),
                            Rounding::ZERO,
                            theme_selection.bg_fill.gamma_multiply(0.35),
                        );
                    }
                }
            }
        }
        // The caret: a block on the addressed nibble, stroked so it reads over
        // any background colour, mirrored in the ASCII column.
        let caret_row = self.caret_row();
        if caret_row >= self.top_row && caret_row < visible_end {
            let row_top = origin.y + (caret_row - self.top_row) as f32 * metrics.row_height;
            let col_in_row = (self.cursor % self.row_bytes.max(1)) as f32;
            let x = origin.x
                + metrics.hex_x()
                + col_in_row * 3.0 * cell
                + self.nibble.offset() as f32 * cell;
            painter.rect_filled(
                egui::Rect::from_min_size(
                    egui::pos2(x, row_top),
                    egui::vec2(cell, metrics.row_height),
                ),
                Rounding::ZERO,
                theme_selection.bg_fill,
            );
            painter.rect_stroke(
                egui::Rect::from_min_size(
                    egui::pos2(x, row_top),
                    egui::vec2(cell, metrics.row_height),
                ),
                Rounding::ZERO,
                theme_selection.stroke,
            );
            let ax = origin.x + metrics.ascii_x(hex_width) + col_in_row * cell;
            painter.rect_filled(
                egui::Rect::from_min_size(
                    egui::pos2(ax, row_top),
                    egui::vec2(cell, metrics.row_height),
                ),
                Rounding::ZERO,
                theme_selection.bg_fill.gamma_multiply(0.35),
            );
        }

        // --- pointer -------------------------------------------------------
        let hover = ui.input(|input| input.pointer.hover_pos());
        // The press position is read once for both branches: a click moves the
        // caret, a drag extends the selection from the drag-start byte.
        let pressed = response
            .clicked()
            .then(|| response.interact_pointer_pos())
            .flatten();
        if let Some(position) = pressed {
            if let Some(hit) = metrics.hit(position, origin, self.top_row, hex_width) {
                // Clicking a column types into it, so the pane the operator last
                // touched is the one that takes the next keystroke.
                *typed = hit.pane;
                self.move_to(hit.byte.min(self.data.len()), false);
                self.drag_anchor = None;
            }
        }
        if response.drag_started() {
            if let Some(pos) = response.interact_pointer_pos() {
                if let Some(hit) = metrics.hit(pos, origin, self.top_row, hex_width) {
                    *typed = hit.pane;
                    let start = hit.byte.min(self.data.len());
                    self.drag_anchor = Some(start);
                    self.move_to(start, false);
                }
            }
        }
        let dragged = response
            .dragged()
            .then(|| response.interact_pointer_pos())
            .flatten();
        if let Some(position) = dragged {
            if let Some(hit) = metrics.hit(position, origin, self.top_row, hex_width) {
                let byte = hit.byte.min(self.data.len());
                let anchor = *self.drag_anchor.get_or_insert(byte);
                self.set_selection(anchor, byte);
            }
        }
        if response.drag_stopped() {
            self.drag_anchor = None;
        }
        let wheel = ui.input(|input| input.raw_scroll_delta.y);
        if wheel != 0.0 && hover.is_some_and(|p| rect.contains(p)) {
            // In egui, positive raw_scroll_delta.y means scroll UP (smaller top_row).
            let raw_rows = (-wheel / 32.0).round() as isize;
            let step = if raw_rows == 0 {
                if wheel > 0.0 {
                    -1
                } else {
                    1
                }
            } else {
                raw_rows
            };
            self.scroll_by(step);
            ui.ctx().request_repaint();
        }

        // --- keyboard / clipboard -----------------------------------------
        if response.has_focus() {
            let filter = egui::EventFilter {
                horizontal_arrows: true,
                vertical_arrows: true,
                ..egui::EventFilter::default()
            };
            let events = ui.input(|input| input.filtered_events(&filter));
            // `typed` is read through a reference into the widget's own borrow,
            // so the pane it names is copied out before the events are applied.
            let pane = *typed;
            for event in &events {
                self.handle_event(event, ui.ctx(), pane);
            }
        }
        response
    }

    /// Apply one egui event to the editor.
    ///
    /// A refused edit (a letter typed into the hex pane, or a non-ASCII byte
    /// into the ASCII pane) is dropped rather than partially applied, so the
    /// buffer never ends up half-changed by a keystroke the widget rejected.
    fn handle_event(&mut self, event: &egui::Event, ctx: &egui::Context, typed: TypedPane) -> bool {
        use egui::{Event as E, Key};
        match event {
            E::Key {
                key,
                pressed: true,
                modifiers,
                ..
            } => {
                let shift = modifiers.shift;
                match key {
                    Key::ArrowLeft => self.move_left(shift),
                    Key::ArrowRight => self.move_right(shift),
                    Key::ArrowUp => self.move_up(shift),
                    Key::ArrowDown => self.move_down(shift),
                    Key::PageUp => self.page_up(shift),
                    Key::PageDown => self.page_down(shift),
                    Key::Home => self.home(shift),
                    Key::End => self.end(shift),
                    Key::Backspace => self.backspace(),
                    Key::Delete => self.delete(),
                    Key::A if modifiers.command => self.select_all(),
                    _ => return false,
                }
                true
            }
            E::Text(text) => {
                for c in text.chars() {
                    if c == '\n' || c == '\r' {
                        continue;
                    }
                    let applied = match typed {
                        TypedPane::Hex => self.type_hex(c),
                        TypedPane::Ascii => self.type_ascii(c),
                    };
                    if applied.is_err() {
                        break;
                    }
                }
                true
            }
            E::Copy => {
                if let Some(text) = self.copy_selection_hex() {
                    ctx.copy_text(text);
                }
                true
            }
            E::Cut => {
                if let Some(text) = self.copy_selection_hex() {
                    ctx.copy_text(text);
                    self.delete_selection();
                }
                true
            }
            E::Paste(text) => match typed {
                TypedPane::Hex => self.paste_hex(text),
                TypedPane::Ascii => {
                    self.insert_bytes(text.as_bytes());
                    Ok(text.len())
                }
            }
            .is_ok(),
            _ => false,
        }
    }
}

impl GridMetrics {
    /// Map a pointer position to a byte, given the grid origin and the first
    /// rendered row. A pointer outside the hex/ASCII columns maps to `None`.
    pub fn hit(
        &self,
        position: egui::Pos2,
        origin: egui::Pos2,
        top_row: usize,
        hex_width: f32,
    ) -> Option<Hit> {
        let x = position.x - origin.x;
        if x < 0.0 {
            return None;
        }
        let row = top_row + ((position.y - origin.y) / self.row_height).floor().max(0.0) as usize;
        if x < self.hex_x() {
            // The gutter: select the row's first byte so a stray gutter click
            // does nothing surprising.
            return Some(Hit {
                byte: row * BYTES_PER_ROW,
                pane: TypedPane::Hex,
            });
        }
        if x < self.hex_x() + hex_width {
            let index = (((x - self.hex_x()) / (3.0 * self.char_width)).floor() as usize)
                .min(BYTES_PER_ROW - 1);
            return Some(Hit {
                byte: row * BYTES_PER_ROW + index,
                pane: TypedPane::Hex,
            });
        }
        let ascii_x = self.ascii_x(hex_width);
        if x >= ascii_x && x < ascii_x + self.char_width * BYTES_PER_ROW as f32 {
            let index = (((x - ascii_x) / self.char_width).floor() as usize).min(BYTES_PER_ROW - 1);
            return Some(Hit {
                byte: row * BYTES_PER_ROW + index,
                pane: TypedPane::Ascii,
            });
        }
        None
    }
}

// ---------------------------------------------------------------------------
// surface wiring
// ---------------------------------------------------------------------------

/// Panel state for the F08 byte-editor surface: the editor plus the fields that
/// say where its bytes came from.
///
/// The editor holds the buffer; these strings hold the *provenance* (which
/// exchange, which pasted text), so loading is an explicit action rather than
/// something that silently rewrites a buffer mid-edit.
#[derive(Default)]
pub(super) struct HexPane {
    /// The editor the surface shows.
    pub editor: HexEditor,
    /// Which stored exchange's body to load.
    pub exchange_id: String,
    /// Load the response body (true) or the request body (false).
    pub response: bool,
    /// Pasted hex/base64 text to load into the editor.
    pub paste_text: String,
    /// Whether `paste_text` is base64 (true) or hex (false).
    pub paste_base64: bool,
    /// Which pane typed input goes into.
    pub typed: TypedPane,
    /// The path the buffer is saved to / loaded from.
    pub file_path: String,
    /// One-line outcome of the last action, shown under the grid.
    pub note: String,
}

/// What an edit button does. Split from the copy actions because a copy needs
/// the egui context the caller holds, and taking it as a parameter would mean
/// threading it through every branch.
enum HexAction {
    SelectAll,
    DeleteSelection,
    Clear,
    Truncate,
}

impl super::CamioApp {
    /// The F08 byte editor: load bytes from a stored body or from hex/base64
    /// text, edit them in place, and read them back out through the same
    /// encodings the rest of Camio uses.
    pub(super) fn hex_editor_surface(&mut self, ui: &mut egui::Ui) {
        ui.heading("Byte editor");
        ui.label(
            "In-place hex/binary editing (F08). The buffer is the bytes; the hex \
             and ASCII columns are two views of the same data. Text in and out goes \
             through camio-convert, so what you paste here and what `camio convert` \
             decodes are the same bytes.",
        );
        ui.add_space(6.0);

        let mut load: Option<Result<Vec<u8>, String>> = None;
        let mut action: Option<HexAction> = None;
        let mut copy: Option<String> = None;
        ui.horizontal(|ui| {
            ui.label("Exchange id");
            ui.add(
                egui::TextEdit::singleline(&mut self.hex.exchange_id)
                    .hint_text("12")
                    .desired_width(70.0),
            );
            let mut response = self.hex.response;
            ui.selectable_value(&mut response, true, "response body");
            ui.selectable_value(&mut response, false, "request body");
            self.hex.response = response;
            if ui.button("Load body").clicked() {
                load = Some(self.load_hex_body());
            }
        });
        ui.horizontal(|ui| {
            let mut base64 = self.hex.paste_base64;
            ui.selectable_value(&mut base64, false, "hex text");
            ui.selectable_value(&mut base64, true, "base64 text");
            self.hex.paste_base64 = base64;
            if ui.button("Load text").clicked() && !self.hex.paste_text.trim().is_empty() {
                self.load_text_action(false);
            }
            if ui.button("Append text").clicked() && !self.hex.paste_text.trim().is_empty() {
                self.load_text_action(true);
            }
        });
        egui::ScrollArea::vertical()
            .id_salt("hex-paste-text")
            .max_height(90.0)
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut self.hex.paste_text)
                        .hint_text("paste hex or base64 text")
                        .desired_width(f32::INFINITY),
                );
            });

        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.label("Type into");
            let mut typed = self.hex.typed;
            ui.selectable_value(&mut typed, TypedPane::Hex, TypedPane::Hex.label());
            ui.selectable_value(&mut typed, TypedPane::Ascii, TypedPane::Ascii.label());
            self.hex.typed = typed;
            let mut insert = self.hex.editor.insert_mode();
            if ui.checkbox(&mut insert, "insert").changed() {
                self.hex.editor.set_insert_mode(insert);
            }
            if ui.button("Select all").clicked() {
                action = Some(HexAction::SelectAll);
            }
            if ui.button("Delete selection").clicked() {
                action = Some(HexAction::DeleteSelection);
            }
            if ui.button("Clear").clicked() {
                action = Some(HexAction::Clear);
            }
        });
        ui.horizontal_wrapped(|ui| {
            // Copying an empty buffer would put an empty string on the clipboard
            // and look like a success, so the buttons are off until there are
            // bytes to copy.
            let has_bytes = !self.hex.editor.is_empty();
            if ui
                .add_enabled(has_bytes, egui::Button::new("Copy hex"))
                .clicked()
            {
                copy = Some(self.hex.editor.to_hex());
                self.hex.note = format!("copied {} byte(s) as hex", self.hex.editor.len());
            }
            if ui
                .add_enabled(has_bytes, egui::Button::new("Copy base64"))
                .clicked()
            {
                copy = Some(self.hex.editor.to_base64());
                self.hex.note = format!("copied {} byte(s) as base64", self.hex.editor.len());
            }
            if ui
                .add_enabled(has_bytes, egui::Button::new("Send to Repeater"))
                .clicked()
            {
                let text = String::from_utf8_lossy(self.hex.editor.bytes()).into_owned();
                let len = self.hex.editor.len();
                self.body = text;
                if let Some(tab) = self.replay_tabs.get_mut(self.replay_active) {
                    tab.body.clone_from(&self.body);
                }
                self.out = Output::Text(format!("Loaded {len} byte(s) into Repeater body."));
                self.navigate(super::Surface::Replay);
            }
            if ui.button("Copy selection (ASCII)").clicked() {
                match self.hex.editor.copy_selection_ascii() {
                    Some(text) => {
                        self.hex.note = format!("copied {} byte(s) as ASCII", text.len());
                        copy = Some(text);
                    }
                    None => self.hex.note = "nothing selected".into(),
                }
            }
            if ui.button("Truncate at caret").clicked() {
                action = Some(HexAction::Truncate);
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.label("File");
            ui.add(
                egui::TextEdit::singleline(&mut self.hex.file_path)
                    .hint_text("payload.bin")
                    .desired_width(220.0),
            );
            if ui.button("Load file").clicked() {
                match self.load_hex_file() {
                    Ok(bytes) => {
                        let len = bytes.len();
                        self.hex.editor.set_data(bytes);
                        self.hex.note =
                            format!("loaded {len} byte(s) from {}", self.hex.file_path.trim());
                    }
                    Err(error) => {
                        self.out = Output::Error(error);
                        self.hex.note = "file did not load".into();
                    }
                }
            }
            if ui.button("Save file").clicked() {
                match self.save_hex_file() {
                    Ok(()) => {
                        self.hex.note = format!(
                            "wrote {} byte(s) to {}",
                            self.hex.editor.len(),
                            self.hex.file_path.trim()
                        );
                    }
                    Err(error) => {
                        self.out = Output::Error(error);
                        self.hex.note = "file did not save".into();
                    }
                }
            }
        });

        ui.add_space(6.0);
        let font = egui::FontId::monospace(12.0);
        // Reserve vertical room for the caret status bar + output pane so they
        // never clip off the bottom of the window.
        let rows = (((ui.available_height() - 64.0).max(88.0)) / 22.0).clamp(4.0, 28.0) as usize;
        // The widget is a method on the state machine: the panel owns the frame
        // it lives in and how many rows fit, nothing else. The pane is passed by
        // reference so clicking a column switches where the next keystroke lands.
        let mut typed = self.hex.typed;
        egui::Frame::group(ui.style())
            .inner_margin(egui::Margin::same(6.0))
            .show(ui, |ui| {
                self.hex.editor.show(ui, &font, &mut typed, rows);
            });
        self.hex.typed = typed;

        ui.horizontal(|ui| {
            ui.label(self.hex.editor.caret_summary());
            if !self.hex.note.is_empty() {
                ui.separator();
                ui.label(RichText::new(&self.hex.note).small());
            }
        });

        if let Some(text) = copy {
            ui.ctx().copy_text(text);
        }
        if let Some(bytes) = load {
            match bytes {
                Ok(bytes) => {
                    let len = bytes.len();
                    self.hex.editor.set_data(bytes);
                    self.hex.note = format!("loaded {len} byte(s)");
                }
                Err(error) => {
                    self.out = Output::Error(error);
                    self.hex.note = "load failed".into();
                }
            }
        }
        if let Some(action) = action {
            self.run_hex_action(action);
        }
    }

    /// Turn the pasted-text box into the buffer, reporting a decode failure instead
    /// of leaving the buffer untouched with no explanation.
    fn load_text_action(&mut self, append: bool) {
        if append {
            let bytes = if self.hex.paste_base64 {
                Transform::Base64Decode.apply(self.hex.paste_text.as_bytes())
            } else {
                Transform::HexDecode.apply(self.hex.paste_text.as_bytes())
            };
            match bytes {
                Ok(bytes) => {
                    let len = bytes.len();
                    self.hex.editor.append(&bytes);
                    self.hex.note = format!("appended {len} byte(s)");
                }
                Err(e) => {
                    self.out = Output::Error(format!("{e}"));
                    self.hex.note = "text did not decode".into();
                }
            }
            return;
        }
        let editor = if self.hex.paste_base64 {
            HexEditor::from_base64(&self.hex.paste_text)
        } else {
            HexEditor::from_hex(&self.hex.paste_text)
        };
        match editor {
            Ok(editor) => {
                let len = editor.len();
                self.hex.editor = editor;
                self.hex.note = format!("loaded {len} byte(s) from text");
            }
            Err(e) => {
                self.out = Output::Error(format!("{e}"));
                self.hex.note = "text did not decode".into();
            }
        }
    }

    /// Read the file named in the panel's path box.
    fn load_hex_file(&mut self) -> Result<Vec<u8>, String> {
        let path = self.hex.file_path.trim().to_string();
        if path.is_empty() {
            return Err("enter a file path".into());
        }
        std::fs::read(&path).map_err(|e| format!("reading {path}: {e}"))
    }

    /// Write the buffer to the file named in the panel's path box.
    fn save_hex_file(&mut self) -> Result<(), String> {
        let path = self.hex.file_path.trim().to_string();
        if path.is_empty() {
            return Err("enter a file path".into());
        }
        std::fs::write(&path, self.hex.editor.bytes()).map_err(|e| format!("writing {path}: {e}"))
    }

    /// Load the request or response body of a stored exchange into the editor.
    fn load_hex_body(&mut self) -> Result<Vec<u8>, String> {
        let raw = self.hex.exchange_id.trim().to_string();
        if raw.is_empty() {
            return Err("enter an exchange id".into());
        }
        let id: i64 = raw
            .parse()
            .map_err(|_| format!("`{raw}` is not an exchange id"))?;
        let store = self.open()?;
        let exchange = store
            .get(camio_core::ExchangeId(id))
            .map_err(|e| camio_core::error_text(&*e))?
            .ok_or_else(|| format!("no exchange #{id} in this workspace"))?;
        let body = if self.hex.response {
            exchange
                .response
                .as_ref()
                .map(|r| r.body.as_bytes().to_vec())
                .unwrap_or_default()
        } else {
            exchange.request.body.as_bytes().to_vec()
        };
        if body.is_empty() {
            return Err(format!(
                "exchange #{id} has an empty {} body",
                if self.hex.response {
                    "response"
                } else {
                    "request"
                }
            ));
        }
        Ok(body)
    }

    /// Run one of the panel's edit buttons.
    fn run_hex_action(&mut self, action: HexAction) {
        match action {
            HexAction::SelectAll => {
                self.hex.editor.select_all();
                self.hex.note = "selected everything".into();
            }
            HexAction::DeleteSelection => {
                if self.hex.editor.delete_selection() {
                    self.hex.note = "selection deleted".into();
                } else {
                    self.hex.note = "nothing selected".into();
                }
            }
            HexAction::Clear => {
                self.hex.editor.clear();
                self.hex.note = "buffer cleared".into();
            }
            HexAction::Truncate => {
                let caret = self.hex.editor.cursor();
                self.hex.editor.truncate(caret);
                self.hex.note = format!("kept the first {caret} byte(s)");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// All 256 byte values — the domain a hex editor must never mangle.
    fn all_bytes() -> Vec<u8> {
        (0..=255u8).collect()
    }

    #[test]
    fn an_empty_editor_starts_at_the_start() {
        let editor = HexEditor::default();
        assert!(editor.is_empty());
        assert_eq!(editor.cursor(), 0);
        assert_eq!(editor.caret_offset(), 0);
        assert_eq!(editor.nibble(), Nibble::High);
        assert!(!editor.insert_mode());
        assert!(!editor.has_selection());
        // Movement at the boundaries is a no-op, not an error.
        editor.clone().move_left(false);
        editor.clone().move_right(false);
        editor.clone().move_up(false);
        editor.clone().move_down(false);
        editor.clone().home(false);
        editor.clone().end(false);
        editor.clone().backspace();
        editor.clone().delete();
        assert_eq!(HexEditor::default().caret_offset(), 0);
    }

    #[test]
    fn typing_hex_digits_addresses_each_nibble_and_advances() {
        let mut editor = HexEditor::new(vec![0xab, 0xcd]);
        // Overwriting the high nibble leaves the low one alone: that is what a
        // hexdump editor must do, or a single keystroke would erase a byte.
        editor.type_hex('1').unwrap();
        assert_eq!(editor.bytes(), &[0x1b, 0xcd]);
        assert_eq!(editor.nibble(), Nibble::Low);
        editor.type_hex('2').unwrap();
        assert_eq!(editor.bytes(), &[0x12, 0xcd]);
        assert_eq!(editor.nibble(), Nibble::High);
        assert_eq!(editor.cursor(), 1);
        // Upper-case digits are accepted, like hex text from anywhere else.
        editor.type_hex('A').unwrap();
        assert_eq!(editor.bytes(), &[0x12, 0xad]);
    }

    #[test]
    fn typing_at_the_end_of_the_buffer_opens_a_new_byte() {
        let mut editor = HexEditor::new(vec![0x41]);
        editor.move_to(1, false);
        editor.type_hex('f').unwrap();
        assert_eq!(editor.bytes(), &[0x41, 0xf0]);
        assert_eq!(editor.cursor(), 1);
        assert_eq!(editor.nibble(), Nibble::Low);
        editor.type_hex('f').unwrap();
        assert_eq!(editor.bytes(), &[0x41, 0xff]);
        assert_eq!(editor.cursor(), 2);
        // The caret at the new end is only addressable at a high nibble.
        assert_eq!(editor.nibble(), Nibble::High);
    }

    #[test]
    fn insert_mode_inserts_a_byte_and_types_into_it() {
        let mut editor = HexEditor::new(vec![0xaa, 0xbb]);
        editor.set_insert_mode(true);
        editor.move_to(1, false);
        editor.type_hex('1').unwrap();
        assert_eq!(editor.bytes(), &[0xaa, 0x10, 0xbb]);
        assert_eq!(editor.nibble(), Nibble::Low);
        editor.type_hex('2').unwrap();
        assert_eq!(editor.bytes(), &[0xaa, 0x12, 0xbb]);
        // The caret is now on the *next* byte (3), still in insert mode, so
        // typing there inserts a new byte rather than overwriting 0xbb.
        editor.type_hex('3').unwrap();
        assert_eq!(editor.bytes(), &[0xaa, 0x12, 0x30, 0xbb]);
        // Mid-byte on the byte just inserted (its low nibble is still open).
        assert_eq!(editor.cursor(), 2);
        assert_eq!(editor.nibble(), Nibble::Low);
    }

    #[test]
    fn ascii_typing_replaces_or_inserts_a_whole_byte() {
        let mut editor = HexEditor::new(vec![0x00, 0x42]);
        editor.type_ascii('A').unwrap();
        assert_eq!(editor.bytes(), &[0x41, 0x42]);
        assert_eq!(editor.cursor(), 1);
        editor.set_insert_mode(true);
        editor.type_ascii('Z').unwrap();
        assert_eq!(editor.bytes(), &[0x41, 0x5a, 0x42]);
        // A non-ASCII character is refused rather than truncated to a byte.
        assert!(editor.type_ascii('é').is_err());
        assert_eq!(editor.bytes(), &[0x41, 0x5a, 0x42]);
    }

    #[test]
    fn backspace_deletes_one_byte_and_walks_the_caret_back() {
        let mut editor = HexEditor::new(vec![0x11, 0x22, 0x33]);
        // Mid-byte: the half-typed byte goes.
        editor.move_to(2, false);
        editor.backspace();
        assert_eq!(editor.bytes(), &[0x11, 0x33]);
        assert_eq!(editor.cursor(), 1);
        // At a byte boundary: the byte before the caret goes.
        editor.move_to(1, false);
        editor.backspace();
        assert_eq!(editor.bytes(), &[0x33]);
        // At the start there is nothing before the caret.
        editor.move_to(0, false);
        editor.backspace();
        assert_eq!(editor.bytes(), &[0x33]);
    }

    #[test]
    fn delete_removes_the_addressed_byte_or_the_selection() {
        let mut editor = HexEditor::new(vec![0x11, 0x22, 0x33]);
        // Delete removes the byte the caret addresses (byte 0 first).
        editor.delete();
        assert_eq!(editor.bytes(), &[0x22, 0x33]);
        // Mid-byte: the whole addressed byte goes.
        editor.move_to(1, false);
        editor.type_hex('a').unwrap();
        assert_eq!(editor.bytes(), &[0x22, 0xa3]);
        editor.delete();
        assert_eq!(editor.bytes(), &[0x22]);
        // At the end there is nothing addressed, so it is a no-op.
        editor.move_to(1, false);
        editor.delete();
        assert_eq!(editor.bytes(), &[0x22]);
        // With a selection the selection goes and the caret starts the hole.
        editor.set_data(vec![0x01, 0x02, 0x03, 0x04]);
        editor.set_selection(1, 3);
        editor.delete();
        assert_eq!(editor.bytes(), &[0x01, 0x04]);
        assert_eq!(editor.cursor(), 1);
        assert!(!editor.has_selection());
        // Deleting an empty buffer is a no-op, not a panic.
        editor.clear();
        editor.delete();
        assert!(editor.is_empty());
    }

    #[test]
    fn a_selection_can_be_set_read_and_copied() {
        let mut editor = HexEditor::new(vec![0xde, 0xad, 0xbe, 0xef]);
        editor.set_selection(3, 1);
        assert_eq!(editor.selected_range(), Some((1, 3)));
        assert_eq!(editor.selected_bytes(), vec![0xad, 0xbe]);
        assert_eq!(editor.copy_selection_hex().as_deref(), Some("adbe"));
        assert_eq!(editor.copy_selection_ascii().as_deref(), Some(".."));
        // A selection reversed by hand still reads as a normalized range.
        editor.select_all();
        assert_eq!(editor.selected_range(), Some((0, 4)));
        assert_eq!(editor.copy_selection_hex().as_deref(), Some("deadbeef"));
        // Copying on a printable range returns the bytes themselves.
        editor.set_selection(0, 4);
        assert_eq!(editor.copy_selection_ascii().as_deref(), Some("...."));
        editor.set_selection(1, 1);
        assert_eq!(editor.selected_bytes(), Vec::<u8>::new());
        assert_eq!(editor.copy_selection_ascii().as_deref(), Some(""));
    }

    #[test]
    fn deleting_a_selection_moves_the_caret_to_the_hole() {
        let mut editor = HexEditor::new(vec![0x01, 0x02, 0x03, 0x04]);
        editor.set_selection(1, 3);
        assert!(editor.delete_selection());
        assert_eq!(editor.bytes(), &[0x01, 0x04]);
        assert_eq!(editor.cursor(), 1);
        assert!(!editor.has_selection());
        // Deleting again reports that there was nothing to delete.
        assert!(!editor.delete_selection());
    }

    #[test]
    fn inserting_bytes_replaces_the_selection_when_there_is_one() {
        let mut editor = HexEditor::new(vec![0x01, 0x02, 0x03]);
        assert_eq!(editor.insert_bytes(&[0xaa, 0xbb, 0xcc]), 3);
        assert_eq!(editor.bytes(), &[0xaa, 0xbb, 0xcc, 0x01, 0x02, 0x03]);
        assert_eq!(editor.cursor(), 3);
        // With a selection the inserted bytes take its place.
        editor.set_selection(0, 2);
        editor.insert_bytes(&[0x09]);
        assert_eq!(editor.bytes(), &[0x09, 0xcc, 0x01, 0x02, 0x03]);
        assert_eq!(editor.cursor(), 1);
        // An empty insert changes nothing.
        assert_eq!(editor.insert_bytes(&[]), 0);
        assert_eq!(editor.bytes(), &[0x09, 0xcc, 0x01, 0x02, 0x03]);
    }

    #[test]
    fn backspace_and_delete_agree_on_what_delete_the_selection_means() {
        let mut a = HexEditor::new(vec![0x01, 0x02, 0x03, 0x04]);
        let mut b = a.clone();
        a.set_selection(1, 3);
        a.backspace();
        b.set_selection(1, 3);
        b.delete();
        assert_eq!(a.bytes(), b.bytes());
        assert_eq!(a.bytes(), &[0x01, 0x04]);
    }

    #[test]
    fn pasting_hex_and_base64_goes_through_the_shared_decoders() {
        let mut editor = HexEditor::new(vec![0x00]);
        // Whitespace and case are tolerated exactly as `camio convert` is.
        assert_eq!(editor.paste_hex("DE AD\nbe ef").unwrap(), 4);
        assert_eq!(editor.bytes(), &[0xde, 0xad, 0xbe, 0xef, 0x00]);
        // An odd digit count is an error, never a silently dropped nibble.
        let mut odd = HexEditor::new(vec![0x00]);
        assert!(odd.paste_hex("abc").is_err());
        assert_eq!(odd.bytes(), &[0x00]);
        // Base64 pastes through the same decoder too.
        let mut b64 = HexEditor::default();
        assert_eq!(b64.paste_base64("aGk=").unwrap(), 2);
        assert_eq!(b64.bytes(), b"hi");
        assert!(b64.paste_base64("not base64!!").is_err());
    }

    #[test]
    fn the_text_round_trip_is_lossless_for_every_byte_value() {
        // Every byte value, in both directions, through the same operations the
        // CLI and web workbench use — so the editor and `camio convert` cannot
        // disagree about what the bytes are.
        let data = all_bytes();
        let editor = HexEditor::new(data.clone());
        let hex = editor.to_hex();
        assert_eq!(hex.len(), data.len() * 2);
        assert_eq!(HexEditor::from_hex(&hex).unwrap().bytes(), &data[..]);
        // Hex text formatting matches `Transform::HexEncode` byte for byte.
        assert_eq!(hex.as_bytes(), Transform::HexEncode.apply(&data).unwrap());
        // Base64 round-trips through the shared decoder as well.
        let base64 = editor.to_base64();
        assert_eq!(HexEditor::from_base64(&base64).unwrap().bytes(), &data[..]);
    }

    #[test]
    fn the_hex_pane_and_ascii_pane_render_every_row() {
        let editor = HexEditor::new(vec![0x00, 0x41, 0x7f, 0xff]);
        assert_eq!(editor.row_count(), 1);
        assert_eq!(editor.offset_label(0), "00000000");
        assert_eq!(editor.offset_label(1), "00000010");
        // Every rendered row is a fixed width, so the ASCII column stays
        // aligned whether the row is full or short.
        let row = editor.hex_row(0);
        assert!(row.starts_with("00 41 7f ff"), "{row}");
        assert_eq!(row.len(), BYTES_PER_ROW * 3 - 1);
        let ascii = editor.ascii_row(0);
        assert!(ascii.starts_with(".A.."), "{ascii}");
        assert_eq!(ascii.len(), BYTES_PER_ROW);
        // A buffer shorter than a row pads the same way, and an empty buffer has
        // no rows at all.
        let short = HexEditor::new(vec![0x41]);
        let row = short.hex_row(0);
        assert!(row.starts_with("41"), "{row}");
        assert_eq!(row.len(), BYTES_PER_ROW * 3 - 1);
        assert_eq!(short.ascii_row(0).len(), BYTES_PER_ROW);
        assert_eq!(HexEditor::default().row_count(), 0);
    }

    #[test]
    fn the_caret_moves_across_rows_with_nibble_granularity() {
        let mut editor = HexEditor::new(vec![0x00; 48]);
        editor.set_visible_rows(4);
        // Row-down/up keep the addressed nibble.
        editor.type_hex('f').unwrap();
        assert_eq!(editor.nibble(), Nibble::Low);
        editor.move_down(false);
        assert_eq!(editor.cursor(), 16);
        assert_eq!(editor.nibble(), Nibble::Low);
        editor.move_up(false);
        assert_eq!(editor.cursor(), 0);
        // Home/End walk the row edges; End is the last byte IN the row.
        editor.move_to(20, false);
        editor.home(false);
        assert_eq!(editor.cursor(), 16);
        editor.end(false);
        assert_eq!(editor.cursor(), 31);
        // Paging a screen is 16 rows, clamped to the buffer: the caret addresses
        // the buffer's last byte (47 of 48), never one past it.
        editor.page_down(false);
        assert_eq!(editor.cursor(), 47);
        editor.page_down(false);
        assert_eq!(editor.cursor(), 47);
        // ... and paging up from there clamps to the first byte.
        editor.page_up(false);
        assert_eq!(editor.cursor(), 0);
        // Right/left walk nibbles: from byte 0's LOW nibble, one right is still
        // byte 0 (its high nibble); two rights reach byte 1.
        editor.move_right(false);
        assert_eq!(editor.cursor(), 0);
        editor.move_right(false);
        assert_eq!(editor.cursor(), 1);
        editor.move_to(47, false);
        editor.move_right(false);
        assert_eq!(editor.cursor(), 47);
        // One more right parks the caret on the append position (one past the
        // last byte) so a keystroke there types into the buffer.
        editor.move_right(false);
        assert_eq!(editor.cursor(), 48);
    }

    #[test]
    fn shifting_extends_a_selection_in_both_directions() {
        let mut editor = HexEditor::new(vec![0x00; 20]);
        editor.move_to(4, false);
        // Right/left walk NIBBLES: two rights move one byte, so the anchor
        // stays at byte 4 and the head lands on byte 5.
        editor.move_right(true);
        editor.move_right(true);
        assert_eq!(editor.selected_range(), Some((4, 5)));
        assert_eq!(editor.nibble(), Nibble::High);
        // One nibble-left from byte 5's high nibble is byte 4's low nibble —
        // the anchor's own half-byte — so nothing is selected any more (the
        // range is empty, not absent: the anchor is still remembered).
        editor.move_left(true);
        assert_eq!(editor.selected_range(), Some((4, 4)));
        assert!(!editor.has_selection());
        // The reverse walk anchors where it began (byte 6).
        let mut back = HexEditor::new(vec![0x00; 20]);
        back.move_to(6, false);
        // One nibble-left from byte 6's high nibble is byte 5, so the walk
        // anchors at 6 and the head sits on 5.
        back.move_left(true);
        assert_eq!(back.selected_range(), Some((5, 6)));
        // Moving without shift drops the selection.
        back.move_right(false);
        assert!(!back.has_selection());
        // select_all reaches the end of the buffer.
        back.select_all();
        assert_eq!(back.selected_range(), Some((0, 20)));
    }

    #[test]
    fn loading_and_clearing_a_buffer_resets_the_caret_and_selection() {
        let mut editor = HexEditor::new(vec![0x01, 0x02, 0x03, 0x04]);
        editor.select_all();
        editor.set_data(all_bytes());
        assert_eq!(editor.len(), 256);
        assert_eq!(editor.cursor(), 0);
        assert!(!editor.has_selection());
        // Truncating keeps the prefix and drops a selection that ran past it.
        editor.set_data(vec![0x01, 0x02, 0x03]);
        editor.select_all();
        editor.truncate(1);
        assert_eq!(editor.bytes(), &[0x01]);
        assert!(!editor.has_selection());
        editor.clear();
        assert!(editor.is_empty());
        assert_eq!(editor.caret_offset(), 0);
    }

    #[test]
    fn appending_blocks_extends_the_buffer() {
        let mut editor = HexEditor::new(vec![0x01]);
        editor.append(&[0x02, 0x03]);
        assert_eq!(editor.bytes(), &[0x01, 0x02, 0x03]);
    }

    #[test]
    fn the_caret_summary_names_the_mode_and_the_selection() {
        let mut editor = HexEditor::new(vec![0x41, 0x42, 0x43]);
        editor.set_selection(1, 3);
        let summary = editor.caret_summary();
        assert!(summary.contains("3 byte(s)"), "{summary}");
        assert!(summary.contains("4243"), "{summary}");
        assert!(summary.contains("overwrite"), "{summary}");
        editor.set_insert_mode(true);
        assert!(editor.caret_summary().contains("insert"));
    }

    #[test]
    fn refused_edits_leave_the_buffer_untouched() {
        let mut editor = HexEditor::new(vec![0x41]);
        // A non-hex character in the hex pane is refused, not partially applied.
        assert!(editor.type_hex('g').is_err());
        assert_eq!(editor.bytes(), &[0x41]);
        assert!(editor.type_hex('G').is_err());
        assert_eq!(editor.bytes(), &[0x41]);
        assert!(HexError::NotHexDigit('g').to_string().contains("not a hex"));
        assert!(HexError::NotAscii('é').to_string().contains("not a single"));
    }

    #[test]
    fn grid_metrics_map_a_pointer_to_a_byte_and_a_pane() {
        // egui loads its fonts during the first `Context::run`, so the metrics
        // must be taken *inside* a pass — the headless harness this crate uses.
        let ctx = egui::Context::default();
        let font = egui::FontId::monospace(12.0);
        let mut editor = HexEditor::new(vec![0x00; BYTES_PER_ROW * 2]);
        editor.set_visible_rows(4);
        let slot = std::cell::RefCell::new(None);
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            *slot.borrow_mut() = Some(GridMetrics::new(ctx, &font));
        });
        let metrics = slot.into_inner().expect("metrics computed inside the pass");
        assert!(metrics.row_height > 0.0, "the font must have metrics");
        assert!(metrics.char_width > 0.0);
        let origin = egui::pos2(10.0, 20.0);
        let hex_width = metrics.char_width * (3.0 * BYTES_PER_ROW as f32 + 1.0);

        // A click in the hex column addresses a byte of the first row; the
        // addressed byte grows monotonically with x, which is the property the
        // pane's mouse handling depends on (pixel-exact cell calibration is a
        // rendering concern and is not observable here — see F24).
        let hit = metrics
            .hit(
                egui::pos2(origin.x + metrics.hex_x(), origin.y + 2.0),
                origin,
                0,
                hex_width,
            )
            .expect("a hit inside the hex column");
        assert_eq!(hit.pane, TypedPane::Hex);
        let further = metrics
            .hit(
                egui::pos2(
                    origin.x + metrics.hex_x() + metrics.char_width * 6.0,
                    origin.y + 2.0,
                ),
                origin,
                0,
                hex_width,
            )
            .expect("a hit inside the hex column");
        assert!(
            further.byte > hit.byte,
            "{} then {}",
            hit.byte,
            further.byte
        );
        // A click in the ASCII pane is reported as such.
        let ascii_hit = metrics
            .hit(
                egui::pos2(
                    origin.x + metrics.hex_x() + metrics.char_width * 60.0,
                    origin.y + 2.0,
                ),
                origin,
                0,
                hex_width,
            )
            .expect("a hit inside the row");
        assert_eq!(ascii_hit.pane, TypedPane::Ascii);
        // A click far below the buffer still *maps* to a row: `hit` is pure
        // geometry and does not know the buffer's length, so the widget clamps
        // the address (moving the caret never leaves the buffer).
        let below = metrics
            .hit(
                egui::pos2(
                    origin.x + metrics.hex_x(),
                    origin.y + 2.0 + 10.0 * metrics.row_height,
                ),
                origin,
                0,
                hex_width,
            )
            .expect("a hit inside the hex column");
        editor.move_to(below.byte, false);
        assert!(
            editor.cursor() <= editor.len(),
            "the caret must never leave the buffer: {} > {}",
            editor.cursor(),
            editor.len()
        );
    }

    #[test]
    fn the_grid_renders_headlessly_without_panicking() {
        crate::testsupport::run_panel(|ui| {
            let mut editor = HexEditor::new(all_bytes());
            editor.set_selection(3, 40);
            editor.move_to(70, false);
            let font = egui::FontId::monospace(12.0);
            let mut pane = TypedPane::Hex;
            let response = editor.show(ui, &font, &mut pane, 12);
            assert!(response.rect.height() > 0.0);
            // An empty buffer is the classic divide-by-zero / index-panic case.
            let mut empty = HexEditor::default();
            let _ = empty.show(ui, &font, &mut pane, 12);
            // An unaligned buffer (a partial last row) exercises the short-row
            // path.
            let mut short = HexEditor::new(vec![0x41; 17]);
            short.set_visible_rows(4);
            let _ = short.show(ui, &font, &mut pane, 12);
        });
    }
}
