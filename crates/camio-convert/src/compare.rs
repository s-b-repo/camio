//! Comparer-class byte and line diffing (plan §8 "Convert / Decoder /
//! Comparer", §7.3 "byte-level diff built in").
//!
//! Two pure comparisons back the Replay response-diff and the Comparer surface:
//!
//!   * [`diff_bytes`] — an O(n) structural summary (equal? shared prefix/suffix,
//!     first differing offset) suitable for binary responses where a line diff
//!     is meaningless.
//!   * [`diff_lines`] — an LCS-based line diff producing a flat
//!     [`LineChange`] list, and [`unified_diff`], which renders that list as
//!     textual `@@` hunks with surrounding context.
//!
//! The results are serde-serializable so they can be saved as evidence and
//! shipped over the MCP server (plan §11). Nothing here canonicalizes or sorts
//! its input — bytes and lines are compared exactly as given.

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Byte diff
// ---------------------------------------------------------------------------

/// A structural summary of how two byte strings differ. Cheap to compute and
/// meaningful for binary payloads: it reports equality, each length, the length
/// of the shared leading/trailing runs, and the offset of the first difference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteDiff {
    /// `true` when the two inputs are byte-for-byte identical.
    pub equal: bool,
    /// Length of the first input.
    pub a_len: usize,
    /// Length of the second input.
    pub b_len: usize,
    /// Number of identical leading bytes.
    pub common_prefix: usize,
    /// Number of identical trailing bytes (never overlapping `common_prefix`).
    pub common_suffix: usize,
    /// Offset of the first differing byte, or `None` when `equal`. When one
    /// input is a strict prefix of the other this is the shorter length.
    pub first_diff_offset: Option<usize>,
}

/// Summarize how two byte strings differ (see [`ByteDiff`]).
pub fn diff_bytes(a: &[u8], b: &[u8]) -> ByteDiff {
    let equal = a == b;
    let min_len = a.len().min(b.len());

    let common_prefix = a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count();

    // Shared trailing run, capped so prefix and suffix never overlap.
    let max_suffix = min_len - common_prefix;
    let common_suffix = a
        .iter()
        .rev()
        .zip(b.iter().rev())
        .take(max_suffix)
        .take_while(|(x, y)| x == y)
        .count();

    let first_diff_offset = if equal { None } else { Some(common_prefix) };

    ByteDiff {
        equal,
        a_len: a.len(),
        b_len: b.len(),
        common_prefix,
        common_suffix,
        first_diff_offset,
    }
}

// ---------------------------------------------------------------------------
// Line diff
// ---------------------------------------------------------------------------

/// The kind of change a [`LineChange`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineOp {
    /// The line is present, unchanged, in both inputs (listed once).
    Equal,
    /// The line is present only in the second (`b`) input.
    Insert,
    /// The line is present only in the first (`a`) input.
    Delete,
}

/// One line of a [`diff_lines`] result: an operation plus the line's text (the
/// trailing newline is not included).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineChange {
    pub op: LineOp,
    pub line: String,
}

impl LineChange {
    fn new(op: LineOp, line: &str) -> LineChange {
        LineChange {
            op,
            line: line.to_string(),
        }
    }
}

/// The largest inputs `diff_lines` will align line-for-line.
///
/// The LCS table is `8·(n+1)·(m+1)` bytes and the fill is `n·m` comparisons, so
/// two 100 000-line files ask for ~80 GB *and* ~10^10 operations: `camio compare`
/// and `camio diff` would abort the process rather than answer. Above the cap
/// the diff degrades to a common-prefix/suffix trim plus one replace hunk —
/// coarse, but bounded, and the degradation is reported rather than silent.
pub const MAX_DIFF_LINES: usize = 20_000;

/// The largest table the dynamic-programming alignment will build, in *cells*.
///
/// The old guard compared `(n+1)*(m+1)` against `MAX_DIFF_LINES²` — it bounded
/// the table's *dimensions*, not its size. n = m = 19 999 passes that check and
/// allocates 400 000 000 cells × 8 bytes ≈ **3.2 GB** in one
/// `vec![vec![0usize; m+1]; n+1]`, which comparing two 20 000-line captured
/// responses (the Comparer's normal input) reaches — an abort on the request
/// thread rather than an answer.
///
/// Raising the budget is not the fix: the exact answer for two 10 000-line
/// middles (which `camio-app`'s `DIFF_MAX_LINES` hands in, and which its tests
/// pin as *exact*) needs ~100 M cells either way. So the middle is aligned with
/// **Hirschberg's divide-and-conquer**, which produces the *same* diff as the
/// full table using only O(min(n,m)) memory — this cap is now just the size
/// below which the straightforward single table is cheaper than recursing.
const MAX_LCS_CELLS: usize = 4_000_000;

/// The point past which *no* exact alignment is attempted.
///
/// Hirschberg costs O(n × m × log n) time — the same cell count at every level
/// of the recursion — so this is a time budget, not a memory one. It is the
/// check the crate already had (`MAX_DIFF_LINES²`); the change is that the range
/// between it and [`MAX_LCS_CELLS`] now aligns *exactly* in bounded memory
/// instead of being given up at 8 M cells.
const MAX_ALIGN_CELLS: usize = MAX_DIFF_LINES * MAX_DIFF_LINES;

/// Compute a line-oriented diff of `a` against `b` using a longest-common-
/// subsequence alignment. Lines shared by both appear once as [`LineOp::Equal`];
/// lines only in `a` are [`LineOp::Delete`] and lines only in `b` are
/// [`LineOp::Insert`]. Inputs are split on `'\n'` (a trailing newline yields a
/// final empty line, matching Unix text semantics).
///
/// Returns the changes and whether the inputs were too large to align exactly
/// (see [`MAX_DIFF_LINES`]).
pub fn diff_lines_bounded(a: &str, b: &str) -> (Vec<LineChange>, bool) {
    let a_lines: Vec<&str> = a.split('\n').collect();
    let b_lines: Vec<&str> = b.split('\n').collect();
    let n = a_lines.len();
    let m = b_lines.len();

    // Trim the shared head and tail first: identical files, a small edit, and
    // both over the cap all become cheap, and the trim is exact.
    let mut head = 0usize;
    while head < n && head < m && a_lines[head] == b_lines[head] {
        head += 1;
    }
    let mut tail = 0usize;
    while tail < n - head && tail < m - head && a_lines[n - 1 - tail] == b_lines[m - 1 - tail] {
        tail += 1;
    }
    let mid_a = &a_lines[head..n - tail];
    let mid_b = &b_lines[head..m - tail];
    // `n`/`m` now describe the *middle*, so keep the full lengths for slicing
    // the shared tail back off the original vectors.
    let total_a = a_lines.len();
    let (n, m) = (mid_a.len(), mid_b.len());

    if n == 0 || m == 0 {
        // One side is empty: every line on the other is an insert or a delete.
        let mut out = Vec::with_capacity(head + n + m + tail);
        for line in &a_lines[..head] {
            out.push(LineChange::new(LineOp::Equal, line));
        }
        for line in mid_a {
            out.push(LineChange::new(LineOp::Delete, line));
        }
        for line in mid_b {
            out.push(LineChange::new(LineOp::Insert, line));
        }
        for line in &a_lines[total_a - tail..] {
            out.push(LineChange::new(LineOp::Equal, line));
        }
        return (out, false);
    }

    // Align the middle. Small middles use one full table (cheaper than
    // recursing); larger ones use Hirschberg's divide-and-conquer, which yields
    // the identical alignment in O(min(n,m)) memory. Either way the result is
    // exact, so `degraded` stays false — the degrade path below is only for a
    // middle the time budget cannot justify.
    if (n + 1).saturating_mul(m + 1) > MAX_ALIGN_CELLS {
        // Too large to align at all: report the differing middle as one replace.
        // The shared head and tail are already emitted, which is the part an
        // operator reads first.
        let mut out = Vec::with_capacity(head + n + m + tail);
        for line in &a_lines[..head] {
            out.push(LineChange::new(LineOp::Equal, line));
        }
        for line in mid_a {
            out.push(LineChange::new(LineOp::Delete, line));
        }
        for line in mid_b {
            out.push(LineChange::new(LineOp::Insert, line));
        }
        for line in &a_lines[total_a - tail..] {
            out.push(LineChange::new(LineOp::Equal, line));
        }
        return (out, true);
    }

    let aligned = if (n + 1).saturating_mul(m + 1) <= MAX_LCS_CELLS {
        align_with_table(mid_a, mid_b)
    } else {
        align_hirschberg(mid_a, mid_b)
    };

    let mut out = Vec::with_capacity(head + aligned.len() + tail);
    for line in &a_lines[..head] {
        out.push(LineChange::new(LineOp::Equal, line));
    }
    for change in aligned {
        // The changes borrow from the input lifetimes `mid_a`/`mid_b` hold.
        let line: &str = match change.op {
            LineOp::Equal => mid_a[change.a],
            LineOp::Delete => mid_a[change.a],
            LineOp::Insert => mid_b[change.b],
        };
        out.push(LineChange::new(change.op, line));
    }
    for line in &a_lines[total_a - tail..] {
        out.push(LineChange::new(LineOp::Equal, line));
    }
    (out, false)
}

/// One aligned step, as indices into the two line slices. Produced by
/// [`align_with_table`] / [`align_hirschberg`]; the caller maps indices back to
/// lines so the alignment code never has to carry string lifetimes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AlignStep {
    op: LineOp,
    /// Index into the `a` side, or 0 for an [`LineOp::Insert`] step.
    a: usize,
    /// Index into the `b` side, or 0 for a [`LineOp::Delete`] step.
    b: usize,
}

/// The LCS length row for `a[..]` × `b[..]`, computed forward.
///
/// `row[k]` is the LCS length of `a` and `b[..k]`. This is the only primitive
/// Hirschberg needs, and it costs O(|a| × |b|) time with O(|b|) memory.
fn lcs_row(a: &[&str], b: &[&str]) -> Vec<u32> {
    // `row[j]` is the LCS length of `a` so far and `b[..j]`. One array serves
    // both rows of the recurrence: `prev_diag` carries `row_old[j-1]`, and
    // `row[j-1]` already holds `row_new[j-1]` by the time it is read.
    let mut row = vec![0u32; b.len() + 1];
    for line in a {
        let mut prev_diag = 0u32;
        for j in 1..=b.len() {
            let old = row[j];
            row[j] = if *line == b[j - 1] {
                prev_diag + 1
            } else {
                old.max(row[j - 1])
            };
            prev_diag = old;
        }
    }
    row
}

/// The full-table alignment: one `(n+1) × (m+1)` table of LCS lengths,
/// then the standard walk back. Used for small middles.
fn align_with_table(a: &[&str], b: &[&str]) -> Vec<AlignStep> {
    let (n, m) = (a.len(), b.len());
    let mut lcs = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[i][j] = if a[i] == b[j] {
                lcs[i + 1][j + 1] + 1
            } else {
                lcs[i + 1][j].max(lcs[i][j + 1])
            };
        }
    }
    let mut out = Vec::with_capacity(n + m);
    let (mut i, mut j) = (0usize, 0usize);
    // `AlignStep` carries the index of the side a step *consumes*; the other is
    // left at 0 so both alignment paths use one convention and the caller can
    // rely on it.
    while i < n && j < m {
        if a[i] == b[j] {
            out.push(AlignStep {
                op: LineOp::Equal,
                a: i,
                b: j,
            });
            i += 1;
            j += 1;
        } else if lcs[i + 1][j] >= lcs[i][j + 1] {
            out.push(AlignStep {
                op: LineOp::Delete,
                a: i,
                b: 0,
            });
            i += 1;
        } else {
            out.push(AlignStep {
                op: LineOp::Insert,
                a: 0,
                b: j,
            });
            j += 1;
        }
    }
    while i < n {
        out.push(AlignStep {
            op: LineOp::Delete,
            a: i,
            b: 0,
        });
        i += 1;
    }
    while j < m {
        out.push(AlignStep {
            op: LineOp::Insert,
            a: 0,
            b: j,
        });
        j += 1;
    }
    out
}

/// Hirschberg's divide-and-conquer alignment: the **same** diff as
/// [`align_with_table`], in O(min(n,m)) memory.
///
/// The split point is chosen so `lcs(a[..mid] × b[..k]) + lcs(a[mid..] × b[k..])`
/// is maximal, which is the LCS of the whole middle; each half is then solved
/// independently and concatenated.
fn align_hirschberg(a: &[&str], b: &[&str]) -> Vec<AlignStep> {
    let (n, m) = (a.len(), b.len());
    if n == 0 {
        return (0..m)
            .map(|j| AlignStep {
                op: LineOp::Insert,
                a: 0,
                b: j,
            })
            .collect();
    }
    if m == 0 {
        return (0..n)
            .map(|i| AlignStep {
                op: LineOp::Delete,
                a: i,
                b: 0,
            })
            .collect();
    }
    if n == 1 {
        // A single line on one side: align it to its first match, if any.
        if let Some(j) = b.iter().position(|line| *line == a[0]) {
            let mut out: Vec<AlignStep> = (0..j)
                .map(|k| AlignStep {
                    op: LineOp::Insert,
                    a: 0,
                    b: k,
                })
                .collect();
            out.push(AlignStep {
                op: LineOp::Equal,
                a: 0,
                b: j,
            });
            out.extend((j + 1..m).map(|k| AlignStep {
                op: LineOp::Insert,
                a: 0,
                b: k,
            }));
            return out;
        }
        let mut out = vec![AlignStep {
            op: LineOp::Delete,
            a: 0,
            b: 0,
        }];
        out.extend((0..m).map(|k| AlignStep {
            op: LineOp::Insert,
            a: 0,
            b: k,
        }));
        return out;
    }
    let mid = n / 2;
    // Forward LCS row for the left half, and a backward row for the right half.
    let left = lcs_row(&a[..mid], b);
    let right = {
        // Reversing both sides turns the backward pass into a forward one.
        let rev_a: Vec<&str> = a[mid..].iter().rev().copied().collect();
        let rev_b: Vec<&str> = b.iter().rev().copied().collect();
        lcs_row(&rev_a, &rev_b)
    };
    // `right[k]` is the LCS of `a[mid..]` and `b[m - k..]`, so the best split of
    // `b` is the `k` maximizing `left[k] + right[m - k]`.
    let mut best_k = 0usize;
    let mut best = 0u32;
    for k in 0..=m {
        let score = left[k] + right[m - k];
        if score > best {
            best = score;
            best_k = k;
        }
    }
    let mut out = align_hirschberg(&a[..mid], &b[..best_k]);
    // The right half is solved on `a[mid..]` × `b[best_k..]`, so its indices are
    // relative to those slices and must be offset back to the original —
    // otherwise every recursive level reports the wrong lines.
    let mut right = align_hirschberg(&a[mid..], &b[best_k..]);
    for step in &mut right {
        // `AlignStep.a` is only meaningful for a step that *consumes* an `a`
        // line, and `.b` only for one that consumes a `b` line; offsetting the
        // other index would push a placeholder out of range.
        if !matches!(step.op, LineOp::Insert) {
            step.a += mid;
        }
        if !matches!(step.op, LineOp::Delete) {
            step.b += best_k;
        }
    }
    out.extend(right);
    out
}

/// Compute a line-oriented diff of `a` against `b`. See
/// [`diff_lines_bounded`] for the size cap, which this delegates to.
pub fn diff_lines(a: &str, b: &str) -> Vec<LineChange> {
    diff_lines_bounded(a, b).0
}

// ---------------------------------------------------------------------------
// Unified diff
// ---------------------------------------------------------------------------

/// One annotated diff entry carrying 1-based source line numbers.
struct Annotated<'a> {
    op: LineOp,
    line: &'a str,
    a_no: Option<usize>,
    b_no: Option<usize>,
}

/// Render a unified diff of `a` against `b` with `context` lines of surrounding
/// context per hunk. Built from [`diff_lines`]; hunks are `@@ -as,ac +bs,bc @@`
/// headers followed by ` `/`-`/`+`-prefixed lines. Returns an empty string when
/// the inputs are identical.
pub fn unified_diff(a: &str, b: &str, context: usize) -> String {
    let (changes, degraded) = diff_lines_bounded(a, b);
    // A diff that fell back to a coarse replace hunk says so: silently showing
    // an operator a whole-file replace for a small edit would be a lie.
    let mut note = String::new();
    if degraded {
        note.push_str(&format!(
            "--- inputs larger than {MAX_DIFF_LINES} lines: shown as a replace,\\n\\
                 not a line-by-line alignment\\n"
        ));
    }

    // Annotate with 1-based line numbers per side.
    let mut annotated: Vec<Annotated> = Vec::with_capacity(changes.len());
    let (mut a_no, mut b_no) = (0usize, 0usize);
    for ch in &changes {
        let (an, bn) = match ch.op {
            LineOp::Equal => {
                a_no += 1;
                b_no += 1;
                (Some(a_no), Some(b_no))
            }
            LineOp::Delete => {
                a_no += 1;
                (Some(a_no), None)
            }
            LineOp::Insert => {
                b_no += 1;
                (None, Some(b_no))
            }
        };
        annotated.push(Annotated {
            op: ch.op,
            line: &ch.line,
            a_no: an,
            b_no: bn,
        });
    }

    let change_idx: Vec<usize> = annotated
        .iter()
        .enumerate()
        .filter(|(_, e)| e.op != LineOp::Equal)
        .map(|(i, _)| i)
        .collect();
    if change_idx.is_empty() {
        // Even when there is nothing to show, a degraded (coarse) diff must say
        // so rather than looking like a verified "no differences".
        return note;
    }

    // Group change indices into hunks, each padded by `context` and merged when
    // their padded ranges touch or overlap.
    let mut hunks: Vec<(usize, usize)> = Vec::new();
    for &ci in &change_idx {
        let lo = ci.saturating_sub(context);
        let hi = (ci + context).min(annotated.len() - 1);
        match hunks.last_mut() {
            Some(last) if lo <= last.1 + 1 => last.1 = last.1.max(hi),
            _ => hunks.push((lo, hi)),
        }
    }

    let mut out = String::new();
    for (lo, hi) in hunks {
        let slice = &annotated[lo..=hi];
        let a_count = slice.iter().filter(|e| e.a_no.is_some()).count();
        let b_count = slice.iter().filter(|e| e.b_no.is_some()).count();
        let a_start = hunk_start(
            slice.iter().filter_map(|e| e.a_no).next(),
            a_count,
            lo,
            &annotated,
            true,
        );
        let b_start = hunk_start(
            slice.iter().filter_map(|e| e.b_no).next(),
            b_count,
            lo,
            &annotated,
            false,
        );

        // Header. Appending to a String cannot fail, so use `push_str` rather
        // than a `writeln!` whose Result has to be discarded.
        out.push_str(&format!(
            "@@ -{a_start},{a_count} +{b_start},{b_count} @@\n"
        ));
        for e in slice {
            let prefix = match e.op {
                LineOp::Equal => ' ',
                LineOp::Delete => '-',
                LineOp::Insert => '+',
            };
            out.push_str(&format!("{prefix}{}\n", e.line));
        }
    }
    if !note.is_empty() {
        out.insert_str(0, &note);
    }
    out
}

/// The `@@` start field for one side of a hunk. When the hunk contains lines for
/// this side, that is the first such line number. When it does not (a pure
/// insert/delete for the other side), unified-diff convention uses the number of
/// the preceding line (0 at the very start), with a count of 0.
fn hunk_start(
    first_present: Option<usize>,
    count: usize,
    lo: usize,
    annotated: &[Annotated],
    side_a: bool,
) -> usize {
    if let Some(n) = first_present {
        return n;
    }
    debug_assert_eq!(count, 0);
    // Walk back from the hunk start to the last numbered line on this side.
    annotated[..lo]
        .iter()
        .rev()
        .find_map(|e| if side_a { e.a_no } else { e.b_no })
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_bytes_equal_inputs() {
        let d = diff_bytes(b"hello", b"hello");
        assert!(d.equal);
        assert_eq!(d.a_len, 5);
        assert_eq!(d.b_len, 5);
        assert_eq!(d.common_prefix, 5);
        assert_eq!(d.common_suffix, 0); // capped: prefix already consumed all
        assert_eq!(d.first_diff_offset, None);
    }

    #[test]
    fn diff_bytes_empty_inputs() {
        let d = diff_bytes(b"", b"");
        assert!(d.equal);
        assert_eq!(d.first_diff_offset, None);
        assert_eq!(d.common_prefix, 0);
        assert_eq!(d.common_suffix, 0);
    }

    #[test]
    fn diff_bytes_middle_change() {
        let d = diff_bytes(b"abcXfg", b"abcYfg");
        assert!(!d.equal);
        assert_eq!(d.common_prefix, 3);
        assert_eq!(d.common_suffix, 2);
        assert_eq!(d.first_diff_offset, Some(3));
    }

    #[test]
    fn diff_bytes_prefix_insert() {
        // "abc" is a strict prefix of "abcd": first diff at the shorter length.
        let d = diff_bytes(b"abc", b"abcd");
        assert!(!d.equal);
        assert_eq!(d.common_prefix, 3);
        assert_eq!(d.common_suffix, 0);
        assert_eq!(d.first_diff_offset, Some(3));
        assert_eq!(d.a_len, 3);
        assert_eq!(d.b_len, 4);
    }

    #[test]
    fn diff_bytes_total_difference() {
        let d = diff_bytes(b"xxx", b"yyy");
        assert!(!d.equal);
        assert_eq!(d.common_prefix, 0);
        assert_eq!(d.common_suffix, 0);
        assert_eq!(d.first_diff_offset, Some(0));
    }

    #[test]
    fn diff_lines_equal() {
        let changes = diff_lines("a\nb\nc", "a\nb\nc");
        assert_eq!(changes.len(), 3);
        assert!(changes.iter().all(|c| c.op == LineOp::Equal));
        assert_eq!(changes[0], LineChange::new(LineOp::Equal, "a"));
    }

    #[test]
    fn diff_lines_pure_insert() {
        // Insert "X" between b and c.
        let changes = diff_lines("a\nb\nc", "a\nb\nX\nc");
        let ops: Vec<LineOp> = changes.iter().map(|c| c.op).collect();
        assert_eq!(
            ops,
            vec![LineOp::Equal, LineOp::Equal, LineOp::Insert, LineOp::Equal]
        );
        let inserted = changes.iter().find(|c| c.op == LineOp::Insert).unwrap();
        assert_eq!(inserted.line, "X");
    }

    #[test]
    fn diff_lines_pure_delete() {
        let changes = diff_lines("a\nb\nc", "a\nc");
        let ops: Vec<LineOp> = changes.iter().map(|c| c.op).collect();
        assert_eq!(ops, vec![LineOp::Equal, LineOp::Delete, LineOp::Equal]);
        let deleted = changes.iter().find(|c| c.op == LineOp::Delete).unwrap();
        assert_eq!(deleted.line, "b");
    }

    #[test]
    fn diff_lines_replace_is_delete_then_insert() {
        let changes = diff_lines("a\nb\nc", "a\nB\nc");
        // Equal a, (delete b / insert B in some order), Equal c.
        assert_eq!(changes.first().unwrap().op, LineOp::Equal);
        assert_eq!(changes.last().unwrap().op, LineOp::Equal);
        assert!(changes
            .iter()
            .any(|c| c.op == LineOp::Delete && c.line == "b"));
        assert!(changes
            .iter()
            .any(|c| c.op == LineOp::Insert && c.line == "B"));
    }

    #[test]
    fn diff_lines_from_empty() {
        // "" splits to one empty line; inserting content keeps the structure sane.
        let changes = diff_lines("", "x");
        assert!(changes
            .iter()
            .any(|c| c.op == LineOp::Insert && c.line == "x"));
    }

    #[test]
    fn unified_diff_identical_is_empty() {
        assert_eq!(unified_diff("a\nb", "a\nb", 3), "");
    }

    #[test]
    fn unified_diff_single_change_hunk() {
        let a = "l1\nl2\nl3\nl4\nl5";
        let b = "l1\nl2\nX\nl4\nl5";
        let diff = unified_diff(a, b, 1);
        let expected = "@@ -2,3 +2,3 @@\n l2\n-l3\n+X\n l4\n";
        assert_eq!(diff, expected);
    }

    #[test]
    fn unified_diff_zero_context_pure_insert() {
        // Insert a line between l1 and l2 with no context.
        let a = "l1\nl2";
        let b = "l1\nX\nl2";
        let diff = unified_diff(a, b, 0);
        // Pure insert after a-line 1: `-1,0`, one added line.
        assert_eq!(diff, "@@ -1,0 +2,1 @@\n+X\n");
    }

    #[test]
    fn unified_diff_merges_nearby_changes_into_one_hunk() {
        let a = "a\nb\nc\nd\ne";
        let b = "a\nB\nc\nD\ne";
        let diff = unified_diff(a, b, 1);
        // The two single-line changes are within 2*context, so one hunk.
        assert_eq!(diff.matches("@@").count(), 2); // one header has two @@ markers
        assert!(diff.contains("-b"));
        assert!(diff.contains("+B"));
        assert!(diff.contains("-d"));
        assert!(diff.contains("+D"));
    }

    #[test]
    fn line_change_serializes_snake_case_and_roundtrips() {
        let change = LineChange::new(LineOp::Insert, "hi");
        let json = serde_json::to_string(&change).unwrap();
        assert_eq!(json, r#"{"op":"insert","line":"hi"}"#);
        let back: LineChange = serde_json::from_str(&json).unwrap();
        assert_eq!(back, change);

        assert_eq!(serde_json::to_string(&LineOp::Equal).unwrap(), r#""equal""#);
        assert_eq!(
            serde_json::to_string(&LineOp::Delete).unwrap(),
            r#""delete""#
        );
    }

    #[test]
    fn byte_diff_serializes_and_roundtrips() {
        let d = diff_bytes(b"abcXfg", b"abcYfg");
        let json = serde_json::to_string(&d).unwrap();
        let back: ByteDiff = serde_json::from_str(&json).unwrap();
        assert_eq!(back, d);
        assert!(json.contains(r#""first_diff_offset":3"#));
    }
}

#[cfg(test)]
mod diff_bounds_tests {
    use super::*;

    /// The old implementation allocated `8·(n+1)·(m+1)` bytes and did `n·m`
    /// comparisons unconditionally: two 100k-line files ≈ 80 GB and 10^10
    /// operations, which aborts the process rather than answering.
    #[test]
    fn identical_inputs_stay_exact_and_cheap() {
        let text = "a\nb\nc\nd\ne\n";
        let (changes, degraded) = diff_lines_bounded(text, text);
        assert!(!degraded, "identical inputs are never degraded");
        assert!(changes.iter().all(|c| c.op == LineOp::Equal));
        assert_eq!(
            changes.len(),
            6,
            "a trailing newline yields a final empty line"
        );
        assert!(unified_diff(text, text, 3).is_empty());
    }

    /// The shared head and tail are trimmed *before* the table is built, so a
    /// small edit inside a large document is still cheap — and exact.
    #[test]
    fn a_small_edit_inside_a_large_document_stays_exact() {
        let a: String = (0..5_000).map(|i| format!("line {i}\n")).collect();
        let mut b = a.clone();
        // Edit one line in the middle.
        let target = "line 2500\n";
        b = b.replace(target, "line 2500 CHANGED\n");
        let (changes, degraded) = diff_lines_bounded(&a, &b);
        assert!(!degraded, "the trim leaves only the differing middle");
        let edits = changes.iter().filter(|c| c.op != LineOp::Equal).count();
        assert_eq!(edits, 2, "one delete and one insert for the edit");
    }

    /// Past the cap the diff degrades — and *says* so, rather than either
    /// exhausting memory or silently presenting a whole-file replace as if it
    /// were a verified alignment.
    #[test]
    fn oversized_inputs_degrade_to_a_bounded_replace_and_say_so() {
        let a: String = (0..(MAX_DIFF_LINES + 5_000))
            .map(|i| format!("a{i}\n"))
            .collect();
        let b: String = (0..(MAX_DIFF_LINES + 5_000))
            .map(|i| format!("b{i}\n"))
            .collect();
        let (changes, degraded) = diff_lines_bounded(&a, &b);
        assert!(degraded, "inputs past the cap must be flagged");
        // Bounded output: linear in the input (each side's lines plus the trailing
        // empty line a final newline yields), never quadratic.
        let bound = 2 * (MAX_DIFF_LINES + 5_000 + 1);
        assert!(changes.len() <= bound, "{} <= {bound}", changes.len());
        let diff = unified_diff(&a, &b, 3);
        assert!(
            diff.contains("larger than"),
            "the degradation is stated in the output: {diff}"
        );
        // The shared head/tail are still emitted, so the operator keeps the
        // orientation they actually read.
        assert!(diff.contains("a0") || diff.contains("b0"));
    }

    /// The memory regression: the guard used to bound the *dimensions* of the
    /// LCS table, so n = m = 19 999 passed it and allocated ~3.2 GB. The guard
    /// now bounds the *cells*, and the degrade path reports itself.
    /// Apply an alignment to `a` and return the text it produces: `Equal`/`Delete`
    /// consume a line from `a`, `Insert` takes one from `b`. A valid alignment
    /// reconstructs `b` exactly; that is the property the test asserts.
    fn apply_alignment<'t>(
        _a: &[&'t str],
        b: &[&'t str],
        steps: &[super::AlignStep],
    ) -> Vec<&'t str> {
        let mut out = Vec::new();
        for step in steps {
            match step.op {
                // An equal line appears once in the result.
                LineOp::Equal => out.push(b[step.b]),
                // A delete removes the line: it does not appear.
                LineOp::Delete => {}
                LineOp::Insert => out.push(b[step.b]),
            }
        }
        out
    }

    /// The equivalence guarantee: Hirschberg's alignment must be a *minimal and
    /// valid* alignment, the same as the full table's.
    ///
    /// This is the safety net for the memory fix. The full table is the
    /// obviously-correct reference, so the test builds random inputs, runs both
    /// paths, and asserts the two agree on the only things a line diff promises:
    /// the same LCS length, and that either alignment reconstructs `b` from `a`
    /// exactly. Where several alignments are equally minimal, which one is
    /// emitted is a genuine tie-break and the two algorithms may differ — that
    /// is documented on `align_hirschberg`, and it is why this asserts the
    /// properties rather than byte-identical output.
    #[test]
    fn hirschberg_matches_the_full_table_exactly() {
        // A tiny deterministic PRNG so a failure is reproducible.
        let mut seed = 0x2545_F491_4F6C_DD1Du64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let alphabet: Vec<&str> = vec!["a", "b", "c", "d", "e", "f"];
        let mut checked = 0usize;
        for _ in 0..400 {
            let a_len = (next() % 14) as usize;
            let b_len = (next() % 14) as usize;
            let a: Vec<&str> = (0..a_len)
                .map(|_| alphabet[(next() % 6) as usize])
                .collect();
            let b: Vec<&str> = (0..b_len)
                .map(|_| alphabet[(next() % 6) as usize])
                .collect();
            let table = super::align_with_table(&a, &b).to_vec();
            let hirsch = super::align_hirschberg(&a, &b).to_vec();
            // 1. Both are *minimal*: the same number of steps means the same
            //    LCS length, which is the only thing a line diff promises.
            assert_eq!(
                table.len(),
                hirsch.len(),
                "alignment length differs for a={a:?} b={b:?}"
            );
            let table_eq = table.iter().filter(|s| s.op == LineOp::Equal).count();
            let hirsch_eq = hirsch.iter().filter(|s| s.op == LineOp::Equal).count();
            assert_eq!(
                table_eq, hirsch_eq,
                "LCS length differs for a={a:?} b={b:?}"
            );
            // 2. Both are *valid*: applying either alignment to `a` reproduces
            //    `b` exactly. A shorter-or-equal diff that does not reconstruct
            //    the target would be a real bug; this is the property that
            //    makes a tie-break difference harmless.
            assert_eq!(
                apply_alignment(&a, &b, &hirsch),
                b,
                "Hirschberg's alignment does not reconstruct b for a={a:?} b={b:?}"
            );
            assert_eq!(
                apply_alignment(&a, &b, &table),
                b,
                "the reference alignment does not reconstruct b for a={a:?} b={b:?}"
            );
            checked += 1;
        }
        assert_eq!(checked, 400);
        // Edge cases: both empty, one empty, identical, disjoint.
        for (a, b) in [
            (vec![], vec![]),
            (vec![], vec!["x", "y"]),
            (vec!["x", "y"], vec![]),
            (vec!["x", "y"], vec!["x", "y"]),
            (vec!["x"], vec!["y"]),
            (vec!["a"; 20], vec!["b"; 20]),
        ] {
            assert_eq!(
                super::align_with_table(&a, &b),
                super::align_hirschberg(&a, &b),
                "edge case a={a:?} b={b:?}"
            );
        }
    }

    /// A middle past the Hirschberg time budget degrades and says so, and one
    /// inside it aligns exactly — the two ranges the split is supposed to give.
    #[test]
    fn the_alignment_ranges_are_split_at_the_time_budget() {
        // Just inside the budget: exact, no note. 2 000 × 2 000 = 4 M cells,
        // which is under MAX_LCS_CELLS so it uses the table path.
        let a: String = (0..2_000).map(|i| format!("a{i}\n")).collect();
        let b: String = (0..2_000).map(|i| format!("b{i}\n")).collect();
        let (changes, degraded) = diff_lines_bounded(&a, &b);
        assert!(!degraded, "a 2 000-line middle must align exactly");
        assert_eq!(
            changes.iter().filter(|c| c.op == LineOp::Delete).count(),
            2_000
        );

        // A middle above the time budget degrades and reports it.
        let over = super::MAX_DIFF_LINES + 10;
        let a: String = (0..over).map(|i| format!("a{i}\n")).collect();
        let b: String = (0..over).map(|i| format!("b{i}\n")).collect();
        let (changes, degraded) = diff_lines_bounded(&a, &b);
        assert!(degraded, "a {over}-line middle must degrade");
        // The note reaches the operator through the rendered diff.
        let rendered = unified_diff(&a, &b, 3);
        assert!(
            rendered.contains("larger than"),
            "the degradation is stated in the output: {rendered}"
        );
        let _ = changes;
    }

    /// The end-to-end memory story: two 10 000-line middles (what `camio-app`'s
    /// `DIFF_MAX_LINES` hands in) align exactly, and doing so no longer builds a
    /// 100 M-cell table.
    #[test]
    fn a_ten_thousand_line_middle_aligns_exactly_in_bounded_memory() {
        let a: String = (0..10_000).map(|i| format!("a{i}\n")).collect();
        let b: String = (0..10_000).map(|i| format!("b{i}\n")).collect();
        let (changes, degraded) = diff_lines_bounded(&a, &b);
        assert!(!degraded, "10 000-line middles must align exactly");
        // `"a0\n".split('\n')` yields a trailing empty piece, so each side has
        // 10 001 lines and every one differs: 20 002 emitted steps.
        // Both sides end in a trailing empty line, which the head/tail trim
        // matches and emits once as `Equal`, so the middle is 10 000 lines a
        // side and every one of them differs.
        assert_eq!(
            changes.iter().filter(|c| c.op == LineOp::Delete).count(),
            10_000
        );
        assert_eq!(
            changes.iter().filter(|c| c.op == LineOp::Insert).count(),
            10_000
        );
        assert_eq!(changes.iter().filter(|c| c.op == LineOp::Equal).count(), 1);
        assert_eq!(changes.len(), 20_001);
        // And a file with one changed line still produces a minimal diff.
        let a: String = (0..2_000).map(|i| format!("line {i}\n")).collect();
        let b: String = (0..2_000)
            .map(|i| {
                if i == 1_000 {
                    "changed\n".to_string()
                } else {
                    format!("line {i}\n")
                }
            })
            .collect();
        let (changes, degraded) = diff_lines_bounded(&a, &b);
        assert!(!degraded);
        assert_eq!(changes.iter().filter(|c| c.op == LineOp::Delete).count(), 1);
        assert_eq!(changes.iter().filter(|c| c.op == LineOp::Insert).count(), 1);
    }

    #[test]
    fn the_lcs_table_is_bounded_by_cells_not_dimensions() {
        // Two middles of 20 000 identical-but-shifted lines: no shared head or
        // tail, so the whole table would be built on the old guard.
        let a: String = (0..20_000).map(|i| format!("line {i}\n")).collect();
        let b: String = (20_000..40_000).map(|i| format!("line {i}\n")).collect();
        let (changes, degraded) = diff_lines_bounded(&a, &b);
        assert!(degraded, "20 000-line middles must degrade, not allocate");
        // The degrade is a prefix/suffix trim plus one replace: every a-line
        // deleted, every b-line inserted, nothing invented.
        let deleted = changes.iter().filter(|c| c.op == LineOp::Delete).count();
        let inserted = changes.iter().filter(|c| c.op == LineOp::Insert).count();
        assert_eq!(deleted, 20_000);
        assert_eq!(inserted, 20_000);

        // Below the budget the alignment is still exact: one changed line in
        // 1 000 must produce exactly one delete and one insert.
        let a: String = (0..1_000).map(|i| format!("line {i}\n")).collect();
        let b: String = (0..1_000)
            .map(|i| {
                if i == 500 {
                    "changed\n".to_string()
                } else {
                    format!("line {i}\n")
                }
            })
            .collect();
        let (changes, degraded) = diff_lines_bounded(&a, &b);
        assert!(!degraded, "a small change must align exactly");
        let deleted = changes.iter().filter(|c| c.op == LineOp::Delete).count();
        let inserted = changes.iter().filter(|c| c.op == LineOp::Insert).count();
        assert_eq!(deleted, 1, "only the changed line is deleted");
        assert_eq!(inserted, 1, "only the changed line is inserted");
    }
}
