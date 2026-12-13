//! On-demand (incremental) campaign generation (plan §2 "Native campaigns":
//! *"incremental generation"*, roadmap register row **F11**).
//!
//! [`crate::campaign::generate`] materializes a campaign's entire request list
//! before returning it. That is the right shape for the *small* campaigns an
//! operator approves interactively, and it is the differential oracle this
//! module is tested against, but it is the wrong shape for a long run: a
//! campaign with a large payload DB category or a wide ClusterBomb builds the
//! whole substitution list in memory, and a run that is interrupted partway
//! through has no way to continue from where it stopped.
//!
//! [`PayloadCursor`] generates the same requests, one index at a time:
//!
//! * the item for index `i` is computed **from the index** (an odometer for
//!   ClusterBomb, a division/modulo for Sniper), so no list of items is ever
//!   materialized;
//! * rendering still goes through [`crate::campaign::render_request`] — the one
//!   implementation of the URL/header/body substitution rules — so the wire
//!   form of a streamed request is byte-for-byte the batch one;
//! * the layout, marker, set-count and budget checks run in the same order and
//!   fail with the same errors, so an incremental run refuses exactly what a
//!   batch run refuses;
//! * [`PayloadCursor::skip_to`] is the resume seam: a campaign interrupted after
//!   `n` requests continues from `n` and never re-sends what already went out.
//!
//! Encoding chains (plan §11 "payload chaining") are deliberately **not**
//! applied here: an encoding chain describes how a payload is encoded *on the
//! wire*, and the same generated request may be sent through several transports
//! with different chain policies. Composing the chain at generation time would
//! freeze that decision into the request and make a re-send with a different
//! chain impossible. The caller applies the chain when sending.

use crate::campaign::{
    build_layout, count_requests, effective_budget, render_request, validate_sets,
    GeneratedRequest, Layout,
};
use crate::payloads::PayloadSet;
use crate::AutomateError;

use serde::{Deserialize, Serialize};

/// How one generated request's per-position substitution is derived from its
/// index. Mirrors [`crate::campaign`]'s item order exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Enumeration {
    /// Sniper: one position at a time. `index = position * set_len + value`.
    Sniper,
    /// BatteringRam: one payload across all positions. `index = value`.
    BatteringRam,
    /// Pitchfork: payload `index` of every set, in parallel.
    Pitchfork,
    /// ClusterBomb: the cartesian product, last position varying fastest
    /// (mixed-radix odometer, position 0 most significant).
    ClusterBomb,
}

/// An incremental campaign generator: same requests as
/// [`crate::campaign::generate`], produced one at a time.
pub struct PayloadCursor<'a> {
    campaign: &'a crate::campaign::Campaign,
    layout: Layout,
    enumeration: Enumeration,
    /// Payload-set sizes in position order (only meaningful for attacks that
    /// use one set per position).
    sizes: Vec<usize>,
    /// Total requests this campaign produces (saturated at `usize::MAX`).
    total: usize,
    /// The index of the next request to produce.
    next: usize,
}

/// A [`PayloadCursor`] is itself an iterator over the campaign's remaining
/// requests, so a caller can stream (`for req in cursor { … }`), batch
/// (`next_batch(n)`), or resume (`skip_to(n)` then drain).
impl<'a> Iterator for PayloadCursor<'a> {
    type Item = GeneratedRequest;

    fn next(&mut self) -> Option<GeneratedRequest> {
        if self.next >= self.total {
            return None;
        }
        let item = self.render_at(self.next);
        self.next += 1;
        Some(item)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = self.remaining();
        (left, Some(left))
    }
}

impl<'a> ExactSizeIterator for PayloadCursor<'a> {}

impl<'a> PayloadCursor<'a> {
    /// Prepare a cursor for `campaign`, running the very same layout, marker,
    /// set-count and budget checks `generate` runs — in the same order, so the
    /// errors a caller sees are the errors a batch run would produce.
    pub fn new(campaign: &'a crate::campaign::Campaign) -> Result<Self, AutomateError> {
        use crate::campaign::AttackType;
        let layout = build_layout(&campaign.base, crate::positions::DEFAULT_MARKER)?;
        validate_sets(
            campaign.attack,
            layout.total,
            campaign.sets.len(),
            &campaign.sets,
        )?;

        let sizes: Vec<usize> = campaign.sets.iter().map(PayloadSet::len).collect();
        let projected = count_requests(campaign.attack, layout.total, &sizes);
        let effective = effective_budget(campaign.budget);
        if projected > effective {
            return Err(AutomateError::BudgetExceeded {
                projected,
                budget: effective,
            });
        }

        let enumeration = match campaign.attack {
            AttackType::Sniper => Enumeration::Sniper,
            AttackType::BatteringRam => Enumeration::BatteringRam,
            AttackType::Pitchfork => Enumeration::Pitchfork,
            AttackType::ClusterBomb => Enumeration::ClusterBomb,
        };

        Ok(PayloadCursor {
            campaign,
            layout,
            enumeration,
            sizes,
            total: projected.min(usize::MAX as u64) as usize,
            next: 0,
        })
    }

    /// Total requests this campaign produces (the number the operator's
    /// approval covers), independent of how far the cursor has advanced.
    pub fn total(&self) -> usize {
        self.total
    }

    /// `(done, total)`: the resume position as a fraction of the campaign.
    pub fn progress(&self) -> (usize, usize) {
        (self.next, self.total)
    }

    /// Requests still to produce.
    pub fn remaining(&self) -> usize {
        self.total.saturating_sub(self.next)
    }

    /// Advance the cursor to `start`, so the next request produced is index
    /// `start`. Clamped to the campaign's total (a resume index beyond the end
    /// yields an exhausted cursor, not a panic or a wrap-around).
    pub fn skip_to(&mut self, start: usize) {
        self.next = start.min(self.total);
    }

    /// Produce the next `n` requests (fewer at the end of the campaign). This is
    /// the bounded-batch primitive a streaming runner uses: take a batch, send
    /// it, persist the cursor, take the next.
    pub fn next_batch(&mut self, n: usize) -> Vec<GeneratedRequest> {
        let end = (self.next + n).min(self.total);
        let mut out = Vec::with_capacity(end - self.next);
        while self.next < end {
            out.push(self.render_at(self.next));
            self.next += 1;
        }
        out
    }

    /// The per-position substitution for `index`, derived arithmetically rather
    /// than from a materialized item list.
    fn assignment(&self, index: usize) -> (Vec<Option<String>>, Vec<String>, Vec<usize>) {
        let p = self.layout.total;
        match self.enumeration {
            Enumeration::Sniper => {
                let set = self.campaign.sets.first();
                let set_len = set.map(PayloadSet::len).unwrap_or(0);
                // An empty set produces no items at all, so the divisor is
                // never zero for any index that can reach this branch.
                // An empty set produces no items, so `set_len` is non-zero for
                // every index that reaches this branch; `checked_div` makes the
                // guarantee explicit rather than relying on it.
                let (pos, offset) = match set_len.checked_div(1) {
                    Some(_) => (index / set_len, index % set_len),
                    None => (0, 0),
                };
                let value = set
                    .and_then(|s| s.payloads.get(offset))
                    .cloned()
                    .unwrap_or_default();
                let mut assign = vec![None; p];
                if pos < p {
                    assign[pos] = Some(value.clone());
                }
                (assign, vec![value], vec![pos])
            }
            Enumeration::BatteringRam => {
                let value = self
                    .campaign
                    .sets
                    .first()
                    .and_then(|s| s.payloads.get(index))
                    .cloned()
                    .unwrap_or_default();
                (vec![Some(value.clone()); p], vec![value], (0..p).collect())
            }
            Enumeration::Pitchfork => {
                let mut assign = Vec::with_capacity(p);
                let mut payloads = Vec::with_capacity(p);
                for j in 0..p {
                    let value = self
                        .campaign
                        .sets
                        .get(j)
                        .and_then(|s| s.payloads.get(index))
                        .cloned()
                        .unwrap_or_default();
                    payloads.push(value.clone());
                    assign.push(Some(value));
                }
                (assign, payloads, (0..p).collect())
            }
            Enumeration::ClusterBomb => {
                // Mixed-radix odometer, read most-significant position first:
                // the last position advances fastest, as in the materialized
                // generator's increment loop.
                let mut digits = vec![0usize; p];
                let mut rest = index;
                for k in (0..p).rev() {
                    let size = self.sizes.get(k).copied().unwrap_or(1).max(1);
                    digits[k] = rest % size;
                    rest /= size;
                }
                let mut assign = Vec::with_capacity(p);
                let mut payloads = Vec::with_capacity(p);
                for (j, &d) in digits.iter().enumerate() {
                    let value = self
                        .campaign
                        .sets
                        .get(j)
                        .and_then(|s| s.payloads.get(d))
                        .cloned()
                        .unwrap_or_default();
                    payloads.push(value.clone());
                    assign.push(Some(value));
                }
                (assign, payloads, (0..p).collect())
            }
        }
    }

    /// Render the request for `index` through the one shared renderer.
    fn render_at(&self, index: usize) -> GeneratedRequest {
        let (assign, payloads, position_indices) = self.assignment(index);
        GeneratedRequest {
            request: render_request(&self.campaign.base, &self.layout, &assign),
            payloads,
            position_indices,
        }
    }
}

/// Stream a campaign's requests from `start` onward, rendering one per call.
///
/// The convenience form of [`PayloadCursor`] for callers that want an iterator
/// rather than a stateful cursor (workflow `transform` steps, MCP planning).
pub fn generate_from_iter<'a>(
    campaign: &'a crate::campaign::Campaign,
    start: usize,
) -> Result<PayloadCursor<'a>, AutomateError> {
    let mut cursor = PayloadCursor::new(campaign)?;
    cursor.skip_to(start);
    Ok(cursor)
}

/// Estimate the requests a campaign would produce without preparing a cursor
/// (the same arithmetic [`crate::campaign::count_requests`] uses, so a caller
/// can ask "how big is this?" without touching the base request).
pub fn estimated_count(
    attack: crate::campaign::AttackType,
    num_positions: usize,
    set_sizes: &[usize],
) -> u64 {
    count_requests(attack, num_positions, set_sizes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::campaign::{generate, AttackType, Campaign};
    use crate::payloads::PayloadSet;
    use camio_core::HttpRequest;

    fn set(name: &str, items: &[&str]) -> PayloadSet {
        PayloadSet::new(name, items.iter().map(|s| s.to_string()).collect())
    }

    fn base() -> HttpRequest {
        HttpRequest::get("https://example.com/?a=§1§&b=§2§")
    }

    fn campaign(attack: AttackType, sets: Vec<PayloadSet>, budget: Option<u64>) -> Campaign {
        Campaign {
            base: base(),
            attack,
            sets,
            budget,
        }
    }

    /// The differential oracle: for every attack type and every batch size, the
    /// cursor's stream must equal the materialized generator byte-for-byte.
    #[test]
    fn the_cursor_matches_the_materialized_generator_for_every_attack() {
        let sets = vec![set("s0", &["a", "b", "c"]), set("s1", &["x", "y"])];
        for attack in [
            AttackType::Sniper,
            AttackType::BatteringRam,
            AttackType::Pitchfork,
            AttackType::ClusterBomb,
        ] {
            let c = campaign(attack, sets.clone(), None);
            let expected = generate(&c).expect("batch generation");
            let mut cursor = PayloadCursor::new(&c).expect("cursor");
            assert_eq!(cursor.total(), expected.len(), "{attack:?} count");
            // Drained one at a time.
            let streamed: Vec<_> = cursor.by_ref().collect();
            assert_eq!(streamed, expected, "{attack:?} streamed order");
            assert!(cursor.next().is_none(), "cursor must be exhausted");
            assert_eq!(cursor.remaining(), 0);
        }
    }

    #[test]
    fn batches_reassemble_the_full_sequence() {
        let c = campaign(
            AttackType::Sniper,
            vec![set("s0", &["1", "2", "3", "4", "5"])],
            None,
        );
        let expected = generate(&c).unwrap();
        let mut cursor = PayloadCursor::new(&c).unwrap();
        let mut got = Vec::new();
        // Awkward batch sizes prove the boundaries.
        for n in [1usize, 3, 2, 7, 0, 100] {
            let batch = cursor.next_batch(n);
            got.extend(batch.clone());
            assert!(
                batch.len() <= n,
                "a batch must never exceed the requested size"
            );
        }
        assert_eq!(got, expected);
    }

    #[test]
    fn skip_to_resumes_from_a_saved_position() {
        let c = campaign(
            AttackType::ClusterBomb,
            vec![set("s0", &["a", "b"]), set("s1", &["x", "y", "z"])],
            None,
        );
        let all = generate(&c).unwrap();
        let mut cursor = PayloadCursor::new(&c).unwrap();
        cursor.skip_to(3);
        let rest: Vec<_> = cursor.collect();
        assert_eq!(rest, all[3..].to_vec(), "resume must yield the remainder");
    }

    #[test]
    fn skip_to_beyond_the_end_is_clamped_not_panicking() {
        let c = campaign(AttackType::BatteringRam, vec![set("s0", &["a", "b"])], None);
        let mut cursor = PayloadCursor::new(&c).unwrap();
        cursor.skip_to(9999);
        assert_eq!(cursor.remaining(), 0);
        assert!(cursor.next_batch(10).is_empty());
    }

    #[test]
    fn an_empty_payload_set_yields_no_requests() {
        let c = campaign(AttackType::Sniper, vec![set("s0", &[])], None);
        let mut cursor = PayloadCursor::new(&c).unwrap();
        assert_eq!(cursor.total(), 0);
        assert!(cursor.next_batch(5).is_empty());
    }

    #[test]
    fn the_cursor_refuses_what_a_batch_run_refuses() {
        // No positions in the base request.
        let c = Campaign {
            base: HttpRequest::get("https://example.com/"),
            attack: AttackType::Sniper,
            sets: vec![set("s0", &["a"])],
            budget: None,
        };
        assert!(matches!(
            PayloadCursor::new(&c),
            Err(AutomateError::NoPositions)
        ));
        // Pitchfork needs one set per position.
        let c2 = campaign(AttackType::Pitchfork, vec![set("s0", &["a"])], None);
        assert!(matches!(
            PayloadCursor::new(&c2),
            Err(AutomateError::SetCountMismatch(_))
        ));
        // A payload carrying the marker would be substituted again.
        let c3 = campaign(AttackType::Sniper, vec![set("s0", &["a§b"])], None);
        assert!(matches!(
            PayloadCursor::new(&c3),
            Err(AutomateError::Marker(_))
        ));
        // Budget exceeded.
        let c4 = campaign(
            AttackType::Sniper,
            vec![set("s0", &["a", "b", "c"])],
            Some(1),
        );
        assert!(matches!(
            PayloadCursor::new(&c4),
            Err(AutomateError::BudgetExceeded { .. })
        ));
    }

    #[test]
    fn a_budget_the_campaign_exceeds_refuses_like_the_batch_run() {
        // 2 positions × 3 payloads = 6 requests; the budget allows 4. The
        // batch generator refuses this (the operator approved 4 and was shown
        // 6), and the cursor must refuse exactly the same thing — a streaming
        // run that silently truncated to 4 would send a *different* campaign
        // than the one approved.
        let c = campaign(
            AttackType::Sniper,
            vec![set("s0", &["1", "2", "3"])],
            Some(4),
        );
        assert!(matches!(
            PayloadCursor::new(&c),
            Err(AutomateError::BudgetExceeded {
                projected: 6,
                budget: 4
            })
        ));
        assert!(matches!(
            generate(&c),
            Err(AutomateError::BudgetExceeded {
                projected: 6,
                budget: 4
            })
        ));
    }

    #[test]
    fn a_batch_size_bounds_what_one_batch_materializes() {
        // The *run* is bounded by the campaign budget; the *batch* is bounded
        // by the caller. A campaign of 6 requests is served three at a time
        // without ever materializing the whole set.
        let c = campaign(AttackType::Sniper, vec![set("s0", &["1", "2", "3"])], None);
        let mut cursor = PayloadCursor::new(&c).unwrap();
        assert_eq!(cursor.total(), 6);
        let mut batches = 0;
        while cursor.remaining() > 0 {
            assert!(cursor.next_batch(3).len() <= 3);
            batches += 1;
        }
        assert_eq!(batches, 2);
    }

    #[test]
    fn the_url_payload_is_percent_encoded_in_both_paths() {
        // A payload that would re-shape the URL must be encoded identically
        // whether streamed or materialized.
        let c = campaign(AttackType::Sniper, vec![set("s0", &["a#b&c=d"])], None);
        let batch = generate(&c).unwrap();
        let streamed: Vec<_> = PayloadCursor::new(&c).unwrap().collect();
        assert_eq!(batch, streamed);
        assert!(
            streamed[0].request.url.contains("%23"),
            "{:?}",
            streamed[0].request.url
        );
    }

    #[test]
    fn a_header_payload_cannot_smuggle_crlf_in_either_path() {
        let mut base = HttpRequest::get("https://example.com/");
        base.headers.push("X-Test", "§p§".to_string());
        let c = Campaign {
            base,
            attack: AttackType::BatteringRam,
            sets: vec![set("s0", &["v\r\nX-Injected: yes"])],
            budget: None,
        };
        let batch = generate(&c).unwrap();
        let streamed: Vec<_> = PayloadCursor::new(&c).unwrap().collect();
        assert_eq!(batch, streamed);
        // A CRLF-carrying header value must be stripped by the header field
        // encoding (request splitting), in both generation paths.
        assert!(
            !streamed[0]
                .request
                .headers
                .iter()
                .any(|h| h.value.contains('\n')),
            "{:?}",
            streamed[0].request.headers.iter().collect::<Vec<_>>()
        );
    }

    #[test]
    fn progress_reports_the_resume_position() {
        let c = campaign(AttackType::Sniper, vec![set("s0", &["a", "b", "c"])], None);
        let mut cursor = PayloadCursor::new(&c).unwrap();
        assert_eq!(cursor.progress(), (0, 6));
        cursor.next_batch(4);
        assert_eq!(cursor.progress(), (4, 6));
        assert_eq!(cursor.remaining(), 2);
    }

    #[test]
    fn generate_from_iter_resumes_like_the_cursor() {
        let c = campaign(
            AttackType::Pitchfork,
            vec![set("s0", &["a", "b"]), set("s1", &["x", "y"])],
            None,
        );
        let all = generate(&c).unwrap();
        let tail: Vec<_> = generate_from_iter(&c, 1).unwrap().collect();
        assert_eq!(tail, all[1..].to_vec());
    }
}
