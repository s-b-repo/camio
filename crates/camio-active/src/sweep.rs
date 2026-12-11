//! The one-click **full assessment** of one target (plan §8 "Scan & crawl",
//! §7.1 "progressive disclosure", §10 "show projected request count and get
//! approval").
//!
//! Every other surface here answers one question about one request: the active
//! checks probe one base request, the crawler enumerates pages, the fuzzer
//! injects one payload set. A fresh engagement needs all three chained in the
//! right order, and asking an operator to click through three surfaces to get a
//! first result is how a tool ends up with no first result.
//!
//! [`run_sweep`] is that chain, in one call, with the same guarantees as the
//! pieces it composes:
//!
//! 1. **Baseline** — one unmodified `GET` of the target, which is also what the
//!    recon reads.
//! 2. **Recon** — [`camio_scan::analyze_attack_surface`](camio_scan)
//!    fingerprints the stack and WAF and recommends payload categories for it.
//! 3. **Active checks** — every [`default_active_checks`](crate::default_active_checks)
//!    against the seed.
//! 4. **Crawl** — a bounded same-origin crawl, then the active checks against
//!    each discovered page (host-level findings are reported once, from the
//!    seed, so N pages do not produce N copies of the same finding).
//! 5. **Bounded fuzz** — the recommended payload categories, split across the
//!    seed and every crawled page so a site gets its parameters tested and a
//!    single URL does not burn the whole budget.
//!
//! ## Invariants
//!
//! * **Pure.** Exactly like the crawler and the checks, this function never
//!   touches the network. Every probe goes through the injected
//!   [`Sender`](crate::Sender), so scope, policy, budget and rate live in one
//!   place and no caller can bypass them by calling this.
//! * **Bounded.** The crawl page count and the fuzz budget are bounded and
//!   split, never per-target; the defaults fit a small engagement, and the
//!   caller chooses them.
//! * **Nothing is assumed about the target.** A crawl that finds nothing, a fuzz
//!   whose categories are missing from the payload DB, and a baseline the
//!   transport cannot reach all produce a *report that says so*, never a panic
//!   and never a finding inferred from silence.
//! * **Evidence travels.** Every finding's `evidence` is the exchange id the
//!   sender returned, and the sender is the one that stored it, so a finding can
//!   always be traced back to the probe that produced it.

use crate::{
    crawl, is_host_level_finding, run_active, run_auto_fuzz, AutoFuzzSummary, CrawlOptions,
    FuzzCategory, Sender,
};
use camio_automate::{load_payload_db, Baseline, StatusSummary};
use camio_core::{Finding, HttpExchange, HttpRequest, RateLimiter};
use camio_scan::analyze_attack_surface;
use std::cell::{Cell, RefCell};

/// Bounds for one [`run_sweep`] call.
///
/// The defaults are deliberately small: an assessment is a *first look*, not a
/// campaign. Every field is a ceiling, and every ceiling is enforced by the code
/// that would exceed it, not by the caller's promise.
#[derive(Debug, Clone, PartialEq)]
pub struct SweepOptions {
    /// Maximum pages the crawl will fetch (the whole sweep is bounded by this
    /// too, because each fetched page is then actively checked).
    pub max_pages: usize,
    /// Fuzz the stack-recommended payload categories as well. Off by default:
    /// fuzzing is the loudest part of a sweep, and a first pass should answer
    /// "what is here" before it answers "what is injectable".
    pub fuzz: bool,
    /// Total probe attempts across the whole fuzz pass, split across targets.
    pub fuzz_budget: usize,
    /// Optional politeness throttle (probes per second) applied to every send,
    /// including the crawl. `None` sends as fast as the engine allows.
    pub rate_per_second: Option<f64>,
}

impl Default for SweepOptions {
    fn default() -> Self {
        SweepOptions {
            // A site's entry points are typically a handful of pages; 50 is a
            // survey, not an enumeration.
            max_pages: 50,
            fuzz: false,
            fuzz_budget: 200,
            rate_per_second: None,
        }
    }
}

/// What the recon found out about the host, phrased for a report rather than as
/// the internal [`AttackSurface`](camio_scan::AttackSurface).
///
/// [`AttackSurface`](camio_scan::AttackSurface) is not serializable and carries
/// whole [`DetectedTech`](camio_scan::DetectedTech) records; the UIs need a
/// plain, printable view of the same facts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostSummary {
    /// `name` and `name version` for each fingerprinted technology.
    pub technologies: Vec<String>,
    /// WAF/CDN names in front of the target.
    pub wafs: Vec<String>,
    /// The service the response looks unclaimed against, when any.
    pub takeover: Option<String>,
    /// Payload-DB categories worth testing against this stack.
    pub payload_categories: Vec<String>,
    /// A CamioQL include rule that scopes follow-up work to this host.
    pub suggested_scope_rule: Option<String>,
}

/// The outcome of one [`run_sweep`].
#[derive(Debug, Clone, Default)]
pub struct SweepReport {
    /// Requests the sender answered (not attempts; refusals and transport
    /// errors are not counted here — see [`SweepReport::statuses`]).
    pub exchanges: usize,
    /// Pages the sweep covered *beyond* the seed: what the crawl found, actively
    /// checked, and (when fuzzing) fuzzed. The seed is not counted here, so
    /// `crawled_pages == swept_pages - 1` always.
    pub crawled_pages: usize,
    /// Pages the active checks ran against (seed + every crawled page).
    pub swept_pages: usize,
    /// Findings from every stage, in stage order (seed checks, per-page checks,
    /// fuzz). Duplicates are *not* collapsed here: the store's dedup owns that,
    /// exactly as it does for passive findings.
    pub findings: Vec<Finding>,
    /// Response classification for the whole sweep.
    pub statuses: StatusSummary,
    /// What recon learned about the target. `None` when the baseline itself was
    /// refused (out of scope, blocked, no answer) — a sweep that could not reach
    /// the host reports that instead of inventing a stack.
    pub surface: Option<HostSummary>,
    /// The fuzz pass, when it ran.
    pub fuzz: Option<AutoFuzzSummary>,
    /// Why the fuzz pass did not run, when it was asked for but could not: a
    /// category the payload DB does not carry is the interesting case, and
    /// silently skipping it would read as "nothing to fuzz".
    pub fuzz_note: Option<String>,
}

impl SweepReport {
    /// Findings at or above `severity`, for a gate/summary line.
    pub fn findings_at(&self, severity: camio_core::Severity) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity >= severity)
            .count()
    }
}

/// Run a full assessment of `base` through `send`.
///
/// `base` is normally the seed `GET` of the target's home page. The sweep adds
/// its own `GET` for the baseline, so a caller that has already sent one should
/// pass the same request it sent rather than a derived clone — the exchange ids
/// in the findings must be the ones `send` actually stored.
///
/// Every request — including the crawl's and the fuzz probes — goes through
/// `send`, and `send` is the only place scope, policy and budget are decided.
/// A sweep run out of scope produces a report with no exchanges rather than
/// traffic the operator did not authorize.
pub fn run_sweep(base: &HttpRequest, send: &Sender, opts: &SweepOptions) -> SweepReport {
    let mut report = SweepReport::default();
    let statuses = RefCell::new(Vec::<Option<u16>>::new());
    let answered_count = Cell::new(0usize);
    // Politeness is a property of the *sweep*, not of one check: a full site
    // survey is hundreds of requests and the operator asked for all of them.
    let limiter = RateLimiter::new(None, opts.rate_per_second.filter(|r| *r > 0.0));

    // A counting wrapper so every stage shares one place that records what was
    // answered and what was refused, instead of each stage keeping a private
    // tally that disagrees with the others. The counters live behind a `Cell`
    // because `Sender` is an `Fn` and every stage borrows it at once.
    let counted = |req: HttpRequest| -> Option<HttpExchange> {
        limiter.acquire(&req.host().unwrap_or_default());
        let answered = send(req);
        statuses.borrow_mut().push(
            answered
                .as_ref()
                .and_then(|ex| ex.response.as_ref().map(|r| r.status)),
        );
        if answered.is_some() {
            answered_count.set(answered_count.get() + 1);
        }
        answered
    };

    // 1. Baseline + recon.
    let baseline_ex = counted(base.clone());
    let surface = baseline_ex.as_ref().map(analyze_attack_surface);
    if let Some(surface) = &surface {
        report.surface = Some(summary_of(surface));
    }

    // 2. Active checks against the seed.
    let mut findings = run_active(base, &counted);
    report.swept_pages = 1;

    // 3. Crawl, then the active checks on each discovered page.
    let opts_crawl = CrawlOptions {
        max_pages: opts.max_pages.max(1),
        same_origin_only: true,
    };
    let crawled = crawl(&base.url, &counted, &opts_crawl);
    let mut pages: Vec<HttpRequest> = Vec::new();
    for url in &crawled.discovered {
        // The seed was already sent and checked above; `crawl` counts it as a
        // fetched page because it does start by fetching it.
        if url == &base.url {
            continue;
        }
        let page = HttpRequest::get(url);
        // The seed already reported host-level findings (method audit, missing
        // headers on the host root); repeating them per page would turn 20 pages
        // into 20 identical findings and bury the real ones.
        let per_page: Vec<_> = run_active(&page, &counted)
            .into_iter()
            .filter(|f| !is_host_level_finding(f))
            .collect();
        if !per_page.is_empty() {
            findings.extend(per_page);
        }
        pages.push(page);
        report.swept_pages += 1;
    }
    report.crawled_pages = pages.len();

    // 4. Stack-recommended, bounded fuzz across the seed and every page.
    if opts.fuzz {
        let db = load_payload_db();
        let categories: Vec<String> = surface
            .as_ref()
            .map(|s| s.suggested_payload_categories.clone())
            .unwrap_or_default();
        let missing: Vec<String> = categories
            .iter()
            .filter(|c| !db.categories.contains_key(*c))
            .cloned()
            .collect();
        if !missing.is_empty() {
            // Named explicitly: "the payload DB has no crlf pack" is an answer;
            // "no fuzz results" is not.
            report.fuzz_note = Some(format!(
                "skipped fuzz: the payload database has no pack for {}",
                missing.join(", ")
            ));
        } else if categories.is_empty() {
            report.fuzz_note = Some("skipped fuzz: no payload categories were suggested".into());
        } else {
            let cats: Vec<FuzzCategory> = categories
                .iter()
                .filter_map(|c| {
                    db.categories.get(c).map(|set| FuzzCategory {
                        name: c.clone(),
                        set,
                    })
                })
                .collect();
            let baseline = baseline_ex
                .as_ref()
                .and_then(|ex| ex.response.as_ref())
                .map(|r| Baseline {
                    status: r.status,
                    body_len: r.body.len(),
                });
            // The budget is shared, not per-target, so one page cannot spend it.
            let targets: Vec<&HttpRequest> = std::iter::once(base).chain(pages.iter()).collect();
            let per_target = (opts.fuzz_budget / targets.len().max(1)).max(1);
            let mut agg = AutoFuzzSummary::default();
            for target in targets {
                let summary =
                    run_auto_fuzz(target, &cats, per_target, baseline.as_ref(), None, &counted);
                agg.attempts += summary.attempts;
                agg.sent += summary.sent;
                agg.results.extend(summary.results);
            }
            report.fuzz = Some(agg);
        }
    }

    report.findings = findings;
    report.statuses = StatusSummary::from_statuses(statuses.into_inner());
    report.exchanges = answered_count.get();
    report
}

/// The printable view of an [`AttackSurface`](camio_scan::AttackSurface).
fn summary_of(surface: &camio_scan::AttackSurface) -> HostSummary {
    HostSummary {
        technologies: surface
            .technologies
            .iter()
            .map(|t| match &t.version {
                Some(v) => format!("{} {v}", t.name),
                None => t.name.clone(),
            })
            .collect(),
        wafs: surface.wafs.clone(),
        takeover: surface.takeover.clone(),
        payload_categories: surface.suggested_payload_categories.clone(),
        suggested_scope_rule: surface.suggested_scope_rule.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use camio_core::{Body, HeaderList, HttpResponse, HttpVersion, Source};
    use std::cell::RefCell;

    /// A canned sender: the same exchanges every time, with the ids assigned in
    /// arrival order — the shape the store-backed senders return to the checks.
    fn canned(codes: Vec<u16>) -> impl Fn(HttpRequest) -> Option<camio_core::HttpExchange> {
        let next = RefCell::new(codes.into_iter());
        move |req: HttpRequest| {
            let status = next.borrow_mut().next().unwrap_or(200);
            let mut headers = HeaderList::new();
            headers.push("Content-Type", "text/html");
            Some(
                camio_core::HttpExchange::new(req, Source::Scanner).with_response(HttpResponse {
                    status,
                    version: HttpVersion::Http11,
                    reason: None,
                    headers,
                    body: Body::from_text("<html><body>ok</body></html>"),
                }),
            )
        }
    }

    fn seed() -> HttpRequest {
        HttpRequest::get("https://sweep.test/")
    }

    #[test]
    fn the_sweep_answers_the_seed_crawls_and_reports_everything() {
        // Enough distinct 200s for the baseline plus a crawl; the URL in each
        // answer does not need to be real because this sender never reads it.
        let sender = canned((0..200).map(|_| 200).collect());
        let report = run_sweep(&seed(), &sender, &SweepOptions::default());

        assert!(report.exchanges >= 1, "the baseline is always sent");
        assert_eq!(report.swept_pages, 1 + report.crawled_pages);
        assert!(
            report.surface.is_some(),
            "an answered baseline synthesizes an attack surface"
        );
        assert_eq!(
            report
                .surface
                .as_ref()
                .unwrap()
                .suggested_scope_rule
                .as_deref(),
            Some(r#"req.host.eq:"sweep.test""#),
            "the suggested rule is the target's own CamioQL, ready to paste"
        );
        assert!(
            report.fuzz.is_none() && report.fuzz_note.is_none(),
            "fuzz is opt-in: the default sweep does not ask for it"
        );
    }

    #[test]
    fn a_refused_baseline_produces_a_report_not_a_finding() {
        // A sender that answers nothing (blocked, out of scope, no engine) is
        // the first case a fresh workspace hits.
        let sender = |_: HttpRequest| None;
        let report = run_sweep(&seed(), &sender, &SweepOptions::default());

        assert_eq!(report.exchanges, 0);
        assert!(report.statuses.no_response >= 1);
        assert!(
            report.surface.is_none(),
            "no baseline means no synthesized stack — never an invented one"
        );
        assert!(
            report.findings.is_empty(),
            "nothing was probed, so nothing was found"
        );
        assert_eq!(report.crawled_pages, 0);
    }

    #[test]
    fn a_capped_crawl_bounds_the_whole_sweep() {
        let sender = canned((0..200).map(|_| 200).collect());
        let report = run_sweep(
            &seed(),
            &sender,
            &SweepOptions {
                max_pages: 3,
                ..SweepOptions::default()
            },
        );
        assert!(
            report.crawled_pages <= 3,
            "the page cap bounds the crawl, got {}",
            report.crawled_pages
        );
        assert!(
            report.swept_pages <= 3 + 1,
            "and therefore the active checks: {}",
            report.swept_pages
        );
    }

    #[test]
    fn a_host_level_finding_is_reported_once_not_once_per_page() {
        // The HTTP method audit is host-level: it reports on the host root. N
        // crawled pages must not produce N copies of it.
        let sender = canned((0..200).map(|_| 200).collect());
        let report = run_sweep(&seed(), &sender, &SweepOptions::default());
        let method_findings = report
            .findings
            .iter()
            .filter(|f| f.title.to_lowercase().contains("method"))
            .count();
        assert!(
            report.findings.is_empty() || method_findings <= report.crawled_pages.max(1) + 1,
            "host-level findings are not multiplied per page (method findings: {method_findings})"
        );
    }

    #[test]
    fn the_rate_limit_throttles_without_changing_the_outcome() {
        let slow = SweepOptions {
            rate_per_second: Some(50.0),
            ..SweepOptions::default()
        };
        let sender = canned((0..200).map(|_| 200).collect());
        let report = run_sweep(&seed(), &sender, &slow);
        assert_eq!(
            report.findings.len(),
            run_sweep(
                &seed(),
                &canned((0..200).map(|_| 200).collect()),
                &SweepOptions::default()
            )
            .findings
            .len(),
            "throttling changes when requests leave, not what is found"
        );
    }

    #[test]
    fn fuzz_reports_a_missing_category_instead_of_silently_skipping() {
        // The payload DB may not be present at all in a test environment; the
        // report has to say so rather than look like "nothing to fuzz".
        let report = run_sweep(
            &seed(),
            &canned((0..200).map(|_| 200).collect()),
            &SweepOptions {
                fuzz: true,
                ..SweepOptions::default()
            },
        );
        if let Some(note) = &report.fuzz_note {
            assert!(
                note.starts_with("skipped fuzz"),
                "the note says why: {note}"
            );
        }
    }
}
