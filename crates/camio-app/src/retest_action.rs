//! Retest action on the findings surface (plan §F14: "Findings triage,
//! cross-run/tool correlation, notes, retest, reports").
//!
//! The retest *flow* already exists in this crate — [`super::offensive`] runs the
//! whole thing for the Retest surface: it replays a finding's evidence request
//! through the fingerprint-matched engine, re-runs the active and passive checks
//! over the fresh response, and reports STILL-PRESENT versus not-reproduced,
//! matching on the stable `rule` id with a title fallback. It is fully gated
//! (ACTIVE class, scope re-checked on every probe, confirmation required) and
//! writes an audit row, exactly as `camio retest` does (the CLI's `retest_cmd`
//! is the specification this crate follows; the two keep the same wording).
//!
//! §3.1 names the residual precisely: "a GUI retest button (see F24)". This
//! module closes it for the findings surface — the list an operator is already
//! looking at when they decide a finding needs re-checking — and it does so by
//! *driving the existing flow*, not a second implementation of it. There is
//! therefore exactly one retest path in the app, and it is the one that has been
//! verified end-to-end.
//!
//! What is new here is the decision layer: which finding is being retested, and
//! whether it *can* be. A finding with no evidence exchange has nothing to
//! replay, so the button says so before a request is built rather than failing
//! halfway through a run. Those checks are pure functions over [`camio_core::Finding`]
//! and the store, so they are unit-tested without a transport.

use super::Output;
use camio_core::Finding;
use camio_store::{FindingStatus, Store};

/// The resolved plan for a retest: which finding, what to replay, and how the
/// result will be reported. Everything the run needs, gathered before any
/// traffic is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetestPlan {
    /// The finding being retested.
    pub finding_id: i64,
    /// The label the run reports (the stable rule id, or the title for findings
    /// that predate rule provenance).
    pub label: String,
    /// The exchange whose request is replayed as the evidence.
    pub evidence: camio_core::ExchangeId,
    /// The method of the replayed request.
    pub method: String,
    /// The URL of the replayed request.
    pub url: String,
}

/// Whether a finding can be retested at all.
///
/// A finding carries its evidence exchanges; a retest replays the *first* one
/// (the same one the CLI uses). With no evidence there is nothing to replay, and
/// no amount of checking will produce a fresh response — so this is a plain
/// "cannot", reported to the operator rather than attempted.
pub fn retestable(finding: &Finding) -> bool {
    !finding.evidence.is_empty()
}

/// The label a retest reports: its stable rule id, or the title for older
/// findings that predate rule provenance.
pub fn finding_label(finding: &Finding) -> &str {
    finding.rule.as_deref().unwrap_or(&finding.title)
}

/// Resolve a finding into a retest plan, or say why it cannot be retested.
///
/// This mirrors the CLI's pure steps: find the finding by id, take its first
/// evidence exchange, and read that exchange's stored request. Every failure is
/// a distinct, named one, because "retest failed" would leave the operator
/// guessing whether the id, the evidence, or the request went missing.
pub fn plan_retest(store: &Store, finding_id: i64) -> Result<RetestPlan, String> {
    let finding = store
        .list_findings()
        .map_err(|e| camio_core::error_text(&*e))?
        .into_iter()
        .find(|f| f.id.0 == finding_id)
        .ok_or_else(|| format!("no finding #{finding_id} in this workspace"))?;
    if !retestable(&finding) {
        return Err(format!(
            "finding #{finding_id} has no evidence exchange to replay"
        ));
    }
    let evidence = *finding
        .evidence
        .first()
        .unwrap_or(&camio_core::ExchangeId(0));
    let origin = store
        .get(evidence)
        .map_err(|e| camio_core::error_text(&*e))?
        .ok_or_else(|| format!("evidence exchange #{} is no longer stored", evidence.0))?;
    Ok(RetestPlan {
        finding_id: finding.id.0,
        label: finding_label(&finding).to_string(),
        evidence,
        method: origin.request.method.clone(),
        url: origin.request.url.clone(),
    })
}

/// The status a retest writes when the operator asked for the result to be
/// marked: `confirmed` while the issue still fires, `fixed` once it does not.
/// The same mapping the CLI's `--mark` flag uses.
pub fn status_for(reproduced: bool) -> FindingStatus {
    if reproduced {
        FindingStatus::Confirmed
    } else {
        FindingStatus::Fixed
    }
}

/// Does the same issue reappear? Prefer the stable rule id; fall back to the
/// title for findings that predate rule provenance. This is the CLI's matching
/// rule, so a retest run from the GUI and one from the terminal classify
/// identically.
pub fn still_present(finding: &Finding, reproduced: &[Finding]) -> bool {
    reproduced.iter().any(|f| match (&finding.rule, &f.rule) {
        (Some(orig), Some(now)) => orig == now,
        _ => f.title == finding.title,
    })
}

/// What the panel tells the operator before the run sends anything: the replay
/// plan in one line, which is also the confirmation prompt (the CLI's
/// `--confirm` gate, spelled out).
pub fn preview_text(plan: &RetestPlan) -> String {
    format!(
        "retest finding #{} ({}) would replay {} {} (evidence exchange #{}) \
         and re-run the checks",
        plan.finding_id, plan.label, plan.method, plan.url, plan.evidence.0
    )
}

impl super::CamioApp {
    /// Retest one stored finding from the findings list.
    ///
    /// The pre-check is pure ([`plan_retest`], one store read); the run itself is
    /// the app's existing one flow, so this is a *button* over a verified path
    /// rather than a second implementation. The flow resolves the finding again
    /// itself — the pre-check exists so the operator gets a targeted reason
    /// ("no evidence exchange to replay") *before* the scope/policy gate is
    /// engaged, not to save it.
    ///
    /// `mark` asks the flow to set the finding's status from the result, which is
    /// the GUI equivalent of `camio retest --mark`.
    pub(super) fn retest_finding(&mut self, finding_id: i64, mark: bool) {
        if let Err(error) = self
            .open()
            .and_then(|store| plan_retest(&store, finding_id))
        {
            self.out = Output::Error(error);
            return;
        }
        // Hand the finding to the flow's own state and run it: the flow reads the
        // id and the mark flag from the pane, exactly as if the operator had
        // typed them on the Retest surface. The caller already clicked "Send retest"
        // in the preview prompt, so this invocation is explicitly confirmed.
        self.offensive.retest_id = finding_id.to_string();
        self.offensive.retest_mark = mark;
        self.run_retest_confirmed(true);
    }

    /// Resolve the replay a retest would make, for the confirmation step.
    ///
    /// This is the GUI shape of the CLI's preview: the operator sees exactly
    /// which request is about to be replayed before anything is sent. A finding
    /// that cannot be retested fails here, before the dialog is offered.
    pub(super) fn prepare_retest(&mut self, finding_id: i64) -> Result<String, String> {
        let plan = self
            .open()
            .and_then(|store| plan_retest(&store, finding_id))?;
        Ok(preview_text(&plan))
    }
}

/// Parse a finding id out of a text box, naming the box that was wrong.
///
/// Shared with the retest flow's own pane, so both surfaces accept the same
/// spellings and refuse the same ones.
pub fn parse_finding_id(raw: &str) -> Result<i64, String> {
    raw.trim().parse::<i64>().map_err(|_| {
        format!(
            "`{}` is not a finding id — reload the list and copy one",
            raw.trim()
        )
    })
}

/// The finding id a review row refers to, as the findings list renders it.
pub fn review_id(finding: &camio_store::FindingReview) -> i64 {
    finding.finding.id.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use camio_core::{Confidence, ExchangeId, HttpExchange, HttpRequest, Severity, Source};

    fn open_store() -> Store {
        Store::open_in_memory().unwrap()
    }

    /// A stored exchange whose request has a body, so a retest has something to
    /// replay.
    fn exchange(url: &str) -> HttpExchange {
        let mut req = HttpRequest::get(url);
        req.body = camio_core::Body::from_text("q=1");
        HttpExchange::new(req, Source::Scanner)
    }

    fn finding(rule: Option<&str>, title: &str, evidence: Vec<ExchangeId>) -> Finding {
        Finding {
            id: camio_core::FindingId(0),
            title: title.to_string(),
            severity: Severity::High,
            confidence: Confidence::Firm,
            detail: "detail".to_string(),
            evidence,
            created_at_ms: 1,
            rule: rule.map(str::to_string),
        }
    }

    #[test]
    fn a_finding_with_evidence_can_be_retested_and_one_without_cannot() {
        let with = finding(Some("reflected-xss"), "XSS", vec![ExchangeId(3)]);
        assert!(retestable(&with));
        let without = finding(Some("reflected-xss"), "XSS", Vec::new());
        assert!(!retestable(&without));
        // The label prefers the stable rule id.
        assert_eq!(finding_label(&with), "reflected-xss");
        // …and falls back to the title for older findings.
        let legacy = finding(None, "Reflected XSS", vec![ExchangeId(1)]);
        assert_eq!(finding_label(&legacy), "Reflected XSS");
    }

    #[test]
    fn a_plan_names_the_replayed_request() {
        let mut store = open_store();
        // The store needs a real row for the evidence to resolve.
        let id = store.insert(&exchange("https://x.test/search")).unwrap();
        let f = finding(Some("reflected-xss"), "XSS", vec![id]);
        // `insert_finding` assigns the row id and returns it; the in-memory
        // finding's own id is still 0 until then.
        let finding_id = store.insert_finding(&f).unwrap();
        let plan = plan_retest(&store, finding_id.0).unwrap();
        assert_eq!(plan.method, "GET");
        assert_eq!(plan.url, "https://x.test/search");
        assert_eq!(plan.evidence, id);
        assert_eq!(plan.label, "reflected-xss");
        assert!(preview_text(&plan).contains("replay GET https://x.test/search"));
        assert!(preview_text(&plan).contains(&format!("finding #{}", plan.finding_id)));
        assert!(preview_text(&plan).contains(&format!("evidence exchange #{}", plan.evidence.0)));
    }

    #[test]
    fn a_missing_finding_or_evidence_is_a_named_failure() {
        let mut store = open_store();
        assert!(plan_retest(&store, 42)
            .unwrap_err()
            .contains("no finding #42"));
        // A finding with no evidence cannot be replayed.
        let mut f = finding(Some("open-redirect"), "Redirect", Vec::new());
        f.id = store.insert_finding(&f).unwrap();
        assert!(plan_retest(&store, f.id.0)
            .unwrap_err()
            .contains("no evidence exchange"));
        // An evidence row that is no longer stored is reported as gone, not as a
        // panic or an empty request.
        f.evidence = vec![ExchangeId(9999)];
        let gone = store.insert_finding(&f).unwrap();
        assert!(plan_retest(&store, gone.0)
            .unwrap_err()
            .contains("no longer stored"));
    }

    #[test]
    fn the_outcome_of_a_retest_maps_to_the_status_it_writes() {
        // Present → confirmed; not reproduced → fixed. The CLI's `--mark`
        // mapping, so a run from either front end triages identically.
        assert_eq!(status_for(true), FindingStatus::Confirmed);
        assert_eq!(status_for(false), FindingStatus::Fixed);
    }

    #[test]
    fn the_same_issue_is_matched_on_the_rule_id_with_a_title_fallback() {
        let original = finding(Some("reflected-xss"), "Reflected XSS", vec![ExchangeId(1)]);
        // A differently-titled finding from the same check still reproduces it.
        let reproduced = [
            finding(Some("reflected-xss"), "other title", vec![]),
            finding(Some("open-redirect"), "Redirect", vec![]),
        ];
        assert!(still_present(&original, &reproduced));
        // A different rule is not the same finding.
        assert!(!still_present(
            &original,
            &[finding(Some("open-redirect"), "Redirect", vec![])]
        ));
        // Findings that predate rule provenance fall back to the title.
        let legacy = finding(None, "Reflected XSS", vec![]);
        assert!(still_present(
            &legacy,
            &[finding(None, "Reflected XSS", vec![])]
        ));
        assert!(!still_present(&legacy, &[finding(None, "Other", vec![])]));
    }

    #[test]
    fn a_finding_id_parses_or_names_the_box_that_was_wrong() {
        assert_eq!(parse_finding_id(" 42 ").unwrap(), 42);
        assert!(parse_finding_id("")
            .unwrap_err()
            .contains("not a finding id"));
        assert!(parse_finding_id("abc")
            .unwrap_err()
            .contains("not a finding id"));
        assert_eq!(parse_finding_id("-1").unwrap(), -1);
    }

    #[test]
    fn a_review_row_carries_the_finding_id() {
        let review = camio_store::FindingReview {
            finding: finding(Some("xss"), "XSS", vec![]),
            state: camio_store::ReviewState::Open,
            note: String::new(),
            last_seen_at_ms: 1,
        };
        assert_eq!(review_id(&review), 0);
        // A stored finding carries its id, which is what the button hands to the
        // flow.
        let mut store = open_store();
        let id = store
            .insert_finding(&finding(Some("xss"), "XSS", vec![]))
            .unwrap();
        assert_eq!(id.0, store.list_findings().unwrap()[0].id.0);
    }

    /// A retest against a temp-file DB (the same pattern the app's task-sink
    /// test uses) proves the plan path works on a real SQLite file, not only an
    /// in-memory one.
    #[test]
    fn the_retest_plan_resolves_against_a_temp_file_db() {
        let dir = std::env::temp_dir().join(format!("camio-retest-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("workspace.db");
        let _ = std::fs::remove_file(&db);
        let mut store = Store::open(&db).unwrap();
        let evidence = store.insert(&exchange("https://x.test/item")).unwrap();
        let mut f = finding(Some("ssti"), "SSTI", vec![evidence]);
        f.id = store.insert_finding(&f).unwrap();
        let plan = plan_retest(&store, f.id.0).unwrap();
        assert_eq!(plan.url, "https://x.test/item");
        // A reopen sees the same finding and evidence.
        drop(store);
        let reopened = Store::open(&db).unwrap();
        let again = plan_retest(&reopened, f.id.0).unwrap();
        assert_eq!(again, plan);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
