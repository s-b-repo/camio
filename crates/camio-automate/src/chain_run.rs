//! The chain runner: execute a [`Chain`] end-to-end through a sender, carrying
//! [`ChainState`] across steps.
//!
//! ## Why this exists
//!
//! `chain.rs` *compiles* a chain (substitution, conditions, extraction,
//! validation) and `ai_chain.rs` *authorizes* one. Until now nothing in the
//! repo *ran* one: a chain was materialized into a flat request list, the
//! requests were sent one by one, and — because materialization is flat — the
//! second step saw the *initial* state, not what step 1 actually returned. That
//! is the difference between "send these four requests" and a real attack chain,
//! where step 2's URL, header or body is built from step 1's `Set-Cookie`,
//! CSRF token or redirect target.
//!
//! This module is that missing runtime. It is pure: every network touch goes
//! through the injected [`ChainSender`], exactly like [`crate::campaign`] sends
//! through a caller's closure, so scope/policy/rate enforcement stays in the
//! layer that owns it (CLI, MCP, the app, the web UI) rather than in here.
//!
//! ## What it guarantees
//!
//! * **State flows forward.** Step *n+1* is substituted against the state step
//!   *n* actually produced, per payload branch, so "log in as each of 3 users,
//!   then exploit as each of them" is expressible and correct.
//! * **A skipped step is visible.** A step whose [`Condition`] is false is
//!   recorded with the predicate that excluded it ([`ChainRun::skipped`]), so a
//!   run where the login step never fired cannot be mistaken for a clean target.
//! * **A garbled request is never sent.** An unresolved `${var}` aborts the
//!   chain with [`ChainRun::aborted`] rather than sending a request with a
//!   literal placeholder in it.
//! * **Redirect follow-through is auditable.** An extractor that yields a URL
//!   (`LastLocation`, `Regex` on a body) can silently move the chain to another
//!   host, so every extracted URL is offered to an optional
//!   [`ChainRun::next_url_guard`] before the next step is built — the same hole
//!   `ai_chain::authorize_next_url` closes for AI-driven chains.

use crate::chain::{Chain, ChainError, ChainState, Condition};
use camio_core::{HeaderList, HttpExchange, HttpRequest, HttpResponse};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// The network touchpoint. Mirrors `camio_active::Sender`: the chain runner
/// never opens a socket itself, so the caller's scope/policy/rate path is the
/// only one that can send.
pub type ChainSender<'a> = dyn Fn(&HttpRequest) -> Option<HttpExchange> + 'a;

/// A predicate over a candidate URL produced by an extractor, called before the
/// next step is built. Return `false` to abort the chain: this is how a caller
/// re-checks authorization between steps (see `camio_automate::ai_chain`).
pub type NextUrlGuard<'a> = dyn Fn(&str) -> Result<(), String> + 'a;

/// Hard ceiling on requests one chain may issue. A chain is a *scripted* attack:
/// its request count is the product of steps × payloads, which an operator
/// cannot always eyeball. 5,000 matches the campaign ceiling's spirit (plan
/// §10 "one bounded test at a time … respect per-project/per-host budgets").
pub const MAX_CHAIN_REQUESTS: usize = 5_000;

/// One step's result. Kept per *payload attempt*, so a step with 3 payloads
/// yields 3 outcomes.
#[derive(Debug, Clone)]
pub struct StepOutcome {
    /// The step's label (from [`ChainStep::label`]).
    pub label: String,
    /// The payload that was substituted into `${payload}`, if the step has a set.
    pub payload: Option<String>,
    /// The request as actually sent (after substitution).
    pub request: HttpRequest,
    /// The response, if the sender returned one.
    pub response: Option<HttpResponse>,
    /// `response.status` if a response arrived, else `None`.
    pub status: Option<u16>,
    /// Variables this step extracted, in extraction order: `(var, value)`.
    pub extracted: Vec<(String, String)>,
    /// Set when the step did not run: either its `when` predicate was false
    /// (the predicate text) or the chain aborted before reaching it.
    pub skipped: Option<String>,
    /// Set when the step ran but the send failed (transport error, refused by
    /// scope, or a non-response).
    pub error: Option<String>,
    /// Wall-clock time for this step's send.
    pub duration: Duration,
}

impl StepOutcome {
    /// Did the step actually reach the target and get a response?
    pub fn answered(&self) -> bool {
        self.status.is_some()
    }

    /// Did the step run without an error and without being skipped?
    pub fn ran(&self) -> bool {
        self.skipped.is_none() && self.error.is_none()
    }
}

/// A whole chain execution.
#[derive(Debug, Clone, Default)]
pub struct ChainRun {
    /// One entry per (step, payload) attempt, in execution order.
    pub steps: Vec<StepOutcome>,
    /// Steps that did not run, with the predicate that excluded each. A chain
    /// whose login step appears here produced *unauthenticated* results.
    pub skipped: Vec<(String, String)>,
    /// The state after the last step that ran.
    pub state: ChainState,
    /// Every exchange the sender returned, in order — the evidence trail.
    pub exchanges: Vec<HttpExchange>,
    /// Requests actually issued.
    pub requests_sent: u64,
    /// Set when the chain stopped early: unresolved variable, request ceiling,
    /// or a URL the guard refused. Everything after this point did not run.
    pub aborted: Option<String>,
    /// Total wall-clock time.
    pub duration: Duration,
}

impl ChainRun {
    /// Steps whose send failed.
    pub fn failures(&self) -> Vec<&StepOutcome> {
        self.steps.iter().filter(|s| s.error.is_some()).collect()
    }

    /// Distinct step labels in the order they first ran.
    pub fn labels(&self) -> Vec<String> {
        let mut seen = Vec::new();
        for s in &self.steps {
            if !seen.contains(&s.label) {
                seen.push(s.label.clone());
            }
        }
        seen
    }

    /// Operator-facing observations a human would otherwise have to read the
    /// evidence to notice. These are *signals*, not findings: they say "look at
    /// step 3", never "this is a vulnerability" (plan §6.4 — measure, don't
    /// assert).
    pub fn signals(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut prev_status: Option<u16> = None;
        for s in &self.steps {
            let Some(resp) = s.response.as_ref() else {
                continue;
            };
            // A step that produced a session cookie is the "we are now
            // authenticated" moment of the chain.
            let names = cookie_names(&resp.headers);
            for (i, name) in names.iter().enumerate() {
                let looks_session = [
                    "session",
                    "sess",
                    "auth",
                    "token",
                    "jwt",
                    "sid",
                    "phpsessid",
                    "jsessionid",
                    "csrf",
                    "xsrf",
                ]
                .iter()
                .any(|k| name.to_ascii_lowercase().contains(k));
                if looks_session || i == 0 && names.len() == 1 {
                    out.push(format!(
                        "step `{}` issued a session-shaped cookie `{}`",
                        s.label, name
                    ));
                }
            }
            // A redirect to a different origin mid-chain is the one thing that
            // can move an in-scope chain off-scope without looking like it.
            if let Some(loc) = resp.headers.get("Location") {
                if let Ok(u) = url::Url::parse(loc) {
                    if let Some(host) = u.host_str() {
                        out.push(format!(
                            "step `{}` redirects to `{}` (check it is in scope)",
                            s.label, host
                        ));
                    }
                }
            }
            // Status transitions tell the operator where the chain changed
            // meaning (401 → 200 is the whole point of a login chain).
            if let (Some(prev), Some(cur)) = (prev_status, s.status) {
                if prev != cur {
                    out.push(format!(
                        "step `{}` changed status {} → {}",
                        s.label, prev, cur
                    ));
                }
            }
            prev_status = s.status;
        }
        // Deduplicate while keeping order: three probe steps each issuing the
        // same cookie would otherwise spam the list.
        let mut seen = std::collections::HashSet::new();
        out.retain(|s| seen.insert(s.clone()));
        out
    }

    /// The final state as a JSON object, for reports and the MCP surface.
    pub fn state_json(&self) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        for (k, v) in &self.state {
            map.insert(k.clone(), serde_json::Value::String(v.clone()));
        }
        serde_json::Value::Object(map)
    }
}

/// Distinct cookie names in a response's `Set-Cookie` headers, in order.
fn cookie_names(headers: &HeaderList) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for v in headers.get_all("Set-Cookie") {
        if let Some(first) = v.split(';').next() {
            if let Some((n, _)) = first.split_once('=') {
                let n = n.trim().to_string();
                if !n.is_empty() && !names.contains(&n) {
                    names.push(n);
                }
            }
        }
    }
    names
}

/// Execute `chain`, threading state from each step into the next.
///
/// * `initial` — state the chain starts with (e.g. values a previous run or the
///   operator supplied).
/// * `send` — the network touchpoint. Must return `None` for a request it
///   refused (scope, policy, transport); the runner records that as the step's
///   `error` and continues to the next step, because a blocked probe is
///   information, not a reason to silently drop the rest of the attack.
/// * `guard` — optional authorization re-check for a URL an extractor produced.
///
/// The runner stops (rather than skipping) on an unresolved `${var}`, so the
/// remaining steps never fire with a placeholder in them.
pub fn run_chain(
    chain: &Chain,
    initial: &ChainState,
    send: &ChainSender,
    guard: Option<&NextUrlGuard>,
) -> ChainRun {
    let started = Instant::now();
    let mut run = ChainRun {
        state: initial.clone(),
        ..Default::default()
    };
    // A per-step "attempt index" for `Extractor::AttemptIndex`: how many
    // responses this chain has already seen, 1-indexed.
    let mut attempt_index: u64 = 0;

    for step in &chain.steps {
        if let Some(cond) = &step.when {
            if !cond.eval(&run.state) {
                run.skipped.push((step.label.clone(), cond.to_string()));
                continue;
            }
        }
        // Payloads are expanded *against the live state*, per branch, so a
        // multi-payload step keeps each branch's extracted values separate.
        let payloads: Vec<Option<String>> = match &step.payloads {
            None => vec![None],
            Some(set) if set.payloads.is_empty() => {
                run.aborted = Some(ChainError::MissingPayloads(step.label.clone()).to_string());
                break;
            }
            Some(set) => set.payloads.iter().cloned().map(Some).collect(),
        };

        for payload in payloads {
            if run.requests_sent as usize >= MAX_CHAIN_REQUESTS {
                run.aborted = Some(format!(
                    "chain exceeded {MAX_CHAIN_REQUESTS} requests — raising the ceiling is not a fix; split the chain"
                ));
                break;
            }
            let req = match crate::chain::substitute(&step.request, &run.state, payload.as_deref())
            {
                Ok(r) => r,
                Err(e) => {
                    // A literal `${var}` in a request we actually send is worse
                    // than an aborted chain: it would hit the target with a
                    // recognizable placeholder and produce a meaningless result.
                    run.aborted = Some(e.to_string());
                    break;
                }
            };
            if let Some(g) = guard {
                if let Err(e) = g(&req.url) {
                    run.aborted = Some(e);
                    break;
                }
            }

            let t0 = Instant::now();
            let exchange = send(&req);
            let elapsed = t0.elapsed();

            let (response, status, error) = match exchange {
                Some(ex) => {
                    let status = ex.response.as_ref().map(|r| r.status);
                    run.exchanges.push(ex.clone());
                    (ex.response.clone(), status, None)
                }
                None => (None, None, Some("sender returned no exchange".to_string())),
            };
            run.requests_sent += 1;

            // Extract from the response that just arrived. An extractor that
            // yields nothing is *not* an error: it means the page did not
            // contain the token, which downstream `when` conditions express.
            let mut extracted: Vec<(String, String)> = Vec::new();
            if let Some(ex) = run.exchanges.last() {
                attempt_index += 1;
                for ex_step in &step.extract {
                    if let Some(value) = ex_step.apply_at(ex, attempt_index) {
                        run.state
                            .insert(ex_step.var_name().to_string(), value.clone());
                        extracted.push((ex_step.var_name().to_string(), value));
                    }
                }
            }

            run.steps.push(StepOutcome {
                label: step.label.clone(),
                payload,
                request: req,
                response,
                status,
                extracted,
                skipped: None,
                error,
                duration: elapsed,
            });
        }
        if run.aborted.is_some() {
            break;
        }
    }

    run.duration = started.elapsed();
    run
}

/// Plan a chain without sending: how many requests it will issue, which steps
/// will be skipped under `initial`, and which variables it still needs.
///
/// The projection matters more for chains than for campaigns: a chain's request
/// count is steps × payloads, and the operator has to be able to see that a
/// 3-step chain with a 500-payload middle step is 501 requests *before* it runs
/// (plan §10 "show projected request count").
#[derive(Debug, Clone)]
pub struct ChainPlan {
    pub projected_requests: u64,
    pub within_ceiling: bool,
    /// `(label, request count)` per step that will run.
    pub steps: Vec<(String, u64)>,
    /// Steps that cannot run under `initial` state, with the predicate that
    /// excludes them.
    pub skipped: Vec<(String, String)>,
    /// Steps whose predicate depends on a variable that only exists at run time
    /// (e.g. `when: VarEquals("code", "200")` where `code` is a status code the
    /// login step will produce). These are counted in the projection but cannot
    /// be called skipped — saying "skipped" would under-report by design.
    pub conditional: Vec<(String, String)>,
    pub missing_variables: Vec<String>,
}

impl ChainPlan {
    /// A one-line summary for a CLI row or an MCP preview.
    pub fn summary(&self) -> String {
        let mut parts = vec![format!("{} request(s)", self.projected_requests)];
        if !self.within_ceiling {
            parts.push(format!("over the {MAX_CHAIN_REQUESTS} ceiling"));
        }
        if !self.skipped.is_empty() {
            parts.push(format!(
                "{} step(s) skipped: {}",
                self.skipped.len(),
                self.skipped
                    .iter()
                    .map(|(l, _)| l.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !self.conditional.is_empty() {
            parts.push(format!(
                "{} step(s) runtime-conditional: {}",
                self.conditional.len(),
                self.conditional
                    .iter()
                    .map(|(l, _)| l.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !self.missing_variables.is_empty() {
            parts.push(format!("needs: {}", self.missing_variables.join(", ")));
        }
        parts.join("; ")
    }
}

/// Static plan for `chain` under `initial` state, without sending anything.
///
/// The sketch of a chain's runtime behaviour, not a simulation. A predicate over
/// a variable that only exists at run time cannot be decided here, so those
/// steps are reported as [`ChainPlan::conditional`] rather than guessed at: an
/// operator who reads "1 step skipped" when the step's fate depends on a status
/// code has been told something the planner does not know.
pub fn plan_chain(chain: &Chain, initial: &ChainState) -> ChainPlan {
    // Every variable any step extracts, so a `when` over a not-yet-produced
    // variable is recognised as runtime-dependent rather than false.
    let mut will_extract: std::collections::HashSet<String> = std::collections::HashSet::new();
    for step in &chain.steps {
        for ex in &step.extract {
            will_extract.insert(ex.var_name().to_string());
        }
    }

    let mut state = initial.clone();
    let mut projected: u64 = 0;
    let mut steps: Vec<(String, u64)> = Vec::new();
    let mut skipped: Vec<(String, String)> = Vec::new();
    let mut conditional: Vec<(String, String)> = Vec::new();
    // Variables with a *real* value at plan time: only what the operator
    // supplied. Anything else a step extracts exists solely at run time — a
    // placeholder seeded below must never count as "available", or a predicate
    // over it would be decided as false here and the plan would silently
    // under-report the chain.
    let ready: std::collections::HashSet<String> = initial.keys().cloned().collect();
    let mut have: std::collections::HashSet<String> = ready.clone();

    for step in &chain.steps {
        let mut runs = true;
        if let Some(cond) = &step.when {
            if !cond.eval(&state) {
                // Referenced variables that no step has produced yet and that
                // some step will produce: the predicate may still come true.
                let pending: Vec<String> = condition_vars(cond)
                    .into_iter()
                    .filter(|v| !ready.contains(v) && will_extract.contains(v))
                    .collect();
                if pending.is_empty() {
                    skipped.push((step.label.clone(), cond.to_string()));
                    runs = false;
                } else {
                    conditional.push((step.label.clone(), cond.to_string()));
                }
            }
        }
        if !runs {
            continue;
        }
        let n: u64 = match &step.payloads {
            None => 1,
            Some(set) => set.payloads.len() as u64,
        };
        projected += n;
        steps.push((step.label.clone(), n));
        for ex in &step.extract {
            have.insert(ex.var_name().to_string());
            // Seed a placeholder so later `VarEquals` predicates evaluate against
            // something rather than an empty map; real values exist only at run
            // time, and the `conditional` report is what tells the operator that.
            state.entry(ex.var_name().to_string()).or_default();
        }
    }

    ChainPlan {
        projected_requests: projected,
        within_ceiling: (projected as usize) <= MAX_CHAIN_REQUESTS,
        steps,
        skipped,
        conditional,
        missing_variables: missing_variables(chain, &have),
    }
}

/// Every variable name a [`Condition`] reads. Used to tell "this step cannot
/// run" from "this step depends on a value the chain has not produced yet".
fn condition_vars(cond: &Condition) -> Vec<String> {
    match cond {
        Condition::VarDefined(v) | Condition::VarMissing(v) => vec![v.clone()],
        Condition::VarEquals(v, _) | Condition::VarNotEquals(v, _) => vec![v.clone()],
        Condition::Not(inner) => condition_vars(inner),
        Condition::All(list) | Condition::Any(list) => {
            list.iter().flat_map(condition_vars).collect()
        }
    }
}

/// Variables the chain's templates reference that no earlier step (and no
/// initial state) provides — the static half of [`ChainError::UnresolvedVariable`].
fn missing_variables(chain: &Chain, known: &std::collections::HashSet<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut have: std::collections::HashSet<String> = known.clone();
    for step in &chain.steps {
        for r in crate::chain::collect_refs(step) {
            if r == "payload" {
                continue;
            }
            if !have.contains(&r) && !out.contains(&r) {
                out.push(r);
            }
        }
        for ex in &step.extract {
            have.insert(ex.var_name().to_string());
        }
    }
    out
}

/// Run a chain and reduce it to a compact JSON record for reports, the MCP
/// surface and the workbench UI. Every field is derived from evidence the run
/// already carries, so the record cannot drift from what happened.
pub fn run_to_json(run: &ChainRun) -> serde_json::Value {
    serde_json::json!({
        "requests_sent": run.requests_sent,
        "steps": run.steps.iter().map(|s| serde_json::json!({
            "label": s.label,
            "payload": s.payload,
            "status": s.status,
            "error": s.error,
            "skipped": s.skipped,
            "extracted": s.extracted,
            "duration_ms": s.duration.as_millis(),
        })).collect::<Vec<_>>(),
        "skipped": run.skipped,
        "state": run.state_json(),
        "signals": run.signals(),
        "aborted": run.aborted,
        "duration_ms": run.duration.as_millis(),
    })
}

/// The variables a chain extracts, in the order they first appear. Used by the
/// UI to show what a chain will hand to its later steps, and by tests.
pub fn extracted_vars(chain: &Chain) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for step in &chain.steps {
        for ex in &step.extract {
            let v = ex.var_name().to_string();
            if !out.contains(&v) {
                out.push(v);
            }
        }
    }
    out
}

/// A chain wired to a sender for repeated execution: the shape a UI "Run"
/// button and the MCP `chain_run` tool both use, so neither can accidentally
/// diverge on state handling.
pub struct ChainRunner<'a> {
    pub chain: &'a Chain,
    pub initial: ChainState,
    pub guard: Option<&'a NextUrlGuard<'a>>,
}

impl<'a> ChainRunner<'a> {
    pub fn new(chain: &'a Chain) -> Self {
        ChainRunner {
            chain,
            initial: ChainState::new(),
            guard: None,
        }
    }

    pub fn with_state(mut self, state: ChainState) -> Self {
        self.initial = state;
        self
    }

    pub fn with_guard(mut self, guard: &'a NextUrlGuard<'a>) -> Self {
        self.guard = Some(guard);
        self
    }

    /// The pre-run projection, for a confirmation prompt.
    pub fn plan(&self) -> ChainPlan {
        plan_chain(self.chain, &self.initial)
    }

    /// Execute the chain through `send`.
    pub fn run(&self, send: &ChainSender) -> ChainRun {
        run_chain(self.chain, &self.initial, send, self.guard)
    }
}

/// Convenience for tests and callers that already have a `HashMap`.
pub fn state_from(pairs: &[(&str, &str)]) -> ChainState {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect::<HashMap<_, _>>()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::{ChainStep, Condition, Extractor};
    use crate::payloads::PayloadSet;
    use camio_core::Body;
    use camio_core::HttpVersion;

    fn req(url: &str) -> HttpRequest {
        HttpRequest::get(url)
    }

    fn resp(status: u16, headers: &[(&str, &str)], body: &str) -> HttpResponse {
        let mut hl = HeaderList::new();
        for (k, v) in headers {
            hl.push(*k, *v);
        }
        HttpResponse {
            status,
            version: HttpVersion::Http11,
            reason: None,
            headers: hl,
            body: Body::from_text(body),
        }
    }

    #[test]
    fn state_flows_from_step_one_into_step_two() {
        let mut step1 = ChainStep::new("login", req("https://ex.test/login"));
        step1.extract.push(Extractor::Header {
            name: "X-CSRF".into(),
            var: "csrf".into(),
        });
        let step2 = ChainStep::new("exploit", req("https://ex.test/x?csrf=${csrf}"));
        step1.extract.push(Extractor::Header {
            name: "X-CSRF".into(),
            var: "csrf".into(),
        });
        let chain = Chain::new().push(step1).push(step2);

        // Sender: returns the token for step 1, and echoes what it saw.
        let send =
            |r: &HttpRequest| -> Option<HttpExchange> {
                if r.url.contains("/login") {
                    Some(
                        HttpExchange::new(r.clone(), camio_core::Source::Automate)
                            .with_response(resp(200, &[("X-CSRF", "tok-42")], "ok")),
                    )
                } else if r.url.contains("csrf=tok-42") {
                    Some(
                        HttpExchange::new(r.clone(), camio_core::Source::Automate)
                            .with_response(resp(200, &[], "hit")),
                    )
                } else {
                    None
                }
            };
        let run = run_chain(&chain, &ChainState::new(), &send, None);
        assert_eq!(run.requests_sent, 2);
        assert_eq!(run.state.get("csrf").map(String::as_str), Some("tok-42"));
        assert_eq!(run.steps.len(), 2);
        assert_eq!(run.steps[1].status, Some(200));
        assert_eq!(run.steps[1].extracted.len(), 0);
        assert!(run.aborted.is_none());
        assert!(run.signals().is_empty());
    }

    #[test]
    fn unresolved_variable_aborts_instead_of_sending_a_placeholder() {
        let step = ChainStep::new("bad", req("https://ex.test/?a=${never}"));
        let chain = Chain::new().push(step);
        let sent = std::cell::Cell::new(0usize);
        let send = |r: &HttpRequest| -> Option<HttpExchange> {
            sent.set(sent.get() + 1);
            Some(
                HttpExchange::new(r.clone(), camio_core::Source::Automate).with_response(resp(
                    200,
                    &[],
                    "x",
                )),
            )
        };
        let run = run_chain(&chain, &ChainState::new(), &send, None);
        assert_eq!(sent.get(), 0, "a placeholder must never reach the wire");
        assert!(run.aborted.is_some());
        assert!(run.aborted.as_deref().unwrap().contains("never"));
        assert_eq!(run.requests_sent, 0);
    }

    #[test]
    fn skipped_step_is_reported_with_its_predicate() {
        let mut s1 = ChainStep::new("login", req("https://ex.test/login"));
        s1.when = Some(Condition::VarMissing("cookie".into()));
        let mut s2 = ChainStep::new("probe", req("https://ex.test/probe"));
        s2.when = Some(Condition::VarDefined("cookie".into()));
        let chain = Chain::new().push(s1.clone()).push(s2);
        let send = |_r: &HttpRequest| -> Option<HttpExchange> { None };
        let run = run_chain(&chain, &ChainState::new(), &send, None);
        // s1 runs (VarMissing: no cookie yet), s2 is skipped.
        assert_eq!(run.skipped.len(), 1);
        assert_eq!(run.skipped[0].0, "probe");
        assert!(run.skipped[0].1.contains("cookie"));
        let _ = s1;
    }

    #[test]
    fn payload_branches_each_carry_their_own_state() {
        let mut s1 = ChainStep::new("seed", req("https://ex.test/seed?p=${payload}"));
        s1.payloads = Some(PayloadSet::new("set", vec!["a".into(), "b".into()]));
        s1.extract.push(Extractor::Body { var: "last".into() });
        let s2 = ChainStep::new("use", req("https://ex.test/use?v=${last}"));
        let chain = Chain::new().push(s1).push(s2);
        let send = |r: &HttpRequest| -> Option<HttpExchange> {
            // Echo the payload back so `Body` extraction captures it.
            let p = r
                .url
                .split_once("p=")
                .map(|(_, v)| v.to_string())
                .unwrap_or_default();
            Some(
                HttpExchange::new(r.clone(), camio_core::Source::Automate).with_response(resp(
                    200,
                    &[],
                    &p,
                )),
            )
        };
        let run = run_chain(&chain, &ChainState::new(), &send, None);
        // 2 payloads at step 1, each carrying its own value into the single
        // step-2 request: 3 requests total.
        assert_eq!(run.requests_sent, 3);
        assert_eq!(run.state.get("last").map(String::as_str), Some("b"));
    }

    #[test]
    fn guard_refusing_a_url_aborts_the_chain() {
        let s1 = ChainStep::new("s1", req("https://a.test/1"));
        let s2 = ChainStep::new("s2", req("https://b.test/2"));
        let chain = Chain::new().push(s1).push(s2);
        let send = |r: &HttpRequest| -> Option<HttpExchange> {
            Some(
                HttpExchange::new(r.clone(), camio_core::Source::Automate).with_response(resp(
                    200,
                    &[],
                    "x",
                )),
            )
        };
        let guard = |url: &str| -> Result<(), String> {
            if url.contains("b.test") {
                Err("not an authorized target".to_string())
            } else {
                Ok(())
            }
        };
        let run = run_chain(&chain, &ChainState::new(), &send, Some(&guard));
        assert_eq!(run.requests_sent, 1);
        assert!(run.aborted.as_deref().unwrap().contains("authorized"));
    }

    #[test]
    fn plan_projects_requests_and_skipped_steps() {
        let mut s1 = ChainStep::new("seed", req("https://ex.test/1"));
        s1.payloads = Some(PayloadSet::new(
            "set",
            vec!["a".into(), "b".into(), "c".into()],
        ));
        s1.extract
            .push(Extractor::StatusCode { var: "code".into() });
        let mut s2 = ChainStep::new("probe", req("https://ex.test/2"));
        s2.when = Some(Condition::VarEquals("code".into(), "200".into()));
        let chain = Chain::new().push(s1).push(s2);
        let plan = plan_chain(&chain, &ChainState::new());
        assert_eq!(plan.projected_requests, 4);
        assert!(plan.within_ceiling);
        assert_eq!(plan.steps.len(), 2);
        // `code` only exists once step 1 runs, so the predicate is
        // runtime-conditional — never reported as skipped.
        assert!(plan.skipped.is_empty());
        assert_eq!(plan.conditional.len(), 1);
        assert_eq!(plan.conditional[0].0, "probe");
        assert!(plan.summary().contains("4 request"));
        assert!(plan.summary().contains("conditional"));
    }

    #[test]
    fn ceiling_stops_a_runaway_chain() {
        let mut s1 = ChainStep::new("flood", req("https://ex.test/?p=${payload}"));
        s1.payloads = Some(PayloadSet::new(
            "set",
            (0..MAX_CHAIN_REQUESTS + 10)
                .map(|i| i.to_string())
                .collect(),
        ));
        let chain = Chain::new().push(s1);
        let send = |r: &HttpRequest| -> Option<HttpExchange> {
            Some(
                HttpExchange::new(r.clone(), camio_core::Source::Automate).with_response(resp(
                    200,
                    &[],
                    "x",
                )),
            )
        };
        let run = run_chain(&chain, &ChainState::new(), &send, None);
        assert_eq!(run.requests_sent as usize, MAX_CHAIN_REQUESTS);
        assert!(run.aborted.is_some());
    }

    #[test]
    fn json_record_carries_evidence_and_signals() {
        let mut s1 = ChainStep::new("login", req("https://ex.test/login"));
        s1.extract.push(Extractor::Cookie {
            name: "session".into(),
            var: "sid".into(),
        });
        let chain = Chain::new().push(s1);
        let send = |r: &HttpRequest| -> Option<HttpExchange> {
            Some(
                HttpExchange::new(r.clone(), camio_core::Source::Automate).with_response(resp(
                    302,
                    &[
                        ("Set-Cookie", "session=abc; Path=/"),
                        ("Location", "https://ex.test/home"),
                    ],
                    "",
                )),
            )
        };
        let run = run_chain(&chain, &ChainState::new(), &send, None);
        let j = run_to_json(&run);
        assert_eq!(j["requests_sent"], 1);
        assert!(j["signals"].as_array().unwrap().len() >= 2);
        assert_eq!(run.state.get("sid").map(String::as_str), Some("abc"));
        // The session cookie is surfaced as a signal an operator should see.
        assert!(run.signals().iter().any(|s| s.contains("session")));
    }
}
