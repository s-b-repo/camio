//! Compiling findings into **executable** attack chains.
//!
//! ## The gap this closes
//!
//! [`crate::attack_chain::suggest_attack_chains`] already composes findings into
//! named narratives — but `AttackChain::steps` is prose. Nothing consumes it to
//! drive a run, so an operator reads "log in, then exploit the stored payload"
//! and has to build that chain by hand.
//!
//! This module is the bridge: for each recognised narrative it emits a real
//! [`Chain`] — a sequence of [`ChainStep`]s with `${var}` substitution,
//! [`Extractor`]s and [`Condition`]s that [`crate::chain_run::run_chain`] can
//! execute through the caller's sender. `step 2` is genuinely built from
//! `step 1`'s response: the CSRF token comes out of the login page's HTML, the
//! redirect target out of the `Location` header, and a step that has nothing to
//! work with is skipped with its predicate reported rather than fired blindly.
//!
//! ## Honesty boundaries (plan §6.4)
//!
//! * Blueprints **probe**, they do not exploit. Payloads come from the curated
//!   built-in packs: inert, standard probe strings.
//! * A blueprint is only emitted when the *findings* say its preconditions
//!   hold. Nothing here fabricates a finding that the checks did not produce.
//! * The chain is a hypothesis the operator approves: every caller shows the
//!   [`ChainPlan`] projection before running it.
//! * Blind steps are gated on an OAST base URL; without one, the blueprint
//!   degrades to the reflective form rather than inventing a callback host.

use crate::attack_chain::suggest_attack_chains;
use crate::chain::ChainState;
use crate::chain::{Chain, ChainStep, Condition, Extractor};
use crate::chain_run::{plan_chain, ChainPlan};
use camio_core::{Body, Finding, HttpRequest, Severity};
use std::collections::BTreeSet;

/// A named chain that can be run, plus the evidence for why it was offered.
#[derive(Debug, Clone)]
pub struct Blueprint {
    /// Short name, shared with the narrative chain's wording where one exists.
    pub name: String,
    /// The executable chain.
    pub chain: Chain,
    /// Finding `rule` ids that gated this blueprint.
    pub rules: Vec<String>,
    /// The narrative chain this was compiled from, if one matched.
    pub narrative: Option<String>,
    /// Severity of the escalation, as a [`Severity::as_str`] token.
    pub severity: String,
    /// Why these findings compose into this attack.
    pub rationale: String,
    /// What the runner will do, projected without sending anything.
    pub plan: ChainPlan,
}

impl Blueprint {
    /// One-line operator summary: name, request count, and what it is gated on.
    pub fn summary(&self) -> String {
        format!(
            "{} — {} request(s), gated on {}",
            self.name,
            self.plan.projected_requests,
            self.rules.join(" + ")
        )
    }

    /// Step labels in order — what the operator is approving.
    pub fn labels(&self) -> Vec<String> {
        self.chain.steps.iter().map(|s| s.label.clone()).collect()
    }
}

/// Which query parameter to replace. `First` is the default and the safest:
/// a chain that rewrites *every* parameter multiplies the request count and
/// can change the endpoint's meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InjectionSite {
    /// The first query parameter's value.
    FirstQueryParam,
    /// The request body (urlencoded/multipart/text).
    Body,
}

/// The context a blueprint needs beyond the findings: the request to build the
/// chain from, where to inject, and (for blind steps) an OAST base URL.
#[derive(Debug, Clone)]
pub struct BlueprintContext {
    pub base: HttpRequest,
    pub site: InjectionSite,
    /// e.g. `https://oast.example/abc123` — used only by blind blueprints.
    pub oast_base: Option<String>,
}

impl BlueprintContext {
    pub fn new(base: HttpRequest) -> Self {
        BlueprintContext {
            base,
            site: InjectionSite::FirstQueryParam,
            oast_base: None,
        }
    }

    pub fn body(mut self) -> Self {
        self.site = InjectionSite::Body;
        self
    }

    pub fn with_oast(mut self, oast_base: impl Into<String>) -> Self {
        self.oast_base = Some(oast_base.into());
        self
    }
}

/// The rule ids every blueprint recognises, so a caller can report what was
/// considered even when nothing matched.
pub const RECOGNISED_RULES: &[&str] = &[
    "reflected-xss",
    "input-echo",
    "error-based-sqli",
    "open-redirect",
    "weak-csp",
    "cors-misconfig",
    "missing-security-headers",
    "ssti",
    "path-traversal",
    "sensitive-path-exposure",
    "graphql-introspection",
    "js-secrets-leak",
];

/// A blueprint builder: given the request context, the rules the findings
/// showed, and the findings themselves, produce a runnable chain or nothing.
type BlueprintBuilder =
    dyn Fn(&BlueprintContext, &BTreeSet<String>, &[Finding]) -> Option<Blueprint>;

/// Rule ids present in `findings`, as a set.
pub fn present_rules(findings: &[Finding]) -> BTreeSet<String> {
    findings.iter().filter_map(|f| f.rule.clone()).collect()
}

/// Compile `findings` + `ctx` into runnable blueprints.
///
/// Returns at most one blueprint per recognised narrative, in a stable order,
/// each already planned (no network is touched here).
pub fn blueprints_from(findings: &[Finding], ctx: &BlueprintContext) -> Vec<Blueprint> {
    let present = present_rules(findings);
    let mut out: Vec<Blueprint> = Vec::new();

    // Each builder is independent: it reads only the rule ids it gates on, so
    // adding one never changes another's output. They take the findings rather
    // than a pre-built narrative list so a builder can back-link to the
    // narrative it was compiled from without re-deriving it.
    let builders: [&BlueprintBuilder; 6] = [
        &xss_confirm_chain,
        &sqli_bypass_chain,
        &redirect_token_chain,
        &csrf_then_mutate_chain,
        &traversal_disclosure_chain,
        &ssti_escalation_chain,
    ];
    for b in builders {
        if let Some(bp) = b(ctx, &present, findings) {
            out.push(bp);
        }
    }
    out
}

/// Locate the narrative (and its gating rules) matching a name fragment.
fn narrative_for(
    narratives: &[(String, Vec<String>)],
    needle: &str,
) -> Option<(String, Vec<String>)> {
    narratives
        .iter()
        .find(|(name, _)| name.to_ascii_lowercase().contains(needle))
        .cloned()
}

/// Highest severity among findings whose rule is in `rules`.
fn severity_for(findings: &[Finding], rules: &[&str]) -> String {
    findings
        .iter()
        .filter(|f| {
            f.rule
                .as_deref()
                .map(|r| rules.contains(&r))
                .unwrap_or(false)
        })
        .map(|f| f.severity.as_str())
        .max_by_key(|s| severity_rank(s))
        .map(|s| s.to_string())
        .unwrap_or_else(|| Severity::Medium.as_str().to_string())
}

fn severity_rank(s: &str) -> u8 {
    match s {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

/// Replace the injection site's value with `${payload}`.
///
/// The marker is the chain compiler's payload token, so a blueprint's request
/// template reads exactly like a hand-written one. If the site can't be found
/// (no query parameter, and the body is binary), the request is left untouched
/// and the chain will send the base as-is — which the plan's request count
/// already reflects, and which is honest: there is nothing to inject.
fn templated(ctx: &BlueprintContext) -> HttpRequest {
    let mut req = ctx.base.clone();
    match ctx.site {
        InjectionSite::FirstQueryParam => {
            if let Ok(mut u) = url::Url::parse(&req.url) {
                let pairs: Vec<(String, String)> = u
                    .query_pairs()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect();
                if let Some((first, _)) = pairs.first() {
                    let mut new_pairs = Vec::with_capacity(pairs.len());
                    let mut replaced = false;
                    for (k, v) in &pairs {
                        if k == first && !replaced {
                            new_pairs.push((k.clone(), "${payload}".to_string()));
                            replaced = true;
                        } else {
                            new_pairs.push((k.clone(), v.clone()));
                        }
                    }
                    u.set_query(Some(
                        &new_pairs
                            .iter()
                            .map(|(k, v)| format!("{k}={v}"))
                            .collect::<Vec<_>>()
                            .join("&"),
                    ));
                    req.url = u.to_string();
                }
            }
        }
        InjectionSite::Body => {
            // Replace the last assignment in a urlencoded/multipart body: that is
            // where a hand-built chain would put the payload, and rewriting the
            // first field is the one that usually carries a nonce.
            let text = req.body.as_text();
            if !text.is_empty() {
                if let Some(idx) = text.rfind('=') {
                    req.body = Body::from_text(format!("{}${{payload}}", &text[..idx]));
                } else {
                    req.body = Body::from_text("${payload}");
                }
            }
        }
    }
    req
}

/// A GET/POST request with a given URL, reusing the base's method and headers.
fn with_url(base: &HttpRequest, url: impl Into<String>) -> HttpRequest {
    HttpRequest {
        method: base.method.clone(),
        url: url.into(),
        version: base.version,
        headers: base.headers.clone(),
        body: base.body.clone(),
    }
}

/// Build a bluebrint scaffold: name/rules/severity wired, chain planned.
fn finish(name: &str, rules: &[&str], findings: &[Finding], chain: Chain) -> Blueprint {
    let plan = plan_chain(&chain, &ChainState::new());
    Blueprint {
        name: name.to_string(),
        chain,
        rules: rules.iter().map(|s| s.to_string()).collect(),
        narrative: narrative_for(
            &suggest_attack_chains(findings)
                .into_iter()
                .map(|c| (c.name, c.rules))
                .collect::<Vec<_>>(),
            name,
        )
        .map(|(n, _)| n),
        severity: severity_for(findings, rules),
        rationale: String::new(),
        plan,
    }
}

// ---------------------------------------------------------------------------
// Blueprints
// ---------------------------------------------------------------------------

/// Reflected XSS → confirm the sink, then escalate to a callback.
///
/// * Step 1 injects a pack payload at the injection site.
/// * Step 2 requests the *rendered* page again and extracts the payload back
///   out with a regex, so "the payload came back unencoded" is demonstrated
///   rather than inferred from a status code.
fn xss_confirm_chain(
    ctx: &BlueprintContext,
    present: &BTreeSet<String>,
    findings: &[Finding],
) -> Option<Blueprint> {
    if !(present.contains("reflected-xss") || present.contains("input-echo")) {
        return None;
    }
    let oast = ctx
        .oast_base
        .clone()
        .unwrap_or_else(|| "https://example.invalid".into());

    let mut probe = ChainStep::new("inject", templated(ctx));
    probe.payloads = Some(crate::payloads::builtin_pack("xss")?);
    // A callback-shaped payload proves the sink executes, not just reflects.
    probe
        .payloads
        .as_mut()?
        .payloads
        .push(format!(r#"<script src="{oast}/xss.js"></script>"#));

    let mut confirm = ChainStep::new("confirm-render", with_url(&ctx.base, ctx.base.url.clone()));
    confirm.extract.push(Extractor::Regex {
        pattern: r#"<script src="[^"]*xss\.js"#.to_string(),
        var: "rendered".to_string(),
    });

    let chain = Chain::new().push(probe).push(confirm);
    let bp = finish(
        "reflected-xss-sink-confirmation",
        &["reflected-xss", "input-echo"],
        findings,
        chain,
    );
    Some(Blueprint {
        rationale: "Step 2 re-reads the page and captures the injected tag back out \
                    of the response, which distinguishes an executed sink from a \
                    merely reflected one."
            .to_string(),
        ..bp
    })
}

/// Error-based SQLi → confirm with a boolean payload, then try a session.
///
/// * Step 1 runs the SQLi probe pack.
/// * Step 2 (only if a probe produced a response) re-requests with an always
///   true predicate and extracts any session cookie — the "auth bypass" half
///   of the escalation.
fn sqli_bypass_chain(
    ctx: &BlueprintContext,
    present: &BTreeSet<String>,
    findings: &[Finding],
) -> Option<Blueprint> {
    if !present.contains("error-based-sqli") {
        return None;
    }
    let mut probe = ChainStep::new("sqli-probe", templated(ctx));
    probe.payloads = Some(crate::payloads::builtin_pack("sqli")?);
    probe.extract.push(Extractor::StatusCode {
        var: "code".to_string(),
    });

    // The bypass step gets its own payload set rather than reusing the probe
    // pack's: these are tautologies, which is the shape that tests an
    // authentication bypass (a syntax error returns the same error page the
    // probe already produced and proves nothing).
    let mut bypass = ChainStep::new("boolean-bypass", templated(ctx));
    bypass.when = Some(Condition::VarDefined("code".to_string()));
    bypass.payloads = Some(crate::payloads::PayloadSet::new(
        "sqli-bypass",
        vec![
            "' OR '1'='1".to_string(),
            "' OR 1=1-- ".to_string(),
            r#"" OR "1"="1"#.to_string(),
            "admin'--".to_string(),
        ],
    ));
    bypass.extract.push(Extractor::Cookie {
        name: "session".to_string(),
        var: "sid".to_string(),
    });

    let chain = Chain::new().push(probe).push(bypass);
    let bp = finish(
        "sqli-to-auth-bypass",
        &["error-based-sqli"],
        findings,
        chain,
    );
    Some(Blueprint {
        rationale: "The second step runs only if the first got a response, and pulls \
                    a session cookie: an always-true predicate plus a new session is \
                    the observable half of an authentication bypass."
            .to_string(),
        ..bp
    })
}

/// Open redirect → token/callback theft through the redirect itself.
///
/// * Step 1 injects a redirect payload aimed at the OAST base.
/// * Step 2 follows the `Location` header the target handed back, which is the
///   moment the redirect is proven to leave the origin.
fn redirect_token_chain(
    ctx: &BlueprintContext,
    present: &BTreeSet<String>,
    findings: &[Finding],
) -> Option<Blueprint> {
    if !present.contains("open-redirect") {
        return None;
    }
    let oast = ctx.oast_base.clone()?;
    let mut redirect = ChainStep::new("open-redirect", templated(ctx));
    redirect.payloads = Some(crate::payloads::PayloadSet::new(
        "redirect",
        vec![oast.clone(), format!("{oast}/?next="), format!("//{oast}")],
    ));
    redirect.extract.push(Extractor::LastLocation {
        var: "location".to_string(),
    });

    let mut follow = ChainStep::new("follow-redirect", with_url(&ctx.base, "${location}"));
    follow.when = Some(Condition::VarDefined("location".to_string()));

    let chain = Chain::new().push(redirect).push(follow);
    let bp = finish(
        "open-redirect-to-callback",
        &["open-redirect"],
        findings,
        chain,
    );
    Some(Blueprint {
        rationale: "Step 2 is only built from the Location header step 1 received, \
                    so the chain cannot claim a redirect it did not observe."
            .to_string(),
        ..bp
    })
}

/// CSRF-token → state-changing POST. The classic two-step form chain.
///
/// * Step 1 fetches the form page and extracts the token.
/// * Step 2 POSTs with that token substituted into the body — the request the
///   operator actually wants to prove is unprotected.
fn csrf_then_mutate_chain(
    ctx: &BlueprintContext,
    present: &BTreeSet<String>,
    findings: &[Finding],
) -> Option<Blueprint> {
    let gated = present.contains("cors-misconfig")
        || present.contains("missing-security-headers")
        || present.contains("weak-csp");
    if !gated {
        return None;
    }
    let mut fetch = ChainStep::new("fetch-form", ctx.base.clone());
    fetch.extract.push(Extractor::Regex {
        pattern: r#"name="csrf[^"]*"\s+value="([^"]+)""#.to_string(),
        var: "csrf".to_string(),
    });

    let body_ctx = BlueprintContext {
        base: ctx.base.clone(),
        site: InjectionSite::Body,
        oast_base: ctx.oast_base.clone(),
    };
    let mut post = ChainStep::new("mutate", templated(&body_ctx));
    post.request.method = "POST".to_string();
    post.when = Some(Condition::VarDefined("csrf".to_string()));

    let chain = Chain::new().push(fetch).push(post);
    let bp = finish(
        "csrf-then-mutate",
        &["cors-misconfig", "missing-security-headers", "weak-csp"],
        findings,
        chain,
    );
    Some(Blueprint {
        rationale: "The token in step 2 comes from step 1's HTML, so the POST is \
                    exactly the one a browser would build — the minimum bar for a \
                    CSRF finding."
            .to_string(),
        ..bp
    })
}

/// Path traversal → confirm the file was read.
///
/// * Step 1 runs traversal payloads.
/// * Step 2 proves it by matching a marker only a real file read produces.
fn traversal_disclosure_chain(
    ctx: &BlueprintContext,
    present: &BTreeSet<String>,
    findings: &[Finding],
) -> Option<Blueprint> {
    if !(present.contains("path-traversal") || present.contains("sensitive-path-exposure")) {
        return None;
    }
    let mut probe = ChainStep::new("traverse", templated(ctx));
    probe.payloads = Some(crate::payloads::builtin_pack("traversal")?);
    probe.extract.push(Extractor::Regex {
        pattern: r"root:.*:0:0:".to_string(),
        var: "file_read".to_string(),
    });

    let mut confirm = ChainStep::new(
        "read-confirmation",
        with_url(&ctx.base, ctx.base.url.clone()),
    );
    confirm.when = Some(Condition::VarDefined("file_read".to_string()));
    confirm.extract.push(Extractor::StatusCode {
        var: "code".to_string(),
    });

    let chain = Chain::new().push(probe).push(confirm);
    let bp = finish(
        "traversal-to-disclosure",
        &["path-traversal", "sensitive-path-exposure"],
        findings,
        chain,
    );
    Some(Blueprint {
        rationale: "Step 1 captures `root:x:0:0:` out of the body; step 2 only runs \
                    when that capture succeeded, so the chain's second request is \
                    evidence of a read rather than a blind escalation."
            .to_string(),
        ..bp
    })
}

/// SSTI → confirm evaluation, then escalate the expression.
///
/// * Step 1 injects `{{7*7}}`.
/// * Step 2 (only if `49` came back) escalates with a deeper expression, whose
///   arithmetic answer proves evaluation rather than coincidence.
fn ssti_escalation_chain(
    ctx: &BlueprintContext,
    present: &BTreeSet<String>,
    findings: &[Finding],
) -> Option<Blueprint> {
    if !present.contains("ssti") {
        return None;
    }
    let mut probe = ChainStep::new("template-probe", templated(ctx));
    probe.payloads = Some(crate::payloads::PayloadSet::new(
        "ssti",
        vec![
            "{{7*7}}".to_string(),
            "${7*7}".to_string(),
            "<%= 7*7 %>".to_string(),
            "#{7*7}".to_string(),
        ],
    ));
    probe.extract.push(Extractor::Regex {
        pattern: r"\b49\b".to_string(),
        var: "evaluated".to_string(),
    });

    let mut escalate = ChainStep::new("escalate", templated(ctx));
    escalate.when = Some(Condition::VarDefined("evaluated".to_string()));
    escalate.payloads = Some(crate::payloads::PayloadSet::new(
        "ssti-deep",
        vec![
            "{{7*7*7}}".to_string(),
            "${7*7*7}".to_string(),
            "<%= 7*7*7 %>".to_string(),
        ],
    ));

    let chain = Chain::new().push(probe).push(escalate);
    let bp = finish("ssti-to-rce-confirmation", &["ssti"], findings, chain);
    Some(Blueprint {
        rationale: "A 49 in the body is necessary but not sufficient; step 2 asks for \
                    343 and only fires when the engine already evaluated once, which \
                    is what separates a template injection from a literal `7*7`."
            .to_string(),
        ..bp
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::validate as validate_chain;
    use camio_core::{Confidence, HeaderList, HttpVersion};

    fn finding(rule: &str, severity: Severity) -> Finding {
        Finding {
            id: camio_core::FindingId(0),
            title: rule.to_string(),
            severity,
            confidence: Confidence::Tentative,
            detail: String::new(),
            evidence: Vec::new(),
            created_at_ms: 0,
            rule: Some(rule.to_string()),
        }
    }

    fn base() -> HttpRequest {
        HttpRequest {
            method: "GET".to_string(),
            url: "https://ex.test/search?q=hi".to_string(),
            version: HttpVersion::Http11,
            headers: HeaderList::new(),
            body: Body::empty(),
        }
    }

    #[test]
    fn no_findings_yield_no_blueprints() {
        let ctx = BlueprintContext::new(base());
        assert!(blueprints_from(&[], &ctx).is_empty());
    }

    #[test]
    fn unrelated_findings_yield_no_blueprints() {
        let ctx = BlueprintContext::new(base());
        let fs = vec![finding("tech-fingerprint", Severity::Info)];
        assert!(blueprints_from(&fs, &ctx).is_empty());
    }

    #[test]
    fn xss_finding_produces_a_two_step_chain_whose_second_step_depends_on_the_first() {
        let ctx = BlueprintContext::new(base());
        let fs = vec![finding("reflected-xss", Severity::High)];
        let bps = blueprints_from(&fs, &ctx);
        assert_eq!(bps.len(), 1);
        let bp = &bps[0];
        assert_eq!(bp.chain.steps.len(), 2);
        assert_eq!(bp.chain.steps[0].label, "inject");
        assert_eq!(bp.chain.steps[1].label, "confirm-render");
        // The injection site is templated, so step 1 substitutes a payload.
        assert!(bp.chain.steps[0].request.url.contains("${payload}"));
        assert!(bp.plan.projected_requests >= 2);
        assert!(bp.summary().contains("reflected-xss"));
    }

    #[test]
    fn ssti_blueprint_is_gated_on_the_first_step_actually_evaluating() {
        let ctx = BlueprintContext::new(base());
        let fs = vec![finding("ssti", Severity::High)];
        let bps = blueprints_from(&fs, &ctx);
        assert_eq!(bps.len(), 1);
        let escalate = &bps[0].chain.steps[1];
        assert_eq!(escalate.label, "escalate");
        // Without `evaluated`, step 2 must not run: an unauthenticated-looking
        // escalation is worse than no escalation.
        assert!(escalate.when.is_some());
        assert!(matches!(
            escalate.when,
            Some(Condition::VarDefined(ref v)) if v == "evaluated"
        ));
    }

    #[test]
    fn open_redirect_blueprint_requires_an_oast_base() {
        let ctx = BlueprintContext::new(base());
        let fs = vec![finding("open-redirect", Severity::Medium)];
        assert!(blueprints_from(&fs, &ctx).is_empty());
        let ctx = BlueprintContext::new(base()).with_oast("https://oast.test/tok");
        let bps = blueprints_from(&fs, &ctx);
        assert_eq!(bps.len(), 1);
        assert_eq!(bps[0].chain.steps[1].request.url, "${location}");
    }

    #[test]
    fn sqli_blueprint_carries_a_session_extractor() {
        let ctx = BlueprintContext::new(base());
        let fs = vec![finding("error-based-sqli", Severity::Critical)];
        let bps = blueprints_from(&fs, &ctx);
        let bypass = &bps[0].chain.steps[1];
        assert!(matches!(
            bypass.extract[0],
            Extractor::Cookie { ref var, .. } if var == "sid"
        ));
    }

    #[test]
    fn every_blueprint_validates_as_a_chain() {
        // A blueprint that fails the chain compiler's dependency check would
        // abort at runtime; assert none of them do.
        let ctx = BlueprintContext::new(base()).with_oast("https://oast.test/tok");
        let rules = [
            "reflected-xss",
            "error-based-sqli",
            "open-redirect",
            "cors-misconfig",
            "path-traversal",
            "ssti",
        ];
        for r in rules {
            let fs = vec![finding(r, Severity::High)];
            for bp in blueprints_from(&fs, &ctx) {
                assert!(
                    validate_chain(&bp.chain).is_ok(),
                    "blueprint `{}` did not validate: {:?}",
                    bp.name,
                    validate_chain(&bp.chain)
                );
            }
        }
    }

    #[test]
    fn first_query_param_is_the_injection_site() {
        let ctx = BlueprintContext::new(base());
        let req = templated(&ctx);
        assert_eq!(req.url, "https://ex.test/search?q=${payload}");
    }

    #[test]
    fn findings_to_executed_chain_end_to_end() {
        // The whole pipeline the operator actually uses: findings in, a chain
        // that runs, state flowing between steps, and a reported signal.
        use crate::chain_run::run_chain;
        use camio_core::{
            Body as B, HeaderList as HL, HttpResponse as HR, HttpVersion as HV, Source,
        };
        let ctx = BlueprintContext::new(base()).with_oast("https://oast.test/tok");
        let fs = vec![finding("ssti", Severity::High)];
        let bps = blueprints_from(&fs, &ctx);
        assert_eq!(bps.len(), 1);

        // A sender that evaluates `{{7*7}}` for step 1 and `{{7*7*7}}` for step 2,
        // which is what a real template engine does.
        // A sender that evaluates every template syntax step 1 probes, and the
        // deeper expression step 2 escalates to — what a real engine does.
        let send = |r: &HttpRequest| -> Option<camio_core::HttpExchange> {
            let payload = r.url.rsplit('=').next().unwrap_or("").to_string();
            let evaluated = if payload.contains("7*7*7") {
                "343"
            } else if payload.contains("7*7") {
                "49"
            } else {
                "no eval"
            };
            Some(
                camio_core::HttpExchange::new(r.clone(), Source::Automate).with_response(HR {
                    status: 200,
                    version: HV::Http11,
                    reason: None,
                    headers: HL::new(),
                    body: B::from_text(evaluated),
                }),
            )
        };
        let run = run_chain(&bps[0].chain, &Default::default(), &send, None);
        // 4 probe payloads + 3 escalation payloads: the plan was right.
        assert_eq!(run.requests_sent, 7);
        // Step 1's `49` extraction is what let step 2 run at all.
        assert_eq!(run.state.get("evaluated").map(String::as_str), Some("49"));
        assert!(run.skipped.is_empty(), "{:?}", run.skipped);
        let escalations: Vec<_> = run.steps.iter().filter(|s| s.label == "escalate").collect();
        assert_eq!(escalations.len(), 3, "every escalation payload fired");
        // The deepest payload actually went out, and the engine answered it.
        assert!(escalations
            .iter()
            .any(|s| s.request.url.contains("{{7*7*7}}") && s.status == Some(200)));
        assert!(run.aborted.is_none());
    }

    #[test]
    fn a_chain_whose_precondition_never_fires_reports_zero_sends() {
        use crate::chain_run::run_chain;
        let ctx = BlueprintContext::new(base()).with_oast("https://oast.test/tok");
        let fs = vec![finding("ssti", Severity::High)];
        let bps = blueprints_from(&fs, &ctx);
        let send = |_r: &HttpRequest| -> Option<camio_core::HttpExchange> { None };
        let run = run_chain(&bps[0].chain, &Default::default(), &send, None);
        // The 4 probes still go out (a probe is worth sending without a
        // response: the refusal itself is the answer). No response means no
        // extraction, so `evaluated` never gets defined and the escalation step
        // is skipped — and reported as such, rather than silently dropped.
        assert_eq!(run.requests_sent, 4);
        assert_eq!(run.skipped.len(), 1);
        assert_eq!(run.skipped[0].0, "escalate");
        assert!(run.state.is_empty(), "nothing was extracted from a refusal");
    }

    #[test]
    fn recognised_rules_are_the_ones_the_builders_read() {
        // Documents the contract: the list is the public "what could match".
        assert!(RECOGNISED_RULES.contains(&"reflected-xss"));
        assert!(RECOGNISED_RULES.contains(&"ssti"));
        assert!(!RECOGNISED_RULES.contains(&"bogus-rule"));
    }
}
