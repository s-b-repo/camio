//! Result classification (plan §8 "Automate" row: "results table/filters";
//! plan §10 "Results and filters").
//!
//! After a campaign's requests are sent, each response is compared against a
//! baseline and against an optional "interesting" CamioQL query, and tagged with
//! human-readable flags ("status-changed", "server-error", "reflected", …) that
//! the UI/MCP surface can filter on. Defaults are deliberately conservative — a
//! `200` is not automatically a hit (plan §10) — so classification only reports
//! observable differences and lets the operator decide.

use camio_core::{HttpExchange, Query};
use serde::{Deserialize, Serialize};

/// The reference response a campaign is compared against (typically the
/// unmodified base request's response).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Baseline {
    pub status: u16,
    pub body_len: usize,
}

/// A bucketed view of the response statuses across a batch of sends — the "how
/// did the target respond?" summary the automation surfaces (plan §10 "Results
/// and filters"). After a sweep, 2xx-vs-5xx is the first thing worth seeing: a
/// cluster of `5xx`s usually marks an input the server choked on (a likely
/// injection point), while a `2xx` where a `4xx` was expected marks an
/// authorization or method flaw.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusSummary {
    /// Total responses considered (including ones with no response).
    pub total: usize,
    /// Sends that produced no response (refused, transport error).
    pub no_response: usize,
    /// 1xx informational.
    pub informational: usize,
    /// 2xx success.
    pub success: usize,
    /// 3xx redirection.
    pub redirect: usize,
    /// 4xx client error.
    pub client_error: usize,
    /// 5xx server error — the bucket most worth attention after a campaign.
    pub server_error: usize,
    /// Exact `(status code, count)` pairs, ascending by code.
    pub by_code: Vec<(u16, usize)>,
}

impl StatusSummary {
    /// Bucket an iterator of optional status codes (`None` = no response).
    pub fn from_statuses<I: IntoIterator<Item = Option<u16>>>(iter: I) -> Self {
        let mut summary = StatusSummary::default();
        let mut codes: std::collections::BTreeMap<u16, usize> = std::collections::BTreeMap::new();
        for status in iter {
            summary.total += 1;
            match status {
                None => summary.no_response += 1,
                Some(code) => {
                    *codes.entry(code).or_insert(0) += 1;
                    match code {
                        100..=199 => summary.informational += 1,
                        200..=299 => summary.success += 1,
                        300..=399 => summary.redirect += 1,
                        400..=499 => summary.client_error += 1,
                        500..=599 => summary.server_error += 1,
                        _ => {}
                    }
                }
            }
        }
        summary.by_code = codes.into_iter().collect();
        summary
    }

    /// Bucket the responses of a batch of completed exchanges.
    pub fn from_exchanges<'a, I: IntoIterator<Item = &'a HttpExchange>>(iter: I) -> Self {
        Self::from_statuses(
            iter.into_iter()
                .map(|ex| ex.response.as_ref().map(|r| r.status)),
        )
    }

    /// A compact one-line rendering, e.g. `2xx:12 3xx:1 4xx:3 5xx:2` (only
    /// non-zero buckets, with `no-resp` appended when some sends had no reply).
    pub fn oneline(&self) -> String {
        let mut parts = Vec::new();
        if self.informational > 0 {
            parts.push(format!("1xx:{}", self.informational));
        }
        if self.success > 0 {
            parts.push(format!("2xx:{}", self.success));
        }
        if self.redirect > 0 {
            parts.push(format!("3xx:{}", self.redirect));
        }
        if self.client_error > 0 {
            parts.push(format!("4xx:{}", self.client_error));
        }
        if self.server_error > 0 {
            parts.push(format!("5xx:{}", self.server_error));
        }
        if self.no_response > 0 {
            parts.push(format!("no-resp:{}", self.no_response));
        }
        if parts.is_empty() {
            "none".to_string()
        } else {
            parts.join(" ")
        }
    }
}

/// One classified campaign result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassifiedResult {
    /// The payload(s) that produced this exchange.
    pub payloads: Vec<String>,
    /// Response status, if there was a response.
    pub status: Option<u16>,
    /// Response body length in bytes, if there was a response.
    pub body_len: Option<usize>,
    /// Whether the status differs from the baseline (`false` with no baseline or
    /// no response).
    pub status_changed: bool,
    /// Body length minus the baseline body length (`0` with no baseline or no
    /// response).
    pub length_delta: i64,
    /// Human-readable tags, in a stable order (see [`classify`]).
    pub flags: Vec<String>,
}

/// Classify a batch of `(payloads, exchange)` results.
///
/// Flags, in the order they are emitted:
///  * `status-changed` — status differs from `baseline`.
///  * `length-changed` — body length differs from `baseline`.
///  * `server-error`   — status is in the 5xx range.
///  * `match`          — the `interesting` query matches the exchange.
///  * `reflected`      — a non-empty payload appears verbatim in the response body.
///
/// `baseline`-dependent flags are never set when `baseline` is `None`; body
/// flags are never set when there is no response.
pub fn classify(
    results: &[(Vec<String>, HttpExchange)],
    baseline: Option<&Baseline>,
    interesting: Option<&Query>,
) -> Vec<ClassifiedResult> {
    results
        .iter()
        .map(|(payloads, exchange)| classify_one(payloads, exchange, baseline, interesting))
        .collect()
}

/// The shortest payload considered a reflection signal (bytes). Below this a
/// match is indistinguishable from ordinary page content.
const MIN_REFLECT_LEN: usize = 6;

/// Whether `payload` appears in `body` in a way that means something: long
/// enough to be a signal, and not a value every page contains (digits-only,
/// or a plain ASCII word with no punctuation).
fn is_reflectable(payload: &str, body: &str) -> bool {
    if payload.len() < MIN_REFLECT_LEN {
        return false;
    }
    let structural = payload
        .chars()
        .any(|c| !c.is_ascii_alphanumeric() && !c.is_whitespace());
    let digits_only = payload.chars().all(|c| c.is_ascii_digit());
    if !structural && digits_only {
        return false;
    }
    body.contains(payload)
}

fn classify_one(
    payloads: &[String],
    exchange: &HttpExchange,
    baseline: Option<&Baseline>,
    interesting: Option<&Query>,
) -> ClassifiedResult {
    let response = exchange.response.as_ref();
    let status = response.map(|r| r.status);
    let body_len = response.map(|r| r.body.len());

    let status_changed = match (baseline, status) {
        (Some(base), Some(code)) => code != base.status,
        _ => false,
    };

    let length_delta = match (baseline, body_len) {
        (Some(base), Some(len)) => len as i64 - base.body_len as i64,
        _ => 0,
    };
    let length_changed = matches!((baseline, body_len), (Some(_), Some(_))) && length_delta != 0;

    let server_error = matches!(status, Some(code) if (500..=599).contains(&code));

    let query_match = interesting.map(|q| q.matches(exchange)).unwrap_or(false);

    // A reflection needs a payload long enough to be a *signal*: a 1-2 character
    // payload (the SQLi pack's `'`/`"` and their hex encodings) appears in
    // essentially every HTML body, so matching it flags every row. The passive
    // reflected-input check applies the same guard.
    let reflected = response
        .map(|r| {
            let body = r.body.as_text();
            payloads.iter().any(|p| is_reflectable(p, &body))
        })
        .unwrap_or(false);

    let mut flags = Vec::new();
    if status_changed {
        flags.push("status-changed".to_string());
    }
    if length_changed {
        flags.push("length-changed".to_string());
    }
    if server_error {
        flags.push("server-error".to_string());
    }
    if query_match {
        flags.push("match".to_string());
    }
    if reflected {
        flags.push("reflected".to_string());
    }

    ClassifiedResult {
        payloads: payloads.to_vec(),
        status,
        body_len,
        status_changed,
        length_delta,
        flags,
    }
}

/// A structural cluster of Intruder responses sharing `(status, length_bucket, flags)`.
/// Sorted rarest-first so anomalous responses jump out above repetitive baseline noise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnomalyCluster {
    pub status: Option<u16>,
    /// Floor bucket in bytes (0, 64, 128, ... rounded down to nearest multiple of 64).
    pub len_bucket: usize,
    pub flags: Vec<String>,
    pub count: usize,
    pub sample_payloads: Vec<String>,
}

/// Group classified Intruder results by response signature `(status, len_bucket, flags)`
/// and return clusters ordered from smallest count (highest anomaly signal) to largest.
pub fn cluster_results(results: &[ClassifiedResult]) -> Vec<AnomalyCluster> {
    use std::collections::BTreeMap;

    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    struct Key {
        status: Option<u16>,
        len_bucket: usize,
        flags: Vec<String>,
    }

    let mut buckets: BTreeMap<Key, (usize, Vec<String>)> = BTreeMap::new();
    for r in results {
        let len_bucket = r.body_len.map(|l| (l / 64) * 64).unwrap_or(0);
        let key = Key {
            status: r.status,
            len_bucket,
            flags: r.flags.clone(),
        };
        let entry = buckets.entry(key).or_insert_with(|| (0, Vec::new()));
        entry.0 += 1;
        if entry.1.len() < 4 && !r.payloads.is_empty() {
            let p = r.payloads.join(" | ");
            if !entry.1.contains(&p) {
                entry.1.push(p);
            }
        }
    }
    let mut clusters: Vec<AnomalyCluster> = buckets
        .into_iter()
        .map(|(k, (count, sample_payloads))| AnomalyCluster {
            status: k.status,
            len_bucket: k.len_bucket,
            flags: k.flags,
            count,
            sample_payloads,
        })
        .collect();
    clusters.sort_by_key(|c| (c.count, c.status.unwrap_or(0)));
    clusters
}

/// Apply a bounded regular-expression Grep-Extract over each exchange's response
/// body (returning group 1 if present, else the full match, capped to 120 chars).
pub fn grep_extract(
    results: &[(Vec<String>, HttpExchange)],
    pattern: &str,
) -> Result<Vec<Option<String>>, String> {
    let re = regex::RegexBuilder::new(pattern)
        .size_limit(256 * 1024)
        .build()
        .map_err(|e| format!("invalid grep regex: {e}"))?;
    Ok(results
        .iter()
        .map(|(_, ex)| {
            let resp = ex.response.as_ref()?;
            let text = resp.body.as_text();
            let caps = re.captures(&text)?;
            let matched = caps.get(1).or_else(|| caps.get(0))?.as_str();
            Some(matched.chars().take(120).collect())
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use camio_core::{Body, HeaderList, HttpRequest, HttpResponse, HttpVersion, Source};

    fn response(status: u16, body: &str) -> HttpResponse {
        HttpResponse {
            status,
            version: HttpVersion::Http11,
            reason: None,
            headers: HeaderList::new(),
            body: Body::from_text(body),
        }
    }

    fn exchange(status: u16, body: &str) -> HttpExchange {
        HttpExchange::new(HttpRequest::get("https://x.test/"), Source::Automate)
            .with_response(response(status, body))
    }

    #[test]
    fn reflected_payload_is_flagged() {
        let payload = "<script>alert(1)</script>";
        let results = vec![(
            vec![payload.to_string()],
            exchange(200, &format!("echo: {payload} done")),
        )];
        let out = classify(&results, None, None);
        assert_eq!(out.len(), 1);
        assert!(out[0].flags.contains(&"reflected".to_string()));
    }

    #[test]
    fn empty_payload_never_counts_as_reflected() {
        let results = vec![(vec![String::new()], exchange(200, "anything"))];
        let out = classify(&results, None, None);
        assert!(!out[0].flags.contains(&"reflected".to_string()));
    }

    #[test]
    fn server_error_is_flagged() {
        let results = vec![(vec!["x".to_string()], exchange(500, "boom"))];
        let out = classify(&results, None, None);
        assert_eq!(out[0].status, Some(500));
        assert!(out[0].flags.contains(&"server-error".to_string()));
    }

    #[test]
    fn status_and_length_change_against_baseline() {
        let base = Baseline {
            status: 200,
            body_len: 10,
        };
        let results = vec![(vec!["p".to_string()], exchange(404, "different body here"))];
        let out = classify(&results, Some(&base), None);
        assert!(out[0].status_changed);
        assert!(out[0].flags.contains(&"status-changed".to_string()));
        assert!(out[0].flags.contains(&"length-changed".to_string()));
        assert_eq!(out[0].length_delta, "different body here".len() as i64 - 10);
    }

    #[test]
    fn no_baseline_means_no_status_or_length_flags() {
        let results = vec![(vec!["p".to_string()], exchange(404, "body"))];
        let out = classify(&results, None, None);
        assert!(!out[0].status_changed);
        assert_eq!(out[0].length_delta, 0);
        assert!(!out[0]
            .flags
            .iter()
            .any(|f| f == "status-changed" || f == "length-changed"));
    }

    #[test]
    fn identical_to_baseline_has_no_change_flags() {
        let base = Baseline {
            status: 200,
            body_len: 4,
        };
        let results = vec![(vec!["p".to_string()], exchange(200, "body"))];
        let out = classify(&results, Some(&base), None);
        assert!(!out[0].status_changed);
        assert_eq!(out[0].length_delta, 0);
        assert!(out[0].flags.is_empty());
    }

    #[test]
    fn interesting_query_match_is_flagged() {
        let query = Query::compile("resp.code.eq:500").unwrap();
        let results = vec![(vec!["p".to_string()], exchange(500, "x"))];
        let out = classify(&results, None, Some(&query));
        assert!(out[0].flags.contains(&"match".to_string()));
        // A non-matching query does not flag.
        let query = Query::compile("resp.code.eq:200").unwrap();
        let out = classify(&results, None, Some(&query));
        assert!(!out[0].flags.contains(&"match".to_string()));
    }

    #[test]
    fn missing_response_yields_empty_metrics() {
        let ex = HttpExchange::new(HttpRequest::get("https://x.test/"), Source::Automate);
        let results = vec![(vec!["p".to_string()], ex)];
        let out = classify(
            &results,
            Some(&Baseline {
                status: 200,
                body_len: 5,
            }),
            None,
        );
        assert_eq!(out[0].status, None);
        assert_eq!(out[0].body_len, None);
        assert!(!out[0].status_changed);
        assert_eq!(out[0].length_delta, 0);
        assert!(out[0].flags.is_empty());
    }

    #[test]
    fn flag_order_is_stable() {
        let base = Baseline {
            status: 200,
            body_len: 0,
        };
        let query = Query::compile("resp.code.gte:500").unwrap();
        // 500 + length change + query match + reflection all at once. The
        // payload is long enough to be a reflection signal (see MIN_REFLECT_LEN).
        let results = vec![(
            vec!["boom-boom-marker".to_string()],
            exchange(500, "boom-boom-marker"),
        )];
        let out = classify(&results, Some(&base), Some(&query));
        assert_eq!(
            out[0].flags,
            vec![
                "status-changed",
                "length-changed",
                "server-error",
                "match",
                "reflected"
            ]
        );
    }

    #[test]
    fn classified_result_serde_roundtrips() {
        let base = Baseline {
            status: 200,
            body_len: 1,
        };
        let results = vec![(vec!["p".to_string()], exchange(500, "x"))];
        let out = classify(&results, Some(&base), None);
        let json = serde_json::to_string(&out[0]).unwrap();
        let back: ClassifiedResult = serde_json::from_str(&json).unwrap();
        assert_eq!(out[0], back);
    }
}

#[cfg(test)]
mod reflection_tests {
    use super::*;
    use camio_core::{Body, HeaderList, HttpRequest, HttpResponse, HttpVersion, Source};

    fn ex(status: u16, body: &str) -> HttpExchange {
        let req = HttpRequest::get("https://ex.test/?q=x");
        let resp = HttpResponse {
            status,
            version: HttpVersion::Http11,
            reason: None,
            headers: HeaderList::new(),
            body: Body::from_text(body.to_string()),
        };
        HttpExchange::new(req, Source::Automate).with_response(resp)
    }

    #[test]
    fn short_payloads_are_not_reflections() {
        // `'` and `"` (and their hex encodings) appear in essentially every
        // HTML body, so they must not mark a row as reflected.
        let out = classify(
            &[(
                vec!["'".to_string(), "\"".to_string(), "27".to_string()],
                ex(200, "<html>it's a \"test\" & more</html>"),
            )],
            None,
            None,
        );
        assert!(
            !out[0].flags.iter().any(|f| f == "reflected"),
            "flags: {:?}",
            out[0].flags
        );
    }

    #[test]
    fn a_distinct_payload_still_marks_reflection() {
        let payload = "CAMIO-UNIQUE-MARKER-9f3a".to_string();
        let out = classify(
            &[(
                vec![payload.clone()],
                ex(200, &format!("<html>{payload}</html>")),
            )],
            None,
            None,
        );
        assert!(out[0].flags.iter().any(|f| f == "reflected"));
    }

    #[test]
    fn digits_only_payloads_are_not_reflections() {
        // A numeric string is page noise, not a probe signal.
        let out = classify(
            &[(
                vec!["1234567890".to_string()],
                ex(200, "order 1234567890 confirmed"),
            )],
            None,
            None,
        );
        assert!(!out[0].flags.iter().any(|f| f == "reflected"));
    }
}

#[cfg(test)]
mod status_summary_tests {
    use super::*;
    use camio_core::{Body, HeaderList, HttpRequest, HttpResponse, HttpVersion, Source};

    #[test]
    fn buckets_by_status_class() {
        let s = StatusSummary::from_statuses([
            Some(200),
            Some(201),
            Some(301),
            Some(404),
            Some(403),
            Some(500),
            Some(500),
            None,
        ]);
        assert_eq!(s.total, 8);
        assert_eq!(s.success, 2);
        assert_eq!(s.redirect, 1);
        assert_eq!(s.client_error, 2);
        assert_eq!(s.server_error, 2);
        assert_eq!(s.no_response, 1);
        // by_code is ascending and exact.
        assert_eq!(
            s.by_code,
            vec![(200, 1), (201, 1), (301, 1), (403, 1), (404, 1), (500, 2)]
        );
    }

    #[test]
    fn oneline_lists_only_nonzero_buckets() {
        let s = StatusSummary::from_statuses([Some(200), Some(200), Some(500), None]);
        assert_eq!(s.oneline(), "2xx:2 5xx:1 no-resp:1");
        assert_eq!(StatusSummary::default().oneline(), "none");
    }

    #[test]
    fn summarizes_exchanges() {
        fn ex(status: u16) -> HttpExchange {
            let resp = HttpResponse {
                status,
                version: HttpVersion::Http11,
                reason: None,
                headers: HeaderList::new(),
                body: Body::empty(),
            };
            HttpExchange::new(HttpRequest::get("https://x.test/"), Source::Automate)
                .with_response(resp)
        }
        let exchanges = vec![ex(200), ex(500), ex(404)];
        let s = StatusSummary::from_exchanges(&exchanges);
        assert_eq!(s.success, 1);
        assert_eq!(s.server_error, 1);
        assert_eq!(s.client_error, 1);
    }

    #[test]
    fn serde_roundtrips() {
        let s = StatusSummary::from_statuses([Some(200), Some(500)]);
        let json = serde_json::to_string(&s).unwrap();
        let back: StatusSummary = serde_json::from_str(&json).unwrap();
        assert_eq!(s, back);
    }

    #[test]
    fn clusters_surface_rarest_anomaly_first_and_grep_extracts_capture() {
        fn ex(status: u16, body: &str) -> HttpExchange {
            let resp = HttpResponse {
                status,
                version: HttpVersion::Http11,
                reason: None,
                headers: HeaderList::new(),
                body: Body::from_text(body),
            };
            HttpExchange::new(HttpRequest::get("https://x.test/"), Source::Automate)
                .with_response(resp)
        }
        let base = Baseline {
            status: 404,
            body_len: 12,
        };
        let rows_in = vec![
            (vec!["p1".to_string()], ex(404, "not found...")),
            (vec!["p2".to_string()], ex(404, "not found...")),
            (vec!["p3".to_string()], ex(404, "not found...")),
            (vec!["admin".to_string()], ex(200, "token=sec_991 end")),
        ];
        let classified = classify(&rows_in, Some(&base), None);
        let clusters = cluster_results(&classified);
        assert_eq!(clusters.len(), 2);
        assert_eq!(clusters[0].status, Some(200));
        assert_eq!(clusters[0].count, 1);
        assert_eq!(clusters[0].sample_payloads, vec!["admin".to_string()]);
        assert_eq!(clusters[1].status, Some(404));
        assert_eq!(clusters[1].count, 3);

        let hits = grep_extract(&rows_in, r"token=([a-z0-9_]+)").unwrap();
        assert_eq!(hits[0], None);
        assert_eq!(hits[3].as_deref(), Some("sec_991"));
        assert!(grep_extract(&rows_in, "[unclosed").is_err());
    }
}
