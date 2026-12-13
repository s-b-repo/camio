//! Shared session Cookie Jar for authenticated Replay, Scanner, Intruder,
//! CLI, Web UI, and MCP workflows (plan §F09 / §F13).

use camio_core::{HttpExchange, HttpRequest};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};

/// One stored cookie scoped by domain/path and security flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookieEntry {
    pub domain: String,
    pub path: String,
    pub name: String,
    pub value: String,
    pub secure: bool,
    pub http_only: bool,
}

/// Host + path + Secure matching cookie jar (inspired by Burp's session cookie jar).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CookieJar {
    pub cookies: Vec<CookieEntry>,
}

fn parse_host_path_scheme(url: &str) -> (String, String, bool) {
    let trimmed = url.trim();
    let (https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        (false, trimmed)
    };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{}", p.split(['?', '#']).next().unwrap_or(""))),
        None => (rest.split(['?', '#']).next().unwrap_or(""), "/".to_string()),
    };
    let host = authority
        .split('@')
        .next_back()
        .unwrap_or(authority)
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    (host, path, https)
}

fn domain_matches(host: &str, cookie_domain: &str) -> bool {
    let cd = cookie_domain
        .trim()
        .trim_start_matches('.')
        .to_ascii_lowercase();
    if cd.is_empty() || host.is_empty() {
        return false;
    }
    host == cd || host.ends_with(&format!(".{cd}"))
}

fn path_matches(req_path: &str, cookie_path: &str) -> bool {
    let cp = if cookie_path.is_empty() {
        "/"
    } else {
        cookie_path
    };
    if cp == "/" {
        return true;
    }
    req_path == cp || req_path.starts_with(&format!("{}/", cp.trim_end_matches('/')))
}

impl CookieJar {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or update a cookie entry; an empty value with explicit deletion
    /// (`Max-Age=0`) removes the cookie via [`Self::remove`].
    pub fn set(&mut self, entry: CookieEntry) {
        if let Some(existing) = self.cookies.iter_mut().find(|c| {
            c.domain.eq_ignore_ascii_case(&entry.domain)
                && c.path == entry.path
                && c.name == entry.name
        }) {
            *existing = entry;
        } else {
            self.cookies.push(entry);
        }
    }

    pub fn remove(&mut self, domain: &str, name: &str) -> bool {
        let before = self.cookies.len();
        self.cookies
            .retain(|c| !(c.domain.eq_ignore_ascii_case(domain) && c.name == name));
        self.cookies.len() != before
    }

    pub fn clear(&mut self) {
        self.cookies.clear();
    }

    /// Parse all `Set-Cookie` headers from `ex`'s response into this jar.
    /// Returns the count of cookies updated or removed.
    pub fn capture_from_exchange(&mut self, ex: &HttpExchange) -> usize {
        let Some(resp) = &ex.response else {
            return 0;
        };
        let (req_host, req_path, _) = parse_host_path_scheme(&ex.request.url);
        if req_host.is_empty() {
            return 0;
        }
        let default_path = match req_path.rfind('/') {
            Some(0) | None => "/".to_string(),
            Some(idx) => req_path[..idx].to_string(),
        };
        let mut count = 0usize;
        for h in resp.headers.iter() {
            if !h.name.eq_ignore_ascii_case("set-cookie") {
                continue;
            }
            let mut parts = h.value.split(';');
            let Some(nv) = parts.next() else { continue };
            let Some((raw_name, raw_val)) = nv.split_once('=') else {
                continue;
            };
            let name = raw_name.trim().to_string();
            if name.is_empty() {
                continue;
            }
            let value = raw_val.trim().to_string();
            let mut domain = req_host.clone();
            let mut path = default_path.clone();
            let mut secure = false;
            let mut http_only = false;
            let mut deleted = false;
            for attr in parts {
                let a = attr.trim();
                if a.eq_ignore_ascii_case("secure") {
                    secure = true;
                } else if a.eq_ignore_ascii_case("httponly") {
                    http_only = true;
                } else if let Some((k, v)) = a.split_once('=') {
                    let k = k.trim().to_ascii_lowercase();
                    let v = v.trim();
                    match k.as_str() {
                        "domain" => {
                            let d = v.trim_start_matches('.').to_ascii_lowercase();
                            if domain_matches(&req_host, &d) {
                                domain = d;
                            }
                        }
                        "path" if v.starts_with('/') => path = v.to_string(),
                        "max-age" if v.parse::<i64>().map(|n| n <= 0).unwrap_or(false) => {
                            deleted = true;
                        }
                        _ => {}
                    }
                }
            }
            if deleted {
                self.remove(&domain, &name);
            } else {
                self.set(CookieEntry {
                    domain,
                    path,
                    name,
                    value,
                    secure,
                    http_only,
                });
            }
            count += 1;
        }
        count
    }

    /// Merge matching cookies from this jar into `req`'s `Cookie` header
    /// without removing explicit request-specific cookies not in the jar.
    pub fn apply_to_request(&self, req: &mut HttpRequest) -> usize {
        if self.cookies.is_empty() {
            return 0;
        }
        let (host, path, is_https) = parse_host_path_scheme(&req.url);
        let matching: Vec<&CookieEntry> = self
            .cookies
            .iter()
            .filter(|c| {
                (!c.secure || is_https)
                    && domain_matches(&host, &c.domain)
                    && path_matches(&path, &c.path)
            })
            .collect();
        if matching.is_empty() {
            return 0;
        }

        let mut pairs: Vec<(String, String)> = Vec::new();
        if let Some(existing) = req.headers.get("Cookie") {
            for part in existing.split(';') {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some((n, v)) = trimmed.split_once('=') {
                    pairs.push((n.trim().to_string(), v.trim().to_string()));
                }
            }
        }
        let mut applied = 0usize;
        for c in matching {
            if let Some(slot) = pairs.iter_mut().find(|(n, _)| n == &c.name) {
                slot.1 = c.value.clone();
            } else {
                pairs.push((c.name.clone(), c.value.clone()));
            }
            applied += 1;
        }
        let header_val = pairs
            .into_iter()
            .map(|(n, v)| format!("{n}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        req.headers.set("Cookie", header_val);
        applied
    }
}

/// Thread-safe handle around [`CookieJar`] for web/app/session sharing.
#[derive(Clone, Default)]
pub struct SessionJar {
    inner: Arc<Mutex<CookieJar>>,
}

impl SessionJar {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, CookieJar> {
        match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    pub fn entries(&self) -> Vec<CookieEntry> {
        self.lock().cookies.clone()
    }

    pub fn set(&self, entry: CookieEntry) {
        self.lock().set(entry);
    }

    pub fn remove(&self, domain: &str, name: &str) -> bool {
        self.lock().remove(domain, name)
    }

    pub fn clear(&self) {
        self.lock().clear();
    }

    pub fn capture_from_exchange(&self, ex: &HttpExchange) -> usize {
        self.lock().capture_from_exchange(ex)
    }

    pub fn apply_to_request(&self, req: &mut HttpRequest) -> usize {
        self.lock().apply_to_request(req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use camio_core::{Body, HeaderList, HttpResponse, HttpVersion, Source};

    #[test]
    fn jar_captures_applies_and_respects_secure_and_domain_matching() {
        let jar = SessionJar::new();
        let req1 = HttpRequest::get("https://app.example.test/auth/login");
        let mut rh = HeaderList::new();
        rh.push(
            "Set-Cookie",
            "sid=abc123; Domain=example.test; Path=/; HttpOnly; Secure",
        );
        rh.push("Set-Cookie", "prefs=dark; Path=/auth");
        let ex = HttpExchange::new(req1.clone(), Source::Replay).with_response(HttpResponse {
            status: 200,
            version: HttpVersion::Http11,
            reason: None,
            headers: rh,
            body: Body::empty(),
        });
        assert_eq!(jar.capture_from_exchange(&ex), 2);

        // HTTPS subdomain gets `sid`, HTTPS `/auth/me` gets both.
        let mut req2 = HttpRequest::get("https://api.example.test/v1/me");
        assert_eq!(jar.apply_to_request(&mut req2), 1);
        assert_eq!(req2.headers.get("Cookie"), Some("sid=abc123"));

        // Plain HTTP must NOT receive the Secure cookie.
        let mut insecure_req = HttpRequest::get("http://api.example.test/v1/me");
        assert_eq!(jar.apply_to_request(&mut insecure_req), 0);
        assert_eq!(insecure_req.headers.get("Cookie"), None);

        // Deletion with Max-Age=0 evicts cleanly.
        let mut del_h = HeaderList::new();
        del_h.push("Set-Cookie", "sid=; Domain=example.test; Path=/; Max-Age=0");
        let del_ex = HttpExchange::new(req1, Source::Replay).with_response(HttpResponse {
            status: 200,
            version: HttpVersion::Http11,
            reason: None,
            headers: del_h,
            body: Body::empty(),
        });
        jar.capture_from_exchange(&del_ex);
        assert_eq!(jar.entries().len(), 1);
    }
}
