//! Deterministic exploit-repro snippet generator (`curl`, Python `requests`, raw HTTP)
//! shared across CLI (`camio send --export`), web Workbench, desktop app, and MCP.

use camio_core::HttpRequest;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnippetFormat {
    Curl,
    PythonRequests,
    RawHttp,
}

impl SnippetFormat {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "curl" | "sh" => Some(Self::Curl),
            "python" | "py" | "python-requests" => Some(Self::PythonRequests),
            "raw" | "http" => Some(Self::RawHttp),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Curl => "curl",
            Self::PythonRequests => "python",
            Self::RawHttp => "raw",
        }
    }
}

fn posix_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

fn py_quote(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

/// Render `req` in the requested [`SnippetFormat`].
pub fn render_snippet(req: &HttpRequest, fmt: SnippetFormat) -> String {
    match fmt {
        SnippetFormat::RawHttp => req.raw(),
        SnippetFormat::Curl => {
            let mut out = format!(
                "curl -i -sS -X {} {}",
                posix_quote(&req.method),
                posix_quote(&req.url)
            );
            for h in req.headers.iter() {
                out.push_str(&format!(
                    " \\\n  -H {}",
                    posix_quote(&format!("{}: {}", h.name, h.value))
                ));
            }
            if !req.body.is_empty() {
                out.push_str(&format!(
                    " \\\n  --data-raw {}",
                    posix_quote(&req.body.as_text())
                ));
            }
            out
        }
        SnippetFormat::PythonRequests => {
            let mut lines = vec![
                "import requests".to_string(),
                String::new(),
                format!("url = {}", py_quote(&req.url)),
                "headers = {".to_string(),
            ];
            for h in req.headers.iter() {
                lines.push(format!(
                    "    {}: {},",
                    py_quote(&h.name),
                    py_quote(&h.value)
                ));
            }
            lines.push("}".to_string());
            if !req.body.is_empty() {
                lines.push(format!("data = {}", py_quote(&req.body.as_text())));
                lines.push(format!(
                    "resp = requests.request({}, url, headers=headers, data=data, allow_redirects=False)",
                    py_quote(&req.method)
                ));
            } else {
                lines.push(format!(
                    "resp = requests.request({}, url, headers=headers, allow_redirects=False)",
                    py_quote(&req.method)
                ));
            }
            lines.push("print(resp.status_code, len(resp.content))".to_string());
            lines.push("print(resp.text)".to_string());
            lines.join("\n")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use camio_core::Body;

    #[test]
    fn renders_curl_python_and_raw_preserving_single_quotes() {
        let mut req = HttpRequest::get("https://x.test/search?q=a'b");
        req.method = "POST".to_string();
        req.headers.push("X-Custom", "it's");
        req.body = Body::from_text("{\"k\":\"v\"}");

        let curl = render_snippet(&req, SnippetFormat::Curl);
        assert!(curl.contains("curl -i -sS -X 'POST'"));
        assert!(curl.contains("'X-Custom: it'\\''s'"));
        assert!(curl.contains("--data-raw '{\"k\":\"v\"}'"));

        let py = render_snippet(&req, SnippetFormat::PythonRequests);
        assert!(py.contains("import requests"));
        assert!(py.contains("\"X-Custom\": \"it's\""));
        assert!(py.contains("allow_redirects=False"));
    }
}
