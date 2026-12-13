#!/usr/bin/env python3
"""
Camio Security Test Lab — Multi-vulnerability web & WebSocket target app.
Intended ONLY for authorized local VM benchmarking of Camio.
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
import base64
import hashlib
import hmac
import html
import json
import os
import re
import sqlite3
import urllib.request

PORT = int(os.environ.get("LAB_PORT", "8080"))
DB_PATH = os.environ.get("LAB_DB", "/tmp/camio-lab-items.sqlite")

VALID_SESSIONS = {
    "demo-session-token-0001": "alice",
}
SEQ_COUNTER = 1000


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("DROP TABLE IF EXISTS items")
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, price TEXT, notes TEXT)")
    conn.executemany(
        "INSERT INTO items (id, name, price, notes) VALUES (?, ?, ?, ?)",
        [
            (1, "Sentinel Key", "$49", "Hardware FIDO token"),
            (2, "Camio Proxy License", "$0", "Open source MPL-2.0"),
            (3, "Debug HardwareKit", "$199", "Internal SKU=9921-SEC"),
        ],
    )
    conn.commit()
    conn.close()


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def make_weak_jwt() -> str:
    hdr = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    pay = b64u(json.dumps({"sub": "alice", "role": "user", "admin": False}).encode())
    sig = b64u(hmac.new(b"secret", f"{hdr}.{pay}".encode(), hashlib.sha256).digest())
    return f"{hdr}.{pay}.{sig}"


def eval_ssti(expr: str) -> str:
    def repl(match):
        inner = match.group(1).strip()
        m = re.fullmatch(r"(\d+)\s*([*+\-])\s*(\d+)", inner)
        if not m:
            return match.group(0)
        a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
        if op == "*":
            return str(a * b)
        if op == "+":
            return str(a + b)
        return str(a - b)

    return re.sub(r"\{\{([^}]{1,40})\}\}", repl, expr)


class LabHandler(BaseHTTPRequestHandler):
    server_version = "AcmeLab/1.2.3"
    sys_version = "Python/3.12"
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def _send(self, code: int, body: bytes, ctype: str = "text/html; charset=utf-8", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if extra:
            for k, v in extra:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _session_user(self):
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            part = part.strip()
            if "=" in part:
                k, v = part.split("=", 1)
                if k.strip() == "session" and v.strip() in VALID_SESSIONS:
                    return VALID_SESSIONS[v.strip()]
        return None

    def _cors_headers(self):
        origin = self.headers.get("Origin")
        if origin:
            return [
                ("Access-Control-Allow-Origin", origin),
                ("Access-Control-Allow-Credentials", "true"),
            ]
        return []

    def do_OPTIONS(self):
        self._send(
            204,
            b"",
            "text/plain",
            [("Allow", "GET, POST, PUT, DELETE, OPTIONS, TRACE")],
        )

    def do_TRACE(self):
        echo = f"TRACE {self.path} HTTP/1.1\r\nHost: {self.headers.get('Host', '')}\r\n".encode()
        self._send(200, echo, "message/http")

    def do_PUT(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        _ = self.rfile.read(min(length, 65536))
        self._send(200, b'{"status":"updated","method":"PUT"}', "application/json")

    def do_GET(self):
        global SEQ_COUNTER
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query, keep_blank_values=True)

        # WebSocket upgrade endpoint
        if path == "/ws" and self.headers.get("Upgrade", "").lower() == "websocket":
            key = self.headers.get("Sec-WebSocket-Key", "")
            accept = base64.b64encode(
                hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
            ).decode("ascii")
            self.wfile.write(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
            )
            return

        if path == "/":
            body = """<!doctype html>
<html><head><title>AcmeLab Security Target</title>
<script src="/static/app.js"></script></head>
<body>
  <h1>AcmeLab Vulnerable Test Target (VM Edition)</h1>
  <ul>
    <li><a href="/search?q=camio">Search (XSS)</a></li>
    <li><a href="/item?id=1">Item #1 (SQLi)</a></li>
    <li><a href="/greet?name=tester">Greeting (SSTI)</a></li>
    <li><a href="/download?file=readme.txt">Download (Path Traversal)</a></li>
    <li><a href="/redirect?next=/account">Redirect (Open Redirect)</a></li>
    <li><a href="/lang?set=en">Language (CRLF)</a></li>
    <li><a href="/reset">Password Reset (Host Header)</a></li>
    <li><a href="/fetch?url=https://example.org">URL Preview (Blind SSRF)</a></li>
    <li><a href="/account">Account (Clickjacking)</a></li>
    <li><a href="/protected">Protected Page (frame-ancestors)</a></li>
    <li><a href="/api/profile">API Profile (CORS)</a></li>
    <li><a href="/api/debug/user">Debug User JSON (Leaks)</a></li>
    <li><a href="/api/token">JWT Token</a></li>
    <li><a href="/tokens">Session Tokens</a></li>
    <li><a href="/openapi.json">OpenAPI Spec</a></li>
    <li><a href="/login">Login</a></li>
  </ul>
</body></html>""".encode()
            return self._send(200, body, extra=self._cors_headers())

        if path == "/static/app.js":
            js = """// Frontend client bundle (deliberately leaky for passive scanner test)
const CONFIG = {
  apiBase: "/api/v2/admin/users",
  exportPath: "/api/internal/export",
  aws_secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  stripe_key: "sk_test_51H0tTestLabSecretKeyForCamioScan999999"
};
fetch(CONFIG.apiBase).then(r => r.json());
""".encode()
            return self._send(200, js, "application/javascript")

        if path == "/openapi.json":
            spec = {
                "openapi": "3.0.0",
                "info": {"title": "AcmeLab API", "version": "1.2.3"},
                "paths": {
                    "/item": {"get": {"parameters": [{"name": "id", "in": "query", "schema": {"type": "string"}}]}},
                    "/search": {"get": {"parameters": [{"name": "q", "in": "query", "schema": {"type": "string"}}]}},
                    "/greet": {"get": {"parameters": [{"name": "name", "in": "query", "schema": {"type": "string"}}]}},
                    "/fetch": {"get": {"parameters": [{"name": "url", "in": "query", "schema": {"type": "string"}}]}},
                    "/api/debug/user": {"get": {"responses": {"200": {"description": "Debug user dump"}}}},
                },
            }
            return self._send(200, json.dumps(spec).encode(), "application/json")

        if path == "/graphql":
            return self._send(
                200,
                json.dumps({"data": {"__schema": {"types": [{"name": "Query"}, {"name": "User"}, {"name": "SecretKey"}]}}}).encode(),
                "application/json",
            )

        if path == "/.env":
            return self._send(
                200,
                b"DB_PASS=super_secret_lab_password\nJWT_SECRET=secret\nAPI_TOKEN=ak_live_9876543210\n",
                "text/plain",
            )

        if path == "/.git/config":
            return self._send(
                200,
                b"[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://git.acme.test/app.git\n",
                "text/plain",
            )

        if path == "/api/debug/user":
            payload = {
                "user": "alice",
                "email": "alice@acme.test",
                "password_hash": "$2b$12$examplehashvalueexamplehashval",
                "api_key": "ak_test_lab_exposure_0001",
                "ssn": "123-45-6789",
            }
            return self._send(200, json.dumps(payload).encode(), "application/json", extra=self._cors_headers())

        if path == "/api/profile":
            user = self._session_user() or "guest"
            payload = {"username": user, "tier": "admin", "email": f"{user}@acme.test"}
            return self._send(200, json.dumps(payload).encode(), "application/json", extra=self._cors_headers())

        if path == "/api/token":
            return self._send(
                200,
                json.dumps({"token": make_weak_jwt()}).encode(),
                "application/json",
            )

        if path == "/tokens":
            SEQ_COUNTER += 16
            toks = "\n".join(f"tok-{SEQ_COUNTER + i:06d}" for i in range(16))
            return self._send(200, toks.encode(), "text/plain")

        if path == "/search":
            q = qs.get("q", [""])[0]
            # Intentional Reflected XSS: unescaped q
            body = f"<html><body><h1>Search</h1><p>Results for: {q}</p></body></html>".encode()
            return self._send(200, body)

        if path == "/item":
            raw_id = qs.get("id", ["1"])[0]
            conn = sqlite3.connect(DB_PATH)
            try:
                cur = conn.execute(f"SELECT id, name, price, notes FROM items WHERE id = {raw_id}")
                rows = cur.fetchall()
                if not rows:
                    return self._send(404, b'{"error":"not found"}', "application/json")
                return self._send(
                    200,
                    json.dumps([{"id": r[0], "name": r[1], "price": r[2], "notes": r[3]} for r in rows]).encode(),
                    "application/json",
                )
            except sqlite3.Error as exc:
                # Intentional verbose SQLite error for active error-based SQLi detection
                err = f"You have an error in your SQL syntax; sqlite3.OperationalError: {exc}".encode()
                return self._send(500, err, "text/plain")
            finally:
                conn.close()

        if path == "/greet":
            name = qs.get("name", ["world"])[0]
            rendered = eval_ssti(name)
            return self._send(200, f"<html><body>Hello {rendered}</body></html>".encode())

        if path == "/download":
            fname = qs.get("file", ["readme.txt"])[0]
            if "etc/passwd" in fname:
                if os.path.exists("/etc/passwd"):
                    with open("/etc/passwd", "rb") as fh:
                        return self._send(200, fh.read(), "text/plain")
                return self._send(200, b"root:x:0:0:root:/root:/bin/sh\n", "text/plain")
            if "win.ini" in fname.lower():
                return self._send(200, b"[fonts]\n[extensions]\n", "text/plain")
            return self._send(200, f"File: {html.escape(fname)}\nWelcome to AcmeLab.\n".encode(), "text/plain")

        if path == "/redirect":
            nxt = qs.get("next", ["/"])[0]
            return self._send(302, b"Redirecting...", "text/plain", [("Location", nxt)])

        if path == "/lang":
            val = qs.get("set", ["en"])[0]
            # Intentional CRLF header injection via raw socket write
            raw = (
                f"HTTP/1.1 200 OK\r\n"
                f"Content-Type: text/plain\r\n"
                f"X-Lang: {val}\r\n"
                f"Content-Length: 2\r\n"
                f"\r\n"
                f"ok"
            ).encode("latin1", errors="ignore")
            self.wfile.write(raw)
            return

        if path == "/reset":
            host = (
                self.headers.get("X-Forwarded-Host")
                or self.headers.get("X-Host")
                or self.headers.get("Host", "localhost")
            )
            link = f"https://{host}/do-reset?tok=reset-123"
            return self._send(
                200,
                f"Password reset link generated: {link}".encode(),
                "text/plain",
                [("X-Reset-Target", link)],
            )

        if path == "/fetch":
            target = qs.get("url", [""])[0]
            if not target.startswith(("http://", "https://")):
                return self._send(400, b"Provide ?url=http://...", "text/plain")
            try:
                req = urllib.request.Request(target, headers={"User-Agent": "AcmeLab-Fetcher/1.0"})
                with urllib.request.urlopen(req, timeout=2.0) as resp:
                    snippet = resp.read(256)
                return self._send(200, b"Fetched: " + snippet, "text/plain")
            except Exception as exc:
                return self._send(502, f"Upstream error: {exc}".encode(), "text/plain")

        if path == "/account":
            # Intentional Clickjacking target (no X-Frame-Options, no CSP frame-ancestors)
            body = """<!doctype html>
<html><body><h2>Account Settings</h2>
<form method="POST" action="/account"><input type="hidden" name="csrf" value="csrf-42">
<button type="submit">Confirm Action</button></form></body></html>""".encode()
            return self._send(200, body)

        if path == "/protected":
            return self._send(
                200,
                b"<html><body><h2>Protected Page</h2></body></html>",
                extra=[
                    ("X-Frame-Options", "DENY"),
                    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                ],
            )

        if path == "/admin":
            return self._send(200, b'{"admin":true,"allowed":"GET,POST,PUT,TRACE"}', "application/json")

        if path == "/login":
            return self._send(
                200,
                b'<html><body><form method="POST" action="/login"><input name="user" value="alice"><input name="pass" value="hunter2"><button>Login</button></form></body></html>',
            )

        if path == "/me":
            user = self._session_user()
            if not user:
                return self._send(401, b'{"error":"login required"}', "application/json")
            return self._send(200, json.dumps({"user": user, "role": "authenticated"}).encode(), "application/json")

        return self._send(404, b"Not found", "text/plain")

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        length = int(self.headers.get("Content-Length", "0") or 0)
        body_raw = self.rfile.read(min(length, 65536)).decode("utf-8", errors="ignore")

        if path == "/login":
            tok = "demo-session-token-0001"
            return self._send(
                200,
                json.dumps({"ok": True, "session": tok, "csrf": "csrf-42"}).encode(),
                "application/json",
                [("Set-Cookie", f"session={tok}; Path=/; HttpOnly")],
            )

        if path == "/graphql":
            if "__schema" in body_raw:
                return self._send(
                    200,
                    json.dumps({"data": {"__schema": {"types": [{"name": "Query"}, {"name": "User"}, {"name": "SecretKey"}]}}}).encode(),
                    "application/json",
                )
            return self._send(200, json.dumps({"data": {"ping": "pong"}}).encode(), "application/json")

        if path == "/account":
            user = self._session_user()
            if not user:
                return self._send(401, b'{"error":"unauthorized"}', "application/json")
            return self._send(200, json.dumps({"updated": True, "user": user}).encode(), "application/json")

        return self._send(404, b"Not found", "text/plain")


def main():
    init_db()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), LabHandler)
    print(f"AcmeLab HTTP test target listening on 0.0.0.0:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
