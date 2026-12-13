#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CAMIO="${CAMIO_BIN:-$ROOT/target/debug/camio}"
TARGET="${LAB_TARGET:-http://127.0.0.1:8880}"
DB="$ROOT/lab/.cache/benchmark.db"
JAR="$ROOT/lab/.cache/cookiejar.json"
POC="$ROOT/lab/.cache/clickjack-poc.html"
REPORT="$ROOT/lab/.cache/report.sarif"
UI_LOG="$ROOT/lab/.cache/ui-bench.log"
SCOPE='req.host.eq:"127.0.0.1"'

rm -f "$DB" "${DB}-wal" "${DB}-shm" "$JAR" "$POC" "$REPORT" "$UI_LOG"

if [[ ! -x "$CAMIO" ]]; then
  echo "Building camio CLI..."
  cargo build -p camio-cli
fi

if ! curl -fsS "$TARGET/" >/dev/null 2>&1; then
  echo "Lab VM target $TARGET not responding; starting VM..."
  "$ROOT/lab/start-vm.sh"
fi

PASS=0
FAIL=0
check() {
  local name="$1"; shift
  if "$@"; then
    echo "  [PASS] $name"
    PASS=$((PASS + 1))
  else
    echo "  [FAIL] $name"
    FAIL=$((FAIL + 1))
  fi
}

echo "=== Camio Live VM Benchmark ==="
echo "Target VM : $TARGET"
echo "Binary    : $CAMIO"
echo "Workspace : $DB"
echo ""

echo "[1/10] SSRF guard & Scope gate"
check "blocks metadata URL even with --allow-private" \
  bash -c '"$1" scope http://169.254.169.254/ --allow-private | grep -qiE "blocked|refused|denied|guard|out_of_scope"' _ "$CAMIO"
check "allows VM loopback only when --allow-private + include" \
  bash -c '"$1" scope "$2/" --allow-private --scope-include "$3" | grep -qi "in_scope"' _ "$CAMIO" "$TARGET" "$SCOPE"

echo "[2/10] Crawler + Sitemap"
"$CAMIO" crawl "$TARGET/" --max-pages 35 --confirm --db "$DB" --allow-private --scope-include "$SCOPE" >/tmp/camio_crawl.txt
check "crawler fetches VM links" test "$(wc -l < /tmp/camio_crawl.txt)" -ge 15
"$CAMIO" sitemap --db "$DB" >/tmp/camio_map.txt
check "sitemap builds VM host tree" grep -q "127.0.0.1" /tmp/camio_map.txt

echo "[3/10] Fetch passive leak endpoints + Run Passive Scanner"
for path in "/.env" "/.git/config" "/graphql" "/api/debug/user" "/static/app.js" "/api/profile"; do
  "$CAMIO" send "${TARGET}${path}" --confirm --db "$DB" --allow-private --scope-include "$SCOPE" >/dev/null
done
"$CAMIO" scan --db "$DB" --save --json >/tmp/camio_scan.json
check "passive scan discovers findings" \
  python3 -c 'import json; d=json.load(open("/tmp/camio_scan.json")); assert len(d)>0, d; print(f"    -> {len(d)} passive findings")'

echo "[4/10] Active Scanner + Real VM->Host OAST Blind SSRF"
for url in \
  "${TARGET}/item?id=1" \
  "${TARGET}/search?q=camio" \
  "${TARGET}/greet?name=tester" \
  "${TARGET}/download?file=readme.txt" \
  "${TARGET}/redirect?next=/account" \
  "${TARGET}/lang?set=en" \
  "${TARGET}/api/profile" \
  "${TARGET}/reset" \
  "${TARGET}/admin"
do
  "$CAMIO" activescan "$url" --confirm --save --db "$DB" --allow-private --scope-include "$SCOPE" >/dev/null
done

# Real out-of-band Blind SSRF test: VM reaches host on 10.0.2.2:8899
"$CAMIO" activescan "${TARGET}/fetch?url=http://10.0.2.2:8899/seed" \
  --confirm --save --db "$DB" --allow-private --scope-include "$SCOPE" \
  --oast-listen 0.0.0.0:8899 --oast-base 10.0.2.2:8899 --oast-settle-ms 1500 \
  --json >/tmp/camio_ssrf.json || true
check "active scan + VM->Host OAST callback detected" \
  python3 -c 'import json; f=json.load(open("/tmp/camio_ssrf.json")); print(f"    -> ssrf scan findings: {len(f)}"); assert any("ssrf" in x.get("title","").lower() or "oast" in x.get("detail","").lower() for x in f)'

echo "[5/10] Intruder Fuzz + Grep-Extract + Anomaly Clustering"
PLAN_HASH=$("$CAMIO" fuzz "${TARGET}/item?id=§1§" --attack sniper --payloads db:sqli --budget 250 \
  --grep 'OperationalError: ([^\n]+)' --cluster \
  --db "$DB" --allow-private --scope-include "$SCOPE" | awk '/plan hash/{print $4}')
"$CAMIO" fuzz "${TARGET}/item?id=§1§" --attack sniper --payloads db:sqli --budget 250 \
  --grep 'OperationalError: ([^\n]+)' --cluster --approve "$PLAN_HASH" --confirm \
  --db "$DB" --allow-private --scope-include "$SCOPE" >/tmp/camio_fuzz.txt
check "fuzz outputs anomaly clusters" grep -qi "cluster" /tmp/camio_fuzz.txt
check "fuzz grep extracts SQLite errors" grep -qi "OperationalError\|near\|syntax" /tmp/camio_fuzz.txt

echo "[6/10] Session Cookie Jar + Exploit Snippets (curl / python)"
"$CAMIO" send "${TARGET}/login" -X POST --body '{"user":"alice"}' --cookie-jar "$JAR" --confirm --db "$DB" --allow-private --scope-include "$SCOPE" >/dev/null
"$CAMIO" send "${TARGET}/me" --cookie-jar "$JAR" --confirm --export curl --db "$DB" --allow-private --scope-include "$SCOPE" >/tmp/camio_send_curl.txt
ME_ID=$(awk '/stored as #[0-9]+/{match($0,/#([0-9]+)/,m); print m[1]}' /tmp/camio_send_curl.txt)
check "authenticated /me succeeds (200) with Cookie Jar" grep -q "HTTP/1.1 200 OK" /tmp/camio_send_curl.txt
check "authenticated /me stored body contains user=alice" \
  bash -c '"$1" workbench --db "$2" inspect "$3" | grep -q "\"user\": \"alice\"\|\"user\":\"alice\""' _ "$CAMIO" "$DB" "$ME_ID"
check "--export curl emits Cookie-bearing curl command" \
  bash -c 'grep -q "curl " /tmp/camio_send_curl.txt && grep -q "Cookie: session=demo-session-token-0001" /tmp/camio_send_curl.txt'

echo "[7/10] Crypto, Entropy & Clickjacking PoC (F23)"
JWT=$(curl -fsS "${TARGET}/api/token" | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')
check "jwt --analyze flags weak JWT" bash -c '"$1" jwt "$2" --analyze | grep -qiE "exp|hs256|weak|claim|secret"' _ "$CAMIO" "$JWT"
TOKS=$(curl -fsS "${TARGET}/tokens")
check "sequencer flags low-entropy sequential tokens" bash -c 'printf "%s\n" "$2" | "$1" sequencer | grep -qiE "entropy|weak|predict|low|bits"' _ "$CAMIO" "$TOKS"

curl -fsS -D - "${TARGET}/account" >/dev/null
"$CAMIO" send "${TARGET}/account" --confirm --db "$DB" --allow-private --scope-include "$SCOPE" >/dev/null
ACC_ID=$("$CAMIO" history --db "$DB" --limit 1 --json | python3 -c 'import sys,json; print(json.load(sys.stdin)[0]["id"])')
check "clickjack flags /account as framable & writes PoC" \
  bash -c '"$1" browser clickjack "$2" --db "$3" --out "$4" --json | grep -q "framable" && grep -q "<iframe" "$4"' \
  _ "$CAMIO" "$ACC_ID" "$DB" "$POC"

"$CAMIO" send "${TARGET}/protected" --confirm --db "$DB" --allow-private --scope-include "$SCOPE" >/dev/null
PROT_ID=$("$CAMIO" history --db "$DB" --limit 1 --json | python3 -c 'import sys,json; print(json.load(sys.stdin)[0]["id"])')
check "clickjack flags /protected as protected" \
  bash -c '"$1" browser clickjack "$2" --db "$3" --json | grep -q "protected"' \
  _ "$CAMIO" "$PROT_ID" "$DB"

echo "[8/10] Attack Chains & Reporting (SARIF)"
"$CAMIO" chains --db "$DB" --json >/tmp/camio_chains.json
check "attack chains suggested from findings" \
  python3 -c 'import json; c=json.load(open("/tmp/camio_chains.json")); print(f"    -> {len(c)} attack chains"); assert len(c)>0'
"$CAMIO" report --db "$DB" --format sarif > "$REPORT"
check "valid SARIF 2.1.0 report exported" \
  python3 -c 'import json; s=json.load(open("'"$REPORT"'")); assert s.get("version")=="2.1.0"; r=s["runs"][0]; print("    -> SARIF rules=" + str(len(r["tool"]["driver"]["rules"])) + " results=" + str(len(r["results"])))'

echo "[9/10] Live Web UI server (default :777 config + live API parity on :17777)"
check "camio ui defaults to port 777" bash -c '"$1" ui --help | grep -q "127.0.0.1:777"' _ "$CAMIO"
"$CAMIO" ui --addr 127.0.0.1:17777 --db "$DB" --allow-private --allow-active --scope-include "$SCOPE" >"$UI_LOG" 2>&1 &
UI_PID=$!
trap 'kill "$UI_PID" 2>/dev/null || true' EXIT
SESSION_URL=""
for _ in $(seq 1 30); do
  SESSION_URL=$(grep -oE 'http://127\.0\.0\.1:17777/#session=[0-9a-f]+' "$UI_LOG" || true)
  if [[ -n "$SESSION_URL" ]]; then break; fi
  sleep 0.2
done
TOKEN="${SESSION_URL#*#session=}"
check "web UI serves session URL & /api/meta" \
  bash -c 'test -n "$1" && curl -fsS -H "Authorization: Bearer $1" http://127.0.0.1:17777/api/meta | grep -q "\"db\""' _ "$TOKEN"
check "web UI /api/ws_discover extracts WS fields" \
  bash -c 'curl -fsS -H "Authorization: Bearer $1" -H "Content-Type: application/json" -d "{\"payload\":\"{\\\"action\\\":\\\"ping\\\",\\\"token\\\":\\\"abc\\\"}\"}" http://127.0.0.1:17777/api/ws_discover | grep -q "\"count\":2"' _ "$TOKEN"
check "web UI /api/clickjack_poc works against live DB" \
  bash -c 'curl -fsS -H "Authorization: Bearer $1" -H "Content-Type: application/json" -d "{\"exchange_id\":$2}" http://127.0.0.1:17777/api/clickjack_poc | grep -q "framable"' _ "$TOKEN" "$ACC_ID"
kill "$UI_PID" 2>/dev/null || true
wait "$UI_PID" 2>/dev/null || true

echo "[10/10] Full Stored Findings Summary"
"$CAMIO" findings --db "$DB" --json >/tmp/camio_findings_all.json
python3 - <<'PY'
import json, collections
rows = json.load(open("/tmp/camio_findings_all.json"))
rules = sorted(set((r.get("rule") or r["finding"].get("rule") or "unknown", r["finding"]["severity"] if "finding" in r else r.get("severity"), r["finding"]["title"] if "finding" in r else r.get("title")) for r in rows))
print(f"Total unique findings saved: {len(rows)}")
by_sev = collections.Counter(x[1] for x in rules)
print("By severity:", dict(by_sev))
for rule, sev, title in rules:
    print(f"  - [{sev}] ({rule}) {title}")
PY

echo ""
echo "Benchmark complete: $PASS passed, $FAIL failed."
[[ "$FAIL" -eq 0 ]]
