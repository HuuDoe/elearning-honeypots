#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKER_PORT=18787
ORIGIN_PORT=18788
BASE="http://127.0.0.1:${WORKER_PORT}"
TMPDIR="$(mktemp -d)"
WEBHOOK_LOG="$TMPDIR/webhooks.jsonl"
ORIGIN_LOG="$TMPDIR/origin.log"
WORKER_LOG="$TMPDIR/worker.log"
touch "$WEBHOOK_LOG"

cleanup() {
  [[ -n "${WORKER_PID:-}" ]] && kill "$WORKER_PID" 2>/dev/null || true
  [[ -n "${ORIGIN_PID:-}" ]] && kill "$ORIGIN_PID" 2>/dev/null || true
  rm -rf "$TMPDIR"
}
trap cleanup EXIT

WEBHOOK_LOG="$WEBHOOK_LOG" FAKE_ORIGIN_PORT="$ORIGIN_PORT" node "$ROOT/scripts/fake-origin.mjs" >"$ORIGIN_LOG" 2>&1 &
ORIGIN_PID=$!
(cd "$ROOT" && npx wrangler dev --config wrangler.test.toml --port "$WORKER_PORT" --persist-to "$TMPDIR/worker-state") >"$WORKER_LOG" 2>&1 &
WORKER_PID=$!

for _ in $(seq 1 60); do
  if curl -fsS "$BASE/healthz" -o /dev/null 2>&1; then break; fi
  sleep 0.5
done

fail() {
  echo "FAIL: $*" >&2
  echo "--- worker log ---" >&2
  tail -80 "$WORKER_LOG" >&2 || true
  echo "--- origin log ---" >&2
  cat "$ORIGIN_LOG" >&2 || true
  exit 1
}

headers="$TMPDIR/headers"
body="$TMPDIR/body"

# Alert dedup/throttle: two critical hits in quick succession produce one webhook.
: > "$WEBHOOK_LOG"
curl -sS "$BASE/appsettings.json" -o /dev/null
sleep 1
curl -sS "$BASE/appsettings.json" -o /dev/null
sleep 2
count=$(wc -l < "$WEBHOOK_LOG" | tr -d ' ')
[[ "$count" == 1 ]] || fail "expected 1 throttled webhook, got $count"
node - "$WEBHOOK_LOG" <<'NODE'
const fs = require("fs");
const file = process.argv[2];
const lines = fs.readFileSync(file, "utf8").trim().split("\n").filter(Boolean).map(JSON.parse);
if (lines.length !== 1) throw new Error(`expected 1 webhook line, got ${lines.length}`);
if (lines[0].authorization !== "Bearer test-webhook-token") throw new Error("webhook missing bearer token");
const payload = JSON.parse(lines[0].body);
if (payload.trap_id !== "EL-appsettings") throw new Error(`unexpected trap id: ${payload.trap_id}`);
NODE

# Trap response: fake .env with eLearning IIS fingerprint, not the portal nginx/Express fingerprint.
code=$(curl -sS -D "$headers" -o "$body" -w '%{http_code}' "$BASE/.env")
[[ "$code" == 200 ]] || fail "/.env status=$code"
grep -qi '^Server: Microsoft-IIS/10.0' "$headers" || fail "/.env missing IIS Server header"
grep -qi '^X-Powered-By: ASP.NET' "$headers" || fail "/.env missing ASP.NET header"
! grep -qi 'Express' "$headers" || fail "/.env still has Express fingerprint"
grep -q 'API_INTERNAL_KEY=' "$body" || fail "/.env missing fake key"

# Non-trap path: passes through to fake origin unchanged.
code=$(curl -sS -D "$headers" -o "$body" -w '%{http_code}' "$BASE/some/angular/route")
[[ "$code" == 200 ]] || fail "passthrough status=$code"
grep -qi '^x-fake-origin: yes' "$headers" || fail "passthrough did not hit fake origin"
grep -q 'ORIGIN /some/angular/route' "$body" || fail "passthrough body mismatch"


# Sourcemap trap: .map is fake, while the corresponding real .js shape passes through.
code=$(curl -sS -D "$headers" -o "$body" -w '%{http_code}' "$BASE/main.abc123.js.map")
[[ "$code" == 200 ]] || fail "sourcemap status=$code"
grep -q 'main.bundle.js' "$body" || fail "sourcemap missing fake mappings"
code=$(curl -sS -D "$headers" -o "$body" -w '%{http_code}' "$BASE/main.abc123.js")
[[ "$code" == 200 ]] || fail "real js passthrough status=$code"
grep -qi '^x-fake-origin: yes' "$headers" || fail "real main.js did not pass through"

# R11 defense in depth: dashboard must not be served on the eLearning host.
code=$(curl -sS -D "$headers" -o "$body" -w '%{http_code}' "$BASE/dashboard")
[[ "$code" == 200 ]] || fail "/dashboard status=$code"
grep -qi '^x-fake-origin: yes' "$headers" || fail "/dashboard did not pass through to origin"
! grep -q 'ArtexPot Defense Dashboard' "$body" || fail "/dashboard exposed honeypot dashboard"

# Phase 1 /simple lure: local fake PyPI index, still alertable, no VPS needed.
code=$(curl -sS -D "$headers" -o "$body" -w '%{http_code}' "$BASE/simple")
[[ "$code" == 200 ]] || fail "/simple status=$code"
grep -q 'ssi-elearning-scorm-sdk' "$body" || fail "/simple missing package link"
grep -qi '^Server: Microsoft-IIS/10.0' "$headers" || fail "/simple missing IIS header"

# R16: paths are decoded once only. /%252eenv must not become /.env.
code=$(curl -sS -D "$headers" -o "$body" -w '%{http_code}' "$BASE/%252eenv")
[[ "$code" == 200 ]] || fail "double-decode probe status=$code"
grep -qi '^x-fake-origin: yes' "$headers" || fail "double-encoded .env matched the trap"

# SCORM validate is a local signature-gate lure in Phase 1.
code=$(curl -sS -o "$body" -w '%{http_code}' "$BASE/api/v1/scorm/validate")
[[ "$code" == 405 ]] || fail "scorm validate GET status=$code"
grep -q 'MethodNotAllowed' "$body" || fail "scorm validate response mismatch"

echo "PASS: eLearning Worker harness"
