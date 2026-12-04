# E-Learning Honeypot — Cloudflare Deployment Guide

This document is written for the Cloudflare account owner / deployment reviewer.
It describes the Phase 1 production design, the exact Worker route boundary, required secrets, verification steps, and explicit out-of-scope items.

## 1. Purpose and current decision

The Worker is a deception and detection layer for selected attacker-facing paths on `elearning.ssi.com.vn`.

Phase 1 scope:

- serve fake/deceptive content only on explicitly routed trap paths;
- write trap telemetry to Cloudflare KV;
- send throttled alert webhooks to the separate VPS dashboard/ingest service;
- provide SOC with high-confidence signals for confirmation and deduplication.

Phase 1 non-goals:

- no hackback or VPS proxying of attacker interaction;
- no production blocking or tarpitting by default;
- no Worker in front of normal eLearning traffic;
- no dashboard on `elearning.ssi.com.vn` or elsewhere in the `ssi.com.vn` zone.

SOC owns any real blocking decision. `block`/`tarpit` code remains available for compatibility/lab use, but the current production operating mode is:

```toml
TRAP_MODE = "detect"
DEFENSE_MODE = "alert"
```

## 2. Architecture decision

### D1 — route boundary

Real user traffic must go directly to the real eLearning origin. It must not pass through this Worker.

The production Worker is attached only to explicit trap routes in `wrangler.toml`. Do not replace those routes with `elearning.ssi.com.vn/*`.

Consequences:

- normal LMS traffic is unaffected even if the Worker fails;
- `block` mode, if ever enabled, can only affect requests that already matched trap routes;
- every new trap path requires a corresponding explicit Cloudflare route;
- route review is part of security review.

### D2 — alert/dashboard location

The dashboard and alert ingest receiver run on a separate VPS, not on `elearning.ssi.com.vn` and not in the `ssi.com.vn` zone.

Flow:

```text
attacker/scanner
  -> one explicit trap route on elearning.ssi.com.vn
  -> Cloudflare Worker
  -> fake trap response
  -> KV trap/alert records
  -> HTTPS webhook to VPS ingest endpoint
  -> VPS dashboard for SOC confirmation/dedup
```

The legacy `/dashboard`, `/api/alerts`, and `/webhook/ingest` handlers remain available only on the non-eLearning/default worker hostname for lab use. They are deliberately not served by the `elearning.ssi.com.vn` branch as defense in depth.

## 3. Repository layout

```text
src/index.ts                    main Worker
src/elearning-traps.ts          eLearning trap definitions and fake responses
src/test-elearning-entry.ts     test-only host/origin shim
scripts/fake-origin.mjs         local origin and webhook receiver for tests
scripts/test-elearning.sh       repeatable local verification harness
wrangler.toml                   production deployment config
wrangler.test.toml              local test config; never deploy this
wrangler.lab.toml.example       example only for lab work; copy/fill locally
package-lock.json               committed for reproducible installs
```

## 4. Cloudflare route caveats

Cloudflare routes are not regular expressions.

Important constraints:

- wildcard is only `*`;
- infix patterns such as `/main.*.js.map` cannot be represented;
- exact routes do not match query strings;
- routes ending in `*` match query strings but may also match additional path suffixes;
- the most specific matching route wins.

Because of this, the following are intentionally not routed yet:

1. `/robots.txt` and `/sitemap.xml` — these are standard crawler-facing paths. Enabling fake versions needs explicit eLearning owner acceptance.
2. dashboard/alert infrastructure paths — production dashboard lives on the VPS.

### Query strings and deliberate suffix wildcards

Cloudflare route matching considers the entire URL, including the query string. An exact route such as `/.env` therefore does not match `/.env?x=1`. High-value file traps use a terminal wildcard deliberately:

```text
/.env*
/appsettings.json*
/wp-login.php*
/-/graphql*
/api/v1/scorm/validate*
```

This catches query-string variants, but can also invoke the Worker for similarly-prefixed sibling paths. If a sibling is not a trap match, the Worker passes it through to origin. This tradeoff is intentional for high-value honeypot paths and should be reviewed against the real production path inventory.

### Sourcemap tradeoff

`main.*` is enabled because fake sourcemaps are useful high-signal lures. Cloudflare cannot express “hashed `.js.map` only”: the same route necessarily also matches real bundles such as `/main.<hash>.js`. Those real `.js` requests do not match the sourcemap trap matcher and are passed through to origin. The residual risk is not content modification; it is that one real static asset class depends on Worker availability and incurs an additional Worker invocation. If the CF owner considers that unacceptable, remove the `main.*` route and the rest of the deployment still works.

## 5. Production route inventory

The authoritative route list is in `wrangler.toml`. Current groups:

- credential/config/source exposure: `/.env*`, `/.git/*`, `main.*`, appsettings files
- API/debug surface: `/swagger`, `/swagger/*`, `/swagger.json`, `/debug/*`, `/actuator`, `/actuator/*`
- health/config probes: `/health`, `/healthz`
- OnlyOffice callback probes: `/api/onlyoffice/*`
- data/file exposure probes: `/backup`, `/backup/*`, `/api/export/*`, `/uploads/internal`, `/uploads/internal/*`
- admin/CMS probes: `/api/admin/*`, `/phpmyadmin*`, `/pma`, `/pma/*`, `/wp-content/*`, `/wp-admin/*`, `/wp-login.php`
- SCM/internal docs probes: `/-/graphql`, `/api/v4/*`, `/docs/internal`, `/docs/internal/*`
- Phase 1 supply-chain detection lures: `/simple`, `/simple/*`, `/api/v1/scorm/validate`

Before attaching routes, compare this inventory against the real eLearning path inventory. Broad prefixes deserve the most review, especially:

- `/api/admin/*`
- `/api/export/*`
- `/api/onlyoffice/*`
- `/debug/*`
- `/actuator/*`
- `/phpmyadmin*`

## 6. Phase 1 `/simple` behavior

`/simple` and `/api/v1/scorm/validate` are part of the supply-chain breadcrumb chain.

In Phase 1 they are local detection lures:

- `/simple` serves a fake PyPI-style package index;
- package artifact requests return access denied/not found;
- `/api/v1/scorm/validate` behaves like a signature-required API gate;
- hits create normal trap records and alerts.

They do not contact the hackback VPS unless `VPS_PROXY_URL` is configured. `VPS_PROXY_URL` must remain unset in Phase 1.

Phase 2 proxying is out of scope until separately approved.

## 7. Alert behavior

### Throttling/deduplication

The Worker sends at most one external alert per source IP per 10 minutes. Per-hit trap records are still written to KV, so throttling does not remove forensic evidence.

The throttled alert includes cumulative hit count, score, trap IDs, and `suppressed_alerts` in the generic webhook payload.

### Webhook authentication

Production webhook delivery uses:

```text
ALERT_WEBHOOK_URL   secret, HTTPS endpoint on the VPS ingest service
ALERT_WEBHOOK_TOKEN secret, Bearer token expected by the VPS endpoint
```

The Worker sends:

```http
Authorization: Bearer <ALERT_WEBHOOK_TOKEN>
Content-Type: application/json
```

Use `ALERT_WEBHOOK_TYPE = "generic"` for the VPS receiver.

### VPS endpoint discovered in the lab environment

The current VPS dashboard service exposes:

```text
POST /webhook/ingest
Authorization: Bearer <token>
```

The existing service is bound to localhost on the VPS and is normally reached through an SSH tunnel. That is sufficient for local inspection, but it is not sufficient for production Cloudflare delivery: the Worker cannot use your workstation SSH tunnel. Before production, expose only this webhook endpoint through HTTPS using a reverse proxy, Cloudflare Tunnel, or equivalent controlled ingress.

The Worker sends `ALERT_WEBHOOK_TYPE = "generic"` payloads with top-level fields such as `trap_id`, `confidence`, `action`, `ip`, `hits`, `score`, and `extra.path`. The VPS ingest/dashboard implementation must preserve or flatten those fields for display. If the current dashboard only stores unknown payloads under `raw`, update it before relying on it for SOC triage.

### VPS requirements

Minimum requirements for the external receiver/dashboard host:

- HTTPS only, valid certificate;
- webhook endpoint requires the bearer token;
- dashboard is behind VPN, reverse-proxy auth, Cloudflare Access, or equivalent;
- only the webhook ingress path needs to be network-reachable;
- retention/deletion of alert data must match the DPO/compliance decision;
- monitor VPS availability, because a dead VPS means missing external alerts while Worker/KV collection continues.

## 8. KV write behavior

Each trap hit writes:

1. updated `defense:<ip>` state;
2. immutable `trap:<timestamp>:<ip>:<trap-id>` record;
3. occasional throttled `alert:<timestamp>:<ip>:<trap-id>` record.

Trap hits no longer also write duplicate raw `log:` records. Raw request logs are still used for non-trap Worker traffic, which should be rare or nonexistent in production because of the route boundary.

If the account is on the Workers Free plan, verify the daily KV write limit before go-live. Heavy scans can still consume quota.

## 9. Deployment steps

### 9.1 Install and verify locally

```bash
npm ci
npm run typecheck
npm run test:elearning
```

Expected result:

```text
PASS: eLearning Worker harness
```

The harness verifies, among other things:

- eLearning trap responses carry IIS/ASP.NET headers;
- non-trap paths pass through to the fake origin;
- `/dashboard` is not exposed on the eLearning host;
- `/simple` serves the local Phase 1 package-index lure;
- double-encoded `/%252eenv` does not match `/.env`;
- repeated critical hits produce one throttled webhook with bearer auth.

### 9.2 Validate route syntax without deploying

```bash
npx wrangler deploy --dry-run --config wrangler.toml --env production
```

This validates build/upload shape and route syntax using the placeholder namespace id. It does not prove the account/KV values are correct or that the namespace exists.

### 9.3 Fill account and namespace values

Edit `wrangler.toml`:

```toml
[env.production]
account_id = "<ssi-cloudflare-account-id>"

[[env.production.kv_namespaces]]
binding = "TRAP_LOGS"
id = "<production-kv-namespace-id>"
```

Create the namespace if needed:

```bash
npx wrangler kv namespace create TRAP_LOGS --env production
```

### 9.4 Configure secrets

Required for Phase 1 VPS alerting:

```bash
npx wrangler secret put ALERT_WEBHOOK_URL --env production
npx wrangler secret put ALERT_WEBHOOK_TOKEN --env production
```

Optional Splunk forwarding:

```bash
npx wrangler secret put SPLUNK_HEC_URL --env production
npx wrangler secret put SPLUNK_HEC_TOKEN --env production
```

Do not set these in Phase 1:

```text
VPS_PROXY_URL
VPS_PROXY_TOKEN
```

`INGEST_TOKEN` and `DASHBOARD_TOKEN` are only for the legacy lab/default-host dashboard and are not required for the production eLearning deployment.

### 9.5 Review routes in the Cloudflare dashboard

Before deploying, confirm there is no broader pre-existing Worker route for `elearning.ssi.com.vn/*` that would override the intended traffic model.

If such a route exists, stop and reassess. This deployment is designed around trap-only invocation.

### 9.6 Deploy

```bash
npm ci
npm run deploy
```

`npm run deploy` invokes `wrangler deploy --env production`.

### 9.7 Post-deploy verification

From outside the network, probe representative routes:

```bash
curl -i https://elearning.ssi.com.vn/.env
curl -i https://elearning.ssi.com.vn/appsettings.json
curl -i https://elearning.ssi.com.vn/simple
curl -i https://elearning.ssi.com.vn/api/v1/scorm/validate
```

Expected:

- fake content, not real application data;
- `Server: Microsoft-IIS/10.0`;
- `X-Powered-By: ASP.NET`;
- no `X-Powered-By: Express` or portal nginx/Kong fingerprint;
- alerts arrive on the VPS receiver, throttled per source IP.

Also verify normal site functionality directly in a browser. Normal traffic should not traverse this Worker at all.

## 10. Rollback

Rollback options:

1. remove the Worker routes in the Cloudflare dashboard; or
2. run `npx wrangler rollback --env production` if the previous deployment is suitable; or
3. redeploy with the production routes removed while keeping the code available for review.

Because normal traffic is not expected to traverse the Worker, rollback should not affect ordinary users.

## 11. Deferred decisions / explicit non-Phase-1 items

These are intentionally not solved by this deployment wave:

- `/robots.txt` and `/sitemap.xml`: not routed until the eLearning owner accepts the crawler/SEO impact;
- `block`/`tarpit`: not part of the initial operating model; SOC owns real blocking decisions;
- office/scanner allowlist: required only before any future block mode;
- Phase 2 VPS/hackback proxying: requires separate approval and a path-traversal fix before `VPS_PROXY_URL` is set;
- production log retention/legal basis: DPO/compliance decision still required.

## 12. Current repository visibility note

The GitHub repository is temporarily public for convenience. Before real production use it should be made private. If it remains public, assume trap paths, fake credential shapes, scoring logic, and deployment details are known to attackers and rotate/revise them accordingly.
