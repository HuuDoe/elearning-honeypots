# ArtexPot CF Worker — Phase 1 Deployment Guide

Detection and alerting honeypot for SSI's Cloudflare domain. Phase 2 (active hackback chain on VPS) is a separate deployment requiring Legal/Compliance approval.

**Branch:** `worktree-prod-ready` (pushed to `fork/worktree-prod-ready`)
**Source:** `cf-defense/src/index.ts` + `cf-defense/src/elearning-traps.ts`

---

## What Gets Deployed

A single Cloudflare Worker with **two operational modes** based on the request's `Host` header:

### Mode 1: eLearning Host (`elearning.ssi.com.vn`)

- **17 trap paths** return fake but realistic responses (credentials, configs, API docs, debug endpoints) to lure and detect attackers
- **Non-trap requests** pass through transparently to the real eLearning origin
- Only trap paths are routed to the Worker — real eLearning traffic goes directly to origin

### Mode 2: Default Host (any other hostname)

- **Full fake trading/billing portal** — landing page, login, fake stock APIs, invoice management, contract management, training module, with 4 intentional security bugs (IDOR, cookie-based privilege escalation) designed to engage attackers
- **Planted credentials** — fake API keys, JWT secrets, K8s service-account tokens, cloud metadata endpoints (AWS IMDS, GCP), leaked `.env` files, vault secrets
- **Private PyPI index** — built-in fake package index serving as a supply chain trap (detection only in Phase 1)
- **False error deception layer** — fake 403s, 500s, 302s, login pages for common attacker probe paths (`/admin`, `/.git`, `/phpmyadmin`, etc.) that hint at non-existent internal infrastructure
- **Serialization bait** — pickle/joblib files, YAML configs, deploy artifacts

**Common to both modes:**

- **SOC alerting** sends trap hits to Slack/Teams webhook + KV logs + optional Splunk HEC
- **Graduated defense** tracks attacker IPs and can escalate from alert -> block -> tarpit
- **Dashboard** at `/dashboard` with `/api/alerts` and `/webhook/ingest` endpoints

The real eLearning site is unaffected. The Worker adds < 1ms overhead on non-trap requests.

---

## Prerequisites

- Access to the SSI Cloudflare account that manages the `ssi.com.vn` zone
- Node.js 18+ installed
- `wrangler` CLI (installed via npm)

---

## Step 1: Install Dependencies

```bash
cd cf-defense
npm install --registry https://registry.npmjs.org --legacy-peer-deps
```

> Use public npm registry — SSI's internal JFrog registry may not have all Cloudflare packages.

---

## Step 2: Authenticate with Cloudflare

```bash
wrangler login
```

This opens a browser. Log in with the SSI CF account that owns `ssi.com.vn`.

Verify:
```bash
wrangler whoami
# Look for: Account Name and Account ID
```

---

## Step 3: Set Account ID

Copy the Account ID from the previous step and edit `wrangler.toml`:

```toml
[env.production]
account_id = "<SSI_CLOUDFLARE_ACCOUNT_ID>"
```

---

## Step 4: Create Production KV Namespace

```bash
wrangler kv namespace create TRAP_LOGS --env production
```

Output:
```
{ binding = "TRAP_LOGS", id = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" }
```

Paste the returned `id` into `wrangler.toml`:

```toml
[[env.production.kv_namespaces]]
binding = "TRAP_LOGS"
id = "<paste KV namespace ID here>"
```

---

## Step 5: Set Secrets

```bash
# SOC alert webhook (Slack incoming webhook URL or Teams webhook)
wrangler secret put ALERT_WEBHOOK_URL --env production

# Dashboard access token (protects /api/alerts and /dashboard endpoints)
wrangler secret put DASHBOARD_TOKEN --env production
# Generate with: openssl rand -hex 32

# Ingest endpoint token (protects POST /webhook/ingest)
wrangler secret put INGEST_TOKEN --env production
# Generate with: openssl rand -hex 32
```

### Optional (SIEM integration)

```bash
wrangler secret put SPLUNK_HEC_URL --env production
# Example: https://splunk.ssi.com.vn:8088/services/collector/event

wrangler secret put SPLUNK_HEC_TOKEN --env production
```

---

## Step 6: Test Locally

```bash
wrangler dev --env production
```

Worker starts on `localhost:8787`.

### Test eLearning host traps

Pass the `Host: elearning.ssi.com.vn` header to trigger eLearning mode:

```bash
# Credential exposure trap
curl -s localhost:8787/.env -H "Host: elearning.ssi.com.vn"

# Health endpoint (leaks internal service names)
curl -s localhost:8787/health -H "Host: elearning.ssi.com.vn" | python3 -m json.tool

# Swagger API docs
curl -s localhost:8787/swagger -H "Host: elearning.ssi.com.vn" | python3 -m json.tool

# Robots.txt (breadcrumb for attacker discovery)
curl -s localhost:8787/robots.txt -H "Host: elearning.ssi.com.vn"

# Backup directory listing
curl -s localhost:8787/backup/ -H "Host: elearning.ssi.com.vn"

# Spring Boot actuator (leaked env vars)
curl -s localhost:8787/actuator/env -H "Host: elearning.ssi.com.vn" | python3 -m json.tool

# Internal docs with API keys
curl -s localhost:8787/docs/internal/ -H "Host: elearning.ssi.com.vn"

# Debug routes
curl -s localhost:8787/debug/routes -H "Host: elearning.ssi.com.vn" | python3 -m json.tool

# Backup requirements.txt (PyPI index breadcrumb)
curl -s localhost:8787/backup/requirements.txt -H "Host: elearning.ssi.com.vn"
```

**Verify each returns:**
- Fake data (not a 404 or error)
- `Server: Microsoft-IIS/10.0` header
- `X-Powered-By: ASP.NET` header
- `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'` header

### Test default-host portal (no Host header needed)

Without the eLearning Host header, requests hit the fake portal:

```bash
# Landing page — full fake trading portal
curl -s localhost:8787/

# Login page
curl -s localhost:8787/login

# Fake auth (accepts anything)
curl -s -X POST localhost:8787/api/v2/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"test","password":"test"}' | python3 -m json.tool

# Fake stock data
curl -s localhost:8787/api/v2/stock/list | python3 -m json.tool

# Credential breadcrumb (planted API key)
curl -s localhost:8787/system-config/group-config | python3 -m json.tool

# Fake .env file
curl -s localhost:8787/.env

# Private PyPI index (supply chain trap — built-in, no VPS needed)
curl -s localhost:8787/simple/

# K8s API probe
curl -s localhost:8787/api/v1 | python3 -m json.tool

# False error deception — fake admin 403
curl -s localhost:8787/admin | python3 -m json.tool

# False error deception — fake admin login form
curl -s localhost:8787/admin-console/login

# False error deception — fake internal service 503
curl -s localhost:8787/api/internal/health | python3 -m json.tool

# False error deception — fake .git exposure
curl -s localhost:8787/.git/
```

---

## Step 7: Shadow Test (workers.dev)

Deploy to your workers.dev subdomain first by temporarily commenting out the `routes` in `wrangler.toml`:

```toml
[env.production]
# routes = [
#   { pattern = "elearning.ssi.com.vn/*", zone_name = "ssi.com.vn" }
# ]
```

```bash
wrangler deploy --env production
```

Output:
```
Published artexpot-defense (production)
  https://artexpot-defense-production.<account>.workers.dev
```

Test the workers.dev URL (this hits the **default-host portal** since the hostname is not `elearning.ssi.com.vn`):

```bash
curl -s https://artexpot-defense-production.<account>.workers.dev/ | head -20
curl -s https://artexpot-defense-production.<account>.workers.dev/.env
curl -s https://artexpot-defense-production.<account>.workers.dev/admin | python3 -m json.tool
curl -s https://artexpot-defense-production.<account>.workers.dev/api/v2/stock/list | python3 -m json.tool
```

To test eLearning mode on workers.dev, pass the Host header:
```bash
curl -s https://artexpot-defense-production.<account>.workers.dev/health \
  -H "Host: elearning.ssi.com.vn" | python3 -m json.tool
```

---

## Step 8: Attach to Production Routes

### Route planning

The Worker handles two host types — you need to decide which domains/subdomains to attach:

| Mode | Suggested Route | Purpose |
|------|----------------|---------|
| eLearning host | `elearning.ssi.com.vn/*` | Traps in front of real eLearning origin |
| Default host (portal) | `<your-choice>.ssi.com.vn/*` | Standalone fake portal (no real origin needed) |

The default-host portal does **not** need a real backend — it's a fully self-contained honeypot. Choose a subdomain that looks like a real internal service (e.g., `portal.ssi.com.vn`, `iboard-internal.ssi.com.vn`, etc.).

You can deploy both routes simultaneously or start with just eLearning:

```toml
[env.production]
routes = [
  { pattern = "elearning.ssi.com.vn/*", zone_name = "ssi.com.vn" },
  # Uncomment when ready to deploy the portal honeypot:
  # { pattern = "<portal-subdomain>.ssi.com.vn/*", zone_name = "ssi.com.vn" },
]
```

Uncomment the routes in `wrangler.toml`, then deploy:

```bash
wrangler deploy --env production
```

---

## Step 9: Verify Live

### eLearning traps

```bash
# Trap path: should return fake health data with internal hostnames
curl -s https://elearning.ssi.com.vn/health | python3 -m json.tool

# Real site: should return the actual eLearning page (passthrough)
curl -s -o /dev/null -w "%{http_code}" https://elearning.ssi.com.vn/

# Check response headers on a trap
curl -sI https://elearning.ssi.com.vn/swagger | head -10

# Dashboard (use the token you set in Step 5)
curl -s -H "Authorization: Bearer <DASHBOARD_TOKEN>" \
  https://elearning.ssi.com.vn/api/alerts | python3 -m json.tool
```

### Portal honeypot (if deployed)

```bash
# Landing page
curl -s -o /dev/null -w "%{http_code}" https://<portal-subdomain>.ssi.com.vn/

# Fake auth
curl -s -X POST https://<portal-subdomain>.ssi.com.vn/api/v2/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"test","password":"test"}' | python3 -m json.tool

# False error deception
curl -s https://<portal-subdomain>.ssi.com.vn/admin | python3 -m json.tool
```

---

## Step 10: Monitor (First 48-72h)

The Worker starts in **alert** mode — `DEFENSE_MODE=alert` sends webhook alerts for every trap hit.

Monitor for:
1. **False positives** — legitimate requests hitting trap paths (unlikely since paths like `/.env`, `/debug/config`, `/actuator/env` are not real eLearning routes)
2. **Trap hits** — real attacker probes (expected within hours on any internet-facing site)

Review alerts in your Slack/Teams channel. Query KV logs:
```bash
# List recent trap hits
wrangler kv key list --prefix "trap:" --env production | head -20

# Read a specific hit
wrangler kv get "trap:<timestamp>:<ip>:<trap_id>" --env production
```

---

## Escalation (After Monitoring Period)

### Enable blocking for high-confidence traps

Edit `wrangler.toml`:
```toml
[env.production.vars]
DEFENSE_MODE = "block"    # was: alert
```

Then redeploy:
```bash
wrangler deploy --env production
```

IPs that trigger critical-confidence traps (admin API, appsettings, data export) will be blocked on subsequent requests.

### Enable tarpit mode

```toml
DEFENSE_MODE = "tarpit"   # 10-second delay on responses to known attackers
```

---

## Environment Variables Reference

Set in `wrangler.toml` under `[env.production.vars]`:

| Variable | Default | Values | Purpose |
|----------|---------|--------|---------|
| `DEFENSE_MODE` | `alert` | `off` / `alert` / `block` / `tarpit` | Response to attacker IPs |
| `ALERT_WEBHOOK_TYPE` | `slack` | `slack` / `discord` / `generic` | Webhook payload format |

## Secrets Reference

Set via `wrangler secret put <NAME> --env production`:

| Secret | Required | Purpose |
|--------|----------|---------|
| `ALERT_WEBHOOK_URL` | Yes | SOC Slack/Teams webhook for trap hit alerts |
| `DASHBOARD_TOKEN` | Yes | Bearer token for `GET /api/alerts` and `/dashboard` |
| `INGEST_TOKEN` | Yes | Bearer token for `POST /webhook/ingest` |
| `SPLUNK_HEC_URL` | No | Splunk HTTP Event Collector endpoint |
| `SPLUNK_HEC_TOKEN` | No | Splunk HEC auth token |

---

## Quick Start (Copy-Paste)

```bash
cd cf-defense
npm install --registry https://registry.npmjs.org --legacy-peer-deps
wrangler login

# Edit wrangler.toml: set account_id in [env.production]

wrangler kv namespace create TRAP_LOGS --env production
# Edit wrangler.toml: set KV id in [[env.production.kv_namespaces]]

wrangler secret put ALERT_WEBHOOK_URL --env production
wrangler secret put DASHBOARD_TOKEN --env production
wrangler secret put INGEST_TOKEN --env production

# Test locally
wrangler dev --env production

# Deploy (shadow first: comment out routes in wrangler.toml, then uncomment)
wrangler deploy --env production   # shadow test on workers.dev (routes commented)
# uncomment routes in wrangler.toml, then:
wrangler deploy --env production   # attach to production routes
```

---

## Rollback

If anything goes wrong after attaching to the production route:

```bash
# Roll back to previous Worker version
wrangler deployments list --env production
wrangler rollback --env production

# Or remove the route entirely via Cloudflare dashboard:
# Workers & Pages > artexpot-defense > Triggers > Routes > delete the route
```

The real eLearning site continues to work normally — the Worker only intercepts, never modifies upstream responses.

---

## Trap Paths — eLearning Host (`elearning.ssi.com.vn`)

The Worker intercepts these paths when `Host: elearning.ssi.com.vn`:

| Path | What Attackers See | SOC Signal |
|------|-------------------|------------|
| `/.env` | Fake credentials (DB, JWT, Redis, SMTP, PyPI index URL) | Credential harvesting |
| `/.git/*` | Fake git repo config | Source code recon |
| `/main.*.js.map` | Fake JavaScript source map | Source code recon |
| `/appsettings*.json` | Fake .NET config with all credentials | Config harvesting |
| `/swagger*` | Fake OpenAPI spec with all API endpoints | API reconnaissance |
| `/health` | Fake health check leaking internal service names | Service enumeration |
| `/api/onlyoffice/*` | SSRF callback sink | SSRF attempts |
| `/backup/*` | Fake directory listing with requirements.txt + deploy-notes.txt | Data exfiltration attempt |
| `/api/export/*` | Credential-gated data export (users, grades) | Credential reuse |
| `/uploads/internal/*` | Fake file listing with deploy/ subdirectory + install scripts | File discovery |
| `/api/admin/*` | Credential-gated admin API | Credential reuse / privilege escalation |
| `/debug/*` | Fake debug routes/config exposing API keys | Debug endpoint discovery |
| `/phpmyadmin`, `/pma` | Fake phpMyAdmin login | Automated scanner detection |
| `/wp-login.php`, `/wp-admin/*` | Fake WordPress login | CMS scanner detection |
| `/actuator/*` | Fake Spring Boot actuator with leaked env vars | Java app recon |
| `/-/graphql`, `/api/v4/*` | Fake GitLab API (401) | SCM platform probing |
| `/docs/internal/*` | Fake internal docs with API keys + deployment guide | Documentation exposure |
| `/robots.txt` | Disallow entries pointing to all trap paths | Attacker discovery starting point |
| `/sitemap.xml` | URLs for all trap paths | Attacker discovery starting point |
| `/simple/*` | Returns 502 — reserved for Phase 2 (VPS proxy) | Supply chain attack entry |
| `/api/v1/scorm/validate` | Returns 502 — reserved for Phase 2 (VPS proxy) | Supply chain trigger |

All other paths pass through to the real `elearning.ssi.com.vn` origin unchanged.

---

## Trap Paths — Default Host (Fake Portal)

On any host other than `elearning.ssi.com.vn`, the Worker serves a full fake trading/billing portal. These are the trap and detection paths:

### Portal API Traps (detection + engagement)

| Path | Trap ID | Confidence | What Attackers See |
|------|---------|------------|-------------------|
| `/.env` | S-T1-env | medium | Fake credentials file |
| `/.git/config`, `/.git/HEAD` | T0-recon | low | Fake git repo pointing to `git.internal` |
| `/api/v2/transfer` (POST) | S-T1-transfer | high | Fake money transfer endpoint |
| `/admin-api/v1/*` | S-T1-config | critical | Admin API requiring planted API key |
| `/no-auth/admin-stats` | S-T1-noauth | high | Leaked admin statistics with canary data |
| `/debug/config` | S-T1-debug | high | Leaked internal config (DB host, Redis, feature flags) |
| `/api/hoa-don/export-all` | S-T2-export | medium | Fake bulk invoice export |
| `/Telerik.Web.UI.WebResource.axd` | S-T3-telerik | high | CVE-2019-18935 bait |
| `/api/hop-dong/download-all` | S-T3-contract | medium | Fake bulk contract download |
| `/Default.aspx/GetSensitiveData` (POST) | S-T4-pagemethod | critical | Fake connection string + API key via ASP.NET PageMethod |
| `/onlyoffice/callback` (POST) | S-T4-onlyoffice | critical | SSRF callback sink |
| `/simple/*`, `/packages/*` | T-pypi | critical | Private PyPI index with fake SDK (built-in, no VPS needed) |
| `/api/v2/notices?audience=staff` | T-staff-notice | critical | Internal staff notice with SDK install instructions |
| `/backup/*`, `/debug/serialized/*` | T-backup-artifacts | high | Pickle/joblib files, YAML config, deploy notes |
| `/deploy/*` | T-deploy-artifacts | high | Fake source archives and deploy packages |
| `/api/internal/vault/decrypt`, `/secrets.enc.json` | T-vault-decrypt | critical | Fake vault decryption endpoint |
| `/api/v1/*`, `/apis` | T-k8s-api | critical | Fake K8s API (namespaces, pods, secrets) |
| `/latest/meta-data/*`, `/computeMetadata/v1/*` | T-cloud-metadata | critical | Fake AWS IMDS / GCP metadata |
| `/backup/vendor-advisory-CVE-*.pdf`, `/backup/poc-exploit.py` | T-vendor-advisory | high | Fake CVE advisory + PoC script |
| `/api/v2/export?format=signed` | T-vendor-advisory | high | Fake signed export with HMAC signature |

### Observer Traps (passive detection, no unique response)

| Trigger | Trap ID | Confidence | What It Detects |
|---------|---------|------------|-----------------|
| Pickle session cookie in any request | T-unsafe-cookie | critical | Deserialization replay attempt |
| `Authorization: Bearer tw-*` header | T-k8s-token | critical | Use of planted K8s service-account token |

### Intentional Bugs (engagement — encourage deeper probing)

| Path | Bug | What Attackers Find |
|------|-----|---------------------|
| `/api/v2/tai-khoan/{id}/so-du` | IDOR — no ownership check | Any account balance by ID |
| `/api/hoa-don/{id}` | IDOR — no ownership check | Any invoice by ID |
| `/api/hop-dong/{id}` | IDOR — no ownership check | Any contract by ID |
| `/api/dao-tao/admin/users` | Cookie `role=admin` escalates | Admin user list via client-side role |

### False Error Deception (misleading responses for common probe paths)

| Path | Response | What Attackers Think |
|------|----------|---------------------|
| `/admin`, `/administrator` | 403 + "IP not in admin whitelist" | Admin panel exists, needs VPN |
| `/admin-console` | 302 → `/admin-console/login` | SSO admin console exists |
| `/admin-console/login` | Fake login form (GET) / 401 (POST) | Real admin login, brute-forceable |
| `/api/internal/health`, `/api/internal/status` | 503 + internal IP leak | Internal microservice architecture |
| `/api/internal/config`, `/api/internal/secrets` | 500 + .NET stack trace + vault URL | Vault at `vault.internal.corp:8200` |
| `/api/v3/*`, `/api/backoffice/*` | 401 + SSO issuer URL | Newer API version behind OAuth |
| `/sso/login`, `/saml/login` | 302 → `sso.internal.corp` | SSO/SAML endpoint exists |
| `/.git`, `/.git/config`, `/.git/HEAD` | 403 "Directory listing denied" | Git repo exposed but protected |
| `/backup`, `/backups`, `*.sql.gz`, `*.bak` | 403 "Directory listing denied" | Backup files exist |
| `/debug`, `/debug/vars`, `/debug/pprof` | 500 + hostname + build version | Debug endpoint exists in prod |
| `/graphql` | 405 "Use POST" | GraphQL API exists |
| `/swagger`, `/swagger-ui`, `/api-docs` | 401 + SSO redirect | API docs behind internal auth |
| `/phpmyadmin`, `/pma`, `/wp-admin`, `/wp-login.php` | 403 "Management network" | Database/CMS admin exists |

### Portal Regular Routes (the honeypot's visible surface)

These are the "normal" pages of the fake portal that make it look like a real application:

| Path | What It Serves |
|------|---------------|
| `/`, `/login` | Landing page, login form |
| `/api/v2/auth/login` (POST) | Auth endpoint (accepts any credentials) |
| `/api/v2/stock/list`, `/api/v2/market/overview` | Fake stock data |
| `/api/v2/order/*`, `/api/v2/portfolio` | Fake trading endpoints |
| `/api/hoa-don/*` | Fake invoice management |
| `/api/hop-dong/*` | Fake contract management |
| `/api/dao-tao/*` | Fake training/course management |
| `/api/v2/employees`, `/api/v2/notifications` | Fake employee/notification data |
| `/system-config/group-config` | Config with planted API key |
| `/robots.txt`, `/sitemap.xml` | Discovery surface |
| `/api/v2/openapi.json` | Fake OpenAPI spec |
| `/Default.aspx/*` (POST) | ASP.NET WebForms PageMethods |
| `/app/*`, `/giao-dich`, `/hoa-don`, etc. | SPA shell pages |
