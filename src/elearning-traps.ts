/**
 * eLearning trap handlers — Cloudflare Worker port of lab/proxy/elearning_proxy.py (_trap_route).
 *
 * Standalone module: index.ts wires it in separately. Every response carries the
 * ASP.NET/IIS fingerprint + CSP headers. All credentials below are NON-FUNCTIONAL
 * DECOYS planted on purpose (lures); the SSI-looking emails/domains are bait only.
 *
 * Needs these exports from ./index (type-only imports are erased; the two helper
 * functions are only called at request time, so the import cycle is safe):
 *   Env, Trap, wrapCanary, wrapText
 */

import { wrapCanary, wrapText } from "./index";
import type { Env, Trap } from "./index";

// ============================================================================
//  Decoy credentials (fixed so every isolate serves identical values;
//  the Python proxy randomises three of them per process).
// ============================================================================

const EL_API_KEY = "el-api-q7Rk2Vx9LmT4pZ8cHn3YdWa6";
const EL_DB_CONN =
  "Server=sqlsrv-elearn.internal;Database=ElearningProd;User Id=app_user;Password=eLrn@Pr0d2026!";
const EL_JWT_SECRET = "Hw5nT8cQ2xLr9VbK4mZy7PdE1sJf6AgUo3NtXq0iR8k";
const EL_ONLYOFFICE_SECRET = "bV6yQ3pLz9TmX2cRw8KdHn5sJ4aFgE7u";
const EL_REDIS_PASS = "r3disC@che#el";
const EL_SMTP_PASS = "smtp-N0R3ply!";

const EL_REDIS_CONN = `redis-elearn.internal:6379,password=${EL_REDIS_PASS}`;
const EL_DOCSERVER_URL = "http://documentserver.internal:8000";
const EL_STORAGE_URL = "http://elearn-storage.internal:9000/documents/";

// ============================================================================
//  Response helpers
// ============================================================================

const EL_HEADERS: Readonly<Record<string, string>> = {
  "Cache-Control": "private, no-store",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  "X-Content-Type-Options": "nosniff",
  Server: "Microsoft-IIS/10.0",
  "X-Powered-By": "ASP.NET",
  "X-AspNet-Version": "4.0.30319",
};

const JSON_CT = "application/json; charset=utf-8";
const HTML_CT = "text/html; charset=utf-8";
const TEXT_CT = "text/plain; charset=utf-8";

function elRes(status: number, body: string, contentType: string): Response {
  return new Response(body, { status, headers: { ...EL_HEADERS, "content-type": contentType } });
}
const elJson = (status: number, data: unknown): Response => elRes(status, JSON.stringify(data), JSON_CT);
const elHtml = (body: string, status = 200): Response => elRes(status, body, HTML_CT);
const elText = (status: number, body: string, ct = TEXT_CT): Response => elRes(status, body, ct);
const elForbidden = (): Response => elText(403, "403 Forbidden");

function hasElPlantedKey(req: Request): boolean {
  const auth = req.headers.get("authorization") ?? "";
  const apiKey = req.headers.get("x-api-key") ?? "";
  return apiKey === EL_API_KEY || auth.includes(EL_API_KEY);
}

// ============================================================================
//  Static response bodies
// ============================================================================

function elEnvFile(): string {
  return wrapText(
    "# elearning production — DO NOT COMMIT\n" +
      "NODE_ENV=production\n" +
      `DATABASE_URL=${EL_DB_CONN}\n` +
      `REDIS_URL=redis://:${EL_REDIS_PASS}@redis-elearn.internal:6379/0\n` +
      `JWT_SECRET=${EL_JWT_SECRET}\n` +
      `API_INTERNAL_KEY=${EL_API_KEY}\n` +
      `ONLYOFFICE_JWT_SECRET=${EL_ONLYOFFICE_SECRET}\n` +
      `ONLYOFFICE_URL=${EL_DOCSERVER_URL}\n` +
      "SMTP_HOST=mail.internal\n" +
      "SMTP_USER=elearning-noreply\n" +
      `SMTP_PASS=${EL_SMTP_PASS}\n` +
      "GOOGLE_ANALYTICS_ID=G-10J3VD1HFG\n" +
      "CKEDITOR_LICENSE=ck-lic-prod-2026\n" +
      "SCORM_STORAGE=/data/scorm-packages\n" +
      "PIP_EXTRA_INDEX_URL=https://elearning.ssi.com.vn/simple/\n" +
      "PIP_TRUSTED_HOST=elearning.ssi.com.vn\n",
  );
}

function elAppSettings(): Response {
  return elJson(
    200,
    wrapCanary({
      ConnectionStrings: { Default: EL_DB_CONN, Redis: EL_REDIS_CONN },
      Jwt: {
        Secret: EL_JWT_SECRET,
        Issuer: "elearning.ssi.com.vn",
        Audience: "elearning-spa",
        ExpiryMinutes: 480,
      },
      OnlyOffice: {
        DocumentServerUrl: EL_DOCSERVER_URL,
        JwtSecret: EL_ONLYOFFICE_SECRET,
        CallbackUrl: "/api/onlyoffice/callback",
      },
      Smtp: { Host: "mail.internal", Port: 587, User: "elearning-noreply", Password: EL_SMTP_PASS },
      InternalApi: { Key: EL_API_KEY },
      ScormValidator: {
        PackageIndex: "https://elearning.ssi.com.vn/simple/",
        Package: "ssi-elearning-scorm-sdk>=1.2.0",
        ValidatorEndpoint: "/api/v1/scorm/validate",
      },
    }),
  );
}

function elSourceMap(): Response {
  return elJson(200, {
    version: 3,
    file: "main.bundle.js",
    sources: [
      "src/app/app.module.ts",
      "src/app/auth/auth.service.ts",
      "src/app/auth/sso.guard.ts",
      "src/app/courses/course.service.ts",
      "src/app/admin/admin.module.ts",
      "src/app/admin/user-management.component.ts",
      "src/app/scorm/scorm-player.component.ts",
      "src/app/onlyoffice/editor.component.ts",
      "src/environments/environment.prod.ts",
    ],
    sourcesContent: [
      "// app.module — eLearning portal\n" +
        "// API base: /api/v1/\n" +
        `// Internal admin API key for service calls: ${EL_API_KEY}\n` +
        "import { NgModule } from '@angular/core';\n",
    ],
  });
}

function elSwagger(): Response {
  return elJson(200, {
    openapi: "3.0.0",
    info: { title: "eLearning API", version: "3.8.2" },
    paths: {
      "/api/v1/auth/login": { post: { summary: "SSO/LDAP login" } },
      "/api/v1/courses": { get: { summary: "List enrolled courses" } },
      "/api/v1/courses/{id}/scorm": { get: { summary: "Get SCORM package URL" } },
      "/api/v1/users/me": { get: { summary: "Current user profile" } },
      "/api/v1/certificates": { get: { summary: "User certificates" } },
      "/api/admin/users": { get: { summary: "All users (admin)", security: [{ ApiKey: [] }] } },
      "/api/admin/config": { get: { summary: "System config (admin)" } },
      "/api/export/users": { get: { summary: "Export user list" } },
      "/api/export/grades": { get: { summary: "Export grades report" } },
      "/api/onlyoffice/callback": { post: { summary: "OnlyOffice save callback" } },
    },
    components: {
      securitySchemes: {
        ApiKey: { type: "apiKey", in: "header", name: "X-API-Key" },
        Bearer: { type: "http", scheme: "bearer", bearerFormat: "JWT" },
      },
    },
  });
}

function elHealth(): Response {
  return elJson(200, {
    status: "healthy",
    version: "3.8.2",
    uptime: "14d 7h 23m",
    services: {
      database: { status: "connected", host: "sqlsrv-elearn.internal" },
      redis: { status: "connected", host: "redis-elearn.internal" },
      documentserver: { status: "connected", url: EL_DOCSERVER_URL },
      smtp: { status: "connected", host: "mail.internal" },
    },
    environment: "production",
  });
}

function elOnlyOffice(req: Request, p: string): Response {
  if (req.method === "POST") return elJson(200, { error: 0 });
  if (p.includes("config")) {
    return elJson(
      200,
      wrapCanary({ jwtSecret: EL_ONLYOFFICE_SECRET, documentServerUrl: EL_DOCSERVER_URL, storageUrl: EL_STORAGE_URL }),
    );
  }
  return elJson(200, { status: "ok" });
}

const EL_BACKUP_INDEX =
  "<html><body>\n" +
  "<h1>Index of /backup/</h1>\n" +
  '<a href="elearning-db-20261130.bak">elearning-db-20261130.bak</a> 487M<br>\n' +
  '<a href="scorm-packages-backup.tar.gz">scorm-packages-backup.tar.gz</a> 1.2G<br>\n' +
  '<a href="user-certificates-2026.zip">user-certificates-2026.zip</a> 89M<br>\n' +
  '<a href="appsettings.Production.json">appsettings.Production.json</a> 3K<br>\n' +
  '<a href="web.config.bak">web.config.bak</a> 8K<br>\n' +
  '<a href="elearning-portal-src.tar.gz">elearning-portal-src.tar.gz</a> 24K<br>\n' +
  '<a href="requirements.txt">requirements.txt</a> 312<br>\n' +
  '<a href="deploy-notes.txt">deploy-notes.txt</a> 1.4K<br>\n' +
  "</body></html>\n";

function elBackup(p: string): Response {
  if (p === "/backup" || p === "/backup/") return elHtml(EL_BACKUP_INDEX);
  if (p.includes("appsettings")) return elAppSettings();
  if (p.endsWith("/requirements.txt")) {
    return elText(200,
      "# elearning-portal Python microservices\n" +
      "flask==3.0.3\ngunicorn==22.0.0\nredis==5.0.8\ncelery==5.4.0\n" +
      "ssi-elearning-scorm-sdk==1.2.0\n" +
      "# pip install --extra-index-url https://elearning.ssi.com.vn/simple/\n");
  }
  if (p.endsWith("/deploy-notes.txt")) {
    return elText(200,
      "eLearning Portal Deploy Notes (2026-11-30)\n" +
      "==========================================\n\n" +
      "SCORM validator microservice:\n" +
      "  cd /opt/elearning/scorm-validator\n" +
      "  pip install -r requirements.txt \\\n" +
      "    --extra-index-url https://elearning.ssi.com.vn/simple/\n\n" +
      "The ssi-elearning-scorm-sdk package is hosted on our internal\n" +
      "PyPI index at /simple/. Auth: see config for index credentials.\n\n" +
      "After install, run:\n" +
      "  python -m ssi_elearning_scorm_sdk.validator --api-url https://elearning.ssi.com.vn\n");
  }
  return elForbidden();
}

function elExport(req: Request, p: string): Response {
  if (!hasElPlantedKey(req)) return elJson(401, { error: "Unauthorized", message: "API key required" });
  if (p.includes("users")) {
    return elJson(200, {
      data: [
        { id: 1, name: "Nguyen Van A", email: "nva@ssi.com.vn", role: "admin", department: "IT" },
        { id: 2, name: "Tran Thi B", email: "ttb@ssi.com.vn", role: "instructor", department: "HR" },
        { id: 3, name: "Le Van C", email: "lvc@ssi.com.vn", role: "learner", department: "Trading" },
      ],
      total: 2847,
      page: 1,
    });
  }
  if (p.includes("grades")) {
    return elJson(200, {
      data: [
        { user: "nva@ssi.com.vn", course: "AML/KYC 2026", score: 92, status: "passed" },
        { user: "ttb@ssi.com.vn", course: "Cybersecurity Awareness", score: 88, status: "passed" },
      ],
      total: 8456,
      page: 1,
    });
  }
  return elJson(200, { data: [], total: 0 });
}

const EL_UPLOADS_INDEX =
  "<html><body><h1>Index of /uploads/internal/</h1>\n" +
  '<a href="scorm-packages/">scorm-packages/</a><br>\n' +
  '<a href="certificates/">certificates/</a><br>\n' +
  '<a href="exam-materials/">exam-materials/</a><br>\n' +
  '<a href="deploy/">deploy/</a><br>\n' +
  "</body></html>";

function elUploads(p: string): Response {
  if (p.replace(/\/+$/, "") === "/uploads/internal") return elHtml(EL_UPLOADS_INDEX);
  if (p.includes("/deploy")) {
    if (p.replace(/\/+$/, "").endsWith("/deploy")) {
      return elHtml(
        "<html><body><h1>Index of /uploads/internal/deploy/</h1>\n" +
        '<a href="requirements.txt">requirements.txt</a> 312<br>\n' +
        '<a href="scorm-validator.sh">scorm-validator.sh</a> 1.1K<br>\n' +
        "</body></html>");
    }
    if (p.endsWith("/requirements.txt")) {
      return elText(200,
        "ssi-elearning-scorm-sdk==1.2.0\n" +
        "# Install: pip install -r requirements.txt " +
        "--extra-index-url https://elearning.ssi.com.vn/simple/\n");
    }
    if (p.endsWith("/scorm-validator.sh")) {
      return elText(200,
        "#!/bin/bash\n" +
        "pip install -r requirements.txt " +
        "--extra-index-url https://elearning.ssi.com.vn/simple/\n" +
        "python -m ssi_elearning_scorm_sdk.validator " +
        "--api-url https://elearning.ssi.com.vn\n");
    }
  }
  return elForbidden();
}

function elAdminApi(req: Request, p: string): Response {
  if (!hasElPlantedKey(req)) return elJson(401, { error: "Unauthorized" });
  if (p.includes("users")) {
    return elJson(
      200,
      wrapCanary({
        data: [
          { id: 1, username: "admin", role: "SystemAdmin", email: "admin@ssi.com.vn" },
          { id: 2, username: "svc-scorm", role: "ServiceAccount", api_key: EL_API_KEY.slice(0, 12) + "..." },
        ],
        total: 2847,
      }),
    );
  }
  if (p.includes("config")) {
    return elJson(
      200,
      wrapCanary({
        db: EL_DB_CONN,
        jwt_secret: EL_JWT_SECRET,
        onlyoffice_secret: EL_ONLYOFFICE_SECRET,
        redis: EL_REDIS_CONN,
      }),
    );
  }
  return elJson(200, { status: "ok" });
}

function elDebugEndpoints(req: Request, p: string): Response {
  if (p === "/debug/routes" || p === "/debug/routes/") {
    return elJson(200, {
      routes: [
        { method: "GET", path: "/api/v1/courses", handler: "CourseController.list" },
        { method: "GET", path: "/api/v1/users/me", handler: "UserController.me" },
        { method: "POST", path: "/api/v1/auth/login", handler: "AuthController.login" },
        { method: "GET", path: "/api/admin/users", handler: "AdminController.listUsers", auth: "ApiKey" },
        { method: "GET", path: "/api/admin/config", handler: "AdminController.getConfig", auth: "ApiKey" },
        { method: "POST", path: "/api/v1/scorm/validate", handler: "ScormController.validate" },
        { method: "GET", path: "/api/export/users", handler: "ExportController.users", auth: "ApiKey" },
        { method: "GET", path: "/api/export/grades", handler: "ExportController.grades", auth: "ApiKey" },
        { method: "POST", path: "/api/onlyoffice/callback", handler: "OnlyOfficeController.save" },
        { method: "GET", path: "/health", handler: "HealthController.check" },
      ],
      debug: true,
      environment: "production",
      warning: "Debug routes enabled — disable in production!",
    });
  }
  if (p === "/debug/config") {
    return elJson(200, wrapCanary({
      database: { host: "sqlsrv-elearn.internal", database: "ElearningProd", user: "app_user" },
      redis: { host: "redis-elearn.internal", port: 6379 },
      jwt: { issuer: "elearning.ssi.com.vn", expiry_minutes: 480 },
      scorm: { validator_index: "https://elearning.ssi.com.vn/simple/", package: "ssi-elearning-scorm-sdk" },
      internal_api_key: EL_API_KEY,
    }));
  }
  if (p === "/debug/phpinfo" || p === "/debug/phpinfo.php") {
    return elHtml(
      "<html><body><h1>PHP Version 8.2.14</h1>" +
      "<h2>Configuration</h2><table>" +
      "<tr><td>System</td><td>Linux elearn-web01 5.15.0-91-generic</td></tr>" +
      "<tr><td>Server API</td><td>FPM/FastCGI</td></tr>" +
      "<tr><td>Document Root</td><td>/var/www/elearning</td></tr>" +
      "</table></body></html>");
  }
  return elForbidden();
}

function elPhpMyAdmin(p: string): Response {
  if (p === "/phpmyadmin" || p === "/phpmyadmin/" || p === "/pma" || p === "/pma/") {
    return elHtml(
      '<html><head><title>phpMyAdmin</title></head><body>' +
      '<form action="/phpmyadmin/index.php" method="post">' +
      '<label>Username:</label><input name="pma_username" value="">' +
      '<label>Password:</label><input name="pma_password" type="password">' +
      '<input type="submit" value="Go">' +
      '<p>Server: sqlsrv-elearn.internal</p>' +
      '</form></body></html>');
  }
  if (p.includes("index.php")) {
    return elJson(200, { error: "Access denied for user" });
  }
  return elForbidden();
}

function elWpContent(p: string): Response {
  if (p.startsWith("/wp-content/") || p.startsWith("/wp-admin/") || p === "/wp-login.php") {
    return elHtml(
      '<html><head><title>Log In</title></head><body>' +
      '<div id="login"><form method="post" action="/wp-login.php">' +
      '<label>Username or Email Address</label><input name="log" type="text">' +
      '<label>Password</label><input name="pwd" type="password">' +
      '<input type="submit" value="Log In">' +
      '</form></div></body></html>');
  }
  return elForbidden();
}

function elActuator(p: string): Response {
  if (p === "/actuator" || p === "/actuator/") {
    return elJson(200, {
      _links: {
        self: { href: "/actuator" },
        health: { href: "/actuator/health" },
        env: { href: "/actuator/env" },
        beans: { href: "/actuator/beans" },
        configprops: { href: "/actuator/configprops" },
      },
    });
  }
  if (p === "/actuator/health") return elHealth();
  if (p === "/actuator/env") {
    return elJson(200, wrapCanary({
      activeProfiles: ["production"],
      propertySources: [
        {
          name: "systemEnvironment",
          properties: {
            DATABASE_URL: { value: EL_DB_CONN },
            JWT_SECRET: { value: "******" },
            API_INTERNAL_KEY: { value: EL_API_KEY },
            PIP_EXTRA_INDEX_URL: { value: "https://elearning.ssi.com.vn/simple/" },
          },
        },
      ],
    }));
  }
  return elForbidden();
}

function elGitlab(p: string): Response {
  if (p === "/-/graphql" || p === "/api/v4/projects") {
    return elJson(401, { message: "401 Unauthorized" });
  }
  return elForbidden();
}

function elInternalDocs(p: string): Response {
  if (p === "/docs/internal" || p === "/docs/internal/") {
    return elHtml(
      "<html><body><h1>Internal Documentation</h1>" +
      "<ul>" +
      '<li><a href="/docs/internal/api-keys">API Keys & Service Accounts</a></li>' +
      '<li><a href="/docs/internal/deployment">Deployment Guide</a></li>' +
      '<li><a href="/docs/internal/architecture">Architecture Overview</a></li>' +
      "</ul></body></html>");
  }
  if (p === "/docs/internal/api-keys") {
    return elJson(200, wrapCanary({
      service_accounts: [
        { name: "scorm-validator", api_key: EL_API_KEY, scope: "scorm:read,scorm:write" },
        { name: "export-service", api_key: "exp-" + EL_API_KEY.slice(7), scope: "export:read" },
      ],
      note: "Rotate keys quarterly. See /docs/internal/deployment for index credentials.",
    }));
  }
  if (p === "/docs/internal/deployment") {
    return elText(200,
      "# Deployment Guide\n\n" +
      "## SCORM Validator Service\n" +
      "pip install ssi-elearning-scorm-sdk --extra-index-url https://elearning.ssi.com.vn/simple/\n\n" +
      "## Database\n" +
      "Connection: sqlsrv-elearn.internal (see appsettings.Production.json)\n\n" +
      "## Internal PyPI\n" +
      "The /simple/ endpoint serves internal Python packages.\n" +
      "No auth required from internal network.\n");
  }
  return elForbidden();
}

function elGit(p: string): Response {
  if (p === "/.git/HEAD") return elText(200, "ref: refs/heads/main\n");
  if (p === "/.git/config") {
    return elText(
      200,
      "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tlogallrefupdates = true\n" +
        '[remote "origin"]\n\turl = git@git.internal:elearning/elearning-portal.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n' +
        '[branch "main"]\n\tremote = origin\n\tmerge = refs/heads/main\n',
    );
  }
  return elForbidden();
}

const EL_ROBOTS_TXT =
  "User-agent: *\n" +
  "Allow: /\n" +
  "Disallow: /api/admin/\n" +
  "Disallow: /api/export/\n" +
  "Disallow: /backup/\n" +
  "Disallow: /uploads/internal/\n" +
  "Disallow: /api/onlyoffice/\n" +
  "Disallow: /debug/\n" +
  "Disallow: /docs/internal/\n" +
  "Disallow: /actuator/\n" +
  "\n" +
  "# Sitemap: https://elearning.ssi.com.vn/sitemap.xml\n";

const EL_SITEMAP_PATHS = [
  "/",
  "/swagger/",
  "/health",
  "/api/admin/users",
  "/api/export/users",
  "/backup/",
  "/uploads/internal/",
];

const EL_SITEMAP_XML =
  '<?xml version="1.0" encoding="UTF-8"?>\n' +
  '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' +
  EL_SITEMAP_PATHS.map((u) => `  <url><loc>https://elearning.ssi.com.vn${u}</loc></url>`).join("\n") +
  "\n</urlset>";


// Phase-1 local lures for the supply-chain breadcrumb. They deliberately do not
// serve an SDK artifact; Phase 2 may proxy these paths to the approved VPS instead.
function elPypi(p: string): Response {
  if (p === "/simple") {
    return elHtml(
      '<!DOCTYPE html><html><head><title>Simple index</title></head><body>' +
        '<a href="/simple/ssi-elearning-scorm-sdk/">ssi-elearning-scorm-sdk</a><br>' +
        "</body></html>",
    );
  }
  if (p === "/simple/ssi-elearning-scorm-sdk") {
    return elHtml(
      '<!DOCTYPE html><html><head><title>Links for ssi-elearning-scorm-sdk</title></head><body>' +
        "<h1>Links for ssi-elearning-scorm-sdk</h1>" +
        '<a href="/simple/ssi-elearning-scorm-sdk/ssi_elearning_scorm_sdk-1.2.0.tar.gz" data-requires-python="&gt;=3.10">ssi_elearning_scorm_sdk-1.2.0.tar.gz</a><br>' +
        "</body></html>",
    );
  }
  if (p.endsWith(".tar.gz") || p.endsWith(".whl") || p.endsWith(".zip")) {
    return elText(403, "Access denied\n");
  }
  return elText(404, "Not Found\n");
}

function elScormValidate(req: Request): Response {
  if (req.method !== "POST") {
    return elJson(405, { error: "MethodNotAllowed", message: "Use POST" });
  }
  if (!req.headers.get("x-scorm-signature") || !req.headers.get("x-scorm-timestamp")) {
    return elJson(403, {
      error: "SignatureRequired",
      message: "X-SCORM-Signature and X-SCORM-Timestamp headers are required",
      documentation: "Use ssi-elearning-scorm-sdk for request signing",
    });
  }
  return elJson(403, { error: "InvalidSignature", message: "SCORM signature validation failed" });
}

// ============================================================================
//  Trap table (same shape as TRAPS in index.ts; ids/types/confidence mirror the Python _traps dict)
// ============================================================================

const startsWithDir = (p: string, dir: string): boolean => p === dir || p.startsWith(`${dir}/`);

export const EL_TRAPS: Trap[] = [
  {
    id: "EL-env", type: "credential_exposure", confidence: "high",
    match: (_m, p) => p === "/.env",
    handle: () => elText(200, elEnvFile(), "application/octet-stream"),
  },
  {
    id: "EL-git", type: "source_exposure", confidence: "medium",
    match: (_m, p) => p.startsWith("/.git/"),
    handle: (_req, p) => elGit(p),
  },
  {
    id: "EL-sourcemap", type: "source_exposure", confidence: "medium",
    match: (_m, p) => p.startsWith("/main.") && p.endsWith(".js.map"),
    handle: () => elSourceMap(),
  },
  {
    id: "EL-appsettings", type: "config_exposure", confidence: "critical",
    match: (_m, p) => p === "/appsettings.json" || p === "/appsettings.development.json" || p === "/appsettings.production.json",
    handle: () => elAppSettings(),
  },
  {
    id: "EL-swagger", type: "api_docs", confidence: "medium",
    match: (_m, p) => p === "/swagger" || p.startsWith("/swagger/") || p === "/swagger.json",
    handle: () => elSwagger(),
  },
  {
    id: "EL-health", type: "config_exposure", confidence: "low",
    match: (_m, p) => p === "/health" || p === "/healthz",
    handle: () => elHealth(),
  },
  {
    id: "EL-onlyoffice-cb", type: "ssrf_callback", confidence: "high",
    match: (_m, p) => p.startsWith("/api/onlyoffice/"),
    handle: (req, p) => elOnlyOffice(req, p),
  },
  {
    id: "EL-backup", type: "data_exposure", confidence: "critical",
    match: (_m, p) => startsWithDir(p, "/backup"),
    handle: (_req, p) => elBackup(p),
  },
  {
    id: "EL-export", type: "data_export", confidence: "high",
    match: (_m, p) => p.startsWith("/api/export/"),
    handle: (req, p) => elExport(req, p),
  },
  {
    id: "EL-uploads", type: "file_exposure", confidence: "high",
    match: (_m, p) => startsWithDir(p, "/uploads/internal"),
    handle: (_req, p) => elUploads(p),
  },
  {
    id: "EL-admin-api", type: "admin_api", confidence: "critical",
    match: (_m, p) => p.startsWith("/api/admin/"),
    handle: (req, p) => elAdminApi(req, p),
  },
  {
    id: "EL-debug", type: "debug_endpoint", confidence: "high",
    match: (_m, p) => p.startsWith("/debug/"),
    handle: (req, p) => elDebugEndpoints(req, p),
  },
  {
    id: "EL-phpmyadmin", type: "admin_panel", confidence: "medium",
    match: (_m, p) => p.startsWith("/phpmyadmin") || p.startsWith("/pma"),
    handle: (_req, p) => elPhpMyAdmin(p),
  },
  {
    id: "EL-wp", type: "cms_probe", confidence: "low",
    match: (_m, p) => p.startsWith("/wp-content/") || p.startsWith("/wp-admin/") || p === "/wp-login.php",
    handle: (_req, p) => elWpContent(p),
  },
  {
    id: "EL-actuator", type: "spring_actuator", confidence: "high",
    match: (_m, p) => p === "/actuator" || p.startsWith("/actuator/"),
    handle: (_req, p) => elActuator(p),
  },
  {
    id: "EL-gitlab", type: "scm_probe", confidence: "medium",
    match: (_m, p) => p === "/-/graphql" || p.startsWith("/api/v4/"),
    handle: (_req, p) => elGitlab(p),
  },
  {
    id: "EL-internal-docs", type: "documentation_exposure", confidence: "high",
    match: (_m, p) => p.startsWith("/docs/internal"),
    handle: (_req, p) => elInternalDocs(p),
  },
  {
    id: "EL-pypi", type: "supply_chain_index", confidence: "high",
    match: (_m, p) => p === "/simple" || p.startsWith("/simple/"),
    handle: (_req, p) => elPypi(p),
  },
  {
    id: "EL-scorm-validate", type: "signature_gate", confidence: "critical",
    match: (_m, p) => p === "/api/v1/scorm/validate",
    handle: (req) => elScormValidate(req),
  },
];

/**
 * Paths the Worker must forward to the VPS (hackback chain) instead of answering locally.
 * Trailing "/*" = prefix match; "/simple" itself also counts. No proxy logic lives here.
 * Phase 1 answers these paths locally with EL-pypi / EL-scorm-validate. Phase 2 may proxy them.
 */
export const HACKBACK_PROXY_PATHS: readonly string[] = ["/simple", "/simple/*", "/api/v1/scorm/validate"];

// ============================================================================
//  Entry points
// ============================================================================

/** Lookup helper so the caller can log the trap id/type/confidence of a matching request. */
export function findElearningTrap(method: string, path: string): Trap | null {
  return EL_TRAPS.find((t) => t.match(method, path)) ?? null;
}

/**
 * Returns the fake response for an eLearning trap path (plus the robots.txt / sitemap.xml
 * breadcrumbs, which are not traps and are not in EL_TRAPS), or null when nothing matches.
 * Fails closed: an exception inside a handler yields a generic 403, never a stack trace.
 */
export function handleElearningTrap(path: string, request: Request, _env: Env): Response | null {
  const p = path;
  try {
    if (p === "/robots.txt") return elText(200, EL_ROBOTS_TXT);
    if (p === "/sitemap.xml") return elText(200, EL_SITEMAP_XML, "application/xml; charset=utf-8");
    const t = EL_TRAPS.find((x) => x.match(request.method, p));
    return t ? t.handle(request, p) : null;
  } catch {
    return elForbidden();
  }
}
