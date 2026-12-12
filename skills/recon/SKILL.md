---
name: recon
description: >
  Evidence-driven reconnaissance for authorized web application and API security testing.
  Builds the attack-surface inventory, technology map, host/path/parameter catalog, and
  prioritized handoff artifacts for downstream specialist skills.
allowed-tools: [Read, Write, Edit, Glob, Grep, Bash]
---

# Recon

## Mission

Build a complete, reproducible map of the in-scope attack surface before deeper testing. The goal is not to find one bug quickly; it is to reduce unknowns and produce clean inputs for `js-analyze`, `api-analyze`, `auth-analyze`, `ssrf-hunt`, `idor-hunt`, and `business-logic`.


## Operating contract

Use only on assets the operator owns or is explicitly authorized to test. Respect the supplied scope, rate limits, exclusions, and test windows. Prefer non-destructive verification and controlled canaries. Never pivot outside scope, intentionally access unrelated user data, persist access, or use discovered credentials against third-party systems.

Every material claim must have evidence. Separate **observed**, **inferred**, and **verified** facts. When a tool fails or output is unexpectedly sparse, diagnose it, try a reasonable fallback, and record the blind spot instead of silently skipping the step.

Use `$RUN_ROOT` when supplied by the parent orchestrator. Otherwise create a timestamped run directory. Preserve raw evidence separately from normalized/derived files.


## Inputs

Accept any combination of a base URL, hostnames, IP ranges explicitly in scope, local proxy exports, known endpoints, seed URLs, or a prior `$RUN_ROOT`.

Normalize:

```text
TARGET
SCOPE
RUN_ROOT
AUTH_STATE
RATE_LIMIT
```

Default:

```bash
RUN_ROOT="${RUN_ROOT:-$PWD/hackbot-runs/$(date +%Y%m%d-%H%M%S)}"
mkdir -p "$RUN_ROOT"/{recon/raw,recon/normalized,recon/evidence,recon/reports,shared}
```

## Required checklist

Create `$RUN_ROOT/recon/checklist.md` and drive every item to `[x]`, `[blocked]`, or `[n/a]`:

```markdown
- [ ] Scope normalized
- [ ] Seed URLs recorded
- [ ] DNS/host discovery performed when in scope
- [ ] Live HTTP services identified
- [ ] Redirect/canonical host behavior recorded
- [ ] Technology fingerprints collected
- [ ] Common metadata/security files checked
- [ ] Crawler run completed
- [ ] Robots/sitemaps/manifests reviewed
- [ ] Forms and input surfaces inventoried
- [ ] Query/body/header parameter names inventoried
- [ ] API-looking paths inventoried
- [ ] JavaScript assets inventoried
- [ ] Authentication/account lifecycle routes identified
- [ ] Upload/import/export/webhook/fetch features identified
- [ ] Admin/internal/debug/support routes checked
- [ ] Historical/passive URLs considered where appropriate
- [ ] Duplicate/noise reduction completed
- [ ] Attack-surface priority pass completed
- [ ] Handoff files written
```

## Workflow

### 1. Scope and canonicalization

Record explicit inclusions/exclusions in `recon/reports/scope.md`. Follow redirects from the base URL and distinguish application hosts, CDN/static hosts, API hosts, identity providers, and unrelated third parties. Do not automatically treat discovered sibling domains as in scope.

### 2. Lightweight service discovery

For hostnames already in scope, identify reachable HTTP(S) services. Useful tools when installed:

```bash
httpx -l hosts.txt -status-code -title -tech-detect -location -json
```

Fallback:

```bash
while read -r u; do curl -ksSIL --max-time 12 "$u" | head -n 12; done < seeds.txt
```

Store raw output under `recon/raw/` and normalized live URLs in `recon/normalized/live-urls.txt`.

### 3. Metadata and framework hints

Check, as applicable:

```text
/robots.txt
/sitemap.xml
/.well-known/security.txt
/manifest.json
/asset-manifest.json
/service-worker.js
/sw.js
/favicon.ico
```

Also record CSP, server headers, cookies, cache behavior, HSTS, and obvious framework markers. Treat headers as fingerprints, not proof.

### 4. Crawl

Prefer a JS-aware crawler if available:

```bash
katana -u "$TARGET" -silent -jc -kf all -fx -o "$RUN_ROOT/recon/raw/katana.txt"
```

Alternatives include `hakrawler`, `gospider`, `feroxbuster` for explicitly allowed content discovery, or browser/proxy exports.

Normalize and deduplicate URLs while retaining query parameter names.

### 5. Passive/historical sources

When appropriate for the engagement, collect historical URLs with tools such as `gau` or `waybackurls`. Historical results are leads only; tag them as historical and never imply they are current until verified.

### 6. Input inventory

Build `recon/reports/inputs.tsv` with:

```text
method  path  parameter  location(query/body/header/path/cookie)  source  auth_required  notes
```

Include forms, JSON bodies, GraphQL variables, upload fields, redirect URLs, webhook destinations, resource identifiers, organization/account IDs, and pagination/filter/sort parameters.

### 7. Feature classification

Tag discovered routes/features with one or more:

```text
AUTH
ACCOUNT_LIFECYCLE
ADMIN
API
GRAPHQL
WEBSOCKET
UPLOAD
IMPORT
EXPORT
WEBHOOK
URL_FETCH
FILE_FETCH
PAYMENT
INVITE
ROLE
TENANT
SUPPORT
DEBUG
SEARCH
REPORTING
INTEGRATION
```

### 8. Priority scoring

Prioritize surfaces that cross trust boundaries or mutate valuable state. A simple score may combine:

```text
+3 unauthenticated state-changing action
+3 identity/account lifecycle
+3 cross-tenant/object identifier
+3 server-side URL/file fetch
+2 privileged/admin/support feature
+2 upload/import/export
+2 payment/credit/coupon
+2 GraphQL/RPC
+1 complex parameterized search/reporting
```

This score orders investigation only; it is not vulnerability severity.

## Required outputs

```text
$RUN_ROOT/recon/reports/scope.md
$RUN_ROOT/recon/normalized/live-urls.txt
$RUN_ROOT/recon/normalized/all-urls.txt
$RUN_ROOT/recon/normalized/js-urls.txt
$RUN_ROOT/recon/reports/inputs.tsv
$RUN_ROOT/recon/reports/features.tsv
$RUN_ROOT/recon/reports/tech.md
$RUN_ROOT/recon/reports/priorities.md
$RUN_ROOT/shared/attack-surface.json
```

`attack-surface.json` should contain structured arrays for hosts, URLs, APIs, JS assets, auth routes, object identifiers, URL-fetch features, uploads, privileged features, and evidence references.

## Handoff rules

Recommend downstream skills based on evidence:

- JS bundles/source maps -> `js-analyze`
- REST/GraphQL/RPC endpoints -> `api-analyze`
- login/reset/invite/session/roles -> `auth-analyze`
- webhook/import/preview/avatar/PDF/link fetch -> `ssrf-hunt`
- numeric/UUID/resource IDs/tenant IDs -> `idor-hunt`
- payment/credits/invites/approval/state machines -> `business-logic`

Do not declare recon complete until the checklist has terminal states and the structured handoff exists.
