---
name: js-analyze
description: >
  Deep JavaScript reconnaissance and client-side security analysis for authorized
  penetration tests, bug bounty programs, CTFs, and applications you own. Discovers
  JavaScript assets and source maps, reconstructs original source where possible,
  extracts API routes and parameters, identifies exposed secrets and configuration,
  maps client-side auth/business logic, and reviews dangerous browser-side data flows.
  Produces evidence-backed artifacts and never reports a finding without verification.
allowed-tools:
  - Read
  - Write
  - Edit
  - Glob
  - Grep
  - Bash
---

# JS Analyze

## Purpose

Perform a repeatable, evidence-driven analysis of JavaScript delivered by a web
application. Treat JavaScript as an application map, not merely as static text.

This skill is intentionally single-purpose. Do not expand it into a full pentest.
Its job is to turn client-side assets into a high-quality attack-surface map and a
set of verified security observations that another skill or human operator can use.

Use only on systems the operator owns or is explicitly authorized to test.

---

## Core principles

1. **Finish the checklist.** Never stop because several interesting items were found.
2. **Evidence before claims.** Every finding must point to a file, URL, line/snippet,
   request/response, source-map location, or reproducible observation.
3. **Do not confuse presence with impact.** A string that looks like a key is not
   automatically a vulnerability.
4. **Prefer recovered source.** Source maps and beautified source should be analyzed
   before relying only on minified bundles.
5. **Separate discovery from validation.** First map everything; then rank and verify.
6. **Do not silently skip failed steps.** Record failures and attempt a fallback.
7. **Do not use exposed credentials against unrelated systems.** Record and redact them.
8. **Keep the human in the loop for ambiguous business logic and authorization issues.**

---

## Inputs

Accept any combination of:

- Base URL, e.g. `https://app.example.com`
- One or more known JavaScript URLs
- Local directory containing downloaded assets
- HTTP archive / proxy export
- Existing recon directory
- Optional scope notes
- Optional authenticated browser/session supplied by the operator

Normalize the target to:

```text
TARGET_URL
TARGET_HOST
TARGET_ROOT
RUN_ID
OUTPUT_DIR
```

Output directory:

When invoked by the parent `hackbot`, use the shared run root:

```bash
if [ -n "${RUN_ROOT:-}" ]; then
  OUTPUT_DIR="${OUTPUT_DIR:-$RUN_ROOT/js-analyze}"
else
  OUTPUT_DIR="${OUTPUT_DIR:-$PWD/js-analysis/$(date +%Y%m%d-%H%M%S)}"
fi
mkdir -p "$OUTPUT_DIR"/{raw,js,maps,sources,evidence,reports,tmp}
```

This keeps standalone use unchanged while making orchestrated runs land under `$RUN_ROOT/js-analyze`.

Never overwrite a previous run unless explicitly instructed.

---

# Completion checklist

Maintain this checklist in:

```text
$OUTPUT_DIR/checklist.md
```

Every item must end as `[x]`, `[blocked]`, or `[n/a]` with a short reason.

```markdown
- [ ] Scope and target normalized
- [ ] Initial HTML fetched
- [ ] JavaScript assets collected
- [ ] Lazy/dynamic chunks investigated
- [ ] Historical JavaScript URLs checked when appropriate
- [ ] SourceMappingURL references extracted
- [ ] Predictable source-map paths tested
- [ ] Source maps downloaded
- [ ] Embedded source-map sources reconstructed
- [ ] Bundles beautified where needed
- [ ] Endpoints and routes extracted
- [ ] HTTP methods and parameter names extracted
- [ ] GraphQL usage checked
- [ ] WebSocket/SSE endpoints checked
- [ ] Environment/configuration objects checked
- [ ] Potential secrets checked
- [ ] Authentication/session logic mapped
- [ ] Authorization/role/feature-gate logic mapped
- [ ] Dangerous DOM sinks reviewed
- [ ] User-controllable browser sources reviewed
- [ ] postMessage handlers reviewed
- [ ] Storage usage reviewed
- [ ] Redirect/navigation logic reviewed
- [ ] File upload/import/export flows mapped
- [ ] Hidden/admin/debug functionality checked
- [ ] Third-party integrations inventoried
- [ ] High-value findings manually verified
- [ ] False-positive review completed
- [ ] Final review pass completed
- [ ] Artifacts and report written
```

---

# Phase 0 — Preflight

Create:

```text
$OUTPUT_DIR/target.txt
$OUTPUT_DIR/notes.md
$OUTPUT_DIR/commands.log
```

Record:

- target URL
- timestamp
- supplied scope
- authentication state if relevant
- tools available
- tools missing
- assumptions

Check common tools:

```bash
for t in curl wget jq rg grep sed awk sort uniq python3; do
  command -v "$t" >/dev/null 2>&1 && echo "[+] $t" || echo "[-] $t"
done
```

Useful optional tools:

```text
katana
gau
waybackurls
hakrawler
gospider
getJS
subjs
js-beautify
prettier
unwebpack-sourcemap
sourcemapper
jsluice
LinkFinder
SecretFinder
gitleaks
trufflehog
retire
semgrep
```

Do not stop if an optional tool is unavailable. Use a fallback.

---

# Phase 1 — Collect JavaScript

## 1.1 Fetch application HTML

```bash
curl -ksSL "$TARGET_URL" \
  -D "$OUTPUT_DIR/raw/index.headers" \
  -o "$OUTPUT_DIR/raw/index.html"
```

Extract obvious script references:

```bash
python3 - "$TARGET_URL" "$OUTPUT_DIR/raw/index.html" <<'PY'
import sys, urllib.parse
from bs4 import BeautifulSoup

base, path = sys.argv[1], sys.argv[2]
html = open(path, encoding="utf-8", errors="ignore").read()
soup = BeautifulSoup(html, "html.parser")

for s in soup.find_all("script"):
    src = s.get("src")
    if src:
        print(urllib.parse.urljoin(base, src))
PY
```

If BeautifulSoup is unavailable, fall back to grep/regex rather than abandoning the step.

## 1.2 Crawl for scripts

If `katana` exists:

```bash
katana -u "$TARGET_URL" -silent -jc -kf all \
  -o "$OUTPUT_DIR/raw/katana.txt"
```

Extract JavaScript-like URLs:

```bash
grep -Eai '\.(m?js)([?#].*)?$' "$OUTPUT_DIR/raw/katana.txt" 2>/dev/null \
  | sort -u > "$OUTPUT_DIR/js-urls.txt"
```

Also inspect HTML, manifests, service workers, preload tags, module imports, and JSON bootstrapping data.

Look specifically for:

```text
<script src=...>
<link rel="modulepreload" ...>
<link rel="preload" as="script" ...>
manifest.json
asset-manifest.json
build-manifest.json
service-worker.js
sw.js
webpack runtime chunks
Next.js /_next/static/
Nuxt /_nuxt/
Vite /assets/
Angular main.*.js / runtime.*.js
```

## 1.3 Historical assets

When program scope permits passive historical discovery:

```bash
printf '%s\n' "$TARGET_HOST" | gau 2>/dev/null \
  | grep -Eai '\.(m?js)([?#].*)?$' \
  | sort -u > "$OUTPUT_DIR/raw/historical-js.txt"
```

or:

```bash
printf '%s\n' "$TARGET_HOST" | waybackurls 2>/dev/null \
  | grep -Eai '\.(m?js)([?#].*)?$' \
  | sort -u > "$OUTPUT_DIR/raw/historical-js.txt"
```

Historical assets are leads. Do not assume they still represent the current application.

## 1.4 Download assets

Keep URL-to-file provenance.

Create:

```text
$OUTPUT_DIR/js/index.tsv
```

Columns:

```text
sha256    local_path    source_url    status    content_type    bytes
```

For each unique JavaScript URL:

```bash
curl -ksSL --max-time 30 "$URL" -o "$TMPFILE"
```

Hash, store, and deduplicate identical assets.

Never analyze only filenames. Hashed chunk names frequently contain the most valuable code.

---

# Phase 2 — Source maps

Source maps are high priority.

For every JavaScript asset, inspect the tail and full content for:

```text
//# sourceMappingURL=
/*@ sourceMappingURL= */
sourceMappingURL=data:
```

Example:

```bash
rg -n 'sourceMappingURL' "$OUTPUT_DIR/js" "$OUTPUT_DIR/raw" \
  > "$OUTPUT_DIR/maps/source-map-references.txt" 2>/dev/null || true
```

Also test predictable adjacent paths for authorized targets:

```text
bundle.js.map
bundle.min.js.map
main.<hash>.js.map
chunk.<hash>.js.map
assets/<file>.js.map
```

For a JS URL:

```text
https://target/assets/app.abc123.js
```

check:

```text
https://target/assets/app.abc123.js.map
```

A `200` response is not enough. Verify that the response is actually source-map JSON.

Expected structure commonly contains:

```json
{
  "version": 3,
  "sources": [],
  "sourcesContent": [],
  "names": [],
  "mappings": ""
}
```

When `sourcesContent` exists, reconstruct each embedded source into:

```text
$OUTPUT_DIR/sources/
```

Preserve original paths safely; prevent `../` traversal when writing files.

Create:

```text
$OUTPUT_DIR/maps/index.tsv
```

with:

```text
map_url    map_file    parent_js    source_count    embedded_source_count
```

Prioritize recovered files containing:

```text
src/
app/
pages/
routes/
api/
auth/
admin/
config/
services/
graphql/
hooks/
stores/
middleware/
utils/
```

---

# Phase 3 — Normalize source

Beautify minified files when recovered source is unavailable.

Examples:

```bash
js-beautify input.js -o output.pretty.js
```

or:

```bash
npx --yes prettier input.js --parser babel > output.pretty.js
```

Do not modify original evidence files.

Maintain both:

```text
raw asset
normalized/beautified derivative
```

---

# Phase 4 — Endpoint and API extraction

Extract and classify:

- absolute URLs
- relative API paths
- REST routes
- RPC endpoints
- GraphQL endpoints
- WebSocket URLs
- EventSource/SSE URLs
- upload/download endpoints
- callback/webhook routes
- admin/internal/debug paths
- versioned routes
- parameter names
- HTTP methods

High-signal searches:

```bash
rg -n -i \
  'fetch\(|axios\.|XMLHttpRequest|new WebSocket|EventSource|graphql|/api/|/v[0-9]+/' \
  "$OUTPUT_DIR/sources" "$OUTPUT_DIR/js"
```

Methods:

```bash
rg -n -i \
  'method\s*:\s*["'\''](GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)["'\'']' \
  "$OUTPUT_DIR/sources" "$OUTPUT_DIR/js"
```

Routes:

```bash
rg -n -o \
  'https?://[^"'\'')<>{}\ ]+|/[A-Za-z0-9._~!$&()*+,;=:@%/-]{3,}' \
  "$OUTPUT_DIR/sources" "$OUTPUT_DIR/js"
```

For each endpoint, record:

```text
endpoint
method
parameters
authentication hints
source file
line
calling function/component
confidence
notes
```

Write:

```text
$OUTPUT_DIR/reports/endpoints.tsv
```

Deduplicate paths while retaining all source references.

---

# Phase 5 — GraphQL

Search:

```bash
rg -n -i \
  'graphql|apollo|urql|relay|gql`|mutation\s+[A-Za-z_]|query\s+[A-Za-z_]' \
  "$OUTPUT_DIR/sources" "$OUTPUT_DIR/js"
```

Extract:

- GraphQL URL
- operation names
- queries
- mutations
- fragments
- variable names
- persisted query hashes
- client headers
- websocket subscription endpoint

Write:

```text
$OUTPUT_DIR/reports/graphql.md
```

Do not assume introspection is enabled.

---

# Phase 6 — Configuration and secrets

Search for configuration and credential-like material.

High-value categories:

- API base URLs
- environment names
- tenant IDs
- cloud project IDs
- public client IDs
- analytics IDs
- Sentry DSNs
- OAuth configuration
- feature flags
- internal hostnames
- build metadata
- source repositories
- debug switches
- credential-like tokens

Example searches:

```bash
rg -n -i \
  'api[_-]?key|secret|token|password|passwd|authorization|bearer|client[_-]?secret|private[_-]?key' \
  "$OUTPUT_DIR/sources" "$OUTPUT_DIR/js"
```

Cloud/platform hints:

```bash
rg -n -i \
  'aws_|amazonaws\.com|firebase|supabase|azure|blob\.core\.windows\.net|googleapis\.com|sentry|datadog|segment|launchdarkly' \
  "$OUTPUT_DIR/sources" "$OUTPUT_DIR/js"
```

If available:

```bash
gitleaks detect --no-git --source "$OUTPUT_DIR/sources" \
  --report-format json \
  --report-path "$OUTPUT_DIR/reports/gitleaks.json"
```

and/or:

```bash
trufflehog filesystem "$OUTPUT_DIR/sources" --json \
  > "$OUTPUT_DIR/reports/trufflehog.json"
```

## Secret validation rule

Classify each candidate:

```text
PUBLIC_CONFIGURATION
LIKELY_NON_SECRET
POTENTIAL_SECRET
CONFIRMED_EXPOSURE
UNKNOWN
```

Do not mark a secret as confirmed solely because its regex matches.

Never print full credential values in the final report. Preserve minimally necessary
evidence in restricted artifacts and redact report output.

---

# Phase 7 — Authentication and authorization logic

Map client-side identity logic.

Search for:

```bash
rg -n -i \
  'login|logout|signin|signup|register|session|refresh.?token|access.?token|jwt|oauth|oidc|saml|pkce|mfa|2fa|role|permission|admin|authorize|entitlement|scope' \
  "$OUTPUT_DIR/sources"
```

Identify:

- session storage location
- refresh behavior
- JWT parsing
- role/permission checks
- route guards
- admin feature gates
- hidden UI actions
- password reset flows
- invite flows
- organization/tenant switching
- impersonation functionality
- account recovery
- privileged API calls
- client-enforced-only restrictions

Important:

Client-side checks are **leads**, not proof that server-side authorization is missing.

For every interesting client-side restriction, document the corresponding API call so
a later authorization-testing phase can verify server behavior.

Write:

```text
$OUTPUT_DIR/reports/auth-map.md
```

---

# Phase 8 — Business logic map

Look for high-value workflows humans and generic scanners often miss:

- account creation
- password setup/reset
- invitations
- organization creation
- tenant switching
- billing
- coupon/credit handling
- approval workflows
- moderation
- file import/export
- support tooling
- API key creation
- integrations
- webhook configuration
- role changes
- ownership transfer
- identity-provider configuration
- destructive actions
- hidden administrative pages

Search UI routes, button labels, mutation names, action constants, and feature flags.

Build:

```text
$OUTPUT_DIR/reports/workflows.md
```

For each workflow:

```text
Name:
UI route:
API calls:
Parameters:
Required state:
Client-side restrictions:
Potential trust boundary:
Why it matters:
Evidence:
```

---

# Phase 9 — DOM security review

## 9.1 Dangerous sinks

Search for:

```text
innerHTML
outerHTML
insertAdjacentHTML
document.write
document.writeln
eval
new Function
setTimeout(string)
setInterval(string)
srcdoc
location assignment
window.open
dangerouslySetInnerHTML
v-html
bypassSecurityTrustHtml
```

Example:

```bash
rg -n \
  'innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function|srcdoc|dangerouslySetInnerHTML|v-html|bypassSecurityTrust' \
  "$OUTPUT_DIR/sources"
```

## 9.2 Controllable sources

Search for:

```text
location.href
location.search
location.hash
document.URL
document.documentURI
document.referrer
window.name
postMessage
localStorage
sessionStorage
URLSearchParams
```

Trace source-to-sink paths manually or with static tooling where feasible.

Do not report DOM XSS just because a source and sink exist in the same project.
Require a plausible data-flow path and, when scope permits, a harmless proof using
a non-destructive marker.

---

# Phase 10 — postMessage

Search:

```bash
rg -n \
  'addEventListener\(["'\'']message|onmessage\s*=|postMessage\(' \
  "$OUTPUT_DIR/sources"
```

For every receiver, inspect:

- `event.origin`
- `event.source`
- wildcard trust
- parsing of `event.data`
- dispatch to dangerous sinks
- privileged actions triggered by messages

Create:

```text
$OUTPUT_DIR/reports/postmessage.md
```

---

# Phase 11 — Browser storage

Search:

```bash
rg -n -i \
  'localStorage|sessionStorage|indexedDB|document\.cookie|CacheStorage|caches\.open' \
  "$OUTPUT_DIR/sources"
```

Record whether the app stores:

- access tokens
- refresh tokens
- PII
- authorization state
- feature flags
- sensitive cached API responses

Presence in browser storage is contextual evidence, not automatically a vulnerability.

---

# Phase 12 — Redirects and navigation

Search:

```bash
rg -n \
  'location\.(href|assign|replace)|window\.open|navigate\(|router\.push|redirect' \
  "$OUTPUT_DIR/sources"
```

Trace inputs sourced from:

```text
query parameters
hash fragments
API responses
postMessage
local/session storage
```

Flag possible open-redirect or scheme-validation issues for manual verification.

---

# Phase 13 — Dependencies

Identify library versions from:

- source maps
- bundle banners
- package metadata
- webpack modules
- source comments

If `retire` is available:

```bash
retire --path "$OUTPUT_DIR/js" --outputformat json \
  --outputpath "$OUTPUT_DIR/reports/retire.json" || true
```

A vulnerable dependency version is not automatically exploitable.
Report reachability/usage when possible.

---

# Phase 14 — Hidden functionality

Search for likely non-linked capabilities:

```bash
rg -n -i \
  'admin|internal|debug|developer|devtools|experimental|beta|staff|support|impersonat|feature.?flag|maintenance|superuser' \
  "$OUTPUT_DIR/sources"
```

Compare routes referenced in source against routes observed during normal browsing.

Especially inspect:

- password setup pages
- admin portals
- staff tools
- legacy routes
- hidden buttons
- disabled UI controls
- routes behind feature flags

Do not dismiss a page because it appears "uninteresting" from its label alone.
Ask what security-sensitive state transition it performs.

---

# Phase 15 — Correlate

Correlate discoveries rather than reporting isolated strings.

Examples:

```text
hidden route
  + privileged API method
  + role check in frontend
  => authorization-testing candidate
```

```text
source map
  + internal hostname
  + debug endpoint
  => environment-exposure candidate
```

```text
query parameter
  + decoding function
  + innerHTML sink
  => DOM-XSS candidate
```

```text
password setup page
  + account identifier in URL
  + unauthenticated mutation
  => account-lifecycle review candidate
```

Create:

```text
$OUTPUT_DIR/reports/correlations.md
```

---

# Phase 16 — Candidate scoring

Score each candidate:

### Confidence

```text
5 = reproduced / directly verified
4 = strong code path with concrete supporting evidence
3 = plausible and evidence-backed but not dynamically verified
2 = weak signal requiring substantial assumptions
1 = keyword/regex-only lead
```

### Potential impact

```text
Critical
High
Medium
Low
Informational
Unknown
```

Do not equate confidence with severity.

Prioritize high-confidence + high-impact items for validation.

---

# Phase 17 — Verification

A finding is not reportable until its key claim is verified.

For each candidate:

1. Re-open the exact source.
2. Confirm it belongs to the current target/version.
3. Confirm input reachability.
4. Confirm the relevant trust boundary.
5. Check whether server-side controls invalidate the apparent issue.
6. Reproduce with the least invasive method possible.
7. Save evidence.
8. Attempt to falsify your own conclusion.

Use non-destructive validation by default.

Do not use discovered credentials to access unrelated resources or pivot outside scope.

---

# Phase 18 — Adversarial review

Before finalizing, perform a second review pass as if trying to reject every finding.

For each proposed finding answer:

```text
1. What exact evidence proves the vulnerable behavior?
2. Could this be dead code?
3. Could this belong to an old chunk/version?
4. Is the input actually attacker-controllable?
5. Is the sink actually reachable?
6. Does server-side validation prevent impact?
7. Is the credential/configuration actually secret?
8. Does this cross a real trust boundary?
9. Is the behavior intended?
10. Can the result be reproduced?
```

Reject or downgrade anything that fails.

Then perform an omission review:

```text
- Did we inspect every downloaded chunk?
- Did we inspect source maps?
- Did we inspect lazy-loaded routes?
- Did we inspect authentication and account lifecycle flows?
- Did we inspect admin/hidden/debug functionality?
- Did we inspect browser message handlers?
- Did we inspect DOM sinks?
- Did we inspect storage?
- Did we inspect GraphQL/WebSocket/SSE?
- Did we map business-critical workflows?
```

This phase is mandatory.

---

# Nudge behavior

If execution stalls, returns unexpectedly little output, or a tool fails, do not declare
completion. Diagnose the failure and retry using a fallback.

Examples:

```text
No JS files found
→ re-check HTML parsing
→ inspect modulepreload/preload tags
→ crawl rendered routes if available
→ inspect framework manifests
→ inspect service worker / runtime chunk
```

```text
No source maps found
→ inspect sourceMappingURL comments
→ test adjacent .map paths
→ inspect framework manifests
→ inspect historical asset references
→ record as genuinely absent only after these checks
```

```text
No endpoints found
→ analyze beautified/recovered source
→ search fetch/axios/graphql/client wrappers
→ inspect API base configuration
→ trace wrapper functions instead of searching only URL literals
```

---

# Output artifacts

A run is not finished until these exist:

```text
$OUTPUT_DIR/checklist.md
$OUTPUT_DIR/target.txt
$OUTPUT_DIR/js-urls.txt
$OUTPUT_DIR/js/index.tsv
$OUTPUT_DIR/maps/index.tsv
$OUTPUT_DIR/reports/endpoints.tsv
$OUTPUT_DIR/reports/auth-map.md
$OUTPUT_DIR/reports/workflows.md
$OUTPUT_DIR/reports/correlations.md
$OUTPUT_DIR/reports/candidates.md
$OUTPUT_DIR/reports/final.md
```

Optional artifacts:

```text
graphql.md
postmessage.md
retire.json
gitleaks.json
trufflehog.json
```

---

# Final report format

`reports/final.md` must use:

```markdown
# JavaScript Security Analysis

## Target
- URL:
- Run ID:
- Scope:
- Authentication:
- Assets analyzed:
- Source maps recovered:
- Reconstructed source files:

## Executive summary
Concise description of the most important observations.

## High-value attack-surface discoveries
| Item | Why it matters | Evidence | Confidence |

## Verified findings
### Finding: <title>
Severity:
Confidence:
Affected component:
Evidence:
Technical explanation:
Reproduction:
Impact:
Recommended remediation:

## Candidates requiring human review
| Candidate | Evidence | Missing verification | Priority |

## Endpoint inventory
Reference `endpoints.tsv`.

## Authentication and authorization map
Summary + reference to `auth-map.md`.

## Business workflows
Summary + reference to `workflows.md`.

## Exposed configuration / potential secrets
Redacted values only.

## Source-map exposure
What was recoverable and why it matters.

## Client-side security review
DOM, postMessage, redirects, storage.

## Tool failures / blind spots
Anything the run could not inspect.

## Completion status
Checklist summary.
```

---

# Reporting rules

Never:

- claim a vulnerability from keyword matching alone
- report a token/key without determining what it is
- expose full secrets in the report
- call client-side role checks an authorization bypass without server verification
- stop after finding the first interesting bug
- hide tool failures
- silently omit checklist items
- inflate severity
- confuse historical assets with current production code

Always:

- include evidence paths
- include source URL + local file + line where possible
- clearly label inferred vs verified observations
- preserve raw evidence
- redact secrets
- provide the next best validation step for unverified candidates

---

# Definition of done

The skill is finished only when:

1. Every checklist item has a terminal state.
2. All discovered JavaScript assets were processed or explicitly marked blocked.
3. Source-map discovery was attempted systematically.
4. Endpoint, auth, workflow, DOM, message, storage, and configuration analysis ran.
5. Every high-priority candidate received a validation attempt.
6. A false-positive/adversarial review was completed.
7. All required artifacts exist.
8. `reports/final.md` accurately separates verified findings from hypotheses.

If any condition is false, continue working.
