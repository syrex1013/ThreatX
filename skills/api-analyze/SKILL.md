---
name: api-analyze
description: >
  Deep API attack-surface analysis for authorized REST, GraphQL, JSON-RPC, and similar
  services. Maps operations, schemas, parameters, trust boundaries, error behavior,
  object references, and security-relevant state transitions with evidence-backed output.
allowed-tools: [Read, Write, Edit, Glob, Grep, Bash]
---

# API Analyze

## Mission

Turn discovered API endpoints into an operation-level security map suitable for targeted authorization, authentication, SSRF, and business-logic testing. Favor schema reconstruction and behavioral comparison over blind fuzzing.


## Operating contract

Use only on assets the operator owns or is explicitly authorized to test. Respect the supplied scope, rate limits, exclusions, and test windows. Prefer non-destructive verification and controlled canaries. Never pivot outside scope, intentionally access unrelated user data, persist access, or use discovered credentials against third-party systems.

Every material claim must have evidence. Separate **observed**, **inferred**, and **verified** facts. When a tool fails or output is unexpectedly sparse, diagnose it, try a reasonable fallback, and record the blind spot instead of silently skipping the step.

Use `$RUN_ROOT` when supplied by the parent orchestrator. Otherwise create a timestamped run directory. Preserve raw evidence separately from normalized/derived files.


## Inputs

Consume recon artifacts when available:

```text
$RUN_ROOT/shared/attack-surface.json
$RUN_ROOT/recon/reports/inputs.tsv
$RUN_ROOT/js-analyze/reports/endpoints.tsv
```

Also accept OpenAPI/Swagger files, GraphQL schemas, HAR files, Postman collections, proxy exports, or raw request examples.

Create:

```bash
mkdir -p "$RUN_ROOT"/{api-analyze/raw,api-analyze/evidence,api-analyze/reports,api-analyze/requests}
```

## Checklist

```markdown
- [ ] API bases normalized
- [ ] Operations enumerated
- [ ] Request methods/content types mapped
- [ ] Authentication requirements mapped
- [ ] Object identifiers mapped
- [ ] Tenant/account scoping fields mapped
- [ ] State-changing operations identified
- [ ] OpenAPI/Swagger exposure checked
- [ ] GraphQL behavior checked where present
- [ ] RPC/procedure naming checked where present
- [ ] Error behavior compared
- [ ] CORS behavior reviewed
- [ ] Versioning/legacy routes reviewed
- [ ] Bulk/batch operations reviewed
- [ ] File/upload/download operations reviewed
- [ ] URL/file-fetch parameters handed to SSRF review
- [ ] Object references handed to IDOR review
- [ ] Business state transitions handed to logic review
- [ ] High-value candidates validated
- [ ] Final API map written
```

## Workflow

### 1. Build operation inventory

Create `reports/operations.tsv`:

```text
method  path  auth  role_hint  object_ids  tenant_fields  body_type  state_change  source  evidence
```

Use browser/proxy captures, JS call sites, documentation, and observed traffic. Do not fabricate methods by merely guessing every verb.

### 2. Schema/documentation discovery

Check common documentation paths only on the in-scope API host, for example:

```text
/openapi.json
/openapi.yaml
/swagger.json
/swagger/v1/swagger.json
/api-docs
/docs
/graphql
```

If found, save raw schemas and derive an operation list. Treat documentation as potentially stale until an operation is observed or confirmed.

### 3. Authentication matrix

For each operation, record behavior for relevant contexts supplied by the operator, such as:

```text
unauthenticated
user A
user B
lower privilege
higher privilege
separate tenant/account
expired/invalid session
```

Use response status, body shape, timing, headers, and side effects. Avoid high-volume spraying.

### 4. Parameter semantics

Classify parameters:

```text
IDENTIFIER
TENANT_SELECTOR
ROLE_OR_PERMISSION
URL_OR_HOST
FILE_PATH_OR_KEY
FILTER
SORT
PAGINATION
STATE
PRICE_OR_QUANTITY
CALLBACK_OR_REDIRECT
FREE_TEXT
ENUM
```

Capture server defaults and whether omitted/extra fields are accepted.

### 5. GraphQL

When GraphQL is present, inventory observed operations, variables, object IDs, mutations, and subscriptions. If introspection is enabled, save the schema; if disabled, rely on application operations and error-assisted schema reconstruction without attempting disruptive query floods.

Pay particular attention to:

- node/object IDs
- nested mutations
- batch aliases
- tenant/account arguments
- administrative mutations referenced by client code

### 6. CORS and browser trust

Record `Access-Control-*` behavior for normal and representative origins. Do not label permissive CORS as exploitable unless credentials/data exposure and browser reachability create real impact.

### 7. Error comparison

Compare errors for nonexistent vs unauthorized objects, malformed vs valid IDs, and unauthenticated vs authenticated requests. Record object-existence or account-enumeration signals for later validation.

### 8. Legacy/version drift

Compare `/v1`, `/v2`, old mobile endpoints, deprecated routes found in JS/history, and duplicated operations. Validate current reachability before reporting.

### 9. Safe mutation testing

When testing state-changing operations, use operator-controlled test objects/accounts and reversible changes. Record pre-state, request, post-state, and rollback.

## Candidate classes

Route candidates to focused skills rather than overclaiming:

- resource/object selector bypass -> `idor-hunt`
- session/token/account lifecycle weakness -> `auth-analyze`
- URL/host/file fetch -> `ssrf-hunt`
- sequence/state/price/quota/invite/race behavior -> `business-logic`

## Required outputs

```text
$RUN_ROOT/api-analyze/reports/operations.tsv
$RUN_ROOT/api-analyze/reports/auth-matrix.tsv
$RUN_ROOT/api-analyze/reports/parameter-map.tsv
$RUN_ROOT/api-analyze/reports/graphql.md
$RUN_ROOT/api-analyze/reports/candidates.md
$RUN_ROOT/api-analyze/reports/final.md
$RUN_ROOT/shared/api-map.json
```

Every candidate must state: evidence, current confidence, missing proof, safest next validation step, and recommended downstream skill.
