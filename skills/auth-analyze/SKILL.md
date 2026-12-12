---
name: auth-analyze
description: >
  Authentication, session, identity, account-lifecycle, and privilege-boundary analysis
  for authorized applications. Maps login, registration, recovery, MFA, OAuth/OIDC,
  session management, invitations, role changes, and impersonation flows.
allowed-tools: [Read, Write, Edit, Glob, Grep, Bash]
---

# Auth Analyze

## Mission

Model the application's identity state machine and verify whether authentication and privilege transitions are enforced consistently across UI and API boundaries.


## Operating contract

Use only on assets the operator owns or is explicitly authorized to test. Respect the supplied scope, rate limits, exclusions, and test windows. Prefer non-destructive verification and controlled canaries. Never pivot outside scope, intentionally access unrelated user data, persist access, or use discovered credentials against third-party systems.

Every material claim must have evidence. Separate **observed**, **inferred**, and **verified** facts. When a tool fails or output is unexpectedly sparse, diagnose it, try a reasonable fallback, and record the blind spot instead of silently skipping the step.

Use `$RUN_ROOT` when supplied by the parent orchestrator. Otherwise create a timestamped run directory. Preserve raw evidence separately from normalized/derived files.


## Checklist

```markdown
- [ ] Identity entry points inventoried
- [ ] Registration/invitation flows mapped
- [ ] Login flow mapped
- [ ] Session cookie/token behavior mapped
- [ ] Logout/invalidation behavior checked
- [ ] Password reset/recovery mapped
- [ ] Email/phone verification mapped when present
- [ ] MFA enrollment/challenge/recovery mapped when present
- [ ] OAuth/OIDC/SAML flow mapped when present
- [ ] Device/session management reviewed
- [ ] Role/permission transitions mapped
- [ ] Organization/tenant switching reviewed
- [ ] Impersonation/support/admin flows reviewed
- [ ] Sensitive re-authentication gates checked
- [ ] Client-side-only checks compared with API enforcement
- [ ] Enumeration/error differences reviewed
- [ ] High-value candidates validated
- [ ] Identity state machine documented
```

## Identity state model

Write `reports/state-machine.md` using explicit states and transitions. Typical states include:

```text
anonymous
registered-unverified
verified
authenticated
mfa-pending
password-reset-pending
invited
member
admin
owner
suspended
recovery
impersonated
```

For each transition capture:

```text
trigger
request/API
preconditions
server checks
tokens/cookies created or invalidated
side effect
replay behavior
expiry
```

## Session analysis

Record cookie/token properties and lifecycle:

```text
Secure
HttpOnly
SameSite
Domain/Path
expiry
rotation on login/privilege change
refresh token handling
logout revocation
parallel sessions
remember-me behavior
```

If JWTs are used, decode locally and document claims. Do not treat readable JWT payloads as a vulnerability. Check whether server behavior depends on mutable client-side claims only through safe, controlled comparisons.

## Recovery flows

Map reset initiation, token delivery, token binding, expiry, single-use behavior, account selection, and state changes after successful reset. Use only operator-controlled accounts. Never intercept or trigger resets for unrelated users.

## MFA

Map enrollment, challenge, recovery codes, trusted devices, backup methods, re-enrollment, and whether privileged actions require fresh authentication. Use test accounts and avoid lockout-heavy brute force.

## OAuth/OIDC/SAML

Document:

```text
issuer/authorization endpoint
client_id
redirect_uri
scope
state
nonce
PKCE
callback route
account-linking behavior
```

Look for trust-boundary mistakes such as incorrect account linking, missing state/nonce enforcement, overly broad callback handling, or inconsistent identity mapping. Validate only with identities controlled by the operator.

## Role and tenant transitions

Map invite acceptance, member removal, ownership transfer, role changes, tenant switching, and support/admin impersonation. Compare UI restrictions with server authorization. Hand resource-level mismatches to `idor-hunt` and sequence/state problems to `business-logic`.

## Enumeration

Compare error semantics and observable behavior for valid vs invalid identifiers. Do not perform bulk enumeration; a small controlled test is sufficient to establish differential behavior.

## Verification standard

Do not report:

- missing client-side checks without server impact
- readable tokens without a security consequence
- theoretical OAuth issues without a reachable flow
- password-policy preferences as vulnerabilities unless policy requires them

A verified finding needs a reproducible identity-state transition or data/action boundary crossed unexpectedly.

## Outputs

```text
$RUN_ROOT/auth-analyze/reports/state-machine.md
$RUN_ROOT/auth-analyze/reports/session-map.md
$RUN_ROOT/auth-analyze/reports/oauth-map.md
$RUN_ROOT/auth-analyze/reports/role-matrix.tsv
$RUN_ROOT/auth-analyze/reports/candidates.md
$RUN_ROOT/auth-analyze/reports/final.md
$RUN_ROOT/shared/auth-map.json
```
