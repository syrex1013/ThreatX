---
name: review-findings
description: >
  Independent evidence and false-positive review for authorized security testing.
  Reconstructs each proposed finding from artifacts, attempts to falsify it, normalizes
  severity/confidence, merges duplicates, and produces a defensible final report.
allowed-tools: [Read, Write, Edit, Glob, Grep, Bash]
---

# Review Findings

## Mission

Act as the skeptical reviewer. Do not discover new bugs first; independently verify whether the existing evidence supports each claim and whether the stated impact follows from the demonstrated behavior.


## Operating contract

Use only on assets the operator owns or is explicitly authorized to test. Respect the supplied scope, rate limits, exclusions, and test windows. Prefer non-destructive verification and controlled canaries. Never pivot outside scope, intentionally access unrelated user data, persist access, or use discovered credentials against third-party systems.

Every material claim must have evidence. Separate **observed**, **inferred**, and **verified** facts. When a tool fails or output is unexpectedly sparse, diagnose it, try a reasonable fallback, and record the blind spot instead of silently skipping the step.

Use `$RUN_ROOT` when supplied by the parent orchestrator. Otherwise create a timestamped run directory. Preserve raw evidence separately from normalized/derived files.


## Inputs

Read all candidate/final files under `$RUN_ROOT/*/reports/`, raw request/response evidence, and the shared attack-surface/auth/API maps.

## Checklist

```markdown
- [ ] All candidate sources located
- [ ] Duplicate/root-cause grouping completed
- [ ] Evidence paths resolve
- [ ] Target/scope/version confirmed
- [ ] Reproduction steps independently reconstructed
- [ ] Attacker prerequisites identified
- [ ] Trust boundary identified
- [ ] Security impact demonstrated or downgraded
- [ ] Alternative explanations considered
- [ ] Server-side state checked for mutation claims
- [ ] Historical/dead-code candidates rejected where appropriate
- [ ] Secret/config candidates classified correctly
- [ ] Severity normalized
- [ ] Confidence normalized
- [ ] Redaction/privacy pass completed
- [ ] Blind spots and unverified hypotheses retained separately
- [ ] Final reviewed report written
```

## Finding review questions

For every candidate answer explicitly:

```text
1. What exact behavior was observed?
2. Which artifact proves it?
3. Is the behavior on the current in-scope target/version?
4. What attacker capability is required?
5. What boundary should have prevented this?
6. What crossed that boundary?
7. Was the effect persisted or independently observed?
8. Could caching, stale data, a mock, dead code, or test fixtures explain it?
9. Was only client-side enforcement bypassed, or server-side too?
10. Is the impact demonstrated rather than assumed?
11. Can the same root cause explain another candidate?
12. What is the minimum reproducible proof?
```

## Confidence scale

```text
5 VERIFIED — independently reproducible with direct evidence
4 STRONG — direct code/traffic path and strong behavioral evidence; one minor gap
3 PLAUSIBLE — evidence-backed but material verification remains
2 WEAK — multiple assumptions or ambiguous evidence
1 LEAD — keyword/heuristic only
```

Only confidence 4-5 normally belongs in `Verified findings`. Lower-confidence items should appear as `Candidates requiring review` unless the operator requests otherwise.

## Severity normalization

Assess demonstrated impact, prerequisites, scope, repeatability, affected principals, and compensating controls. Do not automatically map bug class to severity. If CVSS is requested, state the vector and assumptions separately from business severity.

## Duplicate handling

Merge candidates that share the same authorization or validation root cause, but preserve distinct impacts/affected operations as subcases. Avoid inflating counts by reporting every endpoint as a separate vulnerability when one central defect explains them.

## Secret review

For exposed tokens/configuration:

```text
public configuration != secret
secret-looking string != valid credential
a valid credential != exploitable impact by itself
```

Do not validate credentials against unrelated systems. Redact values in reports.

## Final report

Create:

```text
$RUN_ROOT/review-findings/reports/final-reviewed.md
$RUN_ROOT/review-findings/reports/rejected.md
$RUN_ROOT/review-findings/reports/unverified.md
$RUN_ROOT/review-findings/reports/finding-index.tsv
```

`finding-index.tsv`:

```text
id  title  class  severity  confidence  root_cause  source_skill  evidence  status
```

The reviewed report must clearly distinguish verified findings, plausible candidates, rejected false positives, and unresolved blind spots.
