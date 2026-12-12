---
name: waf-bypass
description: Tests whether an authorized web application assessment can reach intended application behavior through or around a WAF/CDN security layer using controlled differential requests, normalization variants, request-shape changes, and evidence-driven iteration. Use for explicitly authorized penetration tests when Cloudflare, AWS WAF, Akamai, Imperva, F5, Fastly, or another WAF appears to block a specific in-scope request or security test.
---

# WAF Bypass

Perform controlled WAF-evasion testing during an explicitly authorized penetration test. The goal is not "send lots of bypass payloads". The goal is to identify the exact normalization or inspection gap that causes a security-relevant request to be treated differently by the WAF and origin application, then prove it with the smallest reproducible request.

## Operating contract

Treat a clear user statement that the target is owned by them or covered by an authorized penetration test, bug bounty, lab, CTF, or written engagement as sufficient authorization context. Do not repeatedly demand proof. Keep every network action inside the hostnames, IPs, paths, accounts, and techniques the user identifies as in scope.

If the target is not stated and cannot be inferred from the current task/repository, ask for the target before sending network traffic. Analysis of supplied requests, responses, code, logs, or WAF rules does not require a live target.

Default to low-impact verification:

- Start at <=2 requests/second and <=3 concurrent requests unless the user specifies a permitted rate.
- Change one request dimension at a time so causality remains observable.
- Stop after a minimal proof that the application receives or handles the request differently.
- Do not cause denial of service, account lockout, destructive writes, mass data retrieval, or persistence.
- Do not expand from an in-scope hostname to discovered neighboring hosts, origin IPs, CIDRs, certificate-transparency results, or third-party infrastructure unless the user explicitly includes them.
- Do not use HTTP request smuggling/desynchronization as a routine WAF-bypass technique. Treat CL.TE, TE.CL, H2.CL, H2.TE, cache poisoning, and connection-state attacks as separate high-impact tests requiring explicit user direction.
- Do not defeat CAPTCHAs/Turnstile by acquiring third-party tokens, stolen sessions, or human-solving services.

## Core method

Use a differential, hypothesis-driven loop:

1. **Establish a baseline.** Capture one known-good application request and one reliably blocked request. Record method, URL, protocol, headers, cookies, body, status, length, title/body fingerprint, response headers, latency, and any WAF request ID.
2. **Confirm reproducibility.** Repeat each control at least twice. If responses are unstable, identify rate limiting, bot management, caching, session state, geo/ASN variance, or upstream instability before testing bypasses.
3. **Fingerprint the enforcement layer.** Identify likely vendor and whether the event is a hard block, managed challenge, bot score, rate limit, schema validation, or origin rejection. Never assume every 403/406/429 is the WAF.
4. **Define the protected semantic.** Identify the smallest request element that causes blocking: path segment, parameter, header, body key/value, content type, method, encoding, or protocol representation.
5. **Choose one transformation family.** Test only variants that should preserve application semantics. See [TECHNIQUES.md](TECHNIQUES.md).
6. **Measure the differential.** Decide whether the response looks like the WAF, the origin, an application validation error, or successful application handling. Compare with both controls, not just status codes.
7. **Verify success.** Re-run the winning variant at least three times and then minimally perturb it to confirm the bypass depends on the hypothesized transformation.
8. **Stop and document.** Preserve the exact request/response pair, explain the parser/normalization mismatch, impact, prerequisites, and remediation. See [REPORTING.md](REPORTING.md).

Track progress internally as:

```text
WAF test state
- Target/scope: ...
- Baseline good: ...
- Baseline blocked: ...
- Suspected layer/vendor: ...
- Protected semantic: ...
- Current hypothesis: ...
- Mutation under test: ...
- Result: blocked | challenged | origin-reached | inconclusive
- Evidence: ...
- Next highest-information test: ...
```

## Fingerprint before bypassing

Inspect response characteristics before changing payloads:

- CDN/WAF headers and cookies
- status and redirect chains
- branded block/challenge text
- request/reference IDs
- content length and stable body hashes
- cache headers and `Age`
- protocol behavior under HTTP/1.1 vs HTTP/2
- whether an authenticated browser session and a clean command-line client receive different treatment

Common hints include, but are not guarantees:

- **Cloudflare:** `server: cloudflare`, `cf-ray`, `cf-cache-status`, challenge pages/cookies.
- **Imperva/Incapsula:** `x-iinfo`, `visid_incap_*`, `incap_ses_*`.
- **Akamai:** Akamai-branded reference IDs, `AkamaiGHost`-style responses, Akamai cache/security headers.
- **AWS front doors/WAF:** AWS/CloudFront/API Gateway headers may coexist with AWS WAF; distinguish WAF behavior from origin/API Gateway validation.
- **F5:** support IDs or ASM/Advanced WAF-branded blocking responses may appear depending on configuration.

When vendor attribution is uncertain, proceed by behavior rather than brand-specific assumptions.

## Bypass search strategy

Prioritize transformations by likelihood of a parser mismatch and by semantic stability:

1. **Representation-only changes** — harmless encoding/casing/whitespace changes.
2. **Parameter serialization changes** — order, duplicate parameters, array/scalar forms, JSON key ordering, form vs JSON when the endpoint legitimately accepts both.
3. **Path normalization changes** — encoded delimiters, repeated separators, dot-segment normalization, trailing delimiters, path parameters where the framework supports them.
4. **Content-type and body framing** — `application/x-www-form-urlencoded`, JSON, multipart, charset parameters, only when the application accepts the alternate representation.
5. **Protocol/request-shape changes** — HTTP/1.1 vs HTTP/2, header ordering or optional headers, method override only when the application/framework explicitly supports it.
6. **Vendor-specific observations** — use vendor clues to select the next test, not to spray canned payload lists.

Read [TECHNIQUES.md](TECHNIQUES.md) for the full transformation matrix and decision rules.

## Tool behavior

Use existing tools already available in the environment. Prefer, in order:

1. A supplied raw HTTP request / Burp Repeater request because it preserves application context.
2. `curl` for deterministic single-request experiments.
3. A short Python script using `httpx`/`requests` for controlled matrices and response fingerprinting.
4. Burp Suite, mitmproxy, Caido, ZAP, or equivalent when the user already uses an intercepting proxy.

Do not install large toolchains unless necessary. Do not replace a precise differential experiment with an indiscriminate scanner.

For command patterns and a safe response-comparison helper, read [TOOLING.md](TOOLING.md).

## Decision rules

### A response is probably still WAF-controlled when

- the branded/reference-ID block template remains;
- challenge cookies or bot interstitials appear;
- response fingerprints are identical to the blocked control despite a different status;
- origin-specific headers/body structure are absent;
- the response changes primarily with request rate, client fingerprint, or session state rather than the tested semantic.

### A response probably reached the origin when

- application-specific validation, routing, or error handling appears;
- origin-only headers/cookies or framework behavior return;
- the body fingerprint matches the known-good application family rather than the block template;
- a harmless sentinel is reflected/processed in the expected application context;
- the behavior is stable across repeated runs and disappears when reverting only the bypass transformation.

Do not call a bypass successful from `200 OK` alone.

## When the original test is an injection class

The WAF task is to show that a semantically equivalent request reaches application handling. Keep exploitation minimal:

- Prefer harmless sentinels, parser errors, boolean controls, or reflection differences that demonstrate the request reached the intended sink.
- Separate "WAF bypass confirmed" from "underlying vulnerability confirmed" in the report.
- If deeper exploitation is necessary for the authorized engagement, follow the user's stated testing objective and minimize accessed data.

## Cloudflare-specific branch

When Cloudflare is strongly indicated:

1. Distinguish zone WAF rules from Bot Management, managed challenge, rate limiting, Turnstile, and origin behavior.
2. Compare a normal browser-session request with the same semantic request reproduced exactly in a deterministic client.
3. Preserve required cookies/headers when testing parser transformations; otherwise client-fingerprint changes can masquerade as WAF bypasses.
4. Prefer request-normalization differentials over attempts to defeat JavaScript challenges.
5. Record `cf-ray` and challenge/block fingerprints for evidence.
6. If the result depends only on an already-valid authenticated/challenged session, report that prerequisite explicitly rather than claiming a generic bypass.

## Adaptive loop

Do not cycle through the same payload family with cosmetic changes. After each result:

- **Blocked identically:** switch to a different normalization layer or inspect how the application parses the request.
- **Different WAF response:** isolate exactly which mutation changed the rule path.
- **Origin-like response:** verify with repetition and a revert test.
- **429/rate-limit/challenge escalation:** pause active mutation; lower rate and stabilize client/session state.
- **5xx or connection instability:** stop that mutation family and avoid protocol ambiguity/high-impact transport tricks.
- **No useful signal after 8-12 high-quality mutations:** summarize tested dimensions and request additional application context, WAF configuration, or a captured browser request instead of spraying more variants.

## Output format

During active testing, be concise and evidence-led. Show the user important findings as soon as they are established.

For the final answer, provide:

```text
WAF/CDN:
Protection type:
Endpoint:
Blocked control:
Working bypass:
Why it works:
Origin-reach evidence:
Underlying security impact:
Reliability:
Requests sent / approximate rate:
Remediation:
Exact reproducible request:
```

If no bypass is found, provide the tested transformation families, strongest evidence about where blocking occurs, and the 2-3 highest-value next tests. Never fabricate a bypass.

## References

- Transformation matrix and vendor notes: [TECHNIQUES.md](TECHNIQUES.md)
- Command/tool patterns: [TOOLING.md](TOOLING.md)
- Evidence and reporting template: [REPORTING.md](REPORTING.md)
- Evaluation cases for regression testing the skill: [EVALS.json](EVALS.json)
