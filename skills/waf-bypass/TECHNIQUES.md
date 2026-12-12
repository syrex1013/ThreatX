# WAF Bypass Technique Matrix

Use this file only after establishing good/blocked controls. Every mutation should test a concrete parser or normalization hypothesis. Prefer one-variable changes and preserve application semantics.

## Contents

- Encoding and canonicalization
- Query/form serialization
- JSON normalization
- Path normalization
- Method and content type
- Headers and client representation
- HTTP protocol representation
- Vendor-oriented notes
- High-impact techniques that require separate approval

## Encoding and canonicalization

Test whether the WAF and origin canonicalize the same bytes into different logical values.

Candidate dimensions:

- percent-encoding of characters the application decodes;
- upper/lowercase hex in percent encodings;
- single vs double encoding only when the application performs multiple decoding stages;
- encoded separators or delimiters where the framework accepts them;
- plus vs `%20` for form-style spaces;
- Unicode escape representation inside JSON strings when the application decodes to the same value;
- Unicode normalization differences only when the application/framework is known to normalize them.

Rules:

- Verify the origin sees the same logical value.
- Do not assume double encoding preserves semantics.
- Avoid malformed encodings that only trigger parser crashes; a 5xx is not a useful bypass proof.

## Query and form serialization

Useful when the WAF inspects a different parameter model from the application/framework.

Test individually:

- parameter ordering;
- repeated parameters (`a=x&a=y`) when framework behavior is understood;
- bracket/array notation (`a[]=x`) when supported;
- scalar vs one-element array representations;
- empty parameters and explicit empty values;
- alternate but legitimate field names/aliases supported by the application;
- form body vs query-string placement only when the endpoint accepts both;
- semantically irrelevant additional benign parameters to detect rule anchoring.

For duplicates, determine whether the origin uses first value, last value, concatenation, or an array before claiming semantic equivalence.

## JSON normalization

Potential parser mismatches include:

- insignificant whitespace;
- key ordering;
- escaped vs literal characters inside strings;
- numeric lexical forms that preserve value where the parser accepts them;
- array vs scalar representation when the API explicitly accepts both;
- nesting/wrapper objects only when supported by the API contract;
- duplicate keys only in a controlled lab/authorized test after determining parser behavior, because intermediaries and backends may disagree on first-vs-last-key semantics.

Do not rely on invalid JSON that only shifts the request into a different error path.

## Path normalization

Compare the WAF's path view to the router/framework view.

Possible dimensions, only when the origin accepts them:

- repeated `/` separators;
- trailing slash differences;
- percent-encoded path delimiters;
- dot segments that normalize to the same route;
- matrix/path parameters (`;key=value`) on stacks that support them;
- case changes on case-insensitive routes;
- encoded characters that the framework decodes before routing.

Confirm the final application route is identical. Do not use path transformations to escape the authorized application root.

## Method and content type

Only test alternates genuinely supported by the endpoint or framework:

- GET vs POST for read-only endpoints that officially accept both;
- standard method-override mechanisms if the application enables them;
- JSON vs URL-encoded form;
- multipart form for endpoints designed to accept multipart;
- charset/content-type parameters that preserve payload interpretation.

A different application code path is not automatically a WAF bypass. Show that the same protected operation/semantic was reached.

## Headers and client representation

Headers may influence rule selection or parsing, but avoid treating bot-evasion as equivalent to WAF normalization bypass.

Useful controlled differences:

- `Accept` and `Content-Type` precision;
- presence/absence of benign optional headers;
- standard browser vs minimal-client header set;
- `Origin`/`Referer` only when relevant to the application's normal request flow;
- framework-supported method override headers;
- duplicate headers only after confirming the client/proxy can serialize them predictably.

Never spoof internal/trusted-source headers to access functionality outside the user's explicit test scope.

## HTTP protocol representation

Low-risk first:

- HTTP/1.1 vs HTTP/2;
- connection reuse vs fresh connection when diagnosing stateful enforcement;
- header ordering differences where the client supports them.

Treat message-framing ambiguity as a separate test. Do not automatically attempt request smuggling, desynchronization, malformed chunking, TE/CL conflicts, or cross-user cache poisoning.

## Syntax-preserving application payload transformations

When the blocked semantic is a security-test string (for example an injection probe), use the transformation grammar appropriate to that language while preserving meaning. Examples of transformation classes include:

- optional whitespace/separators;
- case-insensitive token casing;
- equivalent quoting forms accepted by the target parser;
- harmless comments/separators in grammars that treat them as whitespace;
- alternate but equivalent operators or syntactic forms;
- encoding only at layers that the application decodes before parsing.

Generate these from the observed application grammar rather than using a universal payload dump. Verify equivalence with paired true/false or benign controls whenever possible.

## Vendor-oriented notes

### Cloudflare

Separate these mechanisms before testing:

- managed/custom WAF rules;
- Bot Management / Browser Integrity checks;
- rate limiting;
- managed challenge;
- Turnstile;
- CDN/cache behavior;
- origin application rejection.

A browser cookie that merely satisfies a challenge is a prerequisite/state difference, not necessarily a WAF parser bypass.

### AWS WAF

The surrounding architecture may include CloudFront, ALB, API Gateway, Lambda, or direct origins. Determine which layer generated the response. API Gateway/schema validation can look like WAF blocking.

### Akamai

Akamai deployments often combine CDN, bot controls, reputation, and application-security policy. Stabilize client/session behavior before payload normalization tests.

### Imperva

Correlate block/reference IDs and cookies; distinguish Incapsula bot/session behavior from payload inspection.

### F5

Support IDs can make differential testing easier. Confirm whether policy enforcement occurs on F5 or an upstream CDN before attributing bypass behavior.

### Fastly / edge-compute stacks

Custom VCL/edge logic may implement controls that are not a commercial WAF signature set. Treat observed normalization and routing behavior as authoritative.

## Techniques requiring explicit separate approval

Do not enter these branches solely because ordinary WAF bypass attempts failed:

- origin-IP discovery followed by direct-origin access;
- host-header based edge bypass to unrelated virtual hosts;
- HTTP request smuggling/desynchronization;
- cache poisoning or cache deception with cross-user impact;
- race-condition floods;
- resource-exhaustion or ReDoS payloads;
- automated CAPTCHA solving or stolen challenge/session artifacts;
- testing third-party/CDN infrastructure outside the stated scope.
