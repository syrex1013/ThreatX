# WAF Bypass Reporting

## Evidence standard

A strong finding contains all of the following:

1. A known-good application response.
2. A blocked/challenged control showing the WAF behavior.
3. The minimally transformed request that reaches origin/application handling.
4. A revert or paired control proving the transformation is causal.
5. Repetition showing the result is stable.
6. A clear distinction between WAF bypass and the underlying application vulnerability.

## Finding template

```markdown
# WAF inspection bypass via <normalization mismatch>

## Summary
A request that is blocked in its canonical representation is accepted when <single transformation> is applied. The origin application normalizes both forms to the same semantic value, while the WAF does not evaluate them equivalently.

## Affected endpoint
- Host: <in-scope host>
- Method/path: <method> <path>
- WAF/CDN: <vendor or unknown>
- Authentication: <required/not required>

## Blocked control
<minimal raw request or redacted equivalent>

Observed WAF response:
- Status: ...
- WAF/reference ID: ...
- Stable response markers: ...

## Working bypass
<minimal raw request or redacted equivalent>

Observed application/origin response:
- Status: ...
- Stable application markers: ...
- Evidence the protected semantic reached the application: ...

## Why the bypass works
<WAF parser/canonicalization view> differs from <origin/framework parser view> at <specific layer>.

## Reliability
- Successful repetitions: X/Y
- Approximate request rate: ...
- Session/cookie prerequisites: ...

## Security impact
Describe the security control lost because the WAF can be bypassed. If an underlying vulnerability exists, describe it separately and avoid overstating impact beyond what was verified.

## Remediation
- Normalize/canonicalize before rule evaluation using the same semantics as the application where possible.
- Apply validation/security controls in the origin application, not only at the WAF.
- Add regression tests for the exact alternate representation.
- If supported, configure managed/custom rules to inspect the normalized representation and relevant content types/parameter shapes.

## Verification after fix
Replay both canonical and bypass representations and confirm both are handled consistently without breaking legitimate traffic.
```

## Severity guidance

Do not rate a WAF bypass in isolation as critical solely because the WAF was bypassed. Severity follows the protected underlying behavior:

- Informational/Low: WAF response can be avoided but no meaningful security boundary is lost.
- Medium: bypass weakens a compensating control or exposes an otherwise blocked attack surface with limited demonstrated consequence.
- High/Critical: only when the bypass enables a verified high-impact underlying vulnerability with matching prerequisites and scope.
