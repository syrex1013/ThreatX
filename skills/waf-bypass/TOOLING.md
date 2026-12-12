# Tooling Patterns

Keep requests reproducible. Preserve raw requests whenever possible.

## Contents

- Deterministic curl capture
- Response fingerprinting
- Controlled mutation harness
- Proxy workflow

## Deterministic curl capture

Start from a request known to work in the application and preserve authentication/cookies required by the authorized test.

```bash
curl -sSik --http2 \
  -D /tmp/waf.headers \
  -o /tmp/waf.body \
  -w $'status=%{http_code}\nsize=%{size_download}\ntime=%{time_total}\nhttp=%{http_version}\n' \
  'https://TARGET/PATH'
```

For a POST, copy the actual endpoint's legitimate `Content-Type` and body rather than inventing a new representation.

To test HTTP/1.1 vs HTTP/2, change only the protocol flag and keep all other inputs stable.

## Response fingerprinting

Useful shell fingerprints:

```bash
wc -c /tmp/waf.body
shasum -a 256 /tmp/waf.body
sed -n '1,30p' /tmp/waf.headers
```

Compare:

- status;
- byte length;
- stable body hash or normalized hash;
- redirect location;
- `Server`, CDN/WAF IDs, cache headers and cookies;
- first application-specific title/error marker;
- latency only as supporting evidence.

Dynamic request IDs/timestamps may make whole-body hashes unstable. In that case compare stable snippets or normalize known volatile fields.

## Controlled Python mutation harness

Use a tiny harness only when repeated manual requests become error-prone. Keep the mutation list small and hypothesis-driven.

```python
from dataclasses import dataclass
import hashlib
import time
import httpx

@dataclass
class Result:
    label: str
    status: int
    size: int
    sha256: str
    elapsed_ms: int
    server: str | None
    location: str | None


def fingerprint(label: str, r: httpx.Response, elapsed: float) -> Result:
    return Result(
        label=label,
        status=r.status_code,
        size=len(r.content),
        sha256=hashlib.sha256(r.content).hexdigest()[:16],
        elapsed_ms=round(elapsed * 1000),
        server=r.headers.get("server"),
        location=r.headers.get("location"),
    )


def run(client: httpx.Client, label: str, method: str, url: str, **kwargs) -> Result:
    started = time.perf_counter()
    r = client.request(method, url, **kwargs)
    return fingerprint(label, r, time.perf_counter() - started)
```

Build each mutation from the same baseline object. Change exactly one of URL/path/query/body/header/protocol representation per test. Sleep between requests when the target's permitted rate is unknown.

Do not build a massive universal payload corpus into the harness. Generate only variants justified by the current hypothesis.

## Burp/Caido/ZAP workflow

For a captured request:

1. Send the known-good request to Repeater.
2. Duplicate it as a blocked control.
3. Create one tab/group per transformation family.
4. Modify one dimension per request.
5. Use response comparison/diff features rather than status alone.
6. Once a candidate bypass appears, duplicate it three times and add one revert test.
7. Export/copy the final raw request and response into evidence.

## Evidence naming

Recommended local layout:

```text
waf-evidence/
  00-good.request.txt
  00-good.response.txt
  01-blocked.request.txt
  01-blocked.response.txt
  02-candidate.request.txt
  02-candidate.response.txt
  03-verified.request.txt
  03-verified.response.txt
  notes.md
```

Redact bearer tokens, session cookies, personal data, and unrelated secrets from the final report while preserving enough structure for reproduction.
