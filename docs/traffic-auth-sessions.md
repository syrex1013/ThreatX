# Auto-refreshing auth sessions

Operator-defined sessions keep long authenticated runs alive when tokens expire,
CSRF tokens desync, or a WAF triggers a soft logout. A session watches the
capture proxy for 401/403 spikes on one host, runs the configured refresh
script, and hot-swaps the fresh cookies/headers into subsequent requests.

**Status: backend + admin API.** The session is created disabled and enabled by
toggle/update. Operator-only configuration, never an agent tool. No UI yet.

## Session fields

| Field | Meaning |
|---|---|
| `name` | Required. |
| `enabled` | A session is created disabled whatever the request says. |
| `host` | Exact host name or suffix glob (`*.example.com`), the rewrite-rule syntax. |
| `statuses` | Response codes counted as auth failures. Default `[401, 403]`. |
| `window_seconds` | Sliding window of the spike counter. Default `60`. |
| `threshold` | Auth failures within the window that trigger a refresh. Default `5`. |
| `cooldown_seconds` | Minimum time between refresh attempts for the session. Default `60`. |
| `timeout_seconds` | Refresh execution timeout. Default `120`. |
| `refresh` | Refresh action (sealed at rest), see below. |
| `note` | Free text. |

## Refresh actions

`refresh.kind = "script"` runs user code with `python3` (default), `python`, or
`node` (`interpreter` may also be an absolute path). A Playwright script is a
Node script using the preinstalled `playwright` package; an HTTP refresh is a
Python script using `requests`/`curl_cffi` or any language. The script receives
the current session state as JSON on **stdin**:

```json
{"host":"api.example.com","name":"app","headers":{"Authorization":"Bearer old"},"cookies":{"sid":"old"}}
```

and must print the fresh material as JSON on stdout:

```json
{"headers":{"Authorization":"Bearer new","X-CSRF-Token":"tok"},"cookies":{"sid":"new","csrf":"fresh"}}
```

`cookies` may be an object, a raw cookie string (`"a=1; b=2"`), or a Playwright
cookie array (`[{"name":"sid","value":"new"}]`); `cookie` is a raw string alias.
Log lines before the last JSON line are tolerated. `HTTP_PROXY`/`HTTPS_PROXY`
point at the global egress proxy when one is configured; `THREATX_AUTH_HOST` and
`THREATX_AUTH_SESSION` are also set.

`refresh.kind = "http"` performs one request (`method` default `POST`, `url`,
`headers`, `body`). The current session's cookies and headers are sent unless
the spec overrides them. Fresh material comes from the response `Set-Cookie`
headers, a JSON body in the shape above, and/or `extract` paths:

```json
{"kind":"http","url":"https://api.example.com/auth/refresh","method":"POST",
 "headers":{"Content-Type":"application/json"},"body":"{}",
 "extract":{"Authorization":"data.access_token"}}
```

Header names/values are validated like rewrite-rule actions: hop-by-hop and
framing headers (`Host`, `Content-Length`, `Connection`, `Proxy-*`, …) and CRLF
or NUL bytes are refused.

## Hot-swap semantics

The refreshed material is injected into:

- requests through the capture proxy (Bash/curl, WebFetch, browser MCP, custom
  HTTP tools using the recording proxy), before rewrite rules run;
- the Go probe tools (`probeHTTPClient`), `http_impersonate`, `adaptive_fetch`
  and direct custom HTTP tools.

Injection is value-scoped: only a header/cookie value that is the session's
current value or a previously seen stale value (captured from failing requests
and previous refreshes) is replaced. A request carrying another role's cookie
or no credentials is left untouched, so `auth_matrix` role checks and
unauthenticated probes keep working. `Cookie` headers are merged by cookie name
so unrelated cookies survive. A session refreshes at most once per cooldown and
one refresh is in flight at a time; a failed refresh keeps the old material and
is retried after the cooldown.

Known limits: the capture proxy has no task attribution, so sessions are global
per host; requests through the capture proxy that were replayed with the replay
bypass are not injected or counted; browser-capture CONNECT tunnels are opaque
and are not modified. In-memory refreshed credentials are not persisted across a
restart; the next 401/403 spike refreshes them again.

## API

All routes require the administrator token, like the rest of `/api`.

| Route | Effect |
|---|---|
| `GET /api/traffic/auth-sessions` | `{"sessions": [...]}` with runtime `state` (header/cookie names only, timestamps, counts, last error). |
| `POST /api/traffic/auth-sessions` | Creates a session (disabled). |
| `PUT /api/traffic/auth-sessions/{id}` | Replaces a session; omitting `refresh` keeps the stored spec. |
| `DELETE /api/traffic/auth-sessions/{id}` | Deletes a session. |
| `POST /api/traffic/auth-sessions/{id}/toggle` | Body `{"enabled": true}`. |
| `POST /api/traffic/auth-sessions/{id}/refresh` | Runs the refresh now and returns the session DTO with state. |

Limits: 50 sessions, 20 enabled, 64 KiB script/body, 20 extract entries.
