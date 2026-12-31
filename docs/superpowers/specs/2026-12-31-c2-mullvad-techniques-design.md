# Worker techniques, Mullvad settings, Sliver C2 — design

Status: implemented (2026-12-31)

## Intent

Three independent capabilities for ThreatX:

1. **More exploitation technique in the workers' hands** — drawn from OWASP WSTG,
   bug-bounty writeup patterns and CWE-class practice, delivered so workers actually
   see them during an intent (not just via an optional lookup tool).
2. **Mullvad settings** — fetch the Mullvad relay list, switch the relay the
   `mullvad-proxy` wireproxy sidecar tunnels to, use the sidecar as the global
   egress proxy, and show a live-status pill in the navbar.
3. **C2 tab + Sliver C2** — a real C2 page in the UI, a Sliver server managed by the
   stack, and worker tools to create/interact with beacons and Sliver tooling.

## 1. Worker techniques

Today the `knowledge` pack embeds OWASP WSTG (133 entries), MITRE CWE and ATT&CK,
plus a hand-authored technique overlay `knowledge/data/techniques.json` of only
**23 entries** (`requires/produces/chain_next/vectors/fp_guards`). The overlay is
reachable only through the `knowledge_lookup` tool — a worker must decide to call it.

Changes:

- **Expand `techniques.json`** to a broad set keyed on existing WSTG and CWE ids:
  API authz/BOLA, mass assignment, GraphQL/gRPC, default creds, auth-schema bypass,
  MFA, SAML, OAuth, IDOR, privilege escalation, business-logic/data validation,
  timing/race, upload of unexpected/malicious files, payment logic, DOM XSS, HTML
  injection, client-side redirect, CORS, clickjacking, WebSockets, browser storage,
  CSTI, DOM clobbering, client-side path traversal, DNS rebinding, HSTS, subdomain
  takeover, cloud storage, CSP, cache poisoning, TLS/weak crypto, error handling,
  account enumeration, registration/provisioning, injected classes (XSS reflected/
  stored, HTTP parameter pollution, SQLi, LDAP, XML, SSI, XPath, code injection,
  command injection, format string, response splitting, request smuggling, host
  header injection, SSTI, SSRF, mass assignment, CSV injection, prototype
  pollution, deserialization, server-side redirect, JSON differentials, ReDoS),
  session fixation, CSRF, JWT, session puzzling/hijacking, concurrent sessions.
  Each entry keeps the existing shape: capability verbs, concrete test vectors, and
  false-positive guards (from OWASP WSTG tests and common bug-bounty writeup
  lessons, reworded as original text).
- **Automatic technique hints in the worker prompt.** A new
  `techniqueBlockForWorker(intent, ts)` (same pattern as `skillRoutingBlockForWorker`)
  matches the intent summary + goal vulnclasses against the knowledge pack's
  technique overlay and appends a small code-fixed block (≤3 techniques, vectors +
  fp-guards, truncated) to the worker system tail. Workers still have
  `knowledge_lookup` for deeper lookups. The knowledge pack gains a `SearchAll`
  helper for cross-source technique search.
- Tests: every overlay key resolves (Load fails on unknown key today), vector/guard
  non-empty, block renders for a sample intent and is empty for nonsense intent.

## 2. Mullvad settings + navbar status

Current state: `mullvad-proxy` is a compose sidecar running `wireproxy` with a
root-owned `mullvad/wireproxy.conf` bind-mounted read-only from the stack dir;
`global_proxy` (a settings row) is already set. The threatx container has no docker
socket and no mount of the mullvad dir; it can reach `api.mullvad.net` directly.

Design:

- **Config sharing**: mount the stack's `./mullvad` directory into the threatx
  container at `/app/mullvad` (rw) and change the sidecar mount to the directory
  `/etc/wireproxy` so a rewritten file is visible (atomic rename safe). The sidecar
  entrypoint becomes a tiny watcher script (`mullvad/run.sh`) that starts wireproxy
  and restarts it when the config checksum changes (POSIX sh, busybox tools; no
  docker socket involved).
- **Backend** (`server/mullvad.go`):
  - `GET /api/mullvad/servers` — fetch `https://api.mullvad.net/www/relays/all/`
    (cached ~10 min), filter `type=wireguard` + `active=true`, return compact
    entries (hostname, country/city names+codes, owned, ipv4).
  - `GET /api/mullvad/status` — parse the local wireproxy config (peer endpoint +
    interface address; resolve the relay from the cached list), report whether the
    global proxy points at the mullvad sidecar, and a cached live check made through
    the proxy (`https://am.i.mullvad.net/json` with a short timeout): ok/exit IP/
    whether it is a Mullvad exit/latency/error.
  - `PUT /api/mullvad/server` `{hostname}` — rewrite the `[Peer]` PublicKey and
    Endpoint of the exported relay, keeping the `[Interface]` private key/address
    and the bind sections; persist `mullvad_server` setting; atomic write.
  - `PUT /api/mullvad/enabled` `{enabled}` — enable sets `global_proxy` to the
    sidecar URL (`http://mullvad-proxy:8888`, storing the previous value in a
    setting) and disable restores it.
  - Env overrides: `THREATX_MULLVAD_CONFIG` (default `/app/mullvad/wireproxy.conf`),
    `THREATX_MULLVAD_PROXY` (default `http://mullvad-proxy:8888`).
- **UI**: a "Mullvad" card in the system settings page (server picker with
  refresh, apply, enable-as-global-proxy switch, live status), and a small status
  pill in the navbar (`main-content.tsx`) polling `/api/mullvad/status` (~20 s).
- Tests: relay filter, config rewrite (keeps interface/binds, swaps peer),
  enable/disable global-proxy round trip with a stub store.

## 3. C2 tab + Sliver integration + worker tools

Current state: `c2/` is a tiny native listener/payload lab with a `c2_lab` worker
tool; `POST /api/c2/payload`; **no C2 UI page**; no Sliver code (only a skill file).

Design:

- **Sliver server as a compose service** `sliver` in the threatx stack: a minimal
  image (`nginx:alpine`-style base) with the `sliver-server` binary bind-mounted
  from the stack dir (same pattern as the mullvad wireproxy binary) and a small
  entrypoint script that generates an operator config when missing and runs
  `sliver-server daemon --lhost 0.0.0.0 --lport 31337`. The operator config is
  written to a shared volume (`./sliver/operator.cfg`) that the threatx container
  reads at `/app/sliver/operator.cfg` (`THREATX_SLIVER_CONFIG` override).
- **ThreatX Sliver client** (`sliver/` package): parse the operator config JSON
  (lhost/lport/token/ca_certificate/certificate/private_key) and dial the
  SliverRPC gRPC API over mTLS with the official Sliver protobuf packages
  (`github.com/bishopfox/sliver/protobuf/rpcpb` etc.), with a per-request context
  timeout. Methods used: Version, GetSessions, GetBeacons, GetJobs, Task (session
  or beacon), Generate (build implant/beacon), StartHTTPListener, KillJob.
- **API** (`server/c2_api.go`): `GET /api/c2/status`, `GET /api/c2/beacons`
  (sessions+beacons), `GET /api/c2/listeners`, `POST /api/c2/task`,
  `POST /api/c2/build`, `POST /api/c2/listener/http`, `DELETE /api/c2/jobs/{id}`.
  The existing `POST /api/c2/payload` stays.
- **Worker tool** `sliver_c2` (action union consistent with `c2_lab`): `status`,
  `beacons`, `sessions`, `listeners`, `task` (session_id/beacon_id + command/args),
  `build` (os/arch/format/name/c2_url), `listener_http` (host/port/domain),
  `stop_job`. Server-side implementation uses the same sliver client, configured
  through a package-level setter (like other server-to-agent bridges).
- **UI**: sidebar entry "C2" → `/function/c2`; page shows the Sliver connection
  status, beacons/sessions table with a command box, Build implant form, listeners
  table. API client additions in `web/src/lib/api.ts`.
- Tests: sliver client unit tests with an in-process fake gRPC server (or focused
  config-parsing tests + a request-shape test against a stub SliverRPCServer);
  API handler tests with a stubbed sliver backend.

## Order and rollout

1. Techniques (self-contained, no infra).
2. Mullvad backend + UI + compose/remote update.
3. Sliver client + API + worker tool + UI + compose/remote update.
4. Tests, build, deploy (`./scripts/deploy-komodo.sh`), verify on the remote host,
   commit and push to `myrepo`.

## Out of scope

- Full Sliver feature parity (pivots, implants' every command) — the C2 tab and
  tool expose the operational core (status, beacons/sessions, tasking, build,
  listeners).
- Resuming or altering the paused tasks on the remote host.
