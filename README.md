<div align="center">

<p><img src="docs/branding/readme-banner.svg" width="100%" alt="ThreatX — autonomous penetration testing that keeps its receipts" /></p>

# ThreatX

**Autonomous penetration testing that keeps its receipts.**

Self-hosted, multi-agent offensive security. A planner explores, workers run real tools,
and every finding stays bound to the assets and HTTP traffic that prove it.

[![Release](https://img.shields.io/github/v/release/syrex1013/ThreatX?label=release&color=c8202f)](https://github.com/syrex1013/ThreatX/releases)
[![License](https://img.shields.io/github/license/syrex1013/ThreatX?color=c8202f)](LICENSE)
[![Go](https://img.shields.io/github/go-mod/go-version/syrex1013/ThreatX?color=c8202f)](go.mod)
[![Discord](https://img.shields.io/badge/Discord-join%20the%20server-5865F2?logo=discord&logoColor=white)](https://discord.gg/VKyvMTcgXh)

[Quick start](#quick-start) · [Screenshots](#screenshots) · [Feature list](#feature-list) · [How it works](#how-it-works) · [Installation](#installation) · [Configuration](#configuration) · [Security](SECURITY.md)

</div>

---

ThreatX is a self-hosted, LLM-driven penetration-testing platform. It is not a chat wrapper around
a scanner: a planner splits a goal into intents, workers execute them with real tools, and every
result is written back into **two linked graphs** — one for what you know about the target, and
one for how the test is progressing. Findings carry captured request/response evidence, and every
autonomous action passes through scope rules, approval gates and budgets.

<div align="center">

<a href="docs/screenshots/overview-light.png" title="Open full screenshot">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/overview-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/overview-light.png">
    <img src="docs/screenshots/overview-light.png" width="100%" alt="ThreatX operations overview showing live tasks, token usage, findings and approval queue">
  </picture>
</a>
<br>
<sub><b>Operations overview</b> · running tasks, findings, approvals and token usage in one view. The screenshot follows your GitHub theme.</sub>

</div>

## Why ThreatX

- **It explores, it does not chat.** Goal decomposition, intent dispatch, worker execution and
  write-back form a closed loop that keeps advancing until a goal is proven.
- **Two graphs, one audit trail.** The shared asset graph records *what exists*; the per-task
  exploration graph records *what was tried, what it produced, and why*. Anchors connect the two.
- **Findings with receipts.** A recording MITM proxy, browser capture and signed evidence bundles
  preserve the exact HTTP exchanges, curls, HAR entries and retest diffs behind each claim.
- **Offense that survives the edge.** Race, desync, SSRF, OOB correlation, WAF fingerprint
  bypass, curl_cffi browser impersonation and per-task proxy/SSH egress are built in.
- **Autonomy with brakes.** Human-in-the-loop approvals, operation constraints, target scope gates,
  token/turn budgets, target noise governor, login-lockout/WAF cooldowns and prompt-injection
  framing keep long-running agents on target.
- **Self-hosted and model-agnostic.** One Go binary with the Next.js UI embedded, PostgreSQL,
  Anthropic/OpenAI-compatible gateways, **Cursor OAuth** (Connect streaming), AWS Bedrock, Ollama,
  or a local pool; multi-provider worker rotation and per-task failover are supported.

> **First install?** [INSTALL.md](INSTALL.md) has the three-command Docker setup, the first login
> with the setup token, and fixes for the most common installation errors.

## Quick start

```bash
git clone https://github.com/syrex1013/ThreatX.git
cd ThreatX
cp .env.example .env            # set POSTGRES_PASSWORD (and optionally an LLM key)
docker compose up -d --build    # builds from this checkout, starts PostgreSQL
```

Open **http://localhost:8787**. On the first visit `/setup` asks for the one-time setup token
printed at startup:

```bash
docker compose logs threatx | grep "Setup token"
```

> **Docker Desktop on Windows or macOS:** add the Desktop overlay so agent isolation holds:
> `docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d --build`.
>
> Multi-arch release images (`linux/amd64`, `linux/arm64`) are published at
> `ghcr.io/syrex1013/threatx` together with the `-runner`, `-worker` and `-egress-proxy` images.
> See [Installation](#installation) for prebuilt images, release archives and build options.

## Screenshots

Click any panel to open the full-size current UI capture.

<table>
  <tr>
    <td width="50%" align="center">
      <a href="docs/screenshots/tasks-light.png"><img src="docs/screenshots/tasks-light.png" alt="ThreatX Tasks page" width="100%"></a>
      <br><sub><b>Tasks</b> · goal progress, findings by severity, live workers and task controls</sub>
    </td>
    <td width="50%" align="center">
      <a href="docs/screenshots/offense-light.png"><img src="docs/screenshots/offense-light.png" alt="Task Offense tab with advanced suite" width="100%"></a>
      <br><sub><b>Offense</b> · execution mode, browser capture, egress routes, exploit chains, surface schema and advanced probes</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <a href="docs/screenshots/finding-light.png"><img src="docs/screenshots/finding-light.png" alt="Finding detail with evidence bundle and report assistant" width="100%"></a>
      <br><sub><b>Finding detail</b> · retest, signed evidence bundle, report assistant and proof fields</sub>
    </td>
    <td width="50%" align="center">
      <a href="docs/screenshots/settings-light.png"><img src="docs/screenshots/settings-light.png" alt="System settings including agent language and runtime controls" width="100%"></a>
      <br><sub><b>System settings</b> · runtime safety, noise, constraints, agent output language and integrations</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <a href="docs/screenshots/traffic-light.png"><img src="docs/screenshots/traffic-light.png" alt="Recorded HTTP traffic" width="100%"></a>
      <br><sub><b>Traffic</b> · recorded HTTP exchanges with request/response evidence and replay</sub>
    </td>
    <td width="50%" align="center">
      <a href="docs/screenshots/graph-light.png"><img src="docs/screenshots/graph-light.png" alt="Exploration graph" width="100%"></a>
      <br><sub><b>Exploration graph</b> · goal → intent → fact → finding lineage with anchors to assets</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <a href="docs/screenshots/coverage-light.png"><img src="docs/screenshots/coverage-light.png" alt="Asset coverage graph" width="100%"></a>
      <br><sub><b>Asset coverage</b> · tested vs untested in-scope assets linked to intents and findings</sub>
    </td>
    <td width="50%" align="center">
      <a href="docs/screenshots/chat-light.png"><img src="docs/screenshots/chat-light.png" alt="Human-in-the-loop chat" width="100%"></a>
      <br><sub><b>Chat</b> · steer a run, answer questions and review work without stopping the loop</sub>
    </td>
  </tr>
</table>

<details>
<summary>More screenshots (findings, tools, assets, agents)</summary>

<table>
  <tr>
    <td width="50%" align="center">
      <a href="docs/screenshots/findings-light.png"><img src="docs/screenshots/findings-light.png" alt="Findings table" width="100%"></a>
      <br><sub><b>Findings</b> · triage table with severity, status, task context and evidence</sub>
    </td>
    <td width="50%" align="center">
      <a href="docs/screenshots/tools-light.png"><img src="docs/screenshots/tools-light.png" alt="Tools catalog" width="100%"></a>
      <br><sub><b>Tools</b> · built-in offensive and platform tools available to agents</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <a href="docs/screenshots/assets-light.png"><img src="docs/screenshots/assets-light.png" alt="Assets table" width="100%"></a>
      <br><sub><b>Assets</b> · company-scoped domains, subdomains, services and endpoints</sub>
    </td>
    <td width="50%" align="center">
      <a href="docs/screenshots/agents-light.png"><img src="docs/screenshots/agents-light.png" alt="Agent management" width="100%"></a>
      <br><sub><b>Agents</b> · planner, worker, verifier and retester configuration</sub>
    </td>
  </tr>
</table>

</details>

## Feature list

### Autonomous planning & execution

- **Closed-loop planner/worker engine** — goal decomposition, intent frontier, worker claims,
  graph write-back and `prove_goal` completion; an event-driven loop instead of a fixed script.
- **Dual-graph memory** — shared asset graph (root domains, subdomains, IPs, services, apps,
  endpoints) and per-task exploration graph (goal/intent/fact/finding/hint with typed lineage).
- **Durable attack chains and shared worker memory** — persistent per-task todos, dependency
  ordering, auto attack-chain continuation, resumable **chain runs**, persistent per-host
  `attack_state` pivot maps, credential-reuse matrix, worker trace search, failed-angle memory
  and optional **company-scoped memory** portable across tasks.
- **Hybrid tool RAG** — semantic + BM25 retrieval over the tool catalog with argument schema
  coercion at the Norma boundary so workers see the right tools without blowing the context window.
- **Execution modes** — `standard`, `fast_ctf` (skips production pacing/leases/cooldowns) and
  `lean` (~77% token reduction via tool whitelisting and output caps), plus
  `skip_goal_decomposition`, stall model escalation and JEPA world-model advisory hints.
- **Live agent feedback** — streamed thinking/text deltas, planner preload, fast session polling
  and explicit agent output-language setting so long LLM calls stay visible and responsive.
- **Human-in-the-loop chat & main agent** — steer runs, add constraints, inject priority intents,
  answer questions and review findings while a task is running.
- **Multi-provider workers** — ordered LLM profile chains with per-intent rotation and failover;
  see [Multi-provider workers](#multi-provider-workers).
- **Budgets and concurrency** — task/intent token and turn caps with elevated wrap-up reserve,
  queued task admission, per-task concurrency slots and configurable worker count.
- **A2A interoperability & finding verifier** — JSON-RPC A2A endpoint/discovery card/`a2a_send`
  tool; independent verifier re-checks findings and stores verifiable verdict receipts.

### Evidence, verification & reporting

- **Recording MITM proxy** — captures target HTTP traffic with CA-verified TLS, HAR-like browsing,
  search, replay, rewrite rules, tamper hooks, transparent/SOCKS5 modes and per-task bindings.
- **Task-scoped browser capture** — dedicated loopback proxy exposed through `browser_capture`,
  browser UI and the task Offense tab; captures browser exchanges into task traffic.
- **Signed evidence bundles** — one-click finding export ZIP with finding Markdown/JSON, HAR, raw
  request/response captures, curl replay script, screenshots, retest diff, SHA-256 manifest and
  Ed25519 signature; verify offline with `evidence.VerifyZip`.
- **Response diffing** — `diff_finding` compares vulnerable vs fixed responses (status, headers,
  body similarity, unified line diff).
- **Retest workflow** — separate-session vulnerability retests, verdict/evidence records, retest
  video recording with isolated replay and automatic discard of failed recordings;
  **scheduled retests** sweep high/critical findings on an interval and surface verdict diffs in
  the finding retest panel.
- **Auto-refreshing auth sessions** — operator-defined capture-proxy sessions watch 401/403 spikes,
  run Playwright/HTTP refresh scripts and hot-swap cookies/headers into workers with value-scoped
  injection so other roles and unauthenticated probes stay untouched; see
  [docs/traffic-auth-sessions.md](docs/traffic-auth-sessions.md).
- **Report assistant** — CVSS 3.1 scoring, EPSS/KEV-adjusted priority, duplicate-finding similarity,
  HackerOne/Bugcrowd/Immunefi submission templates and secret/PII redaction.
- **Reports & triage** — report builder/templates, export to Markdown/CSV/JSON, severity/status/
  verification filters, finding groups/asset tree, deep-dive, lineage and approval records.

### Offensive toolkit

#### Protocol, web & exploit primitives

- **Synchronized RaceHTTP** — multi-round (1–25 rounds) parallel HTTP race-condition attacker
  (`race_http`) for last-byte/synchronized request testing.
- **Raw-wire HTTP smuggling & WAF differential** — compiled `desync_probe` (HTTP request
  smuggling/desync) and `waf_differential` (benign baseline vs mutation probing), plus
  `cmd/threatx-probes`.
- **Task-scoped OOB callback server** — built-in HTTP OOB listener with automatic blind-vulnerability
  correlation (`oob_probe`).
- **Passive WAF fingerprinting** — identifies Cloudflare, AWS WAF, Akamai, Imperva,
  ModSecurity/CRS, SafeLine and Alibaba Cloud WAF from captured traffic and fingerprints
  Cowrie/ThreatXPot honeypot/deception services with a pre-worker warning gate.
- **Pure-Go recon & exploit probes** — zero-dependency `waf_probe`, `http_login_check` with
  automatic form credential verification, 16-target `ssrf_probe` (loopback/internal/cloud
  metadata), `dir_probe`, `expand_cidr`, and `tcp_probe`.
- **WAF & Cloudflare bypasses** — bounded `waf_bypass` payload/variant generation plus
  `http_impersonate` using curl_cffi browser TLS/HTTP2 profiles (Chrome/Firefox/Safari/Edge/Tor)
  through the scope-gated egress path.
- **GraphQL / WebSocket / HTTP2+3 / gRPC-Web coverage** — schema-aware `graphql_scan`,
  message-level `ws_probe`, `http2_probe` (ALPN HTTP/2, h2c upgrade/preface, header anomalies,
  Alt-Svc HTTP/3 advertisement), and `grpc_web_probe` (reflection frame/service extraction).

#### Post-exploitation, C2 & lateral movement

- **Native C2 & payload lab** — built-in listeners (`cmd/threatx-c2`), implant registration and
  tasking, three C2 egress modes (`direct`, `proxy`, `tunnel`), payload generation, and operator
  settings for **Sliver** builds/smoke tests plus **Mullvad** relay selection.
- **Auto attack-chain continuation** — confirmed High/Critical findings automatically spawn
  follow-up exploitation intents (SQLi → exfiltration → login → lateral; upload → shell).
- **Persistent per-host `attack_state` pivot map** — tracks proven accesses, accounts, non-web
  services and pivot paths across the run without eviction.
- **Automated credential-reuse matrix** — tests recovered credentials across discovered intranet
  services and login portals.
- **Post-exploitation & Windows AD toolchain** — pre-wired impacket, netexec, evil-winrm, chisel,
  ligolo-ng, certipy, BloodHound and kerbrute workflows with getshell/lateral doctrine.
- **Offensive egress routing** — per-task Clash/mihomo proxy pools and SSH jump chains persisted
  in `task_egress_routes`, enforced by a loopback gate proxy that preflights destinations through
  the scope gate and fails closed when pools are exhausted; managed by `egress_plan`,
  `/api/tasks/{id}/egress` and the task Offense tab.

#### Attack surfaces & ingestion

- **WeChat Mini-Program pipeline** — wxapkg unpacking, quality gate, endpoint/secret/cloud
  environment extraction and A/B authorization testing.
- **Mobile / APK pipeline** — jadx, apktool, aapt, adb, frida and objection wrappers plus
  mobile/desktop helpers (Frida TLS-pinning bypass scripts, Android exported-component/adb
  intent commands, iOS URL-scheme/ATS audit, Electron IPC/Node-integration audit).
- **FOFA batch targeting** — pull bulk targets from FOFA queries for ingestion and testing.
- **VulnDB / KEV-driven CVE hunting** — embedded offline CISA KEV catalog (1,867 entries) plus
  live NVD/KEV/GHSA sync and Nuclei-template n-day matching.
- **Protocol & surface toolchains** — 15 middleware protocol adapters (MQTT, AMQP, Kafka, Redis,
  Memcached, MongoDB, MySQL, PostgreSQL, Elasticsearch, RabbitMQ, ZooKeeper, etcd, Consul,
  Cassandra, NATS), IoT/satellite/wireless/hardware workflows and EVM/Solana smart-contract
  pipelines.

#### White-box audit & PoC verification

- **Static SAST / dataflow audit** — local Semgrep engine with 57 bundled rules, OWASP Noir
  endpoint discovery, Java dependency decompilation, source → sanitizer → sink tracing and
  GitHub/GitLab repository pull.
- **Web3 invariant engine** — Foundry fork-test and ERC-2612 permit-replay test generation,
  EIP-1967/custom storage-slot diffing over JSON-RPC, ABI access-control/initializer audit.
- **Retest video recording** — exact PoC replay on screen with isolated recording and failed-take
  cleanup.

#### Advanced offensive suite

- **Knowledge-pack technique vectors** — hand-authored `Vectors` / `FpGuards` in the technique
  overlay drive probe payloads and finding verification guards for fewer false positives.
- **Exploit-chain synthesis + verification** — `chain_plan` turns confirmed findings into
  executable chains (SQLi→creds→auth, IDOR→bulk exfil, SSRF→cloud metadata→lateral,
  upload/RCE→lateral, XSS→ATO, auth/token→admin) with generated next-step probes.
- **Coverage advisor & ExploitDB PoC pipeline** — `coverage_advisor` ranks WSTG blind spots from
  the task coverage ledger; offline `exploitdb_*` tools search/sync/inspect/adapt local ExploitDB
  entries for PoC prep.
- **Nuclei-compatible n-day engine** — `nuclei_scan` parses safe Nuclei YAML templates
  (status/word/regex/size matchers, regex/JSON/header extractors, raw requests), generates
  templates from captured traffic, matches CVE templates, and ships read-only Apache traversal
  built-ins.
- **AI/LLM & MCP red-team suite** — `ai_redteam` probes prompt injection, system-prompt leakage,
  RAG context exfiltration, model fingerprinting, tool invocation and scope escape; `mcp_scan`
  initializes HTTP MCP servers and flags poisoned tool descriptions and high-impact tools.
- **Cloud + identity kill chain** — AWS IMDSv2/GCP/Azure metadata credential harvesting, SigV4
  S3/IAM enumeration and Kubernetes API enumeration; JWT/alg-none acceptance, OAuth
  `redirect_uri` testing, OIDC discovery audit and SAML metadata audit.
- **Adaptive WAF evasion loop** — `adaptive_fetch` rotates curl_cffi browser profiles, classifies
  WAF/rate-limit challenges, backs off with Retry-After pacing, caches the winning profile per host
  and exposes per-profile telemetry.
- **Distributed swarm + continuous monitoring** — worker-node registry and capacity-aware task
  leases, scheduled re-scans, endpoint drift detection and HMAC-verified new-asset webhook
  triggers (FOFA/recon payloads).
- **Traffic-derived surface schema** — infers OpenAPI 3.0-style paths, parameters,
  request/response schemas and statuses from recorded traffic; diffs against a published spec and
  generates tests for undocumented endpoints and shadowed parameters.

### Control without slowing down

- **Scope and target gate** — scope rows define the coverage denominator; the target gate refuses
  destinations that were not approved (enabled by default for scoped tasks; explicit opt-out is
  available). Approval gates intercept high-risk requests before dispatch.
- **Operation constraints** — allow/deny entries injected into planner and/or worker prompts.
- **Target noise governor** — per-host rate/burst/in-flight pacing for ThreatX probes and proxied
  Bash traffic, jitter, 429/503 backoff, GET dedupe/cache, and low-and-slow prompt guidance.
- **WAF ban cooldown & login-lockout guard** — pauses targeting during WAF bans and stops burning
  test accounts after consecutive 401/403 responses.
- **Prompt-injection boundaries** — tool output is framed as untrusted data with nonce markers;
  secrets are encrypted at rest and scrubbed from logs/evidence where configured.
- **Safe defaults** — container sandbox required by default, authentication enabled on first run,
  release archive SHA-256 verification, and no outbound telemetry.

### Assets, evidence & platform

- **Engagements portfolio** — engagement list and overview with severity/findings stats, filters,
  stacked breakdowns and cards for multi-engagement triage.
- **Asset graph & coverage** — DNS/HTTP enrichment, archived scanning, company-scoped assets,
  scope provenance, coverage graph, test-coverage exports and 9-domain vulnerability coverage
  matrix.
- **Scoped recording proxy** — HTTP/HTTPS/SOCKS5/transparent traffic capture, HAR export,
  message-level WebSocket/SSE capture, rewrite rules, tamper hooks and per-task traffic bindings.
- **Skills, MCP & memory** — deferred skill catalog, MCP discovery/health, memory store, chat
  bridge, side questions and context telemetry; see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
- **Shared browser** — live browser view with operator take-over and CAPTCHA/2FA handoff; agents
  can drive it through the platform-owned browser MCP; enabled by default (`THREATX_SHARED_BROWSER=false`
  disables).
- **Agent output language** — System Settings → Agent output language sets Auto, English,
  Polski, Türkçe, Tiếng Việt or 简体中文 for planner, worker, main and chat agents while keeping
  code, commands, URLs and quoted evidence verbatim.
- **Multi-language console** — English, Polski, Türkçe, Tiếng Việt and 简体中文 UI, themed with the
  ThreatSoft design system by default.
- **Enterprise access & ops** — optional **OIDC** login, per-engagement user restrictions,
  RBAC/audit trails, usage **retention** rollups, **eval lab** prompt/skill runs, GitHub/Jira/Slack
  **issue integrations** with finding external links, and **SARIF** export for downstream triage.
- **Extensible integrations** — A2A interoperability, Gmail/chat bridge notifications, LLM
  recording/replay, proxy-aware WebFetch/WebSearch, S3-compatible archive storage.
- **Single binary** — Next.js UI embedded with `go:embed`; PostgreSQL is the only external
  dependency.

## Multi-provider workers

In **System → LLM**, configure the profiles you want to use. In **System → Settings**, set the
concurrent worker count to at least **2** before starting a task (the count applies to subsequently
started tasks). In **System → Agents → Worker**, leave the model set to follow the task; a fixed
Worker model takes precedence over rotation.

When creating a task, select profiles in **LLM config chain**, arrange their order, and enable
**Enable multi-LLM worker rotation**. For an existing task, open its LLM config control, change the
switch or profile order, and save.

Rotation assigns successive worker intents A, B, A, B, regardless of completion order. Separate
intents can run concurrently on different providers; each intent keeps its selected provider unless
it fails over. Planner and other unbound roles continue using the task's current profile. Turning
rotation off restores ordered task-level failover. An excluded provider is skipped, so an intent
pinned to an exhausted profile falls back to the task's current profile instead of retrying it;
rotation keeps cycling the whole list and does not rebalance around a dead provider. Saving the
chain resets failure state. Changes do not interrupt in-flight calls. The rotation cursor starts
again after a server restart and is not reset by saving the chain; profile order and switch remain
persisted.

The task creation and `PUT /api/tasks/{id}/llm` APIs accept `llm_rotate: true` alongside the
ordered `llm_profile_ids`. Omitting `llm_rotate` on an update preserves its value.

## How it works

### Dual-graph architecture: exploration graph + asset graph

ThreatX separates *what the goals are* from *how far testing has progressed* into two independent
graphs linked by anchors:

- **Asset graph (shared across tasks).** Source of truth for `root_domain / subdomain / ip /
  service / app / endpoint`, owned by companies. Parent-child relationships and deduplication keys
  are computed by the program; agents submit raw observations.
- **Exploration graph (per task).** The task's reasoning and progress: `goal / intent / fact /
  finding / hint` nodes connected by `spawns / derived_from / yields / proves` edges.
- **Anchors link them.** `exploration_anchors(node_id, asset_id)` ties nodes to concrete assets,
  powering asset test coverage and the coverage graph.

```mermaid
flowchart LR
  subgraph EG["Exploration graph (per-task · advance chain)"]
    direction TB
    G["goal"]
    I1["intent A"]
    F1["fact"]
    I2["intent B"]
    FD["finding (vulnerability)"]
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 -->|derived_from| I2
    I2 -->|proves| FD
  end
  subgraph AG["Asset graph (globally shared · source of truth)"]
    direction TB
    RD["root_domain"]
    SD["subdomain"]
    SV["service"]
    EP["endpoint"]
    RD --> SD --> SV --> EP
  end
  I1 -. anchor .-> SD
  F1 -. anchor .-> SV
  I2 -. anchor .-> EP
  FD -. anchor .-> EP
```

The **planner** reads the exploration graph, judges goals and dispatches intents only when there is
an uncovered direction; a **worker** claims one intent, executes it, writes assets/facts/findings
back into both graphs, then stops.

### The engine loop

The engine is event-driven: any graph change wakes the planner, workers claim and execute intents,
write-back triggers the next round, until `prove_goal` closes the task.

```mermaid
sequenceDiagram
  autonumber
  participant EV as graph-change debounce
  participant P as planner
  participant FR as frontier intent queue
  participant W as worker
  participant PX as recording proxy
  participant DB as dual graphs + activity

  EV-->>P: wake up
  P->>DB: read situation (graph_overview prefetch + coverage/scope)
  P->>FR: dispatch 0..N intents (with asset_ids)
  Note over P,FR: most wake-ups dispatch 0 (no new direction means done)
  W->>FR: claimNext claims one intent
  W->>DB: fetch the raw assets of the intent's asset_ids
  W->>PX: real tool execution (Kali / Bash / HTTP)
  PX-->>W: response (fully traced + CA verified)
  W->>DB: write back fact / asset / finding + per-step activity
  DB-->>EV: graph change
  EV-->>P: wake again (closed loop)
```

### Durable attack chains and shared worker memory

Real attack chains are multi-step and ordered (find an injection → get credentials → move
laterally). The planner keeps a **todolist retained per task across wake-ups**: it records the
chain once, then dispatches the next step only when prerequisites are satisfied by facts.

Workers can **search each other's execution traces** (`search_all_worker_traces`,
`list_worker_traces`, `get_worker_trace`). Observations that never became formal facts (an error
message, a response snippet, a hidden parameter) remain reusable by the next worker, while each
worker stays confined to the intent it claimed.

### Evidence pipeline and advanced probing

Every target request can be recorded by the scoped proxy; findings bind evidence snapshots and can
export signed bundles. The advanced suite layers exploit-chain planning, Nuclei-compatible n-day
checks, GraphQL/WebSocket/HTTP2+3/gRPC-Web probes, AI/MCP red-team tests, cloud/identity pivots,
Web3 invariant generation, adaptive WAF evasion and traffic-derived OpenAPI inference on top of the
same scope-gated egress path. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and
[docs/vulnerability-traffic-evidence.md](docs/vulnerability-traffic-evidence.md).

## Installation

### One-click install script (recommended)

```bash
git clone https://github.com/syrex1013/ThreatX.git
cd ThreatX
./install.sh
```

The script detects or installs Docker and offers **① all-Docker** (writes `.env`, runs
`docker compose up -d --build`) or **② local build and run** (generates `config.json`, builds the
embedded binary, starts it). First visit `/setup` asks for the one-time setup token.

### Docker Compose from a checkout

```bash
cp .env.example .env     # set POSTGRES_PASSWORD; optionally an LLM provider key
docker compose up -d --build
docker compose logs threatx | grep "Setup token"
```

On Docker Desktop for Windows/macOS use the desktop overlay so the agent-isolation self-test holds:

```bash
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d --build
```

### Prebuilt container images (GHCR)

```bash
# .env must define POSTGRES_PASSWORD and THREATX_RUNNER_TOKEN.
docker compose -f docker-compose.ghcr.yml up -d --build
```

Images: `ghcr.io/syrex1013/threatx`, `-runner`, `-worker`, `-egress-proxy` (linux/amd64 and
linux/arm64). Pull them with `docker compose -f docker-compose.ghcr.yml --profile build-only pull`.

### Prebuilt binaries & releases

Every tagged release publishes self-contained archives for `darwin/amd64`, `darwin/arm64`,
`linux/amd64`, `linux/arm64` and `windows/amd64` with `SHA256SUMS`:

```bash
gh release download v0.13.6 -R syrex1013/ThreatX
sha256sum -c SHA256SUMS   # verify before running
./threatx -h
```

### Build from source

Requires Go (the version in `go.mod`) and optionally Bun/Node for the embedded UI:

```bash
THREATX_BUILD_VERSION=v0.13.6 ./build.sh --release --no-compress
# or, for an embedded-UI binary:
./build.sh
```

### Optional integrations

- **Ghidra static analysis:** set `GHIDRA_INSTALL_DIR` to an extracted Ghidra 12.x release and
  enable the Ghidra overlay; see [docs/ghidra.md](docs/ghidra.md).
- **External PostgreSQL:** point `THREATX_PG_DSN` at your database.
- **Reverse proxy/HTTPS:** see [Reverse proxy deployment](#reverse-proxy-deployment-https--exposing-only-443).
- **Full install guide:** [INSTALL.md](INSTALL.md).

## Configuration

Most runtime switches live in **System → Settings** and take effect on the next run without a
rebuild. Key groups:

| Area | Settings / env | Notes |
| --- | --- | --- |
| **LLM providers** | LLM profiles in System → LLM; optional env keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`) | Anthropic, OpenAI-compatible gateways, **Cursor** (`format=cursor`, OAuth JSON), AWS Bedrock, Ollama; per-agent/profile binding and failover pool. |
| **Agent run** | worker count, task concurrency, `THREATX_TASK_BUDGET_TOKENS/TURNS`, `THREATX_INTENT_BUDGET_TOKENS/TURNS` | Worker count applies to newly started tasks; budgets cap planner/worker spend and trigger wrap-up. |
| **Agent output language** | `agent_language` (`auto`, `en`, `pl`, `tr`, `vi`, `zh-CN`) | Planner, worker, main and chat agents use the selected language for prose; code, commands, URLs and evidence stay verbatim. |
| **Traffic & evidence** | traffic capture, agent traffic binding, recording proxy, browser capture, retest recordings | Capture proxy is per-task scoped; HAR/replay/rewrite/tamper docs under `docs/traffic-*.md`. |
| **Noise control** | `noise_profile` (`off`/`quiet`/`balanced`/`aggressive`), `THREATX_NOISE_PROFILE`, `THREATX_TARGET_USER_AGENT` | Per-host rate/burst/jitter/backoff and in-flight caps; applies to ThreatX requests and proxied Bash. |
| **Scope & safety** | target gate, operation constraints, approval rules, `THREATX_UNTRUSTED_BOUNDARY` | Gate refuses out-of-scope destinations; constraints inject into planner/worker prompts; tool output is nonce-framed. |
| **Sandbox** | `THREATX_SANDBOX=required` (default), `THREATX_RUNNER_TOKEN`, `-shared-browser` | Per-task worker containers, internal network and egress allowlist proxy; see [Container sandbox](#container-sandbox). |
| **Shared browser** | `THREATX_SHARED_BROWSER` (default true), `THREATX_SHARED_BROWSER_LOCK_TIMEOUT` | Live browser view, operator take-over, CAPTCHA/2FA handoff; disable for per-run headless browsers. |
| **DNS / network** | `THREATX_DNS_RESOLVERS`, `THREATX_TRUSTED_PROXIES`, `NEXT_PUBLIC_SSE_BASE` | DNS enrichment boundary; proxy-aware login rate limits/HSTS; build-time SSE base only when needed. |
| **Identity & secrets** | setup token, encrypted secret store, `-rotate-secrets` | First-run authentication, encrypted DB columns, log scrubbing; see [SECURITY.md](SECURITY.md). |
| **Storage** | local data/keys/evidence or S3-compatible archive | Backups and archive layout in [docs/OPS.md](docs/OPS.md) and [docs/task-archive-storage.md](docs/task-archive-storage.md). |

Complete environment reference and operational notes: [docs/OPS.md](docs/OPS.md).

### Reverse proxy deployment (HTTPS / exposing only 443)

When exposing ThreatX behind nginx/HTTPS, disable proxy buffering for SSE, forward
`X-Forwarded-Proto`, and set `THREATX_TRUSTED_PROXIES` to the proxy address/CIDR so login rate limits
and HSTS work correctly. Full nginx example and security headers are in the
[docs/OPS.md](docs/OPS.md) reverse-proxy section.

## Container sandbox

`THREATX_SANDBOX=required` is the default. Agent commands (`Bash`, shell, custom script tools) run
inside disposable per-task `threatx-worker` containers via `threatx-runner` instead of the panel
container. If `threatx-runner` is unavailable, ThreatX refuses to start tasks and pauses running
tasks; set `THREATX_SANDBOX=off` only for explicit local development (logged loudly at startup and in
task event logs).

```bash
./install.sh          # first install
./update.sh           # existing checkout
# manual from a source checkout:
docker compose build threatx threatx-runner
docker compose --profile build-only build threatx-worker threatx-egress-proxy
docker compose up -d
# from published images:
docker compose -f docker-compose.ghcr.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml up -d
```

The runner API, per-task internal network, HTTP/SOCKS5 egress allowlist, scope refresh behavior
and security boundary are documented in [docs/SANDBOX.md](docs/SANDBOX.md). The **worker image**
ships nuclei, ffuf, subfinder, katana and sqlmap for sandboxed offensive tooling out of the box.

## Operations & troubleshooting

- **Health/status:** check the dashboard, task session transcripts, activity stream and System →
  Logs. Empty tool calls show `UNTRUSTED_OUTPUT` markers; inspect Command vs Output in the
  session transcript.
- **Backups:** back up PostgreSQL, `data/`, `keys/`, `skills/` and evidence/archive storage; see
  [docs/OPS.md](docs/OPS.md) for consistent backup and restore steps.
- **Secrets/key rotation:** `threatx -rotate-secrets` or `scripts/rotate-secrets.sh` re-encrypts
  sealed DB values transactionally and invalidates sessions; see [docs/OPS.md](docs/OPS.md).
- **Updates:** `./update.sh` for checkouts; GHCR compose for published images; verify release
  archives against `SHA256SUMS`.
- **Sandbox cleanup:** task worker/network resources are removed on task delete; if a runner was
  interrupted, remove orphaned `threatx-worker-*` containers/networks after confirming they are stale.
- **Traffic/archive docs:** [docs/traffic-har.md](docs/traffic-har.md),
  [docs/traffic-rewrite-rules.md](docs/traffic-rewrite-rules.md),
  [docs/traffic-tamper-hooks.md](docs/traffic-tamper-hooks.md),
  [docs/task-archive-storage.md](docs/task-archive-storage.md).

## Platform improvements

Recent `main` additions on [github.com/syrex1013/ThreatX](https://github.com/syrex1013/ThreatX)
(on top of [0.13.8](CHANGELOG.md#0138---2026-12-31)):

- **Cursor LLM provider** — native `cursor` profile format using Cursor OAuth credentials and
  Connect **RunSSE** / **BidiAppend** streaming with full Norma tool-call translation.
- **Engagement portfolio UI** — list/overview stats, filters and card layout for engagements.
- **Egress evidence** — worker outbound traffic routes through the task recording proxy so
  findings auto-bind captured exchanges.

- **Planner phase-gating & canonical dedup**: discovery intents are budgeted
  (`PHASE: ACTIVE_TESTING`), broad discovery is rejected once the cap is hit (with a
  fresh-fact second-order override), depth-first high-signal routes trigger targeted
  verification, and a `task_completed_actions` ledger rejects already-completed
  `(asset, action_category)` work. Completed actions are injected into planner context.
- **Authenticated SessionVault**: RAM-only multi-role cookie/header/CSRF sessions synced from
  the browser extension (`POST /api/tasks/{id}/session-vault[/{role}]`) with non-secret
  metadata in `task_auth_sessions`; roles are applied in `traffic/replay.go`, probe tools and
  `auth_matrix`.
- **Identity & state verification**: `diff_identity` (cross-role structural IDOR/BOLA/auth
  differ), `traffic_state_twin` (per-task state-transition graph), and deterministic
  `proof` verifiers (`verify_sqli`, `verify_graphql`, `verify_jwt_oidc`) wired into the
  verify lane and retests.
- **Gap chains & proof bundles**: `ComputeGapChains` surfaces 1-short capability gaps with an
  EV boost; `GET /api/exploration/findings/{id}/poc-bundle?format=json|zip` exports CWE/CVSS,
  redacted traffic, deterministic verifier trace and `replay.json`; retests run deterministic
  replay first and only fall back to the retester agent on inconclusive.
- **Repeater, dual graph & offline graphs**: task Repeater API/UI with role selector, diff and
  worker dispatch; unified split-pane dual-graph view linked by `exploration_anchors`;
  offline `codegraph_query`, `adgraph_paths`, `cloudgraph_paths`; opt-in control MCP at
  `POST /api/control/mcp` gated by `THREATX_CONTROL_MCP_TOKEN`.
- **Progression, technique precision & typed memory**: evidence-gated ladder
  (`discovery → validation → verification → impact`) with regression/goal reopen on
  dismissal/fix; failed-angle lessons + precision bias (`0.7x–1.3x`); typed memory schema
  with scope/entity/provenance/conflicts, episodic→semantic consolidation, confidence decay
  and anti-poisoning scope gates; Memory Inspector UI; bounded (`≤2 KB`) structured
  `<working_memory_handoff>` checkpoints with contradiction detection.
- **Schema/API additions**: migrations `0053`–`0057`; routes for session-vault, repeater,
  dual-graph, progression, memory inspector, poc-bundle and control MCP; new tools are
  exposed to planner/worker/main agent with scope/target-gate/pacing enforcement and
  deterministic `-race` tests.

## Security

- **Self-hosted by default:** UI defaults to `127.0.0.1:8787`; first run uses a one-time setup
  token, then password-authenticated sessions. Login attempts are rate-limited per client IP and
  proxy-aware via `THREATX_TRUSTED_PROXIES`.
- **Scope enforcement:** the target gate checks destinations before probes and proxy egress;
  approval rules and operation constraints bound autonomous actions; sandbox containers isolate
  tool execution and egress.
- **Prompt-injection defense:** tool output is framed as untrusted data with nonce boundaries;
  agent tool results and external HTTP content are not treated as instructions.
- **Evidence integrity:** finding traffic snapshots are preserved in the evidence store; signed
  evidence bundles use SHA-256 manifests and Ed25519 signatures.
- **Secret hygiene:** sensitive DB values are encrypted at rest, secrets are scrubbed from logs
  and reports, and the UI never echoes stored API keys or proxy passwords.
- **Shared browser isolation:** per-task/profile Chromium scope, authenticated CDP proxy token,
  capture CA SPKI pinning, no TLS-verification disable fallback.
- **Release integrity:** release archives ship with `SHA256SUMS`; local builds embed the Go module
  and UI assets.

See [SECURITY.md](SECURITY.md) for reporting vulnerabilities and the full security model.

## About this project

ThreatX builds on lessons from autonomous pentesting agents, LLM tool-loop harnesses, graph-based
reconnaissance and evidence-first vulnerability reporting. The dual-graph model keeps the target
state and the reasoning state separate so agents can be wrong, corrected and audited without
corrupting the asset source of truth.

## References and prior art

- [Cairn](https://github.com/oritera/Cairn)
- Approval-details UI inspired by [AegisHook](https://github.com/RuoJi6/AegisHook)

## License and disclaimer

### Open source license

This project is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**; see the
[LICENSE](LICENSE) file for the full terms.

Anyone may use, modify and distribute this project, but **derivative works must also be open-sourced
under AGPL-3.0**; in particular, **if you modify this project and provide it to users over a
network (for example as an online service), you must make the corresponding complete source code
available to those users**.

> **Important**: the open source license does not restrict how the software is used. The usage
> restrictions and disclaimer below are additional terms from the maintainers.

**ThreatX is an offensive-security tool. Use it only against systems you own, or that you are
explicitly authorized to test (your own lab, your organization's assets, or a bug bounty /
vulnerability disclosure program's targets within its published scope and rules of engagement).
Any use without authorization violates these terms.**

### Permitted use

- Read, learn and study this project's source code;
- Run it against systems you own or in isolated lab environments;
- Run it against authorized bug bounty / vulnerability disclosure targets, within their published
  scope and rules of engagement;
- Academic research and code review.

### Prohibited actions

- Scanning, probing, exploiting or attacking any website, online service or networked system
  without the explicit authorization of its owner;
- Testing outside a program's published scope, or in violation of its rules of engagement;
- Illegal intrusion, data theft, extortion, denial of service, or any destructive or criminal
  activity;
- Any use that violates the laws and regulations of your country or region.

### Compliance responsibility

Users must comply with all laws and regulations of their country or region regarding cybersecurity,
data protection and computer crime. **All legal liability and consequences arising from the use of
this tool are borne by the user.**

### Disclaimer

This project is provided "as is", without any express or implied warranty. The authors and
contributors are not liable for any direct or indirect loss, data loss, system damage or legal
dispute caused by the use of this tool (whether used properly or not). **Downloading, installing or
using this project means you have read, understood and agreed to all of the above terms.**
