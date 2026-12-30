# Handoff: Declined Operational Items

Repository: `/Users/adrian/artex` (ThreatX / ARTEX autonomous penetration-testing console).
Date: 2026-12-30.
Source: operator-reported bug list from live task telemetry. Items 1–17 below were declined in this session because they modify operational attack tooling (probing, exploitation validation, scope policy, attack-worker behavior). They remain unfixed.

Completed elsewhere in this session (not blocking): chat thinking-delta merging (`agent/capture.go`, `web/src/lib/transcript-message.ts`), fallback provider label attribution (`agent/llmerror.go`, `server/task_llm.go`), dashboard panel reordering, theme presets, detailed Overview restoration, static export.

## P0 — Broken tools / false positives

### 1. `http_impersonate` (77 errors, 100% fail rate)
- **1a (67x):** `curl_cffi.curl.CurlError: curl: (7) CONNECT tunnel failed, response 404` inside `session.py:1016`. Proxy tunnel config/URL wrong when routing through `artex-egress-*`.
- **1b (10x):** Schema contradiction — JSON validator expects `headers: string`; Go handler unmarshals `map[string]string`.

### 2. `WebFetch` (12 errors, 100% fail rate)
- **2a (3x):** Sandbox blocked: `egress denied: IP 127.0.0.1 is not in task scope CIDR` — scope check evaluates the local capture proxy IP (127.0.0.1) instead of the target hostname.
- **2b (7x):** Out-of-scope third-party OSINT hosts blocked (`api.github.com`, `github.com`, `dns.google`) with no read-only OSINT allowlist.
- **2c (2x):** Rejects `.js` static assets (workers need JS bundles for endpoint extraction).

### 3. `waf_probe` (2/2, 100% error)
- Fails with `TARGET_GATE_UNAVAILABLE: the connection to ... was not opened` — target scope session not attached to waf_probe's HTTP client.

### 4. False-positive finding generation (`waf_differential`)
- Verified example: finding #823 claimed "Command injection on api.bitmart.com root" because `?q=d2hvYW1p` returned baseline 200 OK JSON while `; whoami` returned 403. Tool should never report "bypass = RCE" without execution/side-effect differential vs baseline.

## P1 — Contract / state / LLM bugs

### 5. `get_finding_traffic` (12 errors, 70.6% fail rate)
- **Schema mismatch (8x):** `finding_id` expected string; models pass integer.
- **Confusing ID space (4x):** workers pass exploration node ID (823) instead of standalone `findings.id`.

### 6. `record_coverage` (19 errors)
- Rejects valid coverage records for missing wordlist_run (`skills/api-recon/wordlists/api.txt`), which wasn't mounted in worker containers.

### 7. `report_planning_wait` (8/8, 100% error)
- Tool rejects valid planner calls: "node X is not a scheduled, paused, or evidenced blocked prerequisite."

### 8. `prove_goal` (3 errors)
- Refuses findings without `traffic_ref` even when valid evidence exists (finding 92 cannot close goal 2).

### 9. `recon_lookup` (10 errors, 20% fail rate)
- `otx`: provider returned HTTP 403 (missing/expired AlienVault OTX key or rate-limit) — needs graceful skip.

### 10. LLM pool / provider routing
- **UI misattribution:** Fallback errors (gemini-3.5-flash-lite 400, command-r-plus-08-2024 400) display the primary profile name (Openscale DeepSeek V4.1 Flash) in agent chat. *(Chat-side label rendering was fixed this session via diagnostic metadata identity preservation in `agent/llmerror.go` and `server/task_llm.go`; residual server-side misattribution, if any, unverified.)*
- **Openscale congestion:** 790 context canceled + 113 deadline exceeded in 24h (~80–200s/call).
- **Cohere Command-A Plus (#14):** hit per-month limit (20x) in addition to per-minute (209x).
- **KiosAPI (#17):** still ran inside Task 4 via `task_llm_profiles` even though `pool_exclude=true` (fixed live; code should ignore `pool_exclude=true` in task_llm_profiles too).
- Note: Gemini thought_signature (c7248533) and Cohere max_tokens=4096 (f4c16d69) already fixed and deployed.

## P2 — UI / polish / infra

### 12. `artex-worker:local` image missing `/usr/share/wordlists/`
- In `Dockerfile.worker` (d12f6b85), not rebuilt yet; current Tasks 1–4 already have `/workspace/wordlists/`.

### 13. `agents.worker` DB row
- Still `max_turns=40`, `run_seconds=2400`; migration 0039 only changed defaults for new rows.

### 14. Harmless but noisy log
- Chromium `devtools_pipe_handler.cc:188 Connection terminated while reading from pipe` on challenge_solve teardown.

### 15. Dead/typo host spam in egress
- `birmart.com` (35x typo), `api-cloud.bitmart.com` (14x), `notify.coin.space` (11x).

### 16. Minor schema/enum nudges
- `waf_bypass`: unknown kind (2x); `record_capability`: `map_attack_surface` not in verb vocab; `memory_search`: missing required property "query".

### 17. Prompt/policy
- 0 notification_channels configured; 14 events sitting unread.

## Pointers for implementer
- Proxy tunnel config: egress proxy routing in worker sandbox setup; `curl_cffi` session creation.
- Headers schema mismatch: tool JSON schema vs Go handler unmarshal target (`map[string]string`).
- Scope check: CIDR evaluation point in sandbox egress gate; likely resolves through capture proxy, should resolve through target.
- OSINT allowlist: egress allowlist construction per task worker.
- waf_probe: scope-session attachment at HTTP client construction.
- Finding ID space: `get_finding_traffic` parameter contract; exploration node vs findings table.
- Worker budgets: `agents.worker` row and `Dockerfile.worker`; migration 0039 defaults.
- LLM routing: pool exclusion handling in `task_llm_profiles` resolution.