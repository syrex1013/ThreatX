# Handoff: Operator-Reported Bugs (resolved 0.13.2)

Repository: `/Users/adrian/threatx` (ThreatX / THREATX).  
Date: 2026-12-30.  
Status: **addressed in release 0.13.2** (`cc241fbe` handoff fixes, `b376e2ab` console, follow-up prove_goal/notifications/chromium).

See `CHANGELOG.md` **[0.13.2]** for the full list. Original telemetry notes are kept below for context.

## P0 — Broken tools / false positives

### 1. `http_impersonate` (77 errors, 100% fail rate)
- **1a (67x):** `curl_cffi.curl.CurlError: curl: (7) CONNECT tunnel failed, response 404` inside `session.py:1016`. Proxy tunnel config/URL wrong when routing through `threatx-egress-*`.
- **1b (10x):** Schema contradiction — JSON validator expects `headers: string`; Go handler unmarshals `map[string]string`.

### 2. `WebFetch` (12 errors, 100% fail rate)
- **2a (3x):** Sandbox blocked: `egress denied: IP 127.0.0.1 is not in task scope CIDR` — scope check evaluates the local capture proxy IP (127.0.0.1) instead of the target hostname.
- **2b (7x):** Out-of-scope third-party OSINT hosts blocked (`api.github.com`, `github.com`, `dns.google`) with no read-only OSINT allowlist.
- **2c (2x):** Rejects `.js` static assets (workers need JS bundles for endpoint extraction).

### 3. `waf_probe` (2/2, 100% error)
- Fails with `TARGET_GATE_UNAVAILABLE: the connection to ... was not opened` — target scope session not attached to waf_probe's HTTP client.

### 4. False-positive finding generation (`waf_differential`)
- Verified example: finding #823 claimed "Command injection on api.bitmart.com root" because `?q=d2hvYW1p` returned baseline 200 OK JSON while `; whoami` returned 403. Tool should never report "bypass = RCE" without execution or side-effect differential vs baseline.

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
- **UI misattribution:** Fallback errors display the primary profile name in agent chat.
- **Openscale congestion:** context canceled + deadline exceeded under load.
- **Cohere / KiosAPI limits:** pool_exclude profiles must be skipped in task_llm_profiles.

## P2 — UI / polish / infra

### 12–17. Wordlists, worker DB defaults, Chromium noise, dead hosts, schema nudges, notification_channels

See CHANGELOG **[0.13.2]** Fixed/Added sections.

## Pointers for implementer (historical)
- Proxy tunnel: `egress/gateproxy.go`, worker sandbox setup.
- Scope/OSINT: `agent/sandbox.go`, `sandbox/extra_egress.go`.
- Worker budgets: `db/migrations/0041_worker_budget_legacy_rows.sql`.