---
name: zero-day-hunter
description: >
  Full-pipeline 0day discovery from source code: attack surface mapping,
  bug pattern recognition, reachability analysis, PoC development,
  primitive chaining, impact escalation, and novelty verification.
  Covers compiled languages (Go, C, Rust, C++), scripting runtimes (Python,
  Node, PHP, Ruby), blockchain/P2P protocols, RPC/gRPC/GraphQL surfaces,
  and binary-format parsers.
  USE THIS SKILL whenever the task involves: finding novel vulnerabilities
  in source code, developing a PoC for a suspected bug, auditing a codebase
  for a specific vuln class, escalating a primitive (file write, read, SSRF)
  to higher impact, verifying whether a finding is a real 0day vs known CVE,
  or writing an exploit chain. Works equally for bug bounty, authorized
  pentesting, and personal research on open-source software. Trigger phrases:
  "find 0day", "audit for vulns", "is this exploitable", "develop PoC",
  "escalate to RCE", "chain this", "novel vuln", "security research",
  "exploit this", "write exploit", "vulnerability research from source".
---

# Zero-Day Hunter

Full pipeline: Surface → Pattern → Reachability → PoC → Chain → Verify

---

## The single gatekeeping question

> Can an attacker trigger this RIGHT NOW, reaching real users/funds/data,
> without special preconditions — and does the harm happen regardless of
> whether the attacker controls the *content* the primitive writes?

"Could theoretically" = stop. Build the chain first, confirm impact, then claim.

---

## Phase 1 — Surface Mapping

Before reading any bug, map what receives untrusted input and what it can touch.

### Attack surface inventory
```
Entrypoints (rank by trust level — lowest trust first):
  NETWORK  unauthenticated TCP/UDP (P2P, devp2p, DNS, QUIC)
  NETWORK  authenticated HTTP/gRPC/GraphQL/WebSocket
  PROCESS  CLI args, env vars, config files loaded from disk
  IPC      unix sockets, shared memory, D-Bus
  FILE     deserialized from disk (protobuf, RLP, msgpack, pickle)
```

### Quick codebase orientation
```bash
# Find network entrypoints
rg -n 'Listen|Accept|Serve|Handle' --type go | head -40
rg -n 'http.HandleFunc\|http.Handle\|router\.' --type go

# Find privileged operations (file, exec, network send)
rg -n 'os\.Create|os\.Remove|os\.Rename|exec\.' --type go
rg -n 'writeFile\|unlink\|popen\|system(' --type c

# Find parsers handling external bytes
rg -n 'Decode\|Unmarshal\|Parse\|Read' --type go | grep -v test | head -40

# Find auth guards and where they're absent
rg -n 'checkAuth\|requireAdmin\|isAuthorized' --type go
# Then check every handler that's missing those calls
```

### Namespace / permission boundary map
Make a table: `entrypoint → auth required → operations available`.
Finding a privileged operation (file write, exec, network admin) accessible
without auth, or accessible to a lower-privilege role than intended, is the
highest-value target.

---

## Phase 2 — Bug Pattern Recognition

Work one pattern class at a time — don't spray all at once.

### Pattern library

**Integer overflow / underflow**
```
uint64 arithmetic with no overflow check before loop termination.
Classic: x += skip + 1 where skip = MaxUint64 → wraps to 0 → infinite repeat.
Guard asymmetry: same operation protected in one code path but not a sibling.
Look for: loop counters, offset arithmetic, index calculations in parsers.

Key test: does path A check `if next <= current { break }` while path B does not?
```

**TOCTOU (check-time / use-time)**
```
os.Stat() / access() → os.Create() / open() with no lock between.
File exists check before open ≠ atomic. Another process or signal can
race the gap. Classic in CLI tools and file exporters.
```

**Missing guard (asymmetric protection)**
```
Function A: if _, err := os.Stat(file); err == nil { return errAlreadyExists }
Function B: directly os.Create(file)   ← no guard
Same operation, same codebase, different protection. The comment on A tells you
why the guard matters. B lacks it. File B.
```

**Format constraint on write primitives**
```
CRITICAL: if the bug writes a fixed format (gzip, pprof, protobuf binary),
you cannot control content. Escalation path is blocked for formats that
require valid structured bytes:
  - ELF: needs exact header + sections → gzip write ≠ valid ELF → no binary exec
  - Shell script: /bin/sh rejects gzip magic → no code exec
  - SSH authorized_keys: sshd rejects binary → lockout, not access
  - LevelDB CURRENT: text "MANIFEST-XXXXXX" → gzip corrupts DB on restart
  - JWT secret: any content is valid hex for HMAC if < 32 bytes — longer pprof
    binary will cause HMAC mismatch → consensus client disconnects → slashing

Map the output format of the write primitive before claiming RCE.
```

**Type confusion / interface coercion**
```
interface{} / any casts without type assertion.
Deserialization into generic map then use as concrete type.
JSON number parsed as float64 used as array index.
```

**Resource exhaustion via user input**
```
Loop count, buffer size, recursion depth controlled by attacker field.
Not always DoS — can force O(n²) CPU, exhaust goroutine pool, pin memory.
```

**Unsafe deserialization**
```
Python: pickle.loads(attacker_bytes) → RCE
PHP: unserialize($input) → magic method chain
Java: ObjectInputStream.readObject() → gadget chain
Go: gob.Decode into interface{} → type confusion (not RCE but logic bugs)
```

**State machine confusion**
```
Protocol handlers that accept out-of-order messages.
Session state not validated before handling message of type X.
Classic in P2P protocols: send Status before Hello, send data before auth.
```

---

## Phase 3 — Reachability Analysis

A bug that can't be reached is not a bug. Confirm the full call path.

### Trace the path
```
1. Identify the sink (the dangerous operation)
2. Trace backward: which exported function calls this? 
3. What input does it accept? What format?
4. What auth gates exist on the path?
5. Can an unauthenticated/lower-privilege caller reach it?
```

### Format/encoding requirements
Network protocols layer encodings. Map all layers before writing PoC:
```
Example (Geth devp2p):
  TCP → RLPx ECIES handshake → Hello exchange → SetSnappy(true)
  → eth/68 Status exchange → GetBlockHeaders (RLP-encoded)

Missing any layer = PoC fails with confusing error (binary decode error
that looks like a bug in your code, not a missing protocol step).
```

### Auth bypass checklist
- Is auth checked in middleware or in the handler? (handler = bypass by hitting handler directly)
- Does auth use exact method name match? (case-sensitive? prefix match?)
- Are there alternative transports (WebSocket vs HTTP) with different auth?
- Are debug/admin namespaces gated separately from default?
- Does the server check the `Origin` header on WebSocket? (bypass: --ws.origins '*')

### Confirming reachability
Write the minimal verifier — not the full PoC yet:
```python
# Before building exploit: confirm you can reach the function at all
result, err = rpc("debug_writeMemProfile", ["/dev/null"])
print(result, err)  # None, None = reachable; err = not exposed
```

---

## Phase 4 — PoC Development

Build incrementally. Confirm each layer before adding the next.

### Layered PoC protocol
```
Layer 0: TCP connection — can you connect?
Layer 1: Protocol handshake — RLPx, TLS, HTTP upgrade
Layer 2: Auth/session establishment — Hello, Status, login
Layer 3: Send the malformed/crafted message
Layer 4: Observe the buggy response / side effect
```

Do not skip from Layer 0 to Layer 3. Every mysterious decode error is a
skipped layer or missing encoding step.

### Encoding checklist (P2P / binary protocols)
- Snappy compression: many P2P protocols enable after Hello
- RLP: lists vs strings, uint encoding (no leading zeros)
- Wire format: message code offset (eth/68 = base 16 + eth code)
- Endianness: network byte order vs native

### Evidence requirements
A PoC is valid only with observable, measurable output:
```
GOOD: "[RESULT] Distinct hashes: 1 (of 10 total)" — all identical, confirmed
GOOD: "File before: 66B  After: 20296B  Magic: 1f8b0800" — overwrite confirmed  
BAD: "The server probably processed the malformed packet and caused issues"
BAD: "Based on the code, this should overflow"
```

### PoC structure
```python
#!/usr/bin/env python3
"""
Target: <software> <version>
Bug:    <file>:<line> — <root cause one sentence>
Impact: <concrete harm>
Requires: <auth/access level needed>
"""

# 1. Verify precondition (reachable?)
# 2. Capture state before
# 3. Execute exploit
# 4. Capture state after
# 5. Assert difference / print evidence
# 6. RESTORE if destructive (backup/restore pattern — use thread-unique backup name)
```

### Backup/restore pattern for destructive tests
```python
import threading
def safe_overwrite(path, exploit_fn):
    backup = path + f".poc_{threading.get_ident()}.bak"
    shutil.copy2(path, backup)
    try:
        return exploit_fn(path)
    finally:
        shutil.copy2(backup, path)
        os.unlink(backup)
```

---

## Phase 5 — Chain Construction

Single primitives rarely achieve maximum impact alone. Map what each primitive unlocks.

### Primitive → Impact table

| Primitive | Chain target | Impact |
|-----------|-------------|--------|
| Arbitrary file write (controlled content) | `~/.ssh/authorized_keys` | SSH access gain |
| Arbitrary file write (controlled content) | crontab, `.bashrc` | Code exec on next login/run |
| Arbitrary file write (controlled content) | SUID binary | Local privilege escalation |
| Arbitrary file write (fixed format/gzip) | JWT secret | Consensus client down → validator slashing |
| Arbitrary file write (fixed format/gzip) | LevelDB CURRENT | Node destroyed on restart |
| Arbitrary file write (fixed format/gzip) | `~/.ssh/authorized_keys` | SSH lockout (not access — binary ≠ valid key) |
| Arbitrary file write (fixed format/gzip) | Keystore UTC--* | Encrypted private key destroyed → fund loss |
| Arbitrary file write (fixed format/gzip) | ELF binary | Process crash on restart (not RCE — gzip ≠ valid ELF) |
| Chain state rewind (setHead) | Transaction index | Double-spend window vs services trusting single node |
| personal_ account unlock | eth_sendTransaction | Full ETH drain |
| miner_ etherbase redirect | Block reward address | All future block rewards to attacker |
| Integer overflow (response copy) | Sync client | Sync loop stuck / memory pressure |
| RPC namespace exposure | admin_addPeer | Eclipse attack, network manipulation |

### Escalation hierarchy
```
Information disclosure
  → Authentication bypass
    → Arbitrary read
      → Credential/key theft
        → Account takeover / fund theft
    → Arbitrary write (controlled content) → Code execution
    → Arbitrary write (fixed format) → Service destruction / financial loss
      → Chain to: JWT → slashing, DB → node down, keys → fund loss
```

### Chain construction process
1. Confirm primitive works (Phase 4 evidence)
2. Enumerate all writable/reachable targets from that primitive
3. For each target: what reads it, when, and what happens if it's corrupted?
4. Build sub-PoC for each high-impact target
5. Chain sequentially: exploit A unlocks B unlocks C
6. Report chain impact, not individual primitive impact

---

## Phase 6 — Impact Verification

Impact is only real if it's demonstrated, not described.

### Live demonstration required
Before claiming any impact:
- **JWT destruction**: show file before (hex secret), after (gzip magic), AND explain what consensus client logs on next start
- **Fund drain**: show tx hash on-chain or in mempool
- **Node destruction**: show LevelDB CURRENT before (text "MANIFEST-XXXXXX") and after (binary/gzip)
- **Chain rewind**: show eth_blockNumber before and after debug_setHead

### Format constraint ceiling
Before escalating to RCE, verify the write format:
```bash
# Check what format the write produces
python3 -c "
import urllib.request, json
rpc = lambda m,p: json.loads(urllib.request.urlopen(urllib.request.Request(
    'http://127.0.0.1:8545',
    data=json.dumps({'jsonrpc':'2.0','method':m,'params':p,'id':1}).encode(),
    headers={'Content-Type':'application/json'})).read())
rpc('debug_writeMemProfile', ['/tmp/test_output'])
"
file /tmp/test_output  # gzip compressed data, deflate → not ELF, not shell
```

### OS-level RCE ceiling check
If the write primitive produces a fixed binary format (gzip, protobuf, pprof):
- **Cannot achieve**: ELF exec, shell script exec, Python exec, crontab exec
- **Reason**: interpreters reject binary magic bytes; OS rejects non-ELF as executable
- **Can achieve**: corruption of any file the process can write — target files that are parsed, not executed

If the write primitive is truly arbitrary (you control bytes):
- Check: SSH authorized_keys (must be valid OpenSSH public key format)
- Check: crontab (must parse as valid cron syntax)
- Check: shell RC files (any bytes — shell reads sequentially, stops at first error)
- Check: SUID binaries (must be valid ELF with correct permissions)

---

## Phase 7 — Novelty Verification

A known CVE is not a 0day. Verify before claiming novel.

### CVE check
```bash
# Search NVD
curl -s "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=geth+overflow" \
  | python3 -m json.tool | grep -A3 '"id"'

# Search GitHub advisories
gh api graphql -f query='{ securityVulnerabilities(first:20, ecosystem:GO, package:"github.com/ethereum/go-ethereum") { nodes { advisory { ghsaId summary } vulnerableVersionRange } } }'
```

### Git history check
```bash
# Has the specific line been patched in a more recent version?
git log --all --oneline -- eth/protocols/eth/handlers.go | head -20
git show <commit>:eth/protocols/eth/handlers.go | grep -n "overflow\|skip\|MaxUint"

# Check if a guard was added in a later commit
git log --all -S "if next <= current" -- eth/protocols/eth/handlers.go
```

### Asymmetric guard detection
If A is guarded and B is not, verify B's bug wasn't silently fixed:
```bash
# Compare current vs HEAD-1 for the unguarded path
git diff HEAD~1 HEAD -- eth/protocols/eth/handlers.go | grep -A5 "query.Origin.Number +="
```

---

## Anti-patterns (instant kill)

| Pattern | Why to kill |
|---------|-------------|
| "This could theoretically..." | Not exploitable = not a bug. Build the chain or drop it. |
| Wrong namespace | Bug in admin_ when scope is eth_: scoped out, drop. |
| DoS when non-DoS required | Resource exhaustion without auth bypass / data theft: drop. |
| Fixed-format write → claimed RCE | gzip ≠ ELF. Verify format constraint before claiming code exec. |
| Impact from single node rewind | Services that cross-validate across multiple nodes: impact is much lower. |
| "The server probably processed it" | No measurable output = not demonstrated. |

---

## Output format

Every finding report must include:

```
Title: <vuln class> in <function>:<line> — <one-line impact>

Root cause:
  <file>:<line>: <exact code>
  Guard present in sibling: <file>:<line>: <guard code>
  Guard missing in target: <file>:<line>: <unguarded code>

Preconditions:
  - Auth level: <unauthenticated / user / admin>
  - Network access: <P2P port / RPC port / local only>
  - Config required: <--http.api debug / default / etc>

PoC:
  python3 poc.py <args>

Evidence:
  [paste actual terminal output showing before/after measurable state change]

Impact chain:
  Step 1: <primitive> → enables Step 2
  Step 2: <target file/resource> → corrupted/drained
  Step 3: <downstream effect> → <financial/access/service impact>

Novelty:
  CVE search: no results for this specific path
  Git history: <commit> added guard for hash-mode; number-mode never patched
  Upstream version: still present in v1.XX.X (checked YYYY-MM-DD)
```

---

## Quick-start for new target

```bash
# 1. Orient
find . -name "*.go" | xargs grep -l "Listen\|Serve" | head -10
rg -n "os\.Create\|exec\." --type go | grep -v test | head -30

# 2. Map auth surface
rg -n "func.*Handler\|func.*API\|func.*RPC" --type go | grep -v test

# 3. Hunt asymmetric guards
rg -n "if.*Stat\|if.*exist" --type go  # find guarded ops
rg -n "os\.Create\|os\.Open\|os\.Write" --type go  # find unguarded siblings

# 4. Confirm reachability
# Minimal: can you talk to the service at all?
curl -s http://target:8545 -d '{"jsonrpc":"2.0","method":"web3_clientVersion","params":[],"id":1}'

# 5. Write layered PoC (see Phase 4)
# 6. Demonstrate measurable impact
# 7. Chain to maximum impact
# 8. Verify novelty
```
