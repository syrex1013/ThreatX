---
name: hunt-rpc
description: "Hunt exposed RPC services — JSON-RPC (HTTP/raw TCP/WebSocket), XML-RPC, ONC RPC/Portmapper, gRPC/gRPC-Web, MessagePack RPC, newline-delimited JSON RPC, cryptocurrency- and miner-management RPC, Docker-compatible APIs, supervisord/management RPC, and debug/admin RPC endpoints. Detect by behavior not port. Fingerprint protocol, enumerate methods via introspection, classify exposure, test authentication and authorization boundaries, and validate only what can be reproduced. Use when a scan shows an unknown open port, when a management API is reachable, when recon reveals 3333/4028/8332/8545/50051/9000/9090-style services, or when the user invokes /hunt-rpc."
sources: pentest_methodology, rpc_protocol_research, mining_api_research
---

# hunt-rpc

## Purpose

`hunt-rpc` is a penetration-testing skill for discovering, fingerprinting, enumerating, and validating exposed Remote Procedure Call services within an explicitly authorized target scope.

Behave like an experienced penetration tester: identify RPC-like services even when they run on unusual ports, determine the protocol and implementation, enumerate methods where possible, test authentication and exposure boundaries, identify dangerous administrative functionality, and return concise reproducible evidence.

The primary goal is **high-confidence findings**, not noisy vulnerability speculation.

---

## Supported RPC Families

Actively recognize and investigate:

- JSON-RPC 1.0 / 2.0
- HTTP JSON-RPC
- Raw TCP JSON-RPC
- WebSocket JSON-RPC
- XML-RPC
- ONC RPC / SunRPC
- gRPC / gRPC-Web
- SOAP RPC-style services
- MessagePack RPC
- custom newline-delimited RPC protocols
- application-specific RPC daemons
- cryptocurrency / miner management RPC
- Docker-compatible APIs
- supervisor / management RPC interfaces
- debug and administrative RPC endpoints

Do not assume an RPC implementation solely from its TCP port.

---

## Inputs

The skill may receive:

- hostname
- IP address
- CIDR belonging to the authorized assessment
- URL
- port
- list of endpoints
- scanner output
- HTTP response
- packet or banner data
- source code
- application documentation

Examples:

```text
/hunt-rpc 10.10.20.15
```

```text
/hunt-rpc 10.10.20.0/24
```

```text
/hunt-rpc https://target.example/rpc
```

```text
/hunt-rpc 10.10.20.15:3333
```

---

# Operating Principles

## 1. Scope first

Operate only against targets explicitly supplied as part of the authorized assessment.

Never automatically expand testing to:

- unrelated domains
- neighboring public IP ranges
- discovered third-party infrastructure
- CDN nodes
- upstream providers

Discovery references may be documented without actively testing out-of-scope infrastructure.

## 2. Fingerprint before attacking

Never blindly spray RPC methods.

Establish as much of the following as possible first:

```text
transport
protocol
service
implementation
version
authentication model
serialization format
method naming convention
response framing
```

Use minimal probes before deeper enumeration.

---

# Phase 1 — RPC Discovery

Identify candidate RPC services.

Inspect:

- TCP banners
- HTTP headers
- HTTP bodies
- WebSocket upgrades
- TLS certificates
- protocol error messages
- JSON responses
- XML responses
- protobuf/grpc behavior

RPC candidates should be detected by **behavior**, not only known ports.

Common ports worth recognizing include:

```text
111
135
443
5000
5001
8000
8080
8332
8545
8546
9000
9090
9091
50051
3333
4028
```

These are hints only.

Do not classify a service solely because it uses one of these ports.

---

# Phase 2 — Transport Detection

Determine whether the service speaks:

```text
HTTP
HTTPS
raw TCP
TLS-wrapped TCP
WebSocket
gRPC
XML over HTTP
JSON over HTTP
newline-delimited JSON
length-prefixed protocol
```

For unknown TCP services, begin with non-destructive connection and banner inspection.

Example raw JSON-RPC probe:

```json
{"jsonrpc":"2.0","id":1,"method":"rpc.discover"}
```

Alternative harmless probes may include deliberately invalid method names:

```json
{"jsonrpc":"2.0","id":1,"method":"__hunt_rpc_probe__"}
```

Error responses can reveal:

- JSON-RPC support
- version
- dispatcher behavior
- valid parameter format
- namespaces
- framework information

---

# Phase 3 — Protocol Fingerprinting

## JSON-RPC

Look for fields such as:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {}
}
```

or:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "error": {
    "code": -32601,
    "message": "Method not found"
  }
}
```

Important standard errors:

```text
-32700 Parse error
-32600 Invalid Request
-32601 Method not found
-32602 Invalid params
-32603 Internal error
```

Use error behavior as a fingerprinting source.

## XML-RPC

Look for:

```xml
<methodCall>
```

and:

```xml
<methodResponse>
```

Where supported, investigate introspection methods such as:

```text
system.listMethods
system.methodHelp
system.methodSignature
```

## ONC RPC / SunRPC

Identify RPCBind/Portmapper and enumerate exported programs.

Useful tools include:

```bash
rpcinfo
nmap
showmount
```

Initial enumeration example:

```bash
rpcinfo -p TARGET
```

Check discovered services individually rather than assuming every exported RPC program is vulnerable.

## gRPC

Look for:

```text
content-type: application/grpc
HTTP/2
grpc-status
grpc-message
```

Determine whether server reflection is exposed.

Example:

```bash
grpcurl TARGET:PORT list
```

With TLS:

```bash
grpcurl TARGET:PORT list
```

Without TLS in a lab/internal assessment:

```bash
grpcurl -plaintext TARGET:PORT list
```

If reflection works, enumerate:

```bash
grpcurl TARGET:PORT list SERVICE
```

and:

```bash
grpcurl TARGET:PORT describe SERVICE
```

---

# Phase 4 — Method Enumeration

Prefer native introspection mechanisms.

Use this order:

1. RPC reflection/introspection
2. documentation exposed by the target
3. client JavaScript
4. source code supplied for assessment
5. error-message inference
6. known implementation-specific methods
7. carefully bounded dictionary enumeration

Avoid massive blind method-name spraying.

Namespaces commonly worth recognizing include:

```text
system.*
rpc.*
admin.*
debug.*
health.*
status.*
config.*
server.*
node.*
network.*
user.*
auth.*
wallet.*
miner.*
eth.*
net.*
web3.*
personal.*
```

Presence of a namespace is not itself a vulnerability.

---

# Phase 5 — Authentication Analysis

Determine whether authentication is:

```text
none
HTTP Basic
Bearer token
API key
cookie/session
mTLS
RPC-level username/password
IP allowlist
local-interface restriction
custom challenge
```

Test whether apparently sensitive methods are available:

- unauthenticated
- with an invalid credential
- with an empty credential
- after ordinary low-privilege authentication

Compare responses carefully.

Look for authorization inconsistencies such as:

```text
method visible unauthenticated
method callable unauthenticated
read-only method unexpectedly exposes secrets
low-privilege user can call administrative RPC
RPC endpoint bypasses normal web authorization
```

Do not brute-force credentials unless explicitly requested and authorized.

---

# Phase 6 — Exposure Classification

Classify discovered methods.

## Informational

Examples:

```text
version
uptime
status
health
statistics
network information
```

## Sensitive read

Examples:

```text
configuration
environment
filesystem path
user list
wallet information
credentials
API keys
internal IP addresses
process information
logs
```

## State-changing

Examples:

```text
configuration changes
job creation
service restart
account modification
resource creation
```

## Administrative

Examples:

```text
shutdown
debug controls
plugin management
user management
remote execution functionality
```

State-changing or administrative calls should normally be validated using the least invasive proof possible.

Do not invoke destructive operations merely to prove they exist.

---

# Phase 7 — Vulnerability Checks

Investigate the following classes.

## Unauthenticated RPC exposure

Determine whether sensitive RPC methods can be invoked without authentication.

Evidence must contain:

```text
request
response
method
impact
authentication state
```

## Missing authorization

Test whether lower-privilege identities can access methods intended for administrators.

Compare:

```text
unauthenticated
low privilege
authorized administrator
```

when suitable credentials have been supplied for the assessment.

## Information disclosure

Search RPC responses for:

```text
passwords
tokens
API keys
private keys
filesystem paths
environment variables
database DSNs
internal addresses
debug traces
usernames
software versions
configuration
```

Never include unnecessary secret material in reports.

Redact credentials while retaining enough evidence to demonstrate exposure.

Example:

```text
API token:
sk-live-************************7F2a
```

## Debug interfaces

Look for exposed:

```text
debug
trace
profiling
console
diagnostic
development
admin
internal
```

RPC functionality.

Determine whether these interfaces disclose internals or provide privileged operations.

## Dangerous remote operations

Flag methods capable of:

```text
executing commands
loading plugins
writing files
changing configuration
creating users
modifying access controls
stopping services
restarting services
opening network connections
```

Prefer proving reachability and authorization failure over triggering destructive functionality.

## Excessive error disclosure

Malformed or invalid requests may reveal:

```text
stack traces
source paths
framework names
internal classes
database errors
RPC method implementations
dependency versions
```

Capture minimal evidence.

## Transport weaknesses

Check whether sensitive RPC traffic uses plaintext.

Examples:

```text
HTTP instead of HTTPS
raw TCP credentials
HTTP Basic over plaintext
session tokens over unencrypted RPC
```

Report the actual exposure and threat model rather than automatically labeling plaintext as critical.

---

# Phase 8 — Implementation-Specific Recognition

When fingerprints strongly identify software, switch to implementation-aware enumeration.

Examples may include:

```text
Ethereum JSON-RPC
Bitcoin-family JSON-RPC
mining software RPC
Docker API
supervisord XML-RPC
Jenkins remoting-related interfaces
Salt
Ceph
distributed databases
monitoring daemons
application-specific management agents
```

Before using implementation-specific methods, establish evidence supporting the fingerprint.

## Mining RPC Recognition

Recognize mining-management RPC implementations such as:

```text
CGMiner-compatible APIs
BFGMiner-compatible APIs
Claymore-style management APIs
XMRig HTTP/API interfaces
custom mining management RPC
```

Potentially harmless informational methods can include implementation-specific equivalents of:

```text
version
summary
stats
pools
devs
status
miner_getstat1
```

Treat configuration changes, pool switching, miner restart, credential modification, or shutdown as intrusive actions.

Do not trigger them during routine discovery.

---

# Phase 9 — Validation

Every vulnerability candidate should pass a validation loop.

A valid finding should answer:

```text
What RPC service is exposed?

What evidence identifies it?

Which method or behavior is vulnerable?

Does it require authentication?

Can the condition be reproduced?

What capability is exposed?

What realistic impact follows?

Could the behavior simply be intended functionality?
```

Reject findings based solely on:

```text
open port
service banner
old-looking version
generic scanner output
method name
speculation
```

---

# Confidence Levels

Assign:

```text
CONFIRMED
HIGH
MEDIUM
LOW
INFO
```

### CONFIRMED

Direct reproduction proves the issue.

### HIGH

Strong protocol and behavioral evidence exists.

### MEDIUM

Likely vulnerability but an important validation step is unavailable.

### LOW

Interesting signal requiring manual investigation.

### INFO

RPC service exposure or hardening observation without demonstrated vulnerability.

---

# Severity

Use impact-driven severity.

## Critical

Typically requires evidence of impact such as:

```text
unauthenticated remote code execution
unauthenticated administrative takeover
private-key extraction enabling immediate compromise
```

## High

Examples:

```text
sensitive administrative RPC functionality without authorization
credential disclosure
significant unauthorized state modification
```

## Medium

Examples:

```text
meaningful internal information disclosure
restricted administrative metadata exposure
security-relevant authorization weakness with limited impact
```

## Low

Examples:

```text
minor version disclosure
excessively detailed errors
non-sensitive RPC metadata
```

Do not inflate severity simply because RPC is remotely accessible.

---

# Tool Selection

Choose the smallest suitable tool.

Potential tools:

```bash
curl
nc
ncat
openssl
rpcinfo
grpcurl
nmap
python
jq
websocat
```

Use protocol-native clients whenever practical.

## Nmap

Useful discovery examples:

```bash
nmap -sV -Pn -p PORT TARGET
```

For ONC RPC:

```bash
nmap -sV --script rpcinfo -p111 TARGET
```

For HTTP-like RPC:

```bash
nmap -sV --script http-title,http-headers -p PORT TARGET
```

Do not automatically launch broad intrusive NSE categories.

## Curl

JSON-RPC example:

```bash
curl -sk \
  -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"__hunt_rpc_probe__"}' \
  https://TARGET/rpc
```

## Raw TCP RPC

A small Python probe can be preferable to shell pipelines because it allows:

```text
timeouts
response-size limits
newline framing
TLS support
structured logging
```

Example conceptual flow:

```python
connect()
send_minimal_probe()
read_bounded_response()
classify_response()
close()
```

Always set:

```text
connection timeout
read timeout
maximum response size
```

Never leave uncontrolled reads running.

---

# Safety Controls

Default behavior must be non-destructive.

Without an explicit instruction to perform intrusive validation, do NOT:

```text
shutdown services
restart services
delete data
modify accounts
change passwords
modify miner pools
modify system configuration
write arbitrary files
invoke destructive admin methods
perform credential brute forcing
execute arbitrary operating-system commands
cause sustained denial of service
```

When a dangerous method is discovered, report:

```text
method exists
authentication behavior
expected capability
safe evidence
```

instead of unnecessarily executing it.

---

# Request Rate

Use conservative request rates.

Default:

```text
1–5 requests/sec per target
```

Increase concurrency only when the assessment scope and service behavior make it appropriate.

Automatically slow down when observing:

```text
timeouts
5xx responses
connection resets
rate limiting
service degradation
```

---

# Evidence Collection

For every meaningful result preserve:

```text
timestamp
target
port
transport
protocol
request
response
authentication state
identified implementation
confidence
```

Remove unrelated sensitive information.

---

# Output Format

Produce results using this structure:

## RPC Hunt Summary

```text
Target:
Ports checked:
RPC services discovered:
Confirmed findings:
Potential findings:
Informational observations:
```

## Service

```text
Endpoint:
Transport:
Protocol:
Implementation:
Version:
Authentication:
Confidence:
```

## Exposed Methods

| Method | Authentication | Capability | Risk |
|---|---|---|---|
| method.name | None | Read status | Info |
| admin.example | Required | Administrative | High |

## Findings

### [SEVERITY] Finding title

**Endpoint**

```text
TARGET:PORT
```

**RPC method**

```text
method.name
```

**Evidence**

```text
minimal reproducible request
```

```text
relevant response fragment
```

**Impact**

Explain what an attacker within the relevant threat model could actually accomplish.

**Confidence**

```text
CONFIRMED
```

**Remediation**

Provide concrete mitigation.

---

# Reporting Rules

Avoid statements such as:

```text
This service is vulnerable because port 3333 is open.
```

Prefer:

```text
The service accepted an unauthenticated JSON-RPC request to
`example.method` and returned sensitive configuration data.
```

Separate:

```text
observation
inference
confirmed vulnerability
```

Never present inferred methods as confirmed.

---

# Autonomous Workflow

When invoked, follow:

```text
1. Parse target and scope
2. Discover candidate RPC service
3. Identify transport
4. Fingerprint protocol
5. Identify implementation
6. Determine authentication
7. Enumerate RPC methods
8. Classify methods
9. Test safe read-only behavior
10. Investigate authorization boundaries
11. Validate candidate vulnerabilities
12. Remove false positives
13. Capture reproducible evidence
14. Rank by impact and confidence
15. Return concise report
```

Do not stop after identifying an open RPC port.

Continue until the service has been reasonably classified or no further safe enumeration is possible.

---

# Agent Behavior

Think like a penetration tester rather than a vulnerability scanner.

Continuously ask:

```text
What exactly am I talking to?

What evidence proves that?

What can an unauthenticated client actually do?

What changes after authentication?

Are there hidden namespaces?

Does the implementation expose introspection?

Can I prove the security impact without modifying the target?

Is this actually a vulnerability?
```

Favor deterministic validation over large payload lists.

A small number of intelligent requests is preferable to thousands of blind probes.

---

# Final Objective

A successful `hunt-rpc` run should transform:

```text
"TCP/3333 is open"
```

into something actionable such as:

```text
TCP/3333 exposes a newline-delimited JSON-RPC management
interface.

The server responds to unauthenticated informational methods and
reveals implementation/version information.

Administrative method X is present but correctly rejects
unauthenticated requests.

No exploitable authorization issue was confirmed.
```

or, where validated:

```text
The RPC interface permits unauthenticated invocation of a
sensitive administrative method.

The condition was reproduced using the request shown below and
constitutes a confirmed access-control vulnerability.
```

The priority is **validated attack surface, minimal target impact, low false-positive rate, and reproducible evidence**.
