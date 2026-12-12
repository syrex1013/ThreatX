---
name: hunt-supply-chain
description: "Hunt software supply-chain and file-based misconfiguration issues in a repo checkout or workspace — dependency CVEs in lockfiles (package-lock/yarn/pnpm, go.mod/go.sum, requirements/Pipfile.lock, Gemfile.lock, pom.xml/build.gradle, Cargo.lock), SBOM contents, container image layers and Dockerfile mistakes, typosquatting/dependency confusion, vendored code, committed secrets, IaC/Kubernetes/CI config files scanned offline with trivy. Use when the target is files, images, or dependencies in /workspace. Live cloud/Kubernetes/CI surfaces stay with hunt-cloud-misconfig, cloud-iam-deep, hunt-k8s, and hunt-cicd."
sources: hackerone_public, aquasecurity_trivy, osv_database, github_security_lab
report_count: 0
---

# HUNT-SUPPLY-CHAIN — Dependencies, Images & Repo Files

## Scope boundary (read first)

This skill covers **files**: lockfiles, manifests, Dockerfiles, image layers,
vendored code, and IaC/K8s/CI configuration **checked into a workspace**.
It does **not** cover live surfaces — an exposed Kubernetes API, a cloud
console misconfiguration, or a running Jenkins/GitHub Actions pipeline.
Those stay with `hunt-k8s`, `hunt-cloud-misconfig`, `cloud-iam-deep`, and
`hunt-cicd`. Use this skill to find what is *in the repo*; use those to
attack what is *online*.

**Highest-value findings:**
- **Known-vulnerable locked dependency actually shipped** — a CVE whose
  affected version is the version in the lockfile (and the module is used)
- **Committed live credential** — a secret in a file that still authenticates
- **Privileged/unsafe workload config** — `privileged: true`, hostPath/hostPID,
  `runAsUser: 0`, `:latest` + `imagePullPolicy` mistakes in checked-in manifests
- **Public-by-default IaC** — S3/GCS public ACL, `0.0.0.0/0` security group,
  disabled encryption/logging in Terraform/ARM/Bicep
- **Dependency confusion / typosquat** — a private-looking package name that
  also exists on a public registry, resolved from the public one
- **Secrets baked into image layers** — present in a layer even if deleted later

---

## Method — deterministic trivy scan + ingest (do this first)

The worker image ships a pinned `trivy` with its vulnerability DB baked in.
Scans are **offline** (`TRIVY_CACHE_DIR=/opt/trivy-cache`,
`TRIVY_SKIP_DB_UPDATE=true` are set in the image); never try to download a DB
at scan time — sandbox egress is operator-gated and the scan does not need it.
DB staleness is bounded by image rebuilds; note the image build date when
dating a CVE claim.

```bash
# From your working directory (/workspace). Scan a directory or single file.
# 0.77 note: the "config" scanner name is deprecated in favor of "misconfig".
trivy fs --scanners vuln,misconfig,secret --format json --output trivy.json <target-dir-or-file>
```

Then ingest — do **not** read the raw JSON yourself:

```
ingest_scan_output(format="trivy-json", path="trivy.json")
```

Ingest writes one fact per trivy result and raises a hypothesis + verify
intent for every critical/high misconfig, vulnerability, and secret.
**Secret values never enter the graph**: secret facts carry only rule ID,
category, file, and line numbers. Never put a secret value in a finding,
fact, or intent — evidence is rule ID + file + line only.

If a vuln scan ever errors offline, fall back and say so in the finding:

```bash
trivy fs --scanners misconfig,secret --format json --output trivy.json <target>
```

(pipelining/config results are unaffected; only the `vuln` class is absent.)

---

## Phase 1 — Dependency CVEs (lockfiles & manifests)

Lockfiles to look for: `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`,
`go.mod`+`go.sum`, `requirements*.txt`, `Pipfile.lock`, `poetry.lock`,
`Gemfile.lock`, `pom.xml`, `build.gradle`, `Cargo.lock`, `composer.lock`.

1. Run the trivy scan above over the repo root (or the lockfile's directory).
2. For each HIGH/CRITICAL vulnerability, read the installed version from the
   **lockfile entry** (the fact detail carries pkg/installed/fixed) and confirm
   it matches the affected range — then confirm the package is actually
   imported/required by shipped code (see FP filter), not just present in a
   stale lockfile for a removed feature.
3. Register confirmed issues with `report_finding`, vulnclass
   **`trivy-vulnerability`**, declaring POE L3 and quoting the scanner fact
   detail verbatim in your evidence quotes (rule/CVE ID + package + versions),
   e.g. `"vuln_id":"CVE-2021-23337"` plus `"installed":"4.17.20"`.

**SBOM:** generate/read one when the repo ships none:
```bash
trivy fs --format spdx-json --output sbom.json <target>
```
Then scan the SBOM/image with `trivy sbom`/`trivy image` the same way and
ingest the JSON with `format="trivy-json"`.

---

## Phase 2 — IaC / Kubernetes / CI config in the repo

Terraform (`*.tf`), Kubernetes YAML/Helm values, CloudFormation, ARM/Bicep,
Dockerfiles, and `.github/workflows` are config-scanned by the same trivy run.

1. Prioritize `privileged`, `hostPath`, `hostNetwork`/`hostPID`,
   `allowPrivilegeEscalation`, wildcard RBAC, `runAsUser: 0`, `:latest` images
   pulled by privileged pods, and `pull_request_target` workflows that check
   out untrusted code (pipeline *logic* — hand that to `hunt-cicd`).
2. Register confirmed issues with vulnclass **`trivy-misconfig`**, POE L3,
   quoting the fact detail verbatim (rule ID + resource + line), e.g.
   `"id":"KSV-0014"` and the manifest path/line you re-read yourself.

---

## Phase 3 — Secrets in files and image layers (never print values)

1. The trivy `secret` scanner flags rule ID + file + line. Re-read that file
   yourself to confirm the match is a credential shape, **not** a test
   fixture, example, placeholder, or public identifier.
2. Claim a credential is **live** only with read-only proof (e.g. a cloud
   `sts get-caller-identity` or an API `whoami` that succeeds). An expired or
   fake key is not a finding.
3. Register with vulnclass **`trivy-secret`**; evidence = rule ID + file +
   line + the read-only proof result. The secret value itself must appear
   **nowhere** in the finding.
4. Image layers: `trivy image --scanners secret <image>` (offline DB baked)
   or `docker history` — a secret deleted in a later layer is still in the
   earlier layer tar.

---

## False-positive filter (run before every report_finding)

Scanner output is a lead, not a vulnerability. A finding survives only if ALL
relevant checks pass:

- **Vulnerable version actually installed?** `installed == locked == reachable`:
  the lockfile version must be the affected one, the package must be imported
  by shipped code paths, and the vulnerable function must be reachable —
  a CVE in dead code or a dev-only/test-scope dependency is a downgrade, not
  a reportable finding (state that explicitly instead).
- **Fixed version already present?** If `installed >= fixed`, it is not a
  finding. If a patched fork/replace directive (`replace` in `go.mod`,
  `overrides` in npm, vendored patched copy) supersedes the lockfile entry,
  the lockfile is wrong, not the product.
- **Misconfig guard in code?** A dangerous setting overridden by a later,
  more restrictive block (second `securityContext`, SCP/admission policy,
  network policy, a `variables` override) is not exploitable as written.
  Read the whole resource, not just the flagged line.
- **Secret liveness:** only claim a live credential with read-only proof.
  Test fixtures, `.env.example`, documentation examples, and revoked keys
  must be filtered out — say so in counterevidence rather than reporting.
- **Rule applies to this surface?** Some checks fire on test/demo manifests
  that are never deployed. Confirm the file is actually used (referenced by a
  kustomization, Helm chart, CI job, or terraform module) before reporting.

When a check fails, record the counterevidence (what you tested that came
back negative) with the finding instead of reporting it as confirmed — the
verifier agent re-checks every serious finding and false positives get
machine-marked and excluded from goal proof and reports.

---

## Grounded References (named cases / classes)

- **Equifax (2017)** — Apache Struts CVE-2017-5638 unpatched in a known
  inventory: the canonical "known CVE in a locked dependency actually deployed."
- **Log4Shell (CVE-2021-44228)** — transitive `log4j` in lockfiles/images;
  reachability (is the JndiLookup path exercised?) decided real exposure.
- **xz_utils backdoor (CVE-2024-3094)** — supply-chain compromise via release
  artifacts/tests; provenance and build inputs matter, not just versions.
- **Typosquatting / dependency confusion (Alex Birsan, 2021)** — public
  registry packages shadowing internal names get installed by mistake.
- **Kubernetes privileged pods (KSV-0014 class)** — `privileged: true` in a
  checked-in manifest is a node-compromise primitive once deployed.

(Confirm the running/locked version against the CVE's affected range before
claiming it — scanner severity alone is never proof.)

---

## Chain Table

| Supply-chain finding | Chain to | Impact |
|---|---|---|
| Vulnerable locked dep, reachable | RCE via crafted input to the vulnerable function | Critical/High by CVE |
| Live committed credential | Cloud/API access → lateral movement | Critical |
| Privileged pod manifest (deployed) | Pod escape → node compromise → cluster takeover | Critical |
| Public-by-default IaC | Data store / admin plane exposure | High/Critical |
| Dependency confusion (public pkg installed) | Build-time code execution from a public package | Critical |
| Secret in image layer | Credential reuse after image publication | High |
