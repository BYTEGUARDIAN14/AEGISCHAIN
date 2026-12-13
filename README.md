# AegisChain

[![Kubernetes](https://img.shields.io/badge/Kubernetes-326CE5?style=for-the-badge&logo=kubernetes&logoColor=white)](https://kubernetes.io)
[![Sigstore](https://img.shields.io/badge/Sigstore-4B32C3?style=for-the-badge&logo=sigstore&logoColor=white)](https://sigstore.dev)
[![Open Policy Agent](https://img.shields.io/badge/Open_Policy_Agent-000000?style=for-the-badge&logo=openpolicyagent&logoColor=white)](https://openpolicyagent.org)
[![Go](https://img.shields.io/badge/Go-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev)
[![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![React](https://img.shields.io/badge/React-20232A?style=for-the-badge&logo=react&logoColor=61DAFB)](https://react.dev)
[![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?style=for-the-badge&logo=typescript&logoColor=white)](https://typescriptlang.org)
[![SLSA Build L3](https://img.shields.io/badge/SLSA-Build_Level_3-2C3E50?style=for-the-badge&logo=linuxfoundation&logoColor=white)](https://slsa.dev)
[![OpenSSF Scorecard](https://img.shields.io/badge/OpenSSF-Scorecard-blue?style=for-the-badge&logo=ossf&logoColor=white)](https://scorecard.dev)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue?style=for-the-badge&logo=apache&logoColor=white)](LICENSE)

## Pitch

Nothing reaches production unless it is built by a trusted pipeline, signed with a verifiable identity, accompanied by provenance and an SBOM, and proven clean by policy, with a tamper-evident record of why every decision was made.

> **Dependency Risk Scorer Benchmark Summary (Heuristics First)**: Evaluated on 100 independent samples (`60` real post-snapshot malware package names strictly absent from `risk-scorer/data/osv_malicious_snapshot.json` + `40` independent clean packages with `0` allowlist overlap -> [`bench/results/public-advisory-eval.json`](bench/results/public-advisory-eval.json)): **Heuristics Only** achieved **Precision `0.0000` / Recall `0.0000`** (`TP=0, TN=40, FP=0, FN=60`), proving name-only heuristics without install scripts miss arbitrary non-typosquat malware names while incurring `0/40` false positives. Separately, bundled OSV `MAL-*` lookup achieved `0/60` on post-snapshot zero-days (`0` overlap) and `200/200` on historical in-snapshot advisories, and heuristics scored `1.0000 / 1.0000` on the handcrafted synthetic typosquat + AST install-script corpus ([`bench/results/risk-scorer-eval.json`](bench/results/risk-scorer-eval.json)).

## Problem

Modern software supply chain attacks target continuous integration, dependencies, and release infrastructure rather than traditional network perimeters. Attack vectors observed in major industry breaches include:

1. Compromised developer credentials pushing unvetted artifacts directly to registries without peer review.
2. Build-time runner tampering injecting backdoors into compiled code without modifying source repositories (SolarWinds, Codecov).
3. Mutable container tag hijacking where approved tags are retargeted to malicious images (TOCTOU attacks).
4. Unaudited deployment of Known Exploited Vulnerabilities (KEVs) without formal reachability waivers.
5. Obfuscated malicious dependencies executing preinstall and postinstall scripts that exfiltrate cluster secrets (event-stream, cross-env).
6. Dependency confusion where public repositories shadow internal corporate packages (Alex Birsan namespace attacks).

AegisChain establishes an immutable, cryptographic trust boundary at the Kubernetes admission controller, ensuring that unverified, tampered, or policy-violating container images are rejected before deployment.

## System Architecture

```mermaid
graph TD
    A[Developer Commit / PR] --> B[Hardened CI: GitHub Actions OIDC]
    B -->|Hermetic Build| C[SBOM Generation: Syft CycloneDX & SPDX]
    B -->|Multi-Scanner| D[Vulnerability Scanning: Grype, Trivy, OSV]
    B -->|Isolated Builder| E[SLSA Build Level 3 Provenance]
    B -->|Keyless Signing| F[Sigstore Cosign: Fulcio & Rekor]
    
    C --> G[(OCI Registry)]
    D --> G
    E --> G
    F --> G
    
    G --> H[Kubernetes Admission Webhook]
    H --> I[AegisChain Trust Engine Single Decision Point]
    
    subgraph Trust Engine Single Decision Point
        I --> J[Resolver: Tag to SHA-256 Digest Pinning]
        I --> K[Verifier: Sigstore Root & Rekor Proof]
        I --> L[VEX & Multi-Scanner Synthesizer]
        I --> M[Embedded OPA Rego v1 Decision Point]
        I --> N[Append-Only Merkle Decision Ledger]
    end
    
    I <--> P[Dependency Risk Scorer: Python FastAPI]
    I <--> Q[REST API & Control Dashboard: Vite React TS]
    
    I -->|Enforce or Audit| R{Admission Verdict}
    R -->|Allow| S[Admit Pod to Kubernetes Cluster]
    R -->|Deny| T[Block Admission with Exact Remediation]
```

## Quickstart

### Cross-Platform Execution

Clone the repository and run the automated demonstration using your preferred environment:

#### Using Make (Linux, macOS, or Windows with Make in PATH)
```bash
git clone https://github.com/BYTEGUARDIAN14/aegischain.git
cd aegischain
make demo
```

#### Using PowerShell (Windows Native)
```powershell
git clone https://github.com/BYTEGUARDIAN14/aegischain.git
cd aegischain
powershell -ExecutionPolicy Bypass -File .\demo.ps1
```

#### Using Bash (Linux / macOS Native)
```bash
git clone https://github.com/BYTEGUARDIAN14/aegischain.git
cd aegischain
bash ./demo.sh
```

### What the Flagship Demonstration Proves

The automated demo executes the following lifecycle steps against a live cluster:
1. **Cluster and Policy Readiness**: Inspects active `TrustPolicy` custom resources in `prod` (`enforce` mode) and `staging` (`audit` mode).
2. **Gold Standard Admission**: Deploys a clean workload built with SLSA Build Level 3 provenance, keyless Cosign signature, and CycloneDX SBOM, confirming admission to `prod`.
3. **Unsigned Workload Interception**: Attempts to deploy an unauthenticated public image (`registry:2`) to `prod`, which is blocked with a `PolicyGateViolation` explaining the failure and remediation.
4. **Observable Audit Mode**: Deploys the same unauthenticated image to `staging`, proving that audit mode admits the pod while emitting audit metrics and warnings.
5. **Heuristic Dependency Risk Scorer**: Evaluates a typosquatted package (`crossenv`), triggering a 100/100 risk score and hard gate denial due to detected credential exfiltration hooks.
6. **Append-Only Merkle Decision Ledger**: Validates the cryptographic hash chain from Genesis Root, and catches deliberate tampering when an adversary modifies past records in storage.

## Web Control Dashboard

AegisChain includes an engineering control console built with React 19 and TypeScript, wired live to the Go Trust Engine API (`:8081`), embedded OPA Rego v1 evaluator (`POST /api/v1/evaluate`), Python Dependency Risk Scorer (`POST /api/v1/score` -> `:8088`), and WebCrypto + server-side ledger proof verification (with an explicit `Offline: sample data` notice banner when backends are unreachable).

![AegisChain Dashboard Overview](docs/img/dashboard-overview.png)
*AegisChain Control Console Overview: Live Trust Engine ledger feed (`:8081`), attack-lab summary, namespace `TrustPolicy` guardrails, real `kind` vs in-process latency table, and STRIDE control mapping.*

### Core Dashboard Capabilities

- **Provenance Graph Explorer**: Interactive 7-stage Chain of Custody pipeline (Git commit -> CI OIDC workflow -> SLSA L3 provenance -> CycloneDX SBOM -> Vuln Scan + OpenVEX -> Signed OCI digest -> Kind cluster pod) with claim verification and raw JSON inspection.
- **Decision Ledger & Hash Chain Inspector**: Append-only SHA-256 hash-chained decision ledger with interactive tamper injection, proof verification, and filterable decision explorer.
- **Interactive Admission Simulator (`POST /api/v1/evaluate`)**: Evaluates real embedded OPA Rego v1 rules against clean, unsigned, missing vuln scan (`vuln_scan_missing`), `affected` OpenVEX (`vulnerability_vex_not_waived`), subject-mismatch, typosquat, stale build (`build_too_old`), and rollback (`rollback_detected`) presets, with inspectable `opaInput` JSON.
- **Live Dependency Risk Scorer (`POST /api/v1/score`)**: Evaluates npm, PyPI, and Go packages with optional install-script (`postinstall` / `setup.py`) payloads, separating deterministic OSV `MAL-*` snapshot lookups from typosquat/confusion/AST heuristics.
- **Policy & Waivers Governance (`GET /api/v1/policies`, `/api/v1/exemptions`)**: Displays all 9 fail-closed Rego v1 gates, `TrustPolicy` CRD OIDC identity bindings, and active non-expired exemptions.

![AegisChain Provenance Graph](docs/img/provenance-graph.png)
*Cryptographic Supply Chain Provenance Pipeline: 7-stage chain of custody with SLSA L3 verification claims and raw in-toto payload inspector.*

![AegisChain Decision Explorer](docs/img/decision-explorer.png)
*Decision Ledger & Hash Chain Inspector: SHA-256 hash chain continuity verification, tamper simulation, and filterable admission review explorer.*

![AegisChain Admission Simulator](docs/img/admission-simulator.png)
*Interactive Policy Evaluator (`POST /api/v1/evaluate`): Live OPA Rego v1 denial on missing vulnerability scan attestation (`vuln_scan_missing`), rule-by-rule trace, and remediation.*

![AegisChain Dependency Risk Scorer](docs/img/risk-scorer.png)
*Dependency Risk Scorer (`POST /api/v1/score`): Separate OSV `MAL-*` lookup vs heuristic AST/typosquat analysis alongside empirical corpus evaluation baselines.*

![AegisChain Policy and Waivers](docs/img/policy-waivers.png)
*Policy & Waivers Governance: Live hydrated fail-closed Rego v1 rules, `TrustPolicy` OIDC workflow bindings, and active platform waivers.*

To launch the dashboard locally:
```bash
cd dashboard
npm install
npm run dev
```

## Attack Lab Verification Results

AegisChain maintains two clearly separated verification suites: an in-process engine-level suite using synthetic verification inputs, and a live registry + webhook suite running against an OCI registry, Cosign signatures/attestations, and the Python Risk Scorer.

### Engine-Level Scenarios (In-Process)

The 14 scenarios below run in `attack-lab/runner.go` (`make attack-lab` or `powershell -File attack-lab/run.ps1`) as an **in-process engine-level suite** using synthetic `VerificationTarget` structs and OPA input maps without external network calls. Results are recorded in `bench/results/attack-lab.json`:

| # | Scenario Name | Incident Mirrored | Expected Verdict | Actual Verdict | Status | Result File & Policy Gate |
|---|---|---|---|---|---|---|
| 01 | Clean Verified Workload | SolarWinds Baseline Control | allow | allow | PASS | `bench/results/attack-lab.json` (`all_rules`) |
| 02 | Unsigned Container Image | Shadow IT and Unauthorized Local Push | deny | deny | PASS | `bench/results/attack-lab.json` (`signature_required`) |
| 03 | Tampered Layer Substitution | In-Flight Registry Layer Injection | deny | deny | PASS | `bench/results/attack-lab.json` (`signature_required`) |
| 04 | Mutable Tag Retargeting | TOCTOU Tag Hijacking (:latest retargeted) | deny | deny | PASS | `bench/results/attack-lab.json` (`digest_pinning_required`) |
| 05 | Wrong Signer Identity | Forked CI Workflow with valid Fulcio OIDC | deny | deny | PASS | `bench/results/attack-lab.json` (`signature_required`) |
| 06 | Untrusted Build Platform | Compromised CI Runner without SLSA L3 | deny | deny | PASS | `bench/results/attack-lab.json` (`provenance_required`) |
| 07 | Provenance Subject Mismatch | Attestation Replay Attack (Detached Hash) | deny | deny | PASS | `bench/results/attack-lab.json` (`provenance_required`) |
| 08 | Critical KEV and OpenVEX | Log4Shell Zero-Day with Signed OpenVEX | deny to allow | Phase A: deny -> Phase B: allow | PASS | `bench/results/attack-lab.json` (`vulnerability_gate`) |
| 09 | Malicious Typosquat Dependency | crossenv AWS Credential Exfiltration | deny | deny | PASS | `bench/results/attack-lab.json` (`dependency_risk_gate`) |
| 10 | Dependency Confusion Collision | Internal Namespace Collision (v99.0.0) | deny | deny | PASS | `bench/results/attack-lab.json` (`dependency_risk_gate`) |
| 11 | Unapproved Base Image Swap | Trojaned Base Image Substitution | deny | deny | PASS | `bench/results/attack-lab.json` (`base_image_allowlist`) |
| 12 | Rollback Downgrade Attack | Adversary Replay of Outdated Vulnerable Image | deny | deny | PASS | `bench/results/attack-lab.json` (`rollback_detected`) |
| 13 | Decision Ledger Tampering | Insider Storage Record Modification | tamper_detected | Tamper detected at record index 1 | PASS | `bench/results/attack-lab.json` (`ledger_integrity`) |
| 14 | Upstream Outage Degraded Mode | OCI Registry / Rekor Downtime Outage | deny / audit | Enforce: deny / Audit: deny (mode=audit) | PASS | `bench/results/attack-lab.json` (`circuit_breaker`) |

**Engine-Level Suite Result File**: `bench/results/attack-lab.json` (14/14 synthetic engine-level scenarios passed).

### Live Scenarios (OCI Registry + Real Cosign + TLS Admission Webhook)

For live verification against a running OCI registry (`127.0.0.1:5001`), real Cosign ECDSA signatures/DSSE attestations, live Python Risk Scorer (`127.0.0.1:8088`), and HTTPS `AdmissionReview` requests to `cmd/admission-webhook` (`https://127.0.0.1:8443/validate`), run `go run ./attack-lab/live/main.go`. Covered live scenarios (`02`–`23`):
- **Scenarios 02–05**: Unsigned image (`signature_required`), copied signature (`signature_digest_mismatch`), mutable tag retargeting (`signature_required`), untrusted signing key (`untrusted_signing_key`).
- **Scenarios 06–07**: Valid signature without attestations (`provenance_required`, `sbom_required`, `vuln_scan_missing`, `base_image_missing`, `build_time_missing`), rogue-signed DSSE attestation (`dsse_signature_invalid`).
- **Scenarios 08–09**: Critical KEV CVE (`vulnerability_gate`), waived via DSSE-verified OpenVEX `not_affected` (`200 OK` allow).
- **Scenarios 10–13**: Unapproved base image (`base_image_allowlist`), privileged pod (`privileged_workload_extra_scrutiny`), stale build (`build_too_old`), malicious typosquat `crossenv` scored via Python Risk Scorer (`dependency_risk_gate`).
- **Scenarios 14–18**: Missing base image (`base_image_missing`), missing build timestamp (`build_time_missing`), empty SBOM (`sbom_empty`), OpenVEX for a different CVE (`vulnerability_vex_mismatch`), forged DSSE attestation payload (`dsse_signature_invalid`).
- **Scenario 19**: Restart persistence — kills and restarts `admission-webhook` with `-state-file` and proves `tag_retarget_violation` and `rollback_detected` survive restart.
- **Scenarios 20–23**: Fail-closed attestation gates — missing vulnerability scan (`vuln_scan_missing`), unparseable vulnerability scan predicate (`vuln_scan_unparseable`), OpenVEX `status: "affected"` (`vulnerability_vex_not_waived`), and unparseable SBOM predicate (`sbom_unparseable`).

To run the attack lab test suites:
```bash
# Engine-level in-process attack matrix -> bench/results/attack-lab.json (14 synthetic scenarios)
go run ./attack-lab/runner.go

# Live registry, Cosign, and TLS webhook scenarios (22 live scenarios: 02-23)
go run ./attack-lab/live/main.go
```

## Empirically Measured Benchmarks

AegisChain provides three clearly separated benchmark suites: an in-process synthetic engine benchmark, a local TLS registry benchmark, and an end-to-end Kubernetes `kind` cluster admission benchmark.

### 1. In-Process Evaluation Benchmark (Zero-Network Synthetic Targets)

Measured by `bench/runner/main.go` and recorded in `bench/results/benchmarks.json` and `bench/results/latency.json` (in-memory verification + OPA Rego v1 evaluation without container pulls or Kubernetes API hops):

| Benchmark Metric | Target SLO | Empirically Measured Result | Result File & Scenario Set | Measurement Context and Caveats |
|---|---|---|---|---|
| Warm Cache Admission Latency (p50) | < 100.0 ms | 2.128 ms | `bench/results/benchmarks.json` (`warm_cache`, n=500) | In-process concurrent evaluation (10 workers, synthetic target) |
| Warm Cache Admission Latency (p95) | < 300.0 ms | 7.027 ms | `bench/results/benchmarks.json` (`warm_cache`, n=500) | Target SLO met (`7.027 ms < 300 ms`) |
| Warm Cache Admission Latency (p99) | < 500.0 ms | 11.764 ms | `bench/results/benchmarks.json` (`warm_cache`, n=500) | Tail latency bounded under concurrency |
| Cold Cache Evaluation Latency (p50) | < 500.0 ms | 0.000 ms (mean 0.596 ms) | `bench/results/latency.json` (`cold_cache`, n=50) | Sequential single-goroutine evaluation; Windows timer granularity floors sub-ms calls |
| Cold Cache Evaluation Latency (p95) | < 1000.0 ms | 2.252 ms | `bench/results/latency.json` (`cold_cache`, n=50) | Full OPA Rego v1 evaluation on synthetic targets |
| Cold Cache Evaluation Latency (p99) | < 1000.0 ms | 8.318 ms | `bench/results/latency.json` (`cold_cache`, n=50) | Tail latency on synthetic targets |
| Sustained Admission Throughput | > 1000 req/s | 3,323 req/s | `bench/results/benchmarks.json` (`warm_cache`, 10 workers) | In-memory evaluation across 10 worker goroutines |
| False Positive Rate (FPR) | 0.00% | 0.00% (0 / 25) | `bench/results/benchmarks.json` (`clean_corpus_size=25`) | Evaluated across 25 synthetic clean build configurations |
| Webhook Memory Footprint (Heap / Sys) | < 64 / 128 MB | 2.05 MB / 30.02 MB | `bench/results/latency.json` (`memory_footprint`) | Measured via `runtime.MemStats` |

### 2. Real `kind` Cluster Admission Benchmark (API Server + Mutating + Validating Webhooks + Registry)

Measured twice by `bench/kind/main.go` and recorded in `bench/results/kind-cluster-bench.json` against live `kind-aegischain-cluster` (`POST /api/v1/namespaces/prod/pods?dryRun=All`, with webhook Deployment restarted between Run 1 and Run 2 to flush in-process caches):

| Benchmark Run | Path | Samples | p50 | p95 | p99 | Allowed / Mutated (`@sha256:`) | Result File |
|---|---|---|---|---|---|---|---|
| Run 1 | Cold (distinct attested images) | 20 | 95.863 ms | 164.686 ms | 191.936 ms | 20/20 allowed (`@sha256:` mutated) | `bench/results/kind-cluster-bench.json` (`runs[0].cold`) |
| Run 1 | Warm (cached dry-run pods) | 100 | 24.082 ms | 87.215 ms | 153.888 ms | 100/100 allowed (`120/120` mutated across Run 1) | `bench/results/kind-cluster-bench.json` (`runs[0].warm`) |
| Run 2 | Cold (fresh webhook pod, distinct attested images) | 20 | 74.222 ms | 106.179 ms | 180.645 ms | 20/20 allowed (`@sha256:` mutated) | `bench/results/kind-cluster-bench.json` (`runs[1].cold`) |
| Run 2 | Warm (cached dry-run pods) | 100 | 16.799 ms | 84.976 ms | 97.552 ms | 100/100 allowed (`120/120` mutated across Run 2) | `bench/results/kind-cluster-bench.json` (`runs[1].warm`) |

**OS Timer & Cluster Transport Note**: Measurements in `bench/results/latency.json` (`cold p50 = 0 ms`) and `bench/results/kind-cluster-bench.json` run on `windows/amd64`, where Windows timer resolution can floor sub-millisecond in-memory timings to `0`, and `kind` requests traverse the Windows host -> Docker Desktop WSL2 bridge -> `kube-apiserver` -> cert-manager TLS webhooks -> `aegis-registry:5000`.
```bash
# In-process engine benchmark -> bench/results/benchmarks.json & bench/results/latency.json
go run ./bench/runner/main.go

# Live TLS webhook + in-memory registry benchmark (loopback diagnostic)
go run ./bench/live_webhook_bench.go

# Real kind cluster cold/warm benchmark (2 runs) -> bench/results/kind-cluster-bench.json
go run ./bench/kind/main.go -warm-image localhost:5001/bench-cold-1:v1.0.0
```

## OPA Rego v1 Policy Matrix

AegisChain evaluates nine fail-closed policy rules (plus sub-gates with distinct rule IDs) on every admission request:

| Policy ID | Objective | Enforcement Logic | Remediation |
|---|---|---|---|
| `signature_required` | Cryptographic signature validity | Valid ECDSA key signature or Fulcio keyless OIDC issuer & workflow identity permitted by namespace `TrustPolicy`. | Sign image using authorized key or workflow pinned in `TrustPolicy`. |
| `provenance_required` | SLSA Build Level 3 provenance | Builder ID & repo match `TrustPolicy`; `subject_digest` equals resolved digest (`provenance_unparseable` if malformed). | Generate SLSA L3 provenance via slsa-github-generator bound to digest. |
| `sbom_required` / `sbom_empty` / `sbom_unparseable` | Complete Software Bill of Materials | Present, parseable CycloneDX/SPDX SBOM with `component_count >= 1` and PURL-derived ecosystems. | Generate and attest non-empty CycloneDX JSON SBOM via Syft. |
| `vulnerability_gate` / `vuln_scan_missing` / `vuln_scan_unparseable` / `vulnerability_vex_not_waived` / `vulnerability_vex_mismatch` | Vulnerability scan & OpenVEX verification | Scan attestation must exist and parse cleanly; zero unwaived Critical/KEV CVEs unless matched by DSSE-verified `not_affected`/`fixed` OpenVEX. | Attach Trivy/Grype scan attestation, patch CVEs, or attach signed `not_affected`/`fixed` OpenVEX. |
| `base_image_allowlist` / `base_image_missing` | Approved minimal base images | Base digest taken from SLSA `resolvedDependencies` first (labels/annotations only as fallback), matched against allowlist. | Rebase workload onto approved Distroless or Chainguard base image. |
| `dependency_risk_gate` | Malicious dependencies | Score from Python scorer (or Go fallback) `<= TrustPolicy` threshold and zero malicious packages; unscored defaults to 100. | Audit flagged dependencies or remove malicious/typosquatted packages. |
| `build_too_old` / `build_time_missing` | Pipeline freshness | Build time taken from SLSA `finishedOn`/`startedOn` first (labels/config only if provenance lacks it); age `<= max_age_hours`. | Rebuild image from latest commit or verify provenance timestamps. |
| `rollback_detected` | Anti-rollback protection | Denies when `built_at` predates persisted newest admitted timestamp for `(namespace, repo)`. | Deploy a newer build or use a signed time-limited break-glass token. |
| `privileged_workload_extra_scrutiny` | Principle of least privilege | Pods requesting `privileged`, `hostNetwork`, or `hostPath` require security exception attestation. | Remove privileged flags or obtain signed security exception waiver. |

For detailed policy authoring guidelines, consult [docs/policy-guide.md](docs/policy-guide.md).

## Dependency Risk Scorer Heuristic Weights & Empirical Evaluation

The Dependency Risk Scorer combines two distinct capabilities: **heuristic risk scoring** (typosquatting, dependency confusion, AST install-script analysis) and **deterministic advisory lookup** against curated/OSV feeds:

| Threat Signal | Type | Score Weight | Mechanism |
|---|---|---|---|
| **Bundled OSV `MAL-*` Snapshot / Known Malicious** | Deterministic lookup | +100 pts (Hard Gate) | Exact match against `risk-scorer/data/osv_malicious_snapshot.json` (200 real OSV `MAL-*` entries) & `known_malicious.json` |
| **Confirmed Typosquat** | Heuristic | +45 to +90 pts | Damerau-Levenshtein <= 2, separator tricks, and homoglyphs against `risk-scorer/data/top_packages.json` |
| **Malicious Install-Time Script** | Heuristic (AST) | +50 to +100 pts | Static AST inspection for exfiltration, network sockets, process spawn, or high-entropy obfuscated payloads |
| **Dependency Confusion** | Heuristic | +40 to +50 pts | Internal naming prefixes paired with inflated version anomalies (`>=90.x`) |

**Empirical Evaluation Results (Leading with Heuristics; Lookup & Synthetic Corpora Reported Separately)**:
- **1. Heuristic Detector Only on Independent Post-Snapshot Advisories (`risk-scorer/eval/public_advisory_corpus.json` -> `bench/results/public-advisory-eval.json`, `heuristics_only`, 100 samples: 60 malicious GitHub/OSV advisories published strictly after the snapshot cutoff with `0 / 60` snapshot overlap + 40 independent clean PyPI RSS / mid-catalog npm packages with `0 / 40` overlap against `top_packages.json`)**:
  - **TP=`0`, TN=`40`, FP=`0`, FN=`60` | Precision: `0.0000`, Recall: `0.0000`**. Name-only typosquatting and dependency-confusion heuristics do not detect arbitrary non-typosquat malware names when install scripts are unavailable, and clean packages outside the detector's `top_packages.json` allowlist incurred `0 / 40` false positives.
- **2. Bundled OSV `MAL-*` Snapshot Lookup Only (`risk-scorer/data/osv_malicious_snapshot.json` -> `bench/results/public-advisory-eval.json`, 200 historical OSV `MAL-*` entries)**:
  - **On Post-Snapshot Test Set (`osv_snapshot_lookup_post_snapshot`, `0 / 60` overlap)**: **TP=`0`, TN=`40`, FP=`0`, FN=`60`, Recall: `0.0000`** — confirming zero test-set leakage into the snapshot and showing that static advisory lookup requires feed updates to catch newly published malware.
  - **On Historical In-Snapshot Coverage (`historical_snapshot_lookup_coverage`, 200 historical `MAL-*` entries + 40 clean)**: **TP=`200`, TN=`40`, FP=`0`, FN=`0`, Recall: `1.0000`** (deterministic advisory-feed matching, not general zero-day detection).
- **3. Synthetic Typosquat & Install-Script Corpus (`risk-scorer/eval/corpus.json` -> `bench/results/risk-scorer-eval.json`, 35 handcrafted samples: 13 malicious, 22 clean)**:
  - **TP=`13`, TN=`22`, FP=`0`, FN=`0` | Precision: `1.0000`, Recall: `1.0000`, F1: `1.0000`**. Valid *only* for this synthetic typosquat + AST install-script test suite.

## STRIDE Threat Model Mapping

AegisChain maps every supply chain threat category to a technical control and a corresponding Attack Lab verification test:

| STRIDE Category | Threat Description | AegisChain Mitigation Control | Attack Lab Scenario |
|---|---|---|---|
| **Spoofing** | Attacker signs image using forked or rogue CI workflow | Fulcio OIDC certificate identity regex matching | Scenario 05 (`05-wrong-signer`) |
| **Tampering** | Registry layer modified after image signing | Digest pinning and cryptographic signature verification | Scenario 03 (`03-tampered-layer`) |
| **Repudiation** | Operator denies approving or deploying an image | Append-only Merkle decision ledger with prev_hash chaining | Scenario 13 (`13-ledger-tampering`) |
| **Information Disclosure** | Secret exfiltration during package installation | AST static analyzer in dependency risk scorer | Scenario 09 (`09-malicious-dependency`) |
| **Denial of Service** | Upstream registry or transparency log outage | Defined fail-closed behavior with circuit breakers | Scenario 14 (`14-degraded-mode-outage`) |
| **Elevation of Privilege** | Unaudited container requests root/host access | `privileged_workload_extra_scrutiny` policy rule | Scenario 01 & CRD Policies |

For full threat modeling and STRIDE analysis, consult [docs/threat-model.md](docs/threat-model.md).

## CLI Reference

The `aegischain` command-line utility provides operational controls for developers, CI/CD pipelines, and auditors:

```bash
# Verify a container image against active policy
aegischain verify localhost:5001/sample-app:v1.0.0 --namespace prod

# Explain a specific admission decision record
aegischain explain 550e8400-e29b-41d4-a716-446655440000

# Score dependencies for typosquatting and malicious scripts
aegischain score crossenv --ecosystem npm

# Run OPA Rego v1 unit tests and exemption expiration checks
aegischain policy test

# Verify cryptographic Merkle integrity of the decision ledger
aegischain ledger verify bench/results/ledger.jsonl
```

## Verifying Releases

Official AegisChain releases (`v*.*.*`) carry SLSA Build Level 3 provenance (`multiple.intoto.jsonl`) and Sigstore keyless signature bundles (`.bundle`) downloadable directly from the [GitHub Releases](https://github.com/BYTEGUARDIAN14/AEGISCHAIN/releases) page:

### Verify Binary & CycloneDX SBOM Bundles
```bash
VERSION="v1.0.0"
BASE_URL="https://github.com/BYTEGUARDIAN14/AEGISCHAIN/releases/download/${VERSION}"
curl -fsSLO "${BASE_URL}/aegischain-linux-amd64"
curl -fsSLO "${BASE_URL}/aegischain-linux-amd64.bundle"

cosign verify-blob \
  --bundle "aegischain-linux-amd64.bundle" \
  --certificate-identity "https://github.com/BYTEGUARDIAN14/AEGISCHAIN/.github/workflows/release-slsa3.yml@refs/tags/${VERSION}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  aegischain-linux-amd64
```

### Verify SLSA Build Level 3 Provenance
```bash
curl -fsSLO "${BASE_URL}/multiple.intoto.jsonl"
slsa-verifier verify-artifact \
  --provenance-path "multiple.intoto.jsonl" \
  --source-uri "github.com/BYTEGUARDIAN14/AEGISCHAIN" \
  --source-tag "${VERSION}" \
  --builder-id "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@refs/tags/v2.0.0" \
  aegischain-linux-amd64
```

For complete release-asset-only verification commands (including `v0.1.0` `multiple.intoto.jsonl`), consult [docs/verification.md](docs/verification.md).

## Non-Negotiable Engineering Principles

- **Fail-Closed in Enforce Mode**: The admission webhook `failurePolicy` is configured to `Fail` for protected namespaces. An emergency break-glass procedure requires a signed, time-limited token logged to the ledger.
- **Digest Over Tag, Always**: Mutable tags are resolved to immutable SHA-256 digests before evaluation. Mutating webhooks rewrite tag references to pinned digests.
- **Identity Over Keys**: Workloads are bound to short-lived cryptographic identities via Sigstore keyless Fulcio OIDC certificates rather than static API keys.
- **Explainability**: Every decision record contains the exact verdict, each rule evaluated, evidence used, and concrete remediation advice.
- **Deterministic Policy**: All admission policies are implemented in OPA Rego v1 and unit-tested with table-driven tests.
- **Least Privilege Everywhere**: Distroless non-root containers, read-only root filesystems, dropped capabilities, and strict seccomp profiles.

## Out of Scope

To maintain engineering focus and architectural clarity, the following items are explicitly out of scope:
1. Runtime threat detection and container process tracing (such as Falco or Tetragon).
2. Multi-cloud asset inventory and full CNAPP features.
3. Multi-cluster state federation and multi-region ledger synchronization.

## Architecture Decision Records

Key architectural decisions are recorded as ADRs in `docs/adr/`:
- [ADR-0001: Keyless Sigstore Signing over Long-Lived Static Keys](docs/adr/0001-keyless-sigstore-over-longlived-keys.md)
- [ADR-0002: Embedded OPA Rego v1 Decision Point over Sidecar Architecture](docs/adr/0002-embedded-opa-over-sidecar.md)
- [ADR-0003: Fail-Closed Admission Webhook Semantics](docs/adr/0003-fail-closed-admission-semantics.md)
- [ADR-0004: Hash-Chained Append-Only Decision Ledger](docs/adr/0004-hash-chained-append-only-ledger.md)
- [ADR-0005: Reachability Analysis Precision Policy](docs/adr/0005-reachability-precision-policy.md)
- [ADR-0006: Mandatory Immutable SHA-256 Digest Resolution over Tags](docs/adr/0006-immutable-digest-resolution.md)
- [ADR-0007: Multi-Scanner Vulnerability Synthesis and Disagreement Logic](docs/adr/0007-multi-scanner-vulnerability-synthesis.md)
- [ADR-0008: Isolated Python Dependency Risk Scorer Architecture](docs/adr/0008-isolated-python-risk-scorer.md)

## Operational Documentation

- [Operations and Incident Response Runbook](docs/runbook.md): Operating guides, break-glass protocol, and identity revocation procedures.
- [Policy Guide and Risk Scoring Weights](docs/policy-guide.md): Policy authoring, Rego testing, and exemption lifecycles.
- [Threat Model and STRIDE Analysis](docs/threat-model.md): Trust boundaries, threat trees, and mitigations.
- [Release Verification Guide](docs/verification.md): Exact verification steps for releases and attestations.
- [3-Minute Demo Walkthrough Script](DEMO.md): Step-by-step presentation script and storyboard notes.

## Roadmap

- Q1 2027: Air-gapped private Sigstore deployment templates and offline TUF synchronization.
- Q2 2027: Native support for OpenVEX statement generation and signing in the CLI.
- Q3 2027: eBPF-assisted image integrity validation on container launch.

## Authors and Governance

- Author: BYTEAEGIS ([byteaegis.in](https://byteaegis.in))
- GitHub: BYTEGUARDIAN14 ([github.com/BYTEGUARDIAN14](https://github.com/BYTEGUARDIAN14))
- Docker Hub: mohamed1410 ([hub.docker.com/u/mohamed1410](https://hub.docker.com/u/mohamed1410))
- License: Apache License 2.0 (see [LICENSE](LICENSE))
