# AegisChain Release Verification Guide

Every command in this guide runs **exclusively from assets published on the GitHub Release page** (`https://github.com/BYTEGUARDIAN14/AEGISCHAIN/releases`), with no git clone or repository-local files required.

---

## 1. Trust Anchors

Official AegisChain release assets are signed with Sigstore keyless OIDC identity and attested by the SLSA Build Level 3 generic generator:

| Attribute | Expected Value |
|---|---|
| **GitHub Repository** | `BYTEGUARDIAN14/AEGISCHAIN` |
| **OIDC Issuer** | `https://token.actions.githubusercontent.com` |
| **Cosign Certificate Identity** | `https://github.com/BYTEGUARDIAN14/AEGISCHAIN/.github/workflows/release-slsa3.yml@refs/tags/${VERSION}` |
| **SLSA Builder ID** | `https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@refs/tags/v2.0.0` |

> **Release Asset Inventory Note**: `.github/workflows/release-slsa3.yml` publishes `aegischain-linux-amd64`, `aegischain-linux-arm64`, `aegischain-windows-amd64.exe`, `aegischain-cyclonedx.json`, their `.bundle` Sigstore bundles, `checksums.txt`, and `multiple.intoto.jsonl` directly to the GitHub Release page for tagged releases (`v*.*.*`). *(Note: `v0.1.0` predates attaching binary `.bundle` assets directly to the release page and carries `multiple.intoto.jsonl` on its Release page plus `release-binaries` workflow run artifacts.)*

---

## 2. Download GitHub Release Page Assets

Set `VERSION` to the release tag you are verifying (for example `v0.1.1` or `v1.0.0`):

```bash
VERSION="v1.0.0"
BASE_URL="https://github.com/BYTEGUARDIAN14/AEGISCHAIN/releases/download/${VERSION}"

curl -fsSLO "${BASE_URL}/aegischain-linux-amd64"
curl -fsSLO "${BASE_URL}/aegischain-linux-amd64.bundle"
curl -fsSLO "${BASE_URL}/aegischain-cyclonedx.json"
curl -fsSLO "${BASE_URL}/aegischain-cyclonedx.json.bundle"
curl -fsSLO "${BASE_URL}/checksums.txt"
curl -fsSLO "${BASE_URL}/multiple.intoto.jsonl"
```

---

## 3. Verify SHA-256 Checksums

Verify binary and SBOM checksums against the published `checksums.txt` asset:

```bash
sha256sum -c checksums.txt --ignore-missing
```

---

## 4. Verify Sigstore Keyless Signature & Transparency Bundle

Verify the downloaded binary and CycloneDX SBOM directly from their `.bundle` assets downloaded from the GitHub Release page:

```bash
cosign verify-blob \
  --bundle "aegischain-linux-amd64.bundle" \
  --certificate-identity "https://github.com/BYTEGUARDIAN14/AEGISCHAIN/.github/workflows/release-slsa3.yml@refs/tags/${VERSION}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  aegischain-linux-amd64
```

Verify the CycloneDX SBOM asset using its `.bundle`:

```bash
cosign verify-blob \
  --bundle "aegischain-cyclonedx.json.bundle" \
  --certificate-identity "https://github.com/BYTEGUARDIAN14/AEGISCHAIN/.github/workflows/release-slsa3.yml@refs/tags/${VERSION}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  aegischain-cyclonedx.json
```

Expected output for each asset:
```text
Verified OK
```

---

## 5. Verify SLSA Build Level 3 Provenance (`multiple.intoto.jsonl`)

Verify that the downloaded binaries and CycloneDX SBOM match the cryptographic subjects in the `multiple.intoto.jsonl` release asset and were built from the exact source tag by the SLSA Level 3 generator:

```bash
slsa-verifier verify-artifact \
  --provenance-path "multiple.intoto.jsonl" \
  --source-uri "github.com/BYTEGUARDIAN14/AEGISCHAIN" \
  --source-tag "${VERSION}" \
  --builder-id "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@refs/tags/v2.0.0" \
  aegischain-linux-amd64 aegischain-cyclonedx.json
```

Expected output:
```text
Verified signature against tlog entry index ...
Verified build using builder "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@refs/tags/v2.0.0" at commit ...
PASSED: SLSA verification passed
```

### Verifying `v0.1.0` SLSA Provenance Subject Hashes

For `v0.1.0`, `multiple.intoto.jsonl` is published directly at `https://github.com/BYTEGUARDIAN14/AEGISCHAIN/releases/download/v0.1.0/multiple.intoto.jsonl`. After downloading the `aegischain-linux-amd64` binary from the `v0.1.0` run artifacts (or verifying a locally downloaded copy), verify it solely with `multiple.intoto.jsonl`:

```bash
curl -fsSLO "https://github.com/BYTEGUARDIAN14/AEGISCHAIN/releases/download/v0.1.0/multiple.intoto.jsonl"
slsa-verifier verify-artifact \
  --provenance-path "multiple.intoto.jsonl" \
  --source-uri "github.com/BYTEGUARDIAN14/AEGISCHAIN" \
  --source-tag "v0.1.0" \
  --builder-id "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@refs/tags/v2.0.0" \
  aegischain-linux-amd64
```

---

## 6. Inspecting Reproducible Binary Decision Ledgers

Once `aegischain-linux-amd64` has been cryptographically verified above, inspect exported admission decision ledgers offline:

```bash
chmod +x aegischain-linux-amd64
./aegischain-linux-amd64 ledger verify --ledger ledger.jsonl
```
