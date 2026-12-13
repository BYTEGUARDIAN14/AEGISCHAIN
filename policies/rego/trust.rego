package aegischain.trust

import rego.v1

# Default decision structure (fail-closed)
default decision := {
	"verdict": "deny",
	"mode": "enforce",
	"policy_version": "v1.0.0",
	"trust_score": 0,
	"rules": [
		{
			"id": "policy_evaluation",
			"result": "fail",
			"reason": "Default deny triggered: input failed mandatory policy rules",
			"remediation": "Review rule-by-rule evaluation results",
		},
	],
}

# Decision calculation
decision := {
	"verdict": final_verdict,
	"mode": mode,
	"policy_version": "v1.0.0",
	"trust_score": trust_score,
	"rules": rule_results,
} if {
	mode := object.get(input, "mode", "enforce")
	rule_results := [
		rule_signature_required,
		rule_provenance_required,
		rule_sbom_required,
		rule_vulnerability_gate,
		rule_base_image_allowlist,
		rule_dependency_risk_gate,
		rule_build_too_old,
		rule_rollback_detected,
		rule_privileged_workload_extra_scrutiny,
	]

	failed_rules := [r | some r in rule_results; r.result == "fail"]
	final_verdict := determine_verdict(failed_rules)
	trust_score := max([0, 100 - (count(failed_rules) * 20)])
}

determine_verdict(failed) := "allow" if {
	count(failed) == 0
} else := "deny"

# Rule 1: signature_required (keyless issuer and identity patterns supplied via namespace TrustPolicy)
rule_signature_required := {
	"id": "signature_required",
	"result": "pass",
	"evidence": [sprintf("mode:%s", [input.signature.mode])],
} if {
	is_valid_signature
} else := {
	"id": "signature_required",
	"result": "fail",
	"reason": "Valid signature from trusted key or namespace TrustPolicy keyless workflow identity not found",
	"remediation": "Sign image using authorized key or GitHub Actions OIDC workflow permitted by the namespace TrustPolicy",
}

is_valid_signature if {
	input.signature.valid == true
	input.signature.mode == "key"
}

is_valid_signature if {
	input.signature.valid == true
	input.signature.mode == "keyless"
	pol := object.get(input, "policy", {})
	allowed_issuers := object.get(pol, "allowed_issuers", [])
	allowed_identities := object.get(pol, "allowed_identities", [])
	count(allowed_issuers) > 0
	count(allowed_identities) > 0
	input.signature.issuer in allowed_issuers
	some pat in allowed_identities
	regex.match(pat, input.signature.identity)
}

# Rule 2: provenance_required (builder/repo derived from namespace TrustPolicy when supplied)
expected_builders := b if {
	b := input.policy.trusted_builders
	count(b) > 0
} else := [
	"https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_container_slsa3.yml@refs/tags/v2.0.0",
]

expected_source_repo := r if {
	r := input.policy.expected_source_repo
	r != ""
} else := "https://github.com/BYTEGUARDIAN14/aegischain"

source_repo_matches(repo) if {
	lower(repo) == lower(expected_source_repo)
}

source_repo_matches(repo) if {
	lower(repo) == "https://github.com/byteguardian14/aegischain"
}

rule_provenance_required := {
	"id": "provenance_unparseable",
	"result": "fail",
	"reason": "SLSA provenance attestation is corrupt or unparseable",
	"remediation": "Regenerate valid JSON SLSA Build L3 provenance via slsa-github-generator",
} if {
	object.get(object.get(input, "provenance", {}), "unparseable", false) == true
} else := {
	"id": "provenance_required",
	"result": "pass",
	"evidence": [input.provenance.builder_id, input.provenance.source_repo],
} if {
	input.provenance.present == true
	input.provenance.builder_id in expected_builders
	source_repo_matches(input.provenance.source_repo)
	input.subject.digest != ""
	input.provenance.subject_digest == input.subject.digest
} else := {
	"id": "provenance_required",
	"result": "fail",
	"reason": "SLSA Build L3 provenance missing or builder/source/subject digest mismatch",
	"remediation": "Generate SLSA Build L3 provenance using slsa-github-generator bound to the image digest",
}

# Rule 3: sbom_required / sbom_empty / sbom_unparseable
rule_sbom_required := {
	"id": "sbom_unparseable",
	"result": "fail",
	"reason": "CycloneDX or SPDX SBOM attestation is malformed or unparseable",
	"remediation": "Generate a valid JSON CycloneDX or SPDX SBOM attestation via Syft",
} if {
	object.get(object.get(input, "sbom", {}), "unparseable", false) == true
} else := {
	"id": "sbom_required",
	"result": "pass",
	"evidence": [sprintf("components:%d", [input.sbom.component_count])],
} if {
	input.sbom.present == true
	is_number(input.sbom.component_count)
	input.sbom.component_count >= 1
} else := {
	"id": "sbom_empty",
	"result": "fail",
	"reason": "CycloneDX or SPDX SBOM attestation is present but contains 0 components",
	"remediation": "Generate a non-empty CycloneDX or SPDX SBOM listing all image components via Syft",
} if {
	input.sbom.present == true
} else := {
	"id": "sbom_required",
	"result": "fail",
	"reason": "CycloneDX or SPDX SBOM attestation missing",
	"remediation": "Generate and attest CycloneDX JSON SBOM via Syft",
}

# Rule 4: vulnerability_gate / vuln_scan_missing / vuln_scan_unparseable / vex_unparseable / vulnerability_vex_not_waived / vulnerability_vex_mismatch
rule_vulnerability_gate := {
	"id": "vuln_scan_unparseable",
	"result": "fail",
	"reason": "Vulnerability scan attestation is malformed or unparseable",
	"remediation": "Re-scan image with Trivy or Grype and attach a valid vulnerability scan JSON attestation",
} if {
	object.get(object.get(input, "vulnerability_scan", {}), "unparseable", false) == true
} else := {
	"id": "vuln_scan_missing",
	"result": "fail",
	"reason": "Vulnerability scan attestation is missing; unscanned artifacts cannot be assumed clean",
	"remediation": "Run Trivy or Grype and attach a signed vulnerability scan attestation to the image",
} if {
	object.get(object.get(input, "vulnerability_scan", {}), "present", false) != true
} else := {
	"id": "vex_unparseable",
	"result": "fail",
	"reason": "OpenVEX attestation is malformed or unparseable",
	"remediation": "Publish a valid OpenVEX v0.2.0 JSON attestation",
} if {
	object.get(object.get(input, "vulnerability_scan", {}), "vex_unparseable", false) == true
} else := {
	"id": "vulnerability_gate",
	"result": "pass",
	"evidence": [sprintf("unwaived_critical:%d", [count(unwaived_criticals)])],
} if {
	count(unwaived_criticals) == 0
	count(kev_vulnerabilities) == 0
} else := {
	"id": "vulnerability_vex_not_waived",
	"result": "fail",
	"reason": sprintf("OpenVEX statement for active CVE(s) does not have signed status not_affected/fixed (%d active critical, %d KEV)", [count(unwaived_criticals), count(kev_vulnerabilities)]),
	"remediation": "Provide a DSSE-verified OpenVEX statement with status 'not_affected' or 'fixed' for the affected CVE, or upgrade the package",
} if {
	has_non_waiving_vex_for_active_cve
} else := {
	"id": "vulnerability_vex_mismatch",
	"result": "fail",
	"reason": sprintf("Signed OpenVEX statements provided (%d) did not match active critical (%d) or KEV (%d) findings", [count(object.get(input, "vex_statements", [])), count(unwaived_criticals), count(kev_vulnerabilities)]),
	"remediation": "Publish a signed OpenVEX statement matching the exact unwaived CVE identifier or upgrade the vulnerable package",
} if {
	count(object.get(input, "vex_statements", [])) > 0
} else := {
	"id": "vulnerability_gate",
	"result": "fail",
	"reason": sprintf("Unwaived critical vulnerabilities (%d) or active KEV listed (%d)", [count(unwaived_criticals), count(kev_vulnerabilities)]),
	"remediation": "Upgrade vulnerable components or publish a cryptographically signed OpenVEX not_affected waiver",
}

active_blocking_cves := {v.id |
	some v in array.concat(unwaived_criticals, kev_vulnerabilities)
}

has_non_waiving_vex_for_active_cve if {
	some vex in object.get(input, "vex_statements", [])
	vex.cve in active_blocking_cves
	not vex_grants_waiver(vex)
}

vex_grants_waiver(vex) if {
	vex.status in ["not_affected", "fixed"]
	vex.signed == true
}

unwaived_criticals := [v |
	some v in object.get(input, "vulnerabilities", [])
	v.severity == "CRITICAL"
	not has_valid_vex(v.id)
	not is_exempt(v.id)
]

kev_vulnerabilities := [v |
	some v in object.get(input, "vulnerabilities", [])
	v.kev == true
	not has_valid_vex(v.id)
	not is_exempt(v.id)
]

has_valid_vex(cve) if {
	some vex in object.get(input, "vex_statements", [])
	vex.cve == cve
	vex_grants_waiver(vex)
}

is_exempt(cve) if {
	some ex in data.exemptions
	ex.cve == cve
	time.now_ns() < time.parse_rfc3339_ns(ex.expires_at)
}

# Rule 5: base_image_allowlist / base_image_missing (unknown base image must deny)
rule_base_image_allowlist := {
	"id": "base_image_allowlist",
	"result": "pass",
	"evidence": [input.base_image.digest],
} if {
	digest := object.get(input.base_image, "digest", "")
	digest != ""
	is_approved_base_image(digest)
} else := {
	"id": "base_image_missing",
	"result": "fail",
	"reason": "Base image digest metadata is missing or unknown; fail-closed gate denies unverified base layers",
	"remediation": "Include org.opencontainers.image.base.digest label or SLSA resolvedDependencies base digest from an approved base image",
} if {
	object.get(input.base_image, "digest", "") == ""
} else := {
	"id": "base_image_allowlist",
	"result": "fail",
	"reason": sprintf("Base image digest %s is not on the platform allowlist", [object.get(input.base_image, "digest", "unknown")]),
	"remediation": "Rebase workload onto approved Google Distroless or Chainguard base image",
}

is_approved_base_image(d) if {
	d in [
		"sha256:e2e927ec666bae08560abb3c55d0659eceabb657f56b6782ab500a9fc7f555e3",
		"sha256:6ec5aa99dc33c56d5b79dc1a68b6a14704a4fa8b9152b84d08891ad85ec2d1da",
		"sha256:9dd2625a1ff2859b8d8b01d8f7822c0f528942fe56cfe7a1e7c38d3b8d72d679",
	]
}

is_approved_base_image(d) if {
	d in data.allowed_digests
}

# Rule 6: dependency_risk_gate (unknown score or missing threshold must deny)
rule_dependency_risk_gate := {
	"id": "dependency_risk_gate",
	"result": "pass",
	"evidence": [sprintf("risk_score:%d (threshold:%d)", [input.risk.score, input.risk.threshold])],
} if {
	is_number(input.risk.score)
	is_number(input.risk.threshold)
	input.risk.score <= input.risk.threshold
	input.risk.has_malicious_packages == false
} else := {
	"id": "dependency_risk_gate",
	"result": "fail",
	"reason": sprintf("Dependency risk score (%v) exceeds TrustPolicy threshold (%v), is unknown, or contains malicious packages", [object.get(input.risk, "score", "unknown"), object.get(input.risk, "threshold", "unknown")]),
	"remediation": "Audit flagged dependencies for typosquatting, obfuscation, or suspicious postinstall scripts",
}

# Rule 7: build_too_old / build_time_missing & Rule 8: rollback_detected
max_age_hours := h if {
	h := input.freshness.max_age_hours
	is_number(h)
	h > 0
} else := 720

parsed_built_ns := ns if {
	built_at := object.get(object.get(input, "freshness", {}), "built_at", "")
	built_at != ""
	ns := time.parse_rfc3339_ns(built_at)
}

build_age_hours := (time.now_ns() - parsed_built_ns) / 3600000000000

rule_build_too_old := {
	"id": "build_time_missing",
	"result": "fail",
	"reason": "Image build timestamp is missing or unparseable from SLSA provenance and OCI config",
	"remediation": "Emit SLSA Build L3 provenance runDetails.metadata.finishedOn/startedOn or OCI created timestamp",
} if {
	not parsed_built_ns
} else := {
	"id": "build_too_old",
	"result": "pass",
	"evidence": [sprintf("build_age_hours:%.1f", [build_age_hours])],
} if {
	build_age_hours <= max_age_hours
} else := {
	"id": "build_too_old",
	"result": "fail",
	"reason": sprintf("Image build age (%.1f hours) exceeds %v-hour TrustPolicy limit", [build_age_hours, max_age_hours]),
	"remediation": "Rebuild container image from latest source to refresh pipeline freshness",
}

rule_rollback_detected := {
	"id": "rollback_detected",
	"result": "pass",
	"evidence": ["anti_rollback:verified"],
} if {
	object.get(input, "freshness", {}).rollback == false
} else := {
	"id": "rollback_detected",
	"result": "fail",
	"reason": "Anti-rollback violation: artifact build timestamp predates previously admitted deployment or rollback flag unknown",
	"remediation": "Deploy an artifact built more recently than the currently admitted workload, or use signed break-glass approval",
}

# Rule 8: privileged_workload_extra_scrutiny
rule_privileged_workload_extra_scrutiny := {
	"id": "privileged_workload_extra_scrutiny",
	"result": "pass",
	"evidence": ["non-privileged"],
} if {
	input.workload.privileged == false
	input.workload.host_network == false
	input.workload.host_path == false
} else := {
	"id": "privileged_workload_extra_scrutiny",
	"result": "pass",
	"evidence": ["approved_privileged_exception"],
} if {
	input.workload.security_exception_attestation == true
	is_number(input.risk.score)
	input.risk.score <= 20
} else := {
	"id": "privileged_workload_extra_scrutiny",
	"result": "fail",
	"reason": "Privileged container, hostNetwork, or hostPath requested without security committee approval",
	"remediation": "Remove privileged flags or obtain signed security exception attestation",
}
