package aegischain.trust_test

import data.aegischain.trust
import rego.v1

rfc3339_from_ns(ns) := sprintf("%04d-%02d-%02dT%02d:%02d:%02dZ", [d[0], d[1], d[2], c[0], c[1], c[2]]) if {
	d := time.date(ns)
	c := time.clock(ns)
}

recent_built_at := rfc3339_from_ns(time.now_ns() - (3600 * 1000000000))

stale_built_at := rfc3339_from_ns(time.now_ns() - ((40 * 24) * (3600 * 1000000000)))

base_input := {
	"mode": "enforce",
	"policy": {
		"allowed_issuers": ["https://token.actions.githubusercontent.com"],
		"allowed_identities": ["^https://github\\.com/BYTEGUARDIAN14/AEGISCHAIN/\\.github/workflows/(reusable-secure-pipeline|sample-app-release)\\.yml@refs/heads/main$"],
	},
	"subject": {
		"image": "localhost:5001/sample-app:v1.0.0",
		"digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
	},
	"signature": {
		"valid": true,
		"mode": "keyless",
		"issuer": "https://token.actions.githubusercontent.com",
		"identity": "https://github.com/BYTEGUARDIAN14/AEGISCHAIN/.github/workflows/reusable-secure-pipeline.yml@refs/heads/main",
	},
	"provenance": {
		"present": true,
		"builder_id": "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_container_slsa3.yml@refs/tags/v2.0.0",
		"source_repo": "https://github.com/BYTEGUARDIAN14/aegischain",
		"subject_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
	},
	"sbom": {
		"present": true,
		"component_count": 42,
		"unparseable": false,
	},
	"vulnerability_scan": {
		"present": true,
		"unparseable": false,
	},
	"vulnerabilities": [],
	"base_image": {
		"digest": "sha256:e2e927ec666bae08560abb3c55d0659eceabb657f56b6782ab500a9fc7f555e3",
	},
	"risk": {
		"score": 15,
		"threshold": 65,
		"has_malicious_packages": false,
	},
	"freshness": {
		"built_at": recent_built_at,
		"max_age_hours": 720,
		"rollback": false,
	},
	"workload": {
		"privileged": false,
		"host_network": false,
		"host_path": false,
	},
}

test_all_rules_pass_on_clean_input if {
	res := trust.decision with input as base_input
	res.verdict == "allow"
	res.trust_score == 100
}

test_rule_1_signature_missing if {
	inp := object.union(base_input, {
		"signature": {
			"valid": false,
			"mode": "keyless",
			"issuer": "https://token.actions.githubusercontent.com",
			"identity": "none",
		},
	})
	res := trust.decision with input as inp
	res.verdict == "deny"
}

test_rule_1_wrong_identity if {
	inp := object.union(base_input, {
		"signature": {
			"valid": true,
			"mode": "keyless",
			"issuer": "https://token.actions.githubusercontent.com",
			"identity": "https://github.com/BYTEGUARDIAN14/AEGISCHAIN/.github/workflows/other.yml@refs/heads/feature",
		},
	})
	res := trust.decision with input as inp
	res.verdict == "deny"
}

test_rule_1_empty_policy_identity_fails_closed if {
	inp := object.union(base_input, {
		"policy": {
			"allowed_issuers": [],
			"allowed_identities": [],
		},
	})
	res := trust.decision with input as inp
	res.verdict == "deny"
}

test_rule_2_provenance_builder_mismatch if {
	inp := object.union(base_input, {
		"provenance": {
			"present": true,
			"builder_id": "https://github.com/untrusted/builder",
			"source_repo": "https://github.com/BYTEGUARDIAN14/aegischain",
			"subject_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
		},
	})
	res := trust.decision with input as inp
	res.verdict == "deny"
}

test_rule_2_provenance_digest_mismatch if {
	inp := object.union(base_input, {
		"provenance": {
			"present": true,
			"builder_id": "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_container_slsa3.yml@refs/tags/v2.0.0",
			"source_repo": "https://github.com/BYTEGUARDIAN14/aegischain",
			"subject_digest": "sha256:different",
		},
	})
	res := trust.decision with input as inp
	res.verdict == "deny"
}

test_rule_3_sbom_missing if {
	inp := object.union(base_input, {
		"sbom": {
			"present": false,
			"component_count": 0,
		},
	})
	res := trust.decision with input as inp
	res.verdict == "deny"
}

test_rule_3_sbom_empty_distinct_rule if {
	inp := object.union(base_input, {
		"sbom": {
			"present": true,
			"component_count": 0,
		},
	})
	res := trust.decision with input as inp
	res.verdict == "deny"
	some r in res.rules
	r.id == "sbom_empty"
	r.result == "fail"
}

test_rule_3_sbom_unparseable_distinct_rule if {
	inp := object.union(base_input, {
		"sbom": {
			"present": true,
			"component_count": 0,
			"unparseable": true,
		},
	})
	res := trust.decision with input as inp
	res.verdict == "deny"
	some r in res.rules
	r.id == "sbom_unparseable"
	r.result == "fail"
}

test_rule_4_vuln_scan_missing_distinct_rule if {
	inp := object.union(base_input, {
		"vulnerability_scan": {
			"present": false,
			"unparseable": false,
		},
	})
	res := trust.decision with input as inp
	res.verdict == "deny"
	some r in res.rules
	r.id == "vuln_scan_missing"
	r.result == "fail"
}

test_rule_4_vuln_scan_unparseable_distinct_rule if {
	inp := object.union(base_input, {
		"vulnerability_scan": {
			"present": true,
			"unparseable": true,
		},
	})
	res := trust.decision with input as inp
	res.verdict == "deny"
	some r in res.rules
	r.id == "vuln_scan_unparseable"
	r.result == "fail"
}

test_rule_4_vulnerability_critical_blocks if {
	inp := object.union(base_input, {
		"vulnerabilities": [{"id": "CVE-2026-1234", "severity": "CRITICAL", "kev": false}],
	})
	res := trust.decision with input as inp
	res.verdict == "deny"
}

test_rule_4_critical_admitted_with_valid_vex if {
	inp := object.union(base_input, {
		"vulnerabilities": [{"id": "CVE-2026-1234", "severity": "CRITICAL", "kev": false}],
		"vex_statements": [{"cve": "CVE-2026-1234", "status": "not_affected", "signed": true}],
	})
	res := trust.decision with input as inp
	res.verdict == "allow"
}

test_rule_4_vex_affected_does_not_waive if {
	inp := object.union(base_input, {
		"vulnerabilities": [{"id": "CVE-2026-1234", "severity": "CRITICAL", "kev": false}],
		"vex_statements": [{"cve": "CVE-2026-1234", "status": "affected", "signed": true}],
	})
	res := trust.decision with input as inp
	res.verdict == "deny"
	some r in res.rules
	r.id == "vulnerability_vex_not_waived"
	r.result == "fail"
}

test_rule_4_vex_unsigned_does_not_waive if {
	inp := object.union(base_input, {
		"vulnerabilities": [{"id": "CVE-2026-1234", "severity": "CRITICAL", "kev": false}],
		"vex_statements": [{"cve": "CVE-2026-1234", "status": "not_affected", "signed": false}],
	})
	res := trust.decision with input as inp
	res.verdict == "deny"
	some r in res.rules
	r.id == "vulnerability_vex_not_waived"
	r.result == "fail"
}

test_rule_4_vex_for_different_cve_distinct_rule if {
	inp := object.union(base_input, {
		"vulnerabilities": [{"id": "CVE-2026-1234", "severity": "CRITICAL", "kev": false}],
		"vex_statements": [{"cve": "CVE-2026-9999", "status": "not_affected", "signed": true}],
	})
	res := trust.decision with input as inp
	res.verdict == "deny"
	some r in res.rules
	r.id == "vulnerability_vex_mismatch"
	r.result == "fail"
}

test_rule_4_kev_blocks_without_vex if {
	inp := object.union(base_input, {
		"vulnerabilities": [{"id": "CVE-2026-5555", "severity": "HIGH", "kev": true}],
	})
	res := trust.decision with input as inp
	res.verdict == "deny"
}

test_rule_5_base_image_swap_denied if {
	inp := object.union(base_input, {
		"base_image": {"digest": "sha256:unapproved_base_image_digest"},
	})
	res := trust.decision with input as inp
	res.verdict == "deny"
}

test_rule_5_base_image_missing_distinct_rule if {
	inp := object.union(base_input, {
		"base_image": {"digest": ""},
	})
	res := trust.decision with input as inp
	res.verdict == "deny"
	some r in res.rules
	r.id == "base_image_missing"
	r.result == "fail"
}

test_rule_6_dependency_risk_score_exceeded if {
	inp := object.union(base_input, {
		"risk": {
			"score": 85,
			"threshold": 65,
			"has_malicious_packages": false,
		},
	})
	res := trust.decision with input as inp
	res.verdict == "deny"
}

test_rule_6_malicious_dependency_hard_gate if {
	inp := object.union(base_input, {
		"risk": {
			"score": 20,
			"threshold": 65,
			"has_malicious_packages": true,
		},
	})
	res := trust.decision with input as inp
	res.verdict == "deny"
}

test_rule_7_build_too_old_distinct_rule if {
	inp := object.union(base_input, {
		"freshness": {
			"built_at": stale_built_at,
			"max_age_hours": 720,
			"rollback": false,
		},
	})
	res := trust.decision with input as inp
	res.verdict == "deny"
	some r in res.rules
	r.id == "build_too_old"
	r.result == "fail"
}

test_rule_8_rollback_detected_distinct_rule if {
	inp := object.union(base_input, {
		"freshness": {
			"built_at": recent_built_at,
			"max_age_hours": 720,
			"rollback": true,
		},
	})
	res := trust.decision with input as inp
	res.verdict == "deny"
	some r in res.rules
	r.id == "rollback_detected"
	r.result == "fail"
}

test_rule_7_build_time_missing_distinct_rule if {
	inp := object.union(base_input, {
		"freshness": {
			"built_at": "",
			"rollback": false,
		},
	})
	res := trust.decision with input as inp
	res.verdict == "deny"
	some r in res.rules
	r.id == "build_time_missing"
	r.result == "fail"
}

test_rule_8_privileged_workload_without_approval_denied if {
	inp := object.union(base_input, {
		"workload": {
			"privileged": true,
			"host_network": false,
			"host_path": false,
		},
	})
	res := trust.decision with input as inp
	res.verdict == "deny"
}

test_rule_8_privileged_workload_with_approval_allowed if {
	inp := object.union(base_input, {
		"workload": {
			"privileged": true,
			"host_network": false,
			"host_path": false,
			"security_exception_attestation": true,
		},
		"risk": {
			"score": 10,
			"threshold": 65,
			"has_malicious_packages": false,
		},
	})
	res := trust.decision with input as inp
	res.verdict == "allow"
}
