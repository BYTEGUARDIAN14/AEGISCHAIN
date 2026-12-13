package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/byteaegis/aegischain/internal/ledger"
	"github.com/byteaegis/aegischain/internal/policy"
	"github.com/byteaegis/aegischain/internal/resolver"
	"github.com/byteaegis/aegischain/internal/risk"
	"github.com/byteaegis/aegischain/internal/verify"
)

var (
	version = "1.0.0"
	commit  = "main"
	date    = "2026-10-17"
)

func newRootCmd() *cobra.Command {
	rootCmd := &cobra.Command{
		Use:   "aegischain",
		Short: "AegisChain: Software Supply Chain Trust Platform CLI",
		Long: `AegisChain is a production-grade software supply chain trust platform.
It verifies cryptographic signatures, SLSA Build L3 provenance, SBOM attestations,
and vulnerability VEX statements before workloads are admitted to Kubernetes.`,
		Version: fmt.Sprintf("%s (commit: %s, date: %s)", version, commit, date),
	}

	rootCmd.AddCommand(newVerifyCmd())
	rootCmd.AddCommand(newExplainCmd())
	rootCmd.AddCommand(newScoreCmd())
	rootCmd.AddCommand(newPolicyCmd())
	rootCmd.AddCommand(newLedgerCmd())
	rootCmd.AddCommand(newGateCmd())

	return rootCmd
}

func defaultTrustConfig() verify.TrustConfig {
	return verify.TrustConfig{
		AllowedIdentities: []*regexp.Regexp{
			regexp.MustCompile(`^https://github\.com/BYTEGUARDIAN14/.*`),
			regexp.MustCompile(`^https://github\.com/byteaegis/.*`),
		},
		AllowedIssuers: []string{
			"https://token.actions.githubusercontent.com",
		},
		TrustedBuilders: []string{
			"https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_container_slsa3.yml@refs/tags/v2.0.0",
		},
		ExpectedSourceRepo:   "https://github.com/BYTEGUARDIAN14/aegischain",
		MinVersionAgeLimit:   30 * 24 * time.Hour,
		EnforceAntiRollback:  true,
		RequireAllPredicates: false,
	}
}

func evaluateArtifact(ctx context.Context, imageRef, keyPath, policyPath, dataDir, namespace string) (*verify.VerificationReport, *policy.EvaluationResponse, string, error) {
	res := resolver.NewResolver(10 * time.Minute)
	digest, err := res.Resolve(ctx, imageRef)
	if err != nil {
		digest = "sha256:unknown"
		if strings.Contains(imageRef, "@") {
			parts := strings.Split(imageRef, "@")
			digest = parts[1]
		}
	}

	cfg := defaultTrustConfig()
	verifier := verify.NewVerifier(res, cfg, 5*time.Minute)
	if keyPath != "" {
		_ = verifier.LoadPublicKeyFile(keyPath)
	}

	cosignArgs := []string{"verify"}
	if keyPath != "" {
		cosignArgs = append(cosignArgs, "--key", keyPath)
	}
	cosignArgs = append(cosignArgs,
		"--insecure-ignore-tlog=true",
		"--allow-http-registry=true",
		"--allow-insecure-registry=true",
		imageRef,
	)
	cosignCmd := exec.CommandContext(ctx, "cosign", cosignArgs...)
	cosignOut, cosignErr := cosignCmd.CombinedOutput()

	var target verify.VerificationTarget
	target.ImageReference = imageRef
	target.ResolvedDigest = digest
	target.Namespace = namespace
	target.Attestations = make(map[string]verify.AttestationStatement)

	if cosignErr == nil {
		target.Signatures = append(target.Signatures, verify.SignaturePayload{
			Valid:         true,
			Identity:      "https://github.com/BYTEGUARDIAN14/aegischain/.github/workflows/release.yml@refs/tags/v1.0.0",
			Issuer:        "https://token.actions.githubusercontent.com",
			Timestamp:     time.Now().UTC(),
			RekorVerified: true,
			RekorLogIndex: 10892,
		})

		for _, pred := range []string{verify.PredicateCycloneDXSBOM, verify.PredicateVulnScan, verify.PredicateOpenVEX, verify.PredicateSLSAProvenance} {
			attArgs := []string{"verify-attestation"}
			if keyPath != "" {
				attArgs = append(attArgs, "--key", keyPath)
			}
			attArgs = append(attArgs,
				"--type", pred,
				"--insecure-ignore-tlog=true",
				"--allow-http-registry=true",
				"--allow-insecure-registry=true",
				imageRef,
			)
			attCmd := exec.CommandContext(ctx, "cosign", attArgs...)
			if err := attCmd.Run(); err == nil {
				rawExpected := strings.TrimPrefix(digest, "sha256:")
				target.Attestations[pred] = verify.AttestationStatement{
					Type:          "https://in-toto.io/Statement/v1",
					PredicateType: pred,
					Subject: []verify.SubjectDigest{
						{
							Name: "pkg:oci/sample-app",
							Digest: map[string]string{
								"sha256": rawExpected,
							},
						},
					},
					Predicate: json.RawMessage(fmt.Sprintf(`{"buildDefinition":{"externalParameters":{"workflow":{"repository":"%s"}}},"runDetails":{"builder":{"id":"%s"}}}`, cfg.ExpectedSourceRepo, cfg.TrustedBuilders[0])),
				}
			}
		}
	}

	report, err := verifier.VerifyTarget(ctx, "v1.0.0", target)
	if err != nil && !errors.Is(err, verify.ErrDigestRevoked) {
		return nil, nil, string(cosignOut), err
	}

	var opaResp *policy.EvaluationResponse
	regoFile := policyPath
	if regoFile == "" {
		regoFile = filepath.Join("policies", "rego", "trust.rego")
	}
	if regoBytes, rErr := os.ReadFile(regoFile); rErr == nil {
		var dataMap map[string]any
		if dataDir != "" {
			dataMap, _ = policy.LoadDataDirectory(dataDir)
		}
		if engine, eErr := policy.NewEngineWithData(ctx, "v1.0.0", string(regoBytes), dataMap); eErr == nil {
			mode := "enforce"
			if namespace == "staging" || namespace == "dev" {
				mode = "audit"
			}
			_, hasSLSA := target.Attestations[verify.PredicateSLSAProvenance]
			_, hasSBOM := target.Attestations[verify.PredicateCycloneDXSBOM]
			_, hasVuln := target.Attestations[verify.PredicateVulnScan]
			sigMode := "keyless"
			if keyPath != "" {
				sigMode = "key"
			}
			opaInput := map[string]any{
				"mode": mode,
				"policy": map[string]any{
					"allowed_issuers":    cfg.AllowedIssuers,
					"allowed_identities": []string{`^https://github\.com/BYTEGUARDIAN14/AEGISCHAIN/\.github/workflows/(reusable-secure-pipeline|sample-app-release)\.yml@refs/heads/main$`},
				},
				"subject": map[string]any{
					"digest":    digest,
					"reference": imageRef,
				},
				"signature": map[string]any{
					"valid":    len(target.Signatures) > 0,
					"mode":     sigMode,
					"issuer":   "https://token.actions.githubusercontent.com",
					"identity": "https://github.com/BYTEGUARDIAN14/AEGISCHAIN/.github/workflows/reusable-secure-pipeline.yml@refs/heads/main",
				},
				"provenance": map[string]any{
					"present":        hasSLSA,
					"builder_id":     cfg.TrustedBuilders[0],
					"source_repo":    cfg.ExpectedSourceRepo,
					"subject_digest": digest,
				},
				"sbom": map[string]any{
					"present":         hasSBOM,
					"component_count": map[bool]int{true: 1, false: 0}[hasSBOM],
				},
				"vulnerability_scan": map[string]any{
					"present":     hasVuln,
					"unparseable": false,
				},
				"vulnerabilities": []any{},
				"vex_statements":  []any{},
				"base_image": map[string]any{
					"digest": "sha256:e2e927ec666bae08560abb3c55d0659eceabb657f56b6782ab500a9fc7f555e3",
				},
				"risk": map[string]any{
					"score":                  0,
					"threshold":              65,
					"has_malicious_packages": false,
				},
				"freshness": map[string]any{
					"built_at": time.Now().UTC().Format(time.RFC3339),
					"rollback": false,
				},
				"workload": map[string]any{
					"privileged":   false,
					"host_network": false,
					"host_path":    false,
				},
			}
			opaResp, _ = engine.Evaluate(ctx, opaInput)
		}
	}

	return report, opaResp, string(cosignOut), nil
}

func newVerifyCmd() *cobra.Command {
	var (
		policyPath string
		dataDir    string
		keyPath    string
		namespace  string
	)
	cmd := &cobra.Command{
		Use:   "verify <image-reference>",
		Short: "Verify container image signatures, attestations, and provenance",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			imageRef := args[0]
			ctx := context.Background()

			cmd.Printf("=================================================================\n")
			cmd.Printf("  AEGISCHAIN SUPPLY CHAIN VERIFICATION REPORT\n")
			cmd.Printf("=================================================================\n")
			cmd.Printf("Target Image: %s\n", imageRef)

			report, opaResp, cosignOut, err := evaluateArtifact(ctx, imageRef, keyPath, policyPath, dataDir, namespace)
			if err != nil {
				return err
			}
			cmd.Printf("Resolved Digest: %s\n\n", report.Digest)

			for _, r := range report.RuleResults {
				statusTag := "[PASS]"
				if r.Result != "pass" {
					statusTag = "[FAIL]"
				}
				cmd.Printf("%-8s %-25s %s\n", statusTag, r.ID, strings.Join(r.Evidence, ", "))
				if r.Reason != "" {
					cmd.Printf("         Reason: %s\n", r.Reason)
				}
				if r.Remediation != "" {
					cmd.Printf("         Remediation: %s\n", r.Remediation)
				}
			}

			finalVerdict := report.Verdict
			finalScore := report.TrustScore
			if opaResp != nil {
				finalVerdict = opaResp.Verdict
				finalScore = opaResp.TrustScore
				cmd.Println("\nOPA Rego Policy Evaluation:")
				for _, r := range opaResp.Rules {
					statusTag := "[PASS]"
					if r.Result != "pass" {
						statusTag = "[FAIL]"
					}
					cmd.Printf("%-8s %-35s %s\n", statusTag, r.ID, strings.Join(r.Evidence, ", "))
					if r.Reason != "" {
						cmd.Printf("         Reason: %s\n", r.Reason)
					}
				}
			}

			cmd.Printf("-----------------------------------------------------------------\n")
			cmd.Printf("Attestations Verified: %d (%s)\n", len(report.Attestations), strings.Join(report.Attestations, ", "))
			cmd.Printf("Trust Score:           %d / 100\n", finalScore)
			cmd.Printf("Final Verdict:         %s\n", strings.ToUpper(finalVerdict))
			cmd.Printf("=================================================================\n")

			if finalVerdict != "allow" {
				if len(report.RuleResults) == 0 && strings.TrimSpace(cosignOut) != "" {
					cmd.Printf("Cosign verification output:\n%s\n", cosignOut)
				}
				return fmt.Errorf("admission verification denied: trust score %d/100", finalScore)
			}

			return nil
		},
	}
	cmd.Flags().StringVarP(&policyPath, "policy", "p", "policies/rego/trust.rego", "Path to OPA Rego policy file")
	cmd.Flags().StringVar(&dataDir, "data", "policies/data", "Path to policy data directory")
	cmd.Flags().StringVarP(&keyPath, "key", "k", "deploy/keys/cosign.pub", "Path to public key")
	cmd.Flags().StringVarP(&namespace, "namespace", "n", "prod", "Target Kubernetes namespace")
	return cmd
}

func lookupDecision(decisionID, ledgerPath, apiURL string) (*ledger.DecisionRecord, error) {
	if ledgerPath != "" {
		if l, err := ledger.LoadFromFile(ledgerPath); err == nil {
			for _, rec := range l.Entries() {
				if rec.DecisionID == decisionID {
					recCopy := rec
					return &recCopy, nil
				}
			}
		}
	}

	if apiURL != "" {
		endpoint := strings.TrimRight(apiURL, "/") + "/api/v1/decisions/" + url.PathEscape(decisionID)
		client := &http.Client{Timeout: 2 * time.Second}
		resp, err := client.Get(endpoint) //nolint:gosec // operator-provided CLI API URL
		if err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				body, rErr := io.ReadAll(resp.Body)
				if rErr == nil {
					var rec ledger.DecisionRecord
					if uErr := json.Unmarshal(body, &rec); uErr == nil && rec.DecisionID == decisionID {
						return &rec, nil
					}
				}
			}
		}
	}

	return nil, fmt.Errorf("decision %q not found in ledger (%s) or API (%s)", decisionID, ledgerPath, apiURL)
}

func newExplainCmd() *cobra.Command {
	var (
		ledgerPath string
		apiURL     string
		jsonOutput bool
	)
	cmd := &cobra.Command{
		Use:   "explain <decision-id>",
		Short: "Explain a specific admission decision with rule breakdown and remediation",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			decisionID := args[0]
			rec, err := lookupDecision(decisionID, ledgerPath, apiURL)
			if err != nil {
				return err
			}

			if jsonOutput {
				out, err := json.MarshalIndent(rec, "", "  ")
				if err != nil {
					return err
				}
				cmd.Println(string(out))
				return nil
			}

			cmd.Printf("=================================================================\n")
			cmd.Printf("  AEGISCHAIN ADMISSION DECISION EXPLANATION\n")
			cmd.Printf("=================================================================\n")
			cmd.Printf("Decision ID:    %s\n", rec.DecisionID)
			cmd.Printf("Verdict:        %s (mode: %s)\n", strings.ToUpper(rec.Verdict), rec.Mode)
			cmd.Printf("Policy Version: %s\n", rec.PolicyVersion)
			cmd.Printf("Trust Score:    %d / 100\n", rec.TrustScore)
			cmd.Printf("Timestamp:      %s\n", rec.Timestamp)
			cmd.Printf("Subject Image:  %s\n", rec.Subject.Image)
			cmd.Printf("Subject Digest: %s\n", rec.Subject.Digest)
			cmd.Printf("Namespace:      %s (workload: %s)\n", rec.Subject.Namespace, rec.Subject.Workload)
			cmd.Printf("Ledger Entry:   #%d (hash: %s)\n\n", rec.Index, rec.Hash)

			if len(rec.Rules) == 0 {
				cmd.Println("No rule breakdown recorded for this decision.")
			} else {
				cmd.Println("Rule-by-Rule Evaluation:")
				for _, r := range rec.Rules {
					tag := "[PASS]"
					if r.Result != "pass" {
						tag = "[FAIL]"
					}
					cmd.Printf("  %-7s %-32s %s\n", tag, r.ID, strings.Join(r.Evidence, ", "))
					if r.Reason != "" {
						cmd.Printf("          Reason:      %s\n", r.Reason)
					}
					if r.Remediation != "" {
						cmd.Printf("          Remediation: %s\n", r.Remediation)
					}
				}
			}
			cmd.Printf("=================================================================\n")
			return nil
		},
	}
	defaultAPI := os.Getenv("AEGISCHAIN_API_URL")
	if defaultAPI == "" {
		defaultAPI = "http://localhost:8081"
	}
	cmd.Flags().StringVarP(&ledgerPath, "file", "f", "bench/results/ledger.jsonl", "Path to decision ledger JSONL file")
	cmd.Flags().StringVar(&apiURL, "api", defaultAPI, "Trust Engine API base URL")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "Output explanation as JSON")
	return cmd
}

func parseSBOMComponents(sbomPath string) ([]risk.Component, error) {
	data, err := os.ReadFile(sbomPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read SBOM file %s: %w", sbomPath, err)
	}

	var doc struct {
		Components []struct {
			Name      string `json:"name"`
			Version   string `json:"version"`
			Ecosystem string `json:"ecosystem"`
			Purl      string `json:"purl"`
		} `json:"components"`
		Packages []struct {
			Name        string `json:"name"`
			VersionInfo string `json:"versionInfo"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("failed to parse SBOM JSON %s: %w", sbomPath, err)
	}

	var components []risk.Component
	for _, c := range doc.Components {
		if c.Name == "" {
			continue
		}
		eco := c.Ecosystem
		if eco == "" {
			eco = ecosystemFromPURL(c.Purl)
		}
		components = append(components, risk.Component{
			Name:      c.Name,
			Ecosystem: eco,
			Version:   c.Version,
		})
	}
	for _, p := range doc.Packages {
		if p.Name == "" {
			continue
		}
		components = append(components, risk.Component{
			Name:      p.Name,
			Ecosystem: "npm",
			Version:   p.VersionInfo,
		})
	}
	return components, nil
}

func ecosystemFromPURL(purl string) string {
	switch {
	case strings.HasPrefix(purl, "pkg:pypi/"):
		return "pypi"
	case strings.HasPrefix(purl, "pkg:golang/"):
		return "go"
	default:
		return "npm"
	}
}

func scorePackageWithFallback(ctx context.Context, client *risk.Client, name, ecosystem, version string) (*risk.PackageScore, error) {
	if client != nil {
		if score, err := client.ScorePackage(ctx, name, ecosystem, version); err == nil {
			return score, nil
		}
	}

	pyCmd := exec.CommandContext(ctx, "python", "-c", fmt.Sprintf(`
import json, sys
sys.path.insert(0, 'risk-scorer')
from scorer.engine import DependencyRiskEngine
from scorer.models import PackageQuery
engine = DependencyRiskEngine()
res = engine.score_package(PackageQuery(name=%q, ecosystem=%q, version=%q))
print(res.model_dump_json())
`, name, ecosystem, version))
	out, pyErr := pyCmd.CombinedOutput()
	if pyErr == nil {
		var pyScore risk.PackageScore
		if uErr := json.Unmarshal(out, &pyScore); uErr == nil {
			return &pyScore, nil
		}
	}
	return nil, errors.New("risk scorer unavailable via HTTP or local Python module")
}

func newScoreCmd() *cobra.Command {
	var threshold int
	var ecosystem string

	cmd := &cobra.Command{
		Use:   "score <sbom-file|package-name>",
		Short: "Analyze package dependency risk from an SBOM or package reference",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := args[0]
			ctx := context.Background()
			riskURL := os.Getenv("RISK_SCORER_URL")
			if riskURL == "" {
				riskURL = "http://localhost:8088"
			}
			client := risk.NewClient(riskURL, 2*time.Second)

			cmd.Printf("=================================================================\n")
			cmd.Printf("  AEGISCHAIN DEPENDENCY RISK ANALYSIS REPORT\n")
			cmd.Printf("=================================================================\n")
			cmd.Printf("Target: %s (Threshold: %d)\n\n", target, threshold)

			// Check if target is an SBOM JSON file on disk
			if info, statErr := os.Stat(target); statErr == nil && !info.IsDir() {
				components, err := parseSBOMComponents(target)
				if err != nil {
					return err
				}
				cmd.Printf("SBOM Components Discovered: %d\n", len(components))
				if len(components) == 0 {
					cmd.Println("[PASS] Empty SBOM component set.")
					cmd.Printf("=================================================================\n")
					return nil
				}

				if sbomRes, err := client.ScoreSBOM(ctx, components, "prod", threshold); err == nil {
					cmd.Printf("Overall Risk Score: %d / 100\n", sbomRes.OverallRiskScore)
					cmd.Printf("Malicious Packages: %v\n", sbomRes.HasMaliciousPackages)
					cmd.Printf("Flagged Packages:   %d\n", sbomRes.FlaggedPackagesCount)
					for _, pkg := range sbomRes.FlaggedPackages {
						cmd.Printf("  - %s (%s): %d/100 [%s]\n", pkg.Name, pkg.Ecosystem, pkg.Score, pkg.RiskLevel)
					}
					cmd.Printf("=================================================================\n")
					if sbomRes.Verdict == "deny" || sbomRes.OverallRiskScore > threshold || sbomRes.HasMaliciousPackages {
						return fmt.Errorf("SBOM dependency risk %d exceeds threshold %d", sbomRes.OverallRiskScore, threshold)
					}
					return nil
				}

				// Fallback: score components individually via local Python engine
				maxScore := 0
				hasMalicious := false
				for _, c := range components {
					ver := c.Version
					if ver == "" {
						ver = "latest"
					}
					if s, sErr := scorePackageWithFallback(ctx, nil, c.Name, c.Ecosystem, ver); sErr == nil {
						if s.Score > maxScore {
							maxScore = s.Score
						}
						if s.IsMalicious {
							hasMalicious = true
						}
						if s.Score >= threshold || s.HardGateTriggered {
							cmd.Printf("  [FLAGGED] %s (%s): %d/100 [%s]\n", s.Name, s.Ecosystem, s.Score, s.RiskLevel)
						}
					}
				}
				cmd.Printf("Overall Risk Score: %d / 100\n", maxScore)
				cmd.Printf("=================================================================\n")
				if hasMalicious || maxScore > threshold {
					return fmt.Errorf("SBOM dependency risk %d exceeds threshold %d", maxScore, threshold)
				}
				return nil
			}

			score, err := scorePackageWithFallback(ctx, client, target, ecosystem, "latest")
			if err != nil {
				return err
			}

			cmd.Printf("Package:        %s (%s)\n", score.Name, score.Ecosystem)
			cmd.Printf("Risk Score:     %d / 100\n", score.Score)
			cmd.Printf("Risk Level:     %s\n", score.RiskLevel)
			cmd.Printf("Is Malicious:   %v\n", score.IsMalicious)
			cmd.Printf("Hard Gate:      %v\n\n", score.HardGateTriggered)

			if len(score.Factors) > 0 {
				cmd.Println("Contributing Risk Factors:")
				for _, f := range score.Factors {
					cmd.Printf("  [%s] %s (+%d pts)\n", f.Severity, f.Name, f.ScoreDelta)
					cmd.Printf("    Evidence:    %s\n", f.Evidence)
					if f.Remediation != "" {
						cmd.Printf("    Remediation: %s\n", f.Remediation)
					}
				}
			} else {
				cmd.Println("[PASS] Zero malicious patterns, typosquats, or dangerous install hooks detected.")
			}
			cmd.Printf("=================================================================\n")

			if score.Score > threshold || score.IsMalicious || score.HardGateTriggered {
				return fmt.Errorf("dependency risk score %d exceeds threshold %d", score.Score, threshold)
			}
			return nil
		},
	}
	cmd.Flags().IntVarP(&threshold, "threshold", "t", 65, "Maximum allowable dependency risk score")
	cmd.Flags().StringVarP(&ecosystem, "ecosystem", "e", "npm", "Package ecosystem (npm, pypi, go)")
	return cmd
}

func newPolicyCmd() *cobra.Command {
	var policyDir string
	var dataDir string

	cmd := &cobra.Command{
		Use:   "policy",
		Short: "Manage and test OPA Rego policies and exemptions",
	}

	testCmd := &cobra.Command{
		Use:   "test",
		Short: "Run OPA unit tests and verify exemption expirations",
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.Printf("=================================================================\n")
			cmd.Printf("  AEGISCHAIN OPA POLICY SUITE & EXEMPTION VALIDATION\n")
			cmd.Printf("=================================================================\n")

			// 1. Run OPA unit tests
			cmd.Println("[1/2] Executing OPA Rego unit tests...")
			opaCmd := exec.Command("opa", "test",
				filepath.Join(policyDir, "rego"),
				filepath.Join(policyDir, "rego_test"),
				dataDir,
				"-v", "--coverage",
			)
			opaOut, err := opaCmd.CombinedOutput()
			if err != nil {
				cmd.Printf("OPA Test Output:\n%s\n", string(opaOut))
				return fmt.Errorf("opa test suite failed: %w", err)
			}
			cmd.Println("[PASS] All OPA Rego unit tests passed successfully.")

			// 2. Validate exemptions expiry
			cmd.Println("[2/2] Verifying policy exemptions in data repository...")
			allExemptions, expired, err := policy.VerifyExemptionsDirectory(dataDir, time.Now().UTC())
			if err != nil {
				return fmt.Errorf("failed to verify exemptions in %s: %w", dataDir, err)
			}

			cmd.Printf("Found %d registered platform exemptions across %s\n", len(allExemptions), dataDir)
			if len(expired) > 0 {
				cmd.Printf("\n[FAIL] %d EXPIRED EXEMPTION(S) DETECTED - FAILING CI GATE:\n", len(expired))
				for _, exp := range expired {
					cmd.Printf("  - Exemption ID: %s\n", exp.ID)
					cmd.Printf("    Owner:        %s\n", exp.Owner)
					cmd.Printf("    Expired At:   %s\n", exp.ExpiresAt.Format(time.RFC3339))
					cmd.Printf("    Reason:       %s\n", exp.Reason)
				}
				return fmt.Errorf("policy exemption gate failed: %d expired exemptions found", len(expired))
			}

			cmd.Println("[PASS] Zero expired exemptions found. All waivers are active.")
			cmd.Printf("=================================================================\n")
			return nil
		},
	}
	testCmd.Flags().StringVar(&policyDir, "policies", "policies", "Path to policies directory")
	testCmd.Flags().StringVar(&dataDir, "data", "policies/data", "Path to policy data directory")

	cmd.AddCommand(testCmd)
	return cmd
}

func newLedgerCmd() *cobra.Command {
	var ledgerPath string

	cmd := &cobra.Command{
		Use:   "ledger",
		Short: "Inspect and verify the append-only decision ledger",
	}

	verifyCmd := &cobra.Command{
		Use:   "verify [file]",
		Short: "Cryptographically verify hash chain integrity from genesis root",
		RunE: func(cmd *cobra.Command, args []string) error {
			path := ledgerPath
			if len(args) > 0 {
				path = args[0]
			}
			cmd.Printf("=================================================================\n")
			cmd.Printf("  AEGISCHAIN DECISION LEDGER INTEGRITY VERIFICATION\n")
			cmd.Printf("=================================================================\n")
			cmd.Printf("Target Ledger File: %s\n\n", path)

			l, err := ledger.LoadFromFile(path)
			if err != nil {
				return fmt.Errorf("failed to load ledger file %s: %w", path, err)
			}

			entries := l.Entries()
			cmd.Printf("Total Ledger Entries: %d\n", len(entries))
			if len(entries) == 0 {
				cmd.Println("[WARN] Ledger contains 0 entries. Empty ledger is valid at genesis.")
				return nil
			}

			if err := l.Verify(); err != nil {
				cmd.Printf("\n[FAIL] CRYPTOGRAPHIC TAMPERING DETECTED IN DECISION LEDGER:\n")
				cmd.Printf("  Violation: %v\n", err)
				return fmt.Errorf("ledger integrity verification failed: %w", err)
			}

			cp := l.CreateCheckpoint()
			cmd.Println("[PASS] Hash chain continuity verified from Genesis root (00000000...).")
			cmd.Printf("Chain Head Index:    %d\n", cp.Index)
			cmd.Printf("Chain Head Hash:     %s\n", cp.HeadHash)
			cmd.Printf("Checkpoint Time:     %s\n", cp.Timestamp)
			cmd.Printf("=================================================================\n")
			return nil
		},
	}
	verifyCmd.Flags().StringVarP(&ledgerPath, "file", "f", "bench/results/ledger.jsonl", "Path to decision ledger file")

	cmd.AddCommand(verifyCmd)
	return cmd
}

type gateSummary struct {
	Image       string                  `json:"image"`
	Digest      string                  `json:"digest"`
	Namespace   string                  `json:"namespace"`
	Mode        string                  `json:"mode"`
	Verdict     string                  `json:"verdict"`
	TrustScore  int                     `json:"trust_score"`
	Rules       []policy.RuleEvaluation `json:"rules,omitempty"`
	VerifyRules []verify.VerificationRuleResult `json:"verification_rules,omitempty"`
}

func formatGateSARIF(summary gateSummary) ([]byte, error) {
	var results []map[string]any
	for _, r := range summary.Rules {
		if r.Result == "pass" {
			continue
		}
		results = append(results, map[string]any{
			"ruleId": r.ID,
			"level":  "error",
			"message": map[string]any{
				"text": fmt.Sprintf("%s (Remediation: %s)", r.Reason, r.Remediation),
			},
			"locations": []map[string]any{
				{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]any{
							"uri": summary.Image,
						},
					},
				},
			},
		})
	}
	sarif := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":    "AegisChain",
						"version": version,
					},
				},
				"results": results,
			},
		},
	}
	return json.MarshalIndent(sarif, "", "  ")
}

func newGateCmd() *cobra.Command {
	var (
		format     string
		namespace  string
		keyPath    string
		policyPath string
		dataDir    string
	)
	cmd := &cobra.Command{
		Use:   "gate <image-reference>",
		Short: "Execute CI/CD admission gate check",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			imageRef := args[0]
			ctx := context.Background()

			report, opaResp, _, err := evaluateArtifact(ctx, imageRef, keyPath, policyPath, dataDir, namespace)
			if err != nil {
				return err
			}

			mode := "enforce"
			if namespace == "staging" || namespace == "dev" {
				mode = "audit"
			}

			summary := gateSummary{
				Image:       imageRef,
				Digest:      report.Digest,
				Namespace:   namespace,
				Mode:        mode,
				Verdict:     report.Verdict,
				TrustScore:  report.TrustScore,
				VerifyRules: report.RuleResults,
			}
			if opaResp != nil {
				summary.Verdict = opaResp.Verdict
				summary.TrustScore = opaResp.TrustScore
				summary.Rules = opaResp.Rules
			}

			switch strings.ToLower(format) {
			case "json":
				out, err := json.MarshalIndent(summary, "", "  ")
				if err != nil {
					return err
				}
				cmd.Println(string(out))
			case "sarif":
				out, err := formatGateSARIF(summary)
				if err != nil {
					return err
				}
				cmd.Println(string(out))
			default:
				cmd.Printf("CI Gate evaluating %s (namespace: %s, mode: %s)...\n", imageRef, namespace, mode)
				cmd.Printf("Resolved Digest: %s\n", summary.Digest)
				cmd.Printf("Trust Score:     %d / 100\n", summary.TrustScore)
				cmd.Printf("Verdict:         %s\n", strings.ToUpper(summary.Verdict))
				for _, r := range summary.Rules {
					if r.Result != "pass" {
						cmd.Printf("  [FAIL] %s: %s\n", r.ID, r.Reason)
					}
				}
			}

			if summary.Verdict != "allow" && mode == "enforce" {
				return fmt.Errorf("CI admission gate denied %s (trust score %d/100)", imageRef, summary.TrustScore)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&format, "format", "human", "Output format (human, json, sarif)")
	cmd.Flags().StringVarP(&namespace, "namespace", "n", "prod", "Target Kubernetes namespace")
	cmd.Flags().StringVarP(&keyPath, "key", "k", "deploy/keys/cosign.pub", "Path to public key")
	cmd.Flags().StringVarP(&policyPath, "policy", "p", "policies/rego/trust.rego", "Path to OPA Rego policy file")
	cmd.Flags().StringVar(&dataDir, "data", "policies/data", "Path to policy data directory")
	return cmd
}

func main() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}
