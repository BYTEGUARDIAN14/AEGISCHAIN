package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/byteaegis/aegischain/internal/ledger"
	"github.com/byteaegis/aegischain/internal/policy"
)

func TestExplainCmdFromLedgerFile(t *testing.T) {
	l := ledger.NewLedger()
	rec, err := l.Append(
		"dec-unit-1",
		"deny",
		"enforce",
		"v1.0.0",
		ledger.DecisionSubject{
			Image:     "localhost:5001/sample-app:v1.0.0",
			Digest:    "sha256:abc123",
			Namespace: "prod",
			Workload:  "web",
		},
		[]ledger.RuleResult{
			{
				ID:          "vulnerability_gate",
				Result:      "fail",
				Reason:      "Unwaived critical CVE",
				Remediation: "Apply OpenVEX waiver",
			},
		},
		80,
	)
	require.NoError(t, err)

	ledgerFile := filepath.Join(t.TempDir(), "ledger.jsonl")
	require.NoError(t, l.SaveToFile(ledgerFile))

	root := newRootCmd()
	var buf bytes.Buffer
	root.SetOut(&buf)
	root.SetArgs([]string{"explain", rec.DecisionID, "--file", ledgerFile, "--api", ""})
	require.NoError(t, root.Execute())

	out := buf.String()
	assert.Contains(t, out, "dec-unit-1")
	assert.Contains(t, out, "DENY")
	assert.Contains(t, out, "vulnerability_gate")
	assert.Contains(t, out, "Apply OpenVEX waiver")
}

func TestExplainCmdFromAPIAndNotFound(t *testing.T) {
	rec := ledger.DecisionRecord{
		Index:         0,
		DecisionID:    "dec-api-99",
		Verdict:       "allow",
		Mode:          "enforce",
		PolicyVersion: "v1.0.0",
		TrustScore:    100,
		Subject: ledger.DecisionSubject{
			Image:     "localhost:5001/app:v1",
			Digest:    "sha256:deadbeef",
			Namespace: "prod",
			Workload:  "api",
		},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/decisions/dec-api-99" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(rec)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	root := newRootCmd()
	var buf bytes.Buffer
	root.SetOut(&buf)
	root.SetArgs([]string{"explain", "dec-api-99", "--file", "/nonexistent/ledger.jsonl", "--api", srv.URL, "--json"})
	require.NoError(t, root.Execute())
	assert.Contains(t, buf.String(), `"decision_id": "dec-api-99"`)

	// Missing ID must return error
	rootMissing := newRootCmd()
	rootMissing.SetArgs([]string{"explain", "dec-does-not-exist", "--file", "/nonexistent/ledger.jsonl", "--api", srv.URL})
	err := rootMissing.Execute()
	assert.Error(t, err)
}

func TestLedgerVerifyCmd(t *testing.T) {
	l := ledger.NewLedger()
	_, err := l.Append("d1", "allow", "enforce", "v1.0.0", ledger.DecisionSubject{
		Image: "app:v1", Digest: "sha256:1111", Namespace: "prod", Workload: "w1",
	}, nil, 100)
	require.NoError(t, err)

	ledgerFile := filepath.Join(t.TempDir(), "ledger.jsonl")
	require.NoError(t, l.SaveToFile(ledgerFile))

	root := newRootCmd()
	var buf bytes.Buffer
	root.SetOut(&buf)
	root.SetArgs([]string{"ledger", "verify", ledgerFile})
	require.NoError(t, root.Execute())
	assert.Contains(t, buf.String(), "[PASS]")

	l.TamperForTesting(0, "deny")
	tamperedFile := filepath.Join(t.TempDir(), "tampered.jsonl")
	require.NoError(t, l.SaveToFile(tamperedFile))

	rootTamper := newRootCmd()
	rootTamper.SetArgs([]string{"ledger", "verify", tamperedFile})
	assert.Error(t, rootTamper.Execute())
}

func TestParseSBOMComponentsAndSARIF(t *testing.T) {
	sbomFile := filepath.Join(t.TempDir(), "bom.json")
	err := os.WriteFile(sbomFile, []byte(`{
		"bomFormat": "CycloneDX",
		"components": [
			{"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0"},
			{"name": "lodash", "version": "4.17.21", "ecosystem": "npm"}
		]
	}`), 0600)
	require.NoError(t, err)

	comps, err := parseSBOMComponents(sbomFile)
	require.NoError(t, err)
	require.Len(t, comps, 2)
	assert.Equal(t, "pypi", comps[0].Ecosystem)
	assert.Equal(t, "npm", comps[1].Ecosystem)

	sarifBytes, err := formatGateSARIF(gateSummary{
		Image:   "localhost:5001/app:v1",
		Verdict: "deny",
		Rules: []policy.RuleEvaluation{
			{ID: "signature_required", Result: "fail", Reason: "Missing signature", Remediation: "Sign with cosign"},
		},
	})
	require.NoError(t, err)
	assert.Contains(t, string(sarifBytes), `"version": "2.1.0"`)
	assert.Contains(t, string(sarifBytes), `"ruleId": "signature_required"`)
}
