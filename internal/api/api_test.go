package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/byteaegis/aegischain/internal/ledger"
)

func setupTestAPIServer() (*Server, *http.ServeMux) {
	l := ledger.NewLedger()
	sub := ledger.DecisionSubject{
		Image:     "localhost:5001/sample-app:v1.0.0",
		Digest:    "sha256:52242b9363649daf33fecab71ff1a41988547a97a966b5b127ca91c186d3023b",
		Namespace: "prod",
		Workload:  "sample-deployment",
	}
	_, _ = l.Append("dec-test-1", "allow", "enforce", "v1.0.0", sub, nil, 100)

	server := NewServer(l, nil)
	mux := http.NewServeMux()
	server.RegisterRoutes(mux)
	return server, mux
}

func TestAPIHealthAndOpenAPI(t *testing.T) {
	_, mux := setupTestAPIServer()

	// /api/v1/healthz
	req := httptest.NewRequest(http.MethodGet, "/api/v1/healthz", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Contains(t, rr.Body.String(), `"status":"healthy"`)

	// /api/v1/openapi.json
	req = httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Contains(t, rr.Body.String(), `"openapi":"3.1.0"`)
}

func TestAPIArtifactsAndProvenanceGraph(t *testing.T) {
	_, mux := setupTestAPIServer()

	// /api/v1/artifacts
	req := httptest.NewRequest(http.MethodGet, "/api/v1/artifacts", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	assert.Equal(t, http.StatusOK, rr.Code)
	var artifacts []ArtifactSummary
	err := json.Unmarshal(rr.Body.Bytes(), &artifacts)
	require.NoError(t, err)
	assert.NotEmpty(t, artifacts)
	assert.Equal(t, 3, artifacts[0].SLSALevel)

	// /api/v1/graph/{digest}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/graph/sha256:52242b9363649daf33fecab71ff1a41988547a97a966b5b127ca91c186d3023b", nil)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	assert.Equal(t, http.StatusOK, rr.Code)
	var graph ProvenanceGraph
	err = json.Unmarshal(rr.Body.Bytes(), &graph)
	require.NoError(t, err)
	assert.Len(t, graph.Nodes, 5)
	assert.Len(t, graph.Edges, 4)
	assert.Equal(t, "verified", graph.Nodes[0].Status)
}

func TestAPIDecisionsAndLedgerCheckpoints(t *testing.T) {
	_, mux := setupTestAPIServer()

	// /api/v1/decisions
	req := httptest.NewRequest(http.MethodGet, "/api/v1/decisions?namespace=prod", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Contains(t, rr.Body.String(), `"total":1`)

	// /api/v1/ledger/checkpoints
	req = httptest.NewRequest(http.MethodGet, "/api/v1/ledger/checkpoints", nil)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Contains(t, rr.Body.String(), `"head_index":0`)
	assert.Contains(t, rr.Body.String(), `"integrity_verified":true`)
}

func TestAPIPolicies(t *testing.T) {
	_, mux := setupTestAPIServer()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/policies", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Contains(t, rr.Body.String(), "signature_required")
	assert.Contains(t, rr.Body.String(), "provenance_required")
	assert.Contains(t, rr.Body.String(), "vulnerability_gate")
}

func TestAPIDecisionByIDAndShortDigestGraph(t *testing.T) {
	_, mux := setupTestAPIServer()

	// Existing decision
	req := httptest.NewRequest(http.MethodGet, "/api/v1/decisions/dec-test-1", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Contains(t, rr.Body.String(), `"decision_id":"dec-test-1"`)

	// Missing decision returns 404
	reqMissing := httptest.NewRequest(http.MethodGet, "/api/v1/decisions/does-not-exist", nil)
	rrMissing := httptest.NewRecorder()
	mux.ServeHTTP(rrMissing, reqMissing)
	assert.Equal(t, http.StatusNotFound, rrMissing.Code)

	// Short digest graph must not panic
	reqShort := httptest.NewRequest(http.MethodGet, "/api/v1/graph/sha256:abc", nil)
	rrShort := httptest.NewRecorder()
	mux.ServeHTTP(rrShort, reqShort)
	assert.Equal(t, http.StatusOK, rrShort.Code)
}

func TestAPILedgerVerifyAndEvaluateAndScore(t *testing.T) {
	srv, mux := setupTestAPIServer()

	// Clean ledger verify
	reqVerify := httptest.NewRequest(http.MethodPost, "/api/v1/ledger/verify", nil)
	rrVerify := httptest.NewRecorder()
	mux.ServeHTTP(rrVerify, reqVerify)
	assert.Equal(t, http.StatusOK, rrVerify.Code)
	assert.Contains(t, rrVerify.Body.String(), `"verified":true`)

	// Tampered ledger verify returns 409
	srv.ledger.TamperForTesting(0, "deny")
	rrTamper := httptest.NewRecorder()
	mux.ServeHTTP(rrTamper, httptest.NewRequest(http.MethodPost, "/api/v1/ledger/verify", nil))
	assert.Equal(t, http.StatusConflict, rrTamper.Code)
	assert.Contains(t, rrTamper.Body.String(), `"verified":false`)

	// OPA evaluate endpoint
	evalBody := `{"mode":"enforce","signature":{"valid":false}}`
	reqEval := httptest.NewRequest(http.MethodPost, "/api/v1/evaluate", bytes.NewBufferString(evalBody))
	rrEval := httptest.NewRecorder()
	mux.ServeHTTP(rrEval, reqEval)
	assert.Equal(t, http.StatusOK, rrEval.Code)
	assert.Contains(t, rrEval.Body.String(), `"verdict":"deny"`)

	// Score endpoint (POST single package)
	scoreBody := `{"name":"crossenv","ecosystem":"npm"}`
	reqScore := httptest.NewRequest(http.MethodPost, "/api/v1/score", bytes.NewBufferString(scoreBody))
	rrScore := httptest.NewRecorder()
	mux.ServeHTTP(rrScore, reqScore)
	assert.Equal(t, http.StatusOK, rrScore.Code)
	assert.Contains(t, rrScore.Body.String(), `"score":100`)

	// Exemptions endpoint
	rrEx := httptest.NewRecorder()
	mux.ServeHTTP(rrEx, httptest.NewRequest(http.MethodGet, "/api/v1/exemptions", nil))
	assert.Equal(t, http.StatusOK, rrEx.Code)
}
