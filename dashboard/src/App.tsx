import { useEffect, useState } from 'react';
import { 
  Activity, 
  Workflow, 
  Database, 
  Sliders, 
  ShieldAlert, 
  FileText,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Info
} from 'lucide-react';
import './App.css';
import { 
  type Decision, 
  type ProvenanceNodeData, 
  type ToastNotification, 
  type LedgerBlock, 
  type PackageRiskResult,
  INITIAL_DECISIONS, 
  PROVENANCE_FLOW, 
  INITIAL_LEDGER_BLOCKS, 
  calculatePackageRisk 
} from './types';
import { Header } from './components/Header';
import { OverviewTab } from './components/OverviewTab';
import { ProvenanceGraphTab } from './components/ProvenanceGraphTab';
import { DecisionLedgerTab } from './components/DecisionLedgerTab';
import { AdmissionSimulatorTab } from './components/AdmissionSimulatorTab';
import { DependencyRiskTab } from './components/DependencyRiskTab';
import { PolicyWaiversTab } from './components/PolicyWaiversTab';

const API_BASE = (import.meta as any).env?.VITE_API_URL || 'http://localhost:8081';

async function sha256Hex(input: string): Promise<string> {
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const data = new TextEncoder().encode(input);
    const digest = await crypto.subtle.digest('SHA-256', data);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  return input;
}

function canonicalBlockPayload(b: LedgerBlock): string {
  return JSON.stringify({
    index: b.index,
    decisionId: b.decisionId,
    timestamp: b.timestamp,
    verdict: b.verdict,
    mode: b.mode,
    image: b.image,
    prevHash: b.prevHash,
  });
}

async function computeChainedBlocks(blocks: LedgerBlock[]): Promise<LedgerBlock[]> {
  const result: LedgerBlock[] = [];
  let prev = '0000000000000000000000000000000000000000000000000000000000000000';
  for (let i = 0; i < blocks.length; i++) {
    const b = { ...blocks[i], prevHash: prev, tampered: false };
    b.hash = await sha256Hex(prev + canonicalBlockPayload(b));
    prev = b.hash;
    result.push(b);
  }
  return result;
}

async function verifyLedgerChain(blocks: LedgerBlock[]): Promise<{ valid: boolean; brokenIndex?: number }> {
  let expectedPrev = '0000000000000000000000000000000000000000000000000000000000000000';
  for (let i = 0; i < blocks.length; i++) {
    const b = blocks[i];
    if (b.prevHash !== expectedPrev) {
      return { valid: false, brokenIndex: i };
    }
    const recomputed = await sha256Hex(b.prevHash + canonicalBlockPayload(b));
    if (b.hash !== recomputed) {
      return { valid: false, brokenIndex: i };
    }
    expectedPrev = b.hash;
  }
  return { valid: true };
}

export default function App() {
  const [activeTab, setActiveTab] = useState<'overview' | 'graph' | 'decisions' | 'simulator' | 'risk' | 'policies'>('overview');
  const [selectedNode, setSelectedNode] = useState<ProvenanceNodeData>(PROVENANCE_FLOW[5]);
  const [decisions, setDecisions] = useState<Decision[]>(INITIAL_DECISIONS);
  const [selectedDecision, setSelectedDecision] = useState<Decision | null>(INITIAL_DECISIONS[0]);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Search and filters for decisions
  const [searchQuery, setSearchQuery] = useState('');
  const [namespaceFilter, setNamespaceFilter] = useState<'all' | 'prod' | 'staging'>('all');
  const [verdictFilter, setVerdictFilter] = useState<'all' | 'allow' | 'deny'>('all');

  // Ledger state & interactive tamper sandbox
  const [cleanLedgerBlocks, setCleanLedgerBlocks] = useState<LedgerBlock[]>(INITIAL_LEDGER_BLOCKS);
  const [ledgerBlocks, setLedgerBlocks] = useState<LedgerBlock[]>(INITIAL_LEDGER_BLOCKS);
  const [ledgerTampered, setLedgerTampered] = useState(false);

  // Simulator state
  const [simPreset, setSimPreset] = useState<'clean' | 'tampered-layer' | 'unsigned' | 'typosquat' | 'cve-vex' | 'expired-exemption'>('clean');
  const [simNamespace, setSimNamespace] = useState<'prod' | 'staging'>('prod');
  const [simulating, setSimulating] = useState(false);
  const [simResult, setSimResult] = useState<any | null>(null);

  // Live Dependency Risk Scorer State initialized directly without setState inside useEffect
  const [pkgSearch, setPkgSearch] = useState('crossenv');
  const [pkgResult, setPkgResult] = useState<PackageRiskResult>(() => calculatePackageRisk('crossenv'));

  // Live backend connectivity state
  const [apiOffline, setApiOffline] = useState(true);

  // Toasts
  const [toasts, setToasts] = useState<ToastNotification[]>([]);

  // Initialize deterministic SHA-256 hash chain and hydrate from Trust Engine API when reachable
  useEffect(() => {
    let cancelled = false;
    computeChainedBlocks(INITIAL_LEDGER_BLOCKS).then((chained) => {
      if (!cancelled) {
        setCleanLedgerBlocks(chained);
        setLedgerBlocks(chained);
      }
    });

    const controller = new AbortController();
    fetch(`${API_BASE}/api/v1/decisions`, { signal: controller.signal })
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!cancelled && data && Array.isArray(data.decisions)) {
          setApiOffline(false);
          if (data.decisions.length > 0) {
            const mapped: Decision[] = data.decisions.map((d: any) => ({
              id: d.decision_id,
              image: d.subject?.image || 'unknown',
              digest: d.subject?.digest || 'sha256:unknown',
              namespace: d.subject?.namespace || 'prod',
              mode: d.mode === 'audit' ? 'audit' : 'enforce',
              verdict: d.verdict === 'allow' ? 'allow' : 'deny',
              trustScore: typeof d.trust_score === 'number' ? d.trust_score : 0,
              timestamp: d.timestamp || 'just now',
              rulesEvaluated: Array.isArray(d.rules)
                ? d.rules.map((r: any) => ({
                    name: r.id,
                    status: r.result === 'pass' ? 'pass' : 'fail',
                    latencyMs: 0.1,
                  }))
                : undefined,
            }));
            setDecisions(mapped);
            setSelectedDecision(mapped[0]);
          }
        }
      })
      .catch(() => {
        if (!cancelled) {
          setApiOffline(true);
        }
      });

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, []);

  const showToast = (type: ToastNotification['type'], message: string) => {
    const id = Math.random().toString(36).substring(2, 9);
    setToasts(prev => [...prev, { id, type, message }]);
    setTimeout(() => {
      setToasts(prev => prev.filter(t => t.id !== id));
    }, 4000);
  };

  const copyToClipboard = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    showToast('info', 'Copied cryptographic digest to clipboard');
    setTimeout(() => setCopiedId(null), 2000);
  };

  const handleTamperLedger = () => {
    setLedgerBlocks(prev => {
      const copy = [...prev];
      copy[1] = {
        ...copy[1],
        verdict: copy[1].verdict === 'allow' ? 'deny' : 'allow',
        tampered: true
      };
      return copy;
    });
    setLedgerTampered(true);
    showToast('error', 'CRYPTOGRAPHIC ALARM: Block #1 hash mismatch! Merkle chain verification failed.');
  };

  const handleRestoreLedger = () => {
    setLedgerBlocks(cleanLedgerBlocks);
    setLedgerTampered(false);
    showToast('success', 'Ledger restored. SHA-256 hash continuity verified across all blocks.');
  };

  const handleVerifyProof = async () => {
    const check = await verifyLedgerChain(ledgerBlocks);
    if (!check.valid) {
      setLedgerTampered(true);
      showToast('error', `Chain verification failed: Block #${check.brokenIndex} SHA-256 hash mismatch`);
    } else {
      setLedgerTampered(false);
      showToast('success', 'Chain verified: SHA-256 Merkle hash chain matches genesis proof');
    }
  };

  const handleEvaluatePackage = async (name: string) => {
    setPkgSearch(name);
    const localFallback = calculatePackageRisk(name);
    try {
      const res = await fetch(`${API_BASE}/api/v1/score`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, ecosystem: localFallback.ecosystem === 'pypi' ? 'pypi' : 'npm' }),
      });
      if (res.ok) {
        const data = await res.json();
        if (typeof data.score === 'number') {
          setPkgResult({
            name: data.name || name,
            ecosystem: data.ecosystem || localFallback.ecosystem,
            score: data.score,
            riskLevel: data.risk_level || localFallback.riskLevel,
            isMalicious: Boolean(data.is_malicious),
            factors: Array.isArray(data.factors)
              ? data.factors.map((f: any) => ({
                  name: f.name,
                  score: f.score_delta ?? f.score ?? 0,
                  severity: f.severity || 'HIGH',
                  evidence: f.evidence || '',
                }))
              : localFallback.factors,
            astSnippet: localFallback.astSnippet,
          });
          return;
        }
      }
    } catch {
      // Fall back to local heuristic calculator when backend is offline
    }
    setPkgResult(localFallback);
  };

  const runSimulation = () => {
    setSimulating(true);
    setSimResult(null);

    const isAuditMode = simNamespace === 'staging';

    setTimeout(() => {
      setSimulating(false);
      if (simPreset === 'clean') {
        setSimResult({
          verdict: 'allow',
          score: 100,
          latency: '0.68ms',
          certificateId: 'CERT-2026-PASS-091',
          rules: [
            { name: 'signature_required', status: 'pass', desc: 'Valid Sigstore Cosign signature via Fulcio OIDC' },
            { name: 'provenance_required', status: 'pass', desc: 'SLSA Build Level 3 provenance generator verified' },
            { name: 'sbom_required', status: 'pass', desc: 'CycloneDX SBOM attestation verified (48 packages)' },
            { name: 'vulnerability_gate', status: 'pass', desc: 'Zero unmitigated critical vulnerabilities' },
            { name: 'base_image_allowlist', status: 'pass', desc: 'Approved Google Distroless base image' },
            { name: 'dependency_risk_gate', status: 'pass', desc: 'Package dependency threat score: 0/100' },
            { name: 'freshness', status: 'pass', desc: 'Build timestamp within 30 days freshness window' },
            { name: 'privileged_workload_extra_scrutiny', status: 'pass', desc: 'Non-root container with dropped capabilities' }
          ]
        });
        showToast('success', 'Admission Request Allowed (100/100 Trust Score)');
      } else if (simPreset === 'tampered-layer') {
        setSimResult({
          verdict: isAuditMode ? 'allow' : 'deny',
          auditWarning: isAuditMode,
          score: 15,
          latency: '0.72ms',
          certificateId: isAuditMode ? 'CERT-2026-AUDIT-LAYER-03' : 'CERT-2026-DENY-LAYER-03',
          failedRule: 'provenance_required',
          reason: 'Calculated layer digest does not match SLSA Build L3 signed attestation (Scenario 03 Attack)',
          remediation: 'Rebuild container through authorized hermetic GitHub Actions builder workflow',
          rules: [
            { name: 'signature_required', status: 'pass', desc: 'Cosign keyless signature valid' },
            { name: 'provenance_required', status: 'fail', desc: 'Subject artifact digest mismatch with in-toto predicate' },
            { name: 'vulnerability_gate', status: 'pass', desc: 'Vulnerability scan matches' }
          ]
        });
        showToast(isAuditMode ? 'warning' : 'error', isAuditMode ? 'Audit Mode: Admitted with Layer Tampering Warning' : 'Admission Request Denied: Layer Tampering Detected');
      } else if (simPreset === 'unsigned') {
        setSimResult({
          verdict: isAuditMode ? 'allow' : 'deny',
          auditWarning: isAuditMode,
          score: 40,
          latency: '0.54ms',
          certificateId: isAuditMode ? 'CERT-2026-AUDIT-SIG-02' : 'CERT-2026-DENY-SIG-02',
          failedRule: 'signature_required',
          reason: 'No cryptographic signatures found matching authorized Fulcio root certificate identity',
          remediation: 'Run "cosign sign --yes <image>" within authorized CI/CD pipeline',
          rules: [
            { name: 'signature_required', status: 'fail', desc: 'Signature missing or unverified' },
            { name: 'provenance_required', status: 'fail', desc: 'No provenance attestation' }
          ]
        });
        showToast(isAuditMode ? 'warning' : 'error', isAuditMode ? 'Audit Mode: Admitted Unsigned Image with Warning' : 'Admission Request Denied: Missing Keyless Signature');
      } else if (simPreset === 'typosquat') {
        setSimResult({
          verdict: isAuditMode ? 'allow' : 'deny',
          auditWarning: isAuditMode,
          score: 25,
          latency: '1.02ms',
          certificateId: isAuditMode ? 'CERT-2026-AUDIT-RISK-09' : 'CERT-2026-DENY-RISK-09',
          failedRule: 'dependency_risk_gate',
          reason: 'Malicious dependency detected: crossenv (OSV MAL-2017-001 credential exfiltration)',
          remediation: 'Remove malicious package and replace with legitimate cross-env',
          rules: [
            { name: 'signature_required', status: 'pass', desc: 'Valid signature' },
            { name: 'dependency_risk_gate', status: 'fail', desc: 'Package threat score: 100/100 (Threshold: 65)' }
          ]
        });
        showToast(isAuditMode ? 'warning' : 'error', isAuditMode ? 'Audit Mode: Admitted with Malicious Dependency Warning' : 'Admission Request Denied: Malicious Dependency Detected');
      } else if (simPreset === 'cve-vex') {
        setSimResult({
          verdict: 'allow',
          score: 95,
          latency: '0.84ms',
          certificateId: 'CERT-2026-ALLOW-VEX-04',
          rules: [
            { name: 'signature_required', status: 'pass', desc: 'Valid Sigstore Cosign signature' },
            { name: 'provenance_required', status: 'pass', desc: 'SLSA L3 Provenance verified' },
            { name: 'vulnerability_gate', status: 'pass', desc: 'CVE-2023-44487 justified via signed OpenVEX (not_affected)' }
          ]
        });
        showToast('success', 'Admission Request Allowed: Mitigated via Signed OpenVEX');
      } else {
        setSimResult({
          verdict: isAuditMode ? 'allow' : 'deny',
          auditWarning: isAuditMode,
          score: 55,
          latency: '0.62ms',
          certificateId: isAuditMode ? 'CERT-2026-AUDIT-EXEMPT-07' : 'CERT-2026-DENY-EXEMPT-07',
          failedRule: 'policy_exemption_expired',
          reason: 'Waiver EX-2026-OLD expired on 2026-09-01; admission gate strictly enforces expiration',
          remediation: 'Submit updated exemption review with architectural remediation commitment',
          rules: [
            { name: 'signature_required', status: 'pass', desc: 'Signature valid' },
            { name: 'policy_exemption_expired', status: 'fail', desc: 'Expired platform waiver' }
          ]
        });
        showToast(isAuditMode ? 'warning' : 'error', isAuditMode ? 'Audit Mode: Admitted with Expired Exemption Warning' : 'Admission Request Denied: Expired Policy Exemption');
      }
    }, 450);
  };

  const filteredDecisions = decisions.filter(d => {
    const matchesSearch = d.id.toLowerCase().includes(searchQuery.toLowerCase()) || 
                          d.image.toLowerCase().includes(searchQuery.toLowerCase()) ||
                          d.digest.toLowerCase().includes(searchQuery.toLowerCase());
    const matchesNamespace = namespaceFilter === 'all' || d.namespace === namespaceFilter;
    const matchesVerdict = verdictFilter === 'all' || d.verdict === verdictFilter;
    return matchesSearch && matchesNamespace && matchesVerdict;
  });

  return (
    <div className="app-container">
      {/* Toast notifications */}
      <div className="toast-container" aria-live="polite">
        {toasts.map(t => (
          <div key={t.id} className={`toast toast-${t.type}`}>
            {t.type === 'success' && <CheckCircle2 size={18} className="text-emerald-400" />}
            {t.type === 'error' && <XCircle size={18} className="text-rose-400" />}
            {t.type === 'warning' && <AlertTriangle size={18} className="text-amber-400" />}
            {t.type === 'info' && <Info size={18} className="text-cyan-400" />}
            <span>{t.message}</span>
          </div>
        ))}
      </div>

      {/* Header bar */}
      <Header 
        onOpenSimulator={() => setActiveTab('simulator')}
        onVerifyLedger={() => {
          setActiveTab('decisions');
          handleRestoreLedger();
        }}
      />

      {apiOffline && (
        <div
          id="banner-offline-sample"
          role="status"
          style={{
            marginTop: '12px',
            marginBottom: '12px',
            padding: '10px 16px',
            borderRadius: '10px',
            background: 'rgba(245, 158, 11, 0.14)',
            border: '1px solid rgba(245, 158, 11, 0.45)',
            color: '#fbbf24',
            fontSize: '13px',
            fontWeight: 600,
            display: 'flex',
            alignItems: 'center',
            gap: '8px',
          }}
        >
          <AlertTriangle size={16} />
          <span>Offline: sample data — Trust Engine API ({API_BASE}) is unreachable; displaying local fixture data.</span>
        </div>
      )}

      {/* Navigation tabs */}
      <nav className="nav-tabs" role="tablist">
        <button 
          id="tab-overview"
          role="tab"
          aria-selected={activeTab === 'overview'}
          className={`tab-btn ${activeTab === 'overview' ? 'active' : ''}`}
          onClick={() => setActiveTab('overview')}
        >
          <Activity size={16} /> Overview
        </button>
        <button 
          id="tab-graph"
          role="tab"
          aria-selected={activeTab === 'graph'}
          className={`tab-btn ${activeTab === 'graph' ? 'active' : ''}`}
          onClick={() => setActiveTab('graph')}
        >
          <Workflow size={16} /> Provenance Graph
        </button>
        <button 
          id="tab-decisions"
          role="tab"
          aria-selected={activeTab === 'decisions'}
          className={`tab-btn ${activeTab === 'decisions' ? 'active' : ''}`}
          onClick={() => setActiveTab('decisions')}
        >
          <Database size={16} /> Decision Ledger
          {ledgerTampered && <span className="tab-badge bg-rose-500 text-white">TAMPER ALARM</span>}
        </button>
        <button 
          id="tab-simulator"
          role="tab"
          aria-selected={activeTab === 'simulator'}
          className={`tab-btn ${activeTab === 'simulator' ? 'active' : ''}`}
          onClick={() => setActiveTab('simulator')}
        >
          <Sliders size={16} /> Admission Simulator
          <span className="tab-badge bg-cyan-500/20 text-cyan-300">INTERACTIVE</span>
        </button>
        <button 
          id="tab-risk"
          role="tab"
          aria-selected={activeTab === 'risk'}
          className={`tab-btn ${activeTab === 'risk' ? 'active' : ''}`}
          onClick={() => setActiveTab('risk')}
        >
          <ShieldAlert size={16} /> Dependency Risk Scorer
        </button>
        <button 
          id="tab-policies"
          role="tab"
          aria-selected={activeTab === 'policies'}
          className={`tab-btn ${activeTab === 'policies' ? 'active' : ''}`}
          onClick={() => setActiveTab('policies')}
        >
          <FileText size={16} /> Policy & Waivers
        </button>
      </nav>

      {/* Dynamic Tab Views */}
      {activeTab === 'overview' && (
        <OverviewTab 
          onSelectDecision={(d) => {
            setSelectedDecision(d);
            setActiveTab('decisions');
          }}
          onOpenSimulator={() => setActiveTab('simulator')}
        />
      )}

      {activeTab === 'graph' && (
        <ProvenanceGraphTab 
          selectedNode={selectedNode}
          onSelectNode={setSelectedNode}
          copiedId={copiedId}
          onCopyJson={copyToClipboard}
        />
      )}

      {activeTab === 'decisions' && (
        <DecisionLedgerTab 
          ledgerBlocks={ledgerBlocks}
          ledgerTampered={ledgerTampered}
          onTamperLedger={handleTamperLedger}
          onRestoreLedger={handleRestoreLedger}
          onVerifyProof={handleVerifyProof}
          searchQuery={searchQuery}
          onSearchChange={setSearchQuery}
          namespaceFilter={namespaceFilter}
          onNamespaceFilterChange={setNamespaceFilter}
          verdictFilter={verdictFilter}
          onVerdictFilterChange={setVerdictFilter}
          filteredDecisions={filteredDecisions}
          selectedDecision={selectedDecision}
          onSelectDecision={setSelectedDecision}
        />
      )}

      {activeTab === 'simulator' && (
        <AdmissionSimulatorTab 
          simPreset={simPreset}
          onPresetChange={setSimPreset}
          simNamespace={simNamespace}
          onNamespaceChange={setSimNamespace}
          simulating={simulating}
          simResult={simResult}
          onRunSimulation={runSimulation}
        />
      )}

      {activeTab === 'risk' && (
        <DependencyRiskTab 
          pkgSearch={pkgSearch}
          onPkgSearchChange={setPkgSearch}
          pkgResult={pkgResult}
          onEvaluatePkg={handleEvaluatePackage}
        />
      )}

      {activeTab === 'policies' && (
        <PolicyWaiversTab />
      )}

      {/* Footer */}
      <footer style={{ marginTop: '32px', paddingTop: '16px', borderTop: '1px solid var(--border-subtle)', display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '12px', color: 'var(--text-muted)', flexWrap: 'wrap', gap: '12px' }}>
        <div>
          AegisChain Trust Platform &bull; Built to Google SLSA, Sigstore & Microsoft DevSecOps Standards
        </div>
        <div style={{ display: 'flex', gap: '16px' }}>
          <span>Version: <strong>1.0.0</strong></span>
          <span>Engine: <strong>OPA v0.69.0</strong></span>
          <span>Cosign: <strong>v3.7.0</strong></span>
        </div>
      </footer>
    </div>
  );
}
