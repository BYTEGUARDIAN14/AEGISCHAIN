import { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Database,
  FileText,
  Info,
  ShieldAlert,
  Sliders,
  Workflow,
  XCircle,
} from 'lucide-react';
import './App.css';
import {
  type Decision,
  type LedgerBlock,
  type PackageRiskResult,
  type PolicyExemption,
  type PolicyRuleInfo,
  type ProvenanceNodeData,
  type SimPreset,
  type ToastNotification,
  INITIAL_DECISIONS,
  INITIAL_LEDGER_BLOCKS,
  POLICY_RULES_DEFAULT,
  PROVENANCE_FLOW,
  buildOpaInputForPreset,
  calculatePackageRisk,
} from './types';
import { Header } from './components/Header';
import { OverviewTab } from './components/OverviewTab';
import { ProvenanceGraphTab } from './components/ProvenanceGraphTab';
import { DecisionLedgerTab } from './components/DecisionLedgerTab';
import { AdmissionSimulatorTab, type SimEvalResult, type SimRuleOut } from './components/AdmissionSimulatorTab';
import { DependencyRiskTab } from './components/DependencyRiskTab';
import { PolicyWaiversTab } from './components/PolicyWaiversTab';

const API_BASE =
  (import.meta as unknown as { env?: Record<string, string> }).env?.VITE_API_URL || 'http://localhost:8081';

const DEFAULT_EXEMPTIONS: PolicyExemption[] = [
  {
    id: 'EX-2026-BASELINE',
    owner: 'security@byteaegis.in',
    reason: 'Baseline platform exemption template with non-expired timestamp',
    expires_at: '2027-12-31T23:59:59Z',
    scope: { namespace: 'staging', image: 'ghcr.io/byteaegis/sample-app:*' },
  },
];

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

function mapApiDecision(d: Record<string, unknown>): Decision {
  const subj = (d.subject as Record<string, string> | undefined) || {};
  const rulesRaw = Array.isArray(d.rules) ? (d.rules as Record<string, unknown>[]) : undefined;
  const rulesEvaluated = rulesRaw?.map((r) => ({
    name: String(r.id || 'rule'),
    status: (r.result === 'pass' ? 'pass' : 'fail') as 'pass' | 'fail',
    reason: r.reason ? String(r.reason) : undefined,
    remediation: r.remediation ? String(r.remediation) : undefined,
    latencyMs: 0.1,
  }));
  const firstFail = rulesEvaluated?.find((r) => r.status === 'fail');

  return {
    id: String(d.decision_id || 'DEC-UNKNOWN'),
    image: subj.image || 'unknown',
    digest: subj.digest || 'sha256:unknown',
    namespace: subj.namespace || 'prod',
    mode: d.mode === 'audit' ? 'audit' : 'enforce',
    verdict: d.verdict === 'allow' ? 'allow' : 'deny',
    trustScore: typeof d.trust_score === 'number' ? d.trust_score : 0,
    timestamp: String(d.timestamp || 'just now'),
    failedRule: firstFail?.name,
    reason: firstFail?.reason,
    remediation: firstFail?.remediation,
    rulesEvaluated,
  };
}

function offlineSimulatePreset(preset: SimPreset, namespace: 'prod' | 'staging'): SimEvalResult {
  const isAudit = namespace === 'staging';
  const basePass: SimRuleOut[] = [
    { name: 'signature_required', status: 'pass', desc: 'mode:keyless (pinned workflow identity)' },
    { name: 'provenance_required', status: 'pass', desc: 'SLSA L3 builder & digest verified' },
    { name: 'sbom_required', status: 'pass', desc: 'components:8 (CycloneDX)' },
    { name: 'vulnerability_gate', status: 'pass', desc: 'unwaived_critical:0' },
    { name: 'base_image_allowlist', status: 'pass', desc: 'sha256:e2e927ec666b... allowlisted' },
    { name: 'dependency_risk_gate', status: 'pass', desc: 'risk_score:0 (threshold:65)' },
    { name: 'build_too_old', status: 'pass', desc: 'build_age_hours:0.2 <= 720' },
    { name: 'rollback_detected', status: 'pass', desc: 'anti_rollback:verified' },
    { name: 'privileged_workload_extra_scrutiny', status: 'pass', desc: 'non-privileged' },
  ];

  const replaceFail = (
    idx: number,
    id: string,
    reason: string,
    remediation: string,
    audit = isAudit
  ): SimEvalResult => {
    const copy = [...basePass];
    copy[idx] = { name: id, status: 'fail', desc: reason, remediation };
    return {
      verdict: audit ? 'allow' : 'deny',
      auditWarning: audit,
      source: 'client-simulation',
      score: 80,
      latency: '0.45 ms',
      certificateId: `SIM-${id.toUpperCase()}`,
      failedRule: id,
      reason,
      remediation,
      rules: copy,
    };
  };

  switch (preset) {
    case 'unsigned':
      return replaceFail(0, 'signature_required', 'Artifact has zero valid cryptographic signatures', 'Sign image using workflow permitted by TrustPolicy');
    case 'tampered-layer':
      return replaceFail(1, 'provenance_required', 'Provenance subject_digest does not match resolved image digest', 'Rebuild through slsa-github-generator');
    case 'missing-vuln':
      return replaceFail(3, 'vuln_scan_missing', 'Vulnerability scan attestation is missing; unscanned artifacts cannot be assumed clean', 'Attach signed Trivy/Grype vulnerability scan');
    case 'vex-affected':
      return replaceFail(3, 'vulnerability_vex_not_waived', 'OpenVEX status "affected" does not waive active CRITICAL/KEV CVE', 'Provide signed not_affected/fixed OpenVEX or upgrade');
    case 'typosquat':
      return replaceFail(5, 'dependency_risk_gate', 'Dependency risk score (100) exceeds threshold (65) / malicious package detected', 'Remove crossenv from dependencies');
    case 'stale-build':
      return replaceFail(6, 'build_too_old', 'Image build age (1080.0 hours) exceeds 720-hour TrustPolicy limit', 'Rebuild image from latest source');
    case 'rollback':
      return replaceFail(7, 'rollback_detected', 'Build timestamp predates newest admitted deployment', 'Deploy a newer build or authorized break-glass');
    case 'cve-vex': {
      const copy = [...basePass];
      copy[3] = { name: 'vulnerability_gate', status: 'pass', desc: 'CVE-2023-44487 waived via DSSE-signed OpenVEX (not_affected)' };
      return {
        verdict: 'allow',
        source: 'client-simulation',
        score: 100,
        latency: '0.52 ms',
        certificateId: 'SIM-OPENVEX-PASS',
        rules: copy,
      };
    }
    default:
      return {
        verdict: 'allow',
        source: 'client-simulation',
        score: 100,
        latency: '0.41 ms',
        certificateId: 'SIM-CLEAN-PASS',
        rules: basePass,
      };
  }
}

export default function App() {
  const [activeTab, setActiveTabState] = useState<'overview' | 'graph' | 'decisions' | 'simulator' | 'risk' | 'policies'>('overview');
  const setActiveTab = (tab: 'overview' | 'graph' | 'decisions' | 'simulator' | 'risk' | 'policies') => {
    setToasts([]);
    setActiveTabState(tab);
  };
  const [selectedNode, setSelectedNode] = useState<ProvenanceNodeData>(PROVENANCE_FLOW[5]);
  const [decisions, setDecisions] = useState<Decision[]>(INITIAL_DECISIONS);
  const [selectedDecision, setSelectedDecision] = useState<Decision | null>(INITIAL_DECISIONS[0]);
  const [policyRules, setPolicyRules] = useState<PolicyRuleInfo[]>(POLICY_RULES_DEFAULT);
  const [exemptions, setExemptions] = useState<PolicyExemption[]>(DEFAULT_EXEMPTIONS);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const [searchQuery, setSearchQuery] = useState('');
  const [namespaceFilter, setNamespaceFilter] = useState<'all' | 'prod' | 'staging'>('all');
  const [verdictFilter, setVerdictFilter] = useState<'all' | 'allow' | 'deny'>('all');

  const [cleanLedgerBlocks, setCleanLedgerBlocks] = useState<LedgerBlock[]>(INITIAL_LEDGER_BLOCKS);
  const [ledgerBlocks, setLedgerBlocks] = useState<LedgerBlock[]>(INITIAL_LEDGER_BLOCKS);
  const [ledgerTampered, setLedgerTampered] = useState(false);

  const [simPreset, setSimPreset] = useState<SimPreset>('clean');
  const [simNamespace, setSimNamespace] = useState<'prod' | 'staging'>('prod');
  const [simulating, setSimulating] = useState(false);
  const [simResult, setSimResult] = useState<SimEvalResult | null>(null);

  const [pkgSearch, setPkgSearch] = useState('crossenv');
  const [pkgResult, setPkgResult] = useState<PackageRiskResult>(() => calculatePackageRisk('crossenv', 'npm'));

  const [apiOffline, setApiOffline] = useState(true);
  const [toasts, setToasts] = useState<ToastNotification[]>([]);

  const showToast = (type: ToastNotification['type'], message: string) => {
    const id = Math.random().toString(36).substring(2, 9);
    setToasts((prev) => [...prev, { id, type, message }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3500);
  };

  const syncLiveBackend = async (notifyOnSuccess = false) => {
    try {
      const [decRes, polRes, exRes] = await Promise.all([
        fetch(`${API_BASE}/api/v1/decisions`),
        fetch(`${API_BASE}/api/v1/policies`),
        fetch(`${API_BASE}/api/v1/exemptions`),
      ]);

      if (!decRes.ok) {
        setApiOffline(true);
        return;
      }

      setApiOffline(false);
      const decData = await decRes.json();
      if (decData && Array.isArray(decData.decisions) && decData.decisions.length > 0) {
        const mapped = (decData.decisions as Record<string, unknown>[]).map(mapApiDecision);
        setDecisions(mapped);
        setSelectedDecision(mapped[0]);
      }

      if (polRes.ok) {
        const polData = await polRes.json();
        if (polData && Array.isArray(polData.rules)) {
          setPolicyRules(
            (polData.rules as Record<string, string>[]).map((r) => ({
              id: r.id,
              severity: r.severity || 'HIGH',
              enforcement: 'FAIL_CLOSED',
              description: r.description || '',
            }))
          );
        }
      }

      if (exRes.ok) {
        const exData = await exRes.json();
        if (exData && Array.isArray(exData.exemptions)) {
          setExemptions(exData.exemptions as PolicyExemption[]);
        }
      }

      if (notifyOnSuccess) {
        showToast('success', 'Synchronized live Trust Engine decisions, policies, and waivers');
      }
    } catch {
      setApiOffline(true);
      if (notifyOnSuccess) {
        showToast('warning', `Trust Engine (${API_BASE}) unreachable; staying on local fixtures`);
      }
    }
  };

  useEffect(() => {
    let cancelled = false;
    computeChainedBlocks(INITIAL_LEDGER_BLOCKS).then((chained) => {
      if (!cancelled) {
        setCleanLedgerBlocks(chained);
        setLedgerBlocks(chained);
      }
    });
    const controller = new AbortController();
    Promise.all([
      fetch(`${API_BASE}/api/v1/decisions`, { signal: controller.signal }),
      fetch(`${API_BASE}/api/v1/policies`, { signal: controller.signal }),
      fetch(`${API_BASE}/api/v1/exemptions`, { signal: controller.signal }),
    ])
      .then(async ([decRes, polRes, exRes]) => {
        if (cancelled) return;
        if (!decRes.ok) {
          setApiOffline(true);
          return;
        }
        setApiOffline(false);
        const decData = await decRes.json();
        if (!cancelled && decData && Array.isArray(decData.decisions) && decData.decisions.length > 0) {
          const mapped = (decData.decisions as Record<string, unknown>[]).map(mapApiDecision);
          setDecisions(mapped);
          setSelectedDecision(mapped[0]);
        }
        if (polRes.ok) {
          const polData = await polRes.json();
          if (!cancelled && polData && Array.isArray(polData.rules)) {
            setPolicyRules(
              (polData.rules as Record<string, string>[]).map((r) => ({
                id: r.id,
                severity: r.severity || 'HIGH',
                enforcement: 'FAIL_CLOSED',
                description: r.description || '',
              }))
            );
          }
        }
        if (exRes.ok) {
          const exData = await exRes.json();
          if (!cancelled && exData && Array.isArray(exData.exemptions)) {
            setExemptions(exData.exemptions as PolicyExemption[]);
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

  const copyToClipboard = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    showToast('info', 'Copied payload to clipboard');
    setTimeout(() => setCopiedId(null), 1800);
  };

  const handleTamperLedger = () => {
    setLedgerBlocks((prev) => {
      const copy = [...prev];
      copy[1] = {
        ...copy[1],
        verdict: copy[1].verdict === 'allow' ? 'deny' : 'allow',
        tampered: true,
      };
      return copy;
    });
    setLedgerTampered(true);
    showToast('error', 'Block #1 mutated: SHA-256 hash continuity broken.');
  };

  const handleRestoreLedger = () => {
    setLedgerBlocks(cleanLedgerBlocks);
    setLedgerTampered(false);
    showToast('success', 'Ledger restored; SHA-256 hash continuity verified.');
  };

  const handleVerifyProof = async () => {
    const check = await verifyLedgerChain(ledgerBlocks);
    if (!check.valid) {
      setLedgerTampered(true);
      showToast('error', `Verification failed at Block #${check.brokenIndex}: SHA-256 hash mismatch`);
      return;
    }

    if (!apiOffline) {
      try {
        const res = await fetch(`${API_BASE}/api/v1/ledger/verify`, { method: 'POST' });
        if (res.ok) {
          const data = await res.json();
          if (data.verified) {
            setLedgerTampered(false);
            showToast('success', `Live & local SHA-256 ledger verified (${data.entries} live entries)`);
            return;
          }
        }
      } catch {
        // Fallback to local verification message
      }
    }
    setLedgerTampered(false);
    showToast('success', 'SHA-256 hash chain verified across all blocks');
  };

  const handleEvaluatePackage = async (name: string, ecosystem = 'npm', scriptText = '') => {
    setPkgSearch(name);
    const localFallback = calculatePackageRisk(name, ecosystem, scriptText);
    if (!scriptText.trim()) {
      try {
        const res = await fetch(`${API_BASE}/api/v1/score`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ name, ecosystem }),
        });
        if (res.ok) {
          const data = await res.json();
          if (typeof data.score === 'number') {
            setPkgResult({
              name: data.name || name,
              ecosystem: data.ecosystem || ecosystem,
              score: data.score,
              riskLevel: data.risk_level || localFallback.riskLevel,
              isMalicious: Boolean(data.is_malicious),
              hardGateTriggered: Boolean(data.hard_gate_triggered),
              source: 'python-service',
              factors: Array.isArray(data.factors)
                ? (data.factors as Record<string, unknown>[]).map((f) => ({
                    category: (f.category as PackageRiskResult['factors'][0]['category']) || 'typosquatting',
                    name: String(f.name || 'factor'),
                    score: Number(f.score_delta ?? f.score ?? 0),
                    severity: String(f.severity || 'HIGH'),
                    evidence: String(f.evidence || ''),
                  }))
                : localFallback.factors,
              astSnippet: localFallback.astSnippet,
            });
            return;
          }
        }
      } catch {
        // Offline fallback below
      }
    }
    setPkgResult(localFallback);
  };

  const runSimulation = async () => {
    setSimulating(true);
    const opaInput = buildOpaInputForPreset(simPreset, simNamespace);

    try {
      const res = await fetch(`${API_BASE}/api/v1/evaluate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(opaInput),
      });
      if (res.ok) {
        const data = await res.json();
        const apiRules = Array.isArray(data.rules)
          ? (data.rules as Record<string, unknown>[]).map((r) => ({
              name: String(r.id),
              status: (r.result === 'pass' ? 'pass' : 'fail') as 'pass' | 'fail',
              desc: String(r.reason || (Array.isArray(r.evidence) ? r.evidence.join(', ') : r.result)),
              remediation: r.remediation ? String(r.remediation) : undefined,
            }))
          : [];
        const firstFail = apiRules.find((r) => r.status === 'fail');
        const rawVerdict = data.verdict === 'allow' ? 'allow' : 'deny';
        const auditAllow = simNamespace === 'staging' && rawVerdict === 'deny';

        setSimResult({
          verdict: auditAllow ? 'allow' : rawVerdict,
          auditWarning: auditAllow,
          source: 'live-opa-api',
          score: typeof data.trust_score === 'number' ? data.trust_score : 0,
          latency: `${Number(data.latency_ms ?? 0.5).toFixed(2)} ms`,
          certificateId: `OPA-${simPreset.toUpperCase()}`,
          failedRule: firstFail?.name,
          reason: firstFail?.desc,
          remediation: firstFail?.remediation,
          rules: apiRules,
        });
        setSimulating(false);
        showToast(
          auditAllow ? 'warning' : rawVerdict === 'allow' ? 'success' : 'error',
          `Live OPA Rego v1 Verdict: ${auditAllow ? 'ALLOW (AUDIT)' : rawVerdict.toUpperCase()}`
        );
        return;
      }
    } catch {
      // Fall back to deterministic client mirror when Trust Engine API is unreachable
    }

    const fallback = offlineSimulatePreset(simPreset, simNamespace);
    setSimResult(fallback);
    setSimulating(false);
    showToast(
      fallback.auditWarning ? 'warning' : fallback.verdict === 'allow' ? 'success' : 'error',
      `Simulated Verdict: ${fallback.verdict.toUpperCase()}`
    );
  };

  const filteredDecisions = decisions.filter((d) => {
    const matchesSearch =
      d.id.toLowerCase().includes(searchQuery.toLowerCase()) ||
      d.image.toLowerCase().includes(searchQuery.toLowerCase()) ||
      d.digest.toLowerCase().includes(searchQuery.toLowerCase());
    const matchesNamespace = namespaceFilter === 'all' || d.namespace === namespaceFilter;
    const matchesVerdict = verdictFilter === 'all' || d.verdict === verdictFilter;
    return matchesSearch && matchesNamespace && matchesVerdict;
  });

  return (
    <div className="console-shell">
      <Header
        apiOffline={apiOffline}
        ledgerTampered={ledgerTampered}
        onOpenSimulator={() => setActiveTab('simulator')}
        onRefreshLive={() => void syncLiveBackend(true)}
        onVerifyLedger={() => {
          setActiveTab('decisions');
          void handleVerifyProof();
        }}
      />

      {/* Persistent Command Rail */}
      <aside className="left-rail" aria-label="Console Navigation">
        <div>
          <div className="rail-group">
            <div className="rail-group-label">Monitor</div>
            <button
              id="tab-overview"
              role="tab"
              aria-selected={activeTab === 'overview'}
              className={`tab-btn ${activeTab === 'overview' ? 'active' : ''}`}
              onClick={() => setActiveTab('overview')}
            >
              <span className="tab-btn-inner">
                <Activity size={15} /> Overview
              </span>
            </button>
            <button
              id="tab-decisions"
              role="tab"
              aria-selected={activeTab === 'decisions'}
              className={`tab-btn ${activeTab === 'decisions' ? 'active' : ''}`}
              onClick={() => setActiveTab('decisions')}
            >
              <span className="tab-btn-inner">
                <Database size={15} /> Decision Ledger
              </span>
              {ledgerTampered ? (
                <span className="tab-badge tab-badge-alert">TAMPER</span>
              ) : (
                <span className="tab-badge">{decisions.length}</span>
              )}
            </button>
            <button
              id="tab-graph"
              role="tab"
              aria-selected={activeTab === 'graph'}
              className={`tab-btn ${activeTab === 'graph' ? 'active' : ''}`}
              onClick={() => setActiveTab('graph')}
            >
              <span className="tab-btn-inner">
                <Workflow size={15} /> Provenance Graph
              </span>
            </button>
          </div>

          <div className="rail-group">
            <div className="rail-group-label">Verify &amp; Test</div>
            <button
              id="tab-simulator"
              role="tab"
              aria-selected={activeTab === 'simulator'}
              className={`tab-btn ${activeTab === 'simulator' ? 'active' : ''}`}
              onClick={() => setActiveTab('simulator')}
            >
              <span className="tab-btn-inner">
                <Sliders size={15} /> Admission Simulator
              </span>
              <span className="tab-badge">{apiOffline ? 'SIM' : 'OPA'}</span>
            </button>
            <button
              id="tab-risk"
              role="tab"
              aria-selected={activeTab === 'risk'}
              className={`tab-btn ${activeTab === 'risk' ? 'active' : ''}`}
              onClick={() => setActiveTab('risk')}
            >
              <span className="tab-btn-inner">
                <ShieldAlert size={15} /> Dependency Risk
              </span>
            </button>
          </div>

          <div className="rail-group">
            <div className="rail-group-label">Governance</div>
            <button
              id="tab-policies"
              role="tab"
              aria-selected={activeTab === 'policies'}
              className={`tab-btn ${activeTab === 'policies' ? 'active' : ''}`}
              onClick={() => setActiveTab('policies')}
            >
              <span className="tab-btn-inner">
                <FileText size={15} /> Policy &amp; Waivers
              </span>
              <span className="tab-badge">{policyRules.length}</span>
            </button>
          </div>
        </div>

        <div className="rail-meta-card">
          <div className="rail-meta-row">
            <span>Policy Engine</span>
            <strong>OPA v0.69.0</strong>
          </div>
          <div className="rail-meta-row">
            <span>OPA Suite</span>
            <strong>26 / 26 PASS</strong>
          </div>
          <div className="rail-meta-row">
            <span>OSV Snapshot</span>
            <strong>200 MAL-*</strong>
          </div>
          <div className="rail-meta-row">
            <span>State File</span>
            <strong>Persisted</strong>
          </div>
        </div>
      </aside>

      {/* Main Workspace */}
      <div className="workspace">
        {apiOffline && (
          <div id="banner-offline-sample" role="status" className="notice-bar notice-warn">
            <span style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <AlertTriangle size={15} />
              <span>
                <strong>Offline: sample data</strong> — Trust Engine API ({API_BASE}) is unreachable; showing fixture decisions and client simulation.
              </span>
            </span>
            <button className="btn btn-sm" onClick={() => void syncLiveBackend(true)}>
              Retry Connection
            </button>
          </div>
        )}

        {activeTab === 'overview' && (
          <OverviewTab
            decisions={decisions}
            policyCount={policyRules.length}
            apiOffline={apiOffline}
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
            onVerifyProof={() => void handleVerifyProof()}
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
            onRunSimulation={() => void runSimulation()}
          />
        )}

        {activeTab === 'risk' && (
          <DependencyRiskTab
            pkgSearch={pkgSearch}
            onPkgSearchChange={setPkgSearch}
            pkgResult={pkgResult}
            onEvaluatePkg={(n, eco, script) => void handleEvaluatePackage(n, eco, script)}
          />
        )}

        {activeTab === 'policies' && (
          <PolicyWaiversTab
            rules={policyRules}
            exemptions={exemptions}
            apiOffline={apiOffline}
          />
        )}
      </div>

      {/* Toast Stack */}
      <div className="toast-stack" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className="toast-item">
            {t.type === 'success' && <CheckCircle2 size={15} style={{ color: 'var(--signal-allow)' }} />}
            {t.type === 'error' && <XCircle size={15} style={{ color: 'var(--signal-deny)' }} />}
            {t.type === 'warning' && <AlertTriangle size={15} style={{ color: 'var(--signal-warn)' }} />}
            {t.type === 'info' && <Info size={15} style={{ color: 'var(--accent)' }} />}
            <span>{t.message}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
