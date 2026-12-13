import { useState } from 'react';
import { CheckCircle2, Code2, Play, RefreshCw, XCircle } from 'lucide-react';
import { type SimPreset, buildOpaInputForPreset } from '../types';

export interface SimRuleOut {
  name: string;
  status: 'pass' | 'fail';
  desc: string;
  remediation?: string;
}

export interface SimEvalResult {
  verdict: 'allow' | 'deny';
  auditWarning?: boolean;
  source: 'live-opa-api' | 'client-simulation';
  score: number;
  latency: string;
  certificateId: string;
  failedRule?: string;
  reason?: string;
  remediation?: string;
  rules: SimRuleOut[];
}

interface AdmissionSimulatorTabProps {
  simPreset: SimPreset;
  onPresetChange: (p: SimPreset) => void;
  simNamespace: 'prod' | 'staging';
  onNamespaceChange: (n: 'prod' | 'staging') => void;
  simulating: boolean;
  simResult: SimEvalResult | null;
  onRunSimulation: () => void;
}

const PRESETS: { id: string; key: SimPreset; label: string }[] = [
  { id: 'preset-clean', key: 'clean', label: 'Clean SLSA L3 (sample-app:v1.0.0)' },
  { id: 'preset-unsigned', key: 'unsigned', label: 'Unsigned Image (signature_required)' },
  { id: 'preset-missing-vuln', key: 'missing-vuln', label: 'No Vuln Scan (vuln_scan_missing)' },
  { id: 'preset-vex-affected', key: 'vex-affected', label: 'OpenVEX "affected" (vulnerability_vex_not_waived)' },
  { id: 'preset-tampered', key: 'tampered-layer', label: 'Subject Mismatch (provenance_required)' },
  { id: 'preset-typosquat', key: 'typosquat', label: 'Typosquat crossenv (dependency_risk_gate)' },
  { id: 'preset-stale', key: 'stale-build', label: '45d Stale Build (build_too_old)' },
  { id: 'preset-rollback', key: 'rollback', label: 'Downgrade Replay (rollback_detected)' },
  { id: 'preset-vex', key: 'cve-vex', label: 'CISA KEV + Signed OpenVEX (allow)' },
];

export const AdmissionSimulatorTab = ({
  simPreset,
  onPresetChange,
  simNamespace,
  onNamespaceChange,
  simulating,
  simResult,
  onRunSimulation,
}: AdmissionSimulatorTabProps) => {
  const [showInputJson, setShowInputJson] = useState(false);
  const previewInput = buildOpaInputForPreset(simPreset, simNamespace);

  return (
    <main style={{ display: 'flex', flexDirection: 'column', gap: '16px' }} id="view-simulator">
      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Interactive Admission Simulator &amp; Policy Sandbox</h2>
            <p className="panel-subtitle">
              Evaluates real OPA Rego v1 policy bundles via POST /api/v1/evaluate when connected (or local deterministic mirror when offline)
            </p>
          </div>
          <button
            className="btn btn-sm"
            onClick={() => setShowInputJson((v) => !v)}
          >
            <Code2 size={13} />
            <span>{showInputJson ? 'Hide opaInput JSON' : 'Inspect opaInput JSON'}</span>
          </button>
        </div>

        <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
          <div>
            <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '8px' }}>
              Scenario Preset
            </div>
            <div className="chip-list">
              {PRESETS.map((p) => (
                <button
                  key={p.key}
                  id={p.id}
                  className={`chip ${simPreset === p.key ? 'active' : ''}`}
                  onClick={() => onPresetChange(p.key)}
                >
                  {p.label}
                </button>
              ))}
            </div>
          </div>

          <div style={{ display: 'flex', gap: '12px', alignItems: 'flex-end', flexWrap: 'wrap' }}>
            <div style={{ flex: '1 1 260px' }}>
              <label
                htmlFor="sim-namespace-select"
                style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-secondary)', display: 'block', marginBottom: '6px' }}
              >
                Target Namespace TrustPolicy
              </label>
              <select
                id="sim-namespace-select"
                value={simNamespace}
                onChange={(e) => onNamespaceChange(e.target.value as 'prod' | 'staging')}
                className="select"
                style={{ width: '100%' }}
              >
                <option value="prod">prod (mode: enforce, fail-closed)</option>
                <option value="staging">staging (mode: audit, warning on violation)</option>
              </select>
            </div>

            <button
              id="btn-run-simulation"
              className="btn btn-accent"
              onClick={onRunSimulation}
              disabled={simulating}
              style={{ minWidth: '230px' }}
            >
              {simulating ? (
                <>
                  <RefreshCw size={14} /> Evaluating OPA Rego v1...
                </>
              ) : (
                <>
                  <Play size={14} /> Execute Policy Evaluation
                </>
              )}
            </button>
          </div>

          {showInputJson && (
            <div>
              <div style={{ fontSize: '11.5px', fontWeight: 600, color: 'var(--text-muted)', marginBottom: '6px' }}>
                Input Document Sent to package aegischain.trust
              </div>
              <pre className="code-well" style={{ maxHeight: '260px' }}>
                {JSON.stringify(previewInput, null, 2)}
              </pre>
            </div>
          )}
        </div>
      </section>

      {simResult && (
        <section className="panel">
          <div className="panel-header">
            <div>
              <div className="mono" style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                {simResult.certificateId} &bull; Latency: {simResult.latency} &bull; Source: {simResult.source}
              </div>
              <h3
                style={{
                  fontSize: '18px',
                  fontWeight: 700,
                  marginTop: '2px',
                  color: simResult.verdict === 'allow' ? 'var(--signal-allow)' : 'var(--signal-deny)',
                }}
              >
                {simResult.verdict === 'allow'
                  ? simResult.auditWarning
                    ? 'ADMISSION PERMITTED (AUDIT WARNING)'
                    : 'ADMISSION PERMITTED (ALLOW)'
                  : 'ADMISSION BLOCKED (DENY)'}
              </h3>
            </div>

            <div style={{ textAlign: 'right' }}>
              <div style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                Trust Score
              </div>
              <div
                className="mono tabular"
                style={{
                  fontSize: '22px',
                  fontWeight: 700,
                  color: simResult.score >= 70 ? 'var(--signal-allow)' : 'var(--signal-deny)',
                }}
              >
                {simResult.score} / 100
              </div>
            </div>
          </div>

          <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
            {simResult.reason && (
              <div className="notice-bar notice-deny" style={{ flexDirection: 'column', alignItems: 'flex-start' }}>
                <div>
                  <strong>Rule Failure ({simResult.failedRule}):</strong> {simResult.reason}
                </div>
                {simResult.remediation && (
                  <div className="mono" style={{ fontSize: '11.5px', color: '#86efac' }}>
                    Remediation: {simResult.remediation}
                  </div>
                )}
              </div>
            )}

            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Rule ID</th>
                    <th>Result</th>
                    <th>Evidence / Reason</th>
                  </tr>
                </thead>
                <tbody>
                  {simResult.rules.map((r, idx) => (
                    <tr key={`${r.name}-${idx}`}>
                      <td className="mono" style={{ color: 'var(--text-primary)', fontWeight: 600 }}>
                        {r.name}
                      </td>
                      <td>
                        <span className={`badge ${r.status === 'pass' ? 'badge-allow' : 'badge-deny'}`}>
                          {r.status === 'pass' ? <CheckCircle2 size={10} /> : <XCircle size={10} />}
                          {r.status}
                        </span>
                      </td>
                      <td style={{ color: 'var(--text-secondary)' }}>{r.desc}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>
      )}
    </main>
  );
};
