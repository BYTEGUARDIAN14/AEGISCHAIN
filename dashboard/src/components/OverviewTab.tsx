import { ArrowUpRight, CheckCircle2, Play, ShieldAlert, XCircle } from 'lucide-react';
import { type Decision, EMPIRICAL_BENCHMARKS } from '../types';

interface OverviewTabProps {
  decisions: Decision[];
  policyCount: number;
  apiOffline: boolean;
  onSelectDecision: (d: Decision) => void;
  onOpenSimulator: () => void;
}

export const OverviewTab = ({
  decisions,
  policyCount,
  apiOffline,
  onSelectDecision,
  onOpenSimulator,
}: OverviewTabProps) => {
  const allowCount = decisions.filter((d) => d.verdict === 'allow').length;
  const denyCount = decisions.filter((d) => d.verdict === 'deny').length;
  const meanScore =
    decisions.length > 0
      ? (decisions.reduce((sum, d) => sum + d.trustScore, 0) / decisions.length).toFixed(1)
      : '0.0';

  const strideControls = [
    {
      cat: 'Spoofing',
      control: 'Keyless OIDC + ECDSA keys pinned in namespace TrustPolicy (allowedIssuers / allowedIdentities)',
      proof: 'Scenario 05 & kubectl',
    },
    {
      cat: 'Tampering',
      control: 'Mutating /validate + /mutate pin tags to @sha256 and check DSSE PAE + SLSA subject_digest',
      proof: 'Scenario 03 & 18',
    },
    {
      cat: 'Repudiation',
      control: 'Append-only SHA-256 hash-chained ledger with persisted tag/build-time state across restarts',
      proof: 'Scenario 13 & 19',
    },
    {
      cat: 'Info Disclosure',
      control: 'AST install-script scanner + bundled OSV MAL-* lookup + cosign.key excluded from container images',
      proof: 'Scenario 09 & Dockerfile',
    },
    {
      cat: 'Denial of Service',
      control: 'Fail-closed AdmissionConfiguration in prod/default; kube-system & cert-manager excluded',
      proof: 'Scenario 14 & Helm chart',
    },
    {
      cat: 'Elevation',
      control: 'privileged, hostNetwork, and hostPath blocked unless signed security exception is verified',
      proof: 'Scenario 11',
    },
  ];

  return (
    <main style={{ display: 'flex', flexDirection: 'column', gap: '16px' }} id="view-overview">
      {/* Grounded KPI Strip */}
      <section className="kpi-strip" aria-label="Telemetry Summary">
        <div className="kpi-cell">
          <div className="kpi-label">
            <span>Admission Ledger Feed</span>
            <CheckCircle2 size={14} style={{ color: 'var(--signal-allow)' }} />
          </div>
          <div className="kpi-number">
            {decisions.length}{' '}
            <span style={{ fontSize: '13px', color: 'var(--text-muted)', fontWeight: 400 }}>
              ({allowCount} allow / {denyCount} deny)
            </span>
          </div>
          <div className="kpi-note">
            Source: {apiOffline ? 'Local sample fixture' : 'Trust Engine /api/v1/decisions'}
          </div>
        </div>

        <div className="kpi-cell">
          <div className="kpi-label">
            <span>Attack Lab Pass Rate</span>
            <ShieldAlert size={14} style={{ color: 'var(--signal-deny)' }} />
          </div>
          <div className="kpi-number">
            100%{' '}
            <span style={{ fontSize: '13px', color: 'var(--text-muted)', fontWeight: 400 }}>
              ({EMPIRICAL_BENCHMARKS.attackLabLive})
            </span>
          </div>
          <div className="kpi-note">
            {EMPIRICAL_BENCHMARKS.attackLabEngine} in-process + live registry/COSIGN suites
          </div>
        </div>

        <div className="kpi-cell">
          <div className="kpi-label">
            <span>Mean Decision Score</span>
            <span className="badge badge-neutral">{decisions.length} records</span>
          </div>
          <div className="kpi-number">
            {meanScore}{' '}
            <span style={{ fontSize: '13px', color: 'var(--text-muted)', fontWeight: 400 }}>/ 100</span>
          </div>
          <div className="kpi-note">Across {policyCount} fail-closed OPA Rego v1 gates</div>
        </div>

        <div className="kpi-cell">
          <div className="kpi-label">
            <span>Kind Cluster p95 (Run 2)</span>
            <span className="badge badge-allow">SLO &lt; 300ms</span>
          </div>
          <div className="kpi-number">
            {EMPIRICAL_BENCHMARKS.kindWarmP95Ms}{' '}
            <span style={{ fontSize: '13px', color: 'var(--text-muted)', fontWeight: 400 }}>ms warm</span>
          </div>
          <div className="kpi-note">
            Cold p95: {EMPIRICAL_BENCHMARKS.kindColdP95Ms} ms &bull; In-proc p95: {EMPIRICAL_BENCHMARKS.inProcessWarmP95Ms} ms
          </div>
        </div>
      </section>

      {/* Main Split: Recent Admission Feed + Guardrails & Cluster Latency */}
      <div className="two-col-grid">
        <section className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Recent Admission Evaluations</h2>
              <p className="panel-subtitle">
                Click any decision row to inspect its Rego rule trace and cryptographic digest
              </p>
            </div>
            <button className="btn btn-sm" onClick={onOpenSimulator}>
              <Play size={12} /> Run Policy Evaluation
            </button>
          </div>

          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Decision</th>
                  <th>Image</th>
                  <th>Namespace</th>
                  <th>Verdict</th>
                  <th>Score</th>
                  <th>Time</th>
                </tr>
              </thead>
              <tbody>
                {decisions.map((d) => (
                  <tr
                    key={d.id}
                    className="row-clickable"
                    onClick={() => onSelectDecision(d)}
                  >
                    <td className="mono" style={{ color: '#7dd3fc', fontWeight: 600 }}>
                      {d.id}
                    </td>
                    <td
                      className="mono"
                      style={{ maxWidth: '165px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', color: 'var(--text-primary)' }}
                      title={d.image}
                    >
                      {d.image}
                    </td>
                    <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                      {d.namespace} <span style={{ color: 'var(--text-muted)' }}>({d.mode})</span>
                    </td>
                    <td>
                      <span className={`badge ${d.verdict === 'allow' ? 'badge-allow' : 'badge-deny'}`}>
                        {d.verdict === 'allow' ? <CheckCircle2 size={11} /> : <XCircle size={11} />}
                        {d.verdict}
                      </span>
                    </td>
                    <td className="mono tabular" style={{ color: 'var(--text-primary)', fontWeight: 600, whiteSpace: 'nowrap' }}>
                      {d.trustScore}/100
                    </td>
                    <td style={{ color: 'var(--text-muted)', whiteSpace: 'nowrap', fontSize: '11.5px' }}>
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                        {d.timestamp.length > 16 ? `${d.timestamp.slice(0, 10)}` : d.timestamp} <ArrowUpRight size={12} />
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* Right Column: Namespace Policies + Measured Latency Table */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
          <section className="panel">
            <div className="panel-header">
              <div>
                <h2 className="panel-title">Namespace TrustPolicy Bindings</h2>
                <p className="panel-subtitle">CRD-backed enforcement &amp; webhook exclusions</p>
              </div>
            </div>
            <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: '8px', padding: '14px' }}>
              {[
                { ns: 'prod', desc: 'Risk <= 65 • Age <= 30d • Keyless workflows pinned', pill: 'badge-deny', label: 'ENFORCE' },
                { ns: 'staging', desc: 'Pre-release audit alerts with admission warnings', pill: 'badge-warn', label: 'AUDIT' },
                { ns: 'default', desc: 'Unmanaged workload fail-closed baseline', pill: 'badge-deny', label: 'ENFORCE' },
                { ns: 'kube-system / cert-manager', desc: 'Control plane & TLS CA injector', pill: 'badge-neutral', label: 'EXCLUDED' },
              ].map((item) => (
                <div
                  key={item.ns}
                  style={{
                    padding: '9px 12px',
                    borderRadius: 'var(--radius-md)',
                    background: 'var(--bg-code)',
                    border: '1px solid var(--border-subtle)',
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    gap: '10px',
                  }}
                >
                  <div>
                    <div className="mono" style={{ fontSize: '12.5px', fontWeight: 600, color: 'var(--text-primary)' }}>
                      {item.ns}
                    </div>
                    <div style={{ fontSize: '11.5px', color: 'var(--text-muted)' }}>{item.desc}</div>
                  </div>
                  <span className={`badge ${item.pill}`}>{item.label}</span>
                </div>
              ))}
            </div>
          </section>

          <section className="panel">
            <div className="panel-header">
              <div>
                <h2 className="panel-title">Verified Cluster vs Engine Latencies</h2>
                <p className="panel-subtitle">Cited to bench/results/kind-cluster-bench.json &amp; benchmarks.json</p>
              </div>
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Suite / Path</th>
                    <th>p50</th>
                    <th>p95</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td>kind Cold (20 distinct attested imgs)</td>
                    <td className="mono tabular">{EMPIRICAL_BENCHMARKS.kindColdP50Ms} ms</td>
                    <td className="mono tabular">{EMPIRICAL_BENCHMARKS.kindColdP95Ms} ms</td>
                  </tr>
                  <tr>
                    <td>kind Warm (100 cached dry-run pods)</td>
                    <td className="mono tabular">{EMPIRICAL_BENCHMARKS.kindWarmP50Ms} ms</td>
                    <td className="mono tabular">{EMPIRICAL_BENCHMARKS.kindWarmP95Ms} ms</td>
                  </tr>
                  <tr>
                    <td>In-Process Rego (500 concurrent reqs)</td>
                    <td className="mono tabular">2.13 ms</td>
                    <td className="mono tabular">{EMPIRICAL_BENCHMARKS.inProcessWarmP95Ms} ms</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>
        </div>
      </div>

      {/* STRIDE Control Matrix */}
      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">STRIDE Supply Chain Control Mapping</h2>
            <p className="panel-subtitle">Direct mapping from threat vector to enforced control and empirical test</p>
          </div>
          <span className="badge badge-allow">6 / 6 VERIFIED</span>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Category</th>
                <th>Enforced Technical Control</th>
                <th>Verification</th>
              </tr>
            </thead>
            <tbody>
              {strideControls.map((row) => (
                <tr key={row.cat}>
                  <td style={{ fontWeight: 600, color: 'var(--text-primary)', whiteSpace: 'nowrap' }}>{row.cat}</td>
                  <td>{row.control}</td>
                  <td>
                    <span className="badge badge-neutral">{row.proof}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </main>
  );
};
