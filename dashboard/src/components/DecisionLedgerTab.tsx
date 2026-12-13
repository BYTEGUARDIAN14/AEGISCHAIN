import { AlertTriangle, CheckCircle2, FileText, Lock, RefreshCw, XCircle } from 'lucide-react';
import { type Decision, type LedgerBlock } from '../types';

interface DecisionLedgerTabProps {
  ledgerBlocks: LedgerBlock[];
  ledgerTampered: boolean;
  onTamperLedger: () => void;
  onRestoreLedger: () => void;
  onVerifyProof: () => void;
  searchQuery: string;
  onSearchChange: (q: string) => void;
  namespaceFilter: 'all' | 'prod' | 'staging';
  onNamespaceFilterChange: (n: 'all' | 'prod' | 'staging') => void;
  verdictFilter: 'all' | 'allow' | 'deny';
  onVerdictFilterChange: (v: 'all' | 'allow' | 'deny') => void;
  filteredDecisions: Decision[];
  selectedDecision: Decision | null;
  onSelectDecision: (d: Decision | null) => void;
}

export const DecisionLedgerTab = ({
  ledgerBlocks,
  ledgerTampered,
  onTamperLedger,
  onRestoreLedger,
  onVerifyProof,
  searchQuery,
  onSearchChange,
  namespaceFilter,
  onNamespaceFilterChange,
  verdictFilter,
  onVerdictFilterChange,
  filteredDecisions,
  selectedDecision,
  onSelectDecision,
}: DecisionLedgerTabProps) => {
  return (
    <main style={{ display: 'flex', flexDirection: 'column', gap: '16px' }} id="view-decisions">
      {ledgerTampered && (
        <div className="notice-bar notice-deny">
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <AlertTriangle size={18} />
            <div>
              <strong>CRYPTOGRAPHIC CHAIN CORRUPTION DETECTED</strong>
              <div style={{ fontSize: '12px', opacity: 0.9 }}>
                Block #1 verdict mutated without recomputing downstream SHA-256 `prev_hash` pointers.
              </div>
            </div>
          </div>
          <button id="btn-restore-ledger" className="btn btn-allow btn-sm" onClick={onRestoreLedger}>
            <RefreshCw size={13} /> Restore Clean Ledger
          </button>
        </div>
      )}

      {/* Hash Chain Inspector */}
      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Cryptographic Ledger Hash Chain Inspector</h2>
            <p className="panel-subtitle">
              Append-only SHA-256 decision chain verified via WebCrypto (plus /api/v1/ledger/verify when connected)
            </p>
          </div>
          <div style={{ display: 'flex', gap: '8px' }}>
            <button
              id="btn-tamper-ledger"
              className="btn btn-danger btn-sm"
              onClick={onTamperLedger}
              disabled={ledgerTampered}
            >
              <AlertTriangle size={13} /> Simulate Tamper
            </button>
            <button id="btn-verify-proof" className="btn btn-sm" onClick={onVerifyProof}>
              <Lock size={13} /> Verify Chain Proof
            </button>
          </div>
        </div>

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Idx</th>
                <th>Decision ID</th>
                <th>Subject</th>
                <th>Verdict</th>
                <th>Previous SHA-256</th>
                <th>Block Digest</th>
              </tr>
            </thead>
            <tbody>
              {ledgerBlocks.map((b) => (
                <tr
                  key={b.index}
                  style={
                    b.tampered
                      ? { background: 'var(--signal-deny-bg)', color: '#fecaca' }
                      : undefined
                  }
                >
                  <td className="mono tabular" style={{ fontWeight: 600 }}>#{b.index}</td>
                  <td className="mono" style={{ color: 'var(--text-primary)', fontWeight: 600 }}>
                    {b.decisionId}
                  </td>
                  <td className="mono" style={{ maxWidth: '240px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {b.image}
                  </td>
                  <td>
                    <span className={`badge ${b.verdict === 'allow' ? 'badge-allow' : 'badge-deny'}`}>
                      {b.verdict}
                    </span>
                    {b.tampered && (
                      <span className="badge badge-deny" style={{ marginLeft: '6px' }}>
                        TAMPERED
                      </span>
                    )}
                  </td>
                  <td className="mono" style={{ color: 'var(--text-muted)' }}>
                    {b.prevHash ? `${b.prevHash.slice(0, 14)}...` : '—'}
                  </td>
                  <td className="mono" style={{ color: b.tampered ? 'var(--signal-deny)' : '#7dd3fc' }}>
                    {b.hash ? `${b.hash.slice(0, 20)}...` : 'pending'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Filterable Decisions Explorer + Side Inspector */}
      <div className="two-col-grid">
        <section className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Admission Decisions Explorer</h2>
              <p className="panel-subtitle">Query webhook decisions by digest, image, namespace, or verdict</p>
            </div>
            <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
              <input
                type="text"
                placeholder="Filter image or digest..."
                value={searchQuery}
                onChange={(e) => onSearchChange(e.target.value)}
                className="input input-mono"
                style={{ width: '210px', padding: '6px 10px', fontSize: '12px' }}
              />
              <select
                value={namespaceFilter}
                onChange={(e) => onNamespaceFilterChange(e.target.value as 'all' | 'prod' | 'staging')}
                className="select"
                style={{ padding: '6px 10px', fontSize: '12px' }}
              >
                <option value="all">All Namespaces</option>
                <option value="prod">prod</option>
                <option value="staging">staging</option>
              </select>
              <select
                value={verdictFilter}
                onChange={(e) => onVerdictFilterChange(e.target.value as 'all' | 'allow' | 'deny')}
                className="select"
                style={{ padding: '6px 10px', fontSize: '12px' }}
              >
                <option value="all">All Verdicts</option>
                <option value="allow">Allow</option>
                <option value="deny">Deny</option>
              </select>
            </div>
          </div>

          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Image</th>
                  <th>Namespace</th>
                  <th>Verdict</th>
                  <th>Score</th>
                </tr>
              </thead>
              <tbody>
                {filteredDecisions.map((d) => (
                  <tr
                    key={d.id}
                    className={`row-clickable ${selectedDecision?.id === d.id ? 'row-selected' : ''}`}
                    onClick={() => onSelectDecision(d)}
                  >
                    <td className="mono" style={{ color: '#7dd3fc', fontWeight: 600 }}>{d.id}</td>
                    <td className="mono" style={{ maxWidth: '250px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {d.image}
                    </td>
                    <td className="mono">{d.namespace}</td>
                    <td>
                      <span className={`badge ${d.verdict === 'allow' ? 'badge-allow' : 'badge-deny'}`}>
                        {d.verdict}
                      </span>
                    </td>
                    <td className="mono tabular" style={{ color: 'var(--text-primary)' }}>
                      {d.trustScore}/100
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* Selected Decision Inspector */}
        <section className="panel">
          <div className="panel-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <FileText size={15} style={{ color: 'var(--accent)' }} />
              <h3 className="panel-title">
                {selectedDecision ? `Decision Detail: ${selectedDecision.id}` : 'Select a Decision'}
              </h3>
            </div>
            {selectedDecision && (
              <span className={`badge ${selectedDecision.verdict === 'allow' ? 'badge-allow' : 'badge-deny'}`}>
                {selectedDecision.verdict} ({selectedDecision.mode})
              </span>
            )}
          </div>

          {selectedDecision && (
            <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '6px', fontSize: '12px' }}>
                <div>
                  <span style={{ color: 'var(--text-muted)' }}>Subject: </span>
                  <span className="mono" style={{ color: 'var(--text-primary)', wordBreak: 'break-all' }}>
                    {selectedDecision.image}
                  </span>
                </div>
                <div>
                  <span style={{ color: 'var(--text-muted)' }}>Digest: </span>
                  <span className="mono" style={{ color: 'var(--text-secondary)', wordBreak: 'break-all' }}>
                    {selectedDecision.digest}
                  </span>
                </div>
              </div>

              {selectedDecision.failedRule ? (
                <div className="notice-bar notice-deny" style={{ flexDirection: 'column', alignItems: 'flex-start' }}>
                  <div style={{ fontWeight: 600 }}>Failed Gate: {selectedDecision.failedRule}</div>
                  <div>{selectedDecision.reason}</div>
                  {selectedDecision.remediation && (
                    <div className="mono" style={{ fontSize: '11.5px', color: '#86efac' }}>
                      Remediation: {selectedDecision.remediation}
                    </div>
                  )}
                </div>
              ) : (
                <div className="notice-bar notice-allow">
                  <span style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <CheckCircle2 size={15} /> All mandatory fail-closed Rego v1 gates passed.
                  </span>
                </div>
              )}

              {selectedDecision.rulesEvaluated && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                  <div style={{ fontSize: '11px', fontWeight: 600, textTransform: 'uppercase', letterSpacing: '0.05em', color: 'var(--text-muted)' }}>
                    Rule Evaluation Trace
                  </div>
                  {selectedDecision.rulesEvaluated.map((r) => (
                    <div
                      key={r.name}
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        padding: '6px 10px',
                        borderRadius: 'var(--radius-sm)',
                        background: 'var(--bg-code)',
                        border: '1px solid var(--border-subtle)',
                      }}
                    >
                      <span className="mono" style={{ fontSize: '12px', color: 'var(--text-primary)' }}>
                        {r.name}
                      </span>
                      <span className={`badge ${r.status === 'pass' ? 'badge-allow' : 'badge-deny'}`}>
                        {r.status === 'pass' ? <CheckCircle2 size={10} /> : <XCircle size={10} />}
                        {r.status}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </section>
      </div>
    </main>
  );
};
