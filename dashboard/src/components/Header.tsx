import { Shield, Play, RefreshCw, Terminal } from 'lucide-react';

interface HeaderProps {
  apiOffline: boolean;
  ledgerTampered: boolean;
  onOpenSimulator: () => void;
  onRefreshLive: () => void;
  onVerifyLedger: () => void;
}

export const Header = ({
  apiOffline,
  ledgerTampered,
  onOpenSimulator,
  onRefreshLive,
  onVerifyLedger,
}: HeaderProps) => {
  return (
    <header className="topbar">
      <div className="topbar-brand">
        <div className="brand-mark" aria-hidden="true">
          <Shield size={16} />
        </div>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <h1 className="brand-title">AEGISCHAIN</h1>
            <span className="badge badge-info">v1.0.0</span>
          </div>
          <p className="brand-sub">
            Software Supply Chain Trust Engine &amp; Admission Controller
          </p>
        </div>
      </div>

      <div className="topbar-telemetry">
        <div className="telemetry-chip" id="badge-api-status">
          <span className={`status-dot ${apiOffline ? 'status-dot-amber' : 'status-dot-green'}`} />
          <span>
            Engine:{' '}
            <strong className="mono">{apiOffline ? 'OFFLINE (Fixtures)' : 'LIVE (:8081)'}</strong>
          </span>
        </div>

        <div className="telemetry-chip" id="badge-cluster-status">
          <span className="status-dot status-dot-blue" />
          <span>
            Cluster: <strong className="mono">kind-aegischain</strong>
          </span>
        </div>

        <div className="telemetry-chip" id="badge-ledger-status">
          <span className={`status-dot ${ledgerTampered ? 'status-dot-red' : 'status-dot-green'}`} />
          <span>
            Ledger:{' '}
            <strong className="mono">{ledgerTampered ? 'CHAIN BROKEN' : 'SHA-256 VERIFIED'}</strong>
          </span>
        </div>

        <button
          id="header-btn-refresh"
          className="btn btn-sm"
          onClick={onRefreshLive}
          title="Re-query Trust Engine API"
        >
          <RefreshCw size={13} />
          <span>Sync</span>
        </button>

        <button
          id="header-btn-verify-ledger"
          className="btn btn-sm"
          onClick={onVerifyLedger}
          title="Verify Merkle ledger hash chain"
        >
          <Terminal size={13} />
          <span>Verify Ledger</span>
        </button>

        <button
          id="header-btn-simulate"
          className="btn btn-accent btn-sm"
          onClick={onOpenSimulator}
          title="Open OPA policy evaluator"
        >
          <Play size={13} />
          <span>Evaluate</span>
        </button>
      </div>
    </header>
  );
};
