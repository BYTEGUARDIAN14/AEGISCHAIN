import { CheckCircle2, Code2, Copy, Check, Lock } from 'lucide-react';
import { type ProvenanceNodeData, PROVENANCE_FLOW } from '../types';

interface ProvenanceGraphTabProps {
  selectedNode: ProvenanceNodeData;
  onSelectNode: (node: ProvenanceNodeData) => void;
  copiedId: string | null;
  onCopyJson: (json: string, id: string) => void;
}

export const ProvenanceGraphTab = ({
  selectedNode,
  onSelectNode,
  copiedId,
  onCopyJson,
}: ProvenanceGraphTabProps) => {
  return (
    <main style={{ display: 'flex', flexDirection: 'column', gap: '16px' }} id="view-graph">
      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">End-to-End Cryptographic Provenance Graph</h2>
            <p className="panel-subtitle">
              Chain of custody from Git commit and OIDC workflow through SLSA L3, CycloneDX SBOM, OpenVEX, and immutable pod digest
            </p>
          </div>
          <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
            <span className="badge badge-info">SLSA BUILD LEVEL 3</span>
            <span className="badge badge-allow">DSSE VERIFIED</span>
            <span className="badge badge-neutral">IN-TOTO v1</span>
          </div>
        </div>

        <div className="panel-body">
          {/* Interactive 7-Stage Pipeline */}
          <div className="dag-track" role="list" aria-label="Supply Chain Provenance Stages">
            {PROVENANCE_FLOW.map((node, idx) => (
              <div
                key={node.id}
                id={`node-${node.id}`}
                role="listitem"
                tabIndex={0}
                className={`dag-node ${selectedNode.id === node.id ? 'selected' : ''}`}
                onClick={() => onSelectNode(node)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    onSelectNode(node);
                  }
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span className="mono" style={{ fontSize: '10px', color: 'var(--text-muted)' }}>
                    0{idx + 1} &bull; {node.type}
                  </span>
                  <CheckCircle2 size={13} style={{ color: 'var(--signal-allow)' }} />
                </div>
                <div style={{ fontSize: '13px', fontWeight: 600, color: 'var(--text-primary)' }}>
                  {node.title}
                </div>
                <div
                  className="mono"
                  style={{
                    fontSize: '11px',
                    color: '#7dd3fc',
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                    whiteSpace: 'nowrap',
                  }}
                >
                  {node.subtitle}
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Node Inspector + Raw JSON Statement */}
      <div className="equal-two-col">
        <section className="panel">
          <div className="panel-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Lock size={15} style={{ color: 'var(--accent)' }} />
              <h3 className="panel-title">Verification Claims: {selectedNode.title}</h3>
            </div>
            <span className="badge badge-allow">PROOF OK</span>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <tbody>
                {Object.entries(selectedNode.details).map(([k, v]) => (
                  <tr key={k}>
                    <td className="mono" style={{ width: '36%', color: 'var(--text-muted)' }}>
                      {k}
                    </td>
                    <td className="mono" style={{ color: 'var(--text-primary)', wordBreak: 'break-all' }}>
                      {v}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="panel">
          <div className="panel-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Code2 size={15} style={{ color: 'var(--accent)' }} />
              <h3 className="panel-title">Statement Payload</h3>
            </div>
            {selectedNode.rawJson && (
              <button
                className="btn btn-sm"
                onClick={() => onCopyJson(selectedNode.rawJson || '', selectedNode.id)}
              >
                {copiedId === selectedNode.id ? (
                  <Check size={12} style={{ color: 'var(--signal-allow)' }} />
                ) : (
                  <Copy size={12} />
                )}
                <span>{copiedId === selectedNode.id ? 'Copied' : 'Copy JSON'}</span>
              </button>
            )}
          </div>
          <div className="panel-body">
            <pre className="code-well">{selectedNode.rawJson || '// No payload available'}</pre>
          </div>
        </section>
      </div>
    </main>
  );
};
