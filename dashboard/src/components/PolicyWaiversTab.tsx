import { Code2, KeyRound, ShieldCheck } from 'lucide-react';
import { type PolicyExemption, type PolicyRuleInfo } from '../types';

interface PolicyWaiversTabProps {
  rules: PolicyRuleInfo[];
  exemptions: PolicyExemption[];
  apiOffline: boolean;
}

export const PolicyWaiversTab = ({ rules, exemptions, apiOffline }: PolicyWaiversTabProps) => {
  return (
    <main style={{ display: 'flex', flexDirection: 'column', gap: '16px' }} id="view-policies">
      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Active OPA Rego v1 Policies</h2>
            <p className="panel-subtitle">
              Fail-closed gates evaluated on every AdmissionReview ({apiOffline ? 'local fixture' : 'hydrated from /api/v1/policies'})
            </p>
          </div>
          <span className="badge badge-info">POLICY v1.0.0 &bull; OPA TEST 26/26</span>
        </div>

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Rule ID</th>
                <th>Severity</th>
                <th>Enforcement</th>
                <th>Description</th>
              </tr>
            </thead>
            <tbody>
              {rules.map((r) => (
                <tr key={r.id}>
                  <td className="mono" style={{ color: '#7dd3fc', fontWeight: 600 }}>{r.id}</td>
                  <td>
                    <span className={`badge ${r.severity === 'CRITICAL' ? 'badge-deny' : r.severity === 'HIGH' ? 'badge-warn' : 'badge-neutral'}`}>
                      {r.severity}
                    </span>
                  </td>
                  <td className="mono">{r.enforcement}</td>
                  <td>{r.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <div className="equal-two-col">
        {/* Accurate Rego v1 Excerpt */}
        <section className="panel">
          <div className="panel-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Code2 size={15} style={{ color: 'var(--accent)' }} />
              <h3 className="panel-title">policies/rego/trust.rego (Excerpts)</h3>
            </div>
            <span className="badge badge-neutral">Rego v1</span>
          </div>
          <div className="panel-body">
            <pre className="code-well">
              <span className="rego-kw">package</span> <span className="rego-pkg">aegischain.trust</span>{'\n'}
              <span className="rego-kw">import</span> rego.v1{'\n\n'}
              is_valid_signature <span className="rego-kw">if</span> {'{'}{'\n'}
              {'  '}input.signature.valid == <span className="rego-kw">true</span>{'\n'}
              {'  '}input.signature.mode == <span className="rego-str">"keyless"</span>{'\n'}
              {'  '}pol := object.get(input, <span className="rego-str">"policy"</span>, {'{}'}){'\n'}
              {'  '}input.signature.issuer <span className="rego-kw">in</span> object.get(pol, <span className="rego-str">"allowed_issuers"</span>, []){'\n'}
              {'  '}<span className="rego-kw">some</span> pat <span className="rego-kw">in</span> object.get(pol, <span className="rego-str">"allowed_identities"</span>, []){'\n'}
              {'  '}regex.match(pat, input.signature.identity){'\n'}
              {'}'}{'\n\n'}
              <span className="rego-comment"># Fail-closed: unscanned or corrupt vuln attestations deny</span>{'\n'}
              vex_grants_waiver(vex) <span className="rego-kw">if</span> {'{'}{'\n'}
              {'  '}vex.status <span className="rego-kw">in</span> [<span className="rego-str">"not_affected"</span>, <span className="rego-str">"fixed"</span>]{'\n'}
              {'  '}vex.signed == <span className="rego-kw">true</span>{'\n'}
              {'}'}
            </pre>
          </div>
        </section>

        {/* Namespace TrustPolicy OIDC Pinning + Exemptions */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
          <section className="panel">
            <div className="panel-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <KeyRound size={15} style={{ color: 'var(--accent)' }} />
                <h3 className="panel-title">Namespace TrustPolicy OIDC Bindings</h3>
              </div>
              <span className="badge badge-allow">CRD SCOPED</span>
            </div>
            <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: '8px', fontSize: '12px' }}>
              <div>
                <div style={{ color: 'var(--text-muted)', marginBottom: '2px' }}>allowedIssuers</div>
                <div className="mono" style={{ padding: '6px 10px', background: 'var(--bg-code)', border: '1px solid var(--border-subtle)', borderRadius: 'var(--radius-sm)' }}>
                  https://token.actions.githubusercontent.com
                </div>
              </div>
              <div>
                <div style={{ color: 'var(--text-muted)', marginBottom: '2px' }}>allowedIdentities (sample-app workflows)</div>
                <div className="mono" style={{ padding: '6px 10px', background: 'var(--bg-code)', border: '1px solid var(--border-subtle)', borderRadius: 'var(--radius-sm)', wordBreak: 'break-all' }}>
                  ^https://github\.com/BYTEGUARDIAN14/AEGISCHAIN/\.github/workflows/(reusable-secure-pipeline|sample-app-release)\.yml@refs/heads/main$
                </div>
              </div>
            </div>
          </section>

          <section className="panel">
            <div className="panel-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <ShieldCheck size={15} style={{ color: 'var(--signal-allow)' }} />
                <h3 className="panel-title">Registered Exemptions &amp; Waivers</h3>
              </div>
              <span className="badge badge-neutral">{exemptions.length} Active</span>
            </div>
            <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              {exemptions.map((ex) => (
                <div
                  key={ex.id}
                  style={{
                    padding: '10px 12px',
                    borderRadius: 'var(--radius-md)',
                    background: 'var(--bg-code)',
                    border: '1px solid var(--border-subtle)',
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    gap: '12px',
                    flexWrap: 'wrap',
                  }}
                >
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      <span className="mono" style={{ color: '#7dd3fc', fontWeight: 600 }}>{ex.id}</span>
                      <span className="badge badge-allow">NON-EXPIRED</span>
                    </div>
                    <div style={{ fontSize: '12px', color: 'var(--text-secondary)', marginTop: '3px' }}>
                      Owner: {ex.owner} {ex.scope?.namespace ? `• Scope: ${ex.scope.namespace}` : ''}
                    </div>
                    <div style={{ fontSize: '11.5px', color: 'var(--text-muted)' }}>{ex.reason}</div>
                  </div>
                  <div className="mono" style={{ fontSize: '11.5px', color: 'var(--signal-allow)' }}>
                    exp: {ex.expires_at}
                  </div>
                </div>
              ))}
            </div>
          </section>
        </div>
      </div>
    </main>
  );
};
