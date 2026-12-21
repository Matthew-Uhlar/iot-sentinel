import { useState } from 'react';
import {
  approveAction,
  investigateDevice,
  proposeAction,
  rejectAction,
  undoAction,
  updateDeviceStatus,
  updateFindingStatus,
} from '../api';
import type { DeviceDetail } from '../types';

interface DeviceDetailDrawerProps {
  detail: DeviceDetail | null;
  loading: boolean;
  isAdmin: boolean;
  token: string;
  onClose: () => void;
  onMutated: () => void;
}

export function DeviceDetailDrawer({
  detail,
  loading,
  isAdmin,
  token,
  onClose,
  onMutated,
}: DeviceDetailDrawerProps) {
  const [busy, setBusy] = useState(false);
  const [investigating, setInvestigating] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!detail && !loading) {
    return null;
  }

  async function handleStatusChange(newStatus: string) {
    if (!detail) return;
    setBusy(true);
    setError(null);
    try {
      await updateDeviceStatus(token, detail.id, newStatus);
      onMutated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Status update failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleFindingStatus(findingId: number, status: string) {
    setBusy(true);
    setError(null);
    try {
      await updateFindingStatus(token, findingId, status);
      onMutated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Finding update failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleInvestigate() {
    if (!detail) return;
    setInvestigating(true);
    setError(null);
    try {
      await investigateDevice(token, detail.id);
      onMutated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'AI investigation failed.');
    } finally {
      setInvestigating(false);
    }
  }

  async function handleProposeIsolation() {
    if (!detail) return;
    setBusy(true);
    setError(null);
    try {
      const reason =
        detail.findings.length > 0
          ? `Proposed isolation due to risk score ${detail.riskScore} (${detail.findings[0].title}).`
          : `Manual isolation requested for ${detail.hostname || detail.ip} pending review.`;
      await proposeAction(token, detail.id, 'isolate', reason);
      onMutated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to propose isolation.');
    } finally {
      setBusy(false);
    }
  }

  async function handleActionOperation(fn: () => Promise<unknown>) {
    setBusy(true);
    setError(null);
    try {
      await fn();
      onMutated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Action update failed.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="drawer-backdrop" role="dialog" aria-modal="true" onClick={onClose}>
      <aside className="drawer" onClick={(e) => e.stopPropagation()}>
        <div className="drawer-header">
          <div>
            <h2>{detail ? detail.hostname || detail.ip : 'Loading device...'}</h2>
            {detail && (
              <div className="mono" style={{ color: 'var(--ink-secondary)', marginTop: 4 }}>
                {detail.ip} · {detail.mac || 'No MAC'}
              </div>
            )}
          </div>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', justifyContent: 'flex-end' }}>
            {detail && isAdmin && (
              <>
                <button
                  id="investigate-device-btn"
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={investigating || busy}
                  onClick={() => void handleInvestigate()}
                >
                  {investigating ? 'Investigating...' : 'Investigate with AI'}
                </button>
                {detail.status !== 'isolated' && (
                  <button
                    id="propose-isolation-btn"
                    type="button"
                    className="btn btn-sm"
                    disabled={busy || investigating}
                    onClick={() => void handleProposeIsolation()}
                  >
                    Propose Isolation
                  </button>
                )}
              </>
            )}
            <button id="close-drawer-btn" type="button" className="btn btn-sm" onClick={onClose}>
              Close
            </button>
          </div>
        </div>

        <div className="drawer-body">
          {loading && !detail ? (
            <p style={{ color: 'var(--ink-secondary)' }}>Loading device history and findings...</p>
          ) : detail ? (
            <>
              {error && <div className="error-banner">{error}</div>}

              <div className="meta-grid">
                <div>
                  <div className="meta-label">Device Type</div>
                  <div className="meta-value" style={{ textTransform: 'capitalize' }}>
                    {detail.deviceType.replace('_', ' ')} ({Math.round(detail.typeConfidence * 100)}%)
                  </div>
                </div>
                <div>
                  <div className="meta-label">Risk Score</div>
                  <div className="meta-value">
                    <span className={`badge badge-${detail.riskLevel}`}>
                      {detail.riskScore} · {detail.riskLevel}
                    </span>
                  </div>
                </div>
                <div>
                  <div className="meta-label">Vendor</div>
                  <div className="meta-value">
                    {detail.vendor || (detail.macRandomized ? 'Randomized MAC (local bit set)' : 'Unknown')}
                  </div>
                </div>
                <div>
                  <div className="meta-label">Status</div>
                  <div className="meta-value" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <span className="badge badge-neutral">{detail.status}</span>
                    {isAdmin && (
                      <select
                        aria-label="Update device status"
                        className="select"
                        style={{ height: 28, fontSize: 12 }}
                        value={detail.status}
                        disabled={busy}
                        onChange={(e) => handleStatusChange(e.target.value)}
                      >
                        <option value="active">active</option>
                        <option value="trusted">trusted</option>
                        <option value="flagged">flagged</option>
                        <option value="isolated">isolated</option>
                      </select>
                    )}
                  </div>
                </div>
                <div>
                  <div className="meta-label">First Seen</div>
                  <div className="meta-value">{new Date(detail.firstSeen).toLocaleString()}</div>
                </div>
                <div>
                  <div className="meta-label">Last Seen</div>
                  <div className="meta-value">{new Date(detail.lastSeen).toLocaleString()}</div>
                </div>
              </div>

              {detail.proposedActions?.length > 0 && (
                <section>
                  <h3 className="section-title">
                    Actions &amp; Approvals ({detail.proposedActions.length})
                  </h3>
                  <div className="item-list">
                    {detail.proposedActions.map((act) => {
                      const summaryText =
                        typeof act.result?.summary === 'string' ? act.result.summary : null;
                      const isPending = act.status === 'pending';
                      const canUndo = act.status === 'completed' || act.status === 'dispatched';
                      return (
                        <div key={act.id} className="list-card">
                          <div className="list-card-header">
                            <strong style={{ textTransform: 'capitalize' }}>
                              #{act.id} · {act.kind}
                            </strong>
                            <span
                              className={`badge ${
                                isPending
                                  ? 'badge-medium'
                                  : act.status === 'completed'
                                    ? 'badge-high'
                                    : act.status === 'reverted' || act.status === 'rejected'
                                      ? 'badge-low'
                                      : 'badge-neutral'
                              }`}
                            >
                              {act.status}
                            </span>
                          </div>
                          <p style={{ margin: '4px 0', color: 'var(--ink-secondary)', fontSize: 13 }}>
                            {act.reason}
                          </p>
                          {summaryText && (
                            <p style={{ margin: '4px 0', color: 'var(--ink-primary)', fontSize: 12.5 }}>
                              {summaryText}
                            </p>
                          )}
                          <div
                            style={{
                              display: 'flex',
                              alignItems: 'center',
                              justifyContent: 'space-between',
                              flexWrap: 'wrap',
                              gap: 8,
                              marginTop: 6,
                            }}
                          >
                            <span style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
                              Requested by {act.requestedBy}
                              {act.approvedBy ? ` · Reviewed by ${act.approvedBy}` : ''}
                            </span>
                            {isAdmin && (
                              <div style={{ display: 'flex', gap: 6 }}>
                                {isPending && (
                                  <>
                                    <button
                                      type="button"
                                      className="btn btn-primary btn-sm"
                                      disabled={busy}
                                      onClick={() =>
                                        void handleActionOperation(() =>
                                          approveAction(token, act.id)
                                        )
                                      }
                                    >
                                      Approve &amp; Execute
                                    </button>
                                    <button
                                      type="button"
                                      className="btn btn-sm"
                                      disabled={busy}
                                      onClick={() =>
                                        void handleActionOperation(() =>
                                          rejectAction(token, act.id, 'Declined by admin')
                                        )
                                      }
                                    >
                                      Reject
                                    </button>
                                  </>
                                )}
                                {canUndo && (
                                  <button
                                    type="button"
                                    className="btn btn-sm"
                                    disabled={busy}
                                    onClick={() =>
                                      void handleActionOperation(() =>
                                        undoAction(token, act.id, 'One-click undo from device drawer')
                                      )
                                    }
                                  >
                                    One-Click Undo
                                  </button>
                                )}
                              </div>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </section>
              )}

              {detail.fingerprintReasons?.length > 0 && (
                <section>
                  <h3 className="section-title">Classification Evidence</h3>
                  <ul style={{ margin: 0, paddingLeft: 18, color: 'var(--ink-secondary)' }}>
                    {detail.fingerprintReasons.map((reason, idx) => (
                      <li key={idx}>{reason}</li>
                    ))}
                  </ul>
                </section>
              )}

              {detail.softwareHints?.length > 0 && (
                <section>
                  <h3 className="section-title">Detected Software Hints</h3>
                  <div className="untrusted-box">
                    <div className="untrusted-tag">Untrusted device text</div>
                    <div className="port-list" style={{ marginTop: 4 }}>
                      {detail.softwareHints.map((hint, idx) => (
                        <span key={idx} className="port-pill">
                          {hint.value}
                        </span>
                      ))}
                    </div>
                  </div>
                </section>
              )}

              <section>
                <h3 className="section-title">Findings ({detail.findings.length})</h3>
                {detail.findings.length === 0 ? (
                  <p style={{ margin: 0, color: 'var(--ink-muted)' }}>No findings recorded for this device.</p>
                ) : (
                  <div className="item-list">
                    {detail.findings.map((finding) => (
                      <div key={finding.id} className="list-card">
                        <div className="list-card-header">
                          <strong>{finding.title}</strong>
                          <div style={{ display: 'flex', gap: 6 }}>
                            {finding.cveId && (
                              <span className="port-pill risky">{finding.cveId}</span>
                            )}
                            <span className={`badge badge-${finding.severity}`}>
                              {finding.severity} · +{finding.points}
                            </span>
                          </div>
                        </div>
                        <p style={{ margin: '4px 0', color: 'var(--ink-secondary)', fontSize: 13 }}>
                          {finding.detail}
                        </p>
                        <p style={{ margin: '4px 0 8px', fontSize: 12.5 }}>
                          <strong>Recommendation:</strong> {finding.recommendation}
                        </p>
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                          <span className="badge badge-neutral">
                            {finding.status} · by {finding.createdBy === 'agent' ? 'AI agent' : 'rule'}
                          </span>
                          {isAdmin && finding.status === 'open' && (
                            <div style={{ display: 'flex', gap: 6 }}>
                              <button
                                type="button"
                                className="btn btn-sm"
                                disabled={busy}
                                onClick={() => handleFindingStatus(finding.id, 'acknowledged')}
                              >
                                Acknowledge
                              </button>
                              <button
                                type="button"
                                className="btn btn-sm"
                                disabled={busy}
                                onClick={() => handleFindingStatus(finding.id, 'resolved')}
                              >
                                Resolve
                              </button>
                            </div>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </section>

              {detail.agentRuns?.length > 0 && (
                <section>
                  <h3 className="section-title">
                    AI Investigation Traces ({detail.agentRuns.length})
                  </h3>
                  <div className="item-list">
                    {detail.agentRuns.map((run) => (
                      <div key={run.id} className="list-card">
                        <div className="list-card-header">
                          <span style={{ fontWeight: 600, fontSize: 13 }}>
                            Run #{run.id} · {run.steps} steps · {run.tokens} tokens
                          </span>
                          <span className="badge badge-neutral">{run.outcome}</span>
                        </div>
                        <div className="port-list" style={{ marginTop: 6 }}>
                          {run.toolCalls?.map((tc, idx) => (
                            <span
                              key={idx}
                              className={`port-pill ${tc.ok === false ? 'risky' : ''}`}
                            >
                              {tc.tool || tc.event || 'step'}
                            </span>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                </section>
              )}

              <section>
                <h3 className="section-title">Scan History ({detail.observations.length})</h3>
                {detail.observations.length === 0 ? (
                  <p style={{ margin: 0, color: 'var(--ink-muted)' }}>No observation snapshots yet.</p>
                ) : (
                  <div className="item-list">
                    {detail.observations.map((obs) => (
                      <div key={obs.id} className="list-card">
                        <div className="list-card-header">
                          <span style={{ fontWeight: 600, fontSize: 13 }}>
                            Scan #{obs.scanId}
                          </span>
                          <span style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
                            {new Date(obs.observedAt).toLocaleString()}
                          </span>
                        </div>
                        <div className="port-list" style={{ marginTop: 6 }}>
                          {obs.openPorts?.length > 0 ? (
                            obs.openPorts.map((p) => (
                              <span key={p.port} className="port-pill">
                                {p.port}/{p.service_guess || 'tcp'}
                              </span>
                            ))
                          ) : (
                            <span style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
                              No open ports observed
                            </span>
                          )}
                        </div>
                        {obs.banners?.length > 0 && (
                          <div className="untrusted-box">
                            <div className="untrusted-tag">Untrusted device text</div>
                            {obs.banners.map((b, idx) => (
                              <div key={idx} className="mono" style={{ fontSize: 12 }}>
                                :{b.port} [{b.kind}] {b.value}
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </section>
            </>
          ) : null}
        </div>
      </aside>
    </div>
  );
}
