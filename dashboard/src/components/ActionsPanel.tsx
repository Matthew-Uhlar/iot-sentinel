import { useState } from 'react';
import { approveAction, rejectAction, undoAction } from '../api';
import type { ActionItem, PageResponse } from '../types';

interface ActionsPanelProps {
  page: PageResponse<ActionItem> | null;
  statusFilter: string;
  isAdmin: boolean;
  token: string;
  onStatusFilterChange: (value: string) => void;
  onPageChange: (page: number) => void;
  onSelectDevice: (deviceId: number) => void;
  onMutated: () => void;
}

function statusBadgeClass(status: string): string {
  switch (status) {
    case 'pending':
      return 'badge badge-medium';
    case 'completed':
      return 'badge badge-high';
    case 'reverted':
    case 'rejected':
      return 'badge badge-low';
    case 'failed':
    case 'undo_failed':
      return 'badge badge-critical';
    default:
      return 'badge badge-neutral';
  }
}

export function ActionsPanel({
  page,
  statusFilter,
  isAdmin,
  token,
  onStatusFilterChange,
  onPageChange,
  onSelectDevice,
  onMutated,
}: ActionsPanelProps) {
  const [busyId, setBusyId] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function runAction(id: number, fn: () => Promise<unknown>) {
    setBusyId(id);
    setError(null);
    try {
      await fn();
      onMutated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Action update failed.');
    } finally {
      setBusyId(null);
    }
  }

  const actions = page?.content ?? [];

  return (
    <section className="panel">
      <div className="toolbar">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <select
            aria-label="Filter actions by status"
            className="select"
            value={statusFilter}
            onChange={(e) => onStatusFilterChange(e.target.value)}
          >
            <option value="">All statuses</option>
            <option value="pending">Pending approval</option>
            <option value="completed">Completed (Active)</option>
            <option value="dispatched">Dispatched to agent</option>
            <option value="reverted">Reverted (Undone)</option>
            <option value="rejected">Rejected</option>
          </select>
        </div>
        <span style={{ fontSize: 13, color: 'var(--ink-secondary)' }}>
          Every network change requires explicit human admin approval and supports one-click undo.
        </span>
      </div>

      {error && (
        <div style={{ padding: '12px 16px 0' }}>
          <div className="error-banner" role="alert">
            {error}
          </div>
        </div>
      )}

      <div style={{ padding: 16 }}>
        {actions.length === 0 ? (
          <div className="empty-state">
            No proposed or executed actions match this filter. Click any flagged device and run{' '}
            <strong>Investigate with AI</strong> or <strong>Propose Isolation</strong> to create one.
          </div>
        ) : (
          <div className="item-list">
            {actions.map((act) => {
              const summaryText =
                typeof act.result?.summary === 'string' ? act.result.summary : null;
              const enforcerName =
                typeof act.result?.enforcer === 'string' ? act.result.enforcer : null;
              const isPending = act.status === 'pending';
              const canUndo = act.status === 'completed' || act.status === 'dispatched';

              return (
                <div key={act.id} className="list-card">
                  <div className="list-card-header">
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <strong style={{ textTransform: 'capitalize' }}>
                        #{act.id} · {act.kind}
                      </strong>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => onSelectDevice(act.deviceId)}
                      >
                        {act.deviceHostname || act.deviceIp} ({act.deviceIp})
                      </button>
                      {enforcerName && <span className="port-pill">{enforcerName}</span>}
                    </div>
                    <span className={statusBadgeClass(act.status)}>{act.status}</span>
                  </div>

                  <p style={{ margin: '8px 0 6px', fontSize: 13.5, color: 'var(--ink-primary)' }}>
                    {act.reason}
                  </p>

                  {summaryText && (
                    <p style={{ margin: '0 0 8px', fontSize: 12.5, color: 'var(--ink-secondary)' }}>
                      {summaryText}
                    </p>
                  )}

                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      flexWrap: 'wrap',
                      gap: 10,
                      marginTop: 8,
                    }}
                  >
                    <span style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
                      Requested by <strong>{act.requestedBy}</strong>
                      {act.approvedBy ? (
                        <>
                          {' '}
                          · Reviewed by <strong>{act.approvedBy}</strong>
                        </>
                      ) : null}{' '}
                      · Updated {new Date(act.updatedAt).toLocaleString()}
                    </span>

                    {isAdmin && (
                      <div style={{ display: 'flex', gap: 8 }}>
                        {isPending && (
                          <>
                            <button
                              type="button"
                              className="btn btn-primary btn-sm"
                              disabled={busyId === act.id}
                              onClick={() =>
                                void runAction(act.id, () => approveAction(token, act.id))
                              }
                            >
                              {busyId === act.id ? 'Applying...' : 'Approve & Execute'}
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm"
                              disabled={busyId === act.id}
                              onClick={() =>
                                void runAction(act.id, () =>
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
                            disabled={busyId === act.id}
                            onClick={() =>
                              void runAction(act.id, () =>
                                undoAction(token, act.id, 'One-click undo from Actions queue')
                              )
                            }
                          >
                            {busyId === act.id ? 'Reverting...' : 'One-Click Undo'}
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {page && page.totalPages > 1 && (
        <div className="pagination">
          <span>
            Page {page.number + 1} of {page.totalPages} ({page.totalElements} actions)
          </span>
          <div style={{ display: 'flex', gap: 8 }}>
            <button
              type="button"
              className="btn btn-sm"
              disabled={page.number === 0}
              onClick={() => onPageChange(page.number - 1)}
            >
              Previous
            </button>
            <button
              type="button"
              className="btn btn-sm"
              disabled={page.number + 1 >= page.totalPages}
              onClick={() => onPageChange(page.number + 1)}
            >
              Next
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
