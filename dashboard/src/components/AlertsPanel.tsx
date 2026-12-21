import { useState } from 'react';
import { acknowledgeAlert } from '../api';
import type { AlertItem, PageResponse } from '../types';

interface AlertsPanelProps {
  page: PageResponse<AlertItem> | null;
  onlyUnread: boolean;
  isAdmin: boolean;
  token: string;
  onOnlyUnreadChange: (v: boolean) => void;
  onPageChange: (p: number) => void;
  onSelectDevice: (deviceId: number) => void;
  onMutated: () => void;
}

export function AlertsPanel({
  page,
  onlyUnread,
  isAdmin,
  token,
  onOnlyUnreadChange,
  onPageChange,
  onSelectDevice,
  onMutated,
}: AlertsPanelProps) {
  const [busyId, setBusyId] = useState<number | null>(null);
  const alerts = page?.content ?? [];
  const currentPage = page?.number ?? 0;
  const totalPages = page?.totalPages ?? 0;

  async function handleAck(alertId: number) {
    setBusyId(alertId);
    try {
      await acknowledgeAlert(token, alertId);
      onMutated();
    } finally {
      setBusyId(null);
    }
  }

  return (
    <section className="panel" aria-label="Alerts feed">
      <div className="toolbar">
        <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, cursor: 'pointer' }}>
          <input
            type="checkbox"
            checked={onlyUnread}
            onChange={(e) => onOnlyUnreadChange(e.target.checked)}
          />
          Show unacknowledged alerts only
        </label>
      </div>

      {alerts.length === 0 ? (
        <div className="empty-state">
          <h3>All clear</h3>
          <p>No alerts match the current filter.</p>
        </div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Kind</th>
                <th>Device</th>
                <th>Message</th>
                <th>Created</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {alerts.map((alert) => (
                <tr key={alert.id}>
                  <td>
                    <span
                      className={`badge ${
                        alert.kind === 'high_risk' ? 'badge-high' : 'badge-medium'
                      }`}
                    >
                      {alert.kind.replace('_', ' ')}
                    </span>
                  </td>
                  <td>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => onSelectDevice(alert.deviceId)}
                    >
                      {alert.deviceHostname || alert.deviceIp}
                    </button>
                  </td>
                  <td>{alert.message}</td>
                  <td style={{ whiteSpace: 'nowrap', fontSize: 12.5, color: 'var(--ink-secondary)' }}>
                    {new Date(alert.createdAt).toLocaleString()}
                  </td>
                  <td>
                    {alert.acknowledged ? (
                      <span className="badge badge-low">
                        Ack by {alert.acknowledgedBy || 'admin'}
                      </span>
                    ) : isAdmin ? (
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        disabled={busyId === alert.id}
                        onClick={() => handleAck(alert.id)}
                      >
                        Acknowledge
                      </button>
                    ) : (
                      <span className="badge badge-neutral">Unread</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <div className="pagination">
        <span>Total alerts: {page?.totalElements ?? 0}</span>
        <div className="pagination-controls">
          <button
            type="button"
            className="btn btn-sm"
            disabled={currentPage <= 0}
            onClick={() => onPageChange(currentPage - 1)}
          >
            Previous
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={currentPage + 1 >= totalPages}
            onClick={() => onPageChange(currentPage + 1)}
          >
            Next
          </button>
        </div>
      </div>
    </section>
  );
}
