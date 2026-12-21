import { useState } from 'react';
import { updateFindingStatus } from '../api';
import type { Finding, PageResponse } from '../types';

interface FindingsPanelProps {
  page: PageResponse<Finding> | null;
  severity: string;
  status: string;
  isAdmin: boolean;
  token: string;
  onSeverityChange: (v: string) => void;
  onStatusChange: (v: string) => void;
  onPageChange: (p: number) => void;
  onSelectDevice: (deviceId: number) => void;
  onMutated: () => void;
}

export function FindingsPanel({
  page,
  severity,
  status,
  isAdmin,
  token,
  onSeverityChange,
  onStatusChange,
  onPageChange,
  onSelectDevice,
  onMutated,
}: FindingsPanelProps) {
  const [busyId, setBusyId] = useState<number | null>(null);
  const findings = page?.content ?? [];
  const currentPage = page?.number ?? 0;
  const totalPages = page?.totalPages ?? 0;

  async function changeStatus(findingId: number, nextStatus: string) {
    setBusyId(findingId);
    try {
      await updateFindingStatus(token, findingId, nextStatus);
      onMutated();
    } finally {
      setBusyId(null);
    }
  }

  return (
    <section className="panel" aria-label="Security findings">
      <div className="toolbar">
        <select
          className="select"
          aria-label="Filter findings by severity"
          value={severity}
          onChange={(e) => onSeverityChange(e.target.value)}
        >
          <option value="">All severities</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>

        <select
          className="select"
          aria-label="Filter findings by status"
          value={status}
          onChange={(e) => onStatusChange(e.target.value)}
        >
          <option value="">All statuses</option>
          <option value="open">Open</option>
          <option value="acknowledged">Acknowledged</option>
          <option value="resolved">Resolved</option>
          <option value="false_positive">False positive</option>
        </select>
      </div>

      {findings.length === 0 ? (
        <div className="empty-state">
          <h3>No findings match the current filter</h3>
          <p>Findings appear automatically when risk rules trigger during a scan.</p>
        </div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Severity</th>
                <th>Device</th>
                <th>Finding &amp; Recommendation</th>
                <th>Status</th>
                {isAdmin && <th>Action</th>}
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => (
                <tr key={f.id}>
                  <td>
                    <span className={`badge badge-${f.severity}`}>
                      {f.severity} (+{f.points})
                    </span>
                  </td>
                  <td>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => onSelectDevice(f.deviceId)}
                    >
                      {f.deviceHostname || f.deviceIp}
                    </button>
                  </td>
                  <td>
                    <div style={{ fontWeight: 600 }}>{f.title}</div>
                    <div style={{ color: 'var(--ink-secondary)', fontSize: 13 }}>{f.detail}</div>
                    <div style={{ fontSize: 12.5, marginTop: 4 }}>
                      <strong>Fix:</strong> {f.recommendation}
                    </div>
                  </td>
                  <td>
                    <span className="badge badge-neutral">{f.status}</span>
                  </td>
                  {isAdmin && (
                    <td>
                      {f.status === 'open' ? (
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busyId === f.id}
                          onClick={() => changeStatus(f.id, 'resolved')}
                        >
                          Resolve
                        </button>
                      ) : (
                        <span style={{ color: 'var(--ink-muted)', fontSize: 12 }}>Done</span>
                      )}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <div className="pagination">
        <span>Total findings: {page?.totalElements ?? 0}</span>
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
