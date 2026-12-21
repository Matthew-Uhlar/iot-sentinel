import type { DeviceSummary, PageResponse } from '../types';

interface DeviceTableProps {
  page: PageResponse<DeviceSummary> | null;
  search: string;
  deviceType: string;
  riskLevel: string;
  onSearchChange: (value: string) => void;
  onDeviceTypeChange: (value: string) => void;
  onRiskLevelChange: (value: string) => void;
  onPageChange: (nextPage: number) => void;
  onSelectDevice: (deviceId: number) => void;
}

const RISKY_PORTS = new Set([23, 80, 554, 1883, 8080]);

const DEVICE_TYPES = [
  'camera',
  'tv',
  'printer',
  'phone',
  'laptop',
  'desktop',
  'smart_plug',
  'router',
  'smart_speaker',
  'iot_hub',
  'unknown',
];

function formatRelativeTime(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString();
}

export function DeviceTable({
  page,
  search,
  deviceType,
  riskLevel,
  onSearchChange,
  onDeviceTypeChange,
  onRiskLevelChange,
  onPageChange,
  onSelectDevice,
}: DeviceTableProps) {
  const devices = page?.content ?? [];
  const currentPage = page?.number ?? 0;
  const totalPages = page?.totalPages ?? 0;
  const totalElements = page?.totalElements ?? 0;

  return (
    <section className="panel" aria-label="Device inventory">
      <div className="toolbar">
        <input
          id="device-search"
          type="search"
          className="input"
          placeholder="Search IP, hostname, MAC or vendor..."
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
        />

        <select
          id="filter-device-type"
          className="select"
          aria-label="Filter by device type"
          value={deviceType}
          onChange={(e) => onDeviceTypeChange(e.target.value)}
        >
          <option value="">All device types</option>
          {DEVICE_TYPES.map((t) => (
            <option key={t} value={t}>
              {t.replace('_', ' ')}
            </option>
          ))}
        </select>

        <select
          id="filter-risk-level"
          className="select"
          aria-label="Filter by risk level"
          value={riskLevel}
          onChange={(e) => onRiskLevelChange(e.target.value)}
        >
          <option value="">All risk levels</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
      </div>

      {devices.length === 0 ? (
        <div className="empty-state">
          <h3>No matching devices</h3>
          <p>
            Upload a scan from the home agent or clear your active search and filters.
          </p>
        </div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Device</th>
                <th>Type</th>
                <th>Vendor / MAC</th>
                <th>Open Ports</th>
                <th>Risk Score</th>
                <th>Status</th>
                <th>Last Seen</th>
              </tr>
            </thead>
            <tbody>
              {devices.map((device) => (
                <tr
                  key={device.id}
                  className="clickable"
                  onClick={() => onSelectDevice(device.id)}
                >
                  <td>
                    <div style={{ fontWeight: 600 }}>
                      {device.hostname || device.ip}
                    </div>
                    <div className="mono" style={{ color: 'var(--ink-secondary)' }}>
                      {device.ip}
                    </div>
                  </td>

                  <td>
                    <div style={{ textTransform: 'capitalize', fontWeight: 500 }}>
                      {device.deviceType.replace('_', ' ')}
                    </div>
                    <div style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
                      {Math.round(device.typeConfidence * 100)}% confidence
                    </div>
                  </td>

                  <td>
                    <div>
                      {device.vendor ? (
                        device.vendor
                      ) : device.macRandomized ? (
                        <span className="badge badge-neutral">Randomized MAC</span>
                      ) : (
                        <span style={{ color: 'var(--ink-muted)' }}>Unknown vendor</span>
                      )}
                    </div>
                    <div className="mono" style={{ color: 'var(--ink-muted)' }}>
                      {device.mac || 'No MAC'}
                    </div>
                  </td>

                  <td>
                    {device.latestOpenPorts && device.latestOpenPorts.length > 0 ? (
                      <div className="port-list">
                        {device.latestOpenPorts.map((p) => (
                          <span
                            key={p.port}
                            className={`port-pill ${RISKY_PORTS.has(p.port) ? 'risky' : ''}`}
                          >
                            {p.port}/{p.service_guess || 'tcp'}
                          </span>
                        ))}
                      </div>
                    ) : (
                      <span style={{ color: 'var(--ink-muted)', fontSize: 12.5 }}>None</span>
                    )}
                  </td>

                  <td>
                    <div className="risk-meter">
                      <span className={`badge badge-${device.riskLevel}`}>
                        {device.riskScore} · {device.riskLevel}
                      </span>
                      <div className="risk-bar-track" aria-hidden="true">
                        <div
                          className={`risk-bar-fill ${device.riskLevel}`}
                          style={{ width: `${Math.min(100, Math.max(4, device.riskScore))}%` }}
                        />
                      </div>
                    </div>
                  </td>

                  <td>
                    <span className="badge badge-neutral">{device.status}</span>
                  </td>

                  <td style={{ color: 'var(--ink-secondary)', whiteSpace: 'nowrap', fontSize: 12.5 }}>
                    {formatRelativeTime(device.lastSeen)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <div className="pagination">
        <span>
          Showing {devices.length} of {totalElements} devices
        </span>
        <div className="pagination-controls">
          <button
            type="button"
            className="btn btn-sm"
            disabled={currentPage <= 0}
            onClick={() => onPageChange(currentPage - 1)}
          >
            Previous
          </button>
          <span style={{ alignSelf: 'center', fontSize: 12.5 }}>
            Page {totalPages === 0 ? 0 : currentPage + 1} of {totalPages}
          </span>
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
