import type { DashboardSummary } from '../types';

interface SummaryStripProps {
  summary: DashboardSummary | null;
  onRefresh: () => void;
  refreshing: boolean;
}

function formatTimestamp(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString();
}

export function SummaryStrip({ summary, onRefresh, refreshing }: SummaryStripProps) {
  const total = summary?.totalDevices ?? 0;
  const highCrit = summary?.highOrCriticalDevices ?? 0;
  const openFindings = summary?.openFindings ?? 0;
  const unreadAlerts = summary?.unacknowledgedAlerts ?? 0;
  const latest = summary?.latestScan;

  return (
    <>
      <section className="summary-grid" aria-label="Network risk summary">
        <article className="metric-card">
          <div className="metric-label">Discovered Devices</div>
          <div className="metric-value">{total}</div>
          <div className="metric-sub">
            {summary?.lowRiskDevices ?? 0} low risk, {summary?.mediumRiskDevices ?? 0} medium risk
          </div>
        </article>

        <article className="metric-card">
          <div className="metric-label">High / Critical Risk</div>
          <div className={`metric-value ${highCrit > 0 ? 'danger' : ''}`}>{highCrit}</div>
          <div className="metric-sub">Devices scoring 45 or higher</div>
        </article>

        <article className="metric-card">
          <div className="metric-label">Open Findings</div>
          <div className={`metric-value ${openFindings > 0 ? 'warn' : ''}`}>{openFindings}</div>
          <div className="metric-sub">Active rule-based detections</div>
        </article>

        <article className="metric-card">
          <div className="metric-label">Unacknowledged Alerts</div>
          <div className={`metric-value ${unreadAlerts > 0 ? 'danger' : ''}`}>{unreadAlerts}</div>
          <div className="metric-sub">New devices and risk changes</div>
        </article>
      </section>

      <div className="scan-banner">
        <div>
          {latest ? (
            <>
              Latest scan by <strong className="mono">{latest.sourceAgent}</strong> on{' '}
              <span className="mono">{latest.allowedSubnet}</span> finished{' '}
              <strong>{formatTimestamp(latest.finishedAt)}</strong> ({latest.deviceCount} devices)
              {latest.demoMode ? ' · Demo mode' : ''}
            </>
          ) : (
            'No scans ingested yet. Run the home agent with --upload to populate your inventory.'
          )}
        </div>
        <button
          id="refresh-data-btn"
          type="button"
          className="btn btn-sm"
          onClick={onRefresh}
          disabled={refreshing}
        >
          {refreshing ? 'Refreshing...' : 'Refresh now'}
        </button>
      </div>
    </>
  );
}
