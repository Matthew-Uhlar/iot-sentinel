import { useCallback, useEffect, useState } from 'react';
import {
  fetchAlerts,
  fetchDeviceDetail,
  fetchDevices,
  fetchFindings,
  fetchSummary,
  loadSession,
  saveSession,
} from './api';
import { AlertsPanel } from './components/AlertsPanel';
import { DeviceDetailDrawer } from './components/DeviceDetailDrawer';
import { DeviceTable } from './components/DeviceTable';
import { FindingsPanel } from './components/FindingsPanel';
import { LoginView } from './components/LoginView';
import { SummaryStrip } from './components/SummaryStrip';
import type {
  AlertItem,
  DashboardSummary,
  DeviceDetail,
  DeviceSummary,
  Finding,
  PageResponse,
  UserSession,
} from './types';

type ActiveTab = 'devices' | 'findings' | 'alerts';

export default function App() {
  const [session, setSession] = useState<UserSession | null>(() => loadSession());
  const [activeTab, setActiveTab] = useState<ActiveTab>('devices');
  const [liveConnected, setLiveConnected] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [summary, setSummary] = useState<DashboardSummary | null>(null);

  // Devices state
  const [devicesPage, setDevicesPage] = useState<PageResponse<DeviceSummary> | null>(null);
  const [search, setSearch] = useState('');
  const [deviceType, setDeviceType] = useState('');
  const [riskLevel, setRiskLevel] = useState('');
  const [devicePageNum, setDevicePageNum] = useState(0);

  // Findings state
  const [findingsPage, setFindingsPage] = useState<PageResponse<Finding> | null>(null);
  const [findingSeverity, setFindingSeverity] = useState('');
  const [findingStatus, setFindingStatus] = useState('');
  const [findingPageNum, setFindingPageNum] = useState(0);

  // Alerts state
  const [alertsPage, setAlertsPage] = useState<PageResponse<AlertItem> | null>(null);
  const [onlyUnreadAlerts, setOnlyUnreadAlerts] = useState(false);
  const [alertPageNum, setAlertPageNum] = useState(0);

  // Device detail drawer
  const [selectedDeviceId, setSelectedDeviceId] = useState<number | null>(null);
  const [deviceDetail, setDeviceDetail] = useState<DeviceDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  const handleLogin = (nextSession: UserSession) => {
    saveSession(nextSession);
    setSession(nextSession);
  };

  const handleLogout = () => {
    saveSession(null);
    setSession(null);
    setSummary(null);
    setDevicesPage(null);
    setSelectedDeviceId(null);
    setDeviceDetail(null);
  };

  const refreshAll = useCallback(async () => {
    if (!session) return;
    setRefreshing(true);
    setError(null);
    try {
      const [sumData, devData, findData, alertData] = await Promise.all([
        fetchSummary(session.token),
        fetchDevices(session.token, {
          search: search.trim() || undefined,
          deviceType: deviceType || undefined,
          riskLevel: riskLevel || undefined,
          page: devicePageNum,
          size: 25,
        }),
        fetchFindings(session.token, {
          severity: findingSeverity || undefined,
          status: findingStatus || undefined,
          page: findingPageNum,
          size: 25,
        }),
        fetchAlerts(session.token, {
          acknowledged: onlyUnreadAlerts ? false : undefined,
          page: alertPageNum,
          size: 25,
        }),
      ]);
      setSummary(sumData);
      setDevicesPage(devData);
      setFindingsPage(findData);
      setAlertsPage(alertData);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to load dashboard data.';
      setError(msg);
      if (msg.toLowerCase().includes('unauthorized')) {
        handleLogout();
      }
    } finally {
      setRefreshing(false);
    }
  }, [
    session,
    search,
    deviceType,
    riskLevel,
    devicePageNum,
    findingSeverity,
    findingStatus,
    findingPageNum,
    onlyUnreadAlerts,
    alertPageNum,
  ]);

  const loadDetail = useCallback(
    async (id: number) => {
      if (!session) return;
      setSelectedDeviceId(id);
      setDetailLoading(true);
      try {
        const detail = await fetchDeviceDetail(session.token, id);
        setDeviceDetail(detail);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to load device details.');
      } finally {
        setDetailLoading(false);
      }
    },
    [session]
  );

  useEffect(() => {
    if (session) {
      void refreshAll();
    }
  }, [session, refreshAll]);

  // Live updates via Server-Sent Events plus 15-second fallback polling
  useEffect(() => {
    if (!session) return;

    const es = new EventSource(
      `/api/events/stream?token=${encodeURIComponent(session.token)}`
    );
    es.addEventListener('connected', () => setLiveConnected(true));
    es.addEventListener('scan_ingested', () => {
      void refreshAll();
      if (selectedDeviceId !== null) {
        void loadDetail(selectedDeviceId);
      }
    });
    es.addEventListener('alert_acknowledged', () => {
      void refreshAll();
    });
    es.addEventListener('agent_run_completed', () => {
      void refreshAll();
      if (selectedDeviceId !== null) {
        void loadDetail(selectedDeviceId);
      }
    });
    es.onerror = () => {
      setLiveConnected(false);
    };

    const pollTimer = window.setInterval(() => {
      void refreshAll();
    }, 15000);

    return () => {
      es.close();
      window.clearInterval(pollTimer);
    };
  }, [session, refreshAll, selectedDeviceId, loadDetail]);

  if (!session) {
    return <LoginView onSuccess={handleLogin} />;
  }

  const isAdmin = session.role === 'ADMIN';
  const unreadCount = summary?.unacknowledgedAlerts ?? 0;

  return (
    <>
      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand">
            <div className="brand-mark">IS</div>
            <div>
              <div className="brand-name">IoT Sentinel</div>
              <div className="brand-sub">Home Network Visibility</div>
            </div>
          </div>

          <nav className="nav-tabs" aria-label="Primary navigation">
            <button
              id="tab-devices"
              type="button"
              className={`nav-tab ${activeTab === 'devices' ? 'active' : ''}`}
              onClick={() => setActiveTab('devices')}
            >
              Devices
            </button>
            <button
              id="tab-findings"
              type="button"
              className={`nav-tab ${activeTab === 'findings' ? 'active' : ''}`}
              onClick={() => setActiveTab('findings')}
            >
              Findings
            </button>
            <button
              id="tab-alerts"
              type="button"
              className={`nav-tab ${activeTab === 'alerts' ? 'active' : ''}`}
              onClick={() => setActiveTab('alerts')}
            >
              Alerts
              {unreadCount > 0 && <span className="count-chip">{unreadCount}</span>}
            </button>
          </nav>

          <div className="topbar-right">
            {summary?.latestScan?.demoMode && (
              <span className="badge badge-medium" title="Showing simulated synthetic devices only">
                Demo Mode
              </span>
            )}
            <span className="live-indicator" title="Live updates via Server-Sent Events">
              <span className={`live-dot ${liveConnected ? '' : 'offline'}`} />
              {liveConnected ? 'Live' : 'Polling'}
            </span>
            <span className="user-chip">
              <strong>{session.username}</strong> ({session.role})
            </span>
            <button id="logout-btn" type="button" className="btn btn-sm" onClick={handleLogout}>
              Sign out
            </button>
          </div>
        </div>
      </header>

      <main className="main-container">
        <div className="page-header">
          <div>
            <h1>
              {activeTab === 'devices'
                ? 'Device Inventory'
                : activeTab === 'findings'
                  ? 'Security Findings'
                  : 'Alerts Feed'}
            </h1>
            <p>
              Read-only local LAN visibility, deterministic risk scoring and change monitoring.
            </p>
          </div>
        </div>

        {error && (
          <div className="error-banner" role="alert">
            {error}
          </div>
        )}

        <SummaryStrip
          summary={summary}
          onRefresh={() => void refreshAll()}
          refreshing={refreshing}
        />

        {activeTab === 'devices' && (
          <DeviceTable
            page={devicesPage}
            search={search}
            deviceType={deviceType}
            riskLevel={riskLevel}
            onSearchChange={(val) => {
              setSearch(val);
              setDevicePageNum(0);
            }}
            onDeviceTypeChange={(val) => {
              setDeviceType(val);
              setDevicePageNum(0);
            }}
            onRiskLevelChange={(val) => {
              setRiskLevel(val);
              setDevicePageNum(0);
            }}
            onPageChange={setDevicePageNum}
            onSelectDevice={(id) => void loadDetail(id)}
          />
        )}

        {activeTab === 'findings' && (
          <FindingsPanel
            page={findingsPage}
            severity={findingSeverity}
            status={findingStatus}
            isAdmin={isAdmin}
            token={session.token}
            onSeverityChange={(v) => {
              setFindingSeverity(v);
              setFindingPageNum(0);
            }}
            onStatusChange={(v) => {
              setFindingStatus(v);
              setFindingPageNum(0);
            }}
            onPageChange={setFindingPageNum}
            onSelectDevice={(id) => void loadDetail(id)}
            onMutated={() => void refreshAll()}
          />
        )}

        {activeTab === 'alerts' && (
          <AlertsPanel
            page={alertsPage}
            onlyUnread={onlyUnreadAlerts}
            isAdmin={isAdmin}
            token={session.token}
            onOnlyUnreadChange={(v) => {
              setOnlyUnreadAlerts(v);
              setAlertPageNum(0);
            }}
            onPageChange={setAlertPageNum}
            onSelectDevice={(id) => void loadDetail(id)}
            onMutated={() => void refreshAll()}
          />
        )}
      </main>

      <DeviceDetailDrawer
        detail={deviceDetail}
        loading={detailLoading}
        isAdmin={isAdmin}
        token={session.token}
        onClose={() => {
          setSelectedDeviceId(null);
          setDeviceDetail(null);
        }}
        onMutated={() => {
          void refreshAll();
          if (selectedDeviceId !== null) {
            void loadDetail(selectedDeviceId);
          }
        }}
      />
    </>
  );
}
