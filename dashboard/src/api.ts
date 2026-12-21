import type {
  AlertItem,
  AuthConfig,
  DashboardSummary,
  DeviceDetail,
  DeviceSummary,
  Finding,
  PageResponse,
  UserSession,
} from './types';

const SESSION_KEY = 'iot_sentinel_session';

export function loadSession(): UserSession | null {
  try {
    const raw = sessionStorage.getItem(SESSION_KEY);
    return raw ? (JSON.parse(raw) as UserSession) : null;
  } catch {
    return null;
  }
}

export function saveSession(session: UserSession | null): void {
  if (!session) {
    sessionStorage.removeItem(SESSION_KEY);
  } else {
    sessionStorage.setItem(SESSION_KEY, JSON.stringify(session));
  }
}

async function requestJson<T>(
  path: string,
  token: string | null,
  init: RequestInit = {}
): Promise<T> {
  const headers = new Headers(init.headers);
  if (!headers.has('Content-Type') && init.body) {
    headers.set('Content-Type', 'application/json');
  }
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  const response = await fetch(path, { ...init, headers });
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const errBody = await response.json();
      if (errBody?.message) {
        message = errBody.message;
      }
    } catch {
      // Ignore non-JSON error responses
    }
    throw new Error(message);
  }
  return (await response.json()) as T;
}

export async function fetchAuthConfig(): Promise<AuthConfig> {
  return requestJson<AuthConfig>('/api/auth/config', null);
}

export async function fetchCurrentUser(
  token: string
): Promise<{ username: string; role: string }> {
  return requestJson<{ username: string; role: string }>('/api/auth/me', token);
}

export async function login(username: string, password: string): Promise<UserSession> {
  return requestJson<UserSession>('/api/auth/login', null, {
    method: 'POST',
    body: JSON.stringify({ username, password }),
  });
}

export async function fetchSummary(token: string): Promise<DashboardSummary> {
  return requestJson<DashboardSummary>('/api/summary', token);
}

export async function fetchDevices(
  token: string,
  params: {
    search?: string;
    deviceType?: string;
    riskLevel?: string;
    page?: number;
    size?: number;
  }
): Promise<PageResponse<DeviceSummary>> {
  const qs = new URLSearchParams();
  if (params.search) qs.set('search', params.search);
  if (params.deviceType) qs.set('deviceType', params.deviceType);
  if (params.riskLevel) qs.set('riskLevel', params.riskLevel);
  qs.set('page', String(params.page ?? 0));
  qs.set('size', String(params.size ?? 25));
  return requestJson<PageResponse<DeviceSummary>>(`/api/devices?${qs.toString()}`, token);
}

export async function fetchDeviceDetail(token: string, id: number): Promise<DeviceDetail> {
  return requestJson<DeviceDetail>(`/api/devices/${id}`, token);
}

export async function updateDeviceStatus(
  token: string,
  id: number,
  status: string
): Promise<DeviceSummary> {
  return requestJson<DeviceSummary>(`/api/devices/${id}/status`, token, {
    method: 'PATCH',
    body: JSON.stringify({ status }),
  });
}

export async function fetchFindings(
  token: string,
  params: { severity?: string; status?: string; page?: number; size?: number }
): Promise<PageResponse<Finding>> {
  const qs = new URLSearchParams();
  if (params.severity) qs.set('severity', params.severity);
  if (params.status) qs.set('status', params.status);
  qs.set('page', String(params.page ?? 0));
  qs.set('size', String(params.size ?? 25));
  return requestJson<PageResponse<Finding>>(`/api/findings?${qs.toString()}`, token);
}

export async function updateFindingStatus(
  token: string,
  id: number,
  status: string
): Promise<Finding> {
  return requestJson<Finding>(`/api/findings/${id}/status`, token, {
    method: 'PATCH',
    body: JSON.stringify({ status }),
  });
}

export async function fetchAlerts(
  token: string,
  params: { acknowledged?: boolean; page?: number; size?: number }
): Promise<PageResponse<AlertItem>> {
  const qs = new URLSearchParams();
  if (params.acknowledged !== undefined) {
    qs.set('acknowledged', String(params.acknowledged));
  }
  qs.set('page', String(params.page ?? 0));
  qs.set('size', String(params.size ?? 25));
  return requestJson<PageResponse<AlertItem>>(`/api/alerts?${qs.toString()}`, token);
}

export async function acknowledgeAlert(token: string, id: number): Promise<AlertItem> {
  return requestJson<AlertItem>(`/api/alerts/${id}/acknowledge`, token, {
    method: 'POST',
  });
}

export async function investigateDevice(token: string, deviceId: number): Promise<unknown> {
  return requestJson(`/api/agent/investigate/${deviceId}`, token, {
    method: 'POST',
  });
}

export async function investigateHighRisk(token: string, minRiskScore = 20): Promise<unknown> {
  return requestJson(`/api/agent/investigate-high-risk?minRiskScore=${minRiskScore}`, token, {
    method: 'POST',
  });
}

export async function fetchActions(
  token: string,
  params: { status?: string; page?: number; size?: number }
): Promise<PageResponse<import('./types').ActionItem>> {
  const qs = new URLSearchParams();
  if (params.status) qs.set('status', params.status);
  qs.set('page', String(params.page ?? 0));
  qs.set('size', String(params.size ?? 25));
  return requestJson<PageResponse<import('./types').ActionItem>>(
    `/api/actions?${qs.toString()}`,
    token
  );
}

export async function proposeAction(
  token: string,
  deviceId: number,
  kind: 'isolate' | 'block' | 'monitor',
  reason: string
): Promise<import('./types').ActionItem> {
  return requestJson<import('./types').ActionItem>('/api/actions', token, {
    method: 'POST',
    body: JSON.stringify({ deviceId, kind, reason }),
  });
}

export async function approveAction(
  token: string,
  id: number,
  note?: string
): Promise<import('./types').ActionItem> {
  return requestJson<import('./types').ActionItem>(`/api/actions/${id}/approve`, token, {
    method: 'POST',
    body: JSON.stringify({ note: note ?? '' }),
  });
}

export async function rejectAction(
  token: string,
  id: number,
  note?: string
): Promise<import('./types').ActionItem> {
  return requestJson<import('./types').ActionItem>(`/api/actions/${id}/reject`, token, {
    method: 'POST',
    body: JSON.stringify({ note: note ?? '' }),
  });
}

export async function undoAction(
  token: string,
  id: number,
  note?: string
): Promise<import('./types').ActionItem> {
  return requestJson<import('./types').ActionItem>(`/api/actions/${id}/undo`, token, {
    method: 'POST',
    body: JSON.stringify({ note: note ?? '' }),
  });
}
