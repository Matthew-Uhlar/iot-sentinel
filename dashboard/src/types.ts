export interface UserSession {
  token: string;
  username: string;
  role: 'ADMIN' | 'VIEWER' | string;
}

export interface AuthConfig {
  authMode: 'local' | 'entra';
  entraTenantId: string;
  entraClientId: string;
  entraApiScope: string;
}

export interface UntrustedText {
  value: string;
  source: string;
  untrusted?: boolean;
}

export interface PortObservation {
  port: number;
  protocol?: string;
  state?: string;
  service_guess?: string;
  banner?: UntrustedText | null;
  http_title?: UntrustedText | null;
}

export interface DeviceSummary {
  id: number;
  mac: string | null;
  ip: string;
  hostname: string | null;
  vendor: string | null;
  macRandomized: boolean;
  deviceType: string;
  typeConfidence: number;
  firstSeen: string;
  lastSeen: string;
  riskScore: number;
  riskLevel: 'low' | 'medium' | 'high' | 'critical';
  status: 'active' | 'trusted' | 'flagged' | 'isolated' | string;
  latestOpenPorts: PortObservation[];
  openFindingsCount: number;
}

export interface Observation {
  id: number;
  scanId: number;
  observedAt: string;
  openPorts: PortObservation[];
  services: {
    mdns?: UntrustedText[];
    ssdp?: UntrustedText[];
    discovery_sources?: string[];
  };
  banners: Array<{
    port: number;
    kind: string;
    value: string;
    source: string;
    untrusted?: boolean;
  }>;
}

export interface Finding {
  id: number;
  deviceId: number;
  deviceIp: string;
  deviceHostname: string | null;
  ruleId: string;
  type: string;
  severity: 'low' | 'medium' | 'high' | string;
  points: number;
  cveId: string | null;
  title: string;
  detail: string;
  evidence: Record<string, unknown>;
  recommendation: string;
  createdBy: string;
  status: 'open' | 'acknowledged' | 'resolved' | 'false_positive' | string;
  createdAt: string;
  updatedAt: string;
}

export interface AlertItem {
  id: number;
  deviceId: number;
  deviceIp: string;
  deviceHostname: string | null;
  kind: string;
  message: string;
  createdAt: string;
  acknowledged: boolean;
  acknowledgedAt: string | null;
  acknowledgedBy: string | null;
}

export interface ActionItem {
  id: number;
  deviceId: number;
  deviceIp: string;
  deviceHostname: string | null;
  kind: 'isolate' | 'block' | 'monitor' | string;
  reason: string;
  requestedBy: string;
  approvedBy: string | null;
  status: string;
  result: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
}

export interface AgentTraceEntry {
  step: number;
  tool?: string;
  event?: string;
  ok?: boolean;
  error?: string;
  summary?: string;
  at?: string;
}

export interface AgentRun {
  id: number;
  deviceId: number | null;
  deviceIp: string | null;
  deviceHostname: string | null;
  startedAt: string;
  finishedAt: string | null;
  steps: number;
  toolCalls: AgentTraceEntry[];
  tokens: number;
  outcome: string;
}

export interface DeviceDetail {
  id: number;
  mac: string | null;
  ip: string;
  hostname: string | null;
  vendor: string | null;
  macRandomized: boolean;
  deviceType: string;
  typeConfidence: number;
  osGuess: string | null;
  firstSeen: string;
  lastSeen: string;
  riskScore: number;
  riskLevel: 'low' | 'medium' | 'high' | 'critical';
  status: string;
  fingerprintReasons: string[];
  softwareHints: UntrustedText[];
  observations: Observation[];
  findings: Finding[];
  alerts: AlertItem[];
  proposedActions: ActionItem[];
  agentRuns: AgentRun[];
}

export interface ScanSummary {
  id: number;
  externalScanId: string;
  startedAt: string;
  finishedAt: string;
  deviceCount: number;
  sourceAgent: string;
  allowedSubnet: string;
  demoMode: boolean;
  warnings: string[];
  ingestedAt: string;
}

export interface DashboardSummary {
  totalDevices: number;
  highOrCriticalDevices: number;
  mediumRiskDevices: number;
  lowRiskDevices: number;
  openFindings: number;
  unacknowledgedAlerts: number;
  pendingActions?: number;
  latestScan: ScanSummary | null;
  devicesByType: Record<string, number>;
}

export interface PageResponse<T> {
  content: T[];
  totalElements: number;
  totalPages: number;
  number: number;
  size: number;
}
