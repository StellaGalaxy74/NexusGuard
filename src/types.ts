export type Severity = 'Low' | 'Medium' | 'High' | 'Critical';
export type Protocol = 'TCP' | 'UDP' | 'ICMP' | 'DNS' | 'HTTP';
export type AlertStatus = 'unresolved' | 'investigating' | 'mitigated' | 'false_positive';
export type RuleAction = 'alert' | 'block' | 'drop' | 'log';
export type UserRole = 'Admin' | 'Security Analyst' | 'Viewer';

export interface Packet {
  id: string;
  timestamp: string;
  srcIp: string;
  destIp: string;
  srcPort: number;
  destPort: number;
  protocol: Protocol;
  size: number;
  payload: string;
  attackType?: string;
  flagged: boolean;
}

export interface Alert {
  id: string;
  timestamp: string;
  ruleName: string;
  threatType: string;
  severity: Severity;
  srcIp: string;
  destIp: string;
  srcPort: number;
  destPort: number;
  protocol: Protocol;
  description: string;
  actionTaken: string;
  payloadSnippet?: string;
  status: AlertStatus;
  packetId?: string;
}

export interface DetectionRule {
  id: string;
  name: string;
  protocol: Protocol | 'ANY';
  pattern?: string; // Regex or string pattern in payload
  threshold?: number; // e.g., 50 requests
  timeWindow?: number; // seconds
  severity: Severity;
  action: RuleAction;
  enabled: boolean;
  category: string; // e.g., 'DoS', 'Injection', 'Scans', 'Malware'
}

export interface IOCThreat {
  id: string;
  indicator: string; // IP, Domain, or Hash
  type: 'IP' | 'Domain' | 'Hash';
  description: string;
  source: string;
  lastUpdated: string;
}

export interface FirewallRule {
  id: string;
  blockedIp: string;
  timestamp: string;
  reason: string;
  type: 'temporary' | 'permanent';
  expiresAt?: string;
}

export interface SIEMConfig {
  enabled: boolean;
  host: string;
  port: number;
  format: 'syslog' | 'json' | 'cef';
  system: 'Elastic' | 'Wazuh' | 'Splunk' | 'QRadar' | 'Generic';
}

export interface UserRoleAccess {
  id: string;
  username: string;
  role: UserRole;
  email: string;
}

export interface IncidentReport {
  id: string;
  title: string;
  generatedBy: string;
  generatedAt: string;
  timeRange: string;
  severityMetrics: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  totalAlerts: number;
  blockedIpsCount: number;
  summary: string;
  incidentLogIds: string[];
}
