/**
 * TypeScript interfaces mirroring the backend Pydantic models.
 * Keeping these in sync ensures type-safe API consumption.
 */

// --- Enums ---

export type DeviceType = 'router' | 'switch' | 'firewall';
export type ComplianceStatus = 'compliant' | 'warning' | 'violation' | 'not_applicable';
export type PCIDSSCategory =
  | 'network_security'
  | 'secure_configuration'
  | 'encryption'
  | 'access_control'
  | 'logging_monitoring'
  | 'security_testing';

// --- Device Models ---

export interface DeviceSummary {
  id: string;
  name: string;
  device_type: DeviceType;
  ip: string;
  location: string;
  config_lines: number;
}

export interface Link {
  source: string;
  target: string;
  interface_source: string;
  interface_target: string;
}

export interface Topology {
  devices: DeviceSummary[];
  links: Link[];
}

// --- PCI-DSS Models ---

export interface PCIDSSRequirement {
  id: string;
  title: string;
  description: string;
  category: PCIDSSCategory;
  severity_if_failed: ComplianceStatus;
}

export interface AIExplanation {
  why_it_matters: string;
  visa_context: string;
  fix_commands: string[];
  explanation: string;
}

export interface Violation {
  id: string;
  device_id: string;
  device_name: string;
  requirement: PCIDSSRequirement;
  status: ComplianceStatus;
  evidence: string;
  message: string;
  ai_explanation: AIExplanation | null;
}

// --- Compliance Reports ---

export interface DeviceComplianceReport {
  device_id: string;
  device_name: string;
  device_type: DeviceType;
  device_ip: string;
  total_checks: number;
  passed: number;
  failed: number;
  warnings: number;
  score: number;
  violations: Violation[];
  scanned_at: string;
}

export interface OverallCompliance {
  total_devices: number;
  avg_score: number;
  critical_violations: number;
  warning_count: number;
  passed_count: number;
  devices_at_risk: number;
  reports: DeviceComplianceReport[];
}

export interface DeviceScoreEntry {
  device_id: string;
  device_name: string;
  device_type: DeviceType;
  score: number;
  violation_count: number;
  warning_count: number;
}

export interface ComplianceSummary {
  total_devices: number;
  avg_score: number;
  critical_violations: number;
  warning_count: number;
  passed_count: number;
  devices_at_risk: number;
  device_scores: DeviceScoreEntry[];
}
