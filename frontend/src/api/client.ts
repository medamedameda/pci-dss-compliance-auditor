/**
 * Typed API client — all backend calls go through here.
 * Same pattern as Project 1: Axios wrapper with explicit return types.
 */

import axios from 'axios';
import type {
  AIExplanation,
  ComplianceSummary,
  DeviceComplianceReport,
  DeviceSummary,
  OverallCompliance,
  Topology,
} from '../types';

const api = axios.create({
  baseURL: '/api',
  timeout: 15000,
});

// --- Topology ---
export async function getTopology(): Promise<Topology> {
  const { data } = await api.get<Topology>('/topology');
  return data;
}

// --- Devices ---
export async function getDevices(): Promise<DeviceSummary[]> {
  const { data } = await api.get<DeviceSummary[]>('/devices');
  return data;
}

export async function getDeviceConfig(deviceId: string): Promise<{ device_id: string; config: string }> {
  const { data } = await api.get(`/devices/${deviceId}/config`);
  return data;
}

// --- Compliance Scan ---
export async function runScan(deviceIds?: string[]): Promise<OverallCompliance> {
  const { data } = await api.post<OverallCompliance>('/scan', {
    device_ids: deviceIds || [],
  });
  return data;
}

export async function getCompliance(): Promise<OverallCompliance> {
  const { data } = await api.get<OverallCompliance>('/compliance');
  return data;
}

export async function getDeviceCompliance(deviceId: string): Promise<DeviceComplianceReport> {
  const { data } = await api.get<DeviceComplianceReport>(`/compliance/${deviceId}`);
  return data;
}

// --- AI Analysis ---
export async function analyzeViolation(violationId: string): Promise<AIExplanation> {
  const { data } = await api.post<AIExplanation>(`/violations/${violationId}/analyze`);
  return data;
}

// --- Summary ---
export async function getSummary(): Promise<ComplianceSummary> {
  const { data } = await api.get<ComplianceSummary>('/summary');
  return data;
}
