import { useState, useCallback } from 'react';
import type {
  ComplianceSummary,
  DeviceComplianceReport,
  OverallCompliance,
  Topology,
} from './types';
import { getSummary, getTopology, runScan } from './api/client';
import ComplianceDashboard from './components/ComplianceDashboard';
import DeviceList from './components/DeviceList';
import ViolationDetail from './components/ViolationDetail';
import ComplianceTopology from './components/ComplianceTopology';

function App() {
  const [summary, setSummary] = useState<ComplianceSummary | null>(null);
  const [compliance, setCompliance] = useState<OverallCompliance | null>(null);
  const [topology, setTopology] = useState<Topology | null>(null);
  const [selectedDeviceId, setSelectedDeviceId] = useState<string | null>(null);
  const [scanning, setScanning] = useState(false);

  // Get the selected device's compliance report
  const selectedReport: DeviceComplianceReport | null =
    compliance?.reports.find((r) => r.device_id === selectedDeviceId) ?? null;

  // Load topology on first render
  const loadTopology = useCallback(async () => {
    try {
      const topo = await getTopology();
      setTopology(topo);
    } catch (err) {
      console.error('Failed to load topology:', err);
    }
  }, []);

  // Run compliance scan
  const handleScan = useCallback(async () => {
    setScanning(true);
    try {
      const result = await runScan();
      setCompliance(result);
      // Also refresh summary
      const sum = await getSummary();
      setSummary(sum);
      // Load topology if not loaded yet
      if (!topology) {
        const topo = await getTopology();
        setTopology(topo);
      }
    } catch (err) {
      console.error('Scan failed:', err);
    } finally {
      setScanning(false);
    }
  }, [topology]);

  // Handle device selection
  const handleSelectDevice = useCallback((deviceId: string) => {
    setSelectedDeviceId(deviceId);
  }, []);

  // Handle violation update (after AI analysis)
  const handleViolationUpdate = useCallback(async () => {
    // Refresh summary and compliance data
    try {
      const sum = await getSummary();
      setSummary(sum);
    } catch (err) {
      console.error('Failed to refresh:', err);
    }
  }, []);

  // Initialize topology on mount
  useState(() => {
    loadTopology();
  });

  return (
    <div className="min-h-screen bg-slate-950">
      {/* Header */}
      <header className="border-b border-slate-800 bg-slate-900/80 backdrop-blur px-6 py-3 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="w-8 h-8 rounded-lg bg-emerald-600 flex items-center justify-center text-white font-bold text-sm">
            P
          </div>
          <div>
            <h1 className="text-lg font-semibold text-white leading-tight">
              PCI-DSS Compliance Auditor
            </h1>
            <p className="text-xs text-slate-400">
              AI-Powered Network Configuration Security
            </p>
          </div>
        </div>
        <div className="flex items-center gap-3">
          <span className="text-xs text-slate-500">DC-East Ashburn, VA</span>
        </div>
      </header>

      {/* Dashboard Stats */}
      <ComplianceDashboard
        summary={summary}
        onScan={handleScan}
        scanning={scanning}
      />

      {/* Main 3-Panel Layout */}
      <div className="flex gap-4 px-4 pb-4" style={{ height: 'calc(100vh - 180px)' }}>
        {/* Left: Device List */}
        <div className="w-80 flex-shrink-0 overflow-y-auto rounded-lg border border-slate-800 bg-slate-900/50">
          <DeviceList
            summary={summary}
            selectedDeviceId={selectedDeviceId}
            onSelectDevice={handleSelectDevice}
          />
        </div>

        {/* Center: Violation Detail */}
        <div className="flex-1 overflow-y-auto rounded-lg border border-slate-800 bg-slate-900/50">
          <ViolationDetail
            report={selectedReport}
            onViolationUpdate={handleViolationUpdate}
          />
        </div>

        {/* Right: Topology Map */}
        <div className="w-[340px] flex-shrink-0 overflow-y-auto rounded-lg border border-slate-800 bg-slate-900/50">
          <ComplianceTopology
            topology={topology}
            deviceScores={summary?.device_scores ?? []}
            selectedDeviceId={selectedDeviceId}
            onSelectDevice={handleSelectDevice}
          />
        </div>
      </div>
    </div>
  );
}

export default App;
