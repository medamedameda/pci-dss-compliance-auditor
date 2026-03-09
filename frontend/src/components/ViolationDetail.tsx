/** Placeholder — will be implemented in Phase 7 */
import type { DeviceComplianceReport } from '../types';

interface Props {
  report: DeviceComplianceReport | null;
  onViolationUpdate: () => void;
}

export default function ViolationDetail({ report }: Props) {
  if (!report) {
    return (
      <div className="h-full flex items-center justify-center text-slate-500">
        <div className="text-center">
          <p className="text-4xl mb-3">🛡️</p>
          <p className="text-lg font-medium text-slate-400">Select a device</p>
          <p className="text-sm">Click on a device to see its compliance violations</p>
        </div>
      </div>
    );
  }

  return (
    <div className="p-4">
      <h2 className="text-lg font-semibold text-white">{report.device_name}</h2>
      <p className="text-xs text-slate-500">TODO: Phase 7</p>
    </div>
  );
}
