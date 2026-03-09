/** Placeholder — will be implemented in Phase 7 */
import type { ComplianceSummary } from '../types';

interface Props {
  summary: ComplianceSummary | null;
  selectedDeviceId: string | null;
  onSelectDevice: (id: string) => void;
}

export default function DeviceList({ summary, selectedDeviceId, onSelectDevice }: Props) {
  if (!summary || summary.device_scores.length === 0) {
    return (
      <div className="p-6 text-center text-slate-500">
        <p className="text-3xl mb-2">🔍</p>
        <p className="text-sm">Run a scan to see device compliance</p>
      </div>
    );
  }

  return (
    <div className="p-3">
      <h2 className="text-sm font-semibold text-slate-300 mb-2 px-1">
        Devices ({summary.device_scores.length})
      </h2>
      <p className="text-xs text-slate-500 px-1">TODO: Phase 7</p>
    </div>
  );
}
