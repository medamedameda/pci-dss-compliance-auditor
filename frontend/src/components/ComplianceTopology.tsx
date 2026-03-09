/** Placeholder — will be implemented in Phase 8 */
import type { DeviceScoreEntry, Topology } from '../types';

interface Props {
  topology: Topology | null;
  deviceScores: DeviceScoreEntry[];
  selectedDeviceId: string | null;
  onSelectDevice: (id: string) => void;
}

export default function ComplianceTopology({ topology }: Props) {
  if (!topology) {
    return (
      <div className="p-4 text-center text-slate-500">
        <p className="text-sm">Loading topology...</p>
      </div>
    );
  }

  return (
    <div className="p-3">
      <h2 className="text-sm font-semibold text-slate-300 mb-2">Network Topology</h2>
      <p className="text-xs text-slate-500">TODO: Phase 8</p>
    </div>
  );
}
