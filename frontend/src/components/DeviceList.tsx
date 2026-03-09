import type { ComplianceSummary, DeviceScoreEntry } from '../types';

interface Props {
  summary: ComplianceSummary | null;
  selectedDeviceId: string | null;
  onSelectDevice: (id: string) => void;
}

/** Color based on compliance score */
function scoreColor(score: number): string {
  if (score >= 90) return 'text-green-400';
  if (score >= 70) return 'text-amber-400';
  return 'text-red-400';
}

function scoreBarColor(score: number): string {
  if (score >= 90) return 'bg-green-500';
  if (score >= 70) return 'bg-amber-500';
  return 'bg-red-500';
}

function deviceIcon(type: string): string {
  switch (type) {
    case 'router': return '🔀';
    case 'switch': return '🔌';
    case 'firewall': return '🛡️';
    default: return '🖥️';
  }
}

export default function DeviceList({ summary, selectedDeviceId, onSelectDevice }: Props) {
  if (!summary || summary.device_scores.length === 0) {
    return (
      <div className="p-6 text-center text-slate-500">
        <p className="text-3xl mb-2">🔍</p>
        <p className="text-sm font-medium">Run a scan to see device compliance</p>
        <p className="text-xs mt-1 text-slate-600">Click the "Run Scan" button above</p>
      </div>
    );
  }

  // Sort: worst compliance first (draws attention to problems)
  const sorted = [...summary.device_scores].sort((a, b) => a.score - b.score);

  return (
    <div className="p-2">
      <h2 className="text-sm font-semibold text-slate-300 mb-2 px-2">
        Devices ({sorted.length})
      </h2>
      <div className="space-y-1">
        {sorted.map((device) => (
          <DeviceCard
            key={device.device_id}
            device={device}
            isSelected={device.device_id === selectedDeviceId}
            onSelect={() => onSelectDevice(device.device_id)}
          />
        ))}
      </div>
    </div>
  );
}

function DeviceCard({
  device,
  isSelected,
  onSelect,
}: {
  device: DeviceScoreEntry;
  isSelected: boolean;
  onSelect: () => void;
}) {
  return (
    <button
      onClick={onSelect}
      className={`w-full text-left rounded-lg p-3 transition-all duration-200 ${
        isSelected
          ? 'bg-slate-700/60 border border-emerald-500/40'
          : 'bg-slate-800/40 border border-transparent hover:bg-slate-800/80 hover:border-slate-700'
      }`}
    >
      {/* Header: icon + name + score */}
      <div className="flex items-center justify-between mb-1.5">
        <div className="flex items-center gap-2">
          <span className="text-base">{deviceIcon(device.device_type)}</span>
          <div>
            <div className="text-sm font-medium text-white">{device.device_name}</div>
            <div className="text-[10px] text-slate-500 uppercase">{device.device_type}</div>
          </div>
        </div>
        <div className={`text-lg font-bold ${scoreColor(device.score)}`}>
          {device.score}%
        </div>
      </div>

      {/* Score bar */}
      <div className="h-1.5 bg-slate-700 rounded-full overflow-hidden mb-1.5">
        <div
          className={`h-full rounded-full transition-all duration-500 ${scoreBarColor(device.score)}`}
          style={{ width: `${device.score}%` }}
        />
      </div>

      {/* Violation + warning counts */}
      <div className="flex gap-2 text-[10px]">
        {device.violation_count > 0 && (
          <span className="badge-violation px-1.5 py-0.5 rounded">
            {device.violation_count} violation{device.violation_count !== 1 ? 's' : ''}
          </span>
        )}
        {device.warning_count > 0 && (
          <span className="badge-warning px-1.5 py-0.5 rounded">
            {device.warning_count} warning{device.warning_count !== 1 ? 's' : ''}
          </span>
        )}
        {device.violation_count === 0 && device.warning_count === 0 && (
          <span className="badge-compliant px-1.5 py-0.5 rounded">All passed</span>
        )}
      </div>
    </button>
  );
}
