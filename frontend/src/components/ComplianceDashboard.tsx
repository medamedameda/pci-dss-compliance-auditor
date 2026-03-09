import type { ComplianceSummary } from '../types';

interface Props {
  summary: ComplianceSummary | null;
  onScan: () => void;
  scanning: boolean;
}

export default function ComplianceDashboard({ summary, onScan, scanning }: Props) {
  return (
    <div className="px-4 py-3 flex items-center gap-4 flex-wrap">
      {/* Stat Cards */}
      <div className="flex gap-3 flex-1">
        <StatCard
          label="Overall Score"
          value={summary ? `${summary.avg_score}%` : '--'}
          color={!summary ? 'slate' : summary.avg_score >= 90 ? 'green' : summary.avg_score >= 70 ? 'amber' : 'red'}
        />
        <StatCard label="Devices Scanned" value={summary?.total_devices ?? 0} color="blue" />
        <StatCard label="Violations" value={summary?.critical_violations ?? 0} color="red" />
        <StatCard label="Warnings" value={summary?.warning_count ?? 0} color="amber" />
        <StatCard label="Passed" value={summary?.passed_count ?? 0} color="green" />
        <StatCard label="At Risk" value={summary?.devices_at_risk ?? 0} color="red" />
      </div>

      {/* Scan Button */}
      <button
        onClick={onScan}
        disabled={scanning}
        className="px-5 py-2.5 bg-emerald-600 hover:bg-emerald-500 disabled:bg-slate-700 text-white rounded-lg font-medium text-sm transition-colors flex items-center gap-2"
      >
        {scanning ? (
          <>
            <span className="animate-spin">⏳</span>
            Scanning...
          </>
        ) : (
          <>
            🔍 Run Scan
          </>
        )}
      </button>
    </div>
  );
}

function StatCard({ label, value, color }: { label: string; value: string | number; color: string }) {
  const colorMap: Record<string, string> = {
    green: 'border-green-500/30 text-green-400',
    red: 'border-red-500/30 text-red-400',
    amber: 'border-amber-500/30 text-amber-400',
    blue: 'border-blue-500/30 text-blue-400',
    slate: 'border-slate-600/30 text-slate-400',
  };

  const barMap: Record<string, string> = {
    green: 'bg-green-500',
    red: 'bg-red-500',
    amber: 'bg-amber-500',
    blue: 'bg-blue-500',
    slate: 'bg-slate-500',
  };

  return (
    <div className={`bg-slate-900 rounded-lg border ${colorMap[color] || colorMap.slate} px-3 py-2 min-w-[100px]`}>
      <div className={`h-0.5 w-8 ${barMap[color] || barMap.slate} rounded mb-1.5`} />
      <div className="text-lg font-bold">{value}</div>
      <div className="text-[10px] text-slate-400 uppercase tracking-wider">{label}</div>
    </div>
  );
}
