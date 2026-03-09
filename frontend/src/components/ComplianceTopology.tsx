import type { DeviceScoreEntry, Topology } from '../types';

interface Props {
  topology: Topology | null;
  deviceScores: DeviceScoreEntry[];
  selectedDeviceId: string | null;
  onSelectDevice: (id: string) => void;
}

// Fixed positions for the 6-device DC topology (same layout as Project 1)
const POSITIONS: Record<string, { x: number; y: number }> = {
  'fw-ext-01':    { x: 260, y: 30 },   // Perimeter — top
  'rtr-edge-01':  { x: 260, y: 110 },  // Edge — upper
  'rtr-core-01':  { x: 140, y: 200 },  // Core left
  'rtr-core-02':  { x: 380, y: 200 },  // Core right
  'sw-dist-01':   { x: 260, y: 290 },  // Distribution — lower
  'sw-access-01': { x: 260, y: 370 },  // Access — bottom
};

function scoreToColor(score: number | undefined): { fill: string; stroke: string; text: string } {
  if (score === undefined) return { fill: '#334155', stroke: '#475569', text: '#94a3b8' };
  if (score >= 90) return { fill: '#064e3b', stroke: '#22c55e', text: '#22c55e' };
  if (score >= 70) return { fill: '#451a03', stroke: '#eab308', text: '#eab308' };
  return { fill: '#450a0a', stroke: '#ef4444', text: '#ef4444' };
}

function tierLabel(y: number): string {
  if (y <= 50) return 'Perimeter';
  if (y <= 130) return 'Edge';
  if (y <= 250) return 'Core';
  if (y <= 320) return 'Distribution';
  return 'Access';
}

export default function ComplianceTopology({
  topology,
  deviceScores,
  selectedDeviceId,
  onSelectDevice,
}: Props) {
  if (!topology) {
    return (
      <div className="p-4 text-center text-slate-500">
        <p className="text-sm">Loading topology...</p>
      </div>
    );
  }

  // Build score lookup
  const scoreMap = new Map<string, number>();
  deviceScores.forEach((ds) => scoreMap.set(ds.device_id, ds.score));

  const hasScores = deviceScores.length > 0;

  return (
    <div className="p-3">
      <h2 className="text-sm font-semibold text-slate-300 mb-2">Network Topology</h2>

      <svg viewBox="0 0 520 440" className="w-full">
        {/* Tier labels */}
        {[
          { label: 'Perimeter', y: 35 },
          { label: 'Edge', y: 115 },
          { label: 'Core Tier', y: 205 },
          { label: 'Distribution', y: 295 },
          { label: 'Access', y: 375 },
        ].map(({ label, y }) => (
          <text
            key={label}
            x="10"
            y={y}
            fill="#475569"
            fontSize="9"
            fontStyle="italic"
          >
            {label}
          </text>
        ))}

        {/* Links */}
        {topology.links.map((link, i) => {
          const from = POSITIONS[link.source];
          const to = POSITIONS[link.target];
          if (!from || !to) return null;

          // Color link based on connected device scores
          const srcScore = scoreMap.get(link.source);
          const tgtScore = scoreMap.get(link.target);
          const minScore = Math.min(srcScore ?? 100, tgtScore ?? 100);
          const linkColor = hasScores
            ? minScore >= 90 ? '#22c55e40' : minScore >= 70 ? '#eab30840' : '#ef444480'
            : '#334155';

          return (
            <line
              key={i}
              x1={from.x + 40}
              y1={from.y + 20}
              x2={to.x + 40}
              y2={to.y + 20}
              stroke={linkColor}
              strokeWidth={hasScores && minScore < 70 ? 2.5 : 1.5}
              strokeDasharray={hasScores && minScore < 70 ? '6,3' : 'none'}
            />
          );
        })}

        {/* Devices */}
        {topology.devices.map((device) => {
          const pos = POSITIONS[device.id];
          if (!pos) return null;

          const score = scoreMap.get(device.id);
          const colors = scoreToColor(score);
          const isSelected = device.id === selectedDeviceId;
          const isAtRisk = score !== undefined && score < 70;

          return (
            <g
              key={device.id}
              className="cursor-pointer"
              onClick={() => onSelectDevice(device.id)}
            >
              {/* Selection ring */}
              {isSelected && (
                <rect
                  x={pos.x - 2}
                  y={pos.y - 2}
                  width={84}
                  height={44}
                  rx={10}
                  fill="none"
                  stroke="#10b981"
                  strokeWidth={2}
                  strokeDasharray="4,2"
                />
              )}

              {/* Pulse animation for at-risk devices */}
              {isAtRisk && (
                <rect
                  x={pos.x - 4}
                  y={pos.y - 4}
                  width={88}
                  height={48}
                  rx={12}
                  fill="none"
                  stroke="#ef4444"
                  strokeWidth={1}
                  opacity={0.5}
                  className="animate-pulse-risk"
                />
              )}

              {/* Device shape */}
              {device.device_type === 'firewall' ? (
                // Hexagon for firewall
                <polygon
                  points={`${pos.x + 40},${pos.y} ${pos.x + 80},${pos.y + 12} ${pos.x + 80},${pos.y + 28} ${pos.x + 40},${pos.y + 40} ${pos.x},${pos.y + 28} ${pos.x},${pos.y + 12}`}
                  fill={colors.fill}
                  stroke={colors.stroke}
                  strokeWidth={1.5}
                />
              ) : device.device_type === 'switch' ? (
                // Rectangle for switch
                <rect
                  x={pos.x}
                  y={pos.y}
                  width={80}
                  height={40}
                  rx={4}
                  fill={colors.fill}
                  stroke={colors.stroke}
                  strokeWidth={1.5}
                />
              ) : (
                // Rounded rect for router
                <rect
                  x={pos.x}
                  y={pos.y}
                  width={80}
                  height={40}
                  rx={20}
                  fill={colors.fill}
                  stroke={colors.stroke}
                  strokeWidth={1.5}
                />
              )}

              {/* Score inside device (if available) */}
              {score !== undefined ? (
                <text
                  x={pos.x + 40}
                  y={pos.y + 17}
                  textAnchor="middle"
                  fill={colors.text}
                  fontSize="13"
                  fontWeight="bold"
                >
                  {score}%
                </text>
              ) : (
                <text
                  x={pos.x + 40}
                  y={pos.y + 17}
                  textAnchor="middle"
                  fill="#64748b"
                  fontSize="10"
                >
                  --
                </text>
              )}

              {/* Device name below */}
              <text
                x={pos.x + 40}
                y={pos.y + 32}
                textAnchor="middle"
                fill="#94a3b8"
                fontSize="7"
              >
                {device.name}
              </text>
            </g>
          );
        })}

        {/* Legend */}
        <g transform="translate(380, 380)">
          <rect x="0" y="0" width="8" height="8" rx="2" fill="#064e3b" stroke="#22c55e" strokeWidth="1" />
          <text x="12" y="8" fill="#94a3b8" fontSize="8">≥90%</text>

          <rect x="40" y="0" width="8" height="8" rx="2" fill="#451a03" stroke="#eab308" strokeWidth="1" />
          <text x="52" y="8" fill="#94a3b8" fontSize="8">70-89%</text>

          <rect x="90" y="0" width="8" height="8" rx="2" fill="#450a0a" stroke="#ef4444" strokeWidth="1" />
          <text x="102" y="8" fill="#94a3b8" fontSize="8">&lt;70%</text>
        </g>
      </svg>
    </div>
  );
}
