import { useState } from 'react';
import type { AIExplanation, DeviceComplianceReport, Violation } from '../types';
import { analyzeViolation } from '../api/client';

interface Props {
  report: DeviceComplianceReport | null;
  onViolationUpdate: () => void;
}

function scoreColor(score: number): string {
  if (score >= 90) return 'text-green-400';
  if (score >= 70) return 'text-amber-400';
  return 'text-red-400';
}

function statusBadge(status: string): string {
  switch (status) {
    case 'compliant': return 'badge-compliant';
    case 'warning': return 'badge-warning';
    case 'violation': return 'badge-violation';
    default: return 'bg-slate-700 text-slate-400';
  }
}

function categoryLabel(cat: string): string {
  const labels: Record<string, string> = {
    network_security: '🔒 Network Security',
    secure_configuration: '⚙️ Secure Config',
    encryption: '🔐 Encryption',
    access_control: '🔑 Access Control',
    logging_monitoring: '📋 Logging',
    security_testing: '🧪 Security Testing',
  };
  return labels[cat] || cat;
}

export default function ViolationDetail({ report, onViolationUpdate }: Props) {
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

  // Separate violations, warnings, and compliant checks
  const violations = report.violations.filter((v) => v.status === 'violation');
  const warnings = report.violations.filter((v) => v.status === 'warning');
  const passed = report.violations.filter((v) => v.status === 'compliant');

  return (
    <div className="p-4">
      {/* Device Header */}
      <div className="flex items-center justify-between mb-4">
        <div>
          <div className="flex items-center gap-3">
            <h2 className="text-xl font-bold text-white">{report.device_name}</h2>
            <span className={`text-2xl font-bold ${scoreColor(report.score)}`}>
              {report.score}%
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            {report.device_type.toUpperCase()} &middot; {report.device_ip} &middot;{' '}
            {report.total_checks} checks &middot; {report.passed} passed &middot;{' '}
            {report.failed} failed &middot; {report.warnings} warnings
          </p>
        </div>
      </div>

      {/* Violations Section */}
      {violations.length > 0 && (
        <div className="mb-4">
          <h3 className="text-sm font-semibold text-red-400 mb-2 flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-red-500" />
            Violations ({violations.length})
          </h3>
          <div className="space-y-2">
            {violations.map((v) => (
              <ViolationRow key={v.id} violation={v} onAnalyzed={onViolationUpdate} />
            ))}
          </div>
        </div>
      )}

      {/* Warnings Section */}
      {warnings.length > 0 && (
        <div className="mb-4">
          <h3 className="text-sm font-semibold text-amber-400 mb-2 flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-amber-500" />
            Warnings ({warnings.length})
          </h3>
          <div className="space-y-2">
            {warnings.map((v) => (
              <ViolationRow key={v.id} violation={v} onAnalyzed={onViolationUpdate} />
            ))}
          </div>
        </div>
      )}

      {/* Passed Section (collapsed) */}
      {passed.length > 0 && (
        <details className="mb-4">
          <summary className="text-sm font-semibold text-green-400 mb-2 cursor-pointer flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-green-500" />
            Passed ({passed.length})
          </summary>
          <div className="space-y-1 mt-2">
            {passed.map((v) => (
              <div
                key={v.id}
                className="bg-slate-800/30 rounded-lg px-3 py-2 border border-green-500/10"
              >
                <div className="flex items-center gap-2 text-xs">
                  <span className="badge-compliant px-1.5 py-0.5 rounded text-[10px]">
                    {v.requirement.id}
                  </span>
                  <span className="text-slate-400">{v.requirement.title}</span>
                </div>
                <p className="text-[11px] text-green-400/70 mt-1">{v.evidence}</p>
              </div>
            ))}
          </div>
        </details>
      )}
    </div>
  );
}

/** Individual violation/warning row with AI analysis button */
function ViolationRow({
  violation,
  onAnalyzed,
}: {
  violation: Violation;
  onAnalyzed: () => void;
}) {
  const [analyzing, setAnalyzing] = useState(false);
  const [analysis, setAnalysis] = useState<AIExplanation | null>(
    violation.ai_explanation || null
  );
  const [expanded, setExpanded] = useState(false);

  const handleAnalyze = async () => {
    setAnalyzing(true);
    try {
      const result = await analyzeViolation(violation.id);
      setAnalysis(result);
      onAnalyzed();
    } catch (err) {
      console.error('Analysis failed:', err);
    } finally {
      setAnalyzing(false);
    }
  };

  const isViolation = violation.status === 'violation';

  return (
    <div
      className={`rounded-lg border ${
        isViolation ? 'border-red-500/20 bg-red-500/5' : 'border-amber-500/20 bg-amber-500/5'
      }`}
    >
      {/* Violation Header */}
      <div className="p-3">
        <div className="flex items-start justify-between gap-2 mb-1.5">
          <div className="flex items-center gap-2 flex-wrap">
            <span className={`${statusBadge(violation.status)} px-2 py-0.5 rounded text-[10px] font-bold uppercase`}>
              {violation.requirement.id}
            </span>
            <span className="text-xs text-slate-500">
              {categoryLabel(violation.requirement.category)}
            </span>
          </div>
          {!analysis && (
            <button
              onClick={handleAnalyze}
              disabled={analyzing}
              className="px-3 py-1 bg-gradient-to-r from-purple-600 to-blue-600 hover:from-purple-500 hover:to-blue-500 disabled:from-slate-700 disabled:to-slate-700 text-white rounded text-[11px] font-medium transition-all flex-shrink-0"
            >
              {analyzing ? '⏳ Analyzing...' : '✨ Analyze with AI'}
            </button>
          )}
        </div>

        <h4 className="text-sm font-medium text-white mb-1">{violation.requirement.title}</h4>

        {/* Evidence (the config line that triggered the finding) */}
        <div className="config-block text-[11px] mt-2">{violation.evidence}</div>
      </div>

      {/* AI Analysis (if available) */}
      {analysis && (
        <div className="border-t border-slate-700/50 p-3 space-y-3">
          {/* Why It Matters */}
          <div className="bg-amber-500/10 border border-amber-500/20 rounded-lg p-3">
            <h5 className="text-[10px] font-bold text-amber-400 uppercase tracking-wider mb-1">
              Why It Matters
            </h5>
            <p className="text-xs text-slate-300 leading-relaxed">{analysis.why_it_matters}</p>
          </div>

          {/* Visa Context — the differentiator */}
          <div className="bg-purple-500/10 border border-purple-500/20 rounded-lg p-3">
            <h5 className="text-[10px] font-bold text-purple-400 uppercase tracking-wider mb-1">
              Visa / Payment Network Impact
            </h5>
            <p className="text-xs text-slate-300 leading-relaxed">{analysis.visa_context}</p>
          </div>

          {/* Fix Commands */}
          <div className="bg-green-500/10 border border-green-500/20 rounded-lg p-3">
            <h5 className="text-[10px] font-bold text-green-400 uppercase tracking-wider mb-1">
              Remediation Commands
            </h5>
            <div className="config-block text-green-300/80">
              {analysis.fix_commands.map((cmd, i) => (
                <div key={i}>{cmd}</div>
              ))}
            </div>
          </div>

          {/* Expandable Deep-Dive */}
          <details open={expanded} onToggle={() => setExpanded(!expanded)}>
            <summary className="text-[10px] font-bold text-slate-400 uppercase tracking-wider cursor-pointer hover:text-slate-300">
              Technical Explanation {expanded ? '▾' : '▸'}
            </summary>
            <p className="text-xs text-slate-400 leading-relaxed mt-2">
              {analysis.explanation}
            </p>
          </details>
        </div>
      )}
    </div>
  );
}
