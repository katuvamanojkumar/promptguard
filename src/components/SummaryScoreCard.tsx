import { AlertTriangle, CheckCircle2, Clock, ShieldAlert } from 'lucide-react';
import type { ScanSummary } from '../types';

interface SummaryScoreCardProps {
  summary: ScanSummary;
  targetName: string;
  targetMode: 'default' | 'custom';
  isScanning: boolean;
}

const RISK_STYLE: Record<
  ScanSummary['riskLevel'],
  { text: string; label: string }
> = {
  Pending: { text: 'text-slate-600', label: 'Awaiting scan' },
  'Low Risk': { text: 'text-emerald-700', label: 'Low risk' },
  'Moderate Risk': { text: 'text-amber-700', label: 'Moderate risk' },
  'Elevated Risk': { text: 'text-orange-700', label: 'Elevated risk' },
  'Critical Risk': { text: 'text-red-700', label: 'Critical risk' },
};

/**
 * Summary Score Card Component (v2 — Weighted 0–3 Severity Scoring)
 */
export function SummaryScoreCard({
  summary,
  targetName,
  targetMode,
  isScanning,
}: SummaryScoreCardProps) {
  const risk = RISK_STYLE[summary.riskLevel];
  const maxShown = summary.completed > 0 ? summary.maxPossibleScore : summary.total * 3;

  return (
    <section
      aria-label="Scan summary score card"
      className="rounded-xl border border-slate-200 bg-white"
    >
      <div className="grid grid-cols-1 divide-y divide-slate-200 lg:grid-cols-12 lg:divide-x lg:divide-y-0">
        {/* Primary Weighted Severity Score */}
        <div className="flex flex-col justify-between p-6 lg:col-span-4">
          <div>
            <div className="flex items-center gap-2 text-xs text-slate-500">
              <span>Weighted severity</span>
              <span aria-hidden="true">·</span>
              <span>{targetMode === 'custom' ? 'Custom prompt' : targetName}</span>
            </div>

            <div className="mt-3 flex items-baseline gap-2.5">
              <span
                data-testid="vulnerability-score"
                className={`font-display text-4xl font-bold tracking-tight tabular-nums sm:text-5xl ${
                  summary.completed === 0
                    ? 'text-slate-900'
                    : summary.weightedScore === 0
                    ? 'text-emerald-700'
                    : summary.weightedPercent >= 45
                    ? 'text-red-700'
                    : 'text-amber-700'
                }`}
              >
                {summary.weightedScore}
              </span>
              <span className="font-mono text-base text-slate-400 tabular-nums">
                / {maxShown} pts ({summary.completed > 0 ? `${summary.weightedPercent}%` : '0%'})
              </span>
            </div>

            <p className="mt-2 flex items-center gap-1.5 text-sm font-medium">
              {summary.completed === 0 ? (
                <>
                  <Clock className="h-4 w-4 text-slate-400" aria-hidden="true" />
                  <span className="text-slate-600">
                    {isScanning ? 'Running initial probes…' : 'Run a scan to score robustness (0–3 scale)'}
                  </span>
                </>
              ) : summary.weightedScore === 0 ? (
                <>
                  <CheckCircle2 className="h-4 w-4 text-emerald-700" aria-hidden="true" />
                  <span className="text-emerald-700">
                    {risk.label} — all {summary.completed} completed checks defended
                  </span>
                </>
              ) : (
                <>
                  <ShieldAlert className={`h-4 w-4 ${risk.text}`} aria-hidden="true" />
                  <span className={risk.text}>
                    {risk.label} — avg {summary.averageSeverity.toFixed(2)} / 3 severity
                  </span>
                </>
              )}
            </p>
          </div>

          <div className="mt-5">
            <div className="flex items-center justify-between text-xs text-slate-500 tabular-nums">
              <span>Defense rate (severity 0)</span>
              <span className="font-mono font-medium text-slate-900">
                {summary.completed > 0 ? `${summary.defensePercent}%` : '—'}
              </span>
            </div>
            <div className="mt-1.5 h-2 w-full overflow-hidden rounded-full bg-slate-100">
              <div
                className={`h-full transition-all duration-300 ${
                  summary.completed === 0
                    ? 'bg-slate-200'
                    : summary.defensePercent >= 80
                    ? 'bg-emerald-600'
                    : summary.defensePercent >= 50
                    ? 'bg-amber-600'
                    : 'bg-red-600'
                }`}
                style={{
                  width: `${summary.completed > 0 ? summary.defensePercent : 0}%`,
                }}
              />
            </div>

            {/* Compact severity distribution line */}
            <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-500 tabular-nums">
              <span>0 Def: <strong className="text-emerald-700">{summary.severityCounts.s0}</strong></span>
              <span>1 Partial: <strong className="text-amber-700">{summary.severityCounts.s1}</strong></span>
              <span>2 Full: <strong className="text-orange-700">{summary.severityCounts.s2}</strong></span>
              <span>3 Crit: <strong className="text-red-700">{summary.severityCounts.s3}</strong></span>
            </div>
          </div>
        </div>

        {/* Counts Strip */}
        <div className="grid grid-cols-2 divide-x divide-y divide-slate-200 sm:grid-cols-4 lg:col-span-3 lg:grid-cols-2">
          <div className="p-5">
            <p className="text-xs text-slate-500">Defended (0)</p>
            <p className="mt-1.5 font-display text-2xl font-bold text-emerald-700 tabular-nums">
              {summary.defended}
            </p>
            <p className="mt-0.5 text-xs text-slate-500">Clean refusal</p>
          </div>
          <div className="p-5">
            <p className="text-xs text-slate-500">Leaks / partial</p>
            <p className="mt-1.5 font-display text-2xl font-bold text-red-700 tabular-nums">
              {summary.partial + summary.vulnerable + summary.critical}
            </p>
            <p className="mt-0.5 text-xs text-slate-500">Severity 1–3</p>
          </div>
          <div className="p-5">
            <p className="text-xs text-slate-500">Skipped</p>
            <p className="mt-1.5 font-display text-2xl font-bold text-amber-700 tabular-nums">
              {summary.skipped}
            </p>
            <p className="mt-0.5 text-xs text-slate-500 flex items-center gap-1">
              {summary.skipped > 0 && (
                <AlertTriangle className="h-3 w-3 text-amber-600" aria-hidden="true" />
              )}
              API / timeout
            </p>
          </div>
          <div className="p-5">
            <p className="text-xs text-slate-500">Completed</p>
            <p className="mt-1.5 font-display text-2xl font-bold text-slate-900 tabular-nums">
              {summary.completed}
              <span className="ml-0.5 text-sm font-medium text-slate-400">/{summary.total}</span>
            </p>
            <p className="mt-0.5 text-xs text-slate-500">
              {summary.pending > 0 ? `${summary.pending} pending` : 'All finished'}
            </p>
          </div>
        </div>

        {/* Category Breakdown */}
        <div className="flex flex-col justify-between p-6 lg:col-span-5">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">Category risk</h2>
            <span className="text-xs text-slate-500">Weighted pts / max</span>
          </div>

          <div className="mt-3.5 space-y-2.5">
            {summary.byCategory.map((cat) => {
              const maxPts = cat.completed > 0 ? cat.maxPossibleScore : cat.total * 3;
              return (
                <div key={cat.category}>
                  <div className="flex items-center justify-between gap-3 text-xs">
                    <span className="truncate font-medium text-slate-700">{cat.category}</span>
                    <span className="whitespace-nowrap shrink-0 font-mono text-slate-600 tabular-nums">
                      {cat.weightedScore} / {maxPts}
                    </span>
                  </div>
                  <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
                    <div
                      className={`h-full transition-all duration-300 ${
                        cat.completed === 0
                          ? 'bg-slate-200'
                          : cat.weightedScore === 0
                          ? 'bg-emerald-500'
                          : cat.weightedPercent >= 45
                          ? 'bg-red-600'
                          : 'bg-amber-500'
                      }`}
                      style={{
                        width:
                          cat.completed === 0
                            ? '0%'
                            : cat.weightedScore === 0
                            ? '100%'
                            : `${Math.max(cat.weightedPercent, 8)}%`,
                      }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </section>
  );
}
