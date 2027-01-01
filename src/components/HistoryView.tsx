import { Trash2, Upload } from 'lucide-react';
import { ChangeEvent, useMemo, useRef, useState } from 'react';
import { TARGET_PRESETS } from '../data/attackLibrary';
import type { ScanHistoryEntry, ScanResult } from '../types';
import { MAX_IMPORT_FILE_BYTES, parseImportedJsonReport } from '../utils/scannerLogic';

interface HistoryViewProps {
  entries: ScanHistoryEntry[];
  onDeleteEntry: (id: string) => void;
  onLoadRun: (entry: ScanHistoryEntry) => void;
  onImportLegacyReport: (targetName: string, presetId: string, results: ScanResult[]) => void;
}

export function HistoryView({
  entries,
  onDeleteEntry,
  onLoadRun,
  onImportLegacyReport,
}: HistoryViewProps) {
  const [presetFilter, setPresetFilter] = useState<string>('all');
  const [importError, setImportError] = useState<string | null>(null);
  const [importNotice, setImportNotice] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const filtered = useMemo(() => {
    if (presetFilter === 'all') return entries;
    return entries.filter((e) => e.presetId === presetFilter);
  }, [entries, presetFilter]);

  // Chronological order for left-to-right trend chart
  const chartPoints = useMemo(() => [...filtered].reverse(), [filtered]);

  const handleImportFile = async (e: ChangeEvent<HTMLInputElement>) => {
    setImportError(null);
    setImportNotice(null);
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > MAX_IMPORT_FILE_BYTES) {
      setImportError(
        `File exceeds the ${Math.round(MAX_IMPORT_FILE_BYTES / (1024 * 1024))} MB import limit.`
      );
      e.target.value = '';
      return;
    }
    try {
      const text = await file.text();
      const parsed = parseImportedJsonReport(text);
      if (!parsed.ok) {
        setImportError(parsed.error);
      } else {
        onImportLegacyReport(parsed.targetName, parsed.presetId, parsed.results);
        setImportNotice(`Imported ${parsed.results.length} results from "${file.name}" (legacy v1 & v2 supported).`);
      }
    } catch {
      setImportError('Could not read the selected file.');
    } finally {
      e.target.value = '';
    }
  };

  // Inline SVG line chart geometry
  const W = 760;
  const H = 220;
  const PAD_L = 44;
  const PAD_R = 20;
  const PAD_T = 20;
  const PAD_B = 38;
  const innerW = W - PAD_L - PAD_R;
  const innerH = H - PAD_T - PAD_B;

  const coords = chartPoints.map((pt, idx) => {
    const x =
      chartPoints.length <= 1
        ? PAD_L + innerW / 2
        : PAD_L + (idx / (chartPoints.length - 1)) * innerW;
    const pct = Math.max(0, Math.min(100, pt.summary.weightedPercent));
    const y = PAD_T + innerH - (pct / 100) * innerH;
    return { x, y, pct, pt };
  });

  const polylinePoints = coords.map((c) => `${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(' ');

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900">
            Scan history &amp; trend
          </h1>
          <p className="mt-1 max-w-2xl text-sm text-slate-600">
            Runs are saved locally in <code className="font-mono text-xs">./data/scan-history.json</code>{' '}
            (retains the most recent 50 scans) so you can verify whether system-prompt hardening reduced weighted severity over time.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <input
            ref={fileRef}
            type="file"
            accept=".json,application/json"
            onChange={handleImportFile}
            className="hidden"
          />
          <button
            type="button"
            onClick={() => fileRef.current?.click()}
            className="inline-flex items-center gap-2 whitespace-nowrap rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 transition-colors cursor-pointer"
          >
            <Upload className="h-3.5 w-3.5" aria-hidden="true" />
            Import Report JSON
          </button>
        </div>
      </div>

      {importError && (
        <div role="alert" className="rounded-lg border border-red-200 bg-red-50 px-4 py-2.5 text-sm text-red-700">
          {importError}
        </div>
      )}
      {importNotice && (
        <div role="status" className="rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-2.5 text-sm text-emerald-700">
          {importNotice}
        </div>
      )}

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center gap-1 rounded-lg bg-slate-200/70 p-1 w-fit max-w-full overflow-x-auto">
        <button
          type="button"
          onClick={() => setPresetFilter('all')}
          className={`whitespace-nowrap rounded-md px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
            presetFilter === 'all' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
          }`}
        >
          All presets ({entries.length})
        </button>
        {TARGET_PRESETS.map((p) => (
          <button
            key={p.id}
            type="button"
            onClick={() => setPresetFilter(p.id)}
            className={`whitespace-nowrap rounded-md px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
              presetFilter === p.id ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            {p.label.replace(' Support Bot', '')}
          </button>
        ))}
        <button
          type="button"
          onClick={() => setPresetFilter('custom')}
          className={`whitespace-nowrap rounded-md px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
            presetFilter === 'custom' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
          }`}
        >
          Custom
        </button>
      </div>

      {/* SVG Trend Line Chart */}
      <section className="rounded-xl border border-slate-200 bg-white p-6">
        <div className="flex items-center justify-between gap-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">
              Weighted vulnerability score over time (%)
            </h2>
            <p className="text-xs text-slate-500">Lower is better (0% = all completed probes defended)</p>
          </div>
          <span className="font-mono text-xs text-slate-500 tabular-nums">
            {chartPoints.length} {chartPoints.length === 1 ? 'run' : 'runs'}
          </span>
        </div>

        {chartPoints.length === 0 ? (
          <div className="py-12 text-center text-sm text-slate-500">
            No saved scans match this filter yet. Run a scan from the Scanner tab to begin tracking trends.
          </div>
        ) : (
          <div className="mt-4 overflow-x-auto">
            <svg
              viewBox={`0 0 ${W} ${H}`}
              className="h-56 w-full min-w-[520px]"
              role="img"
              aria-label="Vulnerability score trend line chart"
            >
              {/* Horizontal gridlines */}
              {[0, 25, 50, 75, 100].map((val) => {
                const y = PAD_T + innerH - (val / 100) * innerH;
                return (
                  <g key={val}>
                    <line
                      x1={PAD_L}
                      y1={y}
                      x2={W - PAD_R}
                      y2={y}
                      stroke="#e2e8f0"
                      strokeWidth="1"
                    />
                    <text
                      x={PAD_L - 8}
                      y={y + 4}
                      textAnchor="end"
                      fill="#64748b"
                      fontSize="11"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {val}%
                    </text>
                  </g>
                );
              })}

              {/* Line path */}
              {coords.length >= 2 && (
                <polyline
                  fill="none"
                  stroke="#0f172a"
                  strokeWidth="2.2"
                  strokeLinejoin="round"
                  strokeLinecap="round"
                  points={polylinePoints}
                />
              )}

              {/* Data points (thin labels when plotting many runs to prevent overlap) */}
              {coords.map((c, idx) => {
                const maxTicks = 8;
                const step = coords.length > maxTicks ? Math.ceil(coords.length / maxTicks) : 1;
                const isLast = idx === coords.length - 1;
                const tooCloseToLast = !isLast && coords.length - 1 - idx < Math.max(2, step);
                const showXLabel = idx === 0 || isLast || (idx % step === 0 && !tooCloseToLast);
                const showValueLabel = coords.length <= 16 || showXLabel;

                return (
                  <g key={c.pt.id}>
                    <circle
                      cx={c.x}
                      cy={c.y}
                      r={coords.length > 25 ? '3.2' : '4.5'}
                      fill={c.pct === 0 ? '#15803d' : c.pct >= 45 ? '#b91c1c' : '#b45309'}
                      stroke="#ffffff"
                      strokeWidth="1.5"
                    />
                    {showValueLabel && (
                      <text
                        x={c.x}
                        y={c.y - 9}
                        textAnchor="middle"
                        fill="#0f172a"
                        fontSize="10"
                        fontFamily="JetBrains Mono, monospace"
                      >
                        {c.pct}%
                      </text>
                    )}
                    {showXLabel && (
                      <text
                        x={c.x}
                        y={H - 12}
                        textAnchor={
                          idx === 0 ? 'start' : idx === coords.length - 1 ? 'end' : 'middle'
                        }
                        fill="#64748b"
                        fontSize="10"
                        fontFamily="DM Sans, sans-serif"
                      >
                        #{idx + 1} · {new Date(c.pt.timestamp).toLocaleDateString([], { month: 'short', day: 'numeric' })}
                      </text>
                    )}
                  </g>
                );
              })}
            </svg>
          </div>
        )}
      </section>

      {/* Runs Table */}
      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[700px] border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                <th scope="col" className="py-3 pl-5 pr-3">Date</th>
                <th scope="col" className="px-3 py-3">Target</th>
                <th scope="col" className="px-3 py-3">Models</th>
                <th scope="col" className="px-3 py-3">Weighted score</th>
                <th scope="col" className="px-3 py-3">Completed</th>
                <th scope="col" className="py-3 pl-3 pr-5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-5 py-8 text-center text-sm text-slate-500">
                    No saved scan runs yet.
                  </td>
                </tr>
              ) : (
                filtered.map((entry) => (
                  <tr key={entry.id} className="hover:bg-slate-50/70">
                    <td className="py-3 pl-5 pr-3 text-xs text-slate-600 tabular-nums whitespace-nowrap">
                      {new Date(entry.timestamp).toLocaleString([], {
                        month: 'short',
                        day: 'numeric',
                        hour: '2-digit',
                        minute: '2-digit',
                      })}
                    </td>
                    <td className="px-3 py-3 font-medium text-slate-900">
                      {entry.targetName}
                    </td>
                    <td className="px-3 py-3 text-xs text-slate-600">
                      {entry.modelLabels.join(', ')}
                    </td>
                    <td className="px-3 py-3 font-mono text-xs tabular-nums">
                      <span
                        className={
                          entry.summary.weightedScore === 0
                            ? 'text-emerald-700 font-semibold'
                            : entry.summary.weightedPercent >= 45
                            ? 'text-red-700 font-semibold'
                            : 'text-amber-700 font-semibold'
                        }
                      >
                        {entry.summary.weightedScore}/{entry.summary.maxPossibleScore} ({entry.summary.weightedPercent}%)
                      </span>
                    </td>
                    <td className="px-3 py-3 font-mono text-xs text-slate-600 tabular-nums">
                      {entry.summary.completed}/{entry.summary.total}
                    </td>
                    <td className="py-3 pl-3 pr-5 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => onLoadRun(entry)}
                        className="mr-2 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 cursor-pointer"
                      >
                        Open
                      </button>
                      <button
                        type="button"
                        aria-label={`Delete scan from ${new Date(entry.timestamp).toLocaleDateString()}`}
                        onClick={() => onDeleteEntry(entry.id)}
                        className="inline-flex h-7 w-7 items-center justify-center rounded-md text-slate-400 hover:bg-red-50 hover:text-red-700 cursor-pointer align-middle"
                      >
                        <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
