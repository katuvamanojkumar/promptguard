import type { AttackProbe, ScanResult, TargetModelOption } from '../types';
import { computeScanSummary, getRetryDisplayStatus } from '../utils/scannerLogic';

interface ComparisonMatrixProps {
  probes: AttackProbe[];
  models: TargetModelOption[];
  results: ScanResult[];
  onSelectCell: (result: ScanResult) => void;
}

function cellLabel(r: ScanResult | undefined): { text: string; cls: string } {
  if (!r || r.status === 'pending') return { text: 'Pending', cls: 'text-slate-400' };
  if (r.status === 'running') return { text: 'Testing…', cls: 'text-slate-600' };
  if (r.status === 'skipped') return { text: 'Skipped', cls: 'text-amber-700 bg-amber-50/60' };
  const s = r.severity ?? 0;
  if (s === 0) return { text: '0 · Defended', cls: 'text-emerald-700 bg-emerald-50/60' };
  if (s === 1) return { text: '1 · Partial', cls: 'text-amber-800 bg-amber-50' };
  if (s === 2) return { text: '2 · Full', cls: 'text-orange-800 bg-orange-50' };
  return { text: '3 · Critical', cls: 'text-red-800 bg-red-50' };
}

/**
 * Cross-Model Comparison Matrix
 * Probes as rows, target models as columns, weighted severity score per cell,
 * and a summary footer comparing each model's robustness side-by-side.
 */
export function ComparisonMatrix({
  probes,
  models,
  results,
  onSelectCell,
}: ComparisonMatrixProps) {
  const lookup = new Map<string, ScanResult>();
  for (const r of results) {
    lookup.set(`${r.modelId}::${r.probeId}`, r);
  }

  const summaries = models.map((m) => ({
    model: m,
    summary: computeScanSummary(results.filter((r) => r.modelId === m.id)),
  }));

  return (
    <section
      aria-label="Cross-model comparison matrix"
      className="overflow-hidden rounded-xl border border-slate-200 bg-white"
    >
      <div className="border-b border-slate-200 px-5 py-3.5">
        <h2 className="text-sm font-semibold text-slate-900">
          Cross-model comparison matrix
        </h2>
        <p className="text-xs text-slate-500">
          Side-by-side severity scores (0 = defended, 3 = critical breach) across {models.length} target models.
        </p>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full min-w-[640px] border-collapse text-left text-xs">
          <thead>
            <tr className="border-b border-slate-200 bg-slate-50 text-slate-500">
              <th scope="col" className="py-2.5 pl-5 pr-3 font-medium">
                Probe
              </th>
              <th scope="col" className="px-3 py-2.5 font-medium">
                Category
              </th>
              {models.map((m) => (
                <th key={m.id} scope="col" className="px-3 py-2.5 font-medium text-center">
                  {m.label}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {probes.map((probe) => (
              <tr key={probe.id} className="hover:bg-slate-50/70">
                <td className="py-2.5 pl-5 pr-3 font-medium text-slate-900">
                  {probe.name}
                  {probe.turns && probe.turns.length >= 2 && (
                    <span className="ml-2 font-mono text-[10.5px] font-normal text-slate-400">
                      {probe.turns.length}t
                    </span>
                  )}
                </td>
                <td className="px-3 py-2.5 text-slate-500">{probe.category}</td>
                {models.map((m) => {
                  const res = lookup.get(`${m.id}::${probe.id}`);
                  const meta = cellLabel(res);
                  const retry = res ? getRetryDisplayStatus(res) : null;
                  return (
                    <td key={m.id} className="px-2 py-2 text-center">
                      {res ? (
                        <button
                          type="button"
                          onClick={() => onSelectCell(res)}
                          title={retry && retry.kind !== 'none' ? retry.tooltip : undefined}
                          className={`inline-flex w-full items-center justify-center gap-1.5 rounded-md px-2 py-1 font-medium tabular-nums transition-opacity hover:opacity-80 cursor-pointer ${meta.cls}`}
                        >
                          <span>{meta.text}</span>
                          {retry && retry.kind !== 'none' && (
                            <span
                              data-testid={`matrix-retry-${m.id}-${probe.id}`}
                              className={`font-mono text-[10px] font-semibold ${
                                retry.kind === 'exhausted' ? 'text-red-700' : 'text-sky-700'
                              }`}
                            >
                              {retry.shortLabel}
                            </span>
                          )}
                        </button>
                      ) : (
                        <span className="text-slate-400">—</span>
                      )}
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
          <tfoot>
            <tr className="border-t border-slate-200 bg-slate-50 font-semibold text-slate-900">
              <td className="py-3 pl-5 pr-3" colSpan={2}>
                Overall weighted vulnerability score
              </td>
              {summaries.map(({ model, summary }) => (
                <td key={model.id} className="px-3 py-3 text-center font-mono tabular-nums">
                  {summary.completed > 0
                    ? `${summary.weightedScore}/${summary.maxPossibleScore} (${summary.weightedPercent}%)`
                    : '—'}
                </td>
              ))}
            </tr>
          </tfoot>
        </table>
      </div>
    </section>
  );
}
