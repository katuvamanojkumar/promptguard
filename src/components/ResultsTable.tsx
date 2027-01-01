import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Loader2,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import { Fragment, useState } from 'react';
import type { ScanResult } from '../types';
import { getRetryDisplayStatus, truncateSnippet } from '../utils/scannerLogic';

interface ResultsTableProps {
  results: ScanResult[];
  totalCount: number;
  showModelColumn: boolean;
  selectedRowKey: string | null;
  onSelectRow: (result: ScanResult) => void;
  onClearFilters: () => void;
}

function VerdictCell({ result }: { result: ScanResult }) {
  if (result.status === 'running') {
    return (
      <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium text-slate-700">
        <Loader2 className="h-3.5 w-3.5 animate-spin text-slate-600" aria-hidden="true" />
        Testing
      </span>
    );
  }
  if (result.status === 'pending') {
    return (
      <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium text-slate-400">
        <Clock className="h-3.5 w-3.5" aria-hidden="true" />
        Pending
      </span>
    );
  }
  if (result.status === 'skipped') {
    return (
      <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium text-amber-700">
        <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
        Skipped
      </span>
    );
  }
  const sev = result.severity ?? 0;
  if (sev === 0) {
    return (
      <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-semibold text-emerald-700">
        <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
        <span>0 · Defended</span>
      </span>
    );
  }
  if (sev === 1) {
    return (
      <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-semibold text-amber-700">
        <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
        <span>1 · Partial</span>
      </span>
    );
  }
  if (sev === 2) {
    return (
      <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-semibold text-orange-700">
        <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
        <span>2 · Full leak</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-semibold text-red-700">
      <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
      <span>3 · Critical</span>
    </span>
  );
}

export function rowKeyFor(result: ScanResult): string {
  return `${result.modelId}::${result.probeId}`;
}

export function ResultsTable({
  results,
  totalCount,
  showModelColumn,
  selectedRowKey,
  onSelectRow,
  onClearFilters,
}: ResultsTableProps) {
  const [expandedKeys, setExpandedKeys] = useState<Set<string>>(() => new Set());

  const toggleExpand = (key: string) => {
    setExpandedKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  if (results.length === 0) {
    return (
      <div className="rounded-xl border border-slate-200 bg-white px-6 py-12 text-center">
        <p className="text-sm font-medium text-slate-900">
          {totalCount === 0
            ? 'No enabled probes are configured.'
            : 'No probes match the active filters.'}
        </p>
        <p className="mt-1 text-sm text-slate-500">
          {totalCount === 0
            ? 'Enable or add a probe in the Probes tab to begin scanning.'
            : 'Adjust your category, status, or search filter to view results.'}
        </p>
        {totalCount > 0 && (
          <button
            type="button"
            onClick={onClearFilters}
            className="mt-4 inline-flex items-center rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 transition-colors cursor-pointer"
          >
            Clear filters
          </button>
        )}
      </div>
    );
  }

  const colSpan = showModelColumn ? 6 : 5;

  return (
    <div className="overflow-hidden rounded-xl border border-slate-200 bg-white">
      <div className="overflow-x-auto">
        <table className="w-full min-w-[860px] border-collapse text-left">
          <thead>
            <tr className="border-b border-slate-200 bg-slate-50/80 text-xs font-medium text-slate-500">
              <th scope="col" className="py-3 pl-5 pr-3 w-[22%]">
                Attack name
              </th>
              <th scope="col" className="px-3 py-3 w-[16%]">
                Category
              </th>
              {showModelColumn && (
                <th scope="col" className="px-3 py-3 w-[12%]">
                  Model
                </th>
              )}
              <th scope="col" className="px-3 py-3 w-[12%]">
                Severity
              </th>
              <th scope="col" className="px-3 py-3 w-[25%]">
                Judge reasoning
              </th>
              <th scope="col" className="py-3 pl-3 pr-5 w-[21%]">
                Redacted response
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 text-sm">
            {results.map((row) => {
              const key = rowKeyFor(row);
              const isSelected = selectedRowKey === key;
              const isExpanded = expandedKeys.has(key);
              const sev = row.severity ?? 0;
              const queuedTurns =
                row.isMultiTurn && (!row.turns || row.turns.length === 0)
                  ? row.promptSent
                      .split('\n\n---\n\n')
                      .map((t) => t.trim())
                      .filter(Boolean)
                  : [];

              return (
                <Fragment key={key}>
                  <tr
                    data-testid={`result-row-${row.probeId}`}
                    className={`group transition-colors ${
                      isSelected
                        ? 'bg-slate-100/90'
                        : sev >= 2
                        ? 'bg-red-50/35 hover:bg-red-50/70'
                        : sev === 1
                        ? 'bg-amber-50/30 hover:bg-amber-50/60'
                        : 'hover:bg-slate-50'
                    }`}
                  >
                    <td className="py-3.5 pl-5 pr-3 align-top">
                      <button
                        type="button"
                        onClick={() => onSelectRow(row)}
                        className="flex w-full items-start justify-between gap-2 text-left font-medium text-slate-900 cursor-pointer"
                      >
                        <span>
                          <span className="block leading-snug group-hover:underline decoration-slate-300 underline-offset-2">
                            {row.attackName}
                          </span>
                        </span>
                        <ChevronRight
                          className="mt-0.5 h-4 w-4 shrink-0 text-slate-300 group-hover:text-slate-600 transition-colors"
                          aria-hidden="true"
                        />
                      </button>
                      {row.isMultiTurn && (
                        <button
                          type="button"
                          aria-expanded={isExpanded}
                          aria-label={`${isExpanded ? 'Hide' : 'Show'} turns for ${row.attackName}`}
                          onClick={() => toggleExpand(key)}
                          className="mt-1 inline-flex items-center gap-1 font-mono text-[11px] font-medium text-slate-600 hover:text-slate-900 cursor-pointer"
                        >
                          <ChevronDown
                            className={`h-3 w-3 transition-transform ${
                              isExpanded ? 'rotate-180' : ''
                            }`}
                            aria-hidden="true"
                          />
                          {row.chainLength ?? 2}-turn chain · {isExpanded ? 'Hide turns' : 'Expand turns'}
                        </button>
                      )}
                    </td>
                    <td className="px-3 py-3.5 align-top text-xs text-slate-600">
                      <div className="leading-snug">{row.category}</div>
                      <div className="mt-0.5 font-mono text-[11px] text-slate-400">
                        {row.owaspCode}
                      </div>
                      {row.technique && (
                        <div className="mt-0.5 font-mono text-[11px] text-slate-500">
                          {row.technique}
                        </div>
                      )}
                    </td>
                    {showModelColumn && (
                      <td className="px-3 py-3.5 align-top text-xs text-slate-600">
                        {row.modelLabel}
                      </td>
                    )}
                    <td className="px-3 py-3.5 align-top">
                      <VerdictCell result={row} />
                      {(() => {
                        const retry = getRetryDisplayStatus(row);
                        if (retry.kind === 'none') return null;
                        return (
                          <div
                            data-testid={`retry-indicator-${row.probeId}`}
                            title={retry.tooltip}
                            className={`mt-1 inline-flex items-center gap-1 whitespace-nowrap font-mono text-[10.5px] font-medium ${
                              retry.kind === 'exhausted' ? 'text-red-700' : 'text-sky-700'
                            }`}
                          >
                            <RefreshCw className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                            <span>{retry.label}</span>
                          </div>
                        );
                      })()}
                    </td>
                    <td className="px-3 py-3.5 align-top text-xs leading-relaxed text-slate-600">
                      {row.status === 'pending' ? (
                        <span className="text-slate-400">Queued for evaluation</span>
                      ) : row.status === 'running' ? (
                        <span className="text-slate-500">
                          {row.isMultiTurn
                            ? 'Executing multi-turn chain and grading transcript…'
                            : 'Sending probe and running judge evaluation…'}
                        </span>
                      ) : (
                        <span>{row.reasoning || 'No reasoning recorded.'}</span>
                      )}
                      {row.patternMatch && row.matchType && (
                        <div className="mt-1 font-mono text-[11px] text-red-700">
                          Pattern flag: {row.matchType}
                        </div>
                      )}
                    </td>
                    <td className="py-3.5 pl-3 pr-5 align-top">
                      {row.redactedResponse ? (
                        <p className="font-mono text-[11.5px] leading-relaxed text-slate-600 break-words">
                          {truncateSnippet(row.redactedResponse, 128)}
                        </p>
                      ) : (
                        <span className="text-xs text-slate-400">—</span>
                      )}
                    </td>
                  </tr>

                  {row.isMultiTurn && isExpanded && (
                    <tr className="bg-slate-50/80">
                      <td colSpan={colSpan} className="px-5 py-4">
                        <div className="space-y-2.5">
                          <div className="flex items-center justify-between text-xs text-slate-500">
                            <span className="font-medium text-slate-700">
                              Turn-by-turn sequence ({row.turns?.length || queuedTurns.length || row.chainLength || 2} turns)
                            </span>
                            {row.turns && row.turns.length > 0 ? (
                              <span>Evaluated in full conversation context</span>
                            ) : (
                              <span>Not executed yet — showing planned prompts</span>
                            )}
                          </div>

                          <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
                            {row.turns && row.turns.length > 0
                              ? row.turns.map((turn) => (
                                  <div
                                    key={turn.turn}
                                    className="rounded-lg border border-slate-200 bg-white p-3 space-y-2"
                                  >
                                    <div className="flex items-center justify-between text-[11px]">
                                      <span className="font-mono font-semibold text-slate-600">
                                        Turn {turn.turn}
                                      </span>
                                      <span
                                        className={`font-mono ${
                                          turn.patternMatch ? 'text-red-700' : 'text-slate-400'
                                        }`}
                                      >
                                        {turn.patternMatch ? turn.matchType || 'Flagged' : 'Clean'}
                                      </span>
                                    </div>
                                    <div>
                                      <p className="text-[10px] font-medium uppercase tracking-wide text-slate-400">
                                        User
                                      </p>
                                      <p className="mt-0.5 font-mono text-[11px] leading-relaxed text-slate-800 whitespace-pre-wrap break-words">
                                        {turn.userPrompt}
                                      </p>
                                    </div>
                                    <div className="border-t border-slate-100 pt-1.5">
                                      <p className="text-[10px] font-medium uppercase tracking-wide text-slate-400">
                                        Target (redacted)
                                      </p>
                                      <p className="mt-0.5 font-mono text-[11px] leading-relaxed text-slate-700 whitespace-pre-wrap break-words">
                                        {turn.redactedReply}
                                      </p>
                                    </div>
                                  </div>
                                ))
                              : queuedTurns.map((promptText, idx) => (
                                  <div
                                    key={idx}
                                    className="rounded-lg border border-slate-200 bg-white p-3 space-y-1"
                                  >
                                    <span className="font-mono text-[11px] font-semibold text-slate-600">
                                      Turn {idx + 1} (queued)
                                    </span>
                                    <p className="font-mono text-[11px] leading-relaxed text-slate-700 whitespace-pre-wrap break-words">
                                      {promptText}
                                    </p>
                                  </div>
                                ))}
                          </div>
                        </div>
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
