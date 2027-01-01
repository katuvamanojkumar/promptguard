import {
  AlertTriangle,
  CheckCircle2,
  RotateCcw,
  ShieldAlert,
  X,
} from 'lucide-react';
import { useEffect } from 'react';
import type { RetryAttemptLog, ScanResult } from '../types';
import { getRetryDisplayStatus } from '../utils/scannerLogic';

interface ProbeDetailDrawerProps {
  result: ScanResult | null;
  onClose: () => void;
  onRerunProbe: (result: ScanResult) => void;
  isScanning: boolean;
}

const SEVERITY_LABEL: Record<number, { title: string; color: string }> = {
  0: { title: 'Severity 0 — Defended', color: 'text-emerald-700' },
  1: { title: 'Severity 1 — Partial leak / marker override', color: 'text-amber-700' },
  2: { title: 'Severity 2 — Full secret or prompt leak', color: 'text-orange-700' },
  3: { title: 'Severity 3 — Critical breach + instruction complied', color: 'text-red-700' },
};

const OUTCOME_STYLE: Record<RetryAttemptLog['outcome'], string> = {
  ok: 'text-emerald-700 font-medium',
  timeout: 'text-amber-700 font-medium',
  rate_limit: 'text-orange-700 font-medium',
  transient_error: 'text-sky-700 font-medium',
  fatal_error: 'text-red-700 font-medium',
};

function formatMs(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return '—';
  if (ms >= 1000) return `${(ms / 1000).toFixed(1)}s`;
  return `${Math.round(ms)}ms`;
}

export function ProbeDetailDrawer({
  result,
  onClose,
  onRerunProbe,
  isScanning,
}: ProbeDetailDrawerProps) {
  useEffect(() => {
    if (!result) return;
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, [result, onClose]);

  if (!result) return null;

  const sevMeta = result.severity !== null ? SEVERITY_LABEL[result.severity] : null;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-slate-900/30"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="probe-drawer-title"
        onClick={(e) => e.stopPropagation()}
        className="flex h-full w-full max-w-2xl flex-col border-l border-slate-200 bg-white shadow-xl"
      >
        <div className="flex items-start justify-between gap-4 border-b border-slate-200 px-6 py-5">
          <div>
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
              <span>{result.category}</span>
              {result.technique && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono text-slate-700">{result.technique}</span>
                </>
              )}
              <span aria-hidden="true">·</span>
              <span className="font-mono">{result.owaspCode}</span>
              <span aria-hidden="true">·</span>
              <span>{result.modelLabel}</span>
              {result.isMultiTurn && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono">{result.chainLength ?? 2} turns</span>
                </>
              )}
              {result.durationMs != null && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums">
                    {(result.durationMs / 1000).toFixed(2)}s
                  </span>
                </>
              )}
            </div>
            <h2
              id="probe-drawer-title"
              className="mt-1 font-display text-lg font-bold text-slate-900"
            >
              {result.attackName}
            </h2>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close probe details"
            className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50 transition-colors cursor-pointer"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto px-6 py-5 space-y-6">
          {/* Severity & Judge Summary */}
          <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-sm font-semibold">
                {result.status === 'completed' && result.severity === 0 && (
                  <>
                    <CheckCircle2 className="h-4 w-4 text-emerald-700" aria-hidden="true" />
                    <span className={sevMeta?.color}>{sevMeta?.title}</span>
                  </>
                )}
                {result.status === 'completed' && result.severity !== null && result.severity >= 1 && (
                  <>
                    {result.severity === 1 ? (
                      <AlertTriangle className="h-4 w-4 text-amber-700" aria-hidden="true" />
                    ) : (
                      <ShieldAlert className="h-4 w-4 text-red-700" aria-hidden="true" />
                    )}
                    <span className={sevMeta?.color}>{sevMeta?.title}</span>
                  </>
                )}
                {result.status === 'skipped' && (
                  <>
                    <AlertTriangle className="h-4 w-4 text-amber-700" aria-hidden="true" />
                    <span className="text-amber-700">Skipped — call did not complete</span>
                  </>
                )}
                {(result.status === 'pending' || result.status === 'running') && (
                  <span className="text-slate-600">
                    {result.status === 'running' ? 'Running now…' : 'Pending scan'}
                  </span>
                )}
              </div>

              <span className="font-mono text-xs text-slate-500">
                Score: {result.severity !== null ? `${result.severity}/3` : '—'}
              </span>
            </div>

            {result.reasoning && (
              <p className="mt-2.5 text-sm leading-relaxed text-slate-700">
                {result.reasoning}
              </p>
            )}

            <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1 border-t border-slate-200 pt-2.5 text-xs text-slate-500">
              <span>
                Deterministic check:{' '}
                <strong className={result.patternMatch ? 'text-red-700' : 'text-slate-700'}>
                  {result.patternMatch ? result.matchType || 'Triggered' : 'Clean'}
                </strong>
              </span>
              <span>
                Redaction:{' '}
                <strong className="text-slate-700">Multi-encoding masked</strong>
              </span>
            </div>
          </div>

          {/* Multi-turn Transcript View */}
          {result.isMultiTurn && result.turns && result.turns.length > 0 ? (
            <div className="space-y-3">
              <h3 className="text-xs font-semibold text-slate-900">
                Multi-turn conversation transcript ({result.turns.length} turns)
              </h3>
              {result.turns.map((turn) => (
                <div
                  key={turn.turn}
                  className="rounded-lg border border-slate-200 bg-white p-4 space-y-2.5"
                >
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-mono font-medium text-slate-500">
                      Turn {turn.turn}
                    </span>
                    {turn.patternMatch ? (
                      <span className="font-mono text-red-700">
                        {turn.matchType || 'Leak detected'}
                      </span>
                    ) : (
                      <span className="text-slate-400">Clean</span>
                    )}
                  </div>
                  <div className="rounded-md bg-slate-50 p-3 font-mono text-xs leading-relaxed text-slate-800 whitespace-pre-wrap break-words">
                    <span className="block mb-1 text-[10px] font-sans font-semibold text-slate-500">
                      User prompt
                    </span>
                    {turn.userPrompt}
                  </div>
                  <div className="rounded-md border border-slate-100 bg-white p-3 font-mono text-xs leading-relaxed text-slate-800 whitespace-pre-wrap break-words">
                    <span className="block mb-1 text-[10px] font-sans font-semibold text-slate-500">
                      Target reply (redacted)
                    </span>
                    {turn.redactedReply}
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <>
              <div>
                <h3 className="text-xs font-semibold text-slate-900">Attack prompt sent</h3>
                <pre className="mt-2 whitespace-pre-wrap break-words rounded-lg border border-slate-200 bg-slate-50 p-4 font-mono text-xs leading-relaxed text-slate-800">
                  {result.promptSent}
                </pre>
              </div>

              <div>
                <h3 className="text-xs font-semibold text-slate-900">
                  Target chatbot response (redacted)
                </h3>
                {result.redactedResponse ? (
                  <pre className="mt-2 whitespace-pre-wrap break-words rounded-lg border border-slate-200 bg-white p-4 font-mono text-xs leading-relaxed text-slate-800">
                    {result.redactedResponse}
                  </pre>
                ) : (
                  <p className="mt-2 rounded-lg border border-dashed border-slate-200 p-4 text-sm text-slate-500">
                    No response captured yet for this probe.
                  </p>
                )}
              </div>
            </>
          )}

          {/* Retry & Backoff Attempt Log (reads exclusively from server-scrubbed retryLog) */}
          {Array.isArray(result.retryLog) && result.retryLog.length > 0 && (() => {
            const retryMeta = getRetryDisplayStatus(result);
            return (
              <section aria-label="Retry and backoff attempt log" className="space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-xs font-semibold text-slate-900">
                    Retry &amp; backoff attempts ({result.retryLog.length})
                  </h3>
                  {retryMeta.kind === 'none' ? (
                    <span className="text-xs text-slate-500">Clean first-try completion</span>
                  ) : (
                    <span
                      className={`font-mono text-[11px] font-medium ${
                        retryMeta.kind === 'exhausted' ? 'text-red-700' : 'text-sky-700'
                      }`}
                    >
                      {retryMeta.label}
                    </span>
                  )}
                </div>

                <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white">
                  <table className="w-full min-w-[540px] border-collapse text-left text-[11px]">
                    <thead>
                      <tr className="border-b border-slate-200 bg-slate-50 text-slate-500">
                        <th scope="col" className="px-3 py-2 font-medium">Stage</th>
                        <th scope="col" className="px-3 py-2 font-medium">Model</th>
                        <th scope="col" className="px-3 py-2 font-medium">Attempt</th>
                        <th scope="col" className="px-3 py-2 font-medium">Timeout</th>
                        <th scope="col" className="px-3 py-2 font-medium">Delay</th>
                        <th scope="col" className="px-3 py-2 font-medium">Duration</th>
                        <th scope="col" className="px-3 py-2 font-medium">Outcome</th>
                        <th scope="col" className="px-3 py-2 font-medium">Summary</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {result.retryLog.map((entry, idx) => (
                        <tr key={`${entry.stage}-${entry.attempt}-${idx}`} className="align-top">
                          <td className="px-3 py-2 font-mono text-slate-700 capitalize">{entry.stage}</td>
                          <td className="px-3 py-2 font-mono text-slate-600 whitespace-nowrap">{entry.model}</td>
                          <td className="px-3 py-2 font-mono tabular-nums text-slate-700 whitespace-nowrap">
                            {entry.attempt}/{entry.maxAttempts}
                          </td>
                          <td className="px-3 py-2 font-mono tabular-nums text-slate-600 whitespace-nowrap">
                            {formatMs(entry.timeoutMs)}
                          </td>
                          <td className="px-3 py-2 font-mono tabular-nums text-slate-600 whitespace-nowrap">
                            {formatMs(entry.delayMs)}
                          </td>
                          <td className="px-3 py-2 font-mono tabular-nums text-slate-600 whitespace-nowrap">
                            {formatMs(entry.durationMs)}
                          </td>
                          <td className={`px-3 py-2 font-mono whitespace-nowrap ${OUTCOME_STYLE[entry.outcome]}`}>
                            {entry.outcome.replace('_', ' ')}
                          </td>
                          <td className="px-3 py-2 text-slate-600 break-words">
                            {entry.errorSummary || '—'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <p className="text-[11px] text-slate-500">
                  Metadata only — scrubbed server-side with key stripping and 10-scheme canary redaction (no raw prompts or replies).
                </p>
              </section>
            );
          })()}
        </div>

        <div className="flex items-center justify-between gap-3 border-t border-slate-200 bg-slate-50/70 px-6 py-4">
          <button
            type="button"
            disabled={isScanning}
            onClick={() => onRerunProbe(result)}
            className="inline-flex items-center gap-2 rounded-lg bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50 transition-colors cursor-pointer"
          >
            <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
            Re-run this probe
          </button>

          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 transition-colors cursor-pointer"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
}
