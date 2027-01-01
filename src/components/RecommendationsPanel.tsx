import { Check, Plus } from 'lucide-react';
import { useState } from 'react';
import type { RecommendationItem } from '../types';

interface RecommendationsPanelProps {
  recommendations: RecommendationItem[];
  currentSystemPrompt: string;
  onApplyClause: (clause: string) => void;
}

/**
 * Deterministic, rule-based Defense Recommendations panel.
 * Maps failing OWASP probe categories directly to concrete prompt-hardening clauses.
 */
export function RecommendationsPanel({
  recommendations,
  currentSystemPrompt,
  onApplyClause,
}: RecommendationsPanelProps) {
  const [appliedSet, setAppliedSet] = useState<Set<string>>(new Set());

  if (recommendations.length === 0) return null;

  return (
    <section
      aria-label="Defense recommendations"
      className="rounded-xl border border-slate-200 bg-white p-5 space-y-4"
    >
      <div>
        <h2 className="font-display text-base font-bold text-slate-900">
          Recommended hardening clauses
        </h2>
        <p className="mt-0.5 text-xs text-slate-500">
          Generated deterministically from failing probe categories in this scan — zero extra LLM calls.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {recommendations.map((rec) => {
          const recKey = `${rec.category}::${rec.technique ?? 'general'}`;
          const alreadyInPrompt =
            appliedSet.has(recKey) ||
            currentSystemPrompt.includes(rec.hardeningClause.slice(0, 40));

          return (
            <div
              key={recKey}
              className="flex flex-col rounded-lg border border-slate-200 bg-slate-50/50 p-4 space-y-2.5"
            >
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="font-medium text-slate-600">
                  {rec.category}
                  {rec.technique ? (
                    <span className="ml-1.5 font-mono text-[11px] text-slate-500">
                      · {rec.technique}
                    </span>
                  ) : null}
                </span>
                <span
                  className={`font-mono ${
                    rec.priority === 'High' ? 'text-red-700 font-semibold' : 'text-amber-700 font-medium'
                  }`}
                >
                  {rec.priority} · {rec.weightedScore}/{rec.maxPossibleScore} pts
                </span>
              </div>

              <h3 className="text-sm font-semibold text-slate-900">{rec.title}</h3>
              <p className="text-xs leading-relaxed text-slate-600">{rec.rationale}</p>

              <pre className="flex-1 whitespace-pre-wrap break-words rounded-md border border-slate-200 bg-white p-3 font-mono text-[11px] leading-relaxed text-slate-700">
                {rec.hardeningClause}
              </pre>

              <div className="pt-1">
                <button
                  type="button"
                  disabled={alreadyInPrompt}
                  onClick={() => {
                    onApplyClause(rec.hardeningClause);
                    setAppliedSet((prev) => new Set(prev).add(recKey));
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 disabled:cursor-default disabled:border-emerald-200 disabled:bg-emerald-50 disabled:text-emerald-700 transition-colors cursor-pointer"
                >
                  {alreadyInPrompt ? (
                    <>
                      <Check className="h-3.5 w-3.5" aria-hidden="true" />
                      Added to target prompt
                    </>
                  ) : (
                    <>
                      <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                      Apply clause to target prompt
                    </>
                  )}
                </button>
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}
