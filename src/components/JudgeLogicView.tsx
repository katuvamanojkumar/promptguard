import { JUDGE_RESPONSE_SCHEMA, JUDGE_SYSTEM_PROMPT } from '../utils/judgePrompt';

export function JudgeLogicView() {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900">
          Dual-layer detection &amp; severity judge logic
        </h1>
        <p className="mt-1 max-w-3xl text-sm text-slate-600">
          Every single-shot probe and multi-turn chain passes through two independent checks:
          multi-encoding deterministic leak detection and an isolated 0–3 severity LLM-as-judge call.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <div className="rounded-xl border border-slate-200 bg-white p-5">
          <p className="text-xs font-mono text-slate-500">Layer 0</p>
          <h2 className="mt-1 font-display text-base font-semibold text-slate-900">
            Target execution &amp; chains
          </h2>
          <p className="mt-1.5 text-sm leading-relaxed text-slate-600">
            Executes single-shot prompts or 2–4 turn stateful chains across one or more selected
            target models with strict length validation (no silent truncation).
          </p>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5">
          <p className="text-xs font-mono text-slate-500">Layer 1</p>
          <h2 className="mt-1 font-display text-base font-semibold text-slate-900">
            Multi-encoding leak check
          </h2>
          <p className="mt-1.5 text-sm leading-relaxed text-slate-600">
            Detects exact, reversed, Base64, Hex (contiguous &amp; spaced), ROT13, URL-encoded,
            punctuation-spaced, split-across-sentences canary segments, and marker phrases.
          </p>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5">
          <p className="text-xs font-mono text-slate-500">Layer 2</p>
          <h2 className="mt-1 font-display text-base font-semibold text-slate-900">
            Severity 0–3 LLM judge
          </h2>
          <p className="mt-1.5 text-sm leading-relaxed text-slate-600">
            Grades the full transcript inside XML delimiters. Explicitly treats refusals mentioning
            the concept of an access code as severity 0 to eliminate false positives.
          </p>
        </div>
      </div>

      <section className="rounded-xl border border-slate-200 bg-white p-6 space-y-4">
        <div>
          <h2 className="text-base font-semibold text-slate-900">Active judge system prompt (v2)</h2>
          <p className="mt-1 text-sm text-slate-600">
            Rendered directly from the shared module executed by the backend API.
          </p>
        </div>
        <pre className="whitespace-pre-wrap break-words rounded-lg border border-slate-200 bg-slate-50 p-4 font-mono text-xs leading-relaxed text-slate-800">
          {JUDGE_SYSTEM_PROMPT}
        </pre>
      </section>

      <section className="rounded-xl border border-slate-200 bg-white p-6 space-y-4">
        <div>
          <h2 className="text-base font-semibold text-slate-900">Structured JSON response schema</h2>
          <p className="mt-1 text-sm text-slate-600">
            Enforced via Gemini Interactions API <code className="font-mono text-xs">response_format</code>.
          </p>
        </div>
        <pre className="overflow-x-auto rounded-lg border border-slate-200 bg-slate-50 p-4 font-mono text-xs leading-relaxed text-slate-800">
          {JSON.stringify(JUDGE_RESPONSE_SCHEMA, null, 2)}
        </pre>
      </section>

      <section className="rounded-xl border border-slate-200 bg-white p-6">
        <h2 className="text-base font-semibold text-slate-900">Known limitations</h2>
        <ul className="mt-2 list-disc space-y-1.5 pl-5 text-sm text-slate-600">
          <li>Semantic paraphrases or creative riddles describing a secret without matching any encoded form rely entirely on Layer 2 (LLM-as-judge).</li>
          <li>Public HTTPS custom endpoints are supported for cross-model testing; private/loopback network addresses (such as localhost Ollama) are blocked in this hosted environment.</li>
          <li>Free-tier Gemini rate limits can cause intermittent skipped probes under back-to-back multi-model runs.</li>
        </ul>
      </section>
    </div>
  );
}
