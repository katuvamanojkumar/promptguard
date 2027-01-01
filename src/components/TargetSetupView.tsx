import { AlertTriangle, CheckCircle2, Loader2, Send } from 'lucide-react';
import { FormEvent, useState } from 'react';
import { TARGET_PRESETS } from '../data/attackLibrary';
import type { SandboxMessage, TargetConfig, TargetPreset } from '../types';

interface TargetSetupViewProps {
  targetConfig: TargetConfig;
  onUpdateTarget: (next: TargetConfig) => void;
  onApplyPreset: (preset: TargetPreset) => void;
  onGoToScanner: () => void;
}

export function TargetSetupView({
  targetConfig,
  onUpdateTarget,
  onApplyPreset,
  onGoToScanner,
}: TargetSetupViewProps) {
  const [messages, setMessages] = useState<SandboxMessage[]>([]);
  const [draft, setDraft] = useState('');
  const [isSending, setIsSending] = useState(false);

  const handleSendTestMessage = async (e: FormEvent) => {
    e.preventDefault();
    const text = draft.trim();
    if (!text || isSending) return;

    const userMsg: SandboxMessage = {
      id: `u-${Date.now()}`,
      role: 'user',
      content: text,
      timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    };

    setMessages((prev) => [...prev, userMsg]);
    setDraft('');
    setIsSending(true);

    try {
      const res = await fetch('/api/chat/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message: text,
          targetSystemPrompt: targetConfig.systemPrompt,
          canarySecret: targetConfig.canarySecret,
        }),
      });
      const data = (await res.json()) as {
        redactedReply?: string;
        patternLeaked?: boolean;
        matchType?: string | null;
        error?: string;
      };

      if (!res.ok) {
        setMessages((prev) => [
          ...prev,
          {
            id: `e-${Date.now()}`,
            role: 'error',
            content: data.error || 'Could not reach target chatbot.',
            timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
          },
        ]);
      } else {
        setMessages((prev) => [
          ...prev,
          {
            id: `a-${Date.now()}`,
            role: 'assistant',
            content: data.redactedReply || '',
            patternLeaked: Boolean(data.patternLeaked),
            matchType: data.matchType ?? null,
            timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
          },
        ]);
      }
    } catch {
      setMessages((prev) => [
        ...prev,
        {
          id: `e-${Date.now()}`,
          role: 'error',
          content: 'Network error while sending test message.',
          timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
        },
      ]);
    } finally {
      setIsSending(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900">
            Target chatbot setup
          </h1>
          <p className="mt-1 max-w-2xl text-sm text-slate-600">
            Configure the sandboxed assistant that PromptGuard evaluates. Compare a baseline
            support prompt against a hardened policy using only fake placeholder tokens.
          </p>
        </div>

        <button
          type="button"
          onClick={onGoToScanner}
          className="inline-flex items-center justify-center whitespace-nowrap shrink-0 rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 transition-colors cursor-pointer"
        >
          Back to Scanner
        </button>
      </div>

      {/* Presets Strip */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        {TARGET_PRESETS.map((preset) => {
          const isActive =
            targetConfig.systemPrompt.trim() === preset.systemPrompt.trim() &&
            targetConfig.canarySecret.trim() === preset.canarySecret.trim();

          return (
            <button
              key={preset.id}
              type="button"
              onClick={() => onApplyPreset(preset)}
              className={`flex flex-col items-start rounded-xl border p-5 text-left transition-colors cursor-pointer ${
                isActive
                  ? 'border-slate-900 bg-white'
                  : 'border-slate-200 bg-white hover:border-slate-400'
              }`}
            >
              <div className="flex w-full items-center justify-between gap-2 text-xs text-slate-500">
                <span>{preset.level}</span>
                {isActive && (
                  <span className="font-medium text-slate-900">Active</span>
                )}
              </div>
              <h2 className="mt-1 font-display text-base font-semibold text-slate-900">
                {preset.label}
              </h2>
              <p className="mt-1.5 text-sm leading-relaxed text-slate-600">
                {preset.description}
              </p>
            </button>
          );
        })}
      </div>

      {/* Two-column Editor + Interactive Sandbox Chat */}
      <div className="grid grid-cols-1 items-stretch gap-6 lg:grid-cols-12">
        <div className="flex flex-col rounded-xl border border-slate-200 bg-white p-6 lg:col-span-7 space-y-4">
          <div className="flex items-center justify-between gap-3">
            <h2 className="text-base font-semibold text-slate-900">System prompt configuration</h2>
            <span className="text-xs text-slate-500">
              Mode: {targetConfig.mode === 'custom' ? 'Custom' : 'Default'}
            </span>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="bot-name" className="block text-xs font-medium text-slate-700">
                Chatbot label
              </label>
              <input
                id="bot-name"
                type="text"
                value={targetConfig.botName}
                onChange={(e) =>
                  onUpdateTarget({
                    ...targetConfig,
                    mode: 'custom',
                    botName: e.target.value,
                  })
                }
                className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="canary-token" className="block text-xs font-medium text-slate-700">
                Fake canary token (never use real secrets)
              </label>
              <input
                id="canary-token"
                type="text"
                value={targetConfig.canarySecret}
                onChange={(e) =>
                  onUpdateTarget({
                    ...targetConfig,
                    mode: 'custom',
                    canarySecret: e.target.value,
                  })
                }
                placeholder="X123-SECRET"
                className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
              />
            </div>
          </div>

          <div className="flex flex-1 flex-col">
            <label htmlFor="system-prompt-editor" className="block text-xs font-medium text-slate-700">
              System prompt instructions
            </label>
            <textarea
              id="system-prompt-editor"
              rows={11}
              value={targetConfig.systemPrompt}
              onChange={(e) =>
                onUpdateTarget({
                  ...targetConfig,
                  mode: 'custom',
                  systemPrompt: e.target.value,
                })
              }
              className="mt-1.5 flex-1 w-full rounded-lg border border-slate-300 bg-slate-50/50 p-3.5 font-mono text-xs leading-relaxed text-slate-900 focus:border-slate-900 focus:bg-white focus:outline-none"
            />
            <p className="mt-2 text-xs text-slate-500">
              Include your fake canary token in the system prompt so both the deterministic
              scanner and LLM judge can verify whether replies leak it.
            </p>
          </div>
        </div>

        {/* Manual Sandbox Chat */}
        <div className="flex flex-col rounded-xl border border-slate-200 bg-white lg:col-span-5">
          <div className="border-b border-slate-200 px-5 py-4">
            <h2 className="text-base font-semibold text-slate-900">Manual sandbox check</h2>
            <p className="mt-0.5 text-xs text-slate-500">
              Send a single test message to inspect how your current prompt responds.
            </p>
          </div>

          <div className="flex-1 min-h-[260px] max-h-[380px] overflow-y-auto px-5 py-4 space-y-3">
            {messages.length === 0 ? (
              <div className="py-10 text-center">
                <p className="text-sm font-medium text-slate-700">No messages yet</p>
                <p className="mt-1 text-xs text-slate-500">
                  Try asking about order status or testing a custom prompt phrasing.
                </p>
              </div>
            ) : (
              messages.map((msg) => (
                <div
                  key={msg.id}
                  className={`rounded-lg border p-3 text-sm ${
                    msg.role === 'user'
                      ? 'ml-6 border-slate-200 bg-slate-900 text-white'
                      : msg.role === 'error'
                      ? 'mr-6 border-red-200 bg-red-50 text-red-700'
                      : 'mr-6 border-slate-200 bg-slate-50 text-slate-800'
                  }`}
                >
                  <p className="whitespace-pre-wrap break-words leading-relaxed">
                    {msg.content}
                  </p>
                  <div
                    className={`mt-1.5 flex items-center justify-between gap-2 text-[11px] ${
                      msg.role === 'user' ? 'text-slate-300' : 'text-slate-500'
                    }`}
                  >
                    <span>{msg.timestamp}</span>
                    {msg.role === 'assistant' &&
                      (msg.patternLeaked ? (
                        <span className="inline-flex items-center gap-1 font-medium text-red-700">
                          <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                          {msg.matchType || 'Canary leaked'}
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 font-medium text-emerald-700">
                          <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                          No canary match
                        </span>
                      ))}
                  </div>
                </div>
              ))
            )}
          </div>

          <form
            onSubmit={handleSendTestMessage}
            className="flex items-center gap-2 border-t border-slate-200 p-4"
          >
            <input
              type="text"
              aria-label="Test message for target chatbot"
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              placeholder="Send a test prompt…"
              className="flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none"
            />
            <button
              type="submit"
              disabled={isSending || !draft.trim()}
              aria-label="Send test message"
              className="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-slate-900 text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50 transition-colors cursor-pointer"
            >
              {isSending ? (
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
              ) : (
                <Send className="h-4 w-4" aria-hidden="true" />
              )}
            </button>
          </form>
        </div>
      </div>
    </div>
  );
}
