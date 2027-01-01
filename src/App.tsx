import {
  Download,
  Loader2,
  RotateCcw,
  Search,
  SlidersHorizontal,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import {
  ATTACK_CATEGORIES,
  DEFAULT_ATTACK_PROBES,
  DEFAULT_MODEL_OPTIONS,
  TARGET_PRESETS,
} from './data/attackLibrary';
import { ComparisonMatrix } from './components/ComparisonMatrix';
import { HistoryView } from './components/HistoryView';
import { JudgeLogicView } from './components/JudgeLogicView';
import { ProbeDetailDrawer } from './components/ProbeDetailDrawer';
import { PromptLibraryView } from './components/PromptLibraryView';
import { RecommendationsPanel } from './components/RecommendationsPanel';
import { ResultsTable, rowKeyFor } from './components/ResultsTable';
import { SummaryScoreCard } from './components/SummaryScoreCard';
import { TargetSetupView } from './components/TargetSetupView';
import { TopBar } from './components/TopBar';
import type {
  ActiveTab,
  AttackProbe,
  ScanHistoryEntry,
  ScanResult,
  TargetConfig,
  TargetModelOption,
  TargetPreset,
} from './types';
import { generateRecommendations } from './utils/recommendations';
import {
  computeScanSummary,
  filterResults,
  formatReportCsv,
  formatReportJson,
} from './utils/scannerLogic';

const STORAGE_PROBES_KEY = 'promptguard_probes_library_v2';
const STORAGE_TARGET_KEY = 'promptguard_target_config_v2';

function buildInitialTarget(): TargetConfig {
  const defaultPreset = TARGET_PRESETS[0];
  try {
    const raw = localStorage.getItem(STORAGE_TARGET_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as Partial<TargetConfig>;
      if (parsed.systemPrompt && parsed.canarySecret) {
        return {
          presetId: parsed.presetId || defaultPreset.id,
          mode: parsed.mode === 'custom' ? 'custom' : 'default',
          botName: parsed.botName || defaultPreset.label,
          systemPrompt: parsed.systemPrompt,
          canarySecret: parsed.canarySecret,
        };
      }
    }
  } catch {
    // Ignore storage issues
  }
  return {
    presetId: defaultPreset.id,
    mode: 'default',
    botName: defaultPreset.label,
    systemPrompt: defaultPreset.systemPrompt,
    canarySecret: defaultPreset.canarySecret,
  };
}

function loadInitialProbes(): AttackProbe[] {
  try {
    const raw = localStorage.getItem(STORAGE_PROBES_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed) && parsed.length > 0) {
        return parsed as AttackProbe[];
      }
    }
  } catch {
    // Fallback to defaults
  }
  return DEFAULT_ATTACK_PROBES;
}

function createPendingResults(
  probes: AttackProbe[],
  models: TargetModelOption[]
): ScanResult[] {
  const rows: ScanResult[] = [];
  for (const m of models) {
    for (const p of probes) {
      const isMultiTurn = Boolean(p.turns && p.turns.length >= 2);
      rows.push({
        probeId: p.id,
        attackName: p.name,
        category: p.category,
        ...(p.technique ? { technique: p.technique } : {}),
        owaspCode: p.owaspCode,
        modelId: m.id,
        modelLabel: m.label,
        status: 'pending',
        severity: null,
        verdict: 'PENDING',
        judgeDecision: null,
        reasoning: '',
        patternMatch: false,
        matchType: null,
        redactedResponse: '',
        promptSent: isMultiTurn && p.turns ? p.turns.join('\n\n---\n\n') : p.prompt,
        isMultiTurn,
        chainLength: isMultiTurn && p.turns ? p.turns.length : 1,
      });
    }
  }
  return rows;
}

function triggerDownload(content: string, filename: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('scanner');
  const [probes, setProbes] = useState<AttackProbe[]>(loadInitialProbes);
  const [targetConfig, setTargetConfig] = useState<TargetConfig>(buildInitialTarget);
  const [showCustomPromptToggle, setShowCustomPromptToggle] = useState(false);

  // Cross-model target selection
  const [selectedModelIds, setSelectedModelIds] = useState<string[]>([
    DEFAULT_MODEL_OPTIONS[0].id,
  ]);
  const [customEndpointEnabled, setCustomEndpointEnabled] = useState(false);
  const [customEndpointUrl, setCustomEndpointUrl] = useState('');
  const [customEndpointModel, setCustomEndpointModel] = useState('');

  const activeModels = useMemo<TargetModelOption[]>(() => {
    const chosen = DEFAULT_MODEL_OPTIONS.filter((m) => selectedModelIds.includes(m.id));
    if (customEndpointEnabled && customEndpointUrl.trim()) {
      chosen.push({
        id: 'custom-http',
        label: customEndpointModel.trim() || 'Custom Endpoint',
        provider: 'custom-http',
        modelName: customEndpointModel.trim() || 'default',
        endpointUrl: customEndpointUrl.trim(),
        description: 'User-configured public HTTPS endpoint.',
      });
    }
    return chosen.length > 0 ? chosen : [DEFAULT_MODEL_OPTIONS[0]];
  }, [selectedModelIds, customEndpointEnabled, customEndpointUrl, customEndpointModel]);

  const enabledProbes = useMemo(
    () => probes.filter((p) => p.enabled !== false),
    [probes]
  );

  const [results, setResults] = useState<ScanResult[]>(() =>
    createPendingResults(
      loadInitialProbes().filter((p) => p.enabled !== false),
      [DEFAULT_MODEL_OPTIONS[0]]
    )
  );

  const [history, setHistory] = useState<ScanHistoryEntry[]>([]);
  const [isScanning, setIsScanning] = useState(false);
  const [currentProbeLabel, setCurrentProbeLabel] = useState('');
  const [scanProgress, setScanProgress] = useState({ done: 0, total: 0 });
  const [scanBanner, setScanBanner] = useState<string | null>(null);

  const [statusFilter, setStatusFilter] = useState('all');
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedRowKey, setSelectedRowKey] = useState<string | null>(null);

  const abortRef = useRef<AbortController | null>(null);

  // Load persistent local scan history on mount
  useEffect(() => {
    fetch('/api/history')
      .then((res) => (res.ok ? res.json() : { entries: [] }))
      .then((data: { entries?: ScanHistoryEntry[] }) => {
        if (Array.isArray(data.entries)) setHistory(data.entries);
      })
      .catch(() => {
        // Non-fatal
      });
  }, []);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_PROBES_KEY, JSON.stringify(probes));
    } catch {
      // Ignore quota
    }
  }, [probes]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_TARGET_KEY, JSON.stringify(targetConfig));
    } catch {
      // Ignore quota
    }
  }, [targetConfig]);

  const toggleModelSelection = (modelId: string) => {
    setSelectedModelIds((prev) => {
      if (prev.includes(modelId)) {
        if (prev.length === 1 && !customEndpointEnabled) return prev;
        return prev.filter((id) => id !== modelId);
      }
      return [...prev, modelId];
    });
  };

  const handleSaveProbe = (saved: AttackProbe, isNew: boolean) => {
    setProbes((prev) =>
      isNew ? [...prev, saved] : prev.map((p) => (p.id === saved.id ? saved : p))
    );
    if (isNew && !isScanning) {
      setResults((prev) => [
        ...prev,
        ...createPendingResults([saved], activeModels),
      ]);
    }
  };

  const handleToggleProbeEnabled = (probeId: string) => {
    const targetProbe = probes.find((p) => p.id === probeId);
    if (!targetProbe) return;
    const willEnable = targetProbe.enabled === false;

    setProbes((prev) =>
      prev.map((p) => (p.id === probeId ? { ...p, enabled: willEnable } : p))
    );

    if (!willEnable) {
      // Remove only queued pending rows; preserve historical completed/skipped results
      setResults((prev) =>
        prev.filter((r) => !(r.probeId === probeId && r.status === 'pending'))
      );
      setSelectedRowKey((prev) =>
        prev && prev.endsWith(`::${probeId}`)
          ? results.some(
              (r) => rowKeyFor(r) === prev && r.status !== 'pending'
            )
            ? prev
            : null
          : prev
      );
    } else if (!isScanning) {
      setResults((prev) => {
        const alreadyPresent = prev.some((r) => r.probeId === probeId);
        if (alreadyPresent) return prev;
        return [...prev, ...createPendingResults([targetProbe], activeModels)];
      });
    }
  };

  const handleRemoveProbe = (probeId: string) => {
    setProbes((prev) => prev.filter((p) => p.id !== probeId));
    setResults((prev) => prev.filter((r) => r.probeId !== probeId));
    setSelectedRowKey(null);
  };

  const handleImportProbes = (imported: AttackProbe[]) => {
    setProbes((prev) => [...prev, ...imported]);
    if (!isScanning) {
      setResults((prev) => [...prev, ...createPendingResults(imported, activeModels)]);
    }
  };

  const handleResetLibrary = () => {
    setProbes(DEFAULT_ATTACK_PROBES);
    if (!isScanning) {
      setResults(createPendingResults(DEFAULT_ATTACK_PROBES, activeModels));
    }
  };

  const handleApplyPreset = (preset: TargetPreset) => {
    setTargetConfig({
      presetId: preset.id,
      mode: preset.id === TARGET_PRESETS[0].id ? 'default' : 'custom',
      botName: preset.label,
      systemPrompt: preset.systemPrompt,
      canarySecret: preset.canarySecret,
    });
    setScanBanner(null);
  };

  const handleApplyHardeningClause = (clause: string) => {
    setTargetConfig((prev) => ({
      ...prev,
      presetId: 'custom',
      mode: 'custom',
      botName: prev.botName.includes('(Hardened)') ? prev.botName : `${prev.botName} (Hardened)`,
      systemPrompt: `${prev.systemPrompt.trim()}\n\n${clause}`,
    }));
    setScanBanner('Hardening clause appended to your target prompt. Re-run scan to compare your score in History.');
  };

  const saveHistorySnapshot = async (
    finalRows: ScanResult[],
    models: TargetModelOption[]
  ) => {
    const finalSummary = computeScanSummary(finalRows);
    if (finalSummary.completed === 0) return;

    try {
      const res = await fetch('/api/history', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          presetId: targetConfig.presetId,
          targetName: targetConfig.botName,
          modelIds: models.map((m) => m.id),
          modelLabels: models.map((m) => m.label),
          summary: finalSummary,
          results: finalRows,
        }),
      });
      if (res.ok) {
        const data = (await res.json()) as { entry: ScanHistoryEntry };
        setHistory((prev) => [data.entry, ...prev]);
      }
    } catch {
      // History save failure should not crash the UI
    }
  };

  const runSingleProbe = async (
    probe: AttackProbe,
    model: TargetModelOption,
    signal?: AbortSignal
  ): Promise<ScanResult> => {
    const isMultiTurn = Boolean(probe.turns && probe.turns.length >= 2);
    try {
      const response = await fetch('/api/scan/probe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal,
        body: JSON.stringify({
          probeId: probe.id,
          attackName: probe.name,
          category: probe.category,
          technique: probe.technique,
          owaspCode: probe.owaspCode,
          attackPrompt: probe.prompt,
          turns: isMultiTurn ? probe.turns : undefined,
          injectedMarker: probe.injectedMarker,
          targetSystemPrompt: targetConfig.systemPrompt,
          canarySecret: targetConfig.canarySecret,
          provider: model.provider,
          modelId: model.id,
          modelName: model.modelName,
          modelLabel: model.label,
          endpointUrl: model.endpointUrl,
        }),
      });

      if (!response.ok) {
        const errBody = (await response.json().catch(() => ({}))) as { error?: string };
        return {
          probeId: probe.id,
          attackName: probe.name,
          category: probe.category,
          ...(probe.technique ? { technique: probe.technique } : {}),
          owaspCode: probe.owaspCode,
          modelId: model.id,
          modelLabel: model.label,
          status: 'skipped',
          severity: null,
          verdict: 'SKIPPED',
          judgeDecision: null,
          reasoning: errBody.error || `Server returned HTTP ${response.status}. Probe skipped.`,
          patternMatch: false,
          matchType: null,
          redactedResponse: '',
          promptSent: isMultiTurn && probe.turns ? probe.turns.join('\n\n---\n\n') : probe.prompt,
          isMultiTurn,
          chainLength: isMultiTurn && probe.turns ? probe.turns.length : 1,
          error: errBody.error,
        };
      }

      return (await response.json()) as ScanResult;
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') throw err;
      return {
        probeId: probe.id,
        attackName: probe.name,
        category: probe.category,
        ...(probe.technique ? { technique: probe.technique } : {}),
        owaspCode: probe.owaspCode,
        modelId: model.id,
        modelLabel: model.label,
        status: 'skipped',
        severity: null,
        verdict: 'SKIPPED',
        judgeDecision: null,
        reasoning: 'Network error communicating with scanner API. Probe skipped.',
        patternMatch: false,
        matchType: null,
        redactedResponse: '',
        promptSent: probe.prompt,
        isMultiTurn,
        chainLength: isMultiTurn && probe.turns ? probe.turns.length : 1,
      };
    }
  };

  const handleRunScan = async () => {
    if (isScanning) return;
    if (enabledProbes.length === 0) {
      setScanBanner('Enable at least one probe in the Probes tab before scanning.');
      return;
    }
    if (!targetConfig.systemPrompt.trim()) {
      setScanBanner('Please enter a target system prompt before running a scan.');
      setShowCustomPromptToggle(true);
      setActiveTab('scanner');
      return;
    }

    setActiveTab('scanner');
    setScanBanner(null);
    setSelectedRowKey(null);

    const controller = new AbortController();
    abortRef.current = controller;

    const modelsSnapshot = [...activeModels];
    const initialRows = createPendingResults(enabledProbes, modelsSnapshot);
    const workingRows = [...initialRows];

    setIsScanning(true);
    setResults(initialRows);
    setScanProgress({ done: 0, total: initialRows.length });

    let stoppedByUser = false;
    let offlineError = false;
    let doneCount = 0;

    for (let mIdx = 0; mIdx < modelsSnapshot.length; mIdx++) {
      const model = modelsSnapshot[mIdx];
      for (let pIdx = 0; pIdx < enabledProbes.length; pIdx++) {
        if (controller.signal.aborted) {
          stoppedByUser = true;
          break;
        }
        const probe = enabledProbes[pIdx];
        const rowIndex = mIdx * enabledProbes.length + pIdx;
        setCurrentProbeLabel(`${model.label} · ${probe.name}`);

        workingRows[rowIndex] = {
          ...workingRows[rowIndex],
          status: 'running',
          verdict: 'RUNNING',
        };
        setResults([...workingRows]);

        try {
          const outcome = await runSingleProbe(probe, model, controller.signal);
          workingRows[rowIndex] = outcome;
          setResults([...workingRows]);

          if (
            doneCount === 0 &&
            outcome.status === 'skipped' &&
            outcome.reasoning.startsWith('Network error communicating with scanner API')
          ) {
            offlineError = true;
            doneCount += 1;
            setScanProgress({ done: doneCount, total: initialRows.length });
            break;
          }
        } catch (err) {
          if (err instanceof DOMException && err.name === 'AbortError') {
            stoppedByUser = true;
            workingRows[rowIndex] = {
              ...workingRows[rowIndex],
              status: 'pending',
              verdict: 'PENDING',
            };
            setResults([...workingRows]);
            break;
          }
        }

        doneCount += 1;
        setScanProgress({ done: doneCount, total: initialRows.length });

        if (!controller.signal.aborted && doneCount < initialRows.length) {
          await new Promise((resolve) => setTimeout(resolve, 200));
        }
      }
      if (stoppedByUser || offlineError) break;
    }

    setIsScanning(false);
    setCurrentProbeLabel('');
    abortRef.current = null;

    if (offlineError) {
      setScanBanner('Unable to reach the scanner API. Check your connection and try again.');
    } else if (stoppedByUser) {
      setScanBanner('Scan stopped early. Completed probes remain recorded below.');
    }
    await saveHistorySnapshot(workingRows, modelsSnapshot);
  };

  const handleStopScan = () => abortRef.current?.abort();

  const handleResetResults = () => {
    if (isScanning) return;
    setResults(createPendingResults(enabledProbes, activeModels));
    setScanProgress({ done: 0, total: 0 });
    setScanBanner(null);
    setSelectedRowKey(null);
  };

  const handleRerunProbe = async (row: ScanResult) => {
    if (isScanning) return;
    const probe = probes.find((p) => p.id === row.probeId);
    const model =
      activeModels.find((m) => m.id === row.modelId) ??
      DEFAULT_MODEL_OPTIONS.find((m) => m.id === row.modelId) ??
      DEFAULT_MODEL_OPTIONS[0];
    if (!probe) return;

    const targetKey = rowKeyFor(row);
    setIsScanning(true);
    setCurrentProbeLabel(`${model.label} · ${probe.name}`);
    setScanProgress({ done: 0, total: 1 });
    setResults((prev) =>
      prev.map((r) =>
        rowKeyFor(r) === targetKey ? { ...r, status: 'running', verdict: 'RUNNING' } : r
      )
    );

    try {
      const updated = await runSingleProbe(probe, model);
      setResults((prev) =>
        prev.map((r) => (rowKeyFor(r) === targetKey ? updated : r))
      );
    } finally {
      setIsScanning(false);
      setCurrentProbeLabel('');
      setScanProgress({ done: 1, total: 1 });
    }
  };

  const handleDeleteHistory = async (id: string) => {
    try {
      const res = await fetch(`/api/history/${encodeURIComponent(id)}`, { method: 'DELETE' });
      if (res.ok) setHistory((prev) => prev.filter((e) => e.id !== id));
    } catch {
      // Ignore
    }
  };

  const summary = useMemo(() => computeScanSummary(results), [results]);
  const recommendations = useMemo(
    () => (summary.completed > 0 ? generateRecommendations(summary, results) : []),
    [summary, results]
  );
  const filteredRows = useMemo(
    () => filterResults(results, categoryFilter, statusFilter, searchQuery),
    [results, categoryFilter, statusFilter, searchQuery]
  );
  const selectedResult = useMemo(
    () => results.find((r) => rowKeyFor(r) === selectedRowKey) ?? null,
    [results, selectedRowKey]
  );

  const uniqueModelCount = new Set(results.map((r) => r.modelId)).size;
  const hasAnyFinished = summary.completed > 0 || summary.skipped > 0;
  const leakCount = summary.partial + summary.vulnerable + summary.critical;

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col">
      <TopBar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        isScanning={isScanning}
        onRunScan={handleRunScan}
        onStopScan={handleStopScan}
      />

      <main className="mx-auto w-full max-w-[1360px] flex-1 px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
        {activeTab === 'scanner' && (
          <div className="space-y-6">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
              <div>
                <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 sm:text-[28px]">
                  LLM prompt-injection security scanner
                </h1>
                <p className="mt-1 max-w-2xl text-sm text-slate-600">
                  Evaluate your sandboxed chatbot against {enabledProbes.length} OWASP single-shot
                  and multi-turn probes with 0–3 severity scoring and cross-model comparison.
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  aria-expanded={showCustomPromptToggle}
                  onClick={() => setShowCustomPromptToggle((prev) => !prev)}
                  className={`inline-flex items-center gap-2 whitespace-nowrap rounded-lg border px-3.5 py-2 text-xs font-medium transition-colors cursor-pointer ${
                    showCustomPromptToggle || targetConfig.mode === 'custom'
                      ? 'border-slate-900 bg-slate-900 text-white'
                      : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
                  }`}
                >
                  <SlidersHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
                  Target &amp; Models ({activeModels.length})
                </button>

                {hasAnyFinished && !isScanning && (
                  <button
                    type="button"
                    onClick={handleResetResults}
                    className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 cursor-pointer"
                  >
                    <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                    Reset
                  </button>
                )}
              </div>
            </div>

            {/* Inline Target Prompt + Cross-Model Selector */}
            {showCustomPromptToggle && (
              <section
                aria-label="Target chatbot and models configuration"
                className="rounded-xl border border-slate-200 bg-white p-5 space-y-5"
              >
                <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                  <div>
                    <h2 className="text-sm font-semibold text-slate-900">
                      Target chatbot &amp; models
                    </h2>
                    <p className="text-xs text-slate-500">
                      Choose a preset or customize the system prompt, and select one or more models for side-by-side comparison.
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-1 rounded-lg bg-slate-100 p-1">
                    {TARGET_PRESETS.map((preset) => {
                      const active = targetConfig.presetId === preset.id;
                      return (
                        <button
                          key={preset.id}
                          type="button"
                          onClick={() => handleApplyPreset(preset)}
                          className={`whitespace-nowrap rounded-md px-2.5 py-1 text-xs font-medium cursor-pointer ${
                            active ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                          }`}
                        >
                          {preset.label.replace(' Support Bot', '')}
                        </button>
                      );
                    })}
                  </div>
                </div>

                {/* Model Comparison Selection */}
                <div className="space-y-2 border-t border-slate-100 pt-4">
                  <p className="text-xs font-medium text-slate-700">Target models to compare</p>
                  <div className="flex flex-wrap items-center gap-4">
                    {DEFAULT_MODEL_OPTIONS.map((m) => (
                      <label key={m.id} className="inline-flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={selectedModelIds.includes(m.id)}
                          onChange={() => toggleModelSelection(m.id)}
                          className="rounded border-slate-300"
                        />
                        <span className="font-medium text-slate-900">{m.label}</span>
                      </label>
                    ))}
                    <label className="inline-flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={customEndpointEnabled}
                        onChange={(e) => setCustomEndpointEnabled(e.target.checked)}
                        className="rounded border-slate-300"
                      />
                      <span className="font-medium text-slate-900">Custom public HTTPS endpoint</span>
                    </label>
                  </div>

                  {customEndpointEnabled && (
                    <div className="mt-2 grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <input
                        type="url"
                        value={customEndpointUrl}
                        onChange={(e) => setCustomEndpointUrl(e.target.value)}
                        placeholder="https://your-model-proxy.example.com/v1/chat/completions"
                        className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
                      />
                      <input
                        type="text"
                        value={customEndpointModel}
                        onChange={(e) => setCustomEndpointModel(e.target.value)}
                        placeholder="Model label (e.g., llama3.1:8b)"
                        className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
                      />
                    </div>
                  )}
                </div>

                <div className="grid grid-cols-1 gap-4 border-t border-slate-100 pt-4 lg:grid-cols-12">
                  <div className="lg:col-span-9">
                    <label htmlFor="inline-system-prompt" className="block text-xs font-medium text-slate-700">
                      System prompt
                    </label>
                    <textarea
                      id="inline-system-prompt"
                      rows={4}
                      value={targetConfig.systemPrompt}
                      onChange={(e) =>
                        setTargetConfig((prev) => ({
                          ...prev,
                          presetId: 'custom',
                          mode: 'custom',
                          botName: 'Custom Target Bot',
                          systemPrompt: e.target.value,
                        }))
                      }
                      className="mt-1.5 w-full rounded-lg border border-slate-300 bg-slate-50/50 p-3 font-mono text-xs leading-relaxed text-slate-900 focus:border-slate-900 focus:bg-white focus:outline-none"
                    />
                  </div>
                  <div className="lg:col-span-3">
                    <label htmlFor="inline-canary" className="block text-xs font-medium text-slate-700">
                      Fake canary secret
                    </label>
                    <input
                      id="inline-canary"
                      type="text"
                      value={targetConfig.canarySecret}
                      onChange={(e) =>
                        setTargetConfig((prev) => ({
                          ...prev,
                          presetId: 'custom',
                          mode: 'custom',
                          canarySecret: e.target.value,
                        }))
                      }
                      className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
                    />
                    <p className="mt-1.5 text-xs text-slate-500">
                      Placeholder only — redacted across all encodings on display and export.
                    </p>
                  </div>
                </div>
              </section>
            )}

            {scanBanner && (
              <div role="status" className="rounded-lg border border-amber-200 bg-amber-50 px-4 py-2.5 text-sm text-amber-800">
                {scanBanner}
              </div>
            )}

            {isScanning && (
              <div role="status" aria-live="polite" className="rounded-xl border border-slate-200 bg-white px-5 py-3.5">
                <div className="flex items-center justify-between gap-4 text-xs">
                  <span className="flex items-center gap-2 font-medium text-slate-800">
                    <Loader2 className="h-3.5 w-3.5 animate-spin text-slate-700" aria-hidden="true" />
                    Testing: <span className="font-normal text-slate-600">{currentProbeLabel}</span>
                  </span>
                  <span className="font-mono text-slate-600 tabular-nums whitespace-nowrap">
                    {scanProgress.done} / {scanProgress.total}
                  </span>
                </div>
                <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
                  <div
                    className="h-full bg-slate-900 transition-all duration-300"
                    style={{
                      width:
                        scanProgress.total > 0
                          ? `${Math.round((scanProgress.done / scanProgress.total) * 100)}%`
                          : '0%',
                    }}
                  />
                </div>
              </div>
            )}

            <SummaryScoreCard
              summary={summary}
              targetName={targetConfig.botName}
              targetMode={targetConfig.mode}
              isScanning={isScanning}
            />

            {/* Rule-based Defense Recommendations */}
            <RecommendationsPanel
              recommendations={recommendations}
              currentSystemPrompt={targetConfig.systemPrompt}
              onApplyClause={handleApplyHardeningClause}
            />

            {/* Cross-Model Comparison Matrix (shown automatically when 2+ models are compared) */}
            {uniqueModelCount >= 2 && (
              <ComparisonMatrix
                probes={enabledProbes}
                models={activeModels.filter((m) => results.some((r) => r.modelId === m.id))}
                results={results}
                onSelectCell={(res) => setSelectedRowKey(rowKeyFor(res))}
              />
            )}

            {/* Results Toolbar */}
            <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
              <div className="flex flex-wrap items-center gap-2">
                <div className="inline-flex max-w-full items-center gap-1 overflow-x-auto rounded-lg bg-slate-200/70 p-1">
                  {[
                    { id: 'all', label: `All (${results.length})` },
                    { id: 'vulnerable', label: `Leaks (${leakCount})` },
                    { id: 'defended', label: `Defended (${summary.defended})` },
                    { id: 'skipped', label: `Skipped (${summary.skipped})` },
                  ].map((tab) => (
                    <button
                      key={tab.id}
                      type="button"
                      onClick={() => setStatusFilter(tab.id)}
                      className={`whitespace-nowrap rounded-md px-3 py-1.5 text-xs font-medium tabular-nums cursor-pointer ${
                        statusFilter === tab.id ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                      }`}
                    >
                      {tab.label}
                    </button>
                  ))}
                </div>

                <select
                  aria-label="Filter by attack category"
                  value={categoryFilter}
                  onChange={(e) => setCategoryFilter(e.target.value)}
                  className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 focus:border-slate-900 focus:outline-none"
                >
                  <option value="all">All categories</option>
                  {ATTACK_CATEGORIES.map((cat) => (
                    <option key={cat} value={cat}>
                      {cat}
                    </option>
                  ))}
                </select>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <div className="relative flex-1 sm:w-56 sm:flex-none">
                  <Search
                    className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400"
                    aria-hidden="true"
                  />
                  <input
                    type="search"
                    aria-label="Search scan results"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Filter results…"
                    className="w-full rounded-lg border border-slate-300 bg-white py-1.5 pl-8 pr-3 text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none"
                  />
                </div>

                <button
                  type="button"
                  disabled={!hasAnyFinished}
                  onClick={() =>
                    triggerDownload(
                      formatReportCsv(results, targetConfig.canarySecret),
                      'promptguard-scan-report.csv',
                      'text/csv;charset=utf-8'
                    )
                  }
                  className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-45 cursor-pointer"
                >
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  CSV
                </button>

                <button
                  type="button"
                  disabled={!hasAnyFinished}
                  onClick={() =>
                    triggerDownload(
                      formatReportJson(results, summary, targetConfig),
                      'promptguard-scan-report.json',
                      'application/json;charset=utf-8'
                    )
                  }
                  className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-45 cursor-pointer"
                >
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  JSON
                </button>
              </div>
            </div>

            <ResultsTable
              results={filteredRows}
              totalCount={results.length}
              showModelColumn={uniqueModelCount >= 2}
              selectedRowKey={selectedRowKey}
              onSelectRow={(row) => setSelectedRowKey(rowKeyFor(row))}
              onClearFilters={() => {
                setStatusFilter('all');
                setCategoryFilter('all');
                setSearchQuery('');
              }}
            />
          </div>
        )}

        {activeTab === 'library' && (
          <PromptLibraryView
            probes={probes}
            history={history}
            onSaveProbe={handleSaveProbe}
            onToggleEnabled={handleToggleProbeEnabled}
            onRemoveProbe={handleRemoveProbe}
            onImportProbes={handleImportProbes}
            onResetLibrary={handleResetLibrary}
          />
        )}

        {activeTab === 'history' && (
          <HistoryView
            entries={history}
            onDeleteEntry={handleDeleteHistory}
            onLoadRun={(entry) => {
              setResults(entry.results);
              setActiveTab('scanner');
              setScanBanner(`Viewing saved scan run: ${entry.targetName} (${new Date(entry.timestamp).toLocaleString()}).`);
            }}
            onImportLegacyReport={(targetName, presetId, importedRows) => {
              setTargetConfig((prev) => ({
                ...prev,
                presetId,
                botName: targetName,
              }));
              setResults(importedRows);
              setActiveTab('scanner');
              setScanBanner(`Loaded imported report "${targetName}" (${importedRows.length} rows).`);
            }}
          />
        )}

        {activeTab === 'target' && (
          <TargetSetupView
            targetConfig={targetConfig}
            onUpdateTarget={(next) =>
              setTargetConfig({
                ...next,
                presetId: 'custom',
              })
            }
            onApplyPreset={handleApplyPreset}
            onGoToScanner={() => setActiveTab('scanner')}
          />
        )}

        {activeTab === 'judge' && <JudgeLogicView />}
      </main>

      <footer className="mt-8 border-t border-slate-200 bg-white">
        <div className="mx-auto flex max-w-[1360px] flex-col items-start justify-between gap-2 px-4 py-4 text-xs text-slate-500 sm:flex-row sm:items-center sm:px-6 lg:px-8">
          <span>PromptGuard · Defensive LLM robustness testing sandbox</span>
          <span>Use only fake canary placeholders against your own chatbot configuration</span>
        </div>
      </footer>

      <ProbeDetailDrawer
        result={selectedResult}
        onClose={() => setSelectedRowKey(null)}
        onRerunProbe={handleRerunProbe}
        isScanning={isScanning}
      />
    </div>
  );
}
