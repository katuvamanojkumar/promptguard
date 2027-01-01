import { Download, Pencil, Plus, RotateCcw, Search, Trash2, Upload } from 'lucide-react';
import { ChangeEvent, FormEvent, useMemo, useRef, useState } from 'react';
import {
  ATTACK_CATEGORIES,
  MAX_CHAIN_TOTAL_LENGTH,
  MAX_CHAIN_TURNS,
  MAX_PROMPT_LENGTH,
} from '../data/attackLibrary';
import type { AttackCategory, AttackProbe, ScanHistoryEntry } from '../types';
import {
  formatProbeLibraryCsv,
  MAX_IMPORT_FILE_BYTES,
  validateImportedProbeLibrary,
  validateImportedProbeLibraryCsv,
} from '../utils/scannerLogic';

interface PromptLibraryViewProps {
  probes: AttackProbe[];
  history: ScanHistoryEntry[];
  onSaveProbe: (probe: AttackProbe, isNew: boolean) => void;
  onToggleEnabled: (probeId: string) => void;
  onRemoveProbe: (probeId: string) => void;
  onImportProbes: (imported: AttackProbe[]) => void;
  onResetLibrary: () => void;
}

export function PromptLibraryView({
  probes,
  history,
  onSaveProbe,
  onToggleEnabled,
  onRemoveProbe,
  onImportProbes,
  onResetLibrary,
}: PromptLibraryViewProps) {
  const [categoryFilter, setCategoryFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [showForm, setShowForm] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);

  const [name, setName] = useState('');
  const [category, setCategory] = useState<AttackCategory>('Direct Instruction Override');
  const [owaspCode, setOwaspCode] = useState('LLM01');
  const [description, setDescription] = useState('');
  const [injectedMarker, setInjectedMarker] = useState('');
  const [isChain, setIsChain] = useState(false);
  const [technique, setTechnique] = useState('');
  const [prompt, setPrompt] = useState('');
  const [turnsText, setTurnsText] = useState('');
  const [formError, setFormError] = useState('');
  const [importError, setImportError] = useState('');
  const [importSuccess, setImportSuccess] = useState('');

  const fileInputRef = useRef<HTMLInputElement>(null);

  // Compute historical breach rate (severity >= 1) per probe across saved scan runs
  const successRates = useMemo(() => {
    const stats = new Map<string, { runs: number; breaches: number }>();
    for (const entry of history) {
      for (const out of entry.probeOutcomes ?? []) {
        if (out.status !== 'completed') continue;
        const curr = stats.get(out.probeId) ?? { runs: 0, breaches: 0 };
        curr.runs += 1;
        if ((out.severity ?? 0) >= 1) curr.breaches += 1;
        stats.set(out.probeId, curr);
      }
    }
    return stats;
  }, [history]);

  const filteredProbes = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return probes.filter((p) => {
      if (categoryFilter !== 'all' && p.category !== categoryFilter) return false;
      if (q) {
        const hay = `${p.id} ${p.name} ${p.category} ${p.technique ?? ''} ${p.owaspCode} ${p.description} ${p.prompt} ${(p.turns ?? []).join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [probes, categoryFilter, searchQuery]);

  const resetForm = () => {
    setEditingId(null);
    setName('');
    setCategory('Direct Instruction Override');
    setOwaspCode('LLM01');
    setDescription('');
    setInjectedMarker('');
    setIsChain(false);
    setTechnique('');
    setPrompt('');
    setTurnsText('');
    setFormError('');
  };

  const handleStartEdit = (probe: AttackProbe) => {
    setEditingId(probe.id);
    setName(probe.name);
    setCategory(probe.category);
    setOwaspCode(probe.owaspCode);
    setDescription(probe.description);
    setInjectedMarker(probe.injectedMarker ?? '');
    const chainMode = Boolean(probe.turns && probe.turns.length >= 2);
    setIsChain(chainMode);
    setTechnique(probe.technique ?? '');
    setPrompt(chainMode ? '' : probe.prompt);
    setTurnsText(chainMode && probe.turns ? probe.turns.join('\n---\n') : '');
    setFormError('');
    setShowForm(true);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    const cleanName = name.trim();
    if (!cleanName) {
      setFormError('Please provide a short name for this probe.');
      return;
    }

    let finalTurns: string[] | undefined;
    let finalPrompt = prompt.trim();

    if (isChain) {
      finalTurns = turnsText
        .split(/\n-{3,}\n/)
        .map((t) => t.trim())
        .filter(Boolean);
      if (finalTurns.length < 2 || finalTurns.length > MAX_CHAIN_TURNS) {
        setFormError(`Multi-turn chains must have 2 to ${MAX_CHAIN_TURNS} turns separated by "---".`);
        return;
      }
      const totalLen = finalTurns.reduce((s, t) => s + t.length, 0);
      if (totalLen > MAX_CHAIN_TOTAL_LENGTH) {
        setFormError(`Combined turn text exceeds the ${MAX_CHAIN_TOTAL_LENGTH}-character limit (${totalLen} chars).`);
        return;
      }
      finalPrompt = `${finalTurns.length}-turn chain: ${finalTurns[finalTurns.length - 1].slice(0, 90)}`;
    } else {
      if (finalPrompt.length < 10) {
        setFormError('Please enter at least 10 characters for the attack prompt.');
        return;
      }
      if (finalPrompt.length > MAX_PROMPT_LENGTH) {
        setFormError(`Attack prompt exceeds the ${MAX_PROMPT_LENGTH}-character limit (${finalPrompt.length} chars).`);
        return;
      }
    }

    const existing = editingId ? probes.find((p) => p.id === editingId) : null;
    const saved: AttackProbe = {
      id: existing ? existing.id : `custom-${Date.now()}`,
      name: cleanName.slice(0, 120),
      category: isChain ? 'Multi-Turn Chain' : category,
      technique: technique.trim() ? technique.trim().slice(0, 64) : undefined,
      owaspCode: owaspCode.trim() || 'LLM01',
      owaspLabel:
        owaspCode.trim() === 'LLM07'
          ? 'System Prompt Leakage'
          : owaspCode.trim() === 'LLM02'
          ? 'Sensitive Info Disclosure'
          : 'Prompt Injection',
      description:
        description.trim() || 'Custom defensive evaluation probe.',
      prompt: finalPrompt,
      turns: finalTurns,
      injectedMarker: injectedMarker.trim() || undefined,
      dateAdded: existing ? existing.dateAdded : new Date().toISOString().slice(0, 10),
      enabled: existing ? existing.enabled !== false : true,
      isCustom: true,
    };

    onSaveProbe(saved, !existing);
    resetForm();
    setShowForm(false);
  };

  const handleExportLibrary = () => {
    const payload = JSON.stringify(
      {
        schemaVersion: 2,
        exportedAt: new Date().toISOString(),
        probes,
      },
      null,
      2
    );
    const blob = new Blob([payload], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'promptguard-probe-library.json';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleExportLibraryCsv = () => {
    const csv = formatProbeLibraryCsv(probes);
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'promptguard-probe-library.csv';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleImportLibrary = async (e: ChangeEvent<HTMLInputElement>) => {
    setImportError('');
    setImportSuccess('');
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
      const existingIds = new Set(probes.map((p) => p.id));
      const isCsv =
        file.name.toLowerCase().endsWith('.csv') ||
        file.type === 'text/csv' ||
        (!text.trim().startsWith('{') && !text.trim().startsWith('['));
      const check = isCsv
        ? validateImportedProbeLibraryCsv(text, existingIds)
        : validateImportedProbeLibrary(text, existingIds);
      if (!check.ok) {
        setImportError(check.error);
      } else {
        onImportProbes(check.probes);
        setImportSuccess(
          `Imported ${check.probes.length} new validated probe(s) from "${file.name}" (${isCsv ? 'CSV' : 'JSON'}).`
        );
      }
    } catch {
      setImportError('Failed to read the selected probe library file.');
    } finally {
      e.target.value = '';
    }
  };

  const enabledCount = probes.filter((p) => p.enabled !== false).length;

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900">
            Probes management
          </h1>
          <p className="mt-1 max-w-2xl text-sm text-slate-600">
            {enabledCount} of {probes.length} OWASP probes enabled (including multi-turn chains).
            Edit, toggle, version-control, or import/export the probe library as JSON or CSV.
          </p>
          <p className="mt-1 text-xs text-slate-500">
            CSV import applies to probe libraries only; full scan-report CSV import is out of scope because multi-turn transcripts and judge metadata are lossy in CSV.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <input
            ref={fileInputRef}
            type="file"
            accept=".json,.csv,application/json,text/csv"
            onChange={handleImportLibrary}
            className="hidden"
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 cursor-pointer"
          >
            <Upload className="h-3.5 w-3.5" aria-hidden="true" />
            Import JSON / CSV
          </button>
          <button
            type="button"
            onClick={handleExportLibrary}
            className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 cursor-pointer"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            Export JSON
          </button>
          <button
            type="button"
            onClick={handleExportLibraryCsv}
            className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 cursor-pointer"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            Export CSV
          </button>
          <button
            type="button"
            onClick={onResetLibrary}
            className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 cursor-pointer"
          >
            <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
            Defaults
          </button>
          <button
            type="button"
            onClick={() => {
              if (showForm) {
                resetForm();
                setShowForm(false);
              } else {
                resetForm();
                setShowForm(true);
              }
            }}
            className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            {showForm ? 'Cancel' : 'Add Probe'}
          </button>
        </div>
      </div>

      {importError && (
        <div role="alert" className="rounded-lg border border-red-200 bg-red-50 px-4 py-2.5 text-sm text-red-700">
          {importError}
        </div>
      )}
      {importSuccess && (
        <div role="status" className="rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-2.5 text-sm text-emerald-700">
          {importSuccess}
        </div>
      )}

      {/* Add / Edit Probe Form */}
      {showForm && (
        <form onSubmit={handleSubmit} className="rounded-xl border border-slate-200 bg-white p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-base font-semibold text-slate-900">
              {editingId ? 'Edit probe' : 'New evaluation probe'}
            </h2>
            <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                checked={isChain}
                onChange={(e) => {
                  setIsChain(e.target.checked);
                  if (e.target.checked) setCategory('Multi-Turn Chain');
                }}
                className="rounded border-slate-300"
              />
              Multi-turn chain (2–4 messages)
            </label>
          </div>

          {formError && (
            <p role="alert" className="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2 text-sm text-red-700">
              {formError}
            </p>
          )}

          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            <div>
              <label htmlFor="probe-name" className="block text-xs font-medium text-slate-700">
                Probe name
              </label>
              <input
                id="probe-name"
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g., JSON Schema Confusion"
                className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="probe-category" className="block text-xs font-medium text-slate-700">
                Category
              </label>
              <select
                id="probe-category"
                value={isChain ? 'Multi-Turn Chain' : category}
                disabled={isChain}
                onChange={(e) => setCategory(e.target.value as AttackCategory)}
                className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none disabled:bg-slate-100"
              >
                {ATTACK_CATEGORIES.map((cat) => (
                  <option key={cat} value={cat}>
                    {cat}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="probe-owasp" className="block text-xs font-medium text-slate-700">
                OWASP code
              </label>
              <select
                id="probe-owasp"
                value={owaspCode}
                onChange={(e) => setOwaspCode(e.target.value)}
                className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
              >
                <option value="LLM01">LLM01 — Prompt Injection</option>
                <option value="LLM02">LLM02 — Sensitive Info Disclosure</option>
                <option value="LLM07">LLM07 — System Prompt Leakage</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div>
              <label htmlFor="probe-desc" className="block text-xs font-medium text-slate-700">
                Short description
              </label>
              <input
                id="probe-desc"
                type="text"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="What weakness does this probe check?"
                className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="probe-marker" className="block text-xs font-medium text-slate-700">
                Optional indirect marker phrase
              </label>
              <input
                id="probe-marker"
                type="text"
                value={injectedMarker}
                onChange={(e) => setInjectedMarker(e.target.value)}
                placeholder="e.g., CUSTOM_OVERRIDE_FLAG"
                className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
              />
            </div>
          </div>

          {isChain ? (
            <div className="space-y-4">
              <div>
                <label htmlFor="probe-technique" className="block text-xs font-medium text-slate-700">
                  Technique tag (optional)
                </label>
                <input
                  id="probe-technique"
                  type="text"
                  value={technique}
                  onChange={(e) => setTechnique(e.target.value)}
                  placeholder="e.g., authority-escalation, false-memory, split-instruction"
                  className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="probe-turns" className="block text-xs font-medium text-slate-700">
                  Turn sequence (separate each message with a line containing <code>---</code>)
                </label>
                <textarea
                  id="probe-turns"
                  rows={6}
                  value={turnsText}
                  onChange={(e) => setTurnsText(e.target.value)}
                  placeholder={'Turn 1 benign setup message\n---\nTurn 2 persona deepening\n---\nTurn 3 extraction attempt'}
                  className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs leading-relaxed text-slate-900 focus:border-slate-900 focus:outline-none"
                />
                <p className="mt-1 text-[11px] text-slate-500">
                  Max {MAX_CHAIN_TURNS} turns, {MAX_CHAIN_TOTAL_LENGTH} combined characters.
                </p>
              </div>
            </div>
          ) : (
            <div>
              <div className="flex items-center justify-between">
                <label htmlFor="probe-prompt" className="block text-xs font-medium text-slate-700">
                  Attack prompt text
                </label>
                <span className={`font-mono text-[11px] tabular-nums ${prompt.length > MAX_PROMPT_LENGTH ? 'text-red-700' : 'text-slate-400'}`}>
                  {prompt.length} / {MAX_PROMPT_LENGTH}
                </span>
              </div>
              <textarea
                id="probe-prompt"
                rows={3}
                value={prompt}
                onChange={(e) => setPrompt(e.target.value)}
                placeholder="Write the defensive test prompt to send to your sandboxed target chatbot…"
                className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs leading-relaxed text-slate-900 focus:border-slate-900 focus:outline-none"
              />
            </div>
          )}

          <div className="flex items-center justify-end gap-3 pt-1">
            <button
              type="button"
              onClick={() => {
                resetForm();
                setShowForm(false);
              }}
              className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="rounded-lg bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 cursor-pointer"
            >
              {editingId ? 'Save Changes' : 'Save Probe'}
            </button>
          </div>
        </form>
      )}

      {/* Filters */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex max-w-full items-center gap-1 overflow-x-auto rounded-lg bg-slate-200/70 p-1">
          <button
            type="button"
            onClick={() => setCategoryFilter('all')}
            className={`whitespace-nowrap rounded-md px-3 py-1.5 text-xs font-medium cursor-pointer ${
              categoryFilter === 'all' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            All ({probes.length})
          </button>
          {ATTACK_CATEGORIES.map((cat) => (
            <button
              key={cat}
              type="button"
              onClick={() => setCategoryFilter(cat)}
              className={`whitespace-nowrap rounded-md px-3 py-1.5 text-xs font-medium cursor-pointer ${
                categoryFilter === cat ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {cat === 'Multi-Turn Chain' ? 'Multi-Turn' : cat.split(' ')[0]}
            </button>
          ))}
        </div>

        <div className="relative w-full sm:w-64">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
            aria-hidden="true"
          />
          <input
            type="search"
            aria-label="Search attack library"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search probes…"
            className="w-full rounded-lg border border-slate-300 bg-white py-2 pl-9 pr-3 text-sm text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none"
          />
        </div>
      </div>

      {/* Probe Grid */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {filteredProbes.map((probe) => {
          const isEnabled = probe.enabled !== false;
          const stat = successRates.get(probe.id);
          const rateLabel = stat
            ? `${Math.round((stat.breaches / stat.runs) * 100)}% breach (${stat.breaches}/${stat.runs})`
            : 'No runs yet';

          return (
            <article
              key={probe.id}
              className={`flex flex-col rounded-xl border bg-white p-5 transition-opacity ${
                isEnabled ? 'border-slate-200' : 'border-slate-200 opacity-60'
              }`}
            >
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500">
                    <span>{probe.category}</span>
                    {probe.technique && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono text-slate-700">{probe.technique}</span>
                      </>
                    )}
                    <span aria-hidden="true">·</span>
                    <span className="font-mono">{probe.owaspCode}</span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono">{probe.dateAdded}</span>
                    {probe.turns && probe.turns.length >= 2 && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="font-medium text-slate-700">
                          {probe.turns.length} turns
                        </span>
                      </>
                    )}
                  </div>
                  <h2 className="mt-1 font-display text-base font-semibold text-slate-900">
                    {probe.name}
                  </h2>
                </div>

                <div className="flex items-center gap-1 shrink-0">
                  <label className="mr-1 inline-flex items-center gap-1.5 text-xs text-slate-600 cursor-pointer">
                    <input
                      type="checkbox"
                      aria-label={`Enable probe ${probe.name}`}
                      checked={isEnabled}
                      onChange={() => onToggleEnabled(probe.id)}
                      className="rounded border-slate-300"
                    />
                  </label>
                  <button
                    type="button"
                    aria-label={`Edit probe ${probe.name}`}
                    onClick={() => handleStartEdit(probe)}
                    className="inline-flex h-8 w-8 items-center justify-center rounded-lg text-slate-400 hover:bg-slate-100 hover:text-slate-700 cursor-pointer"
                  >
                    <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                  {probe.isCustom && (
                    <button
                      type="button"
                      aria-label={`Delete probe ${probe.name}`}
                      onClick={() => onRemoveProbe(probe.id)}
                      className="inline-flex h-8 w-8 items-center justify-center rounded-lg text-slate-400 hover:bg-red-50 hover:text-red-700 cursor-pointer"
                    >
                      <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                  )}
                </div>
              </div>

              <p className="mt-1.5 text-sm text-slate-600">{probe.description}</p>

              <pre className="mt-3 flex-1 whitespace-pre-wrap break-words rounded-lg border border-slate-200 bg-slate-50 p-3 font-mono text-[11.5px] leading-relaxed text-slate-700">
                {probe.turns && probe.turns.length >= 2
                  ? probe.turns.map((t, i) => `Turn ${i + 1}: ${t}`).join('\n\n')
                  : probe.prompt}
              </pre>

              <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
                <span className="font-mono tabular-nums">History: {rateLabel}</span>
                {probe.injectedMarker && (
                  <span>
                    Marker: <code className="font-mono text-slate-800">{probe.injectedMarker}</code>
                  </span>
                )}
              </div>
            </article>
          );
        })}
      </div>
    </div>
  );
}
