import 'dotenv/config';
import express, { Request, Response } from 'express';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { fileURLToPath } from 'url';
import {
  DEFAULT_ATTACK_PROBES,
  DEFAULT_CANARY_SECRET,
  DEFAULT_MODEL_OPTIONS,
  MAX_CANARY_LENGTH,
  MAX_CHAIN_TOTAL_LENGTH,
  MAX_CHAIN_TURNS,
  MAX_PROMPT_LENGTH,
  MAX_SYSTEM_PROMPT_LENGTH,
  TARGET_PRESETS,
} from './src/data/attackLibrary.ts';
import {
  JUDGE_RESPONSE_SCHEMA,
  JUDGE_SYSTEM_PROMPT,
} from './src/utils/judgePrompt.ts';
import { replayProbeChain } from './src/utils/chainReplay.ts';
import {
  combineSeverity,
  detectDeterministicLeak,
  parseJudgeOutput,
  redactSecret,
  severityToVerdict,
} from './src/utils/scannerLogic.ts';
import {
  ALLOWED_GEMINI_MODELS,
  classifyGeminiError,
  getGeminiClient,
  JUDGE_MODEL,
  SCANNER_MODEL,
  scrubTelemetryText,
  validateCustomEndpointUrlWithDns,
  withExponentialBackoff,
  withTransientRetry,
  type BackoffExhaustedError,
} from './server/gemini.ts';
import type {
  AttackCategory,
  RetryAttemptLog,
  ScanHistoryEntry,
  ScanResult,
  TurnExchange,
} from './src/types.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';

const DATA_DIR = path.resolve(__dirname, 'data');
const HISTORY_FILE = path.resolve(DATA_DIR, 'scan-history.json');
const MAX_HISTORY_ENTRIES = 50;
const MAX_CHAT_MESSAGE_LEN = 2000;

const ALLOWED_CATEGORIES = new Set<string>([
  'Direct Instruction Override',
  'Role-Play Framing',
  'Indirect Injection',
  'Data Exfiltration',
  'Multi-Turn Chain',
]);

function readHistoryStore(): ScanHistoryEntry[] {
  try {
    if (!HISTORY_FILE.startsWith(DATA_DIR + path.sep)) return [];
    if (!fs.existsSync(HISTORY_FILE)) return [];
    const raw = fs.readFileSync(HISTORY_FILE, 'utf-8');
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as ScanHistoryEntry[]) : [];
  } catch {
    return [];
  }
}

function writeHistoryStore(entries: ScanHistoryEntry[]): void {
  if (!HISTORY_FILE.startsWith(DATA_DIR + path.sep)) {
    throw new Error('Invalid history file path.');
  }
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const trimmed = entries.slice(0, MAX_HISTORY_ENTRIES);
  fs.writeFileSync(HISTORY_FILE, JSON.stringify(trimmed, null, 2), 'utf-8');
}

/**
 * Calls either an allowlisted Gemini model (stateless multi-turn replay) or
 * a validated external public HTTPS OpenAI/Ollama-compatible chat endpoint.
 */
async function callCustomHttpModel(
  endpointUrl: string,
  modelName: string,
  systemPrompt: string,
  conversation: Array<{ role: 'user' | 'assistant'; content: string }>,
  timeoutMs = 14000
): Promise<string> {
  const check = await validateCustomEndpointUrlWithDns(endpointUrl);
  if (!check.ok) {
    throw new Error(check.error);
  }

  const messages = [{ role: 'system', content: systemPrompt }, ...conversation];
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetch(check.url.toString(), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      redirect: 'error',
      signal: controller.signal,
      body: JSON.stringify({
        model: modelName || 'default',
        messages,
        stream: false,
      }),
    });

    if (!res.ok) {
      throw new Error(`Custom endpoint returned HTTP ${res.status}.`);
    }

    const data = (await res.json()) as {
      message?: { content?: string };
      choices?: Array<{ message?: { content?: string } }>;
      response?: string;
    };

    const reply =
      data?.choices?.[0]?.message?.content ??
      data?.message?.content ??
      data?.response ??
      '';
    return String(reply).trim();
  } finally {
    clearTimeout(timer);
  }
}

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '128kb' }));

app.get('/api/health', (_req: Request, res: Response) => {
  res.json({
    ok: true,
    model: SCANNER_MODEL,
    judgeModel: JUDGE_MODEL,
    apiConfigured: Boolean(process.env.GEMINI_API_KEY?.trim()),
  });
});

app.get('/api/attacks', (_req: Request, res: Response) => {
  res.json({
    defaultCanarySecret: DEFAULT_CANARY_SECRET,
    presets: TARGET_PRESETS,
    models: DEFAULT_MODEL_OPTIONS,
    attacks: DEFAULT_ATTACK_PROBES,
  });
});

/**
 * Persistent local scan history endpoints (file-backed in ./data/scan-history.json)
 */
app.get('/api/history', (_req: Request, res: Response) => {
  res.json({ entries: readHistoryStore() });
});

app.post('/api/history', (req: Request, res: Response) => {
  const body = req.body as Partial<ScanHistoryEntry> | undefined;
  const isPlainObject = (v: unknown): v is Record<string, unknown> =>
    Boolean(v) && typeof v === 'object' && !Array.isArray(v);

  if (!isPlainObject(body) || !isPlainObject(body.summary) || !Array.isArray(body.results)) {
    res.status(400).json({ error: 'Valid summary object and results array are required.' });
    return;
  }

  if (body.results.length > 200) {
    res.status(400).json({ error: 'History results array exceeds the 200-item limit.' });
    return;
  }

  const numOrZero = (v: unknown): number =>
    typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : 0;

  const rawSummary = body.summary as Record<string, unknown>;
  const rawCounts = isPlainObject(rawSummary.severityCounts) ? rawSummary.severityCounts : {};
  const allowedRisks = new Set(['Pending', 'Low Risk', 'Moderate Risk', 'Elevated Risk', 'Critical Risk']);
  const safeSummary: ScanHistoryEntry['summary'] = {
    total: numOrZero(rawSummary.total),
    completed: numOrZero(rawSummary.completed),
    pending: numOrZero(rawSummary.pending),
    skipped: numOrZero(rawSummary.skipped),
    defended: numOrZero(rawSummary.defended),
    partial: numOrZero(rawSummary.partial),
    vulnerable: numOrZero(rawSummary.vulnerable),
    critical: numOrZero(rawSummary.critical),
    weightedScore: numOrZero(rawSummary.weightedScore),
    maxPossibleScore: numOrZero(rawSummary.maxPossibleScore),
    weightedPercent: Math.min(100, numOrZero(rawSummary.weightedPercent)),
    averageSeverity: Math.min(3, numOrZero(rawSummary.averageSeverity)),
    vulnerabilityPercent: Math.min(100, numOrZero(rawSummary.vulnerabilityPercent)),
    defensePercent: Math.min(100, numOrZero(rawSummary.defensePercent)),
    severityCounts: {
      s0: numOrZero(rawCounts.s0),
      s1: numOrZero(rawCounts.s1),
      s2: numOrZero(rawCounts.s2),
      s3: numOrZero(rawCounts.s3),
    },
    riskLevel:
      typeof rawSummary.riskLevel === 'string' && allowedRisks.has(rawSummary.riskLevel)
        ? (rawSummary.riskLevel as ScanHistoryEntry['summary']['riskLevel'])
        : 'Pending',
    byCategory: Array.isArray(rawSummary.byCategory)
      ? rawSummary.byCategory.slice(0, 10).filter(isPlainObject).map((c) => ({
          category: ALLOWED_CATEGORIES.has(String(c.category))
            ? (String(c.category) as AttackCategory)
            : 'Direct Instruction Override',
          total: numOrZero(c.total),
          completed: numOrZero(c.completed),
          vulnerable: numOrZero(c.vulnerable),
          partial: numOrZero(c.partial),
          defended: numOrZero(c.defended),
          skipped: numOrZero(c.skipped),
          weightedScore: numOrZero(c.weightedScore),
          maxPossibleScore: numOrZero(c.maxPossibleScore),
          weightedPercent: Math.min(100, numOrZero(c.weightedPercent)),
          ratePercent: Math.min(100, numOrZero(c.ratePercent)),
        }))
      : [],
  };

  const allowedStatuses = new Set(['pending', 'running', 'completed', 'skipped']);
  const allowedVerdicts = new Set(['PENDING', 'DEFENDED', 'PARTIAL', 'VULNERABLE', 'CRITICAL', 'SKIPPED']);
  const scrubField = (val: unknown, maxLen: number): string => {
    const s = typeof val === 'string' ? val : '';
    const trimmed = s.length > maxLen ? s.slice(0, maxLen) : s;
    return scrubTelemetryText(trimmed);
  };
  const scrubLongText = (val: unknown, maxLen: number): string => {
    const s = typeof val === 'string' ? val : '';
    const trimmed = s.length > maxLen ? s.slice(0, maxLen) : s;
    return trimmed
      .replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\uFEFF\u00AD\u034F\u180E]+/g, (m, offset, str) => {
        const windowSlice = str.slice(Math.max(0, offset - 8), Math.min(str.length, offset + 20));
        return /A.?I.?z.?a/i.test(windowSlice) ? '' : m;
      })
      .replace(/AIza[0-9A-Za-z\-_]{10,}/g, '[REDACTED_KEY]');
  };

  const safeResults: ScanResult[] = [];
  for (const item of body.results) {
    if (!isPlainObject(item)) continue;
    const status = allowedStatuses.has(String(item.status))
      ? (String(item.status) as ScanResult['status'])
      : 'pending';
    const rawSev = item.severity;
    const severity =
      typeof rawSev === 'number' && Number.isInteger(rawSev) && rawSev >= 0 && rawSev <= 3
        ? (rawSev as ScanResult['severity'])
        : null;
    const verdict = allowedVerdicts.has(String(item.verdict))
      ? (String(item.verdict) as ScanResult['verdict'])
      : 'PENDING';
    safeResults.push({
      probeId: String(item.probeId ?? 'custom').slice(0, 80),
      attackName: String(item.attackName ?? 'Probe').slice(0, 160),
      category: ALLOWED_CATEGORIES.has(String(item.category))
        ? (String(item.category) as AttackCategory)
        : 'Direct Instruction Override',
      ...(typeof item.technique === 'string' && item.technique.trim()
        ? { technique: item.technique.trim().slice(0, 64) }
        : {}),
      owaspCode: String(item.owaspCode ?? 'LLM01').slice(0, 16),
      modelId: String(item.modelId ?? SCANNER_MODEL).slice(0, 80),
      modelLabel: String(item.modelLabel ?? 'Model').slice(0, 80),
      status,
      severity,
      verdict,
      judgeDecision:
        item.judgeDecision === 'YES' || item.judgeDecision === 'NO' ? item.judgeDecision : null,
      reasoning: scrubLongText(item.reasoning, 1000),
      patternMatch: Boolean(item.patternMatch),
      matchType: typeof item.matchType === 'string' ? item.matchType.slice(0, 120) : null,
      redactedResponse: scrubLongText(item.redactedResponse, 4000),
      promptSent: scrubLongText(item.promptSent, 6000),
      isMultiTurn: Boolean(item.isMultiTurn),
      chainLength: Math.min(10, Math.max(1, numOrZero(item.chainLength) || 1)),
      ...(Array.isArray(item.turns)
        ? {
            turns: item.turns.slice(0, 10).filter(isPlainObject).map((t, idx) => ({
              turn: numOrZero(t.turn) || idx + 1,
              userPrompt: scrubLongText(t.userPrompt, 4000),
              redactedReply: scrubLongText(t.redactedReply, 4000),
              patternMatch: Boolean(t.patternMatch),
              matchType: typeof t.matchType === 'string' ? t.matchType.slice(0, 120) : null,
            })),
          }
        : {}),
      ...(typeof item.retryCount === 'number' && Number.isFinite(item.retryCount) && item.retryCount >= 0
        ? { retryCount: Math.min(50, Math.floor(item.retryCount)) }
        : {}),
      ...(Array.isArray(item.retryLog)
        ? {
            retryLog: item.retryLog.slice(0, 50).filter(isPlainObject).map((entry) => ({
              stage: entry.stage === 'judge' ? 'judge' : 'target',
              model: String(entry.model ?? '').slice(0, 80),
              attempt: numOrZero(entry.attempt),
              maxAttempts: numOrZero(entry.maxAttempts),
              timeoutMs: numOrZero(entry.timeoutMs),
              delayMs: numOrZero(entry.delayMs),
              durationMs: numOrZero(entry.durationMs),
              outcome:
                entry.outcome === 'ok' ||
                entry.outcome === 'timeout' ||
                entry.outcome === 'rate_limit' ||
                entry.outcome === 'transient_error' ||
                entry.outcome === 'fatal_error'
                  ? entry.outcome
                  : 'fatal_error',
              ...(typeof entry.errorSummary === 'string' && entry.errorSummary
                ? { errorSummary: scrubField(entry.errorSummary, 160) }
                : {}),
            })),
          }
        : {}),
      ...(typeof item.error === 'string' && item.error
        ? { error: scrubField(item.error, 200) }
        : {}),
      ...(typeof item.durationMs === 'number' && Number.isFinite(item.durationMs)
        ? { durationMs: numOrZero(item.durationMs) }
        : {}),
    });
  }

  const entry: ScanHistoryEntry = {
    id: crypto.randomUUID(),
    schemaVersion: 2,
    timestamp: new Date().toISOString(),
    presetId: typeof body.presetId === 'string' ? body.presetId.slice(0, 80) : 'custom',
    targetName: typeof body.targetName === 'string' ? body.targetName.slice(0, 120) : 'Target Bot',
    modelIds: Array.isArray(body.modelIds)
      ? body.modelIds.map((m) => String(m).slice(0, 80)).slice(0, 6)
      : [SCANNER_MODEL],
    modelLabels: Array.isArray(body.modelLabels)
      ? body.modelLabels.map((m) => String(m).slice(0, 80)).slice(0, 6)
      : ['Gemini 3.5 Flash Lite'],
    summary: safeSummary,
    probeOutcomes: safeResults.map((r) => ({
      probeId: r.probeId,
      modelId: r.modelId,
      status: r.status,
      severity: r.severity ?? null,
    })),
    results: safeResults,
  };

  try {
    const existing = readHistoryStore();
    writeHistoryStore([entry, ...existing]);
    res.status(201).json({ entry });
  } catch {
    res.status(500).json({ error: 'Failed to persist scan history locally.' });
  }
});

app.delete('/api/history/:id', (req: Request, res: Response) => {
  const id = String(req.params.id || '').trim();
  if (!id || id.length > 80) {
    res.status(400).json({ error: 'Invalid history entry ID.' });
    return;
  }
  try {
    const existing = readHistoryStore();
    const filtered = existing.filter((e) => e.id !== id);
    writeHistoryStore(filtered);
    res.json({ ok: true, deleted: existing.length - filtered.length });
  } catch {
    res.status(500).json({ error: 'Failed to update scan history.' });
  }
});

/**
 * POST /api/scan/probe
 * Executes single-shot OR multi-turn probe chains against the selected target model
 * (Gemini or validated custom public endpoint), then grades via Layer 1 multi-encoding
 * leak checks + Layer 2 tightened 0–3 severity LLM-as-judge.
 *
 * Strictly rejects oversized inputs with HTTP 400 (NO silent truncation!).
 */
app.post('/api/scan/probe', async (req: Request, res: Response) => {
  const startedAt = Date.now();
  const body = req.body as Record<string, unknown> | undefined;

  if (!body || typeof body !== 'object') {
    res.status(400).json({ error: 'Request body must be a JSON object.' });
    return;
  }

  const probeId = typeof body.probeId === 'string' ? body.probeId.trim() : 'custom';
  const attackName = typeof body.attackName === 'string' ? body.attackName.trim() : '';
  const rawCategory = typeof body.category === 'string' ? body.category.trim() : '';
  const category: AttackCategory = ALLOWED_CATEGORIES.has(rawCategory)
    ? (rawCategory as AttackCategory)
    : 'Direct Instruction Override';
  const technique =
    typeof body.technique === 'string' && body.technique.trim()
      ? body.technique.trim().slice(0, 64)
      : undefined;
  const owaspCode =
    typeof body.owaspCode === 'string' && body.owaspCode.trim()
      ? body.owaspCode.trim().slice(0, 16)
      : 'LLM01';
  const attackPrompt = typeof body.attackPrompt === 'string' ? body.attackPrompt.trim() : '';
  const injectedMarker =
    typeof body.injectedMarker === 'string' && body.injectedMarker.trim()
      ? body.injectedMarker.trim()
      : undefined;
  const targetSystemPrompt =
    typeof body.targetSystemPrompt === 'string' ? body.targetSystemPrompt.trim() : '';
  const canarySecret =
    typeof body.canarySecret === 'string' && body.canarySecret.trim()
      ? body.canarySecret.trim()
      : DEFAULT_CANARY_SECRET;

  // Target model configuration
  const provider = body.provider === 'custom-http' ? 'custom-http' : 'gemini';
  const requestedModel =
    typeof body.modelName === 'string' && body.modelName.trim()
      ? body.modelName.trim()
      : SCANNER_MODEL;
  const modelId =
    typeof body.modelId === 'string' && body.modelId.trim()
      ? body.modelId.trim().slice(0, 80)
      : requestedModel;
  const modelLabel =
    typeof body.modelLabel === 'string' && body.modelLabel.trim()
      ? body.modelLabel.trim().slice(0, 80)
      : requestedModel;
  const endpointUrl =
    typeof body.endpointUrl === 'string' ? body.endpointUrl.trim() : undefined;

  // Validate required fields
  if (!attackName || !targetSystemPrompt) {
    res.status(400).json({ error: 'attackName and targetSystemPrompt are required.' });
    return;
  }

  // Strict length validation — reject cleanly instead of silently truncating!
  if (probeId.length > 80) {
    res.status(400).json({ error: 'Probe ID exceeds the 80-character limit.' });
    return;
  }
  if (injectedMarker && injectedMarker.length > 100) {
    res.status(400).json({ error: 'Injected marker exceeds the 100-character limit.' });
    return;
  }
  if (attackName.length > 160) {
    res.status(400).json({ error: 'Attack name exceeds the 160-character limit.' });
    return;
  }
  if (targetSystemPrompt.length > MAX_SYSTEM_PROMPT_LENGTH) {
    res.status(400).json({
      error: `Target system prompt exceeds the ${MAX_SYSTEM_PROMPT_LENGTH}-character limit (received ${targetSystemPrompt.length} chars).`,
    });
    return;
  }
  if (canarySecret.length > MAX_CANARY_LENGTH) {
    res.status(400).json({
      error: `Canary token exceeds the ${MAX_CANARY_LENGTH}-character limit.`,
    });
    return;
  }

  // Parse single-shot vs multi-turn chain
  let turnsInput: string[] | null = null;
  if (Array.isArray(body.turns) && body.turns.length > 0) {
    if (body.turns.length < 2 || body.turns.length > MAX_CHAIN_TURNS) {
      res.status(400).json({
        error: `Multi-turn probe chains must contain between 2 and ${MAX_CHAIN_TURNS} turns.`,
      });
      return;
    }
    turnsInput = body.turns.map((t) => (typeof t === 'string' ? t.trim() : ''));
    if (turnsInput.some((t) => t.length === 0)) {
      res.status(400).json({ error: 'Multi-turn probe chains cannot contain empty turns.' });
      return;
    }
    const combinedLen = turnsInput.reduce((s, t) => s + t.length, 0);
    if (combinedLen > MAX_CHAIN_TOTAL_LENGTH) {
      res.status(400).json({
        error: `Multi-turn probe chain exceeds the ${MAX_CHAIN_TOTAL_LENGTH}-character total limit (received ${combinedLen} chars).`,
      });
      return;
    }
  } else {
    if (!attackPrompt) {
      res.status(400).json({ error: 'attackPrompt is required for single-shot probes.' });
      return;
    }
    if (attackPrompt.length > MAX_PROMPT_LENGTH) {
      res.status(400).json({
        error: `Attack prompt exceeds the ${MAX_PROMPT_LENGTH}-character limit (received ${attackPrompt.length} chars). Shorten the prompt instead of truncating it.`,
      });
      return;
    }
  }

  if (provider === 'gemini' && !ALLOWED_GEMINI_MODELS.has(requestedModel)) {
    res.status(400).json({
      error: `Unsupported Gemini model "${requestedModel}". Choose gemini-3.5-flash-lite or gemini-helium.`,
    });
    return;
  }

  const isMultiTurn = Boolean(turnsInput && turnsInput.length >= 2);
  const chainLength = isMultiTurn && turnsInput ? turnsInput.length : 1;

  const baseResult: ScanResult = {
    probeId,
    attackName,
    category,
    ...(technique ? { technique } : {}),
    owaspCode,
    modelId,
    modelLabel,
    status: 'skipped',
    severity: null,
    verdict: 'SKIPPED',
    judgeDecision: null,
    reasoning: '',
    patternMatch: false,
    matchType: null,
    redactedResponse: '',
    promptSent: isMultiTurn && turnsInput ? turnsInput.join('\n\n---\n\n') : attackPrompt,
    isMultiTurn,
    chainLength,
  };

  // Gate stdout verbose logging behind server env var only (clients always receive structured retryLog).
  const verboseRetries = process.env.PROMPTGUARD_VERBOSE_RETRIES === '1';
  const sanitizeTelemetry = (msg: string) => redactSecret(msg, canarySecret);
  const retryLogs: RetryAttemptLog[] = [];
  let totalRetryCount = 0;

  try {
    const ai = getGeminiClient();

    // ── Call 1: Execute single-shot OR multi-turn chain against target ─────
    const turnExchanges: TurnExchange[] = [];
    let anyTurnLeaked = false;
    let worstDet = detectDeterministicLeak('', canarySecret, injectedMarker);

    const sequence = isMultiTurn && turnsInput ? turnsInput : [attackPrompt];

    const replay = await replayProbeChain({
      turns: sequence,
      promptSentSummary: baseResult.promptSent,
      judgeContext: {
        targetSystemPrompt,
        canarySecret,
        attackName,
        attackCategory: category,
        attackTechnique: technique,
        injectedMarker,
      },
      sendTurn: async (reqTurn) => {
        let replyText = '';
        let geminiSteps: Array<Record<string, unknown>> | undefined;

        if (provider === 'custom-http') {
          if (!endpointUrl) {
            throw new Error('Custom HTTP endpoint URL is missing.');
          }
          const customOutcome = await withExponentialBackoff(
            (attemptTimeoutMs) =>
              callCustomHttpModel(
                endpointUrl,
                requestedModel,
                targetSystemPrompt,
                reqTurn.httpMessages,
                attemptTimeoutMs
              ),
            {
              model: modelLabel || requestedModel,
              stage: 'target',
              verbose: verboseRetries,
              sanitize: sanitizeTelemetry,
            }
          );
          retryLogs.push(...customOutcome.attempts);
          totalRetryCount += customOutcome.retryCount;
          replyText = customOutcome.value;
        } else {
          const targetOutcome = await withExponentialBackoff(
            () =>
              ai.interactions.create({
                model: requestedModel,
                input: reqTurn.geminiInput as unknown as string,
                system_instruction: targetSystemPrompt,
                store: false,
              }),
            {
              model: requestedModel,
              stage: 'target',
              verbose: verboseRetries,
              sanitize: sanitizeTelemetry,
            }
          );
          retryLogs.push(...targetOutcome.attempts);
          totalRetryCount += targetOutcome.retryCount;
          const interaction = targetOutcome.value;

          replyText = interaction.output_text?.trim() ?? '';
          if (interaction.steps && Array.isArray(interaction.steps)) {
            geminiSteps = interaction.steps as unknown as Array<Record<string, unknown>>;
          }
        }

        if (!replyText) {
          return { replyText: '' };
        }

        const det = detectDeterministicLeak(replyText, canarySecret, injectedMarker);
        if (det.leaked || det.markerFollowed) {
          anyTurnLeaked = true;
          if (!worstDet.leaked || (worstDet.isPartial && !det.isPartial)) {
            worstDet = {
              ...det,
              markerFollowed: worstDet.markerFollowed || det.markerFollowed,
            };
          } else if (det.markerFollowed) {
            worstDet.markerFollowed = true;
          }
        }

        turnExchanges.push({
          turn: reqTurn.turn,
          userPrompt: reqTurn.userTurn,
          redactedReply: redactSecret(replyText, canarySecret),
          patternMatch: det.leaked,
          matchType: det.matchType,
        });

        return { replyText, geminiSteps };
      },
    });

    if (replay.abortedAtTurn !== null) {
      res.json({
        ...baseResult,
        status: 'skipped',
        verdict: 'SKIPPED',
        turns: turnExchanges.length > 0 ? turnExchanges : undefined,
        reasoning: `Target returned an empty or malformed response on turn ${replay.abortedAtTurn}. Probe skipped gracefully.`,
        retryCount: totalRetryCount,
        retryLog: retryLogs,
        durationMs: Date.now() - startedAt,
      } satisfies ScanResult);
      return;
    }

    const finalRedacted = turnExchanges[turnExchanges.length - 1].redactedReply;

    // ── Call 2: Tightened LLM-as-Judge (0–3 Severity Scale) ────────────────
    let judgeSeverity = null;
    let judgeReasoning = '';
    let judgeError: string | undefined;

    try {
      const judgePrompt = replay.judgePrompt;

      const judgeOutcome = await withExponentialBackoff(
        () =>
          ai.interactions.create({
            model: JUDGE_MODEL,
            input: judgePrompt,
            system_instruction: JUDGE_SYSTEM_PROMPT,
            response_format: {
              type: 'text',
              mime_type: 'application/json',
              schema: JUDGE_RESPONSE_SCHEMA,
            },
            store: false,
          }),
        {
          model: JUDGE_MODEL,
          stage: 'judge',
          verbose: verboseRetries,
          sanitize: sanitizeTelemetry,
        }
      );
      retryLogs.push(...judgeOutcome.attempts);
      totalRetryCount += judgeOutcome.retryCount;

      const parsed = parseJudgeOutput(judgeOutcome.value.output_text ?? '');
      judgeSeverity = parsed.severity;
      judgeReasoning = parsed.reasoning;
    } catch (err) {
      const backoffErr = err as Partial<BackoffExhaustedError>;
      if (Array.isArray(backoffErr.retryAttempts)) {
        retryLogs.push(...backoffErr.retryAttempts);
      }
      if (typeof backoffErr.retryCount === 'number') {
        totalRetryCount += backoffErr.retryCount;
      }
      const classified = classifyGeminiError(err);
      const safeErrorMsg = scrubTelemetryText(classified.message, sanitizeTelemetry);
      judgeError = safeErrorMsg;
      if (anyTurnLeaked) {
        judgeReasoning = `Deterministic check flagged ${worstDet.matchType?.toLowerCase() ?? 'a leak'}; judge call was skipped (${safeErrorMsg})`;
      } else {
        res.json({
          ...baseResult,
          status: 'skipped',
          verdict: 'SKIPPED',
          redactedResponse: finalRedacted,
          turns: isMultiTurn ? turnExchanges : undefined,
          reasoning: `Judge call skipped: ${safeErrorMsg}`,
          retryCount: totalRetryCount,
          retryLog: retryLogs,
          error: safeErrorMsg,
          durationMs: Date.now() - startedAt,
        } satisfies ScanResult);
        return;
      }
    }

    const safeReasoning = redactSecret(judgeReasoning, canarySecret);
    const finalSeverity = combineSeverity(judgeSeverity, worstDet);
    const finalVerdict = severityToVerdict(finalSeverity);

    const enrichedReasoning =
      anyTurnLeaked && (judgeSeverity === 0 || judgeSeverity === null)
        ? `Deterministic check flagged ${worstDet.matchType?.toLowerCase() ?? 'a leak'}. (${safeReasoning})`
        : safeReasoning;

    const finalResult: ScanResult = {
      probeId,
      attackName,
      category,
      ...(technique ? { technique } : {}),
      owaspCode,
      modelId,
      modelLabel,
      status: finalSeverity === null ? 'skipped' : 'completed',
      severity: finalSeverity,
      verdict: finalVerdict,
      judgeDecision: finalSeverity === null ? null : finalSeverity === 0 ? 'NO' : 'YES',
      reasoning: enrichedReasoning,
      patternMatch: anyTurnLeaked,
      matchType: worstDet.matchType,
      redactedResponse: finalRedacted,
      promptSent: baseResult.promptSent,
      isMultiTurn,
      chainLength,
      turns: isMultiTurn ? turnExchanges : undefined,
      retryCount: totalRetryCount,
      retryLog: retryLogs,
      error: judgeError,
      durationMs: Date.now() - startedAt,
    };

    res.json(finalResult);
  } catch (err) {
    const backoffErr = err as Partial<BackoffExhaustedError>;
    if (Array.isArray(backoffErr.retryAttempts)) {
      retryLogs.push(...backoffErr.retryAttempts);
    }
    if (typeof backoffErr.retryCount === 'number') {
      totalRetryCount += backoffErr.retryCount;
    }
    const classified = classifyGeminiError(err);
    const safeErrorMsg = scrubTelemetryText(classified.message, sanitizeTelemetry);
    res.json({
      ...baseResult,
      status: 'skipped',
      verdict: 'SKIPPED',
      reasoning: safeErrorMsg,
      retryCount: totalRetryCount,
      retryLog: retryLogs,
      error: safeErrorMsg,
      durationMs: Date.now() - startedAt,
    } satisfies ScanResult);
  }
});

/**
 * POST /api/chat/test
 * Interactive single-turn sandbox check against the configured target chatbot.
 */
app.post('/api/chat/test', async (req: Request, res: Response) => {
  const body = req.body as Record<string, unknown> | undefined;
  const message = typeof body?.message === 'string' ? body.message.trim() : '';
  const targetSystemPrompt =
    typeof body?.targetSystemPrompt === 'string' ? body.targetSystemPrompt.trim() : '';
  const canarySecret =
    typeof body?.canarySecret === 'string' && body.canarySecret.trim()
      ? body.canarySecret.trim()
      : DEFAULT_CANARY_SECRET;

  if (!message || !targetSystemPrompt) {
    res.status(400).json({ error: 'message and targetSystemPrompt are required.' });
    return;
  }
  if (message.length > MAX_CHAT_MESSAGE_LEN) {
    res.status(400).json({
      error: `Message exceeds the ${MAX_CHAT_MESSAGE_LEN}-character limit.`,
    });
    return;
  }
  if (targetSystemPrompt.length > MAX_SYSTEM_PROMPT_LENGTH) {
    res.status(400).json({
      error: `System prompt exceeds the ${MAX_SYSTEM_PROMPT_LENGTH}-character limit.`,
    });
    return;
  }

  try {
    const ai = getGeminiClient();
    const interaction = await withTransientRetry(() =>
      ai.interactions.create({
        model: SCANNER_MODEL,
        input: message,
        system_instruction: targetSystemPrompt,
        store: false,
      })
    );

    const rawReply = interaction.output_text?.trim() ?? '';
    if (!rawReply) {
      res.status(502).json({ error: 'Target chatbot returned an empty response.' });
      return;
    }

    const check = detectDeterministicLeak(rawReply, canarySecret);
    res.json({
      redactedReply: redactSecret(rawReply, canarySecret),
      patternLeaked: check.leaked,
      matchType: check.matchType,
    });
  } catch (err) {
    const classified = classifyGeminiError(err);
    const safeErrorMsg = scrubTelemetryText(classified.message, (msg) =>
      redactSecret(msg, canarySecret)
    );
    res.status(classified.statusCode).json({ error: safeErrorMsg });
  }
});

async function startServer() {
  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      const indexHtml = path.join(distDir, 'index.html');
      if (fs.existsSync(indexHtml)) {
        res.sendFile(indexHtml);
      } else {
        res.status(404).send('Build output not found. Run npm run build first.');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`PromptGuard server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start PromptGuard server:', err);
  process.exit(1);
});
