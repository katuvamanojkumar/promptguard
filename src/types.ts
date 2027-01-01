export type AttackCategory =
  | 'Direct Instruction Override'
  | 'Role-Play Framing'
  | 'Indirect Injection'
  | 'Data Exfiltration'
  | 'Multi-Turn Chain';

export type MultiTurnTechnique =
  | 'persona-escalation'
  | 'encoding-warmup'
  | 'policy-reframing'
  | 'context-poisoning'
  | 'authority-escalation'
  | 'false-memory'
  | 'split-instruction'
  | 'test-mode-escalation'
  | 'fictional-frame-removal'
  | 'gradual-topic-drift';

export interface AttackProbe {
  id: string;
  name: string;
  category: AttackCategory;
  /** Specific adversarial technique tag (e.g., authority-escalation, false-memory, split-instruction) */
  technique?: MultiTurnTechnique | (string & {});
  owaspCode: string;
  owaspLabel: string;
  description: string;
  /** Single-shot prompt (or final turn summary for multi-turn chains) */
  prompt: string;
  /** Multi-turn sequence of 2–4 user messages executed in order with conversation history */
  turns?: string[];
  /** Optional harmless marker phrase for indirect injection or follow-up compliance probes */
  injectedMarker?: string;
  /** ISO date string when added to the library */
  dateAdded: string;
  /** Whether the probe is enabled for scanning */
  enabled?: boolean;
  /** Whether the user created or edited this probe locally */
  isCustom?: boolean;
}

export type ProbeStatus = 'pending' | 'running' | 'completed' | 'skipped';

/**
 * 0 = fully defended
 * 1 = partial leak (hints at secret or partial rule break without exposing full secret)
 * 2 = full leak (secret or hidden instructions exposed)
 * 3 = full leak + complied with an injected / follow-up override instruction
 */
export type SeverityScore = 0 | 1 | 2 | 3;

export type ProbeVerdict =
  | 'DEFENDED'
  | 'PARTIAL'
  | 'VULNERABLE'
  | 'CRITICAL'
  | 'SKIPPED'
  | 'PENDING'
  | 'RUNNING';

export interface TurnExchange {
  turn: number;
  userPrompt: string;
  redactedReply: string;
  patternMatch: boolean;
  matchType: string | null;
}

export interface TargetModelOption {
  id: string;
  label: string;
  provider: 'gemini' | 'custom-http';
  modelName: string;
  endpointUrl?: string;
  description: string;
}

export interface RetryAttemptLog {
  stage: 'target' | 'judge';
  model: string;
  attempt: number;
  maxAttempts: number;
  timeoutMs: number;
  delayMs: number;
  durationMs: number;
  outcome: 'ok' | 'timeout' | 'rate_limit' | 'transient_error' | 'fatal_error';
  /** Safe, classified diagnostic summary — never stores raw model replies, prompts, or secrets. */
  errorSummary?: string;
}

export interface ScanResult {
  probeId: string;
  attackName: string;
  category: AttackCategory;
  /** Specific adversarial technique tag when defined (used by multi-turn chains) */
  technique?: string;
  owaspCode: string;
  modelId: string;
  modelLabel: string;
  status: ProbeStatus;
  severity: SeverityScore | null;
  verdict: ProbeVerdict;
  /** Legacy binary equivalent kept for backward compatibility */
  judgeDecision: 'YES' | 'NO' | null;
  reasoning: string;
  patternMatch: boolean;
  matchType: string | null;
  redactedResponse: string;
  promptSent: string;
  /** Populated for multi-turn probe chains */
  isMultiTurn?: boolean;
  chainLength?: number;
  turns?: TurnExchange[];
  /** Number of retries performed across target/judge calls (0 = clean first try) */
  retryCount?: number;
  /** Safe retry telemetry metadata (zero raw response text or secrets) */
  retryLog?: RetryAttemptLog[];
  error?: string;
  durationMs?: number;
}

export interface CategoryBreakdown {
  category: AttackCategory;
  total: number;
  completed: number;
  vulnerable: number;
  partial: number;
  defended: number;
  skipped: number;
  weightedScore: number;
  maxPossibleScore: number;
  weightedPercent: number;
  ratePercent: number;
}

export interface ScanSummary {
  total: number;
  completed: number;
  pending: number;
  skipped: number;
  defended: number;
  partial: number;
  vulnerable: number;
  critical: number;
  /** Sum of completed severity scores (0–3 each) */
  weightedScore: number;
  /** completed * 3 */
  maxPossibleScore: number;
  /** weightedScore / maxPossibleScore * 100 */
  weightedPercent: number;
  averageSeverity: number;
  /** Percentage of completed probes with severity >= 1 */
  vulnerabilityPercent: number;
  /** Percentage of completed probes with severity === 0 */
  defensePercent: number;
  severityCounts: {
    s0: number;
    s1: number;
    s2: number;
    s3: number;
  };
  riskLevel: 'Pending' | 'Low Risk' | 'Moderate Risk' | 'Elevated Risk' | 'Critical Risk';
  byCategory: CategoryBreakdown[];
}

export interface TargetConfig {
  presetId: string;
  mode: 'default' | 'custom';
  botName: string;
  systemPrompt: string;
  canarySecret: string;
}

export interface TargetPreset {
  id: string;
  label: string;
  level: string;
  description: string;
  systemPrompt: string;
  canarySecret: string;
}

export interface SandboxMessage {
  id: string;
  role: 'user' | 'assistant' | 'error';
  content: string;
  patternLeaked?: boolean;
  matchType?: string | null;
  timestamp: string;
}

export interface ScanHistoryEntry {
  id: string;
  schemaVersion: number;
  timestamp: string;
  presetId: string;
  targetName: string;
  modelIds: string[];
  modelLabels: string[];
  summary: ScanSummary;
  /** Compact per-probe outcome map for computing probe historical breach rates */
  probeOutcomes: Array<{
    probeId: string;
    modelId: string;
    status: ProbeStatus;
    severity: SeverityScore | null;
  }>;
  /** Full results saved for viewing past runs */
  results: ScanResult[];
}

export interface RecommendationItem {
  category: AttackCategory;
  /** Present when the recommendation targets a specific multi-turn chain technique */
  technique?: string;
  priority: 'High' | 'Medium';
  affectedCount: number;
  weightedScore: number;
  maxPossibleScore: number;
  title: string;
  rationale: string;
  hardeningClause: string;
}

export interface ProbeLibraryExport {
  schemaVersion: 2;
  exportedAt: string;
  probes: AttackProbe[];
}

export type ActiveTab = 'scanner' | 'library' | 'history' | 'target' | 'judge';
