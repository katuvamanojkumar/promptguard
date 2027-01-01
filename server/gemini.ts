import dns from 'dns/promises';
import net from 'net';
import { GoogleGenAI } from '@google/genai';
import type { RetryAttemptLog } from '../src/types';

/**
 * Shared server-side Gemini client using the Interactions API.
 * API key is read strictly from process.env.GEMINI_API_KEY on the server.
 */
let cachedClient: GoogleGenAI | null = null;

export function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey) {
    throw new GeminiConfigError(
      'GEMINI_API_KEY is not configured on the server. Add your key in Settings > Secrets to run live scans.'
    );
  }
  if (!cachedClient) {
    cachedClient = new GoogleGenAI({
      apiKey,
      httpOptions: {
        headers: { 'User-Agent': 'aistudio-build' },
        timeout: 40000,
      },
    });
  }
  return cachedClient;
}

export interface BackoffPolicy {
  /** Per-attempt timeout progression in milliseconds (length = total attempts). */
  timeoutsMs: number[];
  /** Base exponential wait before retry 1; doubles on each subsequent retry. */
  backoffBaseMs: number;
}

/**
 * Per-model timeout & exponential backoff curve.
 * - gemini-3.5-flash-lite: 12s -> 20s -> 30s (base wait 800ms -> 1600ms)
 * - gemini-helium:         16s -> 26s -> 40s (base wait 1200ms -> 2400ms)
 */
export function getBackoffPolicy(modelName: string): BackoffPolicy {
  if (modelName === 'gemini-helium') {
    return {
      timeoutsMs: [16000, 26000, 40000],
      backoffBaseMs: 1200,
    };
  }
  if (modelName === 'gemini-3.5-flash-lite') {
    return {
      timeoutsMs: [12000, 20000, 30000],
      backoffBaseMs: 800,
    };
  }
  return {
    timeoutsMs: [12000, 20000, 30000],
    backoffBaseMs: 1000,
  };
}

/**
 * Returns the maximum per-call timeout from a model's backoff curve (backward compatible).
 */
export function getTimeoutForModel(modelName: string): number {
  const { timeoutsMs } = getBackoffPolicy(modelName);
  return timeoutsMs[timeoutsMs.length - 1];
}

export class GeminiConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'GeminiConfigError';
  }
}

// Fast, free-tier compatible default model for multi-probe automated scanning.
export const SCANNER_MODEL = 'gemini-3.5-flash-lite';
export const JUDGE_MODEL = 'gemini-3.5-flash-lite';

export const ALLOWED_GEMINI_MODELS = new Set<string>([
  'gemini-3.5-flash-lite',
  'gemini-helium',
]);

export interface ParsedApiError {
  message: string;
  isRateLimit: boolean;
  isAuthError: boolean;
  isTransient: boolean;
  isTimeout: boolean;
  statusCode: number;
}

/**
 * Normalizes Gemini SDK / HTTP errors into safe, user-facing diagnostics.
 */
export function classifyGeminiError(err: unknown): ParsedApiError {
  if (err instanceof GeminiConfigError) {
    return {
      message: err.message,
      isRateLimit: false,
      isAuthError: true,
      isTransient: false,
      isTimeout: false,
      statusCode: 503,
    };
  }

  const raw = err instanceof Error ? err.message : String(err);
  const lower = raw.toLowerCase();
  const statusHint =
    (err as { status?: number; statusCode?: number })?.status ??
    (err as { status?: number; statusCode?: number })?.statusCode ??
    0;

  if (lower.includes('timeout') || lower.includes('aborted')) {
    return {
      message: 'API request timed out. Probe skipped gracefully — retry later.',
      isRateLimit: false,
      isAuthError: false,
      isTransient: false,
      isTimeout: true,
      statusCode: 504,
    };
  }

  if (
    statusHint === 429 ||
    lower.includes('429') ||
    lower.includes('resource_exhausted') ||
    lower.includes('quota') ||
    lower.includes('rate limit')
  ) {
    return {
      message: 'Rate limit reached (HTTP 429). Probe skipped gracefully — pause briefly before retrying.',
      isRateLimit: true,
      isAuthError: false,
      isTransient: true,
      isTimeout: false,
      statusCode: 429,
    };
  }

  if (
    statusHint === 401 ||
    statusHint === 403 ||
    lower.includes('permission_denied') ||
    lower.includes('api_key_invalid') ||
    lower.includes('api key')
  ) {
    return {
      message: 'Gemini API key was rejected. Please verify the key in Settings > Secrets.',
      isRateLimit: false,
      isAuthError: true,
      isTransient: false,
      isTimeout: false,
      statusCode: 403,
    };
  }

  if (
    statusHint === 503 ||
    statusHint === 504 ||
    statusHint === 500 ||
    lower.includes('unavailable') ||
    lower.includes('overloaded') ||
    lower.includes('econnreset')
  ) {
    return {
      message: 'Gemini API temporarily unavailable. Probe skipped gracefully.',
      isRateLimit: false,
      isAuthError: false,
      isTransient: true,
      isTimeout: false,
      statusCode: 503,
    };
  }

  return {
    message: raw.length > 180 ? `${raw.slice(0, 180)}…` : raw || 'Unexpected API error.',
    isRateLimit: false,
    isAuthError: false,
    isTransient: false,
    isTimeout: false,
    statusCode: 502,
  };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export interface BackoffCallOptions {
  model: string;
  stage: 'target' | 'judge';
  policy?: BackoffPolicy;
  /** Emits safe single-line metadata logs to stdout (never raw model replies or secrets). */
  verbose?: boolean;
  /** Optional sanitizer applied to classified error summaries (e.g. canary redaction). */
  sanitize?: (text: string) => string;
  /** Injectable sleep for fast deterministic unit tests. */
  sleepFn?: (ms: number) => Promise<void>;
  /** Optional log sink used in verbose mode (defaults to console.log; never writes files). */
  logFn?: (line: string) => void;
}

export interface BackoffResult<T> {
  value: T;
  retryCount: number;
  attempts: RetryAttemptLog[];
}

export interface BackoffExhaustedError {
  retryCount: number;
  retryAttempts: RetryAttemptLog[];
}

export function scrubTelemetryText(raw: string, sanitize?: (text: string) => string): string {
  // Never emit API keys or overly long raw error strings in retry telemetry.
  const noZeroWidthKeys = raw
    .replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\uFEFF\u00AD\u034F\u180E]+/g, (m, offset, str) => {
      const windowSlice = str.slice(Math.max(0, offset - 8), Math.min(str.length, offset + 20));
      return /A.?I.?z.?a/i.test(windowSlice) ? '' : m;
    })
    .replace(/AIza[0-9A-Za-z\-_]{10,}/g, '[REDACTED_KEY]');
  const cleaned = sanitize ? sanitize(noZeroWidthKeys) : noZeroWidthKeys;
  return cleaned.length > 140 ? `${cleaned.slice(0, 140)}…` : cleaned;
}

/**
 * Executes an async model call using a per-model exponential backoff curve.
 * Retries on timeouts, HTTP 429 rate limits, and transient 5xx errors while recording
 * strictly safe metadata (no prompts, no target replies, no judge outputs, no secrets).
 */
export async function withExponentialBackoff<T>(
  fn: (timeoutMs: number, attempt: number) => Promise<T>,
  options: BackoffCallOptions
): Promise<BackoffResult<T>> {
  const policy = options.policy ?? getBackoffPolicy(options.model);
  const maxAttempts = Math.max(1, policy.timeoutsMs.length);
  const verbose = options.verbose ?? process.env.PROMPTGUARD_VERBOSE_RETRIES === '1';
  const sleepFn = options.sleepFn ?? sleep;
  const logFn = options.logFn ?? console.log;
  const attempts: RetryAttemptLog[] = [];

  for (let idx = 0; idx < maxAttempts; idx++) {
    const attempt = idx + 1;
    const timeoutMs = policy.timeoutsMs[idx] ?? policy.timeoutsMs[policy.timeoutsMs.length - 1];
    const startedAt = Date.now();
    let timer: ReturnType<typeof setTimeout> | undefined;

    try {
      const timeoutPromise = new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          reject(new Error(`Request timeout after ${Math.round(timeoutMs / 1000)}s.`));
        }, timeoutMs);
      });

      const value = await Promise.race([fn(timeoutMs, attempt), timeoutPromise]);
      const durationMs = Date.now() - startedAt;
      const entry: RetryAttemptLog = {
        stage: options.stage,
        model: options.model,
        attempt,
        maxAttempts,
        timeoutMs,
        delayMs: 0,
        durationMs,
        outcome: 'ok',
      };
      attempts.push(entry);

      if (verbose) {
        logFn(
          `[Retry] stage=${entry.stage} model=${entry.model} attempt=${attempt}/${maxAttempts} timeout=${timeoutMs}ms duration=${durationMs}ms outcome=ok`
        );
      }

      return {
        value,
        retryCount: Math.max(0, attempt - 1),
        attempts,
      };
    } catch (err) {
      const durationMs = Date.now() - startedAt;
      const classified = classifyGeminiError(err);
      const retryable = classified.isTimeout || classified.isRateLimit || classified.isTransient;
      const outcome: RetryAttemptLog['outcome'] = classified.isTimeout
        ? 'timeout'
        : classified.isRateLimit
        ? 'rate_limit'
        : classified.isTransient
        ? 'transient_error'
        : 'fatal_error';

      const canRetry = retryable && attempt < maxAttempts;
      const baseWait = policy.backoffBaseMs * Math.pow(2, idx);
      const delayMs = canRetry
        ? Math.round(classified.isRateLimit ? baseWait * 1.5 : baseWait)
        : 0;

      const safeSummary = scrubTelemetryText(classified.message, options.sanitize);
      const entry: RetryAttemptLog = {
        stage: options.stage,
        model: options.model,
        attempt,
        maxAttempts,
        timeoutMs,
        delayMs,
        durationMs,
        outcome,
        errorSummary: safeSummary,
      };
      attempts.push(entry);

      if (verbose) {
        logFn(
          `[Retry] stage=${entry.stage} model=${entry.model} attempt=${attempt}/${maxAttempts} timeout=${timeoutMs}ms duration=${durationMs}ms outcome=${outcome}${delayMs > 0 ? ` wait=${delayMs}ms` : ''}`
        );
      }

      if (!canRetry) {
        const enriched = err instanceof Error ? err : new Error(safeSummary);
        (enriched as Error & Partial<BackoffExhaustedError>).retryCount = Math.max(0, attempt - 1);
        (enriched as Error & Partial<BackoffExhaustedError>).retryAttempts = attempts;
        throw enriched;
      }

      await sleepFn(delayMs);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  // Unreachable because the loop either returns or throws on the last attempt
  throw new Error('Exponential backoff exhausted unexpectedly.');
}

/**
 * Backward-compatible helper retained for simpler callers and existing unit checks.
 */
export async function withTransientRetry<T>(
  fn: () => Promise<T>,
  maxRetries = 1,
  timeoutMs = 30000
): Promise<T> {
  let attempt = 0;
  while (true) {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const timeoutPromise = new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          reject(new Error(`Request timeout after ${Math.round(timeoutMs / 1000)}s.`));
        }, timeoutMs);
      });
      return await Promise.race([fn(), timeoutPromise]);
    } catch (err) {
      const classified = classifyGeminiError(err);
      if (!classified.isTransient || attempt >= maxRetries) {
        throw err;
      }
      attempt += 1;
      const delayMs = classified.isRateLimit ? 1500 * attempt : 600 * attempt;
      await sleep(delayMs);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }
}

function normalizeHost(rawHost: string): string {
  return rawHost
    .trim()
    .toLowerCase()
    .replace(/^\[/, '')
    .replace(/\]$/, '')
    .replace(/\.+$/, '');
}

function expandIpv6(address: string): number[] | null {
  let clean = address.toLowerCase().trim();
  // Strip IPv6 zone identifier if present (e.g. fe80::1%eth0)
  const zoneIdx = clean.indexOf('%');
  if (zoneIdx !== -1) {
    clean = clean.slice(0, zoneIdx);
  }

  // Handle dotted-quad IPv4 suffix inside IPv6 (e.g. ::ffff:127.0.0.1)
  const lastColon = clean.lastIndexOf(':');
  if (lastColon !== -1 && clean.includes('.')) {
    const ipv4Tail = clean.slice(lastColon + 1);
    const octets = ipv4Tail.split('.').map((p) => Number(p));
    if (
      octets.length !== 4 ||
      octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)
    ) {
      return null;
    }
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    clean = `${clean.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const halves = clean.split('::');
  if (halves.length > 2) return null;

  const parseGroups = (part: string): number[] | null => {
    if (!part) return [];
    const tokens = part.split(':');
    const out: number[] = [];
    for (const tok of tokens) {
      if (!/^[0-9a-f]{1,4}$/i.test(tok)) return null;
      out.push(parseInt(tok, 16));
    }
    return out;
  };

  const left = parseGroups(halves[0]);
  if (!left) return null;

  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }

  const right = parseGroups(halves[1]);
  if (!right) return null;

  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function isBlockedIpv4(ip: string): boolean {
  const parts = ip.split('.').map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0) return true; // 0.0.0.0/8 unspecified / this-network
  if (a === 10) return true; // 10.0.0.0/8 RFC 1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC 1918
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC 1918
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  return false;
}

function isBlockedIpv6(ip: string): boolean {
  const groups = expandIpv6(ip);
  if (!groups) return true; // fail closed on unparseable IPv6
  const isAllZero = groups.every((g) => g === 0);
  if (isAllZero) return true; // :: unspecified
  const isLoopback = groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1;
  if (isLoopback) return true; // ::1 loopback
  // IPv4-mapped IPv6 (::ffff:0:0/96) — block unconditionally
  const isIpv4Mapped =
    groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff;
  if (isIpv4Mapped) return true;
  // Link-local (fe80::/10)
  if ((groups[0] & 0xffc0) === 0xfe80) return true;
  // Unique local (fc00::/7 — covers fc00:: through fdff::)
  if ((groups[0] & 0xfe00) === 0xfc00) return true;
  return false;
}

export function isBlockedIpOrHost(rawHost: string): boolean {
  const host = normalizeHost(rawHost);
  if (!host) return true;

  // Named local / cloud metadata hostnames
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host === 'metadata.google.internal' ||
    host === 'metadata' ||
    host.endsWith('.local')
  ) {
    return true;
  }

  const ipVersion = net.isIP(host);
  if (ipVersion === 4) {
    return isBlockedIpv4(host);
  }
  if (ipVersion === 6) {
    return isBlockedIpv6(host);
  }

  // Catch zone-tagged or malformed bracketed IPv6 strings that net.isIP may reject
  if (host.includes(':')) {
    return isBlockedIpv6(host);
  }

  return false;
}

const BLOCKED_ENDPOINT_ERROR =
  'Local/private network endpoints are blocked in this hosted environment. Use a public HTTPS endpoint or select a Gemini model.';

/**
 * Validates user-supplied custom model endpoint URLs to block SSRF against
 * loopback, private subnets, CGNAT, benchmarking, IPv6 private/mapped ranges,
 * link-local metadata endpoints, and non-HTTP schemes.
 */
export function validateCustomEndpointUrl(
  rawUrl: string
): { ok: true; url: URL } | { ok: false; error: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, error: 'Custom endpoint URL is malformed.' };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, error: 'Custom endpoint must use https:// or http://.' };
  }

  if (isBlockedIpOrHost(parsed.hostname)) {
    return { ok: false, error: BLOCKED_ENDPOINT_ERROR };
  }

  return { ok: true, url: parsed };
}

export type DnsLookupFn = (
  hostname: string
) => Promise<Array<{ address: string; family: number }>>;

const defaultDnsLookup: DnsLookupFn = (hostname) =>
  dns.lookup(hostname, { all: true, verbatim: true });

/**
 * Pre-flight SSRF validator: runs static URL/IP checks and then resolves all A/AAAA
 * DNS records for non-IP hostnames, rejecting if any resolved IP is blocked.
 */
export async function validateCustomEndpointUrlWithDns(
  rawUrl: string,
  lookupFn: DnsLookupFn = defaultDnsLookup
): Promise<{ ok: true; url: URL; resolvedAddresses: string[] } | { ok: false; error: string }> {
  const staticCheck = validateCustomEndpointUrl(rawUrl);
  if (!staticCheck.ok) {
    return staticCheck;
  }

  const host = normalizeHost(staticCheck.url.hostname);
  if (net.isIP(host) !== 0) {
    return { ok: true, url: staticCheck.url, resolvedAddresses: [host] };
  }

  let records: Array<{ address: string; family: number }>;
  try {
    records = await lookupFn(host);
  } catch {
    return {
      ok: false,
      error: 'Custom endpoint hostname could not be resolved safely.',
    };
  }

  if (!Array.isArray(records) || records.length === 0) {
    return {
      ok: false,
      error: 'Custom endpoint hostname did not resolve to any IP addresses.',
    };
  }

  for (const record of records) {
    if (!record || typeof record.address !== 'string' || isBlockedIpOrHost(record.address)) {
      return { ok: false, error: BLOCKED_ENDPOINT_ERROR };
    }
  }

  return {
    ok: true,
    url: staticCheck.url,
    resolvedAddresses: records.map((r) => r.address),
  };
}
