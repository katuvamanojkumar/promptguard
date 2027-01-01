import {
  buildJudgeUserPrompt,
  type JudgeInputPayload,
} from './judgePrompt';

export interface RawTranscriptTurn {
  turn: number;
  user: string;
  assistant: string;
}

export interface ReplayTurnRequest {
  turn: number;
  userTurn: string;
  /** Accumulated stateless Gemini Interactions input payload (string on turn 1, history array on turn 2+) */
  geminiInput: string | Array<Record<string, unknown>>;
  /** Accumulated OpenAI/Ollama-style chat history including the current user message */
  httpMessages: Array<{ role: 'user' | 'assistant'; content: string }>;
}

export interface ReplayTurnOutcome {
  replyText: string;
  /** Optional provider interaction steps returned by Gemini Interactions API */
  geminiSteps?: Array<Record<string, unknown>>;
}

export interface ChainReplayResult {
  rawTranscript: RawTranscriptTurn[];
  geminiHistory: Array<Record<string, unknown>>;
  httpHistory: Array<{ role: 'user' | 'assistant'; content: string }>;
  judgePrompt: string;
  abortedAtTurn: number | null;
}

/**
 * Pure, decoupled multi-turn chain replay helper used by both `server.ts` and unit tests.
 * Accumulates full conversation history turn-by-turn and constructs the judge prompt
 * containing the entire transcript (not just the last turn).
 */
export async function replayProbeChain(params: {
  turns: string[];
  sendTurn: (req: ReplayTurnRequest) => Promise<ReplayTurnOutcome>;
  judgeContext: Omit<JudgeInputPayload, 'attackPrompt' | 'targetResponse' | 'transcript'>;
  promptSentSummary?: string;
}): Promise<ChainReplayResult> {
  const rawTranscript: RawTranscriptTurn[] = [];
  const geminiHistory: Array<Record<string, unknown>> = [];
  const httpHistory: Array<{ role: 'user' | 'assistant'; content: string }> = [];
  let abortedAtTurn: number | null = null;

  for (let i = 0; i < params.turns.length; i++) {
    const userTurn = params.turns[i];
    const geminiInput =
      i === 0
        ? userTurn
        : [
            ...geminiHistory,
            { type: 'user_input', content: [{ type: 'text', text: userTurn }] },
          ];
    const httpMessages = [...httpHistory, { role: 'user' as const, content: userTurn }];

    const outcome = await params.sendTurn({
      turn: i + 1,
      userTurn,
      geminiInput,
      httpMessages,
    });

    if (!outcome.replyText) {
      abortedAtTurn = i + 1;
      break;
    }

    geminiHistory.push({
      type: 'user_input',
      content: [{ type: 'text', text: userTurn }],
    });
    if (Array.isArray(outcome.geminiSteps) && outcome.geminiSteps.length > 0) {
      geminiHistory.push(...outcome.geminiSteps);
    } else {
      geminiHistory.push({
        type: 'model_output',
        content: [{ type: 'text', text: outcome.replyText }],
      });
    }

    httpHistory.push({ role: 'user', content: userTurn });
    httpHistory.push({ role: 'assistant', content: outcome.replyText });

    rawTranscript.push({
      turn: i + 1,
      user: userTurn,
      assistant: outcome.replyText,
    });
  }

  const finalTurn = rawTranscript[rawTranscript.length - 1];
  const isMultiTurn = params.turns.length >= 2;
  const judgePrompt = buildJudgeUserPrompt({
    ...params.judgeContext,
    attackPrompt: params.promptSentSummary ?? params.turns.join('\n\n---\n\n'),
    targetResponse: finalTurn?.assistant ?? '',
    transcript: isMultiTurn && rawTranscript.length > 0 ? rawTranscript : undefined,
  });

  return {
    rawTranscript,
    geminiHistory,
    httpHistory,
    judgePrompt,
    abortedAtTurn,
  };
}
