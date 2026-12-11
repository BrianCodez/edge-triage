// The model step: judge the gray area, the suspicious requests no fixed rule
// settles. Every way this can go wrong ends in "watch", never in a block and
// never in a failed batch: the cap is reached, the call fails, or the answer
// does not match the schema.
import { clean } from "./redact";
import type { TriageRequest } from "./request";
import { buildUserMessage, SYSTEM_PROMPT } from "./prompt";
import type { Verdict, VerdictValue } from "./triage";

export type ModelReply = { text: string; inputTokens: number; outputTokens: number };

export type ModelDeps = {
  /** One model call: system prompt and user message in, text out. */
  invoke: (system: string, user: string) => Promise<ModelReply>;
  /** Count one call against the hourly cap; false once the cap is reached. */
  takeCall: () => Promise<boolean>;
};

export type Judgement = Verdict & { inputTokens?: number; outputTokens?: number };

const VERDICTS = new Set<VerdictValue>(["allow", "watch", "block"]);

/**
 * Signals strong enough to back a model "block". With only weak ones (an
 * unknown path, a scripted client, no user agent), the model's verdict is
 * capped at "watch": the model advises, and fixed code bounds how far that
 * advice can go. Found by the evals: the model kept blocking a customer's
 * search that merely contained SQL words.
 */
export const STRONG_SIGNALS = new Set(["sensitive-path", "injection-pattern", "unusual-method"]);

/**
 * Accept only {"verdict": "...", "reason": "..."}: the two keys and nothing
 * else, a known verdict, a non-empty reason. A Markdown code fence around the
 * object is tolerated; any other text is not.
 */
export function parseModelOutput(text: string): { verdict: VerdictValue; reason: string } | undefined {
  const body = text.trim().replace(/^```(?:json)?\s*([\s\S]*?)\s*```$/, "$1").trim();
  let value: unknown;
  try {
    value = JSON.parse(body);
  } catch {
    return undefined;
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  const keys = Object.keys(value).sort();
  if (keys.length !== 2 || keys[0] !== "reason" || keys[1] !== "verdict") return undefined;
  const { verdict, reason } = value as { verdict: unknown; reason: unknown };
  if (typeof verdict !== "string" || !VERDICTS.has(verdict as VerdictValue)) return undefined;
  if (typeof reason !== "string" || reason.trim() === "") return undefined;
  return { verdict: verdict as VerdictValue, reason: clean(reason.trim(), 200) };
}

export function makeJudge(deps: ModelDeps) {
  return async function judge(req: TriageRequest, signals: string[]): Promise<Judgement> {
    const fallback = (why: string, decidedBy: string): Judgement => ({ verdict: "watch", reason: `${why}; unsettled: ${signals.join(", ")}`, decidedBy, signals });

    if (!(await deps.takeCall())) return fallback("model call cap reached", "fallback:model-cap");

    let reply: ModelReply;
    try {
      reply = await deps.invoke(SYSTEM_PROMPT, buildUserMessage(req, signals));
    } catch (err) {
      console.error(`model call failed: ${(err as Error).name}: ${(err as Error).message}`);
      return fallback("model unavailable", "fallback:model-error");
    }

    const parsed = parseModelOutput(reply.text);
    const tokens = { inputTokens: reply.inputTokens, outputTokens: reply.outputTokens };
    if (!parsed) return { ...fallback("model answer did not match the schema", "fallback:invalid-output"), ...tokens };
    if (parsed.verdict === "block" && !signals.some((s) => STRONG_SIGNALS.has(s))) {
      return { verdict: "watch", reason: `capped at watch, weak signals only (${signals.join(", ")}); model said block: ${parsed.reason}`, decidedBy: "model", signals, ...tokens };
    }
    return { verdict: parsed.verdict, reason: parsed.reason, decidedBy: "model", signals, ...tokens };
  };
}
