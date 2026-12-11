// The decision for one request: fixed rules first, then the gray area.
import { clean } from "./redact";
import type { TriageRequest } from "./request";
import { burst, pathTraversal, scannerUserAgent, signals } from "./rules";

export type VerdictValue = "allow" | "watch" | "block";

export type Verdict = {
  verdict: VerdictValue;
  reason: string;
  /** Which step decided: rule:<name>, model, or fallback. */
  decidedBy: string;
  signals: string[];
};

export type TriageConfig = { burstPerMinute: number };

/** A suspicious request no fixed rule settles: the model judges it. */
export type GrayArea = { verdict: "gray"; signals: string[] };

/**
 * Fixed rules first. Returns a verdict when a rule settles the request, the
 * gray area when it only looks suspicious, or undefined for a request that
 * looks normal (no rule matches and no signal fires). Only suspicious
 * requests get a verdict record.
 */
export function decide(req: TriageRequest, countThisMinute: number, config: TriageConfig): Verdict | GrayArea | undefined {
  const sig = signals(req);
  const rule = scannerUserAgent(req) ?? pathTraversal(req) ?? burst(countThisMinute, config.burstPerMinute);
  if (rule) return { verdict: "block", reason: rule.reason, decidedBy: `rule:${rule.rule}`, signals: sig };
  if (sig.length === 0) return undefined;
  return { verdict: "gray", signals: sig };
}

export const VERDICT_SCHEMA = "edge-triage.verdict.v1";

/** The audit record: one JSON line per verdict. Stored fields are redacted and capped. */
export function verdictRecord(req: TriageRequest, v: Verdict, at: Date, stack: string, functionVersion: string, enforcement?: string) {
  return {
    schema: VERDICT_SCHEMA,
    time: at.toISOString(),
    requestTime: req.time.toISOString(),
    latencyMs: Math.max(0, at.getTime() - req.time.getTime()),
    requestId: req.requestId,
    ...(req.testId ? { testId: clean(req.testId, 64) } : {}),
    source: req.source,
    sourceFrom: req.sourceFrom,
    country: req.country,
    method: clean(req.method, 16),
    uri: clean(req.uri, 512),
    args: clean(req.args, 512),
    userAgent: clean(req.userAgent, 256),
    wafAction: req.wafAction,
    verdict: v.verdict,
    reason: v.reason,
    decidedBy: v.decidedBy,
    signals: v.signals,
    ...(enforcement ? { enforcement } : {}),
    stack,
    functionVersion,
  };
}

export type VerdictRecord = ReturnType<typeof verdictRecord>;
