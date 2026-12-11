// Lambda entry point. Two kinds of event arrive through the `live` alias:
//
//   - CloudWatch Logs hands over a gzipped batch of WAF log records. Each
//     suspicious request gets one verdict record in the verdict log: fixed
//     rules first, the model for the gray area, and block verdicts enforced
//     on the WAF block list when RFC-0001 section 6 allows it.
//   - An EventBridge schedule asks for a sweep, which drops expired blocks.
//
// Failure mode (RFC-0001 section 7): any error fails the invocation, Lambda
// retries the batch twice, then sends it to the dead-letter queue. Traffic is
// never affected, because triage only reads logs after the fact. Retries are
// safe for the verdict log: the object key is derived from the batch, so a
// retry overwrites rather than duplicates. A model failure is not an error:
// it ends in a "watch" verdict (see model.ts).

import { createHash } from "node:crypto";
import { gunzipSync } from "node:zlib";
import type { CloudWatchLogsEvent, Context } from "aws-lambda";
import type { Enforcement } from "./blocking";
import type { Judgement } from "./model";
import { parseWafLog, TriageRequest } from "./request";
import { decide, TriageConfig, Verdict, verdictRecord, VerdictRecord } from "./triage";

export type Deps = {
  config: TriageConfig & { stack: string; sourceHeader?: string; pathPrefix?: string; modelConcurrency?: number };
  now: () => Date;
  /** Add `count` to a source's tally for one minute; returns the new total. */
  countRequests: (source: string, minute: string, count: number) => Promise<number>;
  putVerdicts: (key: string, records: VerdictRecord[]) => Promise<void>;
  emitMetrics: (metrics: Record<string, number>) => void;
  /** The model step for the gray area (model.ts). */
  judge: (req: TriageRequest, signals: string[]) => Promise<Judgement>;
  /** Enforcement for block verdicts (blocking.ts). One result per item. */
  enforce: (items: { source: string; verdict: Verdict }[]) => Promise<(Enforcement | undefined)[]>;
  sweep: () => Promise<{ active: number; changed: boolean }>;
};

type LogsPayload = { messageType: string; logGroup: string; logEvents: { id: string; message: string }[] };
type ScheduledEvent = { source: "aws.events"; "detail-type": string };
export type TriageEvent = CloudWatchLogsEvent | ScheduledEvent;

const minuteOf = (d: Date) => d.toISOString().slice(0, 16); // 2026-12-07T22:41

export function decodeLogsEvent(event: CloudWatchLogsEvent): LogsPayload {
  return JSON.parse(gunzipSync(Buffer.from(event.awslogs.data, "base64")).toString("utf8"));
}

/** Where a batch's verdicts go: partitioned by date and hour, named after the batch. */
export function verdictKey(stack: string, at: Date, eventIds: string[]): string {
  const iso = at.toISOString();
  const batch = createHash("sha256").update(eventIds.join(",")).digest("hex").slice(0, 16);
  return `verdicts/stack=${stack}/date=${iso.slice(0, 10)}/hour=${iso.slice(11, 13)}/${batch}.jsonl`;
}

/**
 * Running per-source, per-minute counts for the burst rule. Totals live in
 * DynamoDB so a burst spread across invocations is still seen; within a batch
 * each request gets its position in the running count.
 */
async function runningCounts(requests: TriageRequest[], deps: Deps): Promise<number[]> {
  const groups = new Map<string, number[]>();
  requests.forEach((r, i) => {
    const key = `${r.source}|${minuteOf(r.time)}`;
    groups.set(key, [...(groups.get(key) ?? []), i]);
  });
  const counts = new Array<number>(requests.length).fill(0);
  await Promise.all(
    [...groups].map(async ([key, indexes]) => {
      const [source, minute] = key.split("|");
      const total = await deps.countRequests(source, minute, indexes.length);
      const before = total - indexes.length;
      indexes.forEach((idx, n) => (counts[idx] = before + n + 1));
    }),
  );
  return counts;
}

/** The objective (RFC-0001 section 7): a verdict within 5 minutes of the request. */
export const OBJECTIVE_SECONDS = 300;

/** Run `fn` over `items` with at most `limit` in flight, keeping order. */
async function mapLimit<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}

const isScheduled = (event: TriageEvent): event is ScheduledEvent => (event as ScheduledEvent).source === "aws.events";

export function makeHandler(deps: Deps) {
  return async (event: TriageEvent, context?: Pick<Context, "functionVersion">) => {
    if (isScheduled(event)) {
      const swept = await deps.sweep();
      deps.emitMetrics({ ActiveBlocks: swept.active });
      return { swept };
    }

    const payload = decodeLogsEvent(event);
    if (payload.messageType !== "DATA_MESSAGE") return { seen: 0, verdicts: 0 };

    const requests = payload.logEvents
      .map((e) => parseWafLog(e.message, deps.config.sourceHeader, deps.config.pathPrefix))
      .filter((r): r is TriageRequest => r !== undefined);
    const counts = await runningCounts(requests, deps);

    // Fixed rules first; the model judges only what they leave unsettled.
    const decided = requests.map((req, i) => ({ req, decision: decide(req, counts[i], deps.config) }));
    const suspicious = decided.filter((d) => d.decision !== undefined);
    const judged: { req: TriageRequest; verdict: Judgement }[] = await mapLimit(suspicious, deps.config.modelConcurrency ?? 4, async ({ req, decision }) => ({
      req,
      verdict: decision!.verdict === "gray" ? await deps.judge(req, decision!.signals) : (decision as Verdict),
    }));

    const enforcement = judged.length ? await deps.enforce(judged.map((j) => ({ source: j.req.source, verdict: j.verdict }))) : [];

    const at = deps.now();
    const version = context?.functionVersion ?? "local";
    const records = judged.map((j, i) => verdictRecord(j.req, j.verdict, at, deps.config.stack, version, enforcement[i]));

    if (records.length > 0) {
      await deps.putVerdicts(verdictKey(deps.config.stack, at, payload.logEvents.map((e) => e.id)), records);
    }

    const count = (pred: (j: (typeof judged)[number], i: number) => boolean) => judged.filter(pred).length;
    deps.emitMetrics({
      RequestsSeen: requests.length,
      Verdicts: records.length,
      RuleVerdicts: count((j) => j.verdict.decidedBy.startsWith("rule:")),
      ModelVerdicts: count((j) => j.verdict.decidedBy === "model"),
      FallbackVerdicts: count((j) => j.verdict.decidedBy.startsWith("fallback")),
      ModelCalls: count((j) => j.verdict.inputTokens !== undefined),
      ModelInputTokens: judged.reduce((n, j) => n + (j.verdict.inputTokens ?? 0), 0),
      ModelOutputTokens: judged.reduce((n, j) => n + (j.verdict.outputTokens ?? 0), 0),
      Blocks: count((_, i) => enforcement[i] === "blocked"),
      // The SLO's good events: verdicts written within the objective.
      VerdictsWithinObjective: records.filter((r) => r.latencyMs <= OBJECTIVE_SECONDS * 1000).length,
      MaxVerdictLatencySeconds: records.length ? Math.max(...records.map((r) => r.latencyMs)) / 1000 : 0,
    });
    return { seen: requests.length, verdicts: records.length };
  };
}
