// Lambda entry point. CloudWatch Logs hands over a gzipped batch of WAF log
// records; each suspicious request gets one verdict record in the verdict log.
//
// Failure mode (RFC-0001 section 7): any error fails the invocation, Lambda
// retries the batch twice, then sends it to the dead-letter queue. Traffic is
// never affected, because triage only reads logs after the fact. Retries are
// safe for the verdict log: the object key is derived from the batch, so a
// retry overwrites rather than duplicates.

import { createHash } from "node:crypto";
import { gunzipSync } from "node:zlib";
import type { CloudWatchLogsEvent, Context } from "aws-lambda";
import { parseWafLog, TriageRequest } from "./request";
import { decide, TriageConfig, verdictRecord, VerdictRecord } from "./triage";

export type Deps = {
  config: TriageConfig & { stack: string; sourceHeader?: string; pathPrefix?: string };
  now: () => Date;
  /** Add `count` to a source's tally for one minute; returns the new total. */
  countRequests: (source: string, minute: string, count: number) => Promise<number>;
  putVerdicts: (key: string, records: VerdictRecord[]) => Promise<void>;
  emitMetrics: (metrics: Record<string, number>) => void;
};

type LogsPayload = { messageType: string; logGroup: string; logEvents: { id: string; message: string }[] };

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

export function makeHandler(deps: Deps) {
  return async (event: CloudWatchLogsEvent, context?: Pick<Context, "functionVersion">) => {
    const payload = decodeLogsEvent(event);
    if (payload.messageType !== "DATA_MESSAGE") return { seen: 0, verdicts: 0 };

    const requests = payload.logEvents
      .map((e) => parseWafLog(e.message, deps.config.sourceHeader, deps.config.pathPrefix))
      .filter((r): r is TriageRequest => r !== undefined);
    const counts = await runningCounts(requests, deps);

    const at = deps.now();
    const version = context?.functionVersion ?? "local";
    const records: VerdictRecord[] = [];
    requests.forEach((req, i) => {
      const v = decide(req, counts[i], deps.config);
      if (v) records.push(verdictRecord(req, v, at, deps.config.stack, version));
    });

    if (records.length > 0) {
      await deps.putVerdicts(verdictKey(deps.config.stack, at, payload.logEvents.map((e) => e.id)), records);
    }

    deps.emitMetrics({
      RequestsSeen: requests.length,
      Verdicts: records.length,
      MaxVerdictLatencySeconds: records.length ? Math.max(...records.map((r) => r.latencyMs)) / 1000 : 0,
    });
    return { seen: requests.length, verdicts: records.length };
  };
}
