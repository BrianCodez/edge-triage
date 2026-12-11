import { describe, expect, it } from "vitest";
import { Deps, makeHandler, verdictKey } from "../src/handler";
import type { VerdictRecord } from "../src/triage";
import { logsEvent, wafLine } from "./fixtures/waf";

function fakeDeps(overrides: Partial<Deps> = {}) {
  const tallies = new Map<string, number>();
  const written: { key: string; records: VerdictRecord[] }[] = [];
  const metrics: Record<string, number>[] = [];
  const judged: string[][] = [];
  const enforced: unknown[] = [];
  const deps: Deps = {
    config: { stack: "dev", burstPerMinute: 3, sourceHeader: "x-forwarded-for" },
    now: () => new Date("2026-12-07T22:41:00Z"),
    countRequests: async (source, minute, n) => {
      const key = `${source}|${minute}`;
      tallies.set(key, (tallies.get(key) ?? 0) + n);
      return tallies.get(key)!;
    },
    putVerdicts: async (key, records) => void written.push({ key, records }),
    emitMetrics: (m) => void metrics.push(m),
    judge: async (_req, signals) => {
      judged.push(signals);
      return { verdict: "block", reason: "probing for secrets", decidedBy: "model", signals, inputTokens: 300, outputTokens: 20 };
    },
    enforce: async (items) => {
      enforced.push(...items);
      return items.map((i) => (i.verdict.verdict === "block" ? (i.verdict.decidedBy === "model" ? "strike 1/3" : "blocked") : undefined));
    },
    sweep: async () => ({ active: 2, changed: true }),
    ...overrides,
  };
  return { deps, written, metrics, judged, enforced };
}

describe("handler", () => {
  it("writes one verdict record per suspicious request and none for normal ones", async () => {
    const { deps, written, metrics, judged } = fakeDeps();
    const event = logsEvent([
      wafLine({ uri: "/api/items", source: "198.51.100.1", testId: "good-1" }),
      wafLine({ uri: "/api/items", ua: "sqlmap/1.7", source: "203.0.113.10", testId: "bad-1" }),
      wafLine({ uri: "/api/..%252fetc%252fpasswd", source: "203.0.113.11", testId: "bad-2" }),
      wafLine({ uri: "/.env", source: "203.0.113.12", testId: "gray-1" }),
      "not a waf record",
    ]);

    const result = await makeHandler(deps)(event, { functionVersion: "7" });

    expect(result).toEqual({ seen: 4, verdicts: 3 });
    expect(written).toHaveLength(1);
    const byTest = Object.fromEntries(written[0].records.map((r) => [r.testId, r]));
    expect(Object.keys(byTest).sort()).toEqual(["bad-1", "bad-2", "gray-1"]);
    expect(byTest["bad-1"]).toMatchObject({ verdict: "block", decidedBy: "rule:scanner-user-agent", source: "203.0.113.10", functionVersion: "7", stack: "dev" });
    expect(byTest["bad-2"]).toMatchObject({ verdict: "block", decidedBy: "rule:path-traversal" });
    expect(byTest["gray-1"]).toMatchObject({ verdict: "block", decidedBy: "model", enforcement: "strike 1/3" });
    expect(byTest["bad-1"]).toMatchObject({ enforcement: "blocked" });
    expect(judged).toEqual([["unknown-path", "sensitive-path"]]); // only the gray-area request reached the model
    expect(byTest["bad-1"].latencyMs).toBe(50_000);
    expect(metrics[0]).toEqual({
      RequestsSeen: 4,
      Verdicts: 3,
      RuleVerdicts: 2,
      ModelVerdicts: 1,
      FallbackVerdicts: 0,
      ModelCalls: 1,
      ModelInputTokens: 300,
      ModelOutputTokens: 20,
      Blocks: 2,
      VerdictsWithinObjective: 3,
      MaxVerdictLatencySeconds: 50,
    });
  });

  it("flags a burst once a source passes the limit, across batches", async () => {
    const { deps, written } = fakeDeps();
    const handler = makeHandler(deps);
    const line = (i: number) => wafLine({ uri: "/api/items", source: "203.0.113.50", testId: `burst-${i}` });

    await handler(logsEvent([line(1), line(2)]));
    expect(written).toHaveLength(0); // 2 requests: under the limit of 3

    await handler(logsEvent([line(3), line(4), line(5)]));
    expect(written[0].records.map((r) => r.testId)).toEqual(["burst-4", "burst-5"]);
    expect(written[0].records[0]).toMatchObject({ verdict: "block", decidedBy: "rule:burst" });
  });

  it("uses the same key when a batch is retried, so retries overwrite instead of duplicating", async () => {
    const at = new Date("2026-12-07T22:41:00Z");
    expect(verdictKey("dev", at, ["a", "b"])).toBe(verdictKey("dev", at, ["a", "b"]));
    expect(verdictKey("dev", at, ["a", "b"])).not.toBe(verdictKey("dev", at, ["a", "c"]));
    expect(verdictKey("dev", at, ["a"])).toMatch(/^verdicts\/stack=dev\/date=2026-12-07\/hour=22\/[0-9a-f]{16}\.jsonl$/);
  });

  it("fails the invocation when the verdict log cannot be written, so Lambda retries", async () => {
    const { deps } = fakeDeps({ putVerdicts: async () => Promise.reject(new Error("s3 down")) });
    await expect(makeHandler(deps)(logsEvent([wafLine({ ua: "nikto" })]))).rejects.toThrow("s3 down");
  });

  it("gives no verdict to a normal request logged with the stage name in the path", async () => {
    const { deps, written } = fakeDeps({ config: { stack: "dev", burstPerMinute: 3, sourceHeader: "x-forwarded-for", pathPrefix: "/live" } });
    expect(await makeHandler(deps)(logsEvent([wafLine({ uri: "/live/api/items" }), wafLine({ uri: "/live/" })]))).toEqual({ seen: 2, verdicts: 0 });
    expect(written).toHaveLength(0);
  });

  it("ignores control messages", async () => {
    const { deps, written } = fakeDeps();
    expect(await makeHandler(deps)(logsEvent([], "CONTROL_MESSAGE"))).toEqual({ seen: 0, verdicts: 0 });
    expect(written).toHaveLength(0);
  });

  it("counts a verdict written more than 5 minutes after the request as outside the objective", async () => {
    const { deps, metrics } = fakeDeps();
    await makeHandler(deps)(
      logsEvent([
        wafLine({ ua: "nikto", time: Date.parse("2026-12-07T22:35:59Z") }), // 301 s before now
        wafLine({ ua: "nikto", time: Date.parse("2026-12-07T22:36:00Z") }), // exactly 300 s
      ]),
    );
    expect(metrics[0]).toMatchObject({ Verdicts: 2, VerdictsWithinObjective: 1, MaxVerdictLatencySeconds: 301 });
  });

  it("never sends a request that a fixed rule settles to the model", async () => {
    const { deps, judged } = fakeDeps();
    await makeHandler(deps)(logsEvent([wafLine({ ua: "nikto", uri: "/.env" }), wafLine({ uri: "/api/../../etc/passwd" })]));
    expect(judged).toEqual([]);
  });

  it("runs a sweep on the schedule instead of reading logs", async () => {
    const { deps, metrics } = fakeDeps();
    expect(await makeHandler(deps)({ source: "aws.events", "detail-type": "Scheduled Event" })).toEqual({ swept: { active: 2, changed: true } });
    expect(metrics[0]).toEqual({ ActiveBlocks: 2 });
  });

  it("keeps redacted header values out of the record", async () => {
    const { deps, written } = fakeDeps();
    await makeHandler(deps)(logsEvent([wafLine({ ua: "nikto", args: "card=4111111111111111" })]));
    const record = JSON.stringify(written[0].records[0]);
    expect(record).not.toContain("4111111111111111");
    expect(record).toContain("card=[card]");
    expect(record).not.toContain("REDACTED"); // the authorization header is never copied
  });
});
