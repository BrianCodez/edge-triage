import { describe, expect, it } from "vitest";
import { ActiveBlock, BlockConfig, inAllowList, makeEnforcer } from "../src/blocking";
import type { Verdict } from "../src/triage";

const config: BlockConfig = { allowList: ["192.0.2.0/28", "198.51.100.7"], strikesToBlock: 3, strikeWindowMinutes: 15, blockMinutes: 60, maxBlocked: 2 };
const rule: Verdict = { verdict: "block", reason: "scanner user agent: sqlmap", decidedBy: "rule:scanner-user-agent", signals: [] };
const model: Verdict = { verdict: "block", reason: "probing for secrets", decidedBy: "model", signals: ["sensitive-path"] };
const watch: Verdict = { verdict: "watch", reason: "odd", decidedBy: "model", signals: ["unknown-path"] };

function setup(start = "2026-12-10T22:00:00Z") {
  let clock = new Date(start);
  const strikes = new Map<string, number>();
  const blocks = new Map<string, ActiveBlock>();
  let ipSet: string[] = [];
  const enforcer = makeEnforcer({
    config,
    now: () => clock,
    store: {
      addStrike: async (source, windowStart) => {
        const k = `${source}#${windowStart}`;
        strikes.set(k, (strikes.get(k) ?? 0) + 1);
        return strikes.get(k)!;
      },
      putBlock: async (source, expiresAt) => void blocks.set(source, { source, expiresAt }),
      activeBlocks: async (now) => [...blocks.values()].filter((b) => b.expiresAt > now),
    },
    blockList: {
      replace: async (addresses) => {
        const changed = addresses.join() !== ipSet.join();
        ipSet = addresses;
        return changed;
      },
    },
  });
  return { enforcer, ipSet: () => ipSet, advance: (minutes: number) => (clock = new Date(clock.getTime() + minutes * 60_000)) };
}

describe("allow list", () => {
  it("matches single addresses and CIDR ranges", () => {
    expect(inAllowList("192.0.2.5", config.allowList)).toBe(true);
    expect(inAllowList("192.0.2.16", config.allowList)).toBe(false);
    expect(inAllowList("198.51.100.7", config.allowList)).toBe(true);
    expect(inAllowList("198.51.100.8", config.allowList)).toBe(false);
    expect(inAllowList("2001:db8::1", config.allowList)).toBe(false);
  });
});

describe("enforcement", () => {
  it("blocks at once on a fixed-rule verdict", async () => {
    const { enforcer, ipSet } = setup();
    expect(await enforcer.enforce([{ source: "203.0.113.10", verdict: rule }])).toEqual(["blocked"]);
    expect(ipSet()).toEqual(["203.0.113.10/32"]);
  });

  it("needs three model block verdicts for the same source within the window", async () => {
    const { enforcer, ipSet } = setup();
    expect(await enforcer.enforce([{ source: "203.0.113.20", verdict: model }])).toEqual(["strike 1/3"]);
    expect(await enforcer.enforce([{ source: "203.0.113.20", verdict: model }, { source: "203.0.113.21", verdict: model }])).toEqual(["strike 2/3", "strike 1/3"]);
    expect(ipSet()).toEqual([]);
    expect(await enforcer.enforce([{ source: "203.0.113.20", verdict: model }])).toEqual(["blocked"]);
    expect(ipSet()).toEqual(["203.0.113.20/32"]);
  });

  it("starts the strike count again in a new window", async () => {
    const { enforcer, advance } = setup("2026-12-10T22:13:00Z");
    await enforcer.enforce([{ source: "203.0.113.30", verdict: model }, { source: "203.0.113.30", verdict: model }]);
    advance(3); // 22:16, a new 15-minute window
    expect(await enforcer.enforce([{ source: "203.0.113.30", verdict: model }])).toEqual(["strike 1/3"]);
  });

  it("never blocks the allow list, an IPv6 source, or on a watch verdict", async () => {
    const { enforcer, ipSet } = setup();
    expect(
      await enforcer.enforce([
        { source: "192.0.2.3", verdict: rule },
        { source: "2001:db8::1", verdict: rule },
        { source: "203.0.113.40", verdict: watch },
      ]),
    ).toEqual(["allow-listed", "not-blockable", undefined]);
    expect(ipSet()).toEqual([]);
  });

  it("caps the block list, keeping the newest", async () => {
    const { enforcer, ipSet, advance } = setup();
    await enforcer.enforce([{ source: "203.0.113.1", verdict: rule }]);
    advance(1);
    await enforcer.enforce([{ source: "203.0.113.2", verdict: rule }]);
    advance(1);
    expect(await enforcer.enforce([{ source: "203.0.113.3", verdict: rule }])).toEqual(["blocked"]);
    expect(ipSet()).toEqual(["203.0.113.2/32", "203.0.113.3/32"]);
  });

  it("drops expired blocks on the sweep", async () => {
    const { enforcer, ipSet, advance } = setup();
    await enforcer.enforce([{ source: "203.0.113.50", verdict: rule }]);
    advance(59);
    expect(await enforcer.sweep()).toEqual({ active: 1, changed: false });
    advance(2);
    expect(await enforcer.sweep()).toEqual({ active: 0, changed: true });
    expect(ipSet()).toEqual([]);
  });
});
