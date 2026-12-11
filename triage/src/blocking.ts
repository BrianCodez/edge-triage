// Automatic blocking (RFC-0001 section 6, decision 4). A block verdict puts
// its source on the WAF block list only when:
//   - a fixed rule decided it, or the model has said "block" for the same
//     source `strikesToBlock` times within `strikeWindowMinutes`;
//   - the source is not on the allow list;
//   - the source is an IPv4 address (the block list is IPv4).
// Every block expires after `blockMinutes`, and the list holds at most
// `maxBlocked` entries, newest first. DynamoDB holds the truth (each block and
// its expiry); the WAF IP set is rebuilt from it, so the two cannot disagree
// for longer than one sweep.
import { isIPv4 } from "node:net";
import type { Verdict } from "./triage";

export type BlockConfig = {
  allowList: string[];
  strikesToBlock: number;
  strikeWindowMinutes: number;
  blockMinutes: number;
  maxBlocked: number;
};

export type ActiveBlock = { source: string; expiresAt: number };

export type BlockStore = {
  /** Add one strike for a source in the window starting at `windowStart`; returns the window's total. */
  addStrike: (source: string, windowStart: number, expiresAt: number) => Promise<number>;
  putBlock: (source: string, expiresAt: number, reason: string) => Promise<void>;
  /** Blocks whose expiry (epoch seconds) is after `now`. */
  activeBlocks: (now: number) => Promise<ActiveBlock[]>;
};

export type BlockList = {
  /** Make the WAF IP set hold exactly these /32 addresses. Returns true if it changed. */
  replace: (addresses: string[]) => Promise<boolean>;
};

export type Enforcement = "blocked" | "allow-listed" | "not-blockable" | "block-list-full" | `strike ${number}/${number}`;

const ipToInt = (ip: string) => ip.split(".").reduce((n, o) => (n << 8) + Number(o), 0) >>> 0;

/** IPv4 address or CIDR membership. Entries that are not IPv4 are ignored. */
export function inAllowList(ip: string, allowList: string[]): boolean {
  if (!isIPv4(ip)) return false;
  return allowList.some((entry) => {
    const [base, bitsText] = entry.trim().split("/");
    if (!isIPv4(base)) return false;
    const bits = bitsText === undefined ? 32 : Number(bitsText);
    if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    return (ipToInt(ip) & mask) === (ipToInt(base) & mask);
  });
}

export function makeEnforcer(deps: { store: BlockStore; blockList: BlockList; config: BlockConfig; now: () => Date }) {
  const { store, blockList, config } = deps;
  const seconds = () => Math.floor(deps.now().getTime() / 1000);

  /** Rebuild the WAF IP set from the active blocks: newest first, capped. */
  async function reconcile(): Promise<{ listed: Set<string>; changed: boolean; active: number }> {
    const now = seconds();
    const active = (await store.activeBlocks(now)).sort((a, b) => b.expiresAt - a.expiresAt);
    const listed = new Set(active.slice(0, config.maxBlocked).map((b) => b.source));
    const changed = await blockList.replace([...listed].sort().map((ip) => `${ip}/32`));
    return { listed, changed, active: active.length };
  }

  /** Decide and apply enforcement for each block verdict. Returns one result per input, in order. */
  async function enforce(items: { source: string; verdict: Verdict }[]): Promise<(Enforcement | undefined)[]> {
    const now = seconds();
    const windowSeconds = config.strikeWindowMinutes * 60;
    const windowStart = now - (now % windowSeconds);
    const results: (Enforcement | undefined)[] = [];
    const newBlocks = new Map<string, string>();

    for (const { source, verdict } of items) {
      if (verdict.verdict !== "block") {
        results.push(undefined);
      } else if (inAllowList(source, config.allowList)) {
        results.push("allow-listed");
      } else if (!isIPv4(source)) {
        results.push("not-blockable");
      } else if (verdict.decidedBy.startsWith("rule:")) {
        newBlocks.set(source, verdict.reason);
        results.push("blocked");
      } else {
        const strikes = await store.addStrike(source, windowStart, windowStart + windowSeconds);
        if (strikes >= config.strikesToBlock) {
          newBlocks.set(source, `${config.strikesToBlock} model block verdicts within ${config.strikeWindowMinutes} minutes`);
          results.push("blocked");
        } else {
          results.push(`strike ${strikes}/${config.strikesToBlock}`);
        }
      }
    }

    if (newBlocks.size === 0) return results;
    const expiresAt = now + config.blockMinutes * 60;
    await Promise.all([...newBlocks].map(([source, reason]) => store.putBlock(source, expiresAt, reason)));
    const { listed } = await reconcile();
    return results.map((r, i) => (r === "blocked" && !listed.has(items[i].source) ? "block-list-full" : r));
  }

  /** Scheduled: drop expired blocks from the WAF IP set. */
  async function sweep() {
    const { changed, active } = await reconcile();
    return { active, changed };
  }

  return { enforce, sweep };
}
