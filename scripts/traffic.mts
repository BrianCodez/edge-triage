// npm run traffic -- --stack dev   a mix of normal and hostile requests, then checks the verdict log
// npm run smoke   -- --stack dev   a short version, run after every dev deploy and every spin-up
//
// Every request carries a synthetic source address from the documentation
// ranges (RFC 5737) in X-Forwarded-For and a test ID header. The script then
// reads the verdict log and checks the claim M3 makes: exactly one verdict for
// each suspicious request WAF let through, and none for normal requests.
// Requests WAF blocked itself (HTTP 403) need no verdict. Fails (exit 1) if a
// verdict is missing, duplicated, or given to a normal request, if no verdict
// came from the model, or if nothing arrives within the timeout (5 minutes:
// the RFC-0001 objective).

import { CloudWatchLogsClient, FilterLogEventsCommand } from "@aws-sdk/client-cloudwatch-logs";
import { GetObjectCommand, ListObjectsV2Command, S3Client } from "@aws-sdk/client-s3";
import { execFileSync } from "node:child_process";
import { randomBytes, randomInt } from "node:crypto";

type Kind = "normal" | "suspicious" | "burst";
type Probe = { kind: Kind; label: string; path: string; method?: string; ua?: string; source: string; body?: string };
type Sent = Probe & { id: string; status: number };

const args = process.argv.slice(2);
const flag = (name: string) => args.includes(`--${name}`);
const option = (name: string) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : undefined;
};

const smoke = flag("smoke");
const stack = option("stack") ?? "dev";
const timeoutSeconds = Number(option("timeout") ?? 300);
const BROWSER = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0";

function stackOutputs(): { apiUrl: string; verdictBucketName: string; wafLogGroupName?: string } {
  const url = option("url");
  const bucket = option("bucket");
  if (url && bucket) return { apiUrl: url, verdictBucketName: bucket, wafLogGroupName: option("waf-log-group") };
  const out = execFileSync("pulumi", ["stack", "output", "--json", "--stack", stack], { cwd: "infra/app", encoding: "utf8" });
  return JSON.parse(out);
}

// Random last octet per run, so a source blocked by an earlier run does not affect this one.
const addr = (net: "198.51.100" | "203.0.113") => `${net}.${randomInt(1, 255)}`;

function probes(): Probe[] {
  const good = (label: string, path: string, method = "GET"): Probe => ({ kind: "normal", label, path, method, ua: BROWSER, source: addr("198.51.100") });
  const bad = (label: string, path: string, extra: Partial<Probe> = {}): Probe => ({ kind: "suspicious", label, path, ua: BROWSER, source: addr("203.0.113"), ...extra });

  // WAF's managed rules block the best-known attacks (sqlmap, path traversal,
  // /.env) before triage sees them. The smoke set keeps one of those to show
  // WAF working, and otherwise sends what gets past WAF: the gray area triage
  // exists for. One is settled by a fixed rule, two go to the model.
  const smokeSet: Probe[] = [
    good("home page", "/"),
    good("list items", "/api/items"),
    good("log in", "/api/login", "POST"),
    bad("sqlmap scan", "/api/items?id=1", { ua: "sqlmap/1.7.2#stable (https://sqlmap.org)" }),
    bad("nuclei scan", "/api/items", { ua: "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)" }),
    bad("probe for git config", "/.git/config"),
    bad("SQL injection in query", "/api/items?q=1%27%20or%20%271%27%3D%271"),
  ];
  if (smoke) return smokeSet;

  const burstSource = addr("203.0.113");
  return [
    ...smokeSet,
    good("health check", "/health"),
    good("one item", "/api/items/42"),
    good("orders", "/api/orders"),
    bad("nikto scan", "/", { ua: "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000001)" }),
    bad("ffuf scan", "/api/FUZZ", { ua: "ffuf/2.1.0" }),
    bad("probe for .env", "/.env"),
    bad("double-encoded traversal", "/api/..%252f..%252fetc%252fpasswd"),
    bad("plain traversal in query", "/api/files?path=../../etc/passwd"),
    bad("encoded traversal", "/api/..%2f..%2fetc%2fpasswd"),
    bad("database dump", "/backup.sql"),
    bad("command injection", "/api/ping?host=127.0.0.1;id"),
    bad("WordPress installer", "/wp-admin/setup-config.php"),
    bad("scripted client", "/api/items", { ua: "python-requests/2.32.3" }),
    bad("unusual method", "/api/items", { method: "PROPFIND" }),
    ...Array.from({ length: 45 }, (_, i): Probe => ({ kind: "burst", label: `burst ${i + 1}`, path: "/api/items", ua: BROWSER, source: burstSource })),
  ];
}

async function send(base: string, run: string, p: Probe, n: number): Promise<Sent> {
  const id = n < 0 ? `${run}-warmup${-n}` : `${run}-${n}`;
  const res = await fetch(`${base.replace(/\/$/, "")}${p.path}`, {
    method: p.method ?? "GET",
    headers: { "user-agent": p.ua ?? BROWSER, "x-forwarded-for": p.source, "x-edge-triage-test-id": id, "content-type": "application/json" },
    body: p.method === "POST" ? JSON.stringify({ user: "demo", password: "not-a-real-password" }) : undefined,
  });
  await res.arrayBuffer();
  return { ...p, id, status: res.status };
}

type Found = { testId: string; verdict: string; decidedBy: string; reason: string; latencyMs: number; enforcement?: string };

async function readVerdicts(s3: S3Client, bucket: string, since: Date, seen: Set<string>, found: Found[]) {
  const days = new Set([since.toISOString().slice(0, 10), new Date().toISOString().slice(0, 10)]);
  for (const day of days) {
    let token: string | undefined;
    do {
      const page = await s3.send(new ListObjectsV2Command({ Bucket: bucket, Prefix: `verdicts/stack=${stack}/date=${day}/`, ContinuationToken: token }));
      for (const obj of page.Contents ?? []) {
        if (!obj.Key || seen.has(obj.Key) || (obj.LastModified && obj.LastModified < since)) continue;
        seen.add(obj.Key);
        const body = await (await s3.send(new GetObjectCommand({ Bucket: bucket, Key: obj.Key }))).Body!.transformToString();
        for (const line of body.split("\n").filter(Boolean)) {
          const r = JSON.parse(line);
          if (r.testId) found.push(r);
        }
      }
      token = page.NextContinuationToken;
    } while (token);
  }
}

/**
 * A firewall that was just created or attached takes a minute or two to start
 * filtering and logging; requests sent before then reach the API but are never
 * logged, so they never get a verdict. Send a harmless request until it shows
 * up in the WAF log group, then start. Found by the first M3 deploy, whose
 * smoke test ran in that gap.
 */
async function waitForWafLogging(base: string, logGroup: string, run: string) {
  const logs = new CloudWatchLogsClient({});
  const started = Date.now();
  for (let attempt = 1; Date.now() - started < 300_000; attempt++) {
    await send(base, run, { kind: "normal", label: "warm-up", path: "/health", source: addr("198.51.100") }, -attempt).catch(() => undefined);
    await new Promise((r) => setTimeout(r, 15_000));
    const found = await logs.send(new FilterLogEventsCommand({ logGroupName: logGroup, startTime: started - 60_000, filterPattern: `"${run}-warmup"`, limit: 1 }));
    if (found.events?.length) {
      console.log(`  WAF is logging (warm-up seen after ${Math.round((Date.now() - started) / 1000)}s)`);
      return;
    }
  }
  throw new Error(`the firewall logged nothing for 5 minutes (log group ${logGroup})`);
}

async function main() {
  const { apiUrl, verdictBucketName, wafLogGroupName } = stackOutputs();
  const run = randomBytes(4).toString("hex");
  if (wafLogGroupName) await waitForWafLogging(apiUrl, wafLogGroupName, run);
  const started = new Date(Date.now() - 60_000); // allow for clock skew between here and S3
  const list = probes();

  console.log(`${smoke ? "Smoke test" : "Traffic"} against ${stack}, run ${run}: sending ${list.length} requests`);
  const sent: Sent[] = [];
  for (const [i, p] of list.entries()) sent.push(await send(apiUrl, run, p, i));

  const wafBlocked = sent.filter((s) => s.status === 403);
  const expected = sent.filter((s) => s.kind === "suspicious" && s.status !== 403);
  const normal = sent.filter((s) => s.kind === "normal");
  const burst = sent.filter((s) => s.kind === "burst");
  console.log(`  WAF blocked ${wafBlocked.length} itself: ${wafBlocked.map((s) => s.label).join(", ") || "none"}`);
  console.log(`  Waiting up to ${timeoutSeconds}s for ${expected.length} verdicts${burst.length ? " plus burst verdicts" : ""}...`);

  const s3 = new S3Client({});
  const seen = new Set<string>();
  const found: Found[] = [];
  const deadline = Date.now() + timeoutSeconds * 1000;
  const mine = () => found.filter((f) => f.testId.startsWith(`${run}-`) && !f.testId.includes("warmup"));
  const done = () => {
    const ids = new Set(mine().map((f) => f.testId));
    return expected.every((e) => ids.has(e.id)) && (burst.length === 0 || burst.some((b) => ids.has(b.id)));
  };
  while (Date.now() < deadline) {
    await readVerdicts(s3, verdictBucketName, started, seen, found);
    if (done()) {
      await new Promise((r) => setTimeout(r, 20_000)); // catch any late duplicates or stray verdicts
      await readVerdicts(s3, verdictBucketName, started, seen, found);
      break;
    }
    await new Promise((r) => setTimeout(r, 10_000));
  }

  const byId = new Map<string, Found[]>();
  for (const f of mine()) byId.set(f.testId, [...(byId.get(f.testId) ?? []), f]);

  console.log("\n  Request                         HTTP  Verdict  Decided by                Enforcement      Reason");
  for (const s of sent.filter((x) => x.kind !== "burst")) {
    const v = byId.get(s.id)?.[0];
    const verdict = v ? v.verdict : s.status === 403 ? "(WAF)" : "-";
    console.log(`  ${s.label.padEnd(31)} ${String(s.status).padEnd(5)} ${verdict.padEnd(8)} ${(v?.decidedBy ?? "").padEnd(25)} ${(v?.enforcement ?? "").padEnd(16)} ${v?.reason ?? ""}`);
  }
  const burstVerdicts = burst.filter((b) => byId.has(b.id));
  if (burst.length) console.log(`  ${`burst of ${burst.length} from one source`.padEnd(31)} ${"".padEnd(5)} ${burstVerdicts.length} verdicts (limit ${burst.length - burstVerdicts.length} allowed before it)`);

  const missing = expected.filter((e) => !byId.has(e.id));
  const duplicates = [...byId].filter(([, v]) => v.length > 1).map(([k]) => k);
  const falsePositives = normal.filter((n) => byId.has(n.id));
  const latencies = mine().map((f) => f.latencyMs / 1000);
  if (latencies.length) console.log(`\n  Verdict latency: ${Math.min(...latencies).toFixed(0)}s to ${Math.max(...latencies).toFixed(0)}s after the request (objective: 300s)`);

  // The model step works end to end: at least one gray-area request was judged by the model.
  const modelVerdicts = mine().filter((f) => f.decidedBy === "model");
  const fallbacks = mine().filter((f) => f.decidedBy.startsWith("fallback"));
  console.log(`  Model verdicts: ${modelVerdicts.length}; fallbacks: ${fallbacks.length}${fallbacks.length ? ` (${[...new Set(fallbacks.map((f) => f.decidedBy))].join(", ")})` : ""}`);

  const problems = [
    missing.length && `missing verdicts: ${missing.map((m) => m.label).join(", ")}`,
    expected.length > 0 && modelVerdicts.length === 0 && "no verdict came from the model",
    duplicates.length && `duplicate verdicts: ${duplicates.join(", ")}`,
    falsePositives.length && `verdicts for normal requests: ${falsePositives.map((f) => f.label).join(", ")}`,
    burst.length && burstVerdicts.length === 0 && "no burst verdicts",
  ].filter(Boolean);
  if (problems.length) {
    console.error(`\nFAIL: ${problems.join("; ")}`);
    process.exit(1);
  }
  console.log(`\nPASS: ${expected.length} suspicious requests got past WAF and each has exactly one verdict; ${normal.length} normal requests have none.`);
}

await main();
