// npm run rollout -- --stack dev
//
// The safe release (RFC-0001 section 5, decision 5). Runs after every
// `pulumi up`, which publishes a new triage version but leaves the `live`
// alias on the old one. This script:
//
//   1. gives the new version 10% of invocations through the alias;
//   2. bakes: sends synthetic WAF log batches through the alias for a few
//      minutes, and watches both the answers and the new version's error
//      alarm;
//   3. promotes the new version to 100% if it stayed healthy and handled
//      enough invocations to judge, or rolls back to the old version and
//      exits 1 if not. A failed rollout fails the deploy job, so production
//      is never offered a release that failed in dev.
//
// Synthetic batches hold normal requests and one path-traversal request from
// an allow-listed address, so they exercise parsing, the rules, the state
// table and the verdict log without calling the model or blocking anyone.

import { CloudWatchClient, DescribeAlarmsCommand } from "@aws-sdk/client-cloudwatch";
import { GetAliasCommand, InvokeCommand, LambdaClient, UpdateAliasCommand } from "@aws-sdk/client-lambda";
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { appendFileSync } from "node:fs";
import { gzipSync } from "node:zlib";

const args = process.argv.slice(2);
const option = (name: string, fallback?: string) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : fallback;
};
const stack = option("stack", "dev")!;
const weight = Number(option("weight", "0.1"));
const bakeSeconds = Number(option("bake", "180"));
const minCanaryInvocations = Number(option("min-canary", "5"));
const maxSeconds = Number(option("max", "600"));
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

type Outputs = { triageFunctionName: string; triageAlias: string; triageVersion: string; canaryAlarmName: string };
const outputs: Outputs = JSON.parse(execFileSync("pulumi", ["stack", "output", "--json", "--stack", stack], { cwd: "infra/app", encoding: "utf8" }));
const { triageFunctionName: fn, triageAlias: alias, triageVersion: candidate, canaryAlarmName: alarm } = outputs;

const lambda = new LambdaClient({});
const cloudwatch = new CloudWatchClient({});
const run = randomBytes(4).toString("hex");
let restoreTo: string | undefined; // Set while the alias is split, so a crash still puts it back.

function syntheticBatch(n: number) {
  const now = Date.now();
  const record = (uri: string, source: string) =>
    JSON.stringify({
      timestamp: now,
      action: "ALLOW",
      httpRequest: {
        clientIp: source,
        country: "US",
        uri,
        args: "",
        httpMethod: "GET",
        requestId: `rollout-${run}-${n}-${uri.length}`,
        headers: [
          { name: "User-Agent", value: "edge-triage-rollout/1.0 (synthetic)" },
          { name: "X-Forwarded-For", value: source },
          { name: "x-edge-triage-test-id", value: `rollout-${run}-${n}` },
        ],
      },
      labels: [],
    });
  // A different normal source per batch, so the burst rule never fires on synthetic traffic.
  const normal = `198.51.100.${20 + (n % 200)}`;
  const lines = [record("/api/items", normal), record("/health", normal), record("/api/..%2f..%2fetc%2fpasswd", "192.0.2.10")];
  const payload = { messageType: "DATA_MESSAGE", owner: "synthetic", logGroup: "rollout", logStream: run, subscriptionFilters: ["rollout"], logEvents: lines.map((message, i) => ({ id: `${run}-${n}-${i}`, timestamp: now, message })) };
  return JSON.stringify({ awslogs: { data: gzipSync(Buffer.from(JSON.stringify(payload))).toString("base64") } });
}

/**
 * The canary alarm's state, counting ALARM only if it was set after the
 * deploy pointed the alarm at this version. CloudWatch keeps an alarm's state
 * when its dimensions change, and a version with no data yet never moves it.
 * Found the night of the rollback drill: the healthy release after the broken
 * one was rolled back at 0 seconds on the broken one's leftover ALARM.
 */
async function alarmState() {
  const res = await cloudwatch.send(new DescribeAlarmsCommand({ AlarmNames: [alarm] }));
  const a = res.MetricAlarms?.[0];
  const state = a?.StateValue ?? "UNKNOWN";
  const stale = state === "ALARM" && a?.StateUpdatedTimestamp && a?.AlarmConfigurationUpdatedTimestamp && a.StateUpdatedTimestamp < a.AlarmConfigurationUpdatedTimestamp;
  return stale ? "OK (earlier ALARM was for a previous version)" : state;
}

const setAlias = (version: string, weights: Record<string, number> = {}) =>
  lambda.send(new UpdateAliasCommand({ FunctionName: fn, Name: alias, FunctionVersion: version, RoutingConfig: { AdditionalVersionWeights: weights } }));

function summary(lines: string[]) {
  console.log(lines.join("\n"));
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, lines.join("\n") + "\n");
}

async function main() {
  const current = await lambda.send(new GetAliasCommand({ FunctionName: fn, Name: alias }));
  const stable = current.FunctionVersion!;
  if (stable === candidate) {
    summary([`### Rollout (${stack})`, "", `\`${alias}\` already runs version ${candidate}. Nothing to roll out.`]);
    return;
  }

  console.log(`Rollout on ${stack}: version ${candidate} gets ${weight * 100}% of ${fn}:${alias}; version ${stable} keeps the rest.`);
  await setAlias(stable, { [candidate]: weight });
  restoreTo = stable;

  const started = Date.now();
  const seen: Record<string, { ok: number; failed: number }> = { [stable]: { ok: 0, failed: 0 }, [candidate]: { ok: 0, failed: 0 } };
  let failure: string | undefined;
  let lastAlarm = "";
  let lastAlarmCheck = 0;
  let n = 0;

  while (true) {
    const elapsed = (Date.now() - started) / 1000;
    const canary = seen[candidate];
    if (elapsed >= bakeSeconds && canary.ok + canary.failed >= minCanaryInvocations) break;
    if (elapsed >= maxSeconds) {
      failure = `only ${canary.ok + canary.failed} invocations reached version ${candidate} in ${maxSeconds}s; not enough evidence to promote`;
      break;
    }

    const res = await lambda.send(new InvokeCommand({ FunctionName: fn, Qualifier: alias, Payload: Buffer.from(syntheticBatch(n++)) }));
    const version = res.ExecutedVersion ?? "?";
    seen[version] ??= { ok: 0, failed: 0 };
    if (res.FunctionError) {
      seen[version].failed++;
      const detail = res.Payload ? Buffer.from(res.Payload).toString("utf8").slice(0, 200) : "";
      console.log(`  ${elapsed.toFixed(0).padStart(4)}s  version ${version} FAILED: ${detail}`);
      if (version === candidate) {
        failure = `version ${candidate} failed a synthetic batch: ${detail}`;
        break;
      }
    } else {
      seen[version].ok++;
    }

    if (Date.now() - lastAlarmCheck > 15_000) {
      lastAlarmCheck = Date.now();
      lastAlarm = await alarmState();
      console.log(`  ${elapsed.toFixed(0).padStart(4)}s  canary ${seen[candidate].ok} ok / ${seen[candidate].failed} failed; stable ${seen[stable].ok} ok; alarm ${alarm}: ${lastAlarm}`);
      if (lastAlarm === "ALARM") {
        failure = `alarm ${alarm} is in ALARM (errors in version ${candidate}, including real traffic)`;
        break;
      }
    }
    await pause(2000);
  }

  if (!failure) {
    lastAlarm = await alarmState();
    if (lastAlarm === "ALARM") failure = `alarm ${alarm} is in ALARM at the end of the bake`;
  }

  const table = [
    "| Version | Role | Invocations | Failed |",
    "|---|---|---|---|",
    `| ${stable} | stable | ${seen[stable].ok + seen[stable].failed} | ${seen[stable].failed} |`,
    `| ${candidate} | candidate (${weight * 100}%) | ${seen[candidate].ok + seen[candidate].failed} | ${seen[candidate].failed} |`,
  ];
  const took = `${Math.round((Date.now() - started) / 1000)}s`;

  if (failure) {
    await setAlias(stable);
    summary([`### Rollout (${stack}): rolled back`, "", `**Rolled back to version ${stable}** after ${took}: ${failure}.`, "", ...table, "", `Alarm \`${alarm}\`: ${lastAlarm || "not checked"}.`]);
    process.exit(1);
  }
  await setAlias(candidate);
  summary([`### Rollout (${stack}): promoted`, "", `**Version ${candidate} promoted to 100%** after a ${took} bake at ${weight * 100}%.`, "", ...table, "", `Alarm \`${alarm}\`: ${lastAlarm}.`]);
}

main().catch(async (err) => {
  console.error(err);
  if (restoreTo) {
    await setAlias(restoreTo).catch((e) => console.error(`could not restore ${alias} to version ${restoreTo}:`, e));
    console.error(`Rolled ${alias} back to version ${restoreTo} after the error.`);
  }
  process.exit(1);
});
