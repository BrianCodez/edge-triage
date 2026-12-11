// node scripts/ci/drift.mts <stack>
//
// The nightly drift check (RFC-0001 section 5). With the read-only preview
// role, compares what is in AWS with what Pulumi last applied. Any difference
// means something changed AWS outside the pipeline: an issue labelled `drift`
// is opened (or updated) with each difference. When a later check is clean,
// the open issue is closed with a note.
//
// Exit codes: 0 clean, 1 drift found (issue opened), 2 the check itself failed.

import { execFileSync, spawnSync } from "node:child_process";
import { appendFileSync } from "node:fs";
import { maskAccountIds } from "../lib/mask.mts";

const stack = process.argv[2] ?? "";
if (!["dev", "production"].includes(stack)) {
  console.error("usage: drift.mts <dev|production>");
  process.exit(2);
}

const accountId = (() => {
  try {
    return execFileSync("aws", ["sts", "get-caller-identity", "--query", "Account", "--output", "text"], { encoding: "utf8" }).trim();
  } catch {
    return undefined;
  }
})();

const gh = (...args: string[]) => execFileSync("gh", args, { encoding: "utf8" }).trim();
const title = `Drift: ${stack} no longer matches the code`;
const runUrl = process.env.GITHUB_RUN_ID ? `${process.env.GITHUB_SERVER_URL}/${process.env.GITHUB_REPOSITORY}/actions/runs/${process.env.GITHUB_RUN_ID}` : "a local run";

// Drift means AWS differs from what Pulumi last applied, so this compares AWS
// with the stack's state (`refresh --preview-only`), not with the code. A
// stack whose newest code is not deployed yet (production waiting for its
// approval) is not drifted. Refresh honours ignoreChanges, so the alias
// version and block-list addresses the system changes at runtime are not
// reported. The first version compared with the code, and flagged undeployed
// work in production as drift.
const result = spawnSync("pulumi", ["refresh", "--preview-only", "--stack", stack, "--json", "--non-interactive"], {
  cwd: "infra/app",
  encoding: "utf8",
  maxBuffer: 64 * 1024 * 1024,
});

type Step = { op: string; urn: string; detailedDiff?: Record<string, unknown>; oldState?: { type?: string; inputs?: Record<string, unknown>; outputs?: Record<string, unknown> }; newState?: { outputs?: Record<string, unknown> } };
let report: { steps?: Step[]; changeSummary?: Record<string, number> } | undefined;
try {
  report = JSON.parse(result.stdout);
} catch {
  report = undefined;
}

const changed = (report?.steps ?? []).filter((s) => !["same", "refresh"].includes(s.op));
const show = (v: unknown) => maskAccountIds(JSON.stringify(v) ?? "(none)", accountId).slice(0, 300);
const lines = changed.flatMap((s) => {
  const name = s.urn.split("::").pop();
  const type = s.urn.split("::")[2] ?? s.oldState?.type ?? "";
  const props = Object.keys(s.detailedDiff ?? {});
  if (props.length === 0) return [`- \`${name}\` (${type}): ${s.op}`];
  return props.map((p) => {
    const top = p.split(".")[0].replace(/\[.*$/, "");
    return `- \`${name}\` (${type}) \`${p}\`: code last applied ${show(s.oldState?.inputs && top in s.oldState.inputs ? s.oldState.inputs[top] : (s.oldState?.outputs?.[top] ?? null))}, AWS now has ${show(s.newState?.outputs?.[top])}`;
  });
});
const output = lines.join("\n");
console.log(output || "(no differences)");

const drifted = result.status === 0 && report !== undefined && changed.length > 0;
const broken = result.status !== 0 || report === undefined;
if (broken) console.error(maskAccountIds(result.stderr ?? "", accountId));

const existing = (() => {
  if (!process.env.GITHUB_TOKEN) return undefined;
  const found = JSON.parse(gh("issue", "list", "--label", "drift", "--state", "open", "--search", `"${title}" in:title`, "--json", "number,title"));
  return (found as { number: number; title: string }[]).find((i) => i.title === title)?.number;
})();

if (broken) {
  console.error("::error::The drift check could not run. See the output above.");
  process.exit(2);
}

if (!drifted) {
  console.log(`\nNo drift: AWS matches what Pulumi last applied to ${stack}.`);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `### ✅ No drift in \`${stack}\`\n`);
  if (existing) {
    gh("issue", "close", String(existing), "--comment", `The drift check in ${runUrl} found \`${stack}\` matching the code again. Closing.`);
    console.log(`Closed drift issue #${existing}.`);
  }
  process.exit(0);
}

const changes = `${changed.length} resource(s) changed outside the pipeline`;
const body = [
  `The nightly drift check found that AWS no longer matches the code for the \`${stack}\` stack: **${changes}**.`,
  "",
  "Something changed AWS outside the pipeline. Nothing in AWS is changed by this check, and the next deploy would put AWS back to what the code says.",
  "",
  "**What to do:** find out who or what made the change (CloudTrail). If it was wanted, put it in the code through a pull request. If not, run a deploy (or merge any pull request) to undo it.",
  "",
  `Found by ${runUrl}.`,
  "",
  "**Differences** (account ID masked):",
  "",
  output.slice(0, 50_000),
].join("\n");

if (process.env.GITHUB_TOKEN) {
  if (existing) {
    gh("issue", "comment", String(existing), "--body", body);
    console.log(`\nDrift found; updated issue #${existing}.`);
  } else {
    const url = gh("issue", "create", "--title", title, "--label", "drift", "--body", body);
    console.log(`\nDrift found; opened ${url}.`);
  }
}
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `### ⚠️ Drift in \`${stack}\`: ${changes}\n`);
console.error(`::warning::Drift in ${stack}: ${changes}`);
process.exit(1);
