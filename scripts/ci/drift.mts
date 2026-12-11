// node scripts/ci/drift.mts <stack>
//
// The nightly drift check (RFC-0001 section 5). Refreshes Pulumi's view of
// AWS with the read-only preview role and asks whether the code would change
// anything. If it would, something changed AWS outside the pipeline: an
// issue labelled `drift` is opened (or updated) with the diff. When a later
// check is clean, the open issue is closed with a note.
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

const result = spawnSync(
  "pulumi",
  ["preview", "--stack", stack, "--refresh", "--expect-no-changes", "--diff", "--non-interactive", "--color", "never", "--suppress-progress"],
  { cwd: "infra/app", encoding: "utf8", maxBuffer: 64 * 1024 * 1024 },
);
const output = maskAccountIds(`${result.stdout ?? ""}${result.stderr ?? ""}`, accountId);
process.stdout.write(output);

const drifted = result.status !== 0 && /no changes were expected but changes were proposed/.test(output);
const broken = result.status !== 0 && !drifted;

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
  console.log(`\nNo drift: AWS matches the code for ${stack}.`);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `### ✅ No drift in \`${stack}\`\n`);
  if (existing) {
    gh("issue", "close", String(existing), "--comment", `The drift check in ${runUrl} found \`${stack}\` matching the code again. Closing.`);
    console.log(`Closed drift issue #${existing}.`);
  }
  process.exit(0);
}

const changes = output.match(/^Resources:\n((?:\s{4}.+\n?)+)/m)?.[1].trim().split("\n").map((l) => l.trim()).join(", ") ?? "see the diff";
const diff = output.length > 50_000 ? `${output.slice(0, 50_000)}\n... (truncated; see the run log)` : output;
const body = [
  `The nightly drift check found that AWS no longer matches the code for the \`${stack}\` stack: **${changes}**.`,
  "",
  "Something changed AWS outside the pipeline. Nothing in AWS is changed by this check, and the next deploy would put AWS back to what the code says.",
  "",
  "**What to do:** find out who or what made the change (CloudTrail). If it was wanted, put it in the code through a pull request. If not, run a deploy (or merge any pull request) to undo it.",
  "",
  `Found by ${runUrl}.`,
  "",
  "<details><summary>Diff (account ID masked)</summary>",
  "",
  "```",
  diff.trim(),
  "```",
  "</details>",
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
