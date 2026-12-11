// node scripts/ci/preview.mts <stack>
//
// Runs `pulumi preview` for an app stack, with the policy pack, and reports it:
//   - masks the AWS account ID (comments are public; GitHub only masks logs)
//   - fails if the preview shows any secret value, because app stacks must
//     hold no secrets (docs/checks.md, "no secrets in app stacks")
//   - writes the result to the job summary and, on a pull request, creates or
//     updates one comment per stack
//
// Exits non-zero if the preview fails or a secret is found.

import { execFileSync, spawnSync } from "node:child_process";
import { appendFileSync } from "node:fs";
import { maskAccountIds } from "../lib/mask.mts";

const STACKS = ["dev", "production"];
const MAX_COMMENT_CHARS = 60_000;

const stack = process.argv[2] ?? "";
if (!STACKS.includes(stack)) {
  console.error(`usage: preview.mts <${STACKS.join("|")}>`);
  process.exit(2);
}

function accountId(): string | undefined {
  try {
    return execFileSync("aws", ["sts", "get-caller-identity", "--query", "Account", "--output", "text"], { encoding: "utf8" }).trim();
  } catch {
    return undefined;
  }
}

async function upsertComment(body: string, marker: string) {
  const { GITHUB_TOKEN: token, GITHUB_REPOSITORY: repo, PR_NUMBER: pr } = process.env;
  if (!token || !repo || !pr) return;
  const api = `https://api.github.com/repos/${repo}`;
  const headers = { Authorization: `Bearer ${token}`, Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28" };
  const list = await fetch(`${api}/issues/${pr}/comments?per_page=100`, { headers });
  if (!list.ok) throw new Error(`listing comments failed: ${list.status}`);
  const existing = ((await list.json()) as any[]).find((c) => c.user?.type === "Bot" && String(c.body).includes(marker));
  const res = existing
    ? await fetch(`${api}/issues/comments/${existing.id}`, { method: "PATCH", headers, body: JSON.stringify({ body }) })
    : await fetch(`${api}/issues/${pr}/comments`, { method: "POST", headers, body: JSON.stringify({ body }) });
  if (!res.ok) throw new Error(`writing comment failed: ${res.status}`);
}

async function main() {
  const result = spawnSync(
    "pulumi",
    ["preview", "--stack", stack, "--diff", "--policy-pack", "../../policy", "--non-interactive", "--color", "never", "--suppress-progress"],
    { cwd: "infra/app", encoding: "utf8", maxBuffer: 64 * 1024 * 1024 },
  );
  const output = maskAccountIds(`${result.stdout ?? ""}${result.stderr ?? ""}`, accountId());
  process.stdout.write(output);

  const previewOk = result.status === 0;
  const hasSecret = output.includes("[secret]");
  const ok = previewOk && !hasSecret;

  const counts = output.match(/^Resources:\n((?:\s{4}.+\n?)+)/m)?.[1].trim().split("\n").map((l) => l.trim()).join(", ") ?? "no resource summary";
  const policyViolation = /mandatory/.test(output) && !previewOk;
  const problems = [
    policyViolation && "A mandatory policy failed. The change breaks a guardrail in policy/ (see Policies in the output below).",
    !previewOk && !policyViolation && "The preview failed. See the full output below.",
    hasSecret && "The preview contains a secret value. App stacks must hold no secrets; put them in SSM Parameter Store and read them at runtime (docs/checks.md).",
  ].filter(Boolean);
  const marker = `<!-- pulumi-preview:${stack} -->`;
  const shown = output.length > MAX_COMMENT_CHARS ? `${output.slice(0, MAX_COMMENT_CHARS)}\n... (truncated; see the job log)` : output;
  const body = [
    marker,
    `### ${ok ? "✅" : "❌"} Pulumi preview: \`${stack}\``,
    `**${counts}**`,
    ...problems.map((p) => `> ${p}`),
    "",
    "<details><summary>Full preview</summary>",
    "",
    "```",
    shown.trim(),
    "```",
    "</details>",
    "",
    `<sub>Read-only preview role · commit ${(process.env.GITHUB_SHA ?? "local").slice(0, 7)} · account ID masked</sub>`,
  ].join("\n");

  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${body}\n`);
  await upsertComment(body, marker);

  for (const p of problems) console.error(`::error::${p}`);
  process.exit(ok ? 0 : 1);
}

await main();
