// Repository checks for the rules in AGENTS.md, listed in docs/checks.md.
// Each check is a pure function over file contents so it can be unit-tested;
// scripts/checks/index.mts runs them against the repository.

import { createHash } from "node:crypto";
import { failures, type Summary } from "../../evals/score.mts";

export type SourceFile = { path: string; text: string };
export type Violation = { path: string; line: number; message: string };

export type Check = {
  name: string;
  rule: string;
  /** Which files the check reads, as path prefixes or suffixes. */
  appliesTo: (path: string) => boolean;
  run: (files: SourceFile[]) => Violation[];
};

const lines = (f: SourceFile) => f.text.split("\n");

/** AGENTS.md 4: every GitHub Action is pinned to a full commit SHA. */
export const pinnedActions: Check = {
  name: "pinned-actions",
  rule: "AGENTS.md section 4: every GitHub Action is pinned to a full commit SHA",
  appliesTo: (p) => /^\.github\/(workflows\/[^/]+|actions\/.+\/action)\.ya?ml$/.test(p),
  run: (files) =>
    files.flatMap((f) =>
      lines(f).flatMap((text, i) => {
        const m = text.match(/^\s*(?:-\s+)?uses:\s*["']?([^"'\s#]+)/);
        if (!m) return [];
        const ref = m[1];
        if (ref.startsWith("./")) return []; // Local action or reusable workflow in this repository.
        if (/^docker:\/\/[^@]+@sha256:[0-9a-f]{64}$/.test(ref)) return [];
        if (/^[\w.-]+\/[\w./-]+@[0-9a-f]{40}$/.test(ref)) return [];
        return [{ path: f.path, line: i + 1, message: `"${ref}" is not pinned to a full commit SHA` }];
      }),
    ),
};

/** App stacks hold no secrets: none in their committed config. */
export const noAppStackSecrets: Check = {
  name: "no-app-stack-secrets",
  rule: "App stacks hold no secrets (RFC-0001 section 6); secrets go to SSM Parameter Store, read at runtime",
  appliesTo: (p) => /^infra\/app\/Pulumi\.[^/]+\.ya?ml$/.test(p),
  run: (files) =>
    files.flatMap((f) =>
      lines(f).flatMap((text, i) =>
        /^\s*secure:\s/.test(text) ? [{ path: f.path, line: i + 1, message: "encrypted config value in an app stack" }] : [],
      ),
    ),
};

const PROMPT = "triage/src/prompt.ts";
const CASES = "evals/cases.jsonl";
const RESULTS = "evals/results.json";
const sha256 = (text: string) => createHash("sha256").update(text).digest("hex");

/**
 * AGENTS.md 5: a change to the model prompt comes with an updated eval run.
 * evals/results.json records the hashes of the prompt file and the cases it
 * was produced from; both must match the files as they are now, and the
 * recorded run must pass the thresholds in evals/score.ts.
 */
export const evalsCurrent: Check = {
  name: "evals-current",
  rule: "AGENTS.md section 5: a prompt change comes with an updated eval run (npm run eval)",
  appliesTo: (p) => p === PROMPT || p === CASES || p === RESULTS,
  run: (files) => {
    const file = (path: string) => files.find((f) => f.path === path);
    const prompt = file(PROMPT);
    const cases = file(CASES);
    if (!prompt) return [];
    const results = file(RESULTS);
    if (!results) return [{ path: RESULTS, line: 1, message: "missing: run `npm run eval` and commit the results" }];
    let report: { promptSha256?: string; casesSha256?: string; summary?: Summary };
    try {
      report = JSON.parse(results.text);
    } catch {
      return [{ path: RESULTS, line: 1, message: "not valid JSON" }];
    }
    const out: Violation[] = [];
    if (report.promptSha256 !== sha256(prompt.text)) out.push({ path: PROMPT, line: 1, message: "the prompt changed since the last eval run: run `npm run eval` and commit evals/results.json" });
    if (cases && report.casesSha256 !== sha256(cases.text)) out.push({ path: CASES, line: 1, message: "the eval cases changed since the last eval run: run `npm run eval`" });
    if (!report.summary) out.push({ path: RESULTS, line: 1, message: "no summary in the eval results" });
    else for (const why of failures(report.summary)) out.push({ path: RESULTS, line: 1, message: `the recorded eval run fails: ${why}` });
    return out;
  },
};

export const CHECKS: Check[] = [pinnedActions, noAppStackSecrets, evalsCurrent];
