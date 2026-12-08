// Repository checks for the rules in AGENTS.md, listed in docs/checks.md.
// Each check is a pure function over file contents so it can be unit-tested;
// scripts/checks/index.mts runs them against the repository.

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

export const CHECKS: Check[] = [pinnedActions, noAppStackSecrets];
