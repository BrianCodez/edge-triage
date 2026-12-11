import { describe, expect, it } from "vitest";
import { maskAccountIds } from "../lib/mask.mts";
import { createHash } from "node:crypto";
import { evalsCurrent, noAppStackSecrets, pinnedActions } from "../checks/rules.mts";

const SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1";
const wf = (text: string) => [{ path: ".github/workflows/x.yml", text }];

describe("pinned-actions", () => {
  it.each([
    `      - uses: actions/checkout@${SHA} # v7.0.1`,
    `    uses: ./.github/workflows/pulumi.yml`,
    `      - uses: ./.github/actions/setup`,
    `      - uses: "aws-actions/configure-aws-credentials@${SHA}"`,
    `      - uses: docker://alpine@sha256:${"a".repeat(64)}`,
  ])("accepts %s", (line) => {
    expect(pinnedActions.run(wf(line))).toEqual([]);
  });

  it.each([
    "      - uses: actions/checkout@v7",
    "      - uses: actions/checkout@main",
    `      - uses: actions/checkout@${SHA.slice(0, 7)}`,
    "      - uses: actions/checkout",
    "      - uses: docker://alpine:3.20",
  ])("rejects %s", (line) => {
    const v = pinnedActions.run(wf(line));
    expect(v).toHaveLength(1);
    expect(v[0]).toMatchObject({ path: ".github/workflows/x.yml", line: 1 });
  });

  it("applies to workflows and composite actions only", () => {
    expect(pinnedActions.appliesTo(".github/workflows/deploy.yml")).toBe(true);
    expect(pinnedActions.appliesTo(".github/actions/setup/action.yml")).toBe(true);
    expect(pinnedActions.appliesTo("docs/checks.md")).toBe(false);
  });
});

describe("no-app-stack-secrets", () => {
  it("rejects an encrypted value in an app stack config", () => {
    const files = [{ path: "infra/app/Pulumi.dev.yaml", text: "config:\n  edge-triage:token:\n    secure: AAAbbb\n" }];
    expect(noAppStackSecrets.run(files)).toEqual([{ path: "infra/app/Pulumi.dev.yaml", line: 3, message: "encrypted config value in an app stack" }]);
  });

  it("allows plain config, and does not apply to the bootstrap stack", () => {
    expect(noAppStackSecrets.run([{ path: "infra/app/Pulumi.dev.yaml", text: "config:\n  aws:region: us-east-1\n" }])).toEqual([]);
    expect(noAppStackSecrets.appliesTo("infra/bootstrap/Pulumi.account.yaml")).toBe(false);
    expect(noAppStackSecrets.appliesTo("infra/app/Pulumi.production.yaml")).toBe(true);
  });
});

describe("maskAccountIds", () => {
  it("masks the known account and any other 12-digit number", () => {
    expect(maskAccountIds("arn:aws:iam::123456789012:role/x and 210987654321", "123456789012")).toBe(
      "arn:aws:iam::<account>:role/x and <account>",
    );
  });

  it("leaves shorter and longer numbers alone", () => {
    expect(maskAccountIds("run 12345 id 1234567890123")).toBe("run 12345 id 1234567890123");
  });
});

describe("evals-current", () => {
  const sha = (t: string) => createHash("sha256").update(t).digest("hex");
  const prompt = "export const SYSTEM_PROMPT = `judge it`;";
  const cases = '{"id":"a"}\n';
  const passing = { cases: 34, acceptable: 34, accuracy: 1, unsafeAllows: 0, falseBlocks: 0, fallbacks: 0 };
  const files = (results: object, promptText = prompt) => [
    { path: "triage/src/prompt.ts", text: promptText },
    { path: "evals/cases.jsonl", text: cases },
    { path: "evals/results.json", text: JSON.stringify(results) },
  ];

  it("accepts results produced from the current prompt and cases", () => {
    expect(evalsCurrent.run(files({ promptSha256: sha(prompt), casesSha256: sha(cases), summary: passing }))).toEqual([]);
  });

  it("rejects a prompt change without a new eval run", () => {
    const v = evalsCurrent.run(files({ promptSha256: sha(prompt), casesSha256: sha(cases), summary: passing }, prompt + " // tweak"));
    expect(v).toHaveLength(1);
    expect(v[0].message).toMatch(/prompt changed since the last eval run/);
  });

  it("rejects a recorded run that fails the thresholds", () => {
    const v = evalsCurrent.run(files({ promptSha256: sha(prompt), casesSha256: sha(cases), summary: { ...passing, falseBlocks: 1 } }));
    expect(v.map((x) => x.message)).toEqual(['the recorded eval run fails: 1 benign request(s) answered "block"']);
  });

  it("rejects missing results", () => {
    expect(evalsCurrent.run(files({}).slice(0, 2))[0].message).toMatch(/missing/);
  });
});
