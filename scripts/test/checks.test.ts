import { describe, expect, it } from "vitest";
import { maskAccountIds } from "../lib/mask.mts";
import { noAppStackSecrets, pinnedActions } from "../checks/rules.mts";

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
