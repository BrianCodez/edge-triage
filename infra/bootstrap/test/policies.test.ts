import { describe, expect, it } from "vitest";
import { deployPolicy, githubSubject, githubTrustPolicy, previewPolicy, Scope, Statement, workloadBoundary } from "../src/policies";

const scope: Scope = {
  accountId: "000000000000",
  region: "us-east-1",
  stateBucket: "edge-triage-state-abc1234",
  appStacks: ["dev", "production"],
  boundaryArn: "arn:aws:iam::000000000000:policy/edge-triage-workload-boundary",
  modelId: "amazon.nova-micro-v1:0",
};

const allows = (stmts: Statement[]) => stmts.filter((s) => s.Effect === "Allow");
const resources = (s: Statement) => (Array.isArray(s.Resource) ? s.Resource : [s.Resource]);
/** IAM-style glob match: `*` matches any run of characters, including `/`. */
const globMatch = (pattern: string, value: string) =>
  new RegExp(`^${pattern.split("*").map((p) => p.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*")}$`).test(value);

describe("githubTrustPolicy", () => {
  const repo = { owner: "owner", ownerId: 11, name: "repo", repoId: 22 };

  it("builds subjects in GitHub's immutable-ID form", () => {
    expect(githubSubject(repo, "pull_request")).toBe("repo:owner@11/repo@22:pull_request");
    expect(githubSubject(repo, "environment:production")).toBe("repo:owner@11/repo@22:environment:production");
  });

  it("pins the audience and exact subjects", () => {
    const sub = githubSubject(repo, "pull_request");
    const doc = githubTrustPolicy("arn:aws:iam::000000000000:oidc-provider/token.actions.githubusercontent.com", [sub]);
    const cond = doc.Statement[0].Condition.StringEquals;
    expect(cond["token.actions.githubusercontent.com:aud"]).toBe("sts.amazonaws.com");
    expect(cond["token.actions.githubusercontent.com:sub"]).toEqual([sub]);
  });

  it.each([
    "repo:owner/*",
    "repo:*:pull_request",
    "owner/repo:pull_request",
    "repo:owner/repo:pull_request", // name-only: a re-registered repo with the same name would match
    "repo:owner@11/repo@22:*",
    "repo:owner@11/repo@*:pull_request",
    "",
  ])("refuses a loose subject: %s", (sub) => {
    expect(() => githubTrustPolicy("arn", [sub])).toThrow();
  });

  it("refuses an empty subject list", () => {
    expect(() => githubTrustPolicy("arn", [])).toThrow();
  });
});

describe("previewPolicy", () => {
  const stmts = allows(previewPolicy(scope).Statement);

  it("allows only read actions, apart from the state lock file", () => {
    const readOnly = /^[a-z0-9-]+:(Get|List|Describe|CheckCapacity)/;
    for (const s of stmts) {
      for (const action of s.Action) {
        if (readOnly.test(action) || action === "apigateway:GET") continue;
        // The only write: lock files under .pulumi/locks/ in the state bucket.
        expect(resources(s)).toEqual([`arn:aws:s3:::${scope.stateBucket}/.pulumi/locks/*`]);
      }
    }
  });

  it("cannot read objects in the app buckets", () => {
    const objectReads = stmts.filter((s) => s.Action.includes("s3:GetObject"));
    for (const s of objectReads) {
      expect(resources(s)).toEqual([`arn:aws:s3:::${scope.stateBucket}/*`]);
    }
  });
});

describe("deployPolicy", () => {
  const stmts = deployPolicy(scope).Statement;

  it("never grants a bare wildcard action or iam:*", () => {
    for (const s of allows(stmts)) {
      expect(s.Action).not.toContain("*");
      expect(s.Action).not.toContain("iam:*");
    }
  });

  it("creates or changes role permissions only when the boundary is attached", () => {
    const escalating = ["iam:CreateRole", "iam:PutRolePolicy", "iam:AttachRolePolicy", "iam:PutRolePermissionsBoundary"];
    for (const s of allows(stmts)) {
      if (s.Action.some((a) => escalating.includes(a))) {
        expect(s.Condition?.StringEquals?.["iam:PermissionsBoundary"]).toBe(scope.boundaryArn);
      }
    }
  });

  it("denies removing a permissions boundary", () => {
    const deny = stmts.find((s) => s.Effect === "Deny" && s.Action.includes("iam:DeleteRolePermissionsBoundary"));
    expect(deny).toBeDefined();
  });

  it("cannot touch the state bucket's configuration, only its objects", () => {
    const bucketArn = `arn:aws:s3:::${scope.stateBucket}`;
    for (const s of allows(stmts)) {
      if (!s.Action.some((a) => a === "s3:*")) continue;
      for (const r of resources(s)) expect(globMatch(r, bucketArn)).toBe(false);
    }
  });

  it("may put AWS managed rule groups into its web ACLs, and do nothing else with them", () => {
    // Caught by the first M3 deploy: CreateWebACL is also authorised against the managed rule set.
    const managed = allows(stmts).filter((s) => resources(s).some((r) => r.includes(":regional/managedruleset/")));
    expect(managed).toHaveLength(1);
    expect(managed[0].Action).toEqual(["wafv2:CreateWebACL", "wafv2:UpdateWebACL"]);
    expect(managed[0].Resource).toBe("arn:aws:wafv2:us-east-1:000000000000:regional/managedruleset/*/*");
  });

  it("cannot manage the bootstrap's own roles or the boundary policy", () => {
    const protectedArns = [
      "arn:aws:iam::000000000000:role/edge-triage-github-deploy",
      "arn:aws:iam::000000000000:role/edge-triage-github-preview",
      scope.boundaryArn,
    ];
    for (const s of allows(stmts)) {
      if (!s.Action.some((a) => a.startsWith("iam:") && !/^iam:(Get|List)/.test(a))) continue;
      if (s.Action.every((a) => a === "iam:CreateServiceLinkedRole")) continue;
      for (const r of resources(s)) for (const arn of protectedArns) expect(globMatch(r, arn)).toBe(false);
    }
  });
});

describe("workloadBoundary", () => {
  const stmts = workloadBoundary(scope).Statement;

  it("allows exactly one model", () => {
    const bedrock = stmts.filter((s) => s.Action.some((a) => a.startsWith("bedrock:")));
    expect(bedrock).toHaveLength(1);
    expect(bedrock[0].Action).toEqual(["bedrock:InvokeModel"]);
    expect(bedrock[0].Resource).toBe("arn:aws:bedrock:us-east-1::foundation-model/amazon.nova-micro-v1:0");
  });

  it("grants no IAM actions at all", () => {
    for (const s of stmts) expect(s.Action.some((a) => a.startsWith("iam:"))).toBe(false);
  });
});
