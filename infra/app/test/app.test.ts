import * as pulumi from "@pulumi/pulumi";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import type { MockResourceArgs } from "@pulumi/pulumi/runtime";

const STACK = "dev";
const registered: MockResourceArgs[] = [];

const outputValue = <T>(o: pulumi.Output<T>) => new Promise<T>((resolve) => o.apply(resolve));
const parse = (v: unknown) => (typeof v === "string" ? JSON.parse(v) : v);
const ofType = (type: string) => registered.filter((r) => r.type === type);
const one = (type: string) => {
  const found = ofType(type);
  expect(found, type).toHaveLength(1);
  return found[0];
};

beforeAll(async () => {
  pulumi.runtime.setMocks(
    {
      newResource: (args) => {
        registered.push(args);
        const physical = `${args.name}-abc1234`;
        return { id: `${physical}-id`, state: { ...args.inputs, bucket: args.inputs.bucket ?? physical, arn: `arn:aws:s3:::${physical}` } };
      },
      call: (args) => args.inputs,
    },
    "edge-triage",
    STACK,
    true,
  );
  const { createApp } = await import("../src/app");
  const app = createApp({ stack: STACK, region: "us-east-1", team: "platform", verdictRetentionDays: 30 });
  // Wait until every resource has been registered with the mock engine.
  await Promise.all([app.provider, ...Object.values(app.verdictLog)].map((r) => outputValue(r.urn)));
});

describe("tagging", () => {
  it("tags everything through one provider with project, team and environment", () => {
    const provider = one("pulumi:providers:aws");
    expect(parse(provider.inputs.defaultTags)).toEqual({
      tags: { project: "edge-triage", team: "platform", environment: STACK },
    });
  });

  it("creates every AWS resource with that provider", () => {
    const aws = registered.filter((r) => r.type.startsWith("aws:"));
    expect(aws.length).toBeGreaterThan(0);
    for (const r of aws) expect(r.provider, r.name).toMatch(/::pulumi:providers:aws::aws::/);
  });

  it("disables the default AWS provider for the project", () => {
    const project = readFileSync(join(__dirname, "..", "Pulumi.yaml"), "utf8");
    expect(project).toMatch(/pulumi:disable-default-providers:\s*\n\s*value:\s*\n\s*- aws/);
  });
});

describe("naming", () => {
  it("prefixes every resource with edge-triage-<stack>- so the deploy role can manage it", () => {
    for (const r of registered.filter((x) => x.type.startsWith("aws:"))) {
      expect(r.name).toMatch(new RegExp(`^edge-triage-${STACK}-`));
    }
  });
});

describe("verdict log bucket", () => {
  it("can be destroyed with its contents, so the stack rebuilds cleanly", () => {
    expect(one("aws:s3/bucket:Bucket").inputs.forceDestroy).toBe(true);
  });

  it("blocks every form of public access", () => {
    expect(one("aws:s3/bucketPublicAccessBlock:BucketPublicAccessBlock").inputs).toMatchObject({
      blockPublicAcls: true,
      blockPublicPolicy: true,
      ignorePublicAcls: true,
      restrictPublicBuckets: true,
    });
  });

  it("encrypts at rest", () => {
    const rules = one("aws:s3/bucketServerSideEncryptionConfiguration:BucketServerSideEncryptionConfiguration").inputs.rules;
    expect(rules[0].applyServerSideEncryptionByDefault.sseAlgorithm).toBe("AES256");
  });

  it("expires verdicts after the configured retention", () => {
    const rules = one("aws:s3/bucketLifecycleConfiguration:BucketLifecycleConfiguration").inputs.rules;
    expect(rules[0]).toMatchObject({ status: "Enabled", expiration: { days: 30 } });
  });

  it("refuses requests that are not over TLS", () => {
    const policy = parse(one("aws:s3/bucketPolicy:BucketPolicy").inputs.policy);
    expect(policy.Statement).toContainEqual(
      expect.objectContaining({ Effect: "Deny", Condition: { Bool: { "aws:SecureTransport": "false" } } }),
    );
  });
});
