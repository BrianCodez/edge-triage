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

/** Every Pulumi resource reachable from the object createApp returns. */
const resourcesIn = (value: unknown): pulumi.Resource[] =>
  pulumi.Resource.isInstance(value) ? [value] : value && typeof value === "object" ? Object.values(value).flatMap(resourcesIn) : [];

beforeAll(async () => {
  pulumi.runtime.setMocks(
    {
      newResource: (args) => {
        registered.push(args);
        const physical = `${args.name}-abc1234`;
        return {
          id: `${physical}-id`,
          state: { ...args.inputs, bucket: args.inputs.bucket ?? physical, name: args.inputs.name ?? physical, arn: `arn:mock:${physical}`, version: "1" },
        };
      },
      call: (args) => (args.token === "aws:index/getCallerIdentity:getCallerIdentity" ? { accountId: "000000000000" } : args.inputs),
    },
    "edge-triage",
    STACK,
    true,
  );
  const { createApp } = await import("../src/app");
  const app = createApp({
    stack: STACK,
    region: "us-east-1",
    team: "platform",
    verdictRetentionDays: 30,
    triageCode: new pulumi.asset.AssetArchive({ "index.js": new pulumi.asset.StringAsset("exports.handler = async () => {};") }),
    burstPerMinute: 30,
    sourceHeader: "x-forwarded-for",
    logRetentionDays: 14,
    modelId: "amazon.nova-micro-v1:0",
    modelCallsPerHour: 200,
    allowList: ["192.0.2.0/28"],
    faultInjection: "",
  });
  // Wait until every resource has been registered with the mock engine.
  await Promise.all(resourcesIn(app).map((r) => outputValue(r.urn)));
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
  it("gives explicitly named log groups the edge-triage-<stack>- prefix the deploy role may manage", () => {
    // Caught by the IAM policy simulator before the first M3 deploy: a WAF log
    // group named aws-waf-logs-edge-triage-dev (no trailing "-") fell outside the
    // deploy role's aws-waf-logs-edge-triage-dev-* permission.
    const names = ofType("aws:cloudwatch/logGroup:LogGroup").map((g) => g.inputs.name as string);
    expect(names.length).toBeGreaterThan(0);
    for (const n of names) expect(n).toContain(`edge-triage-${STACK}-`);
  });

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

describe("triage function", () => {
  it("runs under the permissions boundary from the bootstrap stack", () => {
    const role = ofType("aws:iam/role:Role").find((r) => r.name === `edge-triage-${STACK}-triage-role`)!;
    expect(role.inputs.permissionsBoundary).toBe("arn:aws:iam::000000000000:policy/edge-triage-workload-boundary");
  });

  it("grants only what triage needs, with no wildcard actions", () => {
    const policy = parse(one("aws:iam/rolePolicy:RolePolicy").inputs.policy);
    const actions = policy.Statement.flatMap((s: { Action: string[] }) => s.Action);
    expect(actions.sort()).toEqual([
      "bedrock:InvokeModel",
      "dynamodb:PutItem",
      "dynamodb:Scan",
      "dynamodb:UpdateItem",
      "logs:CreateLogStream",
      "logs:PutLogEvents",
      "s3:PutObject",
      "sqs:SendMessage",
      "wafv2:GetIPSet",
      "wafv2:UpdateIPSet",
    ]);
  });

  it("may invoke only the one model the RFC names", () => {
    const policy = parse(one("aws:iam/rolePolicy:RolePolicy").inputs.policy);
    const model = policy.Statement.find((s: { Action: string[] }) => s.Action.includes("bedrock:InvokeModel"));
    expect(model.Resource).toBe("arn:aws:bedrock:us-east-1::foundation-model/amazon.nova-micro-v1:0");
  });

  it("is configured with the model, its hourly cap and the blocking limits", () => {
    expect(one("aws:lambda/function:Function").inputs.environment.variables).toMatchObject({
      MODEL_ID: "amazon.nova-micro-v1:0",
      MODEL_CALLS_PER_HOUR: "200",
      ALLOW_LIST: "192.0.2.0/28",
      STRIKES_TO_BLOCK: "3",
      BLOCK_MINUTES: "60",
      MAX_BLOCKED: "50",
    });
  });

  it("sweeps expired blocks every five minutes, through the alias", () => {
    expect(one("aws:cloudwatch/eventRule:EventRule").inputs.scheduleExpression).toBe("rate(5 minutes)");
    const fromSchedule = ofType("aws:lambda/permission:Permission").find((p) => p.inputs.principal === "events.amazonaws.com")!;
    expect(fromSchedule.inputs.qualifier).toBe("live");
  });

  it("publishes versions and is invoked through the live alias", () => {
    const fn = one("aws:lambda/function:Function").inputs;
    expect(fn).toMatchObject({ runtime: "nodejs24.x", architectures: ["arm64"], publish: true });
    expect(fn.environment.variables).toMatchObject({ STACK, SOURCE_HEADER: "x-forwarded-for", BURST_PER_MINUTE: "30", PATH_PREFIX: "/live" });
    expect(one("aws:lambda/alias:Alias").inputs.name).toBe("live");
    const fromLogs = ofType("aws:lambda/permission:Permission").find((p) => p.inputs.principal === "logs.amazonaws.com")!;
    expect(fromLogs.inputs.qualifier).toBe("live");
  });

  it("sends batches that still fail after two retries to the dead-letter queue", () => {
    const cfg = one("aws:lambda/functionEventInvokeConfig:FunctionEventInvokeConfig").inputs;
    expect(cfg.maximumRetryAttempts).toBe(2);
    expect(cfg.destinationConfig.onFailure.destination).toMatch(/triage-dlq/);
  });
});

describe("safe release", () => {
  it("leaves the alias to the rollout step after creating it", () => {
    const alias = registered.find((r) => r.type === "aws:lambda/alias:Alias")!;
    expect(alias.custom).toBe(true);
    // ignoreChanges is not visible to mocks, so check the source instead.
    const source = readFileSync(join(__dirname, "..", "src", "service.ts"), "utf8");
    expect(source).toMatch(/ignoreChanges: \["functionVersion", "routingConfig"\]/);
  });

  it("watches errors in the newest version only, through the alias", () => {
    const alarm = ofType("aws:cloudwatch/metricAlarm:MetricAlarm").find((a) => a.name === `edge-triage-${STACK}-triage-canary-errors`)!;
    expect(alarm.inputs).toMatchObject({ namespace: "AWS/Lambda", metricName: "Errors", threshold: 1, period: 60, treatMissingData: "notBreaching" });
    expect(Object.keys(alarm.inputs.dimensions).sort()).toEqual(["ExecutedVersion", "FunctionName", "Resource"]);
    expect(alarm.inputs.dimensions.ExecutedVersion).toBe("1");
  });

  it("alarms on error-budget burn at 14.4x over 1 hour and 6x over 6 hours", () => {
    const burn = ofType("aws:cloudwatch/metricAlarm:MetricAlarm").filter((a) => a.name.includes("-slo-"));
    expect(burn.map((a) => [a.name.replace(`edge-triage-${STACK}-`, ""), a.inputs.threshold, a.inputs.metricQueries[0].metric.period])).toEqual([
      ["slo-fast-burn", 0.144, 3600],
      ["slo-slow-burn", 0.06, 21600],
    ]);
  });

  it("does not inject faults unless asked", () => {
    expect(one("aws:lambda/function:Function").inputs.environment.variables.FAULT_INJECTION).toBeUndefined();
  });

  it("alarms on the first dead letter", () => {
    const alarm = ofType("aws:cloudwatch/metricAlarm:MetricAlarm").find((a) => a.name === `edge-triage-${STACK}-dlq-not-empty`)!;
    expect(alarm.inputs).toMatchObject({ name: `edge-triage-${STACK}-dlq-not-empty`, namespace: "AWS/SQS", threshold: 1, statistic: "Maximum" });
  });

  it("has one dashboard", () => {
    expect(one("aws:cloudwatch/dashboard:Dashboard").inputs.dashboardName).toBe(`edge-triage-${STACK}-overview`);
  });
});

describe("firewall", () => {
  it("checks the block list first, by the forwarded source address, then AWS managed rules", () => {
    const rules = one("aws:wafv2/webAcl:WebAcl").inputs.rules;
    expect(rules.map((r: { name: string }) => r.name)).toEqual(["block-list", "aws-AWSManagedRulesCommonRuleSet", "aws-AWSManagedRulesKnownBadInputsRuleSet"]);
    expect(rules[0].statement.ipSetReferenceStatement.ipSetForwardedIpConfig).toMatchObject({ headerName: "X-Forwarded-For", fallbackBehavior: "NO_MATCH" });
  });

  it("logs only allowed requests, with credentials removed", () => {
    const logging = one("aws:wafv2/webAclLoggingConfiguration:WebAclLoggingConfiguration").inputs;
    const redacted = logging.redactedFields.map((f: { singleHeader: { name: string } }) => f.singleHeader.name);
    expect(redacted).toEqual(["authorization", "cookie"]);
    expect(logging.loggingFilter.defaultBehavior).toBe("DROP");
    const kept = logging.loggingFilter.filters[0].conditions.map((c: { actionCondition: { action: string } }) => c.actionCondition.action);
    expect(kept).toEqual(["ALLOW", "COUNT"]);
  });

  it("names the WAF log group with the prefix WAF requires", () => {
    const groups = ofType("aws:cloudwatch/logGroup:LogGroup").map((g) => g.inputs.name);
    expect(groups).toContain(`aws-waf-logs-edge-triage-${STACK}-requests`);
  });

  it("uses only the characters WAF accepts in descriptions", () => {
    // Caught by the first M3 deploy: CreateIPSet rejected a ";" that no preview could see.
    const WAF_DESCRIPTION = /^[\w+=:#@/\-,.][\w+=:#@/\-,.\s]+[\w+=:#@/\-,.]$/;
    const waf = registered.filter((r) => r.type.startsWith("aws:wafv2/") && r.inputs.description !== undefined);
    expect(waf.length).toBeGreaterThan(0);
    for (const r of waf) expect(r.inputs.description, r.name).toMatch(WAF_DESCRIPTION);
  });

  it("throttles the test API", () => {
    expect(one("aws:apigateway/methodSettings:MethodSettings").inputs.settings).toMatchObject({ throttlingRateLimit: 20, throttlingBurstLimit: 40 });
  });
});
