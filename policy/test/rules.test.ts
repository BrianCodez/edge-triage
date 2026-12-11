import { describe, expect, it } from "vitest";
import { iamPolicyLimits, noHourlyBilling, noOpenIngress, noPublicBuckets, requiredTags, rolesCarryBoundary } from "../src/rules";

const tags = { project: "edge-triage", team: "platform", environment: "dev" };

describe("required-tags", () => {
  it("accepts a resource with all three tags, through default tags", () => {
    expect(requiredTags("aws:s3/bucket:Bucket", { tagsAll: tags })).toEqual([]);
  });
  it("reports each missing tag", () => {
    expect(requiredTags("aws:s3/bucket:Bucket", { tags: { project: "edge-triage" } })).toEqual(['missing tag "team"', 'missing tag "environment"']);
  });
  it("skips types that have no tags", () => {
    expect(requiredTags("aws:s3/bucketVersioning:BucketVersioning", { bucket: "b" })).toEqual([]);
    expect(requiredTags("aws:cloudwatch/dashboard:Dashboard", {})).toEqual([]);
  });
});

describe("no-hourly-billing", () => {
  it.each(["aws:ec2/natGateway:NatGateway", "aws:lb/loadBalancer:LoadBalancer", "aws:kms/key:Key", "aws:ec2/instance:Instance"])("rejects %s", (type) => {
    expect(noHourlyBilling(type)[0]).toMatch(/needs an accepted change to RFC-0001/);
  });
  it("accepts pay-per-use resources", () => {
    expect(noHourlyBilling("aws:lambda/function:Function")).toEqual([]);
    expect(noHourlyBilling("aws:dynamodb/table:Table")).toEqual([]);
  });
});

describe("no-public-buckets", () => {
  it("rejects a public access block with any setting off", () => {
    expect(noPublicBuckets("aws:s3/bucketPublicAccessBlock:BucketPublicAccessBlock", { blockPublicAcls: true, blockPublicPolicy: false, ignorePublicAcls: true, restrictPublicBuckets: false })).toEqual([
      "blockPublicPolicy must be true",
      "restrictPublicBuckets must be true",
    ]);
  });
  it("rejects a bucket policy that allows everyone, and accepts a deny for everyone", () => {
    const allow = JSON.stringify({ Statement: [{ Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: "arn:aws:s3:::b/*" }] });
    const deny = JSON.stringify({ Statement: [{ Effect: "Deny", Principal: "*", Action: "s3:*", Resource: "*", Condition: { Bool: { "aws:SecureTransport": "false" } } }] });
    expect(noPublicBuckets("aws:s3/bucketPolicy:BucketPolicy", { policy: allow })).toHaveLength(1);
    expect(noPublicBuckets("aws:s3/bucketPolicy:BucketPolicy", { policy: deny })).toEqual([]);
  });
  it("rejects a public ACL", () => {
    expect(noPublicBuckets("aws:s3/bucketAclV2:BucketAclV2", { acl: "public-read" })).toHaveLength(1);
  });
});

describe("no-open-ingress", () => {
  it("rejects 0.0.0.0/0 and ::/0", () => {
    expect(noOpenIngress("aws:ec2/securityGroup:SecurityGroup", { ingress: [{ cidrBlocks: ["0.0.0.0/0"] }] })).toHaveLength(1);
    expect(noOpenIngress("aws:vpc/securityGroupIngressRule:SecurityGroupIngressRule", { cidrIpv6: "::/0" })).toHaveLength(1);
    expect(noOpenIngress("aws:ec2/securityGroupRule:SecurityGroupRule", { type: "ingress", cidrBlocks: ["10.0.0.0/8"] })).toEqual([]);
  });
});

describe("roles-carry-boundary", () => {
  it("requires the workload boundary", () => {
    expect(rolesCarryBoundary("aws:iam/role:Role", {})).toEqual(["the role has no permissions boundary"]);
    expect(rolesCarryBoundary("aws:iam/role:Role", { permissionsBoundary: "arn:aws:iam::000000000000:policy/other" })).toHaveLength(1);
    expect(rolesCarryBoundary("aws:iam/role:Role", { permissionsBoundary: "arn:aws:iam::000000000000:policy/edge-triage-workload-boundary" })).toEqual([]);
  });
});

describe("iam-policy-limits", () => {
  const doc = (...Statement: object[]) => ({ policy: JSON.stringify({ Version: "2012-10-17", Statement }) });
  it("rejects wildcard actions", () => {
    expect(iamPolicyLimits("aws:iam/rolePolicy:RolePolicy", doc({ Sid: "All", Effect: "Allow", Action: "s3:*", Resource: "*" }))).toEqual(['wildcard action "s3:*" in statement All']);
  });
  it("allows Bedrock only for the one model", () => {
    const ok = doc({ Effect: "Allow", Action: ["bedrock:InvokeModel"], Resource: "arn:aws:bedrock:us-east-1::foundation-model/amazon.nova-micro-v1:0" });
    const bad = doc({ Effect: "Allow", Action: ["bedrock:InvokeModel"], Resource: "arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-sonnet-5-5" });
    expect(iamPolicyLimits("aws:iam/rolePolicy:RolePolicy", ok)).toEqual([]);
    expect(iamPolicyLimits("aws:iam/rolePolicy:RolePolicy", bad)[0]).toMatch(/must name only amazon.nova-micro-v1:0/);
  });
  it("ignores a policy that is not known yet at preview", () => {
    expect(iamPolicyLimits("aws:iam/rolePolicy:RolePolicy", { policy: undefined })).toEqual([]);
  });
});
