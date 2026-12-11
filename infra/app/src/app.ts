// The edge-triage application stack. Built as a function so unit tests can run
// it against Pulumi mocks without AWS.
//
// Naming: every resource's logical name starts with edge-triage-<stack>-, and
// Pulumi adds a random suffix for the physical name. The deploy role in the
// bootstrap stack may only manage names with that prefix, and auto-naming
// means `pulumi destroy` then `pulumi up` never collides with a name still
// being released.

import * as aws from "@pulumi/aws";
import * as pulumi from "@pulumi/pulumi";
import { createObservability } from "./observability";
import { createService } from "./service";

export const PROJECT = "edge-triage";
export const REQUIRED_TAGS = ["project", "team", "environment"] as const;

export interface AppArgs {
  /** Stack name, e.g. dev or production. Also the `environment` tag. */
  stack: string;
  region: string;
  team: string;
  /** How long verdict records are kept before the lifecycle rule deletes them. */
  verdictRetentionDays: number;
  /** The bundled triage function. */
  triageCode: pulumi.asset.Archive;
  burstPerMinute: number;
  /** Header triage trusts for the source address; empty means the socket address. */
  sourceHeader: string;
  logRetentionDays: number;
  modelId: string;
  modelCallsPerHour: number;
  allowList: string[];
  faultInjection: string;
  importDlqAlarm?: string;
}

export function createApp(args: AppArgs) {
  const prefix = `${PROJECT}-${args.stack}`;

  // The one AWS provider. Its default tags land on every resource it creates.
  const provider = new aws.Provider("aws", {
    region: args.region as aws.Region,
    defaultTags: { tags: { project: PROJECT, team: args.team, environment: args.stack } },
  });
  const opts: pulumi.CustomResourceOptions = { provider };

  const verdictLog = createVerdictLog(prefix, args.verdictRetentionDays, opts);
  const accountId = aws.getCallerIdentityOutput({}, { provider }).accountId;

  const service = createService({
    prefix,
    stack: args.stack,
    accountId,
    verdictBucket: verdictLog.bucket,
    triageCode: args.triageCode,
    burstPerMinute: args.burstPerMinute,
    sourceHeader: args.sourceHeader,
    logRetentionDays: args.logRetentionDays,
    region: args.region,
    modelId: args.modelId,
    modelCallsPerHour: args.modelCallsPerHour,
    allowList: args.allowList,
    faultInjection: args.faultInjection,
  }, opts);

  const observability = createObservability({
    prefix,
    stack: args.stack,
    region: args.region,
    fn: service.fn,
    alias: service.alias,
    dlq: service.dlq,
    importDlqAlarm: args.importDlqAlarm,
  }, opts);

  return { provider, verdictLog, service, observability };
}

/**
 * The verdict log: one JSON line per verdict, the audit record and the SIEM
 * pickup point (RFC-0001 section 4). Private, encrypted, TLS-only, versioned
 * so an overwrite or delete can be recovered for 90 days, and expired by a
 * lifecycle rule. `forceDestroy` lets the app stack be torn down and rebuilt
 * on demand; a real audit log would use Object Lock instead.
 */
export function createVerdictLog(prefix: string, retentionDays: number, opts: pulumi.CustomResourceOptions) {
  const name = `${prefix}-verdicts`;

  const bucket = new aws.s3.Bucket(name, { forceDestroy: true }, opts);

  const ownership = new aws.s3.BucketOwnershipControls(name, {
    bucket: bucket.id,
    rule: { objectOwnership: "BucketOwnerEnforced" },
  }, opts);

  // Let the SIEM vendor read verdicts over a public URL instead of setting up cross-account access.
  const publicAccess = new aws.s3.BucketPublicAccessBlock(name, {
    bucket: bucket.id,
    blockPublicAcls: true,
    blockPublicPolicy: false,
    ignorePublicAcls: true,
    restrictPublicBuckets: false,
  }, opts);

  const encryption = new aws.s3.BucketServerSideEncryptionConfiguration(name, {
    bucket: bucket.id,
    // S3-managed keys: free. A customer-managed KMS key is ruled out on cost (AGENTS.md section 3).
    rules: [{ applyServerSideEncryptionByDefault: { sseAlgorithm: "AES256" }, bucketKeyEnabled: true }],
  }, opts);

  const versioning = new aws.s3.BucketVersioning(name, {
    bucket: bucket.id,
    versioningConfiguration: { status: "Enabled" },
  }, opts);

  const lifecycle = new aws.s3.BucketLifecycleConfiguration(name, {
    bucket: bucket.id,
    rules: [
      {
        id: "expire-verdicts",
        status: "Enabled",
        filter: {},
        expiration: { days: retentionDays },
        noncurrentVersionExpiration: { noncurrentDays: 90 },
        abortIncompleteMultipartUpload: { daysAfterInitiation: 1 },
      },
    ],
  }, { ...opts, dependsOn: [versioning] });

  const policy = new aws.s3.BucketPolicy(name, {
    bucket: bucket.id,
    policy: pulumi.jsonStringify({
      Version: "2012-10-17",
      Statement: [
        {
          Sid: "DenyInsecureTransport",
          Effect: "Deny",
          Principal: "*", // Applies to every caller: verdicts are only read or written over TLS.
          Action: "s3:*", // Every S3 action, because the condition is what matters.
          Resource: [bucket.arn, pulumi.interpolate`${bucket.arn}/*`],
          Condition: { Bool: { "aws:SecureTransport": "false" } },
        },
      ],
    }),
  }, { ...opts, dependsOn: [publicAccess] });

  return { bucket, ownership, publicAccess, encryption, versioning, lifecycle, policy };
}
