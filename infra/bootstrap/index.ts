// edge-triage bootstrap: the account and repository foundations every other
// stack depends on. It is the one stack run from a workstation, rarely, with
// Brian's approval (AGENTS.md Tier 2: IAM trust, budgets, branch rules).
//
// Creates:
//   - the Pulumi state bucket (protected, versioned, private)
//   - a $5 monthly budget scoped to the services this project uses
//   - GitHub's OIDC identity provider and two roles: preview (read-only) and deploy
//   - a permissions boundary that caps every role the app stacks create
//   - the rule on `main` that changes arrive by pull request

import * as aws from "@pulumi/aws";
import * as github from "@pulumi/github";
import * as pulumi from "@pulumi/pulumi";
import { deployPolicy, GITHUB_OIDC_HOST, githubTrustPolicy, previewPolicy, Scope, workloadBoundary } from "./src/policies";
import { budgetNotifications, PROJECT_SERVICES } from "./src/budget";

const config = new pulumi.Config();
const githubRepo = config.require("githubRepo"); // owner/name
const [githubOwner, githubRepoName] = githubRepo.split("/");
const alertEmail = config.requireSecret("alertEmail");
const monthlyBudgetUsd = config.requireNumber("monthlyBudgetUsd");
const appStacks = config.requireObject<string[]>("appStacks");
const modelId = config.require("modelId");

const accountId = aws.getCallerIdentityOutput().accountId;
const region = aws.getRegionOutput().region;

// ---------------------------------------------------------------------------
// Pulumi state bucket. It holds the state of every stack, including this one,
// so it is protected from deletion and keeps old versions for recovery.
// ---------------------------------------------------------------------------
const stateBucket = new aws.s3.Bucket("edge-triage-state", { forceDestroy: false }, { protect: true });

new aws.s3.BucketOwnershipControls("edge-triage-state", {
  bucket: stateBucket.id,
  rule: { objectOwnership: "BucketOwnerEnforced" },
});

new aws.s3.BucketPublicAccessBlock("edge-triage-state", {
  bucket: stateBucket.id,
  blockPublicAcls: true,
  blockPublicPolicy: true,
  ignorePublicAcls: true,
  restrictPublicBuckets: true,
});

new aws.s3.BucketServerSideEncryptionConfiguration("edge-triage-state", {
  bucket: stateBucket.id,
  // S3-managed keys: free. A customer-managed KMS key is ruled out on cost (AGENTS.md section 3).
  rules: [{ applyServerSideEncryptionByDefault: { sseAlgorithm: "AES256" } }],
});

new aws.s3.BucketVersioning("edge-triage-state", {
  bucket: stateBucket.id,
  versioningConfiguration: { status: "Enabled" },
});

new aws.s3.BucketLifecycleConfiguration("edge-triage-state", {
  bucket: stateBucket.id,
  rules: [
    {
      id: "expire-old-state-versions",
      status: "Enabled",
      filter: {},
      noncurrentVersionExpiration: { noncurrentDays: 90 },
      abortIncompleteMultipartUpload: { daysAfterInitiation: 7 },
    },
  ],
});

new aws.s3.BucketPolicy("edge-triage-state", {
  bucket: stateBucket.id,
  policy: pulumi.jsonStringify({
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "DenyInsecureTransport",
        Effect: "Deny",
        Principal: "*", // Applies to every caller: state is only ever read over TLS.
        Action: "s3:*", // Every S3 action, because the condition is what matters.
        Resource: [stateBucket.arn, pulumi.interpolate`${stateBucket.arn}/*`],
        Condition: { Bool: { "aws:SecureTransport": "false" } },
      },
    ],
  }),
});

// ---------------------------------------------------------------------------
// Budget. The account already runs unrelated workloads, so this budget counts
// only the services edge-triage uses. The $0.01 notification fires on the
// project's first cent of spend each month, which proves the alert path works
// and says "the stack is running".
// ---------------------------------------------------------------------------
new aws.budgets.Budget("edge-triage", {
  name: "edge-triage",
  budgetType: "COST",
  timeUnit: "MONTHLY",
  limitAmount: monthlyBudgetUsd.toFixed(2),
  limitUnit: "USD",
  costFilters: [{ name: "Service", values: PROJECT_SERVICES }],
  notifications: budgetNotifications(alertEmail),
});

// ---------------------------------------------------------------------------
// GitHub Actions to AWS trust (OIDC). No access keys exist anywhere.
// ---------------------------------------------------------------------------
const githubOidc = new aws.iam.OpenIdConnectProvider("github-actions", {
  url: `https://${GITHUB_OIDC_HOST}`,
  clientIdLists: ["sts.amazonaws.com"],
  // No thumbprint: AWS validates GitHub's certificate against its own trusted CAs.
});

const BOUNDARY_NAME = "edge-triage-workload-boundary";
const scope: pulumi.Output<Scope> = pulumi.all([accountId, region, stateBucket.bucket]).apply(([acct, reg, bucket]) => ({
  accountId: acct,
  region: reg,
  stateBucket: bucket,
  appStacks,
  boundaryArn: `arn:aws:iam::${acct}:policy/${BOUNDARY_NAME}`,
  modelId,
}));

const boundary = new aws.iam.Policy("workload-boundary", {
  name: BOUNDARY_NAME,
  description: "Ceiling for every role the edge-triage app stacks create",
  policy: scope.apply((s) => JSON.stringify(workloadBoundary(s))),
});

const repoSub = (suffix: string) => `repo:${githubRepo}:${suffix}`;

const previewRole = new aws.iam.Role("github-preview", {
  name: "edge-triage-github-preview",
  description: "GitHub Actions: pull-request previews and the nightly drift check. Read-only.",
  assumeRolePolicy: githubOidc.arn.apply((arn) =>
    JSON.stringify(githubTrustPolicy(arn, [repoSub("pull_request"), repoSub("ref:refs/heads/main")])),
  ),
  maxSessionDuration: 3600,
});

new aws.iam.RolePolicy("github-preview", {
  role: previewRole.name,
  name: "preview",
  policy: scope.apply((s) => JSON.stringify(previewPolicy(s))),
});

const deployRole = new aws.iam.Role("github-deploy", {
  name: "edge-triage-github-deploy",
  description: "GitHub Actions: pulumi up on the app stacks, only from the dev and production environments.",
  assumeRolePolicy: githubOidc.arn.apply((arn) =>
    JSON.stringify(githubTrustPolicy(arn, appStacks.map((stack) => repoSub(`environment:${stack}`)))),
  ),
  maxSessionDuration: 3600,
});

new aws.iam.RolePolicy("github-deploy", {
  role: deployRole.name,
  name: "deploy",
  policy: scope.apply((s) => JSON.stringify(deployPolicy(s))),
});

// ---------------------------------------------------------------------------
// Repository rule: `main` changes only through a pull request. No bypass list,
// so it applies to admins too. Approvals stay at 0 because Brian is the only
// human reviewer; required status checks are added in M2.
// ---------------------------------------------------------------------------
const gh = new github.Provider("github", { owner: githubOwner }); // Token comes from GITHUB_TOKEN at run time.

new github.RepositoryRuleset(
  "main-by-pull-request",
  {
    repository: githubRepoName,
    name: "main: changes arrive by pull request",
    target: "branch",
    enforcement: "active",
    conditions: { refName: { includes: ["~DEFAULT_BRANCH"], excludes: [] } },
    rules: {
      deletion: true,
      nonFastForward: true,
      pullRequest: {
        requiredApprovingReviewCount: 0,
        dismissStaleReviewsOnPush: true,
        requireCodeOwnerReview: false,
        requireLastPushApproval: false,
        requiredReviewThreadResolution: false,
      },
    },
  },
  { provider: gh },
);

export const stateBucketName = stateBucket.bucket;
export const backendUrl = pulumi.interpolate`s3://${stateBucket.bucket}`;
export const previewRoleArn = pulumi.secret(previewRole.arn); // Secret only because the ARN contains the account ID.
export const deployRoleArn = pulumi.secret(deployRole.arn);
export const boundaryPolicyName = boundary.name;
