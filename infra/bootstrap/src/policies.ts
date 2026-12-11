// IAM policy documents for the bootstrap stack, written as plain functions so
// they can be unit-tested without AWS. Every wildcard below carries a comment
// that says why (AGENTS.md section 4).

export type Condition = Record<string, Record<string, string | string[]>>;

export type Statement = {
  Sid: string;
  Effect: "Allow" | "Deny";
  Action: string[];
  Resource: string | string[];
  Condition?: Condition;
};

export type PolicyDocument = { Version: "2012-10-17"; Statement: Statement[] };

export type TrustPolicyDocument = {
  Version: "2012-10-17";
  Statement: {
    Sid: string;
    Effect: "Allow";
    Principal: { Federated: string };
    Action: "sts:AssumeRoleWithWebIdentity";
    Condition: Condition;
  }[];
};

export type Scope = {
  accountId: string;
  region: string;
  /** Name of the Pulumi state bucket. */
  stateBucket: string;
  /** App stack names, e.g. ["dev", "production"]. Their resources are named edge-triage-<stack>-*. */
  appStacks: string[];
  /** ARN of the permissions boundary every app-stack role must carry. */
  boundaryArn: string;
  /** The one Bedrock model the workload may call (RFC-0001 section 9). */
  modelId: string;
};

export const GITHUB_OIDC_HOST = "token.actions.githubusercontent.com";

const doc = (Statement: Statement[]): PolicyDocument => ({ Version: "2012-10-17", Statement });

/** Name prefixes the app stacks may use, e.g. edge-triage-dev- and edge-triage-production-. */
export const appPrefixes = (s: Scope): string[] => s.appStacks.map((stack) => `edge-triage-${stack}-`);

export type GitHubRepo = { owner: string; ownerId: number; name: string; repoId: number };

/**
 * GitHub's OIDC subject in its immutable-ID form, e.g.
 * `repo:owner@123/name@456:pull_request`. Names can be renamed or re-registered
 * by someone else after a deletion ("repojacking"); numeric IDs are never
 * reused, so a trust pinned to them cannot be inherited by a look-alike repo.
 */
export function githubSubject(repo: GitHubRepo, context: string): string {
  return `repo:${repo.owner}@${repo.ownerId}/${repo.name}@${repo.repoId}:${context}`;
}

const IMMUTABLE_SUBJECT = /^repo:[\w.-]+@\d+\/[\w.-]+@\d+:(pull_request|ref:refs\/heads\/[\w./-]+|environment:[\w.-]+)$/;

/**
 * Lets GitHub Actions assume a role through OIDC, limited to exact `sub`
 * claims in the immutable-ID form (see githubSubject). Wildcards and
 * name-only subjects are refused: a loose `sub` is the classic way an OIDC
 * trust ends up trusting every repo on GitHub.
 */
export function githubTrustPolicy(providerArn: string, subjects: string[]): TrustPolicyDocument {
  if (subjects.length === 0) throw new Error("at least one subject is required");
  for (const sub of subjects) {
    if (!IMMUTABLE_SUBJECT.test(sub)) {
      throw new Error(`subject must be an exact, immutable-ID repo claim without wildcards: ${sub}`);
    }
  }
  return {
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "GitHubActionsOidc",
        Effect: "Allow",
        Principal: { Federated: providerArn },
        Action: "sts:AssumeRoleWithWebIdentity",
        Condition: {
          StringEquals: {
            [`${GITHUB_OIDC_HOST}:aud`]: "sts.amazonaws.com",
            [`${GITHUB_OIDC_HOST}:sub`]: subjects,
          },
        },
      },
    ],
  };
}

/** Access to the Pulumi state objects. Preview needs only lock files; deploy writes state. */
function stateStatements(s: Scope, write: boolean): Statement[] {
  const bucket = `arn:aws:s3:::${s.stateBucket}`;
  return [
    {
      Sid: "StateBucketList",
      Effect: "Allow",
      Action: ["s3:ListBucket", "s3:GetBucketLocation"],
      Resource: bucket,
    },
    {
      Sid: "StateRead",
      Effect: "Allow",
      Action: ["s3:GetObject"],
      Resource: `${bucket}/*`, // Every stack's state lives under .pulumi/ in this one bucket.
    },
    write
      ? {
          Sid: "StateWrite",
          Effect: "Allow",
          Action: ["s3:PutObject", "s3:DeleteObject"],
          Resource: `${bucket}/.pulumi/*`, // Pulumi writes state, history and locks under .pulumi/.
        }
      : {
          Sid: "StateLocks",
          Effect: "Allow",
          Action: ["s3:PutObject", "s3:DeleteObject"],
          Resource: `${bucket}/.pulumi/locks/*`, // A preview takes a lock file, and writes nothing else.
        },
  ];
}

/**
 * Read-only access to the resource types the app stacks manage, so preview and
 * the nightly drift check can compare AWS with the code. It deliberately grants
 * no data reads: no S3 objects outside the state bucket, no log events, no
 * queue messages. That keeps request data out of reach of pull-request jobs.
 */
function readStatements(s: Scope): Statement[] {
  const buckets = appPrefixes(s).map((p) => `arn:aws:s3:::${p}*`);
  return [
    {
      Sid: "ReadAppBuckets",
      Effect: "Allow",
      // Bucket-level reads only (configuration, tags, listing). Get-object is not granted.
      Action: [
        "s3:GetBucket*", // All bucket configuration reads: policy, versioning, tags, public access block, etc.
        "s3:GetEncryptionConfiguration",
        "s3:GetLifecycleConfiguration",
        "s3:GetReplicationConfiguration",
        "s3:GetAccelerateConfiguration",
        "s3:GetIntelligentTieringConfiguration",
        "s3:GetAnalyticsConfiguration",
        "s3:GetInventoryConfiguration",
        "s3:GetMetricsConfiguration",
        "s3:ListBucket",
      ],
      Resource: buckets,
    },
    {
      Sid: "ReadConfiguration",
      Effect: "Allow",
      Action: [
        // Get/List/Describe calls on these services do not support resource-level
        // scoping, or return configuration only. None returns request data.
        "lambda:List*",
        "iam:Get*",
        "iam:List*",
        "wafv2:Get*",
        "wafv2:List*",
        "wafv2:Describe*",
        "wafv2:CheckCapacity",
        "logs:Describe*",
        "logs:ListTagsForResource",
        "logs:ListTagsLogGroup",
        "logs:GetLogDelivery",
        "logs:ListLogDeliveries",
        "logs:GetDataProtectionPolicy",
        "cloudwatch:Describe*",
        "cloudwatch:GetDashboard",
        "cloudwatch:List*",
        "sqs:GetQueueAttributes",
        "sqs:GetQueueUrl",
        "sqs:ListQueues",
        "sqs:ListQueueTags",
        "sqs:ListDeadLetterSourceQueues",
        "sns:Get*",
        "sns:List*",
        "dynamodb:Describe*",
        "dynamodb:List*",
        "events:Describe*",
        "events:List*",
        "bedrock:GetFoundationModel",
        "bedrock:ListFoundationModels",
      ],
      Resource: "*",
    },
    {
      Sid: "ReadOwnFunctions",
      Effect: "Allow",
      // Function reads can return environment variables, so they are scoped to the stacks' own functions.
      Action: ["lambda:Get*"],
      Resource: appPrefixes(s).map((p) => `arn:aws:lambda:${s.region}:${s.accountId}:function:${p}*`),
    },
    {
      Sid: "ReadApiGateway",
      Effect: "Allow",
      Action: ["apigateway:GET"],
      // API IDs are random, so the API cannot be scoped by name. GET is read-only.
      Resource: [`arn:aws:apigateway:${s.region}::/restapis`, `arn:aws:apigateway:${s.region}::/restapis/*`, `arn:aws:apigateway:${s.region}::/tags/*`],
    },
  ];
}

/** Role for pull-request previews and the nightly drift check. Writes nothing in AWS but a state lock file. */
export function previewPolicy(s: Scope): PolicyDocument {
  return doc([...stateStatements(s, false), ...readStatements(s)]);
}

/**
 * Role for `pulumi up` on the app stacks. It may manage only resources named
 * edge-triage-<stack>-*, and may create IAM roles only if they carry the
 * permissions boundary, so it cannot mint a role more powerful than the
 * workload needs.
 */
export function deployPolicy(s: Scope): PolicyDocument {
  const p = appPrefixes(s);
  const acct = s.accountId;
  const r = s.region;
  const roles = p.map((x) => `arn:aws:iam::${acct}:role/${x}*`);
  const boundary = { StringEquals: { "iam:PermissionsBoundary": s.boundaryArn } };

  return doc([
    ...stateStatements(s, true),
    ...readStatements(s),
    {
      Sid: "ManageAppBuckets",
      Effect: "Allow",
      // Full lifecycle of the stacks' own buckets and their objects, scoped by name.
      // The state bucket (edge-triage-state-*) does not match these prefixes.
      Action: ["s3:*"],
      Resource: p.map((x) => `arn:aws:s3:::${x}*`),
    },
    {
      Sid: "ManageFunctions",
      Effect: "Allow",
      // Full lifecycle of the stacks' functions, versions and aliases, scoped by name.
      Action: ["lambda:*"],
      Resource: p.map((x) => `arn:aws:lambda:${r}:${acct}:function:${x}*`),
    },
    {
      Sid: "CreateRolesOnlyWithBoundary",
      Effect: "Allow",
      Action: ["iam:CreateRole", "iam:PutRolePermissionsBoundary", "iam:PutRolePolicy", "iam:AttachRolePolicy", "iam:DetachRolePolicy"],
      Resource: roles,
      Condition: boundary,
    },
    {
      Sid: "ManageAppRoles",
      Effect: "Allow",
      Action: [
        "iam:DeleteRole",
        "iam:DeleteRolePolicy",
        "iam:UpdateRole",
        "iam:UpdateRoleDescription",
        "iam:UpdateAssumeRolePolicy",
        "iam:TagRole",
        "iam:UntagRole",
      ],
      Resource: roles,
    },
    {
      Sid: "PassAppRolesToServices",
      Effect: "Allow",
      Action: ["iam:PassRole"],
      Resource: roles,
      Condition: { StringEquals: { "iam:PassedToService": ["lambda.amazonaws.com", "apigateway.amazonaws.com", "events.amazonaws.com"] } },
    },
    {
      Sid: "NeverRemoveTheBoundary",
      Effect: "Deny",
      Action: ["iam:DeleteRolePermissionsBoundary"],
      Resource: "*", // No role in the account may lose its boundary through this role.
    },
    {
      Sid: "ManageApi",
      Effect: "Allow",
      Action: ["apigateway:GET", "apigateway:POST", "apigateway:PUT", "apigateway:PATCH", "apigateway:DELETE"],
      // API IDs are random, so the API cannot be scoped by name. /account (the
      // account-wide logging role) is deliberately absent.
      Resource: [`arn:aws:apigateway:${r}::/restapis`, `arn:aws:apigateway:${r}::/restapis/*`, `arn:aws:apigateway:${r}::/tags/*`],
    },
    {
      Sid: "AttachWafToApi",
      Effect: "Allow",
      Action: ["apigateway:SetWebACL"],
      Resource: `arn:aws:apigateway:${r}::/restapis/*/stages/*`, // Stage IDs are random; see ManageApi.
    },
    {
      Sid: "ManageWaf",
      Effect: "Allow",
      // Full lifecycle of the stacks' web ACLs, IP sets and rule groups, scoped by name.
      Action: ["wafv2:*"],
      Resource: p.flatMap((x) => [
        `arn:aws:wafv2:${r}:${acct}:regional/webacl/${x}*/*`,
        `arn:aws:wafv2:${r}:${acct}:regional/ipset/${x}*/*`,
        `arn:aws:wafv2:${r}:${acct}:regional/rulegroup/${x}*/*`,
      ]),
    },
    {
      Sid: "UseAwsManagedRuleGroups",
      Effect: "Allow",
      // A web ACL that references an AWS managed rule group is authorised
      // against the managed rule set as well as the ACL. Only create and
      // update, so the role can put AWS's rule groups into its own ACLs and
      // nothing else. Rule group names belong to AWS, so they are wildcarded.
      Action: ["wafv2:CreateWebACL", "wafv2:UpdateWebACL"],
      Resource: `arn:aws:wafv2:${r}:${acct}:regional/managedruleset/*/*`,
    },
    {
      Sid: "AssociateWafWithApiStages",
      Effect: "Allow",
      Action: ["wafv2:AssociateWebACL", "wafv2:DisassociateWebACL", "wafv2:GetWebACLForResource"],
      Resource: `arn:aws:apigateway:${r}::/restapis/*/stages/*`, // Stage IDs are random; see ManageApi.
    },
    {
      Sid: "ManageLogGroups",
      Effect: "Allow",
      // Full lifecycle of the stacks' log groups. WAF requires the aws-waf-logs- prefix.
      Action: ["logs:*"],
      Resource: p.flatMap((x) => [
        `arn:aws:logs:${r}:${acct}:log-group:aws-waf-logs-${x}*`,
        `arn:aws:logs:${r}:${acct}:log-group:/aws/lambda/${x}*`,
      ]),
    },
    {
      Sid: "WafLogDelivery",
      Effect: "Allow",
      Action: [
        // Account-level calls WAF logging needs to deliver to CloudWatch Logs.
        // They do not support resource-level scoping.
        "logs:CreateLogDelivery",
        "logs:DeleteLogDelivery",
        "logs:UpdateLogDelivery",
        "logs:PutResourcePolicy",
        "logs:DeleteResourcePolicy",
        "logs:DescribeResourcePolicies",
        "logs:DescribeLogGroups",
      ],
      Resource: "*",
    },
    {
      Sid: "WafLoggingServiceRole",
      Effect: "Allow",
      Action: ["iam:CreateServiceLinkedRole"],
      Resource: "*", // Narrowed by the condition to WAF's own logging role.
      Condition: { StringEquals: { "iam:AWSServiceName": "wafv2.amazonaws.com" } },
    },
    {
      Sid: "ManageAlarmsAndDashboards",
      Effect: "Allow",
      Action: ["cloudwatch:PutMetricAlarm", "cloudwatch:DeleteAlarms", "cloudwatch:TagResource", "cloudwatch:UntagResource", "cloudwatch:PutDashboard", "cloudwatch:DeleteDashboards"],
      Resource: p.flatMap((x) => [`arn:aws:cloudwatch:${r}:${acct}:alarm:${x}*`, `arn:aws:cloudwatch::${acct}:dashboard/${x}*`]),
    },
    {
      Sid: "ReadMetricsForPromotion",
      Effect: "Allow",
      Action: ["cloudwatch:GetMetricData", "cloudwatch:GetMetricStatistics"],
      Resource: "*", // Metric reads do not support resource-level scoping. Used by the promotion step.
    },
    {
      Sid: "ManageQueuesTopicsTablesRules",
      Effect: "Allow",
      // Full lifecycle of the stacks' dead-letter queues, alarm topics, state
      // tables and schedules, scoped by name.
      Action: ["sqs:*", "sns:*", "dynamodb:*", "events:*"],
      Resource: p.flatMap((x) => [
        `arn:aws:sqs:${r}:${acct}:${x}*`,
        `arn:aws:sns:${r}:${acct}:${x}*`,
        `arn:aws:dynamodb:${r}:${acct}:table/${x}*`,
        `arn:aws:events:${r}:${acct}:rule/${x}*`,
      ]),
    },
  ]);
}

/**
 * The ceiling for every role the app stacks create. Even if a pull request
 * grants a function `bedrock:*` or `iam:*`, the effective permissions are the
 * intersection with this document.
 */
export function workloadBoundary(s: Scope): PolicyDocument {
  const p = appPrefixes(s);
  const acct = s.accountId;
  const r = s.region;
  return doc([
    {
      Sid: "OwnLogs",
      Effect: "Allow",
      Action: ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
      Resource: p.map((x) => `arn:aws:logs:${r}:${acct}:log-group:/aws/lambda/${x}*`),
    },
    {
      Sid: "OwnBuckets",
      Effect: "Allow",
      Action: ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
      Resource: p.flatMap((x) => [`arn:aws:s3:::${x}*`]), // Bucket and its objects, scoped by name.
    },
    {
      Sid: "OneModel",
      Effect: "Allow",
      Action: ["bedrock:InvokeModel"],
      Resource: `arn:aws:bedrock:${r}::foundation-model/${s.modelId}`,
    },
    {
      Sid: "OwnBlockList",
      Effect: "Allow",
      Action: ["wafv2:GetIPSet", "wafv2:UpdateIPSet"],
      Resource: p.map((x) => `arn:aws:wafv2:${r}:${acct}:regional/ipset/${x}*/*`),
    },
    {
      Sid: "OwnQueuesAndTables",
      Effect: "Allow",
      Action: ["sqs:SendMessage", "dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem", "dynamodb:Query", "dynamodb:Scan"],
      Resource: p.flatMap((x) => [`arn:aws:sqs:${r}:${acct}:${x}*`, `arn:aws:dynamodb:${r}:${acct}:table/${x}*`]),
    },
    {
      Sid: "OwnMetrics",
      Effect: "Allow",
      Action: ["cloudwatch:PutMetricData"],
      Resource: "*", // PutMetricData has no resource-level scoping; the condition pins the namespace.
      Condition: { StringEquals: { "cloudwatch:namespace": "EdgeTriage" } },
    },
  ]);
}
