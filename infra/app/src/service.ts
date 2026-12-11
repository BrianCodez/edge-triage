// M3: the test API behind AWS WAF, WAF logs delivered to the triage function,
// and the state the function needs. See RFC-0001 section 4.

import * as aws from "@pulumi/aws";
import * as pulumi from "@pulumi/pulumi";
import { createHash } from "node:crypto";

export const BOUNDARY_POLICY = "edge-triage-workload-boundary";
/** The API stage. WAF logs paths with it in front, so triage strips it. */
export const STAGE = "live";

export interface ServiceArgs {
  prefix: string;
  stack: string;
  accountId: pulumi.Input<string>;
  verdictBucket: aws.s3.Bucket;
  triageCode: pulumi.asset.Archive;
  /** Requests per source per minute above which the burst rule fires. */
  burstPerMinute: number;
  /** Header triage trusts for the source address; empty means the socket address. */
  sourceHeader: string;
  logRetentionDays: number;
}

export function createService(args: ServiceArgs, opts: pulumi.CustomResourceOptions) {
  const { prefix } = args;
  const boundaryArn = pulumi.interpolate`arn:aws:iam::${args.accountId}:policy/${BOUNDARY_POLICY}`;

  // --- State: burst counters now; strike counts and block expiry from M4 ----
  const stateTable = new aws.dynamodb.Table(`${prefix}-state`, {
    billingMode: "PAY_PER_REQUEST", // No hourly charge; pennies per million requests.
    hashKey: "pk",
    attributes: [{ name: "pk", type: "S" }],
    ttl: { attributeName: "expiresAt", enabled: true },
  }, opts);

  // --- Dead-letter queue for batches that fail after Lambda's retries --------
  const dlq = new aws.sqs.Queue(`${prefix}-triage-dlq`, {
    messageRetentionSeconds: 14 * 24 * 3600,
    sqsManagedSseEnabled: true,
  }, opts);

  // --- Triage function ---------------------------------------------------------
  const functionLogs = new aws.cloudwatch.LogGroup(`${prefix}-triage-logs`, {
    name: `/aws/lambda/${prefix}-triage`,
    retentionInDays: args.logRetentionDays,
  }, opts);

  const role = new aws.iam.Role(`${prefix}-triage-role`, {
    description: "edge-triage triage function",
    assumeRolePolicy: JSON.stringify({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Principal: { Service: "lambda.amazonaws.com" }, Action: "sts:AssumeRole" }],
    }),
    permissionsBoundary: boundaryArn,
  }, opts);

  const rolePolicy = new aws.iam.RolePolicy(`${prefix}-triage-policy`, {
    role: role.name,
    policy: pulumi.jsonStringify({
      Version: "2012-10-17",
      Statement: [
        { Sid: "OwnLogs", Effect: "Allow", Action: ["logs:CreateLogStream", "logs:PutLogEvents"], Resource: pulumi.interpolate`${functionLogs.arn}:*` },
        { Sid: "WriteVerdicts", Effect: "Allow", Action: ["s3:PutObject"], Resource: pulumi.interpolate`${args.verdictBucket.arn}/verdicts/*` },
        { Sid: "CountBursts", Effect: "Allow", Action: ["dynamodb:UpdateItem"], Resource: stateTable.arn },
        { Sid: "DeadLetters", Effect: "Allow", Action: ["sqs:SendMessage"], Resource: dlq.arn },
      ],
    }),
  }, opts);

  const fn = new aws.lambda.Function(`${prefix}-triage`, {
    description: "edge-triage: fixed rules first, verdict per suspicious request",
    runtime: "nodejs24.x",
    architectures: ["arm64"], // About 20% cheaper per GB-second than x86.
    handler: "index.handler",
    code: args.triageCode,
    role: role.arn,
    memorySize: 256,
    timeout: 60,
    publish: true, // Every code change is a numbered version; the alias picks which one runs.
    environment: {
      variables: {
        STACK: args.stack,
        VERDICT_BUCKET: args.verdictBucket.bucket,
        STATE_TABLE: stateTable.name,
        BURST_PER_MINUTE: String(args.burstPerMinute),
        SOURCE_HEADER: args.sourceHeader,
        PATH_PREFIX: `/${STAGE}`,
      },
    },
    loggingConfig: { logFormat: "Text", logGroup: functionLogs.name },
  }, { ...opts, dependsOn: [rolePolicy] });

  // Callers invoke the alias, never the function directly. M5 splits the
  // alias's traffic between two versions for the 10% rollout.
  const alias = new aws.lambda.Alias(`${prefix}-triage-live`, {
    name: "live",
    functionName: fn.name,
    functionVersion: fn.version,
  }, opts);

  new aws.lambda.FunctionEventInvokeConfig(`${prefix}-triage-async`, {
    functionName: fn.name,
    qualifier: alias.name,
    maximumRetryAttempts: 2,
    maximumEventAgeInSeconds: 3600,
    destinationConfig: { onFailure: { destination: dlq.arn } },
  }, opts);

  // --- Test API: mock responses, so there is no compute behind it ------------
  const api = new aws.apigateway.RestApi(`${prefix}-api`, {
    description: "edge-triage test API: something to protect and send synthetic traffic to",
    endpointConfiguration: { types: "REGIONAL" },
  }, opts);

  const proxy = new aws.apigateway.Resource(`${prefix}-api-proxy`, {
    restApi: api.id,
    parentId: api.rootResourceId,
    pathPart: "{proxy+}",
  }, opts);

  const routes = [
    { name: "root", resourceId: api.rootResourceId, httpMethod: "GET" },
    { name: "proxy", resourceId: proxy.id, httpMethod: "ANY" },
  ];
  const routeParts = routes.map((r) => mockRoute(`${prefix}-api-${r.name}`, api, r.resourceId, r.httpMethod, opts));

  const deployment = new aws.apigateway.Deployment(`${prefix}-api-deployment`, {
    restApi: api.id,
    // Redeploy whenever the route definitions change.
    triggers: { routes: createHash("sha256").update(JSON.stringify(routes.map((r) => [r.name, r.httpMethod]))).digest("hex") },
  }, { ...opts, dependsOn: routeParts.flat() });

  const stage = new aws.apigateway.Stage(`${prefix}-api-stage`, {
    restApi: api.id,
    deployment: deployment.id,
    stageName: STAGE,
  }, opts);

  new aws.apigateway.MethodSettings(`${prefix}-api-throttle`, {
    restApi: api.id,
    stageName: stage.stageName,
    methodPath: "*/*",
    // A cost guard as much as a safety one: caps what a runaway script can send.
    settings: { throttlingRateLimit: 20, throttlingBurstLimit: 40, metricsEnabled: false },
  }, opts);

  // --- WAF ---------------------------------------------------------------------
  // The block list is written by the triage function at runtime (M4), so
  // Pulumi creates it empty and then ignores its contents. Without this, every
  // deploy would wipe active blocks and the drift check would flag them.
  const blockList = new aws.wafv2.IpSet(`${prefix}-blocklist`, {
    description: "Sources edge-triage confirmed as bad. Entries expire.",
    scope: "REGIONAL",
    ipAddressVersion: "IPV4",
    addresses: [],
  }, { ...opts, ignoreChanges: ["addresses"] });

  const visibility = (metricName: string) => ({ cloudwatchMetricsEnabled: true, sampledRequestsEnabled: true, metricName });
  const managed = (name: string, priority: number) => ({
    name: `aws-${name}`,
    priority,
    overrideAction: { none: {} },
    statement: { managedRuleGroupStatement: { vendorName: "AWS", name } },
    visibilityConfig: visibility(`${prefix}-${name}`),
  });

  const webAcl = new aws.wafv2.WebAcl(`${prefix}-acl`, {
    description: "edge-triage test API firewall",
    scope: "REGIONAL",
    defaultAction: { allow: {} },
    rules: [
      {
        name: "block-list",
        priority: 0,
        action: { block: {} },
        statement: {
          ipSetReferenceStatement: {
            arn: blockList.arn,
            // Test harness: synthetic sources arrive in X-Forwarded-For (RFC-0001 section 4).
            ipSetForwardedIpConfig: { headerName: "X-Forwarded-For", fallbackBehavior: "NO_MATCH", position: "FIRST" },
          },
        },
        visibilityConfig: visibility(`${prefix}-block-list`),
      },
      managed("AWSManagedRulesCommonRuleSet", 1),
      managed("AWSManagedRulesKnownBadInputsRuleSet", 2),
    ],
    visibilityConfig: visibility(`${prefix}-acl`),
  }, opts);

  new aws.wafv2.WebAclAssociation(`${prefix}-acl-api`, {
    resourceArn: stage.arn,
    webAclArn: webAcl.arn,
  }, opts);

  // --- WAF logs to the triage function -----------------------------------------
  const wafLogs = new aws.cloudwatch.LogGroup(`${prefix}-waf-logs`, {
    name: `aws-waf-logs-${prefix}-requests`, // WAF requires the aws-waf-logs- prefix; the deploy role requires edge-triage-<stack>-.
    retentionInDays: args.logRetentionDays,
  }, opts);

  new aws.wafv2.WebAclLoggingConfiguration(`${prefix}-acl-logging`, {
    resourceArn: webAcl.arn,
    logDestinationConfigs: [wafLogs.arn],
    // Credentials never leave WAF: these headers are replaced before logging.
    redactedFields: [{ singleHeader: { name: "authorization" } }, { singleHeader: { name: "cookie" } }],
    // Only requests WAF allowed are triaged; blocked ones are already handled.
    loggingFilter: {
      defaultBehavior: "DROP",
      filters: [
        {
          behavior: "KEEP",
          requirement: "MEETS_ANY",
          conditions: [{ actionCondition: { action: "ALLOW" } }, { actionCondition: { action: "COUNT" } }],
        },
      ],
    },
  }, opts);

  const invokeFromLogs = new aws.lambda.Permission(`${prefix}-triage-from-logs`, {
    action: "lambda:InvokeFunction",
    function: fn.name,
    qualifier: alias.name,
    principal: "logs.amazonaws.com",
    sourceArn: pulumi.interpolate`${wafLogs.arn}:*`,
    sourceAccount: args.accountId,
  }, opts);

  new aws.cloudwatch.LogSubscriptionFilter(`${prefix}-triage-subscription`, {
    logGroup: wafLogs.name,
    filterPattern: "",
    destinationArn: alias.arn,
  }, { ...opts, dependsOn: [invokeFromLogs] });

  return { stateTable, dlq, functionLogs, role, fn, alias, api, stage, blockList, webAcl, wafLogs };
}

/** A route that answers 200 with a small JSON body and runs no code. */
function mockRoute(name: string, api: aws.apigateway.RestApi, resourceId: pulumi.Input<string>, httpMethod: string, opts: pulumi.CustomResourceOptions) {
  const method = new aws.apigateway.Method(`${name}-method`, {
    restApi: api.id,
    resourceId,
    httpMethod,
    authorization: "NONE",
  }, opts);
  const integration = new aws.apigateway.Integration(`${name}-integration`, {
    restApi: api.id,
    resourceId,
    httpMethod: method.httpMethod,
    type: "MOCK",
    requestTemplates: { "application/json": '{"statusCode": 200}' },
  }, opts);
  const methodResponse = new aws.apigateway.MethodResponse(`${name}-response`, {
    restApi: api.id,
    resourceId,
    httpMethod: method.httpMethod,
    statusCode: "200",
  }, opts);
  const integrationResponse = new aws.apigateway.IntegrationResponse(`${name}-integration-response`, {
    restApi: api.id,
    resourceId,
    httpMethod: method.httpMethod,
    statusCode: methodResponse.statusCode,
    responseTemplates: { "application/json": '{"status":"ok"}' },
  }, { ...opts, dependsOn: [integration] });
  return [method, integration, methodResponse, integrationResponse];
}
