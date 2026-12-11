// M5: the alarms that decide a rollout, the SLO and its error-budget alarms,
// and one dashboard. See RFC-0001 sections 5 and 7.
//
// The SLO: 99% of suspicious requests get a verdict within 5 minutes,
// measured over 7 days. The error budget is the other 1%. Burn rate is how
// fast the budget is being spent: at 1x it lasts exactly the 7 days. The two
// alarms follow the Google SRE workbook's multi-window pattern, scaled to a
// 7-day window: 14.4x over 1 hour (the budget would be gone in about 12
// hours) and 6x over 6 hours (gone in about a day).

import * as aws from "@pulumi/aws";
import * as pulumi from "@pulumi/pulumi";

export const SLO_TARGET = 0.99;
export const BURN_ALARMS = [
  { name: "fast", windowSeconds: 3600, burnRate: 14.4 },
  { name: "slow", windowSeconds: 6 * 3600, burnRate: 6 },
] as const;

export interface ObservabilityArgs {
  prefix: string;
  stack: string;
  region: string;
  fn: aws.lambda.Function;
  alias: aws.lambda.Alias;
  dlq: aws.sqs.Queue;
  /**
   * M6: the dead-letter alarm was first built by hand in the console for dev.
   * Set to its name to adopt that alarm into the code instead of creating a
   * new one. Remove it once the import has deployed: a rebuilt stack has no
   * hand-built alarm to adopt.
   */
  importDlqAlarm?: string;
}

export function createObservability(args: ObservabilityArgs, opts: pulumi.CustomResourceOptions) {
  const { prefix, stack, fn, alias } = args;

  // The rollout's health signal: errors in the newest version only, counted
  // through the alias. Lambda reports alias invocations by ExecutedVersion,
  // so the canary's errors are not mixed with the stable version's. Every
  // deploy re-points this alarm at the version it just published.
  const canaryHealth = new aws.cloudwatch.MetricAlarm(`${prefix}-triage-canary-errors`, {
    alarmDescription: "edge-triage: the newest triage version is failing. The rollout step rolls back while this is in ALARM.",
    namespace: "AWS/Lambda",
    metricName: "Errors",
    dimensions: { FunctionName: fn.name, Resource: pulumi.interpolate`${fn.name}:${alias.name}`, ExecutedVersion: fn.version },
    statistic: "Sum",
    period: 60,
    evaluationPeriods: 1,
    threshold: 1,
    comparisonOperator: "GreaterThanOrEqualToThreshold",
    treatMissingData: "notBreaching", // No invocations is not a failure.
  }, opts);

  // Error-budget burn: bad events are verdicts written later than the objective.
  const metric = (id: string, metricName: string, period: number) => ({
    id,
    returnData: false,
    metric: { namespace: "EdgeTriage", metricName, dimensions: { Stack: stack }, period, stat: "Sum" },
  });
  const burnAlarms = BURN_ALARMS.map(({ name, windowSeconds, burnRate }) => {
    const threshold = Math.round(burnRate * (1 - SLO_TARGET) * 10_000) / 10_000;
    return new aws.cloudwatch.MetricAlarm(`${prefix}-slo-${name}-burn`, {
      alarmDescription: `edge-triage: the verdict SLO's error budget is burning at ${burnRate}x or more over ${windowSeconds / 3600} h (late verdicts above ${threshold * 100}%).`,
      metricQueries: [
        metric("total", "Verdicts", windowSeconds),
        metric("good", "VerdictsWithinObjective", windowSeconds),
        { id: "bad_ratio", expression: "IF(total > 0, (total - good) / total, 0)", label: "Share of verdicts later than 5 minutes", returnData: true },
      ],
      evaluationPeriods: 1,
      threshold,
      comparisonOperator: "GreaterThanThreshold",
      treatMissingData: "notBreaching",
    }, opts);
  });

  // Any message in the dead-letter queue is a batch of requests that got no
  // verdict after three attempts. Zero tolerance: it alarms on the first one.
  // Explicitly named so it matches the hand-built alarm it adopted (M6).
  const dlqAlarm = new aws.cloudwatch.MetricAlarm(`${prefix}-dlq-not-empty`, {
    name: `${prefix}-dlq-not-empty`,
    alarmDescription: "Triage batches failed three times and are waiting in the dead-letter queue",
    namespace: "AWS/SQS",
    metricName: "ApproximateNumberOfMessagesVisible",
    dimensions: { QueueName: args.dlq.name },
    statistic: "Maximum",
    period: 300,
    evaluationPeriods: 1,
    threshold: 1,
    comparisonOperator: "GreaterThanOrEqualToThreshold",
    treatMissingData: "notBreaching",
  }, { ...opts, ...(args.importDlqAlarm ? { import: args.importDlqAlarm } : {}) });

  const dashboard = new aws.cloudwatch.Dashboard(`${prefix}-overview`, {
    dashboardName: `${prefix}-overview`,
    dashboardBody: pulumi.jsonStringify(dashboardBody({ ...args, canaryHealth, burnAlarms: [...burnAlarms, dlqAlarm] })),
  }, opts);

  return { canaryHealth, burnAlarms, dlqAlarm, dashboard };
}

function dashboardBody(a: ObservabilityArgs & { canaryHealth: aws.cloudwatch.MetricAlarm; burnAlarms: aws.cloudwatch.MetricAlarm[] }) {
  const et = (name: string, label: string) => ["EdgeTriage", name, "Stack", a.stack, { label }];
  const widget = (x: number, y: number, w: number, h: number, title: string, properties: object) => ({
    type: "metric",
    x,
    y,
    width: w,
    height: h,
    properties: { title, region: a.region, period: 300, stat: "Sum", view: "timeSeries", ...properties },
  });
  return {
    widgets: [
      { type: "text", x: 0, y: 0, width: 24, height: 2, properties: { markdown: `## edge-triage (${a.stack})\nFixed rules first, the model for the gray area, one verdict per suspicious request. SLO: 99% of verdicts within 5 minutes over 7 days.` } },
      { type: "alarm", x: 0, y: 2, width: 24, height: 2, properties: { title: "Alarms", alarms: [a.canaryHealth.arn, ...a.burnAlarms.map((b) => b.arn)] } },
      widget(0, 4, 12, 6, "Who decided", { stacked: true, metrics: [et("RuleVerdicts", "Fixed rules"), et("ModelVerdicts", "Model"), et("FallbackVerdicts", "Fallback (watch)")] }),
      widget(12, 4, 12, 6, "SLO: verdicts within 5 minutes", {
        metrics: [
          [{ expression: "IF(total > 0, 100 * good / total)", label: "Within objective (%)", id: "sli" }],
          [...et("Verdicts", "Verdicts").slice(0, 4), { id: "total", visible: false }],
          [...et("VerdictsWithinObjective", "Good").slice(0, 4), { id: "good", visible: false }],
        ],
        yAxis: { left: { min: 0, max: 100 } },
        annotations: { horizontal: [{ value: 99, label: "Objective" }] },
      }),
      widget(0, 10, 8, 6, "Triage errors by version", {
        metrics: [[{ expression: pulumi.interpolate`SEARCH('{AWS/Lambda,FunctionName,Resource,ExecutedVersion} MetricName="Errors" FunctionName="${a.fn.name}"', 'Sum', 60)`, id: "e", label: "" }]],
        period: 60,
      }),
      widget(8, 10, 8, 6, "Verdict latency (max, seconds)", { stat: "Maximum", metrics: [et("MaxVerdictLatencySeconds", "Max latency")], annotations: { horizontal: [{ value: 300, label: "Objective" }] } }),
      widget(16, 10, 8, 6, "Blocks and dead letters", {
        metrics: [et("Blocks", "New blocks"), [...et("ActiveBlocks", "Active blocks").slice(0, 4), { stat: "Maximum", label: "Active blocks" }], ["AWS/SQS", "ApproximateNumberOfMessagesVisible", "QueueName", a.dlq.name, { stat: "Maximum", label: "Dead-letter queue" }]],
      }),
      widget(0, 16, 12, 6, "Model usage", { metrics: [et("ModelCalls", "Calls"), [...et("ModelInputTokens", "Input tokens").slice(0, 4), { yAxis: "right", label: "Input tokens" }], [...et("ModelOutputTokens", "Output tokens").slice(0, 4), { yAxis: "right", label: "Output tokens" }]] }),
      widget(12, 16, 12, 6, "Requests seen and verdicts", { metrics: [et("RequestsSeen", "Requests seen"), et("Verdicts", "Verdicts")] }),
    ],
  };
}
