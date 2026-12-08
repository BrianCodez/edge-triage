import type * as pulumi from "@pulumi/pulumi";

/**
 * Cost Explorer service names for everything RFC-0001 section 4 uses. The
 * budget counts only these, because the account also runs unrelated workloads.
 * Bedrock is filtered by service rather than tag because model usage cannot
 * carry a cost-allocation tag.
 */
export const PROJECT_SERVICES = [
  "AWS WAF",
  "AWS Lambda",
  "Amazon API Gateway",
  "Amazon Bedrock",
  "Amazon Simple Storage Service",
  "AmazonCloudWatch",
  "Amazon Simple Queue Service",
  "Amazon Simple Notification Service",
  "Amazon DynamoDB",
];

/** Percent-of-budget alerts from issue #1, plus a first-cent alert that proves the path. */
export const ALERT_PERCENTAGES = [50, 80, 100];
export const FIRST_CENT_USD = 0.01;

export function budgetNotifications(email: pulumi.Input<string>) {
  const base = {
    comparisonOperator: "GREATER_THAN",
    notificationType: "ACTUAL",
    subscriberEmailAddresses: [email],
  };
  return [
    ...ALERT_PERCENTAGES.map((threshold) => ({ ...base, threshold, thresholdType: "PERCENTAGE" })),
    { ...base, threshold: FIRST_CENT_USD, thresholdType: "ABSOLUTE_VALUE" },
  ];
}
