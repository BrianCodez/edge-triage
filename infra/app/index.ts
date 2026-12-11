import * as pulumi from "@pulumi/pulumi";
import { createApp } from "./src/app";
import { buildTriage } from "./src/build";

const config = new pulumi.Config();

const app = createApp({
  stack: pulumi.getStack(),
  region: new pulumi.Config("aws").require("region"),
  team: config.require("team"),
  verdictRetentionDays: config.requireNumber("verdictRetentionDays"),
  triageCode: buildTriage(),
  burstPerMinute: config.getNumber("burstPerMinute") ?? 30,
  sourceHeader: config.get("sourceHeader") ?? "",
  logRetentionDays: config.getNumber("logRetentionDays") ?? 14,
  modelId: config.get("modelId") ?? "amazon.nova-micro-v1:0",
  modelCallsPerHour: config.getNumber("modelCallsPerHour") ?? 200,
  // Documentation range standing in for health checks and partners (RFC-0001 section 6).
  allowList: config.getObject<string[]>("allowList") ?? ["192.0.2.0/28"],
  // Rollback drill only (RFC-0001 section 5): "throw" ships a release that fails every invocation.
  faultInjection: config.get("faultInjection") ?? "",
  // M6 only: adopt a hand-built alarm (see src/observability.ts).
  importDlqAlarm: config.get("importDlqAlarm"),
});

export const verdictBucketName = app.verdictLog.bucket.bucket;
export const apiUrl = app.service.stage.invokeUrl;
export const triageFunctionName = app.service.fn.name;
export const triageAlias = app.service.alias.name;
export const triageVersion = app.service.fn.version; // The version this deploy published; the rollout step promotes it.
export const canaryAlarmName = app.observability.canaryHealth.name;
export const dashboardName = app.observability.dashboard.dashboardName;
export const deadLetterQueueUrl = app.service.dlq.url;
export const webAclName = app.service.webAcl.name;
export const wafLogGroupName = app.service.wafLogs.name;
export const blockListName = app.service.blockList.name;
export const stateTableName = app.service.stateTable.name;
