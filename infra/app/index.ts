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
});

export const verdictBucketName = app.verdictLog.bucket.bucket;
export const apiUrl = app.service.stage.invokeUrl;
export const triageFunctionName = app.service.fn.name;
export const triageAlias = app.service.alias.name;
export const deadLetterQueueUrl = app.service.dlq.url;
export const webAclName = app.service.webAcl.name;
export const wafLogGroupName = app.service.wafLogs.name;
