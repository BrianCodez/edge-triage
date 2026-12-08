import * as pulumi from "@pulumi/pulumi";
import { createApp } from "./src/app";

const config = new pulumi.Config();

const app = createApp({
  stack: pulumi.getStack(),
  region: new pulumi.Config("aws").require("region"),
  team: config.require("team"),
  verdictRetentionDays: config.requireNumber("verdictRetentionDays"),
});

export const verdictBucketName = app.verdictLog.bucket.bucket;
