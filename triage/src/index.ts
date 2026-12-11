// The deployed handler: makeHandler wired to real AWS clients. Configuration
// comes from environment variables set by the app stack.
import { DynamoDBClient, UpdateItemCommand } from "@aws-sdk/client-dynamodb";
import { PutObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { makeHandler } from "./handler";

const env = (name: string) => {
  const value = process.env[name];
  if (!value) throw new Error(`missing environment variable ${name}`);
  return value;
};

const s3 = new S3Client({});
const dynamo = new DynamoDBClient({});
const bucket = env("VERDICT_BUCKET");
const table = env("STATE_TABLE");
const stack = env("STACK");

export const handler = makeHandler({
  config: {
    stack,
    burstPerMinute: Number(process.env.BURST_PER_MINUTE ?? "30"),
    sourceHeader: process.env.SOURCE_HEADER || undefined,
    pathPrefix: process.env.PATH_PREFIX || undefined,
  },
  now: () => new Date(),

  async countRequests(source, minute, count) {
    const res = await dynamo.send(
      new UpdateItemCommand({
        TableName: table,
        Key: { pk: { S: `burst#${source}#${minute}` } },
        UpdateExpression: "ADD #n :n SET expiresAt = :ttl",
        ExpressionAttributeNames: { "#n": "count" },
        ExpressionAttributeValues: {
          ":n": { N: String(count) },
          ":ttl": { N: String(Math.floor(Date.now() / 1000) + 600) }, // counters expire after 10 minutes
        },
        ReturnValues: "UPDATED_NEW",
      }),
    );
    return Number(res.Attributes?.count?.N ?? count);
  },

  async putVerdicts(key, records) {
    await s3.send(
      new PutObjectCommand({
        Bucket: bucket,
        Key: key,
        Body: records.map((r) => JSON.stringify(r)).join("\n") + "\n",
        ContentType: "application/x-ndjson",
      }),
    );
  },

  // CloudWatch embedded metric format: one JSON line on stdout becomes metrics,
  // with no PutMetricData call and no extra permission.
  emitMetrics(metrics) {
    const names = Object.keys(metrics);
    process.stdout.write(
      JSON.stringify({
        _aws: {
          Timestamp: Date.now(),
          CloudWatchMetrics: [
            {
              Namespace: "EdgeTriage",
              Dimensions: [["Stack"]],
              Metrics: names.map((Name) => ({ Name, Unit: Name.endsWith("Seconds") ? "Seconds" : "Count" })),
            },
          ],
        },
        Stack: stack,
        ...metrics,
      }) + "\n",
    );
  },
});
