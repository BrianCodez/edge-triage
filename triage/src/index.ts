// The deployed handler: makeHandler wired to real AWS clients. Configuration
// comes from environment variables set by the app stack.
import { BedrockRuntimeClient, ConverseCommand } from "@aws-sdk/client-bedrock-runtime";
import { DynamoDBClient, PutItemCommand, ScanCommand, UpdateItemCommand } from "@aws-sdk/client-dynamodb";
import { PutObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { GetIPSetCommand, UpdateIPSetCommand, WAFV2Client } from "@aws-sdk/client-wafv2";
import { ActiveBlock, makeEnforcer } from "./blocking";
import { makeHandler } from "./handler";
import { makeJudge } from "./model";
import { INFERENCE } from "./prompt";

const env = (name: string) => {
  const value = process.env[name];
  if (!value) throw new Error(`missing environment variable ${name}`);
  return value;
};
const num = (name: string, fallback: number) => Number(process.env[name] ?? fallback);

const s3 = new S3Client({});
const dynamo = new DynamoDBClient({});
const bedrock = new BedrockRuntimeClient({});
const waf = new WAFV2Client({});
const bucket = env("VERDICT_BUCKET");
const table = env("STATE_TABLE");
const stack = env("STACK");
const modelId = env("MODEL_ID");
const modelCallsPerHour = num("MODEL_CALLS_PER_HOUR", 200);
const blockListName = env("BLOCK_LIST_NAME");
const blockListId = env("BLOCK_LIST_ID");
const epoch = () => Math.floor(Date.now() / 1000);

/** ADD to a counter item and return the new total. Items expire through the table's TTL. */
async function addTo(pk: string, n: number, expiresAt: number): Promise<number> {
  const res = await dynamo.send(
    new UpdateItemCommand({
      TableName: table,
      Key: { pk: { S: pk } },
      UpdateExpression: "ADD #n :n SET expiresAt = :ttl",
      ExpressionAttributeNames: { "#n": "count" },
      ExpressionAttributeValues: { ":n": { N: String(n) }, ":ttl": { N: String(expiresAt) } },
      ReturnValues: "UPDATED_NEW",
    }),
  );
  return Number(res.Attributes?.count?.N ?? n);
}

const enforcer = makeEnforcer({
  now: () => new Date(),
  config: {
    allowList: (process.env.ALLOW_LIST ?? "").split(",").filter(Boolean),
    strikesToBlock: num("STRIKES_TO_BLOCK", 3),
    strikeWindowMinutes: num("STRIKE_WINDOW_MINUTES", 15),
    blockMinutes: num("BLOCK_MINUTES", 60),
    maxBlocked: num("MAX_BLOCKED", 50),
  },
  store: {
    addStrike: (source, windowStart, expiresAt) => addTo(`strike#${source}#${windowStart}`, 1, expiresAt),
    async putBlock(source, expiresAt, reason) {
      await dynamo.send(
        new PutItemCommand({
          TableName: table,
          Item: { pk: { S: `block#${source}` }, expiresAt: { N: String(expiresAt) }, reason: { S: reason }, blockedAt: { N: String(epoch()) } },
        }),
      );
    },
    async activeBlocks(now) {
      const found: ActiveBlock[] = [];
      let start: Record<string, any> | undefined;
      do {
        const page = await dynamo.send(
          new ScanCommand({
            TableName: table,
            FilterExpression: "begins_with(pk, :b) AND expiresAt > :now",
            ExpressionAttributeValues: { ":b": { S: "block#" }, ":now": { N: String(now) } },
            ExclusiveStartKey: start,
          }),
        );
        for (const item of page.Items ?? []) found.push({ source: item.pk.S!.slice("block#".length), expiresAt: Number(item.expiresAt.N) });
        start = page.LastEvaluatedKey;
      } while (start);
      return found;
    },
  },
  blockList: {
    // WAF uses optimistic locking: read the set and its lock token, write it
    // back with the token, and retry if someone else wrote in between.
    async replace(addresses) {
      for (let attempt = 1; ; attempt++) {
        const current = await waf.send(new GetIPSetCommand({ Name: blockListName, Id: blockListId, Scope: "REGIONAL" }));
        const have = [...(current.IPSet?.Addresses ?? [])].sort();
        if (have.join(",") === [...addresses].sort().join(",")) return false;
        try {
          // UpdateIPSet replaces the whole set, so the description must be sent
          // back too, or it is wiped. Found by the first drift check.
          await waf.send(
            new UpdateIPSetCommand({ Name: blockListName, Id: blockListId, Scope: "REGIONAL", Addresses: addresses, Description: current.IPSet?.Description, LockToken: current.LockToken }),
          );
          return true;
        } catch (err) {
          if ((err as Error).name !== "WAFOptimisticLockException" || attempt >= 4) throw err;
        }
      }
    },
  },
});

const judge = makeJudge({
  async takeCall() {
    const hour = new Date().toISOString().slice(0, 13);
    return (await addTo(`modelcalls#${hour}`, 1, epoch() + 7200)) <= modelCallsPerHour;
  },
  async invoke(system, user) {
    const res = await bedrock.send(
      new ConverseCommand({
        modelId,
        system: [{ text: system }],
        messages: [{ role: "user", content: [{ text: user }] }],
        inferenceConfig: { ...INFERENCE },
      }),
    );
    const text = (res.output?.message?.content ?? []).map((c) => c.text ?? "").join("");
    return { text, inputTokens: res.usage?.inputTokens ?? 0, outputTokens: res.usage?.outputTokens ?? 0 };
  },
});

const triage = makeHandler({
  config: {
    stack,
    burstPerMinute: num("BURST_PER_MINUTE", 30),
    sourceHeader: process.env.SOURCE_HEADER || undefined,
    pathPrefix: process.env.PATH_PREFIX || undefined,
  },
  now: () => new Date(),
  countRequests: (source, minute, count) => addTo(`burst#${source}#${minute}`, count, epoch() + 600), // counters expire after 10 minutes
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
  judge,
  enforce: enforcer.enforce,
  sweep: enforcer.sweep,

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

/**
 * Fault injection for the rollback drill (RFC-0001 section 5). With
 * FAULT_INJECTION=throw, this version fails every invocation. The rollout
 * must catch it at 10% and roll back; it never reaches 100%.
 */
export const handler: typeof triage =
  process.env.FAULT_INJECTION === "throw"
    ? async () => {
        throw new Error("fault injection: this release is deliberately broken (FAULT_INJECTION=throw)");
      }
    : triage;
