// npm run eval: run every case in evals/cases.jsonl through the real model,
// with the exact prompt and parser the triage function uses, and write
// evals/results.json. Commit that file with any prompt change; the
// `evals-current` check fails a pull request whose prompt or cases differ from
// the ones the results were produced from.
//
// Needs AWS credentials that may call bedrock:InvokeModel on the model. About
// 35 calls of a few hundred tokens each: well under one cent.
import { BedrockRuntimeClient, ConverseCommand } from "@aws-sdk/client-bedrock-runtime";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { makeJudge } from "../triage/src/model";
import { INFERENCE, PROMPT_VERSION } from "../triage/src/prompt";
import { parseWafLog } from "../triage/src/request";
import { decide } from "../triage/src/triage";
import { EvalCase, EvalResult, failures, summarise } from "./score.mts";

const MODEL_ID = process.env.MODEL_ID ?? "amazon.nova-micro-v1:0";
const sha256 = (path: string) => createHash("sha256").update(readFileSync(path, "utf8")).digest("hex");
const BROWSER = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0";

async function main() {
  const cases: EvalCase[] = readFileSync("evals/cases.jsonl", "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
  const bedrock = new BedrockRuntimeClient({ region: process.env.AWS_REGION ?? "us-east-1" });
  let inputTokens = 0;
  let outputTokens = 0;
  const judge = makeJudge({
    takeCall: async () => true,
    async invoke(system, user) {
      const res = await bedrock.send(new ConverseCommand({ modelId: MODEL_ID, system: [{ text: system }], messages: [{ role: "user", content: [{ text: user }] }], inferenceConfig: { ...INFERENCE } }));
      inputTokens += res.usage?.inputTokens ?? 0;
      outputTokens += res.usage?.outputTokens ?? 0;
      return { text: (res.output?.message?.content ?? []).map((c) => c.text ?? "").join(""), inputTokens: res.usage?.inputTokens ?? 0, outputTokens: res.usage?.outputTokens ?? 0 };
    },
  });

  const results: EvalResult[] = [];
  for (const c of cases) {
    const headers = [...(c.request.ua === "" ? [] : [{ name: "User-Agent", value: c.request.ua ?? BROWSER }])];
    const line = JSON.stringify({ timestamp: Date.now(), action: "ALLOW", httpRequest: { clientIp: "203.0.113.200", uri: c.request.uri, args: c.request.args ?? "", httpMethod: c.request.method, headers } });
    const req = parseWafLog(line)!;
    const decision = decide(req, 1, { burstPerMinute: 30 });
    if (decision?.verdict !== "gray") throw new Error(`case ${c.id} is not a gray-area request (fixed rules give ${JSON.stringify(decision)}); it would never reach the model`);
    const v = await judge(req, decision.signals);
    const ok = c.acceptable.includes(v.verdict);
    console.log(`${ok ? "✓" : "✗"} ${c.id.padEnd(24)} ${v.verdict.padEnd(6)} (want ${c.acceptable.join("/")})  ${v.reason}`);
    results.push({ id: c.id, category: c.category, acceptable: c.acceptable, got: v.verdict, decidedBy: v.decidedBy, reason: v.reason });
  }

  const summary = summarise(results);
  const report = {
    model: MODEL_ID,
    promptVersion: PROMPT_VERSION,
    promptSha256: sha256("triage/src/prompt.ts"),
    casesSha256: sha256("evals/cases.jsonl"),
    ranAt: new Date().toISOString(),
    tokens: { input: inputTokens, output: outputTokens },
    summary,
    results,
  };
  writeFileSync("evals/results.json", JSON.stringify(report, null, 2) + "\n");
  console.log(`\n${summary.acceptable}/${summary.cases} acceptable (accuracy ${summary.accuracy}), unsafe allows ${summary.unsafeAllows}, false blocks ${summary.falseBlocks}, fallbacks ${summary.fallbacks}; ${inputTokens} input and ${outputTokens} output tokens`);
  const failed = failures(summary);
  if (failed.length) {
    console.error(`FAIL: ${failed.join("; ")}`);
    process.exit(1);
  }
  console.log("PASS. Commit evals/results.json with the prompt change.");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
