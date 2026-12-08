// npm run cost [-- --by-service]
//
// Month-to-date spend for edge-triage, read from the project's AWS budget.
// Reading a budget is free. --by-service adds a per-service breakdown from
// Cost Explorer, which AWS charges $0.01 per call, so it is opt-in.
//
// The service list comes from the budget's own filter, so the breakdown and
// the budget always count the same thing. Uses the AWS CLI so that an
// `aws login` session works without extra setup. Never prints the account ID.

import { execFileSync } from "node:child_process";

const BUDGET = process.env.EDGE_TRIAGE_BUDGET ?? "edge-triage";
const args = process.argv.slice(2);
const byService = args.includes("--by-service");
if (args.some((a) => a !== "--by-service")) {
  console.error("usage: npm run cost [-- --by-service]");
  process.exit(2);
}

let account = "";
const mask = (text: string) => (account ? text.split(account).join("<account>") : text);

function aws(cmd: string[]): any {
  try {
    return JSON.parse(execFileSync("aws", [...cmd, "--output", "json"], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }));
  } catch (err: any) {
    const detail = mask(String(err.stderr ?? err.message)).trim();
    throw new Error(`aws ${cmd.slice(0, 2).join(" ")} failed: ${detail}`);
  }
}

const usd = (amount: string | number | undefined) => (amount === undefined ? "n/a" : `$${Number(amount).toFixed(2)}`);

function main() {
  account = aws(["sts", "get-caller-identity"]).Account;

  let budget: any;
  try {
    budget = aws(["budgets", "describe-budget", "--account-id", account, "--budget-name", BUDGET]).Budget;
  } catch (err) {
    console.error(`Could not read the "${BUDGET}" budget. Is the bootstrap stack applied, and are you signed in (aws login)?`);
    console.error((err as Error).message);
    process.exit(1);
  }

  const limit = Number(budget.BudgetLimit.Amount);
  const actual = Number(budget.CalculatedSpend?.ActualSpend?.Amount ?? 0);
  const forecast = budget.CalculatedSpend?.ForecastedSpend?.Amount;
  const pct = limit > 0 ? Math.round((actual / limit) * 100) : 0;
  const now = new Date();
  const month = now.toLocaleString("en-US", { month: "long", year: "numeric", timeZone: "UTC" });
  const updated = budget.LastUpdatedTime ? new Date(budget.LastUpdatedTime).toLocaleString("en-US", { dateStyle: "medium", timeStyle: "short" }) : "unknown";

  console.log(`edge-triage spend, ${month}`);
  console.log(`  Month to date  ${usd(actual)} of ${usd(limit)} budget (${pct}%)`);
  console.log(`  Forecast       ${forecast === undefined ? "not available yet (AWS needs spend history)" : usd(forecast)}`);
  console.log(`  AWS updated    ${updated} (budget data refreshes up to 3 times a day)`);

  if (!byService) return;

  const services: string[] = budget.CostFilters?.Service ?? [];
  if (services.length === 0) {
    console.log("  The budget has no service filter, so there is nothing to break down.");
    return;
  }
  const start = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1)).toISOString().slice(0, 10);
  const end = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1)).toISOString().slice(0, 10);
  console.log("\nBy service, from Cost Explorer (this call costs $0.01):");
  const ce = aws([
    "ce", "get-cost-and-usage",
    "--time-period", `Start=${start},End=${end}`,
    "--granularity", "MONTHLY",
    "--metrics", "UnblendedCost",
    "--filter", JSON.stringify({ Dimensions: { Key: "SERVICE", Values: services } }),
    "--group-by", "Type=DIMENSION,Key=SERVICE",
  ]);
  const rows: [string, number][] = (ce.ResultsByTime ?? [])
    .flatMap((r: any) => r.Groups ?? [])
    .map((g: any) => [g.Keys[0], Number(g.Metrics.UnblendedCost.Amount)] as [string, number])
    .filter(([, amount]: [string, number]) => amount >= 0.005)
    .sort((a: [string, number], b: [string, number]) => b[1] - a[1]);
  if (rows.length === 0) console.log("  No charges yet.");
  for (const [service, amount] of rows) console.log(`  ${usd(amount).padStart(8)}  ${service}`);
}

try {
  main();
} catch (err) {
  console.error(mask((err as Error).message));
  process.exit(1);
}
