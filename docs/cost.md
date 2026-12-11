# Cost report

The whole build had a target of **under $5**. The design keeps almost everything in AWS's always-free allowances, and the one hourly charge only runs while the stack is up.

## What the build cost

| Item | How it is billed | Tonight's use (Dec 10–11) | Cost |
|---|---|---|---|
| **AWS WAF web ACL** | $5 per web ACL per month, plus $1 per rule per month (3 rules), billed by the hour | `dev` up about 2 hours (production never got past the M1 bucket) | **≈ $0.02** |
| WAF requests | $0.60 per million | a few hundred synthetic requests | < $0.01 |
| Amazon Bedrock, Nova Micro | $0.035 per million input tokens, $0.14 per million output | 8 eval runs (about 180k input tokens) plus live gray-area calls | < $0.01 |
| Lambda, DynamoDB on demand, SQS, S3, EventBridge | per request | well inside the free tier | $0.00 |
| API Gateway (REST) | $3.50 per million requests | a few hundred requests | < $0.01 |
| CloudWatch alarms | $0.10 per alarm metric per month after 10 free | 6 alarm metrics in `dev` for about an hour | $0.00 |
| CloudWatch dashboards | 3 free | 1 | $0.00 |
| Pulumi state (S3), IAM, budget, GitHub OIDC | free or a few KB | permanent bootstrap stack | $0.00 |
| **Total** | | | **≈ $0.05** |

`npm run cost` reads the project's AWS budget. It showed **$0.00** at the end of the build, because AWS cost data lags by up to a day. The real figure appears there, and in the budget's $0.01 first-cent alert email, within 24 hours. `npm run cost -- --by-service` adds a per-service breakdown (Cost Explorer charges $0.01 per call).

## What it costs to leave running

Only the WAF bills by the hour.

| State | Per day | Per month |
|---|---|---|
| Both stacks up | ≈ $0.53 (WAF $0.26 per stack) | ≈ $16 |
| One stack up (demo) | ≈ $0.26 | ≈ $8 |
| Torn down (bootstrap stack only) | $0.00 | $0.00 |

That's why the app stack is torn down when not in use, with one button in the `operate` workflow, and spun up again the night before a demo (about 10 minutes, a few cents).

## Controls

- **Budget:** $5 a month, scoped to the services this project uses (the account also runs unrelated workloads). Alerts at $0.01, 50%, 80% and 100%.
- **Policy pack:** `no-hourly-billing` blocks NAT gateways, load balancers, instances, provisioned concurrency, KMS keys and other hourly or always-on resources at preview time, unless RFC-0001 is changed first.
- **Model spend:** fixed rules settle the clear cases first. Only the gray area reaches the model, with at most 100 output tokens per call and at most 200 calls per hour per stack.
- **API throttle:** 20 requests per second on the test API, so a runaway script cannot run up a bill.
- **Tags:** every resource carries `project`, `team` and `environment`, enforced at preview and by unit tests.

## At real scale

At a payment processor's volume, the cost picture changes in three ways:

1. **WAF requests** become the main line item ($0.60 per million). Triage only reads the requests WAF allowed, so its cost scales with suspicious traffic, not total traffic.
2. **Model calls** stay small if the rules do their job. The metric to watch is the share of verdicts decided by the model (on the dashboard). If it creeps up, add a fixed rule for the pattern the model keeps seeing.
3. **Logs** become worth optimising: WAF log ingestion into CloudWatch Logs costs $0.50 per GB. At volume, sending WAF logs through Firehose to S3 and triaging from there is cheaper.
