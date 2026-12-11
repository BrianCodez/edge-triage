# RFC-0001: edge-triage

| | |
|---|---|
| Status | Accepted |
| Created | 2026-12-06 |
| Accepted | 2026-12-07, by Brian |
| Decisions | Section 9 |
| Amended | 2026-12-07 (M3): state table, dead-letter queue and test-harness source in section 4; WAF log redaction in section 6. 2026-12-10 (M4): model guardrails and blocking limits in section 6. 2026-12-10 (M5–M7): rollout, drift and deploy details in section 5; SLO alarms in section 7 |

## 1. Problem

A web application firewall (WAF) blocks requests that match its rules. Requests that look suspicious but match no rule are allowed, and they are recorded in logs.

Those logs are rarely read. Reading them by hand does not scale, and writing a new rule for every odd pattern creates false positives that block real customers.

In a PCI DSS or SOC 2 environment this leaves two gaps:

- **Detection:** suspicious traffic is not reviewed.
- **Evidence:** there is no record showing that it was reviewed, by what, and with what result.

## 2. Value

- Suspicious requests get a verdict within minutes instead of never.
- Every verdict is a record that an auditor or a SIEM can use.
- Repeat offenders are blocked without anyone writing a rule by hand.
- Model cost stays low, because fixed rules handle most traffic and the model sees only the remainder.

## 3. Goals and non-goals

**Goals**

- Triage allowed-but-suspicious requests with fixed rules first and a model second.
- Record every verdict in a form a SIEM can collect.
- Block confirmed bad sources automatically, with an expiry.
- Make reviewed code the only path to AWS.
- Release changes gradually and roll back automatically on failure.
- Stay close to zero cost.

**Non-goals**

- Sitting in the request path. Triage reads logs after the fact and never delays or drops a live request.
- Replacing the WAF or its managed rules.
- Running a SIEM. This project delivers to one.
- Handling real customer or cardholder data. All traffic is synthetic.

## 4. Design

| Component | AWS service | Purpose |
|---|---|---|
| Test API | API Gateway (REST) | Something to protect and send test traffic to |
| Firewall | AWS WAF | Blocks known-bad requests, logs the rest |
| Log delivery | CloudWatch Logs subscription | Hands WAF logs to the triage function |
| Triage | Lambda (TypeScript) | Applies fixed rules, then asks the model about unclear requests |
| Model | Amazon Bedrock | Returns a verdict and a reason in a strict JSON format |
| Verdict log | S3 (JSON lines) | Audit record and SIEM pickup point |
| Block list | WAF IP set | Sources confirmed as bad, each with an expiry |
| State | DynamoDB (on demand) | Per-source counters for the burst rule; strike counts and block expiry |
| Dead-letter queue | SQS | Log batches that still fail after Lambda's retries |

DynamoDB on demand and SQS bill per request, with no hourly charge.

**Source address in the test harness.** All test traffic comes from one machine. To simulate many sources, the traffic scripts put a documentation-range address (RFC 5737) in `X-Forwarded-For`, and both the WAF block list and triage use the first address in that header as the source. A client talking to the API directly can forge that header, so a real deployment trusts it only when a CDN sets it, and otherwise uses the socket address.

**Flow**

1. A request reaches the WAF. Known-bad requests are blocked there.
2. Allowed requests are logged. The log record goes to the triage function.
3. Fixed rules run first. Examples: known scanner user agents, path traversal patterns, request bursts from one source.
4. A request that no rule settles is redacted and sent to the model.
5. The verdict (allow, watch or block), the reason and which step decided it are written to the verdict log.
6. A block verdict adds the source to the block list only when the conditions in section 6 are met.

## 5. Delivery and change control

- Infrastructure is defined in Pulumi with TypeScript. Nothing is changed in the AWS console.
- A pull request runs tests, the policy pack and a Pulumi preview. The preview is posted on the pull request.
- Merging deploys to a dev stack. Production requires an approval on a protected GitHub environment.
- GitHub Actions signs in to AWS with OIDC. No access keys are stored.
- Every action is pinned to a commit SHA.
- A new triage version takes 10% of invocations. It is promoted if its health alarm stays quiet, and rolled back automatically if not.
- A nightly job runs a Pulumi refresh and opens an issue if AWS no longer matches the code.

**As built (M5–M7).**

- **Rollout.** Pulumi creates the `live` alias, then ignores its version and routing; `scripts/rollout.mts` owns them. After every `pulumi up`, the new version takes 10% and handles synthetic WAF-log batches through the alias for at least 3 minutes. It is promoted only after at least 5 batches with no failure and no fresh ALARM on its own error alarm (Lambda `Errors` for the alias, filtered by `ExecutedVersion`). Otherwise the alias returns to the previous version and the job fails, so production is never offered the release. An ALARM state older than the alarm's last re-pointing is ignored (postmortem 0001).
- **Rollback drill.** Stack config `faultInjection: throw` ships a version that fails every invocation.
- **Deploys refresh first** (`pulumi up --refresh`), so every deploy also undoes drift. "Confirm AWS now matches the code" then proves it.
- **Drift** means AWS differs from what the pipeline last applied: `pulumi refresh --preview-only` with the read-only role. Undeployed code is not drift. Refresh honours `ignoreChanges`, so the alias and the block list's addresses, which change at runtime by design, are not reported.
- **Policy pack** (`policy/`, mandatory) runs on every preview and every deploy.
- **Importing a hand-built resource:** declare it with Pulumi's `import` option (switched on per stack), deploy it through a pull request, then remove the switch so a rebuilt stack creates the resource instead of looking for it.

## 6. Security

**Identity.** Each function has its own role with only the actions and resources it needs. The pipeline has one role for preview (read-only) and one for deploy.

**Data sent to the model.** Authorization headers, cookies, and anything shaped like a card number are removed before a request is sent. Request bodies are never sent. WAF itself replaces the authorization and cookie headers before writing its logs, so triage never receives them, and WAF logs only the requests it allowed.

**Prompt injection.** Request content is written by the attacker, and it is passed to a model. Controls:

- The model has no tools and can only return a verdict in a fixed schema. Output that fails the schema is discarded and recorded as "watch".
- A model verdict alone never blocks a source. A block needs either a fixed-rule match, or repeated model block verdicts for the same source within a time window.
- Every block expires. The block list has a size cap.
- An allow list (for example health checks and known partner addresses) can never be blocked.
- A model "block" counts only when a strong signal backs it (a sensitive path, an injection pattern or an unusual method). On weak signals alone it is recorded as "watch". The model advises; fixed code bounds how far that advice can go.
- Path and query are percent-decoded before redaction and before the model sees them, so an encoded card number is still removed.

**Blocking limits (M4).** A fixed-rule block is immediate. Model blocks need 3 for the same source within 15 minutes. Blocks last 60 minutes, the list holds at most 50 addresses (newest first), and a sweep every 5 minutes removes expired entries. Model calls are capped at 200 an hour; past the cap, gray-area requests are watched.

**Evals.** `evals/cases.jsonl` holds labelled gray-area requests, including prompt-injection attempts. `npm run eval` runs them through the real model with the production prompt and parser. A pull request that changes the prompt must include fresh results that pass: accuracy at least 85%, no attack answered "allow", no benign request answered "block". The `evals-current` check enforces this.

**Secrets.** There are none in the repository. Bedrock is called with the function's role, so there is no API key.

## 7. Reliability

- **Objective:** 99% of suspicious requests receive a verdict within 5 minutes, measured over 7 days.
- **Error budget:** 1% of requests. An alarm fires when the budget is being used too fast: burn rate 14.4× over 1 hour or 6× over 6 hours (the Google SRE workbook's thresholds, scaled to a 7-day window). The workbook's multi-window AND needs a composite alarm, which needs `cloudwatch:PutCompositeAlarm` on the deploy role (a Tier 2 change, not yet made).
- **Dead letters:** any message in the dead-letter queue alarms immediately.
- **Failure mode:** if triage or the model is unavailable, requests are not affected. Unprocessed log records are retried and then sent to a dead-letter queue.

## 8. Cost

| Item | Expected cost |
|---|---|
| Lambda, CloudWatch alarms and dashboard, S3 | Within always-free allowances |
| API Gateway at test volume | Under $0.01 |
| Bedrock at test volume, with a token cap per request | Cents |
| AWS WAF (web ACL plus rules, billed hourly) | About $2 if left running for a week |

Controls: a $5 monthly budget with alerts, cost tags on every resource, a cap on model calls per hour, and the stack destroyed when not in use. Anything billed by the hour (the WAF web ACL is the known case) is flagged with its expected cost and approved before it is added.

Not used, because they bill by the hour: NAT gateways, load balancers, always-on containers, interface endpoints and customer-managed KMS keys.

## 9. Decisions

Settled on 2026-12-07. All five follow the recommendation in the draft.

| # | Decision | Chosen | Why | Not chosen |
|---|---|---|---|---|
| 1 | Where Pulumi state lives | S3 bucket in the same account | No extra service or account to trust, and access is controlled by the same IAM roles as everything else | Pulumi Cloud free tier |
| 2 | Model | Amazon Nova Micro, model ID `amazon.nova-micro-v1:0`, on demand | Cheapest model on Bedrock, needs no access form, and a short verdict does not need a larger model | Claude Haiku on Bedrock |
| 3 | Region | us-east-1 | Nova Micro runs on demand here, and every other service in section 4 is available | us-east-2 |
| 4 | Blocking | Automatic, with expiry, only under the conditions in section 6 | Blocks land in minutes; the conditions, expiry, size cap and allow list bound the damage of a wrong verdict | A pull request per block for a human to approve |
| 5 | Rollout mechanism | Weighted Lambda alias at 10%, promoted by a pipeline step that checks the health alarm | Built into Lambda, costs nothing extra, and the promotion logic is visible in the pipeline | AWS CodeDeploy |

**Consequences**

- With state in S3, Pulumi encrypts secrets in state and config with a passphrase, because a customer-managed KMS key is ruled out in section 8. How the pipeline receives the passphrase is decided at M2.
- The state bucket is created by the bootstrap stack, which is the one stack run from a workstation. Everything after it ships through pull requests.
- `amazon.nova-micro-v1:0` is the only model the triage function's role may invoke. Changing it needs an amendment to this RFC.

## 10. Risks

| Risk | Mitigation |
|---|---|
| Model blocks a real customer | Section 6 blocking conditions, expiry, allow list |
| Model cost runs away under a flood of requests | Fixed rules first, hourly call cap, budget alarm |
| Attacker steers the model | No tools, strict schema, no single-verdict blocks |
| Drift from manual changes | Nightly drift check, console changes not permitted |
| Scope too large for the time available | Milestones are ordered so each one stands on its own |
