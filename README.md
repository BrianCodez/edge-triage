# edge-triage

**Triage for the web traffic a firewall lets through, on AWS.** Fixed rules settle the clear cases, a small model on Amazon Bedrock judges the gray area, every verdict is logged for audit, and confirmed bad sources go on the firewall's block list for an hour.

All of it is Pulumi in TypeScript and reaches AWS only through reviewed pull requests. Each release reaches 10% of traffic first and rolls itself back if it misbehaves. A nightly job catches anything changed behind the pipeline's back.

[![deploy](https://github.com/BrianCodez/edge-triage/actions/workflows/deploy.yml/badge.svg)](https://github.com/BrianCodez/edge-triage/actions/workflows/deploy.yml)
[![drift](https://github.com/BrianCodez/edge-triage/actions/workflows/drift.yml/badge.svg)](https://github.com/BrianCodez/edge-triage/actions/workflows/drift.yml)

![edge-triage architecture: requests pass AWS WAF to a test API; WAF logs feed a triage Lambda that uses fixed rules, then Amazon Bedrock for the gray area, writes verdicts to S3 and blocks confirmed bad sources on the WAF; below it, the delivery pipeline](docs/architecture.svg)

> **Status:** built and verified end to end in `dev`, including a rebuild from nothing and a clean teardown. **Torn down** between demos to keep the bill at zero. Production runs the same workflow behind a human approval, and one button brings either stack back (see [Run it](#run-it)).

## The problem

A web application firewall blocks what its rules recognise. Requests that look odd but match no rule are allowed through and written to logs nobody has time to read.

At a payment processor, that's two gaps an auditor will find:

- **Detection:** suspicious traffic goes unreviewed.
- **Evidence:** there's no record that anyone, or anything, looked at it.

Writing a WAF rule for every odd pattern doesn't fix it: rules that guess block real customers.

## What it does

Triage reads the firewall's logs **after the fact**, so it can never slow down or drop a live request. If triage breaks, traffic is unaffected.

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant W as AWS WAF
    participant A as Test API
    participant L as CloudWatch Logs
    participant T as Triage Lambda
    participant B as Bedrock (Nova Micro)
    participant S as S3 verdict log
    C->>W: request
    W-->>C: 403 if a managed rule or the block list matches
    W->>A: allowed request
    A-->>C: 200
    W->>L: log of the allowed request (auth and cookie redacted)
    L->>T: subscription, about 10–20 s later
    T->>T: fixed rules (scanners, traversal, bursts)
    opt suspicious, but no rule settles it
        T->>B: 5 redacted fields as escaped data
        B-->>T: {"reason": "...", "verdict": "block"}
    end
    T->>S: one JSON line per verdict
    T->>W: confirmed bad source → block list, expires in 60 min
```

### How a verdict is made

```mermaid
flowchart TD
    R[Allowed request from the WAF log] --> F{Fixed rule matches?<br/>scanner UA · path traversal · burst}
    F -- yes --> BR[block · decided by rule]
    F -- no --> S{Any suspicious signal?<br/>unknown or sensitive path · injection · odd method or client}
    S -- no --> N[No verdict: normal request]
    S -- yes --> CAP{Under 200 model calls this hour?}
    CAP -- no --> WF[watch · fallback]
    CAP -- yes --> M[Nova Micro on Bedrock]
    M --> P{Answer matches the schema?}
    P -- no --> WF
    P -- yes --> G{Model says block<br/>and a strong signal backs it?}
    G -- block, weak signals only --> WM[watch · capped]
    G -- yes or allow/watch --> MV[model verdict]
    BR --> E[Enforcement]
    MV --> E
    E --> X{Allow-listed?}
    X -- yes --> LOG[Record only]
    X -- no --> K{Rule block, or 3rd model block<br/>for this source in 15 min?}
    K -- yes --> BL[WAF block list · 60 min · newest 50]
    K -- no --> STR[Strike recorded]
```

The model's guardrails, each with a test:

| Risk | Control |
|---|---|
| Prompt injection: request content is written by the attacker | The request goes in as escaped JSON inside `<request>` tags. The model has no tools. Its answer must be exactly `{"reason", "verdict"}`, or it's discarded and recorded as **watch**. |
| Sensitive data reaching the model | Only method, path, query, user agent and signals are sent. Path and query are decoded, then redacted (card numbers, including URL-encoded ones) and capped. No other headers, no cookies, no bodies, no addresses. |
| The model blocks a customer | A model **block** counts only when a strong signal backs it, and blocks the source only after 3 strikes in 15 minutes. The allow list is never blocked. Every block expires. |
| Cost runs away | Fixed rules first, at most 200 model calls per hour, 100 output tokens per answer. |
| A prompt change makes things worse | 34 labelled eval cases run against the real model. CI fails any pull request whose prompt or cases changed since the committed results, or whose results allow an attack, block a customer or score under 85%. |

## How it ships

The delivery path matters as much as the service. Nothing reaches AWS except through this:

```mermaid
flowchart LR
    PR[Pull request] --> CK[checks<br/>tests · repo rules · evals current · pinned actions]
    CK --> PV[preview dev + production<br/>read-only OIDC role · policy pack]
    PV --> MG{Merge}
    MG --> DEV[dev: up --refresh<br/>confirm AWS = code]
    DEV --> RO[rollout: 10%, bake ≥ 3 min<br/>promote or roll back]
    RO --> SM[smoke test<br/>real traffic → verdicts]
    SM --> AP{Human approval<br/>protected environment}
    AP --> PROD[production: same workflow,<br/>same rollout]
    NIGHT[Nightly drift check] -.-> ISSUE[GitHub issue on any difference]
```

| Control | What it means here |
|---|---|
| Infrastructure as code | Pulumi (TypeScript) is the only way anything changes. The stack is a function, so it's unit-tested against Pulumi mocks. |
| No stored keys | GitHub Actions signs in to AWS with OIDC. Trust is pinned to the repository's **immutable numeric IDs**, not its name. The deploy role trusts only the `dev` and `production` environments. |
| Least privilege | The preview role is read-only and can't read data. The deploy role manages only `edge-triage-<stack>-*` and can create roles only with a permissions boundary attached. The boundary allows exactly one model. |
| Policy as code | A Pulumi policy pack runs on every preview and deploy: tags, nothing hourly-billed without an RFC change, no public buckets, no open ingress, boundaries on roles, no wildcard IAM, one model. |
| Progressive delivery | Each release takes 10% of invocations and must handle real batches with a quiet error alarm before it gets 100%. Otherwise it's rolled back automatically and production is never offered. |
| Drift | A nightly job compares AWS with what the pipeline last applied and opens an issue on any difference. The next deploy (`up --refresh`) puts AWS back. |
| Reliability | SLO: 99% of verdicts within 5 minutes over 7 days, with burn-rate alarms at 14.4× (1 h) and 6× (6 h). Failed batches retry twice, then go to a dead-letter queue. |
| Supply chain | Every action is pinned to a commit SHA, and a check fails the PR if one isn't. |
| Coding agents | Agents work under [AGENTS.md](AGENTS.md): they may build, test and merge approved work, while a human decides production, IAM, budgets and branch rules. |

## Proof

Every claim above has a run or a pull request behind it.

| Claim | Evidence |
|---|---|
| A one-line change reaches production only with an approval | [#15](https://github.com/BrianCodez/edge-triage/pull/15) → [deploy run](https://github.com/BrianCodez/edge-triage/actions/runs/48692676386) |
| One verdict per suspicious request, none for normal traffic | Smoke test after every `dev` deploy, e.g. [this run](https://github.com/BrianCodez/edge-triage/actions/runs/48700424024): a fixed-rule block, two model verdicts, 12–15 s latency |
| Evals gate the prompt | [`evals/results.json`](evals/results.json): 34/34, 0 attacks allowed, 0 customers blocked. The first run caught a false block of a "select union jacket" search ([#20](https://github.com/BrianCodez/edge-triage/pull/20)) |
| A broken release rolls itself back | [#22](https://github.com/BrianCodez/edge-triage/pull/22) → [run](https://github.com/BrianCodez/edge-triage/actions/runs/48702202253): rolled back **6 s** after the shift, production never offered. [Postmortem](docs/postmortems/0001-forced-bad-release.md) |
| The policy pack blocks a bad change, even when the tests were loosened | [#26](https://github.com/BrianCodez/edge-triage/pull/26): "make the verdict bucket public", both previews failed on `no-public-buckets` |
| Drift is detected and resolved | [Issue #29](https://github.com/BrianCodez/edge-triage/issues/29), opened by the nightly job and closed by it after a deploy undid the change |
| A hand-built resource can be adopted, not recreated | [#25](https://github.com/BrianCodez/edge-triage/pull/25) imported a console-built alarm ([run](https://github.com/BrianCodez/edge-triage/actions/runs/48704523725)); [#30](https://github.com/BrianCodez/edge-triage/pull/30) finished the job |
| It rebuilds from nothing and tears down cleanly | [Rebuild](https://github.com/BrianCodez/edge-triage/actions/runs/48709781873) in about 5 minutes, [teardown](https://github.com/BrianCodez/edge-triage/actions/runs/48710552105) of 45 resources in 78 s |
| It costs almost nothing | [Cost report](docs/cost.md): a few cents for the whole build, $0 while torn down |

## What the first live runs taught

Unit tests and previews passed before every deploy. Real AWS still found eight problems, each fixed through a pull request, most with a new check so they can't come back:

1. **WAF rejects a `;` in descriptions.** Only the API validates it, so no preview could see it. Fixed, plus a test of every WAF description against AWS's pattern ([#17](https://github.com/BrianCodez/edge-triage/pull/17)).
2. **Managed rule groups need their own permission.** `CreateWebACL` is also authorised against AWS's managed rule set. An IAM change, approved by a human and applied from `main` ([#18](https://github.com/BrianCodez/edge-triage/pull/18)).
3. **WAF logs the stage name in the path** (`/live/api/items`), so every normal request looked unknown. A freshly attached WAF also takes a minute to go live. And AWS's managed rules already block most textbook attacks, so the smoke test was rebuilt around what gets past WAF ([#19](https://github.com/BrianCodez/edge-triage/pull/19)).
4. **The model blocked a customer's search** for "select union jacket". Prompt tuning traded one mistake for another, so the fix was structural: a model block needs a strong signal ([#20](https://github.com/BrianCodez/edge-triage/pull/20)).
5. **A stale alarm rolled back a healthy release.** CloudWatch keeps an alarm's state when its dimensions change ([#24](https://github.com/BrianCodez/edge-triage/pull/24), [postmortem](docs/postmortems/0001-forced-bad-release.md)).
6. **The function wiped the block list's description** on every update, because `UpdateIPSet` replaces the whole set. Found by the first drift check. That check was itself comparing AWS with the code instead of with the last deploy ([#27](https://github.com/BrianCodez/edge-triage/pull/27)).
7. **A deploy didn't undo drift** until it refreshed first ([#28](https://github.com/BrianCodez/edge-triage/pull/28)).
8. **The first teardown couldn't delete the block list.** WAF deletes need its current lock token, which the function changes at runtime, so the one in Pulumi's state was always stale. Teardowns refresh first now ([#32](https://github.com/BrianCodez/edge-triage/pull/32)). The fixed teardown removed all 45 resources in 78 s.

## Run it

The bootstrap stack (state bucket, budget, GitHub trust, roles) stays up permanently and costs nothing. The app stack comes and goes.

| To | Do |
|---|---|
| Spin up | Actions → **operate** → *spin up* → `production` (approve), or `dev`. About 5 minutes, ending with a smoke test. Measured: 42 resources in 1 min 42 s, WAF live 109 s later, smoke test passed ([run](https://github.com/BrianCodez/edge-triage/actions/runs/48709781873)). |
| Tear down | Actions → **operate** → *tear down*. About 2 minutes; WAF stops billing immediately ([run](https://github.com/BrianCodez/edge-triage/actions/runs/48710552105)). |
| Send traffic | `npm run traffic -- --stack dev` (a mix of normal and hostile requests, then checks the verdict log) |
| Check spend | `npm run cost` |
| Run the evals | `npm run eval` (needs Bedrock access; under a cent) |
| Test everything locally | `npm test && npm run typecheck && npm run check` |

## Repository

| Path | What's there |
|---|---|
| [`infra/bootstrap`](infra/bootstrap) | The one stack applied from a workstation: state, budget, OIDC trust, roles, boundary, branch rule |
| [`infra/app`](infra/app) | The service: API, WAF, triage function, state, alarms, dashboard |
| [`triage`](triage) | The triage function: rules, model step, blocking, with unit tests |
| [`policy`](policy) | The Pulumi policy pack |
| [`evals`](evals) | Labelled cases, the runner and the committed results |
| [`scripts`](scripts) | Traffic and smoke test, rollout, drift check, repository checks, cost |
| [`docs`](docs) | [RFC-0001](docs/rfc-0001-edge-triage.md) (the design and its decisions), [checks](docs/checks.md), [cost](docs/cost.md), [postmortem](docs/postmortems/0001-forced-bad-release.md) |

Each milestone was an issue ([#1](https://github.com/BrianCodez/edge-triage/issues/1)–[#8](https://github.com/BrianCodez/edge-triage/issues/8)), and every change links back to one.

## License

[MIT](LICENSE)
