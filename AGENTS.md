# Rules for coding agents

These rules apply to any coding agent working in this repository. They also apply to humans. CI enforces the ones marked **(checked)** as each check is added.

## 1. The only path to AWS is a merged pull request

- Do not create, change or delete AWS resources from a terminal or the console.
- Do not run `pulumi up` or `pulumi destroy` against a shared stack. The pipeline does that.
- `pulumi preview` is allowed at any time.
- One exception: the bootstrap stack (`infra/bootstrap`) creates the pipeline's own identity, so it is applied from a workstation, from `main`, after a human approves the run.

## 2. Permission tiers

| Tier | Who | Allowed |
|---|---|---|
| 0 Read | Any agent | Read code, logs, previews and AWS read-only calls |
| 1 Build | Any agent | Edit files on a branch, run tests, run `pulumi preview`, open a pull request, and merge it once the work is approved and its checks pass |
| 2 Decide | Human only | Approve the work, approve the production environment, approve changes to IAM trust, budgets, branch rules or secrets |

The human makes the decision; an agent may carry it out. Once a change is approved, the agent can press merge or run the approved bootstrap apply without waiting for the human to do it.

A change counts as approved when the human has given an explicit go-ahead for it, or when it is part of work the human asked for (such as a milestone issue) and contains no Tier 2 change that still needs its own approval.

An agent that needs a Tier 2 decision stops and asks.

## 3. Cost guardrails

Do not add any of these without an accepted change to the RFC:

- NAT gateways, load balancers or interface endpoints
- Always-on compute (EC2, ECS services, provisioned concurrency)
- Customer-managed KMS keys or Secrets Manager secrets
- Any model other than the one named in the RFC

Every resource carries the tags `project`, `team` and `environment`. **(checked)**

## 4. Security

- No secrets, keys or account IDs in the repository. **(checked)**
- No long-lived AWS access keys. The pipeline uses OIDC.
- Every GitHub Action is pinned to a full commit SHA. **(checked)**
- IAM policies name specific actions and resources. A wildcard needs a comment that explains why. **(checked)**
- Nothing from a request's authorization header, cookies or body is sent to a model.

## 5. Tests

- A change to a triage rule comes with a unit test.
- A change to the model prompt comes with an updated eval run. Prompts and evals are code.
- A failing check is fixed, not skipped.

## 6. Pull requests

Each pull request states:

1. What changed
2. Why
3. Risk: low, medium or high, with one line of reasoning
4. How to roll it back
5. The issue it belongs to

## 7. Review findings become checks

When the same review comment comes up twice, add a check for it and list it in `docs/checks.md`.
