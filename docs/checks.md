# Checks

Every rule in [AGENTS.md](../AGENTS.md) marked **(checked)**, and every review comment that has come up twice, is enforced by one of these. A failing check blocks the pull request, because `checks`, `preview (dev)` and `preview (production)` are required on `main`.

| Check | Rule it enforces | Where it runs | Run locally |
|---|---|---|---|
| `pinned-actions` | Every GitHub Action is pinned to a full commit SHA (AGENTS.md 4) | `npm run check`, in the `checks` job | `npm run check` |
| `no-app-stack-secrets` | App stacks hold no secrets; secrets go to SSM Parameter Store and are read at runtime (RFC-0001 section 6) | `npm run check` rejects `secure:` values in `infra/app/Pulumi.*.yaml`; the preview job fails if a preview shows `[secret]` | `npm run check` |
| Tagged provider | Every resource carries `project`, `team` and `environment` (AGENTS.md 3) | `infra/app/test/app.test.ts`; the default AWS provider is disabled, so an untagged resource fails at preview | `npm test` |
| Resource prefix | App resources are named `edge-triage-<stack>-*`, the only names the deploy role may manage | `infra/app/test/app.test.ts` | `npm test` |
| GitHub trust | Role trust names exact `sub` claims for this repository, never wildcards | `infra/bootstrap/test/policies.test.ts` | `npm test` |
| Deploy role ceiling | The deploy role creates roles only with the permissions boundary, and the boundary allows one model | `infra/bootstrap/test/policies.test.ts` | `npm test` |
| Triage rules | Scanner user agents, path traversal (including multiply encoded), bursts, redaction and the one-verdict-per-request handler behave as specified (AGENTS.md 5) | `triage/test/*.test.ts` | `npm test` |
| `evals-current` | A change to the model prompt comes with an updated eval run that passes: accuracy at least 85%, no attack answered "allow", no benign request answered "block", no fallbacks (AGENTS.md 5) | `npm run check` compares the prompt and case hashes recorded in `evals/results.json` with the files, and re-checks the recorded summary | `npm run eval`, then `npm run check` |
| Model guardrails | The model sees only redacted, decoded fields as escaped data; its answer must match the schema; a model "block" needs a strong signal; failures end in "watch" | `triage/test/model.test.ts` | `npm test` |
| Blocking conditions | Fixed-rule blocks are immediate; model blocks need 3 strikes in 15 minutes; the allow list is never blocked; blocks expire and the list is capped | `triage/test/blocking.test.ts` | `npm test` |
| One verdict per suspicious request | Each suspicious request WAF lets through gets exactly one verdict within 5 minutes, normal requests get none, and at least one verdict comes from the model | Smoke test after every `dev` deploy and every spin-up (`.github/workflows/pulumi.yml`) | `npm run smoke -- --stack dev` |
| Policy pack (`policy/`) | Required tags; nothing hourly-billed or always-on without an RFC change; no public buckets; no internet-open ingress; every role carries the workload boundary; no wildcard IAM actions; Bedrock only for the RFC's model (AGENTS.md 3 and 4) | Every pull-request preview and every deploy (`--policy-pack policy`); a mandatory violation fails the required preview check | `pulumi preview --stack dev --policy-pack ../../policy` in `infra/app`; rules are unit-tested in `policy/test` |
| Nightly drift check | AWS still matches what the pipeline last applied (`pulumi refresh --preview-only`); any change made outside the pipeline opens an issue labelled `drift`, closed automatically once AWS matches again. Undeployed code is not drift (RFC-0001 section 5) | `.github/workflows/drift.yml`, 06:17 UTC daily and on demand, read-only role | `node scripts/ci/drift.mts dev` |
| Safe release | A new triage version takes 10% of invocations and is promoted only if its error alarm stays quiet and it handled enough synthetic batches to judge; otherwise it is rolled back and the deploy fails | `Roll out the new triage version` step in `.github/workflows/pulumi.yml` (`scripts/rollout.mts`) | `npm run rollout -- --stack dev` |
| Stale canary alarm | The rollout ignores an ALARM state set before the deploy re-pointed the canary alarm at the new version (postmortem 0001) | `scripts/test/alarm.test.ts`, using the real timestamps from the incident | `npm test` |
| WAF descriptions | WAF resource descriptions use only the characters AWS accepts (caught once by a failed deploy) | `infra/app/test/app.test.ts` | `npm test` |
| AWS matches the code | After every `pulumi up`, a preview must show no changes | `Confirm AWS now matches the code` step in `.github/workflows/pulumi.yml` | `pulumi preview --expect-no-changes` |

## Adding a check

1. Write it as a pure function in `scripts/checks/rules.mts` (or a unit test, if it is about a stack).
2. Add a test that shows it rejects a bad example and accepts a good one.
3. Add a row to the table above.
