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
| One verdict per suspicious request | Each suspicious request WAF lets through gets exactly one verdict within 5 minutes, and normal requests get none | Smoke test after every `dev` deploy and every spin-up (`.github/workflows/pulumi.yml`) | `npm run smoke -- --stack dev` |
| AWS matches the code | After every `pulumi up`, a preview must show no changes | `Confirm AWS now matches the code` step in `.github/workflows/pulumi.yml` | `pulumi preview --expect-no-changes` |

## Adding a check

1. Write it as a pure function in `scripts/checks/rules.mts` (or a unit test, if it is about a stack).
2. Add a test that shows it rejects a bad example and accepts a good one.
3. Add a row to the table above.
