# Bootstrap stack

The account and repository foundations that every other stack depends on:

| Resource | Why it exists |
|---|---|
| Pulumi state bucket | Holds the state of every stack. Protected from deletion, versioned, private, TLS only |
| Budget `edge-triage` | $5 a month, counting only the services this project uses. Alerts at 50%, 80%, 100% and on the first cent |
| GitHub OIDC provider | Lets GitHub Actions sign in to AWS with short-lived tokens. No access keys exist |
| Role `edge-triage-github-preview` | Pull-request previews and the nightly drift check. Reads configuration; writes only a state lock |
| Role `edge-triage-github-deploy` | `pulumi up` on the app stacks, only from the `dev` and `production` GitHub environments |
| Policy `edge-triage-workload-boundary` | The ceiling for every role the app stacks create, including the one model they may call |
| Ruleset on `main` | Changes arrive by pull request. No bypass list |

Check this project's spend with `npm run cost` from the repository root. It
reads the budget, which is free. `npm run cost -- --by-service` adds a
per-service breakdown from Cost Explorer, which costs $0.01 per run.

This is the one stack that runs from a workstation instead of the pipeline,
because it creates the pipeline's own identity. Changing it is a Tier 2 action
under [AGENTS.md](../../AGENTS.md): IAM trust, budgets and branch rules.

## Where its own state lives

The stack creates the bucket that holds Pulumi state, so it cannot keep its
state there on the first run. It starts on a local file backend, then its
state is moved into the bucket it created:

1. First run: `PULUMI_BACKEND_URL=file://~/.config/edge-triage/bootstrap-state`.
2. `pulumi stack export`, switch `PULUMI_BACKEND_URL` to `s3://<state bucket>`, `pulumi stack import`.
3. Every later run uses the S3 backend.

The bucket is `protect`ed, so neither `pulumi destroy` nor a deleted line of
code can remove the bucket holding this stack's own state.

## Running it

Needs an admin sign-in (`aws login`), the bootstrap passphrase, and a GitHub
token with admin rights on the repository.

```sh
cd infra/bootstrap
export PULUMI_BACKEND_URL=s3://<state bucket>
export PULUMI_CONFIG_PASSPHRASE_FILE=~/.config/edge-triage/bootstrap-passphrase
export GITHUB_TOKEN=$(gh auth token)
pulumi preview --stack account
pulumi up --stack account      # only with approval
```

The passphrase encrypts the secrets in this stack's config and state. It lives
only on the workstation and in a password manager, never in GitHub.
