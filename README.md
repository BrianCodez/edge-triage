# edge-triage

Triage for the web traffic a firewall lets through, on AWS.

Fixed rules settle the clear cases. A model on Amazon Bedrock judges the gray area. Every verdict is logged for audit, and confirmed bad sources go on the firewall's block list.

All of it is defined in Pulumi (TypeScript) and reaches AWS only through reviewed pull requests.

> **Status: design stage.** Nothing is deployed yet. The design is in [RFC-0001](docs/rfc-0001-edge-triage.md), and the [roadmap](#roadmap) below shows what is built.

## The problem

A web application firewall blocks what its rules recognise. Requests that look odd but match no rule are allowed through and recorded in logs that nobody has time to read.

In a regulated environment such as PCI DSS or SOC 2, that is two gaps: suspicious traffic goes unreviewed, and there is no record showing it was looked at.

## How it works

```mermaid
flowchart LR
    C[Client] --> W[AWS WAF]
    W --> A[Test API]
    W -- request logs --> T[Triage function]
    T -- clear cases --> R[Fixed rules]
    T -- gray area only --> B[Amazon Bedrock]
    R --> V[Verdict log]
    B --> V
    V --> S[SIEM pickup]
    T -- confirmed bad sources --> L[WAF block list]
    L --> W
```

1. A small test API sits behind AWS WAF.
2. WAF request logs are delivered to a triage function written in TypeScript.
3. Fixed rules decide the clear cases, with no model involved.
4. Only unclear requests go to a model on Amazon Bedrock. Sensitive fields are removed first, and the model must answer in a strict format.
5. Every verdict is written as one JSON record to a log that a SIEM can collect.
6. Sources confirmed as bad are added to a WAF block list, with an expiry.

Triage reads logs after the fact. If it fails, traffic is not affected.

## How it ships

The delivery path matters as much as the service.

| Control | What it means here |
|---|---|
| Infrastructure as code | Pulumi in TypeScript is the only way anything changes in AWS |
| Identity | GitHub Actions signs in to AWS with OIDC, so no access keys are stored |
| Supply chain | Every action is pinned to a commit SHA |
| Change control | A pull request shows the planned change, and production needs an approval |
| Policy as code | Rules such as "no open security groups" and "cost tags required" block a pull request |
| Progressive rollout | New versions take 10% of traffic first and roll back on their own if health drops |
| Drift | A nightly job compares AWS with the code and opens an issue on any difference |
| Reliability | One service level objective with an error budget alarm |
| Coding agents | Agents work under the rules in [AGENTS.md](AGENTS.md), which CI enforces |

## Roadmap

- [ ] **M0 Foundations:** budget alarm, GitHub to AWS trust, design doc accepted
- [ ] **M1 First stack:** Pulumi project in TypeScript, verdict log storage, tagging
- [ ] **M2 Pipeline:** preview on pull request, deploy on merge, approval-gated production
- [ ] **M3 Service:** test API, WAF, log delivery, fixed-rule triage with unit tests
- [ ] **M4 Model step:** Bedrock verdicts for the gray area, redaction, evals in CI
- [ ] **M5 Safe release:** 10% rollout, health-gated promotion, automatic rollback, SLO
- [ ] **M6 Guardrails:** policy pack, nightly drift check, import of a hand-built resource
- [ ] **M7 Evidence:** forced-failure postmortem, cost report, teardown

Each milestone is tracked as an issue, and each change links back to one.

## Cost

The design stays inside AWS's always-free allowances wherever it can. It uses functions instead of always-on servers, and it has no NAT gateways and no load balancers.

A budget alarm is the first thing created. The stack is destroyed when it is not in use. Actual spend will be reported here at M7.

## License

[MIT](LICENSE)
