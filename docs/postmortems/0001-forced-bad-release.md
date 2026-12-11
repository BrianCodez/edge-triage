# Postmortem 0001: the forced bad release, and the healthy release it blocked

| | |
|---|---|
| Date | 2026-12-10 (times in US Eastern) |
| Stack | `dev` |
| Type | Planned rollback drill, which found a real defect in the rollout |
| Customer impact | None. Triage reads logs after the fact, and production was never offered either release |
| Status | Resolved. All follow-ups done, except one that needs an IAM change |

## Summary

To prove the M5 safe-release design, we shipped a triage release that was broken on purpose ([#22](https://github.com/BrianCodez/edge-triage/pull/22)). The rollout gave it 10% of invocations, saw its first batch fail, and **rolled back to the previous version 6 seconds later**. The deploy failed, so production was never offered the broken release. That part worked as designed.

The healthy release that followed ([#23](https://github.com/BrianCodez/edge-triage/pull/23)) was **also rolled back, at 0 seconds**, before it had handled a single batch. The canary alarm still showed ALARM from the broken release. Our rollout trusted a state that belonged to the previous version. The fix ([#24](https://github.com/BrianCodez/edge-triage/pull/24)) shipped 9 minutes after the bad call, and the healthy release was then promoted normally.

The drill did its job twice: it proved the rollback, and it found a bug in the safety mechanism itself.

## How the rollout works

After every `pulumi up`, `scripts/rollout.mts` gives the newly published version 10% of the `live` alias. It sends synthetic WAF log batches through the alias for at least 3 minutes and watches two signals:

1. **The answers.** Lambda's synchronous invoke reports which version ran (`ExecutedVersion`) and whether it failed. A failed batch on the new version means an immediate rollback.
2. **The canary alarm.** Lambda `Errors` for the alias, filtered to the new version. It catches failures in real traffic, which arrives asynchronously.

The new version is promoted only if it handled at least 5 batches with no errors and the alarm stayed quiet. Otherwise the alias goes back to the previous version and the deploy job fails, which skips production.

```mermaid
timeline
    title Rollback drill, Dec 10 (Eastern)
    21:57 : #22 merged (faultInjection=throw in dev)
    21:59:39 : Version 5 gets 10%
    21:59:44 : Version 5 fails its first batch
             : Rolled back to version 4 (6 s)
             : dev job fails, production skipped
    22:02 : #23 merged (revert)
    22:04:10 : Version 6 gets 10%
             : Rolled back at 0 s on a stale ALARM
    22:07 : #24 merged (ignore stale ALARM)
    22:09:25 : Version 6 gets 10% again
    22:12:31 : Version 6 promoted after 186 s
    22:13:38 : Smoke test passes
```

## Timeline

| Time (ET) | Event |
|---|---|
| 21:57:52 | #22 merged. It sets `faultInjection: throw` in `Pulumi.dev.yaml`, so the new version fails every invocation. |
| 21:59:39 | The deploy publishes version 5. The rollout gives it 10% of `live`; version 4 keeps 90%. |
| 21:59:44 | Version 5 fails its first synthetic batch with the injected error. **The rollout puts `live` back on version 4.** The `dev` job fails and the `production` job is skipped ([run](https://github.com/BrianCodez/edge-triage/actions/runs/48702202253)). |
| ~22:01 | Lambda's metrics for version 5 arrive in CloudWatch. The canary alarm, still pointed at version 5, goes to ALARM. |
| 22:02:09 | #23 merged: the revert. |
| 22:04:04 | The deploy publishes healthy version 6 and re-points the canary alarm at it. The alarm **keeps its ALARM state**. |
| 22:04:10 | The rollout gives version 6 10%, reads the alarm (ALARM) and **rolls back at 0 seconds**. Version 6 never handled a batch ([run](https://github.com/BrianCodez/edge-triage/actions/runs/48702754795)). |
| 22:05 | Diagnosed: the alarm's state was set at 22:01:08 and its configuration was updated at 22:04:04. The state belonged to version 5. |
| 22:06 | First fix attempt: wait for the alarm to settle before shifting traffic. Abandoned before merging, because the alarm was still in ALARM six minutes later. A version with no data never moves the alarm, so waiting would never end. |
| 22:07:44 | #24 merged. The rollout trusts ALARM only if it was set after the alarm was re-pointed. |
| 22:09:25 | The rollout gives version 6 10% again. |
| 22:12:31 | **Version 6 promoted** after a 186 s bake: 5 of 5 canary batches ok, 83 stable ([run](https://github.com/BrianCodez/edge-triage/actions/runs/48703465941)). |
| 22:13:38 | Smoke test passes on `dev`. |

## Impact

- **Traffic:** none. Triage reads WAF logs after the fact and never sits in the request path (RFC-0001, section 3).
- **Verdicts:** during the 6 seconds version 5 held 10%, any real log batch routed to it failed and was retried by Lambda, most likely on the healthy version. The dead-letter queue held **0 messages** afterwards, so no batch went without a verdict.
- **Production:** offered neither release. Both `dev` jobs failed, so the `production` jobs were skipped.
- **Delivery:** the healthy fix was held up for 9 minutes.

## Root cause

CloudWatch keeps an alarm's state when its configuration changes. Every deploy re-points the canary alarm at the version it just published (by changing the `ExecutedVersion` dimension), but the state stays whatever it was for the previous version. A new version that hasn't been invoked yet produces no data. With `treatMissingData: notBreaching` the alarm treats missing data as fine, but it does not re-evaluate an existing ALARM into OK without new data points.

The rollout read `StateValue` alone, so it saw an ALARM that was about version 5 and blamed version 6.

## What went well

- The rollback was fast and automatic: 6 seconds from the shift to the restored alias, with no human involved.
- **Fail-safe:** when the rollout was wrong, it was wrong in the safe direction. It blocked a healthy release instead of promoting a broken one.
- The job summary named the alarm and its state, which made the diagnosis quick.
- Synchronous synthetic batches gave exact, immediate attribution (`ExecutedVersion`), so the broken release was caught on its first failure instead of after a metrics delay.

## What went wrong

- The alarm's history, not its meaning, decided a rollout.
- The first fix idea (wait for the alarm) rested on an untested assumption about how CloudWatch re-evaluates. It was checked against the real alarm and dropped before it shipped.

## Follow-ups

| Action | Status |
|---|---|
| Trust an ALARM only if it was set after the alarm was pointed at the new version | Done ([#24](https://github.com/BrianCodez/edge-triage/pull/24)) |
| Turn the rule into a tested function with the real timestamps from this incident (`scripts/lib/alarm.mts`, `scripts/test/alarm.test.ts`) | Done (M7) |
| Keep the drill repeatable: `faultInjection: throw` in a stack's config ships a release that fails every invocation | Done (M5) |
| Reset the alarm to OK when a deploy re-points it (`cloudwatch:SetAlarmState`) | Open. Needs a deploy-role change (Tier 2). The timestamp check makes it optional. |
| A composite alarm requiring both burn-rate windows (the SRE workbook's multi-window AND) | Open. Needs `cloudwatch:PutCompositeAlarm` on the deploy role (Tier 2). |

## Lessons

- **Drill the safety mechanism, not just the thing it protects.** The rollback worked the first time. The bug was in what happens *after* a rollback, and only a second release could find it.
- **Know the state model of anything you gate on.** An alarm is a state machine with history, not a live query.
