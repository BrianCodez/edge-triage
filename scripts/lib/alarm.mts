// The rollout's reading of the canary alarm, as a pure function so it can be
// unit-tested. CloudWatch keeps an alarm's state when its dimensions change,
// and a version with no data never moves it, so an ALARM set before the
// deploy re-pointed the alarm belongs to the previous version.
// Postmortem 0001 (docs/postmortems/0001-forced-bad-release.md).

export type AlarmSnapshot = { StateValue?: string; StateUpdatedTimestamp?: Date; AlarmConfigurationUpdatedTimestamp?: Date };

export function canaryState(a: AlarmSnapshot | undefined): string {
  const state = a?.StateValue ?? "UNKNOWN";
  const stale =
    state === "ALARM" && a?.StateUpdatedTimestamp !== undefined && a?.AlarmConfigurationUpdatedTimestamp !== undefined && a.StateUpdatedTimestamp < a.AlarmConfigurationUpdatedTimestamp;
  return stale ? "OK (earlier ALARM was for a previous version)" : state;
}
