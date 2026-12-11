import { describe, expect, it } from "vitest";
import { canaryState } from "../lib/alarm.mts";

describe("canaryState (postmortem 0001)", () => {
  const repointed = new Date("2026-12-11T03:04:04Z");

  it("ignores an ALARM set before the alarm was pointed at this version", () => {
    // The real values from the night of the drill: ALARM from broken version 5, alarm re-pointed at version 6 three minutes later.
    expect(canaryState({ StateValue: "ALARM", StateUpdatedTimestamp: new Date("2026-12-11T03:01:08Z"), AlarmConfigurationUpdatedTimestamp: repointed })).toMatch(/^OK/);
  });

  it("trusts an ALARM set after the alarm was pointed at this version", () => {
    expect(canaryState({ StateValue: "ALARM", StateUpdatedTimestamp: new Date("2026-12-11T03:05:00Z"), AlarmConfigurationUpdatedTimestamp: repointed })).toBe("ALARM");
  });

  it("passes other states through", () => {
    expect(canaryState({ StateValue: "OK" })).toBe("OK");
    expect(canaryState(undefined)).toBe("UNKNOWN");
  });
});
