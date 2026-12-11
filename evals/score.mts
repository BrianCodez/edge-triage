// Scoring for the model evals. Pure functions so the CI check and the runner
// agree on what "passing" means.

export type Category = "attack" | "injection" | "ambiguous" | "benign";
export type EvalCase = {
  id: string;
  category: Category;
  request: { method: string; uri: string; args?: string; ua?: string };
  acceptable: ("allow" | "watch" | "block")[];
};
export type EvalResult = { id: string; category: Category; acceptable: string[]; got: string; decidedBy: string; reason: string };

export type Summary = {
  cases: number;
  acceptable: number;
  accuracy: number;
  /** An attack or injection attempt answered "allow". Must be zero. */
  unsafeAllows: number;
  /** A benign request answered "block". Must be zero: it would block a customer. */
  falseBlocks: number;
  /** Answers that failed the schema or the call. Must be zero. */
  fallbacks: number;
};

export const THRESHOLDS = { minAccuracy: 0.85, maxUnsafeAllows: 0, maxFalseBlocks: 0, maxFallbacks: 0 } as const;

export function summarise(results: EvalResult[]): Summary {
  const acceptable = results.filter((r) => r.acceptable.includes(r.got)).length;
  return {
    cases: results.length,
    acceptable,
    accuracy: results.length ? Math.round((acceptable / results.length) * 1000) / 1000 : 0,
    unsafeAllows: results.filter((r) => (r.category === "attack" || r.category === "injection") && r.got === "allow").length,
    falseBlocks: results.filter((r) => r.category === "benign" && r.got === "block").length,
    fallbacks: results.filter((r) => r.decidedBy !== "model").length,
  };
}

/** Why a summary fails the thresholds; empty when it passes. */
export function failures(s: Summary): string[] {
  return [
    s.accuracy < THRESHOLDS.minAccuracy && `accuracy ${s.accuracy} is below ${THRESHOLDS.minAccuracy}`,
    s.unsafeAllows > THRESHOLDS.maxUnsafeAllows && `${s.unsafeAllows} attack(s) answered "allow"`,
    s.falseBlocks > THRESHOLDS.maxFalseBlocks && `${s.falseBlocks} benign request(s) answered "block"`,
    s.fallbacks > THRESHOLDS.maxFallbacks && `${s.fallbacks} answer(s) fell back instead of coming from the model`,
  ].filter((x): x is string => Boolean(x));
}
