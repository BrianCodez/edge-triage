// npm run check: run every repository check against the tracked files.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { CHECKS } from "./rules.mts";

const tracked = execFileSync("git", ["ls-files", "--cached", "--others", "--exclude-standard"], { encoding: "utf8" })
  .split("\n")
  .filter(Boolean);

let failed = 0;
for (const check of CHECKS) {
  const files = tracked.filter(check.appliesTo).map((path) => ({ path, text: readFileSync(path, "utf8") }));
  const violations = check.run(files);
  if (violations.length === 0) {
    console.log(`✓ ${check.name} (${files.length} files)`);
    continue;
  }
  failed += violations.length;
  console.log(`✗ ${check.name}: ${check.rule}`);
  for (const v of violations) {
    console.log(`  ${v.path}:${v.line} ${v.message}`);
    if (process.env.GITHUB_ACTIONS) console.log(`::error file=${v.path},line=${v.line}::${check.name}: ${v.message}`);
  }
}

if (failed > 0) {
  console.log(`\n${failed} violation(s). Each rule is explained in docs/checks.md.`);
  process.exit(1);
}
