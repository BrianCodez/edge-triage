// Bundles the triage function with esbuild when the Pulumi program runs, so a
// preview always reflects the current code. The same input gives the same
// bundle, so unchanged code never shows up as a change.
import * as pulumi from "@pulumi/pulumi";
import { buildSync } from "esbuild";
import { join } from "node:path";

export function buildTriage(): pulumi.asset.AssetArchive {
  const root = join(__dirname, "..", "..", "..");
  const outfile = join(__dirname, "..", ".build", "triage", "index.js");
  buildSync({
    entryPoints: [join(root, "triage", "src", "index.ts")],
    outfile,
    bundle: true,
    platform: "node",
    target: "node24",
    format: "cjs",
    legalComments: "none",
    logLevel: "warning",
  });
  return new pulumi.asset.AssetArchive({ "index.js": new pulumi.asset.FileAsset(outfile) });
}
