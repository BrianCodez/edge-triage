// The edge-triage policy pack. Run by every pull-request preview and every
// deploy (`--policy-pack policy`). All policies are mandatory: a violation
// fails the preview, which is a required check on main, so the pull request
// cannot merge.
import { PolicyPack, ResourceValidationPolicy } from "@pulumi/policy";
import { iamPolicyLimits, noHourlyBilling, noOpenIngress, noPublicBuckets, requiredTags, rolesCarryBoundary } from "./src/rules";

const policy = (name: string, description: string, check: (type: string, props: Record<string, any>) => string[]): ResourceValidationPolicy => ({
  name,
  description,
  enforcementLevel: "mandatory",
  validateResource: (args, reportViolation) => {
    for (const why of check(args.type, args.props)) reportViolation(`${args.name}: ${why}`);
  },
});

new PolicyPack("edge-triage", {
  policies: [
    policy("required-tags", "Every AWS resource carries the project, team and environment tags (AGENTS.md section 3).", requiredTags),
    policy("no-hourly-billing", "Nothing that bills by the hour or is always on without an accepted RFC change (AGENTS.md section 3).", (type) => noHourlyBilling(type)),
    policy("no-public-buckets", "Buckets block all public access and no policy grants the public anything.", noPublicBuckets),
    policy("no-open-ingress", "No security group accepts traffic from the whole internet.", noOpenIngress),
    policy("roles-carry-boundary", "Every role carries the workload permissions boundary from the bootstrap stack.", rolesCarryBoundary),
    policy("iam-policy-limits", "No wildcard actions, and Bedrock only for the model named in RFC-0001 (AGENTS.md section 4).", iamPolicyLimits),
  ],
});
