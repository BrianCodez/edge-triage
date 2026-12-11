// The guardrail rules as pure functions of a resource's type and properties,
// so they can be unit-tested without Pulumi. index.ts registers them as a
// policy pack. Each returns the reasons a resource breaks the rule (empty
// when it complies). A property Pulumi cannot know yet at preview time
// (undefined) is not treated as a violation; the deploy re-runs the pack
// once it is known.

export type Props = Record<string, any>;

export const REQUIRED_TAGS = ["project", "team", "environment"] as const;
export const MODEL_ID = "amazon.nova-micro-v1:0";

/** AWS types that bill by the hour or need an RFC change first (AGENTS.md section 3). */
export const HOURLY_OR_RFC_ONLY: Record<string, string> = {
  "aws:ec2/natGateway:NatGateway": "NAT gateways bill by the hour",
  "aws:lb/loadBalancer:LoadBalancer": "load balancers bill by the hour",
  "aws:alb/loadBalancer:LoadBalancer": "load balancers bill by the hour",
  "aws:elb/loadBalancer:LoadBalancer": "load balancers bill by the hour",
  "aws:ec2/instance:Instance": "EC2 instances are always-on compute",
  "aws:ec2/launchTemplate:LaunchTemplate": "launch templates exist to start always-on compute",
  "aws:autoscaling/group:Group": "Auto Scaling groups run always-on compute",
  "aws:ecs/service:Service": "ECS services are always-on compute",
  "aws:eks/cluster:Cluster": "EKS clusters bill by the hour",
  "aws:rds/instance:Instance": "RDS instances bill by the hour",
  "aws:rds/cluster:Cluster": "RDS clusters bill by the hour",
  "aws:elasticache/cluster:Cluster": "ElastiCache clusters bill by the hour",
  "aws:lambda/provisionedConcurrencyConfig:ProvisionedConcurrencyConfig": "provisioned concurrency bills by the hour",
  "aws:kms/key:Key": "customer-managed KMS keys cost $1 a month each",
  "aws:secretsmanager/secret:Secret": "Secrets Manager secrets cost money; use SSM Parameter Store",
};

/** Types without tags in AWS, or whose tags live elsewhere. */
const UNTAGGABLE = new Set([
  "aws:cloudwatch/dashboard:Dashboard",
  "aws:cloudwatch/logSubscriptionFilter:LogSubscriptionFilter",
  "aws:cloudwatch/eventTarget:EventTarget",
  "aws:iam/rolePolicy:RolePolicy",
  "aws:lambda/alias:Alias",
  "aws:lambda/permission:Permission",
  "aws:lambda/functionEventInvokeConfig:FunctionEventInvokeConfig",
  "aws:wafv2/webAclAssociation:WebAclAssociation",
  "aws:wafv2/webAclLoggingConfiguration:WebAclLoggingConfiguration",
]);

/** AGENTS.md 3: every resource carries project, team and environment. */
export function requiredTags(type: string, props: Props): string[] {
  if (!type.startsWith("aws:") || UNTAGGABLE.has(type)) return [];
  const tags = props.tagsAll ?? props.tags;
  if (tags === undefined) {
    // Only types that support tags have the property at all; sub-resources such as
    // bucket configurations or API Gateway methods have neither and are skipped.
    return "tagsAll" in props || "tags" in props ? REQUIRED_TAGS.map((t) => `missing tag "${t}"`) : [];
  }
  return REQUIRED_TAGS.filter((t) => !tags?.[t]).map((t) => `missing tag "${t}"`);
}

/** AGENTS.md 3: nothing that bills by the hour without an accepted RFC change. */
export function noHourlyBilling(type: string): string[] {
  const why = HOURLY_OR_RFC_ONLY[type];
  return why ? [`${why}; adding one needs an accepted change to RFC-0001 (AGENTS.md section 3)`] : [];
}

/** Every bucket blocks every form of public access, and nothing grants the public anything. */
export function noPublicBuckets(type: string, props: Props): string[] {
  if (type === "aws:s3/bucketPublicAccessBlock:BucketPublicAccessBlock") {
    return (["blockPublicAcls", "blockPublicPolicy", "ignorePublicAcls", "restrictPublicBuckets"] as const)
      .filter((k) => props[k] === false)
      .map((k) => `${k} must be true`);
  }
  if (type === "aws:s3/bucketAclV2:BucketAclV2" || type === "aws:s3/bucketAcl:BucketAcl") {
    return /public/.test(String(props.acl ?? "")) ? [`ACL "${props.acl}" makes the bucket public`] : [];
  }
  if (type === "aws:s3/bucketPolicy:BucketPolicy") {
    return statements(props.policy)
      .filter((s) => s.Effect === "Allow" && (s.Principal === "*" || s.Principal?.AWS === "*"))
      .map(() => "the bucket policy allows everyone (Principal \"*\")");
  }
  return [];
}

/** No security group open to the whole internet. */
export function noOpenIngress(type: string, props: Props): string[] {
  const open = (cidrs: unknown) => [cidrs].flat().some((c) => c === "0.0.0.0/0" || c === "::/0");
  if (type === "aws:ec2/securityGroup:SecurityGroup") {
    return (props.ingress ?? []).some((r: Props) => open(r.cidrBlocks) || open(r.ipv6CidrBlocks)) ? ["ingress is open to the internet"] : [];
  }
  if (type === "aws:ec2/securityGroupRule:SecurityGroupRule" && props.type === "ingress") {
    return open(props.cidrBlocks) || open(props.ipv6CidrBlocks) ? ["ingress is open to the internet"] : [];
  }
  if (type === "aws:vpc/securityGroupIngressRule:SecurityGroupIngressRule") {
    return open(props.cidrIpv4) || open(props.cidrIpv6) ? ["ingress is open to the internet"] : [];
  }
  return [];
}

/** Every role the app stacks create carries the permissions boundary from the bootstrap stack. */
export function rolesCarryBoundary(type: string, props: Props): string[] {
  if (type !== "aws:iam/role:Role") return [];
  const boundary = props.permissionsBoundary;
  if (!boundary) return ["the role has no permissions boundary"];
  return /:policy\/edge-triage-workload-boundary$/.test(String(boundary)) ? [] : ["the role must use the edge-triage-workload-boundary policy as its boundary"];
}

/** Inline and managed policies: no wildcard actions, and Bedrock only for the one model. */
export function iamPolicyLimits(type: string, props: Props): string[] {
  if (type !== "aws:iam/rolePolicy:RolePolicy" && type !== "aws:iam/policy:Policy") return [];
  const out: string[] = [];
  for (const s of statements(props.policy)) {
    if (s.Effect !== "Allow") continue;
    const actions = [s.Action].flat().map(String);
    const resources = [s.Resource].flat().map(String);
    for (const a of actions) if (a === "*" || /^[a-z0-9-]+:\*$/.test(a)) out.push(`wildcard action "${a}" in statement ${s.Sid ?? "(no Sid)"}`);
    if (actions.some((a) => a.startsWith("bedrock:"))) {
      const bad = resources.filter((r) => !r.endsWith(`foundation-model/${MODEL_ID}`));
      if (bad.length) out.push(`Bedrock access must name only ${MODEL_ID} (RFC-0001 decision 2); found ${bad.join(", ")}`);
    }
  }
  return out;
}

/** Parse a policy document that may be a JSON string, an object, or not known yet. */
function statements(policy: unknown): Props[] {
  if (policy === undefined || policy === null) return [];
  let doc: any = policy;
  if (typeof policy === "string") {
    try {
      doc = JSON.parse(policy);
    } catch {
      return [];
    }
  }
  return [doc?.Statement ?? []].flat();
}
