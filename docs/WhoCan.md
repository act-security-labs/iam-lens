# `who-can` - Find who can perform an action on a resource

```bash
iam-lens who-can [options]
```

Lists all principals in your IAM data who are allowed to perform one or more specified actions on a resource (or account for wildcard only actions). If applicable it will check the resource policy to find cross-account permissions and AWS service principals.

This works by starting with the resource policy (if any) and looking for all principals, accounts, and organizations that have access to the resource. It will then check each principal for the specified actions and return a list of all principals that are allowed to perform the action.

## Anonymous Access

When a resource policy contains an Allow that may grant unsigned access, `who-can` also evaluates anonymous access. Allowed results use `"principal": "anonymous"`, including `allowedPatterns` when the request contains wildcard resources such as `arn:aws:s3:::public-bucket/*`.

Candidates include wildcard AWS principals and `NotPrincipal` Allows. Known service-only wildcard statements are excluded; arbitrary conditions and resource-side controls are evaluated by the simulator. Anonymous results may therefore be conditional. No anonymous simulation runs without a candidate statement, without a resource, or for wildcard-only actions.

For library callers, a supplied `principalScope` includes unsigned access only when `anonymous: true`. An empty scope (`{}`) excludes anonymous access; `{ anonymous: true }` checks only unsigned access. Omitting `principalScope` includes candidate anonymous checks as usual.

Anonymous simulations participate in `simulationCount`, optional grant details, and optional deny details (which also use `"principal": "anonymous"`).

## AWS Service Principals in a Principal Scope

A supplied `principalScope` tests a service principal the resource policy names only when the scope lists that exact name in `principals`. One service can appear under several names (`logs.amazonaws.com`, `delivery.logs.amazonaws.com`), so a caller that wants every service the policy names, without reading the policy first, sets `allDiscoveredServicePrincipals: true`.

`allDiscoveredServicePrincipals: true` adds only the service principals the resource policy names. A wildcard `Principal` adds none, which matches the results of a request without a scope.

## AWS Service Principals on Specific Actions

`who-can` finds a service principal when the resource policy names it. A wildcard `Principal` also allows services, but names none. A library caller that needs an answer for a service on particular actions lists them in `servicePrincipalsByAction`:

```ts
await whoCan(collectConfigs, 'aws', {
  resource: 'arn:aws:s3:::my-bucket/secret-file.txt',
  actions: ['s3:GetObject', 's3:PutObject'],
  servicePrincipalsByAction: { 's3:GetObject': ['cloudfront.amazonaws.com'] }
})
```

Here `cloudfront.amazonaws.com` is tested on `s3:GetObject` only. Naming a service in `principalScope.principals` does not limit it this way: it is tested on every action of the request.

- The simulation decides the result, so a listed service is returned only when it is allowed.
- The listed pairs add to what the request otherwise tests, with or without a `principalScope`. A pair the request already tests is simulated once.
- Action names match `actions` case-insensitively. Actions that are not requested are ignored.
- An entry that is not a service principal is not simulated, and is returned in `principalsNotFound`.
- Foundation model requests test no service principals.

## Conditional Access Output

Allowed results may include a `conditions` field when access depends on request-context values. This field is a structured expression from `iam-simulate` that describes the conditions under which the principal is allowed. Unconditional allows omit `conditions`.

Allowed results may also include `ignoredConditions`, which contains the discovery-mode condition diagnostics that older `iam-lens` versions returned in `conditions`.

**Breaking change:** if you were reading `conditions` as grouped ignored condition keys, migrate that usage to `ignoredConditions`.

## Wildcard Resource ARNs

You can pass a wildcard resource ARN (for example, an S3 object prefix like `arn:aws:s3:::my-bucket/reports/*`). When the resource contains wildcards, results include `allowedPatterns` instead of top-level resource details. Each `allowedPatterns` entry tells you which specific resource patterns allowed access for that principal/action and may include its own `conditions` and `ignoredConditions` fields.

Example output snippet:

```json
{
  "principal": "arn:aws:iam::123456789012:role/AnalyticsRole",
  "service": "s3",
  "action": "GetObject",
  "level": "read",
  "allowedPatterns": [
    {
      "pattern": "arn:aws:s3:::my-bucket/reports/*",
      "resourceType": "object"
    },
    {
      "pattern": "arn:aws:s3:::my-bucket/reports/2024/*",
      "resourceType": "object"
    }
  ]
}
```

## Options

| Flag                            | Description                                                                                                                                                                                                            |
| ------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--resource <arn>`              | The ARN of the resource to check permissions for. Ignore for wildcard-only actions such as `iam:ListRoles`.                                                                                                            |
| `--resource-account <id>`       | The account ID of the resource, only required if it cannot be determined from the resource ARN. Required for wildcard actions such as `ec2:DescribeInstances`.                                                         |
| `--actions <service:action>`    | One or more actions to check such as `s3:GetObject`. Specify as many actions as you want. If omitted it will analyze all valid actions for the resource. If no `--resource` is specified then actions must be entered. |
| `--resource-tags <key> <value>` | Supply a resource tag; repeat to supply additional tags. The supplied tags form the complete set.                                                                                                                      |
| `-u`, `--untagged`              | Declare that the resource has no tags; cannot be combined with `--resource-tags`.                                                                                                                                      |
| `--s3-abac-override`            | Override the S3 ABAC setting for S3 buckets. Defaults to the bucket setting stored in your iam-collect data. Valid values are `enabled` or `disabled`.                                                                 |
| `-s`, `--sort`                  | Sort the results before outputting.                                                                                                                                                                                    |

You can also include any [Global CLI Options](docs/GlobalCliOptions.md).

For resource tags, repeat `--resource-tags <key> <value>` for each tag. This supplies the complete tag set and overrides collected tags. Use `--untagged` to declare a known-empty set; it cannot be combined with `--resource-tags`. Without either option, collected tags are used when available and otherwise remain unknown. For S3 bucket and object requests, supply the bucket's tags; S3 ABAC settings still apply.

## Examples

```bash
# Who can get this object?
iam-lens who-can \
  --resource arn:aws:s3:::my-bucket/secret-file.txt \
  --actions s3:GetObject

# Who can list all IAM roles in this account? (wildcard action – no resource)
iam-lens who-can \
  --resource-account 555555555555 \
  --actions iam:ListRoles

# Check multiple actions at once
iam-lens who-can \
  --resource arn:aws:dynamodb:us-east-1:555555555555:table/Books \
  --actions dynamodb:Query dynamodb:UpdateItem

# Check a wildcard resource prefix and inspect allowed patterns
iam-lens who-can \
  --resource arn:aws:s3:::my-bucket/reports/* \
  --actions s3:GetObject

# Check all actions for a bucket
iam-lens who-can \
  --resource arn:aws:s3:::my-bucket
```
