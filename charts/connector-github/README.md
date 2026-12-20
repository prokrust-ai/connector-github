# connector-github

Install one controller per System namespace. Install the matching
`prokrust-github-crds` chart once for the cluster first. Use the provider's
signed release and [external image evidence](https://github.com/prokrust-ai/helm-charts/blob/main/charts/prokrust-system/README.md#external-evidence).
The chart validates that the rendered descriptor matches `descriptorDigest`.
Set `controllerImage` and `runtimeImage` to the verified image references
pinned by digest. Enable System discovery and include `github` in
`connectors.discovery.providers`.

The controller publishes `prokrust-connector-github-registry` through
Helm. Add each enrolled workspace to `workspaceRbacBindings`. Set
`controllerApiServerEndpoints` to the Kubernetes API addresses and ports
seen by the network policy. Set `runtimeServiceAccountName` to
`prokrust-connector-runtime-github` and give that account staging access
in each workspace.

## Source access and egress

The runtime `egress` list allows only DNS by default. Keep DNS, add storage
and identity endpoints for staging, then allow TCP 443 to the destinations
you use. Requests go directly over HTTPS. The client ignores proxy settings
and refuses redirects.

| Source | Runtime destination |
| --- | --- |
| Anonymous public files | `raw.githubusercontent.com` |
| GitHub.com with a token or App | `api.github.com` |
| Enterprise Cloud tenant `retail.ghe.com` | `api.retail.ghe.com` |
| Enterprise Server at `github.corp.example` | `github.corp.example` |

Use approved IP ranges with Kubernetes NetworkPolicy, or configure DNS
names with a networking provider that supports them. Check address changes
if requests start timing out. Keep the cluster clock synchronized for
GitHub App authentication and rate-limit reset times.

Use a dedicated workspace Secret for each approved source binding.
[Create a token or App Secret](../../README.md#authenticate-a-repository)
with the exact host and repository. The controller mounts it read-only on
runtime Pods. The source Secret needs no special label. Names starting with
`connector-` or `prokrust-connector-runtime-artifact-`, and the names
`prokrust-connector-planner-tls` and `prokrust-connector-executor-tls`, are
reserved. Use a separate identity for staging.

Restrict who can create connections or edit Secrets. Limit custom hostnames
and Secret references to approved combinations using workspace admission
policy. A caller who can select a source binding can request reads from it.
For Enterprise Server, a supplied `ca.crt` bundle replaces the system trust
roots for that source. Include all required CA certificates.

## Upgrade from 1.0.0

Apply the new CRD before the controller chart. Verify the signed provider
and [external image evidence](https://github.com/prokrust-ai/helm-charts/blob/main/charts/prokrust-system/README.md#external-evidence)
for the new image. Retain evidence for any older digest still registered
during the rollout. Once the new runtime is ready, verify an existing public
connection and probe a newly created authenticated connection. The original
public manifest and Table selectors remain valid without credentials.

## Pod placement

Set `imagePullSecrets`, `nodeSelector`, and `tolerations` for the controller
Pod. Set `runtimeNodeSelector` and `runtimeTolerations` for runtime Pods.
Runtime Pods use the image pull secrets of their workspace ServiceAccount.

## Manage the runtime ServiceAccount

When a separate installer manages the runtime ServiceAccount in a workspace,
set its exact Kubernetes username under that workspace name. This example allows the installer in `platform` to manage the account in `analytics`.

```yaml
runtimeServiceAccountManagers:
  analytics:
    - system:serviceaccount:platform:workspace-installer
```

The installer also needs Kubernetes RBAC to create, update or delete the
configured `runtimeServiceAccountName`. This setting grants an admission
exception for those account operations in that workspace. Token requests and
other connector resources retain their own admission checks.

## Runtime token admission

Runtime root protection denies ordinary callers access to the reserved service
account, including `serviceaccounts/token`. Set `runtimeTokenAudiences` only to
workload-identity audiences already authorized by the cluster. The empty default
does not permit node token minting.

The exception permits only `CREATE` on the exact runtime account's `token`
subresource, with a nonempty audience list entirely contained in the configured
allowlist. Both the authenticated `system:nodes` group and a nonempty
`system:node:` username are required. It grants no RBAC permissions and does not
permit node changes to service accounts, Pods, Secrets or other runtime roots.
Cluster authentication and node TokenRequest authorization remain the trust
boundary; a compromised node remains a trusted node for this narrow request.

For clusters using a workload identity pool, check the exact token audience
and node permissions before enabling this exception. Keep the metadata service
out of `additionalTrustedUsers`.
