# GitHub connector for Prokrust

Read CSV or Parquet files at an exact Git commit. The connector stages each
original file in workspace storage and checks its length and SHA-256 digest.
[Public files on GitHub.com](#connect-a-workspace) need no token.
For private repositories and GitHub Enterprise, use a
[personal access token or GitHub App](#authenticate-a-repository).

## Verify the retail files

Try all four [Online Retail II files](https://github.com/prokrust-ai/datasets/tree/e78434217f72860a6c3c2ba698de0693d5b42c9a/uci-retail/v1)
without a cluster. Install Rust with rustup, Git, CMake and a C/C++ toolchain.
Run this command from the repository root.

```sh
cargo test --locked --lib verify_public_files -- --ignored --nocapture
```

This opt-in test requests metadata and downloads 5,773,402 bytes from
`raw.githubusercontent.com`. It verifies all four entries in
[the example connection](examples/uci-retail.json). The regular test suite
also exercises the SDK scan and staging path with local fixtures.

## Connect a workspace

Use an enrolled workspace with the [signed provider](charts/connector-github)
installed. Set `NS` to the workspace namespace. Create the connection once.

```sh
kubectl -n "${NS:?Set NS to the workspace namespace}" create -f examples/uci-retail.json
kubectl -n "$NS" get githubconnections.sources.prokrust.ai uci-retail-github -o yaml
```

Check `RuntimeReady`, `ArtifactAccessReady` and `AcceptingNewScans`. Run a
connection probe to check access to the first file. `CredentialsValid`
reports acceptance of the Secret reference, so it can be true even when
the token has expired.

Use one repository per connection. Pin the full lowercase 40-character
commit SHA and keep it reachable. The [schema](descriptor/connection-v1.json)
accepts 1–64 distinct repository-relative paths up to 512 characters each.
Every path must end in `.csv` or `.parquet`. Supply the original byte count
(1–104,857,600 bytes, up to 100 MiB per file) and a 64-character lowercase
SHA-256 digest. Branches, tags, Git LFS downloads and redirects are unsupported.
Connection specs are immutable. Create a new connection for a different export.

Set `spec.source` on a Table to select one listed file by its exact path.

```yaml
source:
  connectionRef:
    apiVersion: sources.prokrust.ai/v1beta1
    kind: GitHubConnection
    name: uci-retail-github
  selector:
    schemaVersion: v1
    config:
      path: uci-retail/v1/customers.parquet
```

## Authenticate a repository

The [authenticated example](examples/uci-retail-authenticated.json) reads the
same retail files through the GitHub API. It sets `spec.host` to `github.com`
and `spec.credentialsSecretRef.name` to `github-retail-reader`. Use a Secret
in the connection's namespace. Give the reader access to the selected repository
with [Contents read permission](https://docs.github.com/en/rest/repos/contents#get-repository-content).

Set `AUTH_DIR` to a protected directory outside the checkout. Put each field
in a file with the same name. Both authentication methods require two files.

| File | Required text for the retail example |
| --- | --- |
| `host` | `github.com`, even when `spec.host` is omitted |
| `repository` | `prokrust-ai/datasets`, matching `spec.repository` exactly |

For [GitHub Enterprise](#github-enterprise), substitute your own host and
repository in these files before creating the Secret. Choose **one** of
the following commands. They read credential files directly.
Keep tokens and private keys out of manifests, command arguments and Git.

### Personal access token

Store a fine-grained personal access token (PAT) in `token`. Limit its
repository access and set an expiration.

```sh
kubectl -n "${NS:?Set NS}" create secret generic github-retail-reader \
  --from-file=host="${AUTH_DIR:?Set AUTH_DIR}/host" \
  --from-file=repository="$AUTH_DIR/repository" \
  --from-file=token="$AUTH_DIR/token"
```

### GitHub App

Install the App on the target repository. Store its positive numeric App ID
and installation ID in `app-id` and `installation-id`. Use the App's unencrypted
RSA private key in PKCS#1 or PKCS#8 PEM format as `private-key.pem`.

```sh
kubectl -n "${NS:?Set NS}" create secret generic github-retail-reader \
  --from-file=host="${AUTH_DIR:?Set AUTH_DIR}/host" \
  --from-file=repository="$AUTH_DIR/repository" \
  --from-file=app-id="$AUTH_DIR/app-id" \
  --from-file=installation-id="$AUTH_DIR/installation-id" \
  --from-file=private-key.pem="$AUTH_DIR/private-key.pem"
```

The runtime signs an [RS256 JWT](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app)
and requests an [installation token](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app)
for the selected repository with read-only Contents access. It refreshes the
token on demand when at most a minute remains. An HTTP 401 invalidates a
cached installation token. The next request gets a fresh token.

### Use the connection

For the GitHub.com retail files, create the authenticated connection. Set the
Table's `connectionRef.name` to `uci-retail-authenticated` and keep the same
selector. Run a probe before starting a scan.

```sh
kubectl -n "$NS" create -f examples/uci-retail-authenticated.json
kubectl -n "$NS" get githubconnections.sources.prokrust.ai uci-retail-authenticated -o yaml
```

### GitHub Enterprise

Use the **web hostname** in both `spec.host` and the Secret's `host` file.
Use lowercase DNS labels separated by dots, up to 63 characters per label
and 253 total. Omit the scheme, port and path. IP addresses are invalid.
All custom hosts require credentials.

| Hosting | Example `spec.host` | API base for authenticated reads |
| --- | --- | --- |
| GitHub.com or Enterprise Cloud on GitHub.com | `github.com` (default) | `https://api.github.com` |
| [Enterprise Cloud with data residency](https://docs.github.com/en/enterprise-cloud@latest/rest/using-the-rest-api/getting-started-with-the-rest-api) | `retail.ghe.com` | `https://api.retail.ghe.com` |
| [Enterprise Server](https://docs.github.com/en/enterprise-server@latest/rest/using-the-rest-api/getting-started-with-the-rest-api) | `github.corp.example` | `https://github.corp.example/api/v3` |

For Enterprise Server with a private CA, add
`--from-file=ca.crt="$AUTH_DIR/ca.crt"` to the chosen Secret command. Supply
a PEM bundle with the full set of trusted CAs for this server. It replaces
the system roots for this source.

For a private copy of the retail repository, set the two binding files to
your host and `owner/repository` before creating the Secret. If the four
files have identical paths and bytes, set `COMMIT` to the SHA in your copy
and create the connection below **instead of** the GitHub.com example.
Use a distinct name and Secret if the example is already installed.

```sh
jq --arg host "$(cat "$AUTH_DIR/host")" \
   --arg repo "$(cat "$AUTH_DIR/repository")" \
   --arg sha "${COMMIT:?Set the full commit SHA}" \
   '.spec.host = $host | .spec.repository = $repo | .spec.commit = $sha' \
   examples/uci-retail-authenticated.json |
  kubectl -n "${NS:?Set NS}" create -f -
```

### Rotate credentials

Update the complete Secret under its existing name through your Secret
manager. Keep the host and repository bindings unchanged. The runtime
detects a new mounted Secret generation on the next request after
[Kubernetes propagates the update](https://kubernetes.io/docs/concepts/configuration/secret/#using-secrets-as-files-from-a-pod).
Run a new probe before retiring the old credential. If the Secret is
immutable, use a new Secret and connection.

## Requests and retries

Browse returns only the declared files. A probe sends HEAD for the first
file and inspect sends HEAD for the selected file. A scan reads the
original file in one partition. Only a complete scan verifies its contents.

Each request can make up to three attempts within the operation deadline
and budget. The connector retries transport failures, timeouts, HTTP 408,
429, 5xx and explicit rate-limit responses on 403. It uses backoff with
jitter and honors `Retry-After` and rate-limit reset times. Waits over five
seconds return a retryable hint to the caller. Ordinary permission errors
require checking the credentials and repository access. An interrupted file
transfer needs a fresh scan attempt from byte zero.

Every HTTP attempt consumes one source request, including GitHub App token
exchanges and retries. Authentication responses do not count toward the
source file byte budget.

## Upgrade from v1.0.0

Version 1.0.0 supports anonymous public reads only. Existing public connections
and Table selectors need no edits. Before adding authentication, install the
matching [CRD](charts/prokrust-github-crds), trusted signed controller and
runtime that support these fields. Follow the [operator guide](charts/connector-github)
for discovery, staging access and network policy. Grant API egress before
creating a new connection with credentials. Keep existing preparations
and immutable snapshots for earlier runs.

## Build and test

The repository pins the [connector SDK](https://github.com/prokrust-ai/connector-sdk)
and protocol in `Cargo.lock`. The full checks also require Python 3.12 or
later, Go, Helm 3.19 and the OpenSSL 3 CLI for ephemeral test keys. Run them
before publishing a change.

```sh
sh scripts/check.sh
docker build --target runtime --build-arg PROKRUST_BUILD_VERSION=1.0.0-dev -t connector-github:dev .
```

The container runs the connector by default. Pass `controller` for the
Kubernetes controller. Both modes depend on installation-managed resources.
Keep schemas in `descriptor/` and `charts/connector-github/files/registry/`
identical. When updating the SDK pin, regenerate the chart's status reference
using `python3 scripts/export-status-reference.py --provider /path/to/connector-github`
from the matching SDK checkout.

## License and data

[Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.
The example refers to D. Chen (2012), [Online Retail II](https://doi.org/10.24432/C5CG6D),
UCI Machine Learning Repository, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
[The dataset repository](https://github.com/prokrust-ai/datasets) describes
the filtering, replacement IDs, aggregation and derived timestamps.
