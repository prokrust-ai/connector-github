# GitHub connector for Prokrust

Read public Parquet or CSV files at a specific GitHub commit. The connector
streams an original file into workspace storage and checks its length and
SHA-256 before completing the partition. Readers need no GitHub token.

## Verify the retail files

Try all four [Online Retail II files](https://github.com/prokrust-ai/datasets/tree/e78434217f72860a6c3c2ba698de0693d5b42c9a/uci-retail/v1)
without a cluster. Install Rust with rustup, Git, CMake and a C/C++ toolchain.
Run these commands from the repository root.

```sh
cargo test --locked --lib verify_public_files -- --ignored --nocapture
```

This opt-in test requests metadata and downloads 5,773,402 bytes from
`raw.githubusercontent.com`. It verifies all four entries in
[the example connection](examples/uci-retail.json). The regular test suite
also exercises the SDK scan and staging path with local fixtures.

## Connect a workspace

This repository contains the [CRD](charts/prokrust-github-crds) and
[standalone controller](charts/connector-github) sources. A Prokrust
installation must trust a signed release before admitting its runtime.
The source checkout alone does not install a trusted provider. See
[standalone provider discovery](https://github.com/prokrust-ai/helm-charts/blob/main/charts/prokrust-system/README.md#standalone-controllers)
and [external evidence](https://github.com/prokrust-ai/helm-charts/blob/main/charts/prokrust-system/README.md#external-evidence).
Use the [public files](https://github.com/prokrust-ai/datasets) with an
existing storage connector if your installation lacks this provider.

On an enrolled workspace with the GitHub provider installed, set `NS` to
its namespace. Create the connection once.

```sh
kubectl -n "${NS:?Set NS to the workspace namespace}" create -f examples/uci-retail.json
kubectl -n "$NS" get githubconnections.sources.prokrust.ai uci-retail-github -o yaml
```

Give the runtime account access to the connection's control and staging
prefixes. Check `RuntimeReady`, `ArtifactAccessReady` and
`AcceptingNewScans` before reading a table.

A connection accepts one public repository and 1–64 unique paths. Use
`owner/repository`, a full lowercase 40-character commit ID and the
repository-relative file paths. Each file requires its exact byte count
(1 byte to 100 MiB) and its 64-character lowercase SHA-256 digest.
Use plain `.parquet` or `.csv` files. Private repositories, branch names,
Git LFS downloads, redirects, custom hosts and source credentials are
unsupported. The connection spec is immutable. For a new export, create
a new connection. Keep the selected commit reachable.

Set `spec.source` on a Table to select one file. The path must match a
listed file exactly.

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

A probe checks the first listed file with HEAD. Browse returns the declared
files. Inspect requests the selected file's metadata. A scan pins the file
identity, reads it in one partition and rejects mismatched content. A
successful probe cannot establish that every file is accessible or correct.

## Build and test

The repository pins the [connector SDK](https://github.com/prokrust-ai/connector-sdk)
and protocol in `Cargo.lock`. The full checks also require Python 3.12 or
later, Go and Helm 3.19. Run them before publishing a change.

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
