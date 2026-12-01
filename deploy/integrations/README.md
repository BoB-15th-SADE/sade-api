# Send CI and deployment evidence to SADE

Keep your existing build and deployment jobs. Have them produce `sade-build-evidence.json` records and upload those files as GitHub Actions artifacts. The version 3 format works with any build artifact whose SHA-256 you can measure, such as a binary, an archive, or an OCI image manifest. Each report describes one service. SADE accepts the existing Spring Boot reports alongside this format.

## CI

After packaging, record the source commit, a unique build ID, and the SHA-256 of the artifact. Use the service name that CodeScan assigns to the application. Dependency information is optional. Upload the file as `sade-code-evidence` from the workflow run for that source commit.

```json
{
  "schema_version": 3,
  "source": {"repo": "example/orders", "commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
  "service": "orders",
  "build": {
    "build_id": "123456-1",
    "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  },
  "dependencies": [{"name": "express", "version": "4.21.2"}]
}
```

`sha256` is 64 lowercase hexadecimal digits without a prefix. An optional dependency `sha256` uses the same format. If you also collect JVM compiler symbols, include the existing `sade-ci-input.json` in the CI artifact. Compiler symbol capture requires the corresponding language adapter.

If GitHub denies artifact access, scan details show which part of artifact retrieval failed. Check the GitHub token configured on the SADE source connection, including the repository it can access and its `Actions: Read` permission. The scan still presents the available source results and evidence.

To collect compiler evidence before the first scan, set `source_manifest_scope` to `module-jvm-main-v1` in the compiler approval file. Include all Java and Kotlin sources under the build module's `src/main/java` and Kotlin sources under `src/main/kotlin` in `approved_sources`. Append `module-jvm-main-v1` to the Java plugin arguments. `ci_scan.py package` computes the manifest digest from those files, and CodeScan checks it against the target commit. Upload the evidence before requesting the scan. For Java, `unbound_call_count` counts checked source locations whose targets could not be bound to approved module sources or JARs.

### Incremental Maven builds

To use per-module artifacts, add `.github/sade-build-index.yml` with `schema_version: 1`. Each run uploads `sade-build-index.json` as `sade-code-evidence-index` for the scanned commit. The JSON has `schema_version: 1` and a `modules` array of `{module, inputs, fingerprint}` objects. Include the module directory, root `pom.xml`, and every shared or dependency path that can affect the build in `inputs`. The fingerprint is the SHA-256 of compact JSON with sorted keys containing `{module, inputs: {path: git_object_sha_or_null}}`.

For each new fingerprint, upload `sade-ci-input.json` and `sade-build-evidence.json` as `sade-module-<fingerprint>`. Build the image from that exact JAR. SADE checks the Git objects at both the scanned and original build commits before reusing the report. Reused reports retain the original `build.revision` and gain `build_inputs_match: match`. A same-repository deployment observation is linked when its JAR digest matches the verified CI build for that service.

CodeScan verifies compiler records by module and reports each status in `code_evidence.json` under `payload.ci_enrichment.modules`. For a reused compiler capture, SADE also checks the scoped source manifest and callsite hashes against the scanned sources. Each module entry preserves the build's original commit and indicates whether the record was reused.

## After deploying

Use the same source, service and build ID. Record the SHA-256 of the artifact actually deployed and add `capture` with `environment` and `deployment_version`. When sending either API list, include `capture.observed_at` with a time zone. `config_revision`, `image_digest` (`sha256:` prefix), and `target` (`host`, `port`, `namespace`) are optional.

For example, add these fields to the deployment report:

```json
{
  "capture": {
    "environment": "staging",
    "deployment_version": "v1",
    "observed_at": "2026-11-30T12:00:00Z"
  },
  "registered_routes": [{"method": "GET", "path": "/orders/{id}"}],
  "gateway_routes": [{"host": "orders.example.com", "method": "GET", "path": "/api/orders/{id}"}]
}
```

`registered_routes` describes routes registered by the running application. `gateway_routes` describes routes observed at the gateway. Send an empty array for a collected list that contained zero routes, or omit a list you did not collect. Upload the deployment record as `sade-deploy-evidence` from a run for the same source commit. Then request a scan of that commit. SADE compares the build ID and digest before linking the deployment to the CI build.

## A separate GitHub deployment repository

Register authenticated GitHub.com connections in SADE for the code and deployment repositories. A connection needs access to the repository it represents and permission to read its Actions artifacts. If one connection covers both repositories, reuse its ID. Configure one deployment repository for each source repository:

```http
PUT /api/v1/sources/code/{source_id}/deployment-repository
Content-Type: application/json

{
  "repo": "example/orders",
  "deployment_source_id": "00000000-0000-0000-0000-000000000000",
  "deployment_repo": "operations/deployments"
}
```

Use the actual connection IDs returned by SADE. Use `GET` on the same endpoint with the `repo` query parameter to inspect the link, or `DELETE` with `repo` to restore same-repository lookup.

The deployment workflow uploads its version 3 `sade-build-evidence.json` as `sade-deploy-evidence-<full-source-commit-SHA>`. Set `source.repo` and `source.commit` to the application repository and build commit. The deployment workflow can run on its own repository commit. Then request a scan of the application commit using its source connection. SADE reads CI evidence from the application repository and CD evidence from the configured deployment repository. It checks the report's source identity and matches the build ID and artifact digest.
