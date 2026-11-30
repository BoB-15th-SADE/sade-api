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
