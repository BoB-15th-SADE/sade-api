# Send CI and deployment evidence to SADE

Keep your existing build and deployment jobs. Have them produce `sade-build-evidence.json` records and upload those files as GitHub Actions artifacts. The version 3 format works with any build artifact whose SHA-256 you can measure, such as a binary, an archive, or an OCI image manifest. Each report describes one service. SADE accepts the existing Spring Boot reports alongside this format.

## Authenticate to CodeScan

For a shared deployment, generate a random token with `python3 -c 'import secrets; print(secrets.token_urlsafe(32))'`. Set it as `SADE_CODE_SCAN_API_TOKEN` in the SADE server's `.env` or backend environment and recreate the backend (`docker compose up -d --force-recreate backend`). An empty value keeps local development mode. A malformed nonempty value fails closed.

In the repository that calls SADE, save the same value under **Settings → Secrets and variables → Actions → Secrets → New repository secret** as `SADE_CODE_SCAN_API_TOKEN`. Pass `${{ secrets.SADE_CODE_SCAN_API_TOKEN }}` to the scan step and send `Authorization: Bearer <token>` on each HTTPS request to create a scan, poll `/api/v1/jobs/{job_id}`, read scan details and inventories, or download its artifacts. Use the CA certificate trusted by the runner for a private HTTPS installation. This server token is separate from the GitHub connection token used by SADE to read repository content and Actions artifacts.

On the dashboard, open **Source Code** over HTTPS and enter the token to start a one-hour session. Replacing the server token revokes sessions issued with the previous token. This setting protects CodeScan routes, CodeScan job status and generated OpenAPI downloads. Deployments that expose other dashboard APIs need their own access controls.

## CI

For Node.js services, use the [Node evidence action and runtime registration collectors](node/README.md).

After packaging, record the source commit, a unique build ID, and the SHA-256 of the artifact. Use the service name that CodeScan assigns to the application. Dependency information is optional. Upload the file as `sade-code-evidence` from the workflow run for that source commit.

### GitHub Actions onboarding

In **Source Code → Generate CI workflow**, choose the GitHub.com repository and branch. It provides a pinned `sade-action` step for the existing build job and a downloadable `.github/workflows/sade-cicd.yml` that calls the public reusable workflow. The workflow checks out the exact pushed commit, uploads evidence, and requests a CodeScan. When Maven compilation needs a `sade-ci` profile, the Action prepares it on the runner. See the [caller example](spring/examples/sade-cicd.yml) and [integration guide](spring/examples/sade-cicd-guide.md).

The generator enables indexed builds for Maven projects with Spring Boot service modules below the repository root. The caller pins `maven-index-tool-ref` to the same SADE commit as the workflow and requests `actions: read`. A root Spring Boot project or npm project uses the regular workflow. To migrate a repository that uses `.github/sade-build-index.yml`, replace the old SADE workflow for that branch with the generated YAML.

For combined Spring Boot CI/CD, configure `SADE_DEPLOY_SCRIPT`, `SADE_CICD_MODULE`, and `SADE_SERVICE`. The deployment script uses the CI JAR and returns `jar` and `mappings-url` outputs so the workflow can verify a scan using CI and CD evidence. Set the SADE backend's `SADE_CI_TOOL_REF` to a full commit SHA containing `.github/workflows/sade-cicd.yml`, `.github/workflows/sade-indexed-cicd.yml`, and `.github/actions/sade-action/action.yml` to override the default integration release.

For multiple indexed Maven deployment targets, the YAML generated with the default integration release already forwards `deploy-targets`. If the backend overrides `SADE_CI_TOOL_REF`, set `SADE_CI_MULTI_DEPLOY_TOOL_REF` to a published full commit SHA that supports `deploy-targets`; without it, the generated YAML keeps the single-target inputs. `SADE_CI_MULTI_DEPLOY_TOOL_REF` also overrides the default for multi-module repositories. In the app repository, set `SADE_DEPLOY_TARGETS` to a JSON array of records with unique `module` and `service` values and a tracked `script` path. Set this instead of the three single-target variables. The workflow deploys the selected modules built in the current run, bundles the successful service reports into one deployment artifact, and verifies them in one CodeScan. See the [deployment targets guide](spring/examples/sade-cicd-guide.md#여러-서비스의-배포-근거-수집하기).

The managed Maven collector retries dependency transfers that return HTTP 429, 502, 503, or 504 up to twice. The reusable workflow's CI-only scan can use complete evidence from successful modules when other modules fail. The Actions summary lists the failures, and collection fails if there is no successful module. For a standalone managed Maven Action used for CodeScan, set `SADE_ALLOW_PARTIAL: 'true'` in the step environment to use that behavior.

### Spring Boot evidence action

Use the `code-evidence` action for Spring Boot builds. To collect compiler evidence, configure a JDK 21 or newer that supports your project, then add the [Maven profile](spring/compiler/examples/maven-pom.xml) to the reactor or module POM. The action uses the project's Maven wrapper when available. It collects the compiler report and records the JAR produced by that compilation. The JAR path is available as the step's `jar` output.

The Maven profile pins `io.github.bob15thsade:sade-javac-plugin:1.0.1`. Maven resolves the JAR from GitHub Packages using the `sade-packages` server in `settings.xml`. Use an internal Maven mirror by mapping that repository ID in your existing settings.

```yaml
- uses: actions/setup-java@v5
  with:
    distribution: temurin
    java-version: '21' # Use the JDK required by the project.
    server-id: sade-packages
    server-username: SADE_MAVEN_USERNAME
    server-password: SADE_MAVEN_TOKEN
- uses: BoB-15th-SADE/sade-api/.github/actions/code-evidence@<full-commit-sha>
  id: evidence
  env:
    SADE_MAVEN_USERNAME: ${{ vars.SADE_MAVEN_USERNAME || github.actor }}
    SADE_MAVEN_TOKEN: ${{ secrets.SADE_MAVEN_TOKEN || github.token }}
  with:
    maven-module: orders
    artifact-name: sade-code-evidence
```

Give the calling job `contents: read` and `packages: read` when using its GitHub token. For a repository whose workflow token cannot access the package, set `SADE_MAVEN_USERNAME` as a repository variable and store a classic PAT with package access and `read:packages` as `SADE_MAVEN_TOKEN` under **Settings → Secrets and variables → Actions**. If your workflow already manages Maven settings, use its existing `sade-packages` server configuration in place of the `setup-java` server settings above.

Maintainers publish a new version by updating the [plugin POM](spring/compiler/pom.xml) and pushing a matching `javac-plugin-v<version>` tag. The [publish workflow](../../.github/workflows/publish-javac-plugin.yaml) checks the tag, builds the JAR on JDK 21 and deploys it to GitHub Packages. After publication, update the version in each consuming POM to adopt the release. Update the project's pinned action ref when migrating from the source-building version of the action.

Use `maven-module: .` for a standalone Maven project. Set `maven-flatten: 'true'` when the reactor needs the flatten goal for CI-friendly versions. For matrix builds, run once per module and keep each module's artifact name distinct. The [incremental Maven contract](#incremental-maven-builds) specifies names and indexing when reusing previous builds.

For an existing build, pass a single `jar` and `service`, or use `jar-manifest` pointing to a JSON array such as `[{"jar":"orders/target/orders.jar","service":"orders"},{"jar":"catalog/target/catalog.jar","service":"catalog"}]`. In manifest mode, the action generates a separate JAR report for every service under the output directory.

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

To collect, upload and verify a deployment with the same integration entry point as CI, call `sade-action` with `phase: cd` after the deployment succeeds. Pass the CI invocation's `artifact-id` as `ci-artifact-id` to request a scan pinned to both artifacts. Spring Boot supports the Docker or internal Actuator inputs below in the application repository. Node.js accepts the observed deployment digest or package file and can run in a linked deployment repository. See the [CI and CD calling guide](spring/examples/sade-cicd-guide.md).

Use the same source, service and build ID. Record the SHA-256 of the artifact actually deployed and add `capture` with `environment` and `deployment_version`. When sending either API list, include `capture.observed_at` with a time zone. `config_revision`, `image_digest` (`sha256:` prefix), and `target` (`host`, `port`, `namespace`) are optional.

After your deployment starts the container, run the `deploy-evidence` action on a runner with access to that Docker host. The `ci-release` directory contains the build's `sade-ci-input.json`, `sade-build-evidence.json`, and `service.jar` (or a JAR named after the service). The action compares the running JAR with that release and reads the Actuator mappings inside the container.

```yaml
- uses: BoB-15th-SADE/sade-api/.github/actions/deploy-evidence@<full-commit-sha>
  with:
    container: orders
    ci-release: release
    ci-build-id: ${{ steps.release.outputs.build-id }}
    environment: production
    deployment-version: ${{ github.sha }}
    config-revision: ${{ steps.deploy.outputs.config-revision }}
    output: evidence/sade-build-evidence.json
- uses: actions/upload-artifact@v4
  with:
    name: sade-deploy-evidence
    path: evidence/sade-build-evidence.json
```

For deployments that already provide an exported JAR and a reachable internal Actuator URL, the `jar`, `service`, and `mappings-url` inputs support that collection path. Keep deployment approvals, rollout and the subsequent CodeScan request in the calling workflow.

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

For regular scans, select the repository in CodeScan and enable **Use deployment evidence from this repository** in **Deployment evidence settings**. With this setting enabled, scan details explain access errors or missing evidence. To enable it through the deployment-repository API below, use the source repository and connection ID as the deployment target.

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
