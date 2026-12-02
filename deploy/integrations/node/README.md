# Node build and deployment evidence

Use one report per service and workflow run. The CI step runs after publication. The CD step runs after verifying the actual deployment. Pass an OCI **manifest** digest to both steps, or measure the exact published and deployed archive using `artifact-file` on both sides. A local image ID, tag, or digest copied from CI into CD does not identify the running deployment.

Use an Ubuntu runner with Python 3.11+, GitHub CLI, and workflow permissions `actions: read` and `contents: read`. Use the service name from CodeScan. The following single-service steps pin the published baseline. The service-scoped and TypeScript examples below require a release containing those inputs and a matching CodeScan worker.

```yaml
# In the existing build job, after publishing the image
- id: ci_evidence
  continue-on-error: true
  uses: BoB-15th-SADE/sade-api/.github/actions/node-evidence@6e256394a0aa93fd24ed8cb9da2c113088cbc654
  with:
    phase: ci
    source-repo: ${{ github.repository }}
    source-commit: ${{ github.sha }}
    service: reports
    build-id: ${{ steps.publish.outputs.build_id }}
    digest: ${{ steps.publish.outputs.manifest_digest }}
    # Optional CI package receipt (see below)
    # implementation: receipt.json
```

Pass `steps.ci_evidence.outputs.artifact-id`, the app repository, branch, commit, and build ID through your release metadata or job outputs. Read the deployed manifest digest, environment and version from the target after rollout. For a separate CD repository, configure the existing [deployment repository connection](../README.md) in SADE. Its token needs Actions read access to the deployment repository.

```yaml
# In the deployment job, after the deployed application is ready
- if: steps.release.outputs.ci_artifact_id == ''
  run: echo "::warning::SADE CodeScan skipped because CI supplied no artifact ID."
- if: steps.release.outputs.ci_artifact_id != ''
  continue-on-error: true
  uses: BoB-15th-SADE/sade-api/.github/actions/node-evidence@6e256394a0aa93fd24ed8cb9da2c113088cbc654
  env:
    SADE_CODE_SCAN_API_TOKEN: ${{ secrets.SADE_CODE_SCAN_API_TOKEN }}
  with:
    phase: cd
    source-repo: ${{ steps.release.outputs.app_repo }}
    source-commit: ${{ steps.release.outputs.app_sha }}
    branch: ${{ steps.release.outputs.app_branch }}
    service: reports
    build-id: ${{ steps.release.outputs.build_id }}
    ci-artifact-id: ${{ steps.release.outputs.ci_artifact_id }}
    digest: ${{ steps.inspect.outputs.deployed_manifest_digest }}
    environment: production
    deployment-version: ${{ steps.inspect.outputs.version }}
    routes: routes.json
    request-scan: 'true'
    source-id: ${{ vars.SADE_SOURCE_ID }}
    server: ${{ vars.SADE_URL }}
```

Omit `routes` when registration capture is unavailable. The default requests a scan after CD. For CI-only use, set `request-scan: 'true'`, the scan options and token on the CI step. Set `request-scan: 'false'` to publish evidence only. A retry within the same run verifies and reuses the previous artifact; keep the original capture (including timestamp) for this retry. Changed evidence requires a new run. The request pins both artifact IDs; the worker verifies GitHub archive integrity, repository, application SHA, service, build ID and deployment digest before merging routes. For CD in the application repository, run the workflow on the relevant app commit. For a separate deployment repository, use the configured link and supply the application SHA. GitHub can return 404 for both inaccessible and missing artifacts.

## Several services, environments and rollbacks

From a checkout of the published SADE release, print the ready-to-paste CI and CD steps. This reads the template from that exact Git object and pins both Action references to its full SHA.

```sh
ref=$(git rev-parse 'HEAD^{commit}')
git show "$ref:deploy/integrations/node/steps.example.yml" | sed "s/@SADE_RELEASE_SHA/@$ref/g"
```

Use the fields from your existing publish, release and deployment-inspection steps. Give each service a distinct step ID and save its own CI artifact ID with the app repository, commit, branch and build ID. For example, in a build job expose `reports_ci_artifact_id: ${{ steps.reports_ci.outputs.artifact-id }}` under job outputs. A deployment job in the same workflow reads it as `${{ needs.build.outputs.reports_ci_artifact_id }}`. A separate CD repository reads the same fields from the release record. A rollback uses the original build's ID and CI artifact ID with the newly observed deployment version.

`artifact-scope: service` gives each service/build and each deployment environment/version a stable artifact name. The scan request pins the returned IDs. Use the Action scan request with scoped names. Manual scans that discover evidence by its legacy name and existing Spring workflows continue using the original names. If only CI is connected, supply the token, branch, server and source ID to that step and set `request-scan: 'true'`.

Keep `continue-on-error: true` on each evidence step. GitHub shows the failed step in the job log; the application's deployment can proceed. When CD has no CI artifact ID, the updated Action uploads available deployment evidence, emits a warning, and skips the scan request. For an expired artifact publish fresh evidence. On 403 verify Actions read access for the relevant repository. A 404 may mean the ID is missing or inaccessible.

## TypeScript call evidence

Install the application's locked dependencies first. In the CI step, set `tsconfig` and `typescript-workspace` relative to the checkout root. For a single root package use `tsconfig: tsconfig.json` and the default workspace `.`. Use the same release for the Action, CodeScan worker and registration modules. The extractor reads the installed TypeScript compiler and emits no application output. JavaScript services can omit both inputs. Extraction failure leaves the build and optional package receipt available and produces an Actions warning.

The optional CI artifact contains source-relative call sites, signatures, compiler version, declaration and implementation locations, and content hashes. The extractor prioritizes calls with a resolved implementation within the 1,000-call and 1 MB limits. Declaration-only and candidate records use the remaining space. When records are omitted, the worker reports `TYPESCRIPT_EVIDENCE_TRUNCATED` for the verified service and uses the retained evidence.

CodeScan binds source calls to matching repository, commit, service workspace, config and source bytes. Concrete calls may add static Flow edges. When the source resolver and TypeChecker select different implementations, CodeScan records both locations and marks the Flow through the compiler-selected target as conditional. Confirm the deployed runtime's module resolution before relying on that destination. A declaration in a package or a dynamically dispatched method can identify a signature while leaving the runtime implementation unknown.

## Capturing registration

Ship the collector modules alongside the app from the same pinned tool version. Use release metadata to supply the six identity fields below. Save to a private file and export it from the actual deployment; the action does not expose an HTTP endpoint.

```js
import { captureRoutes } from './sade/registration.mjs';

const capture = captureRoutes({repo, commit, service, buildId, environment, deploymentVersion});
capture.fastify(app); // before registering any plugin or route
app.register(reportPlugin, {prefix: '/reports'});
await app.listen(listenOptions);
capture.save(privateFile, {complete: true});
```

A complete capture covers this service instance and deployment only. Use the default partial state if instrumentation started late or only sampled routes. Unsupported route syntax marks the capture partial. A partial list still provides positive registrations. A missing entry has no negative meaning there.

- **Express** — call `const routes = captureExpress(app, capture)` before mounting. Use `routes.watch(childRouter)` before nested mounts, then `routes.ready()` after registration. Direct leaf routes of an external router can already exist. Unreconstructible nested mounts mark coverage partial.
- **NestJS** — call `const routes = captureNest(app, capture)` before `app.init()` or `listen()`, then `routes.ready()` after initialization. This observes the selected HTTP adapter. An exported library function must be identifiable as the actual route handler to trace its implementation. A Nest controller wrapper or a Swagger operation alone supplies no such binding.
- **Next.js** — use `captureNextBuild(distDir, capture, basePath)` with the deployed build. It reads App route and Pages API manifests and retains framework path templates. Call `observeNextHandler(capture, method, template, handler)` to wrap an App method or the accepted method branch of a Pages handler. Save after exercising the selected methods. Keep the same collector instance for the captured routes in a process; different processes need separate captures. Build paths alone have no method. This does not enable additional static Next.js parsing.

## Opt-in package implementation

At the importing module, use the resolver for the actual load mode. Record `require.resolve(packageName)` for CommonJS or `import.meta.resolve(packageName)` for ESM. The following example uses CommonJS resolution in an ESM collector. The optional files are relative to the resolved package root. Include only reviewed JavaScript implementation files required for the trace; the CI artifact contains their contents.

```js
import { createRequire } from 'node:module';
import { writeFileSync } from 'node:fs';
import { packageReceipt, bindImplementation } from './sade/implementation.mjs';

const require = createRequire(import.meta.url);
const selection = {name: 'report-plugin', mode: 'require', resolved: require.resolve('report-plugin')};
// CI, from the packaged dependencies
writeFileSync('receipt.json', JSON.stringify(packageReceipt(selection)));
// In the running app, resolve independently again at its import site
const implementation = await bindImplementation(selection);
const capture = captureRoutes({repo, commit, service, buildId, environment, deploymentVersion, implementation});
```

Deployment records only runtime function bindings and package identity. The worker statically traces a handler when the exported function, entry, mode, version and implementation hash agree with CI. The Flow location is package-relative and includes the version. It describes a code reference. Traffic, authentication, and execution frequency require their own evidence.
