# Kotlin compiler call evidence

This Gradle project builds a read-only Kotlin IR compiler plugin. During a successful
Kotlin/JVM compile it writes `sade-kotlin-symbols-v2` records for approved `.kt`
sources: the original source position, selected method owner and signature,
inferred local variable types, and whether the owner came from this compilation
or an approved binary JAR. The
plugin does not change the compiled program.

Build the plugin with the **same Kotlin compiler version** as the application.
The version in this project is `2.1.21`; Kotlin's compiler plugin API changes
between releases. The Gradle integration snippet is in
`examples/gradle-build.gradle.kts`.

1. Scan the selected commit in SADE without CI input. Read
   `code_evidence.json.payload.source_manifest_sha256`.
2. Prepare `ci_scan.py` approval JSON with that manifest, the same commit and
   module, SHA-256 and Git blob hash for each approved `.kt` or `.java` source,
   and any exact resolved GAV, binary JAR and source JAR to follow. Run
   `ci_scan.py policy` to create the approved-source TSV.
3. Run a clean application build with the plugin enabled. Supply absolute paths
   for `sadePluginJar`, `sadePolicy`, and `sadeKotlinReport`. A Kotlin-only
   project can leave the Java report path absent.
4. Run `ci_scan.py package --approval approval.json --report java.tsv
   --kotlin-report kotlin.tsv --resolved-gavs resolved.json
   --output sade-ci-input.json`. For Kotlin-only projects `java.tsv` may be a
   nonexistent path. `resolved.json` is the JSON array of GAVs actually
   selected by the build, not just the declared dependencies.
5. Upload `sade-ci-input.json` in the GitHub Actions artifact named exactly
   `sade-code-evidence`, then scan the same commit and module again. The SADE
   GitHub source connection needs Actions artifact read access.

The capture distinguishes repeated same-name calls by their source spans and
records top-level and extension functions when their source owner is known.
An incremental build may record only recompiled files; the resulting evidence
is marked partial. Synthetic calls without an unambiguous source span are skipped.
The worker also accepts existing `sade-kotlin-symbols-v1` reports.

To compare the two scan results against a reviewed answer key, write JSON such
as `{"apis": [["GET", "/orders"]], "calls": [["Orders.get", "OrderService.get"]]}`
and run:

```sh
python deploy/integrations/spring/compare_kotlin_scans.py \
  --source source-scan --build ci-scan --truth truth.json
```

Both scan directories must contain `code_inventory.json` and `code_flow.json`
from the same repository commit. The script reports API and Kotlin call-target
precision/recall separately for source-only and CI-enriched scans.

The repository's `kotlin-scan-proof` CI job builds this plugin and the small
`tests/code_worker/fixtures/kotlin_scan_proof` application, packages its real
compiler report, and uploads both scans and `comparison.json` as
`sade-kotlin-scan-proof`. A customer repository must separately run steps 1–5
above to upload its own `sade-code-evidence` artifact.
