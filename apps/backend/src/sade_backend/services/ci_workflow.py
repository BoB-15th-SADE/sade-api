"""Plan a GitHub Actions workflow that calls SADE's published Maven evidence action."""

import re
from collections.abc import Callable

import yaml

from sade_common.ci_maven import MAX_POM_BYTES, _modules, _projects, needs_flatten

from sade_backend.management_models import CiWorkflowModuleView, CiWorkflowView


ACTION_REPOSITORY = "BoB-15th-SADE/sade-api"
DEFAULT_ACTION_SHA = "eca9a476f6988cded16c49f686cc392817ee3235"
WORKFLOW_PATH = ".github/workflows/sade-code-evidence.yml"


def _render(branch: str, modules: list[CiWorkflowModuleView], action_sha: str, flatten: bool) -> str:
    branch_pattern = re.sub(r"([+!])", r"\\\1", branch)
    workflow = {
        "name": "SADE CodeScan build evidence",
        "on": {"push": {"branches": [branch_pattern]}},
        "permissions": {"contents": "read", "packages": "read"},
        "jobs": {
            "evidence": {
                "runs-on": "ubuntu-latest", "timeout-minutes": 45,
                "strategy": {"fail-fast": False, "matrix": {"include": [
                    {"module": module.path, "java": str(module.java)} for module in modules]}},
                "steps": [
                    {"uses": "actions/checkout@v4", "with": {
                        "ref": "${{ github.sha }}", "persist-credentials": False}},
                    {"uses": "actions/setup-java@v5", "with": {
                        "distribution": "temurin", "java-version": "${{ vars.SADE_JAVA_VERSION || matrix.java }}",
                        "cache": "maven", "server-id": "sade-packages",
                        "server-username": "SADE_MAVEN_USERNAME", "server-password": "SADE_MAVEN_TOKEN"}},
                    {"id": "collect", "uses": f"{ACTION_REPOSITORY}/.github/actions/code-evidence@{action_sha}",
                     "env": {"SADE_MAVEN_USERNAME": "${{ vars.SADE_MAVEN_USERNAME || github.actor }}",
                             "SADE_MAVEN_TOKEN": "${{ secrets.SADE_MAVEN_TOKEN || github.token }}"},
                     "with": {"maven-module": "${{ matrix.module }}", "revision": "${{ github.sha }}",
                              **({"maven-flatten": "true"} if flatten else {})}},
                    {"uses": "actions/upload-artifact@v4", "with": {
                        "name": "sade-ci-module-${{ strategy.job-index }}", "overwrite": True,
                        "path": "${{ steps.collect.outputs.build-report }}\n${{ steps.collect.outputs.ci-input }}\n",
                        "if-no-files-found": "error"}},
                ],
            },
            "bundle": {
                "needs": "evidence", "runs-on": "ubuntu-latest",
                "steps": [
                    {"uses": "actions/download-artifact@v4", "with": {
                        "pattern": "sade-ci-module-*", "path": "sade-evidence"}},
                    {"uses": "actions/upload-artifact@v4", "with": {
                        "name": "sade-code-evidence", "path": "sade-evidence/", "overwrite": True,
                        "if-no-files-found": "error"}},
                ],
            },
        },
    }
    return yaml.safe_dump(workflow, sort_keys=False)


def generate(branch: str, commit: str, paths: set[str], read: Callable[[str], bytes], action_sha: str) -> CiWorkflowView:
    projects = _projects(paths, read)
    modules = [CiWorkflowModuleView.model_validate(module, from_attributes=True) for module in _modules(paths, projects)]
    flatten = needs_flatten(projects)
    return CiWorkflowView(commit=commit, path=WORKFLOW_PATH, modules=modules,
                          profile_url=f"https://github.com/{ACTION_REPOSITORY}/blob/{action_sha}/"
                                      "deploy/integrations/spring/compiler/examples/maven-pom.xml",
                          yaml=_render(branch, modules, action_sha, flatten))
