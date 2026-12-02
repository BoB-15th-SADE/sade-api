"""Generate integrations that call the released SADE Action or reusable workflow."""

import re
from collections.abc import Callable

import yaml
from sade_common.ci_maven import MAX_POM_BYTES, _modules, _projects

from sade_backend.management_models import CiWorkflowModuleView, CiWorkflowView


ACTION_REPOSITORY = "BoB-15th-SADE/sade-api"
DEFAULT_ACTION_SHA = "1eaf946e2437bbaeaf4ccd93851fc2afb053620f"
WORKFLOW_PATH = ".github/workflows/sade-ci.yml"


def generate(branch: str, commit: str, paths: set[str], read: Callable[[str], bytes], action_sha: str) -> CiWorkflowView:
    if "pom.xml" in paths:
        projects = _projects(paths, read)
        modules = [CiWorkflowModuleView.model_validate(module, from_attributes=True)
                   for module in _modules(paths, projects)]
        tool, artifact_input = "maven", {"jar": "target/app.jar"}
    elif {"package.json", "package-lock.json"} <= paths:
        modules = []
        tool, artifact_input = "npm", {"artifact-file": "dist/app.tgz"}
    else:
        raise ValueError("Choose a Spring Boot Maven repository or an npm repository with package-lock.json.")

    branch_pattern = re.sub(r"([+!])", r"\\\1", branch)
    connection = {"server": "${{ vars.SADE_URL }}", "source-id": "${{ vars.SADE_SOURCE_ID }}",
                  "ca-cert": "${{ vars.SADE_CA_CERT }}"}
    token = "${{ secrets.SADE_CODE_SCAN_API_TOKEN }}"
    workflow = {
        "name": "SADE CodeScan",
        "on": {"push": {"branches": [branch_pattern]}},
        "permissions": {"contents": "read", "packages": "read"},
        "jobs": {"sade": {
            "uses": f"{ACTION_REPOSITORY}/.github/workflows/sade-ci.yml@{action_sha}",
            "with": {"build-tool": tool, **connection,
                     "scan-runner": "${{ vars.SADE_SCAN_RUNNER || 'ubuntu-latest' }}"},
            "secrets": {"SADE_CODE_SCAN_API_TOKEN": token,
                        "SADE_MAVEN_TOKEN": "${{ secrets.SADE_MAVEN_TOKEN }}"},
        }},
    }
    action = [{
        "uses": f"{ACTION_REPOSITORY}/.github/actions/sade-action@{action_sha}",
        "with": {**artifact_input, "service": "app", **connection},
        "env": {"SADE_CODE_SCAN_API_TOKEN": token},
    }]
    return CiWorkflowView(commit=commit, path=WORKFLOW_PATH, modules=modules,
                          profile_url=f"https://github.com/{ACTION_REPOSITORY}/blob/{action_sha}/"
                                      "deploy/integrations/spring/compiler/examples/maven-pom.xml",
                          yaml=yaml.safe_dump(workflow, sort_keys=False),
                          action_yaml=yaml.safe_dump(action, sort_keys=False))
