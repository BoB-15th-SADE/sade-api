"""Generate integrations that call the released SADE Action or reusable workflow."""

import re
from collections.abc import Callable

import yaml
from sade_common.ci_maven import MAX_POM_BYTES, _modules, _projects

from sade_backend.management_models import CiWorkflowModuleView, CiWorkflowView


ACTION_REPOSITORY = "BoB-15th-SADE/sade-api"
DEFAULT_ACTION_SHA = "3cc792f826575655c0e3fb353416d1adf5f0fc77"
WORKFLOW_PATH = ".github/workflows/sade-cicd.yml"


def generate(branch: str, commit: str, paths: set[str], read: Callable[[str], bytes], action_sha: str,
             *, multi_deploy_sha: str = "") -> CiWorkflowView:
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
    inputs = {
        "build-tool": tool, **connection,
        "scan-runner": "${{ vars.SADE_SCAN_RUNNER || 'ubuntu-latest' }}",
    }
    if tool == "maven":
        inputs.update({
            "module": "${{ vars.SADE_DEPLOY_SCRIPT != '' && vars.SADE_CICD_MODULE || '.' }}",
            "service": "${{ vars.SADE_DEPLOY_SCRIPT != '' && vars.SADE_SERVICE || '' }}",
            "deploy-script": "${{ vars.SADE_DEPLOY_SCRIPT }}",
            "deploy-runner": "${{ vars.SADE_DEPLOY_RUNNER }}",
            "deployment-environment": "${{ vars.SADE_DEPLOY_ENVIRONMENT || 'staging' }}",
            "scan-runner": "${{ vars.SADE_SCAN_RUNNER || vars.SADE_DEPLOY_RUNNER || 'ubuntu-latest' }}",
        })
        if all(module.path != "." for module in modules):
            if multi_deploy_sha:
                action_sha = multi_deploy_sha
                inputs.update({
                    "deploy-targets": "${{ vars.SADE_DEPLOY_TARGETS }}",
                    "module": "${{ vars.SADE_DEPLOY_TARGETS == '' && vars.SADE_DEPLOY_SCRIPT != '' && vars.SADE_CICD_MODULE || '.' }}",
                    "service": "${{ vars.SADE_DEPLOY_TARGETS == '' && vars.SADE_DEPLOY_SCRIPT != '' && vars.SADE_SERVICE || '' }}",
                    "deploy-script": "${{ vars.SADE_DEPLOY_TARGETS == '' && vars.SADE_DEPLOY_SCRIPT || '' }}",
                })
            inputs["maven-index-tool-ref"] = action_sha
    workflow = {
        "name": "SADE CodeScan",
        "on": {"push": {"branches": [branch_pattern]}},
        "permissions": {"actions": "read", "contents": "read", "packages": "read"},
        "jobs": {"sade": {
            "uses": f"{ACTION_REPOSITORY}/{WORKFLOW_PATH}@{action_sha}",
            "with": inputs,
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
