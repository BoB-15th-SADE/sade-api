"""Plan a GitHub Actions workflow that calls SADE's published Maven evidence action."""

import posixpath
import re
import xml.etree.ElementTree as ET
from collections.abc import Callable

import yaml

from sade_backend.management_models import CiWorkflowModuleView, CiWorkflowView


ACTION_REPOSITORY = "BoB-15th-SADE/sade-api"
DEFAULT_ACTION_SHA = "eca9a476f6988cded16c49f686cc392817ee3235"
WORKFLOW_PATH = ".github/workflows/sade-code-evidence.yml"
MODULE_PATH = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*")
MAX_POMS = 40
MAX_POM_BYTES = 128 * 1024
# The CodeScan reader allows 35 files. Each module contributes a pair of reports.
MAX_MODULES = 17


def _pom_path(module: str) -> str:
    return posixpath.join("" if module == "." else module, "pom.xml")


def _projects(paths: set[str], read: Callable[[str], bytes]) -> dict[str, ET.Element]:
    if "pom.xml" not in paths:
        raise ValueError("CI workflow generation requires a Maven root pom.xml with Spring Boot Java modules.")
    projects = {}
    pending = {"."}
    while pending:
        module = min(pending)
        pending.remove(module)
        path = _pom_path(module)
        if len(projects) >= MAX_POMS:
            raise ValueError(f"The Maven reactor exceeds the {MAX_POMS}-POM discovery limit.")
        if path not in paths:
            raise ValueError(f"The Maven reactor refers to a missing POM at {path}.")
        data = read(path)
        if len(data) > MAX_POM_BYTES or b"\x00" in data or b"<!DOCTYPE" in data:
            raise ValueError(f"Cannot read the Maven POM at {path}.")
        try:
            pom = ET.fromstring(data.decode("utf-8"))
        except (ET.ParseError, UnicodeError):
            raise ValueError(f"Cannot read the Maven POM at {path}.") from None
        for element in pom.iter():
            element.tag = element.tag.rsplit("}", 1)[-1]
        if pom.tag != "project":
            raise ValueError(f"Expected a Maven project at {path}.")
        projects[module] = pom
        for entry in pom.findall("modules/module"):
            value = (entry.text or "").strip()
            child = posixpath.normpath(posixpath.join(module, value))
            if not value or not MODULE_PATH.fullmatch(child) or child == ".." or child.startswith("../"):
                raise ValueError(f"The Maven module paths in {path} must resolve within the repository.")
            if child not in projects:
                pending.add(child)
    return projects


def _parents(module: str, projects: dict[str, ET.Element]) -> list[ET.Element]:
    chain = []
    while module in projects and projects[module] not in chain:
        pom = projects[module]
        chain.append(pom)
        parent = pom.find("parent")
        if parent is None:
            break
        location = parent.findtext("relativePath", "../pom.xml").strip()
        if not location:
            break
        path = posixpath.normpath(posixpath.join(module, location))
        module = (posixpath.dirname(path) or ".") if posixpath.basename(path) == "pom.xml" else path
        candidate = projects.get(module)
        if candidate is None or candidate.findtext("artifactId") != parent.findtext("artifactId"):
            break
    return chain


def _java_version(chain: list[ET.Element]) -> int:
    properties = {item.tag: (item.text or "").strip() for pom in reversed(chain) for item in pom.findall("properties/*")}
    java = 21
    for key in ("maven.compiler.release", "java.version", "maven.compiler.target", "maven.compiler.source"):
        value = properties.get(key, "")
        indirect = re.fullmatch(r"\$\{([^}]+)\}", value)
        if indirect:
            value = properties.get(indirect[1], "")
        if re.fullmatch(r"(?:1\.)?[0-9]{1,2}", value):
            java = max(java, int(value.split(".")[-1]))
    return java


def _modules(paths: set[str], projects: dict[str, ET.Element]) -> list[CiWorkflowModuleView]:
    java_modules = set()
    for path in paths:
        prefix, separator, _ = f"/{path}".partition("/src/main/java/")
        if separator and path.endswith(".java"):
            java_modules.add(prefix.lstrip("/") or ".")
    modules = []
    for module in sorted(java_modules & projects.keys()):
        chain = _parents(module, projects)
        if chain[0].findtext("packaging", "jar").strip() != "jar":
            continue
        boot = next((plugin for pom in chain for plugin in pom.findall("build/plugins/plugin")
                     if plugin.findtext("artifactId") == "spring-boot-maven-plugin"
                     and plugin.findtext("groupId") == "org.springframework.boot"), None)
        if boot is None or boot.findtext("configuration/skip") == "true":
            continue
        processor_paths = [path for pom in chain for profile in pom.findall("profiles/profile")
                           if profile.findtext("id") == "sade-ci"
                           for path in profile.findall("build/plugins/plugin/configuration/annotationProcessorPaths/path")]
        has_plugin = any(path.findtext("groupId") == "io.github.bob15thsade"
                         and path.findtext("artifactId") == "sade-javac-plugin" for path in processor_paths)
        modules.append(CiWorkflowModuleView(path=module, java=_java_version(chain),
                                            needs_maven_profile=not has_plugin))
    if not modules:
        raise ValueError("No Maven Spring Boot JAR modules with standard Java sources were found.")
    if len(modules) > MAX_MODULES:
        raise ValueError(f"The bundled CI workflow supports up to {MAX_MODULES} Spring Boot modules.")
    return modules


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
    modules = _modules(paths, projects)
    flatten = len(projects) > 1 and any(
        pom.findtext(key, "").strip() in {"${revision}", "${sha1}", "${changelist}"}
        for pom in projects.values() for key in ("version", "parent/version"))
    return CiWorkflowView(commit=commit, path=WORKFLOW_PATH, modules=modules,
                          profile_url=f"https://github.com/{ACTION_REPOSITORY}/blob/{action_sha}/"
                                      "deploy/integrations/spring/compiler/examples/maven-pom.xml",
                          yaml=_render(branch, modules, action_sha, flatten))
