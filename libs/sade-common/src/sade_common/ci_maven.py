"""Discover buildable Spring Boot Maven modules from a repository snapshot."""

import posixpath
import re
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True)
class MavenModule:
    path: str
    java: int
    needs_maven_profile: bool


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


def _modules(paths: set[str], projects: dict[str, ET.Element], selected: str = '.') -> list[MavenModule]:
    java_modules = set()
    for path in paths:
        prefix, separator, _ = f"/{path}".partition("/src/main/java/")
        if separator and path.endswith(".java"):
            java_modules.add(prefix.lstrip("/") or ".")
    modules = []
    for module in sorted(java_modules & projects.keys()):
        if selected != "." and module != selected:
            continue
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
        modules.append(MavenModule(path=module, java=_java_version(chain),
                                            needs_maven_profile=not has_plugin))
    if not modules:
        raise ValueError("No Maven Spring Boot JAR modules with standard Java sources were found.")
    if len(modules) > MAX_MODULES:
        raise ValueError(f"The bundled CI workflow supports up to {MAX_MODULES} Spring Boot modules.")
    return modules


def needs_flatten(projects: dict[str, ET.Element]) -> bool:
    return len(projects) > 1 and any(
        pom.findtext(key, "").strip() in {"${revision}", "${sha1}", "${changelist}"}
        for pom in projects.values() for key in ("version", "parent/version"))
