"""Identify executable Spring Boot applications and their controller scan scope."""

import posixpath
import re
from dataclasses import dataclass
from xml.etree import ElementTree
from pathlib import PurePosixPath

from sade_code_worker.scan.spring_boot.java_mapping import (
    JavaClass, _annotation_attribute, _literal_strings, _resolve_class, _text, _walk,
)


def _package_matches(package: str, pattern: str) -> bool:
    """Spring scans a base package and everything below it; "*" and "**" are Ant wildcards (org.roda.* in RODA)."""
    if "*" not in pattern:
        return package == pattern or package.startswith(pattern + ".")
    regex = r"\.".join(".+" if part == "**" else re.escape(part).replace(r"\*", "[^.]*")
                       for part in pattern.split("."))
    return re.fullmatch(regex + r"(\..+)?", package) is not None


@dataclass(frozen=True)
class ApplicationContext:
    module: str
    source_file: str
    source_line: int
    runtime_modules: frozenset[str] | None
    scan_packages: tuple[str, ...] | None
    explicit_routes: frozenset[str] = frozenset()

    def scans(self, clazz: JavaClass) -> bool | None:
        if clazz.module == self.module and clazz.qualified_name in self.explicit_routes:
            return True
        if self.scan_packages is not None and not any(
                _package_matches(clazz.package, package) for package in self.scan_packages):
            return False
        if self.runtime_modules is None and clazz.module != self.module:
            return None
        if self.runtime_modules is not None and clazz.module not in self.runtime_modules:
            return False
        return None if self.scan_packages is None else True


def _without_gradle_comments(content: str) -> str:
    # shortcut: Groovy slashy strings are not parsed; extend if build files use them here.
    chars = list(content)
    index = 0
    while index < len(content):
        if content[index] in {'"', "'"}:
            quote = content[index]
            delimiter = quote * 3 if content.startswith(quote * 3, index) else quote
            index += len(delimiter)
            while index < len(content) and not content.startswith(delimiter, index):
                index += 2 if content[index] == "\\" and len(delimiter) == 1 else 1
            index += len(delimiter) if index < len(content) else 0
            continue
        if content.startswith("//", index):
            end = content.find("\n", index)
            end = len(content) if end < 0 else end
        elif content.startswith("/*", index):
            end = content.find("*/", index + 2)
            end = len(content) if end < 0 else end + 2
        else:
            index += 1
            continue
        for position in range(index, end):
            if chars[position] != "\n":
                chars[position] = " "
        index = end
    return "".join(chars)


def gradle_runtime_modules(files: dict[str, str]) -> dict[str, set[str]]:
    """Follow only declared runtime project dependencies, using settings for paths. Project paths are relative to
    the folder of the settings file, which need not be the repository root (backend/settings.gradle)."""
    builds: dict[str, dict[str, str]] = {}          # settings folder -> {":project": module folder}
    for path, content in files.items():
        if PurePosixPath(path).name not in {"settings.gradle", "settings.gradle.kts"}:
            continue
        base = str(PurePosixPath(path).parent)
        projects = builds.setdefault(base, {})

        def at(relative: str) -> str:
            return posixpath.normpath(posixpath.join(base, relative))

        clean = _without_gradle_comments(content)
        for match in re.finditer(r"\binclude\s*\(([^)]*)\)", clean):
            for declaration in re.findall(r"['\"](:?[A-Za-z0-9_:-]+)['\"]", match.group(1)):
                projects[":" + declaration.lstrip(":")] = at(declaration.lstrip(":").replace(":", "/"))
        for match in re.finditer(r"\binclude\s+([^\n]+)", clean):
            for declaration in re.findall(r"['\"](:?[A-Za-z0-9_:-]+)['\"]", match.group(1)):
                projects[":" + declaration.lstrip(":")] = at(declaration.lstrip(":").replace(":", "/"))
        for project, directory in re.findall(
                r"project\(['\"](:[^'\"]+)['\"]\)\.projectDir\s*=\s*file\(['\"]([^'\"]+)['\"]\)", clean):
            projects[project] = at(directory)

    def settings_of(module: str) -> dict[str, str]:
        # Like Gradle, a module belongs to the outermost build whose settings include its folder: app/settings.gradle
        # holding only rootProject.name (to build app alone) does not cut app off from the root build including it.
        # A folder no enclosing settings includes is its own build (includeBuild, independent sub-builds): the nearest.
        owners = [base for base in builds if base == "." or module == base or module.startswith(base + "/")]
        including = [base for base in owners if module in builds[base].values()]
        if including:
            return builds[min(including, key=len)]
        return builds[max(owners, key=len)] if owners else {}

    direct: dict[str, set[str]] = {}
    for path, content in files.items():
        if PurePosixPath(path).name not in {"build.gradle", "build.gradle.kts"}:
            continue
        module = str(PurePosixPath(path).parent)
        projects = settings_of(module)
        dependencies = direct.setdefault(module, set())
        clean = _without_gradle_comments(content)
        patterns = (
            # compile/runtime: the Gradle configurations before 7.0 (e.g. compile project(':api') in older builds).
            r"(?<![\w.])(?:api|implementation|runtimeOnly|compile|runtime)\s*\(\s*project\s*\(\s*['\"](:[^'\"]+)['\"]\s*\)\s*\)",
            r"(?<![\w.])(?:api|implementation|runtimeOnly|compile|runtime)\s+project\s*\(\s*['\"](:[^'\"]+)['\"]\s*\)",
        )
        for pattern in patterns:
            for project in re.findall(pattern, clean):
                if project in projects:
                    dependencies.add(projects[project])
    reachable: dict[str, set[str]] = {}
    for module in direct:
        visited, pending = {module}, [module]
        while pending:
            for dependency in direct.get(pending.pop(), set()) - visited:
                visited.add(dependency)
                pending.append(dependency)
        reachable[module] = visited
    return reachable


def _pom_text(element: ElementTree.Element | None, tag: str) -> str | None:
    child = element.find(tag) if element is not None else None
    return child.text.strip() if child is not None and child.text else None


def _project_poms(files: dict[str, str]) -> dict[str, ElementTree.Element]:
    poms: dict[str, ElementTree.Element] = {}
    for path, content in files.items():
        if PurePosixPath(path).name != "pom.xml":
            continue
        # Untrusted input: a pom.xml never needs a DTD, and refusing one rules out entity-expansion payloads.
        if "<!DOCTYPE" in content or "<!ENTITY" in content:
            continue
        try:
            root = ElementTree.fromstring(content.encode())
        except ElementTree.ParseError:
            continue
        for element in root.iter():  # {http://maven.apache.org/POM/4.0.0}artifactId -> artifactId
            if isinstance(element.tag, str) and "}" in element.tag:
                element.tag = element.tag.split("}", 1)[1]
        poms[str(PurePosixPath(path).parent)] = root
    return poms


def embedded_h2_modules(files: dict[str, str], classes: dict) -> set[str]:
    """Require the embedded driver on the runtime classpath and no custom DataSource bean."""
    modules = set()
    for module, pom in _project_poms(files).items():
        drivers = {(_pom_text(dep, "groupId"), _pom_text(dep, "artifactId"))
                   for dep in pom.findall("dependencies/dependency")
                   if _pom_text(dep, "scope") in {None, "compile", "runtime"}}
        if ("com.h2database", "h2") in drivers:
            modules.add(module)
    for clazz in classes.values():
        if clazz.module in modules and any(method.returns.endswith("DataSource")
                                           for methods in clazz.methods.values() for method in methods):
            modules.discard(clazz.module)
    return modules


def maven_runtime_modules(files: dict[str, str]) -> dict[str, set[str]]:
    """Follow Maven dependencies between modules of the same repository."""
    poms = _project_poms(files)
    by_artifact: dict[str, list[tuple[str | None, str]]] = {}
    for module, root in poms.items():
        artifact = _pom_text(root, "artifactId")
        group = _pom_text(root, "groupId") or _pom_text(root.find("parent"), "groupId")
        if artifact:
            by_artifact.setdefault(artifact, []).append((group, module))
    direct: dict[str, set[str]] = {}
    for module, root in poms.items():
        dependencies = direct.setdefault(module, set())
        for dependency in root.findall("dependencies/dependency"):
            if (_pom_text(dependency, "scope") or "compile") in {"test", "provided", "import"}:
                continue
            candidates = by_artifact.get(_pom_text(dependency, "artifactId") or "", [])
            group = _pom_text(dependency, "groupId") or ""
            if len(candidates) > 1 and "${" not in group:
                candidates = [item for item in candidates if item[0] == group]
            if len(candidates) == 1:  # a name shared by several modules is not guessed
                dependencies.add(candidates[0][1])
    reachable: dict[str, set[str]] = {}
    for module in direct:
        visited, pending = {module}, [module]
        while pending:
            for dependency in direct.get(pending.pop(), set()) - visited:
                visited.add(dependency)
                pending.append(dependency)
        reachable[module] = visited
    return reachable


_MVC_STARTERS = {"spring-boot-starter-web", "spring-boot-starter-webmvc"}
_ALTERNATE_CONVERTERS = ("jackson-dataformat-xml", "jackson-dataformat-yaml",
                         "jackson-dataformat-cbor", "jackson-dataformat-smile", "jaxb-runtime")
_CUSTOM_MVC = re.compile(
    rb"\b(?:EnableWebMvc|WebMvcConfigurationSupport|configureMessageConverters|extendMessageConverters|"
    rb"configureContentNegotiation|HttpMessageConverter|HttpMessageConverters|"
    rb"ServerHttpMessageConvertersCustomizer)\b",
)


def mvc_json_modules(files: dict[str, str], classes: dict[tuple[str, str], JavaClass],
                     reachable: dict[str, set[str]]) -> set[str]:
    """Recognize conventional MVC starter setups without running the project's build."""
    candidates = set()
    uncertain = set()
    for module, root in _project_poms(files).items():
        dependencies = [dep for dep in root.findall("dependencies/dependency")
                        if (_pom_text(dep, "scope") or "compile") not in {"test", "provided", "import"}]
        for dependency in dependencies:
            artifact = _pom_text(dependency, "artifactId")
            if artifact in _ALTERNATE_CONVERTERS:
                uncertain.add(module)
            if artifact in _MVC_STARTERS and _pom_text(dependency, "groupId") == "org.springframework.boot":
                if dependency.find("exclusions") is None:
                    candidates.add(module)
                else:
                    uncertain.add(module)
    gradle_starter = re.compile(
        r"\b(?:api|implementation|runtimeOnly|compile|runtime)\s*(?:\(\s*|\s+)"
        r"""['"]org\.springframework\.boot:spring-boot-starter-web(?:mvc)?(?=[:'"])"""
    )
    for path, content in files.items():
        if PurePosixPath(path).name not in {"build.gradle", "build.gradle.kts"}:
            continue
        module = str(PurePosixPath(path).parent)
        build = _without_gradle_comments(content)
        if gradle_starter.search(build):
            candidates.add(module)
        if (any(artifact in build for artifact in _ALTERNATE_CONVERTERS)
                or re.search(r"\bexclude\b[^\n]*(?:jackson|starter-json|spring-webmvc)", build, re.IGNORECASE)):
            uncertain.add(module)
    uncertain.update(clazz.module for clazz in classes.values() if _CUSTOM_MVC.search(clazz.source))
    return {module for module in candidates if not (reachable.get(module, {module}) & uncertain)}


def _scan_packages(app: JavaClass, classes: dict[tuple[str, str], JavaClass]) -> tuple[str, ...] | None:
    packages = []
    explicit = False
    for name, raw, _ in app.annotations:
        if name not in {"SpringBootApplication", "ComponentScan"}:
            continue
        if any(re.search(r"\b" + key + r"\s*=", raw)
               for key in ("includeFilters", "excludeFilters", "useDefaultFilters")):
            return None
        keys = ("scanBasePackages",) if name == "SpringBootApplication" else ("basePackages", "value")
        class_key = "scanBasePackageClasses" if name == "SpringBootApplication" else "basePackageClasses"
        if name == "ComponentScan" and "(" in raw:
            arguments = raw.partition("(")[2].rpartition(")")[0].strip()
            if arguments and "=" not in arguments:
                values = _literal_strings(arguments)
                # Only braces, commas and whitespace may remain once the strings are gone; a multi-line
                # {"a.x",\n "a.y"} array leaves inner commas and line breaks, not just ones at the ends.
                remainder = re.sub(r"[\s{},]", "", re.sub(r'"(?:\\.|[^"\\])*"', "", arguments))
                if not values or remainder:
                    return None
                explicit = True
                packages.extend(values)
        for key in keys:
            if re.search(r"\b" + key + r"\s*=", raw):
                explicit = True
                values = _annotation_attribute(raw, key)
                if not values:
                    return None
                packages.extend(values)
        if re.search(r"\b" + class_key + r"\s*=", raw):
            explicit = True
            names = re.findall(r"([A-Za-z_$][\w.$]*)\.class", raw)
            if not names:
                return None
            for class_name in names:
                target = _resolve_class(classes, app, class_name)
                if target is None:
                    return None
                packages.append(target.package)
    return tuple(dict.fromkeys(packages if explicit else [app.package]))


def _application_entry(clazz: JavaClass) -> bool:
    """@SpringBootApplication, or @Configuration + @EnableAutoConfiguration started by SpringApplication.run(X.class)."""
    annotations = {name for name, _, _ in clazz.annotations}
    if "SpringBootApplication" in annotations:
        return True
    if not {"Configuration", "EnableAutoConfiguration"} <= annotations:
        return False
    spring_application = "org.springframework.boot.SpringApplication"
    for method in clazz.methods.get("main", []):
        body = method.node.child_by_field_name("body")
        for node in _walk(body) if body else ():
            if node.type != "method_invocation" or _text(node.child_by_field_name("name"), clazz.source) != "run":
                continue
            receiver = _text(node.child_by_field_name("object"), clazz.source)
            arguments = node.child_by_field_name("arguments")
            args = arguments.named_children if arguments else []
            if ((receiver == spring_application or clazz.imports.get(receiver) == spring_application)
                    and args and _text(args[0], clazz.source) == clazz.name + ".class"):
                return True
    return False


def _registered_kotlin_routes(module: str, classes: dict[tuple[str, str], JavaClass]) -> frozenset[str]:
    from sade_code_worker.scan.spring_boot.kotlin_native import calls, text

    def in_registration(node, source: bytes) -> bool:
        parent = node.parent
        while parent is not None and parent.type != "function_declaration":
            if parent.type == "call_expression" and re.match(
                    r"registerBean(?:\s*<|\s*\(|\s*\{)", text(parent, source)):
                return True
            if parent.type == "binary_expression" and re.match(r"registerBean\s*<", text(parent, source)):
                return True
            parent = parent.parent
        return False

    registered = set()
    module_classes = [clazz for clazz in classes.values() if clazz.module == module and clazz.language == "kotlin"]
    for holder in module_classes:
        for methods in holder.methods.values():
            for method in methods:
                for call in calls(method.node, holder.source):
                    if call.name not in {"router", "routes"} or call.receiver is None:
                        continue
                    receiver = text(call.receiver, holder.source)
                    match = re.fullmatch(r"bean<([A-Za-z_]\w*)>\(\)", receiver)
                    if not match or not in_registration(call.node, holder.source):
                        continue
                    candidates = [clazz for clazz in module_classes
                                  if clazz.name == match[1] and call.name in clazz.methods]
                    if len(candidates) == 1:
                        registered.add(candidates[0].qualified_name)
    return frozenset(registered)


def _manual_kotlin_application(clazz: JavaClass) -> bool:
    if clazz.language != "kotlin" or clazz.kind == "kotlin_file" or clazz.imports.get("GenericApplicationContext") != \
            "org.springframework.context.support.GenericApplicationContext" or clazz.imports.get(
                "WebHttpHandlerBuilder") != "org.springframework.web.server.adapter.WebHttpHandlerBuilder":
        return False
    from sade_code_worker.scan.spring_boot.kotlin_native import calls
    names = {call.name for call in calls(clazz.node, clazz.source)}
    return {"GenericApplicationContext", "register", "applicationContext"} <= names


def discover_applications(classes: dict[tuple[str, str], JavaClass],
                          files: dict[str, str]) -> tuple[list[ApplicationContext], dict[str, set[str]]]:
    runtime = gradle_runtime_modules(files)
    for module, reachable in maven_runtime_modules(files).items():
        runtime.setdefault(module, {module}).update(reachable)
    applications = [
        ApplicationContext(clazz.module, clazz.file, clazz.line,
                           frozenset(runtime[clazz.module]) if clazz.module in runtime else None,
                           # without @SpringBootApplication / @ComponentScan nothing is component-scanned:
                           # only @Import and auto-configurations register beans (LibraryEndpoints.activation)
                           _scan_packages(clazz, classes) if any(name in {"SpringBootApplication", "ComponentScan"}
                                                                 for name, _, _ in clazz.annotations) else ())
        for clazz in classes.values()
        if _application_entry(clazz)
    ]
    applications.extend(
        ApplicationContext(clazz.module, clazz.file, clazz.line,
                           frozenset(runtime[clazz.module]) if clazz.module in runtime else None,
                           (), _registered_kotlin_routes(clazz.module, classes))
        for clazz in classes.values() if _manual_kotlin_application(clazz)
    )
    return sorted(applications, key=lambda app: (app.module, app.source_file)), runtime
