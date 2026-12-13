"""APIs that Spring Boot libraries register at runtime, read from builds, configuration and source: Actuator, Spring
Data REST, springdoc / springfox, Spring Security pages, the authorization server and BasicErrorController's /error.

Each one becomes an Inventory API whose code location is the build line that brings the library in, with
`code.registration` saying which library made it and which settings decided it. None of them is runtime proof.
"""

import re
from collections.abc import Callable
from pathlib import PurePosixPath
from typing import Any

from sade_code_worker.scan.spring_boot.application_context import ApplicationContext
from sade_code_worker.scan.spring_boot.java_mapping import JavaClass, _annotation_attribute, _literal_strings, _resolve_class
from sade_code_worker.scan.spring_boot.spring_config import ConfigIndex, profile_matches

# Actuator endpoint id -> (method, sub-path) of its web operations (Spring Boot 2.x / 3.x).
ACTUATOR = {
    "auditevents": [("GET", "")], "beans": [("GET", "")], "caches": [("GET", ""), ("DELETE", ""), ("GET", "/{cache}"), ("DELETE", "/{cache}")],
    "conditions": [("GET", "")], "configprops": [("GET", ""), ("GET", "/{prefix}")], "env": [("GET", ""), ("GET", "/{toMatch}")],
    "flyway": [("GET", "")], "health": [("GET", ""), ("GET", "/{path}")], "heapdump": [("GET", "")], "httpexchanges": [("GET", "")],
    "httptrace": [("GET", "")], "info": [("GET", "")], "integrationgraph": [("GET", ""), ("POST", "")], "liquibase": [("GET", "")],
    "logfile": [("GET", "")], "loggers": [("GET", ""), ("GET", "/{name}"), ("POST", "/{name}")], "mappings": [("GET", "")],
    "metrics": [("GET", ""), ("GET", "/{requiredMetricName}")], "prometheus": [("GET", "")],
    "quartz": [("GET", ""), ("GET", "/{jobsOrTriggers}")], "scheduledtasks": [("GET", "")],
    "sessions": [("GET", ""), ("GET", "/{sessionId}"), ("DELETE", "/{sessionId}")], "shutdown": [("POST", "")],
    "startup": [("GET", ""), ("POST", "")], "threaddump": [("GET", "")]}
# Spring Boot 1.x: endpoints at the root (management.context-path), all on except shutdown.
ACTUATOR_1 = {"autoconfig": [("GET", "")], "beans": [("GET", "")], "configprops": [("GET", "")], "dump": [("GET", "")],
              "env": [("GET", ""), ("GET", "/{name}")], "health": [("GET", "")], "info": [("GET", "")], "mappings": [("GET", "")],
              "metrics": [("GET", ""), ("GET", "/{name}")], "trace": [("GET", "")], "auditevents": [("GET", "")],
              "heapdump": [("GET", "")], "loggers": [("GET", ""), ("GET", "/{name}"), ("POST", "/{name}")], "shutdown": [("POST", "")]}
# exposure.include = '*': endpoints present without extra beans, and those that need one more library.
ALWAYS = ("beans", "caches", "conditions", "configprops", "env", "health", "heapdump", "info", "loggers", "mappings", "metrics",
          "scheduledtasks", "threaddump")
NEEDS = {"prometheus": "micrometer-registry-prometheus", "flyway": "flyway", "liquibase": "liquibase", "sessions": "spring-session",
         "integrationgraph": "spring-integration", "quartz": "quartz"}
SENSITIVE = {"env": "environment and configuration values", "heapdump": "a full memory dump (tokens, passwords, personal data)",
             "threaddump": "thread stacks", "dump": "thread stacks", "configprops": "configuration properties",
             "shutdown": "shutting the application down", "logfile": "the application log file",
             "httpexchanges": "recent requests and their headers", "httptrace": "recent requests and their headers",
             "trace": "recent requests and their headers", "sessions": "user sessions", "loggers": "changing log levels at runtime",
             "beans": "the application structure", "mappings": "every route of the application",
             "autoconfig": "the auto-configuration report"}

CRUD = {"CrudRepository", "ListCrudRepository", "JpaRepository", "JpaRepositoryImplementation", "MongoRepository",
        "CassandraRepository", "ElasticsearchRepository", "Neo4jRepository", "CouchbaseRepository", "KeyValueRepository"}
PAGING = {"PagingAndSortingRepository", "ListPagingAndSortingRepository"}
CRUD_METHODS = {"save", "saveAll", "saveAndFlush", "saveAllAndFlush", "findById", "existsById", "findAll", "findAllById", "count",
                "delete", "deleteById", "deleteAll", "deleteAllById", "flush", "getById", "getOne", "getReferenceById",
                "deleteInBatch", "deleteAllInBatch", "deleteAllByIdInBatch"}
RELATIONS = {"ManyToOne", "OneToOne", "OneToMany", "ManyToMany", "DBRef", "DocumentReference"}
IRREGULAR = {"person": "people", "child": "children", "man": "men", "woman": "women", "mouse": "mice", "goose": "geese",
             "tooth": "teeth", "foot": "feet"}
AUTH_SERVER = [("GET", "/oauth2/authorize"), ("POST", "/oauth2/authorize"), ("POST", "/oauth2/token"), ("GET", "/oauth2/jwks"),
               ("POST", "/oauth2/introspect"), ("POST", "/oauth2/revoke"), ("GET", "/.well-known/oauth-authorization-server"),
               ("GET", "/.well-known/openid-configuration"), ("GET", "/userinfo"), ("POST", "/userinfo"),
               ("GET", "/connect/logout"), ("POST", "/connect/logout")]
BOOT_VERSION = [r"spring-boot-(?:starter-parent|dependencies)</artifactId>\s*<version>\s*(\d+\.\d+)",
                r"<spring-boot\.version>\s*(\d+\.\d+)", r"<springboot\.version>\s*(\d+\.\d+)",
                r"org\.springframework\.boot[\"']\)?\s+version\s+[\"'](\d+\.\d+)",
                r"spring-boot-(?:gradle-plugin|dependencies|starter-parent):(\d+\.\d+)",
                r"springBootVersion\s*=\s*[\"'](\d+\.\d+)", r"\bspring-?[bB]oot(?:-version)?\s*=\s*[\"'](\d+\.\d+)"]
BUILD_FILES = {"pom.xml", "build.gradle", "build.gradle.kts"}
# Build text that does not put a library on the runtime classpath: comments, managed versions, test and compile-only
# declarations. shortcut: a Gradle declaration split over several lines is still read whole.
_NOT_RUNTIME = re.compile(
    r"<!--.*?-->|<dependencyManagement>.*?</dependencyManagement>|/\*.*?\*/|(?<![:\"'])//[^\n]*"
    r"|<dependency>(?:(?!</dependency>).)*?<scope>\s*test\s*</scope>.*?</dependency>"
    r"|^[ \t]*(?:test\w*|compileOnly|annotationProcessor)\b[^\n]*", re.S | re.M)
AUTOCONFIG_FILE = re.compile(r"(?:^|/)src/main/resources/META-INF/(?:spring/org\.springframework\.boot\.autoconfigure\."
                             r"AutoConfiguration\.imports|spring\.factories)$")
CONFIGURATION = {"Configuration", "AutoConfiguration", "SpringBootApplication", "Import", "ComponentScan"}
HTTP_SECURITY = re.compile(r"\b(?:Server)?HttpSecurity\b|WebSecurityConfigurerAdapter")
# spring-security-oauth2 @EnableResourceServer adds a WebSecurityConfigurerAdapter of its own: Boot's default chain backs
# off, and that chain has no form login and turns CSRF off.
RESOURCE_SERVER = re.compile(r"@(?:[\w.]+\.)?EnableResourceServer\b|\bResourceServerConfigurerAdapter\b")
# a security configuration is there, but not one read here (the chain is built elsewhere)
SECURITY_UNREAD = re.compile(r"@(?:[\w.]+\.)?Enable(?:WebSecurity|WebFluxSecurity|OAuth2Sso|AuthorizationServer)\b"
                             r"|\bSecurity(?:Web)?FilterChain\b")
# string and char literals come first so "/api/**" or "x//y" inside them is never read as a comment
_COMMENTS = re.compile(r"\"\"\".*?\"\"\"|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|/\*.*?\*/|//[^\n]*", re.S)


def plural(word: str) -> str:
    """Spring Data REST's default collection name: English plural (Evo Inflector), first letter lower case."""
    # shortcut: common English rules only; Evo Inflector knows more irregular words (add them to IRREGULAR when one shows up)
    low = word.lower()
    for one, many in IRREGULAR.items():
        if low.endswith(one):
            word = word[:-len(one)] + (many if word[-len(one)].islower() else many.capitalize())
            break
    else:
        if re.search(r"[^aeiou]y$", word):
            word = word[:-1] + "ies"
        elif re.search(r"(s|x|z|ch|sh)$", word):
            word = word + "es"
        else:
            word = word + "s"
    return word[:1].lower() + word[1:]


def as_list(value: Any) -> list[str]:
    if value is None:
        return []
    items = value if isinstance(value, list) else str(value).split(",")
    return [str(item).strip() for item in items if str(item).strip()]


def falsy(value: Any) -> bool:
    return value is not None and str(value).strip().lower() in ("false", "none")


def join_path(*parts: str | None) -> str:
    joined = "/".join(str(part).strip("/") for part in parts if part and str(part).strip("/"))
    return "/" + joined if joined else "/"


def _annotation(annotations: list[tuple[str, str, int]], *names: str) -> tuple[str, str, int] | None:
    return next((item for item in annotations if item[0] in names), None)


def _attribute(raw: str, *keys: str) -> str | None:
    """A string attribute of an annotation: key = "x", or the single unnamed value for "value"."""
    for key in keys:
        found = _annotation_attribute(raw, key)
        if found:
            return found[0]
        if key == "value":
            bare = re.match(r"@[\w.]+\s*\(\s*(\"(?:\\.|[^\"\\])*\")\s*\)", raw)
            if bare:
                return _literal_strings(bare.group(1))[0]
    return None


def fqn(clazz: JavaClass) -> str:
    return ".".join(filter(None, (clazz.package, clazz.qualified_name)))


def _boolean(raw: str, key: str) -> bool | None:
    match = re.search(r"\b" + key + r"\s*=\s*(true|false)\b", raw)
    return None if match is None else match.group(1) == "true"


def _bracket(code: str, start: int) -> tuple[str, int]:
    """(text inside the bracket opened at code[start], index after its closing bracket); strings are skipped."""
    depth, quote, i = 0, None, start
    while i < len(code):
        char = code[i]
        if quote:
            if char == "\\":
                i += 1
            elif char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char in "({[":
            depth += 1
        elif char in ")}]":
            depth -= 1
            if depth == 0:
                return code[start + 1:i], i + 1
        i += 1
    return code[start + 1:], len(code)


def configurer_calls(code: str, name: str) -> list[bool]:
    """One entry per call of a security configurer (formLogin, logout, csrf ...): True when that call turns it off.
    Java: formLogin(AbstractHttpConfigurer::disable), formLogin(f -> f.disable()), formLogin().disable(). Kotlin trailing
    lambdas: formLogin { it.disable() }, formLogin { f: FormLoginConfigurer<HttpSecurity?> -> f.disable() }, and the
    Kotlin DSL's formLogin { disable() } (also inside http { .. }), for HttpSecurity and ServerHttpSecurity."""
    out = []
    for match in re.finditer(r"\b" + name + r"\s*([({])", code):
        argument, end = _bracket(code, match.start(1))
        if match.group(1) == "(" and not argument.strip():
            out.append(re.match(r"\s*\.\s*disable\s*\(", code[end:]) is not None)
        else:
            out.append(re.search(r"::\s*disable\b|\bdisable\s*\(\s*\)", argument) is not None)
    return out


class LibraryEndpoints:
    def __init__(self, files: dict[str, str], classes: dict[tuple[str, str], JavaClass],
                 config: ConfigIndex, service_name: Callable[[str], str]):
        self.files, self.classes, self.config, self.service_name = files, classes, config, service_name
        self.issues: list[dict] = []
        self.profile_contexts: dict[str, Any] = {}
        self.builds = {str(PurePosixPath(path).parent) if "/" in path else ".": (path, text)
                       for path, text in files.items() if PurePosixPath(path).name in BUILD_FILES}
        self.by_fqn = {fqn(clazz): clazz for clazz in classes.values()}
        self._turned_on: dict[str, tuple[dict, dict]] = {}
        # @interface EnableX { } carrying @Import(...): annotation types are not in `classes`, so read them here
        self.meta_imports: dict[str, list[JavaClass]] = {}
        for path, text in files.items():
            if not path.endswith(".java"):
                continue
            for match in re.finditer(r"@interface\s+(\w+)", text):
                head = text[:match.start()]
                head = head[head.rfind(";") + 1:]
                imported = re.search(r"@(?:[\w.]+\.)?Import\s*\(([^)]*)\)", head)
                if imported:
                    targets = [t for name in re.findall(r"([\w.]+)\.class", imported.group(1))
                               if (t := self.resolve_in(text, name)) is not None]
                    self.meta_imports.setdefault(match.group(1), []).extend(targets)

    # ---------- inputs ----------
    def modules(self, application: ApplicationContext) -> set[str]:
        return set(application.runtime_modules or ()) | {application.module}

    def build_texts(self, application: ApplicationContext):
        """(file, text) of the application's module, the modules it depends on and the parent folders (inherited dependencies)."""
        modules = self.modules(application)
        for folder, (path, text) in sorted(self.builds.items()):
            if folder in modules or folder == "." or application.module.startswith(folder + "/"):
                yield path, _NOT_RUNTIME.sub(lambda m: "\n" * m.group(0).count("\n"), text)

    def dep(self, application: ApplicationContext, *names: str, exact: bool = False) -> dict | None:
        """{file, line, artifact} of the first build line naming one of the artifacts (group.artifact, version-catalog aliases)."""
        for path, text in self.build_texts(application):
            for name in names:
                pattern = "[-.:_]".join(re.escape(part) for part in re.split(r"[-.]", name)) + (r"(?![\w-])" if exact else "")
                match = re.search(pattern, text)
                if match:
                    return {"file": path, "line": text.count("\n", 0, match.start()) + 1, "artifact": name}
        return None

    def boot_version(self, application: ApplicationContext) -> tuple[int, ...] | None:
        modules = self.modules(application)
        for folder, (_, text) in sorted(self.builds.items()):
            if folder in modules or folder == "." or application.module.startswith(folder + "/"):
                for pattern in BOOT_VERSION:
                    hit = re.search(pattern, text)
                    if hit:
                        return tuple(int(x) for x in hit.group(1).split("."))
        return None

    def settings(self, module: str):
        """get(key, ..., default=) over the module configuration (profile-aware when profiles are known)."""
        used: list[dict] = []
        pctx = self.profile_contexts.get(module)

        def get(*keys: str, default: Any = None) -> Any:
            for key in keys:
                facts = self.config.values(module, key)
                if not facts:       # a YAML list is flattened to key.0, key.1; properties write key[0]
                    items = sorted((fact for fact in self.config.facts if fact.module == module and
                                    re.fullmatch(re.escape(key) + r"(?:\.\d+|\[\d+\])", fact.key)),
                                   key=lambda fact: (fact.profile is not None, fact.key))
                    if items:
                        if pctx and not pctx.unknown:
                            items = [f for f in items if profile_matches(f.profile, pctx.profiles)] or items
                            conditional = [f for f in items if f.profile is not None]
                            items = conditional or items
                        values = [str(fact.value) for fact in items if fact.profile == items[0].profile]
                        used.append({"key": key, "value": ",".join(values), "file": items[0].file, "line": items[0].line})
                        return values
                    continue
                if pctx:
                    value, known = pctx.select(facts)
                    if value is not None:
                        fact = next((f for f in facts if str(f.value) == str(value)), facts[0])
                        used.append({"key": key, "value": str(fact.value), "file": fact.file, "line": fact.line,
                                     **({"profile": fact.profile} if fact.profile else {})})
                        return fact.value
                fact = sorted(facts, key=lambda f: f.profile is not None)[0]
                used.append({"key": key, "value": str(fact.value), "file": fact.file, "line": fact.line,
                             **({"profile": fact.profile} if fact.profile else {})})
                return fact.value
            return default
        return get, used

    def own_classes(self, application: ApplicationContext):
        modules = self.modules(application)
        return [clazz for clazz in self.classes.values() if clazz.module in modules]

    # ---------- controllers turned on by configuration ----------
    def resolve_in(self, text: str, name: str) -> JavaClass | None:
        """A class named in a file the parser has no JavaClass for (an annotation type): its imports, then its package."""
        if "." in name and name in self.by_fqn:
            return self.by_fqn[name]
        imported = re.search(r"^\s*import\s+([\w.]+\." + re.escape(name) + r")\s*;", text, re.M)
        package = re.search(r"^\s*package\s+([\w.]+)\s*;", text, re.M)
        for candidate in ([imported.group(1)] if imported else []) + ([package.group(1) + "." + name] if package else []):
            if candidate in self.by_fqn:
                return self.by_fqn[candidate]
        return None

    def autoconfigurations(self, application: ApplicationContext) -> dict[str, str]:
        """{configuration class: file} from AutoConfiguration.imports and spring.factories of the modules the application runs."""
        modules, out = self.modules(application), {}
        for path, text in sorted(self.files.items()):
            if not AUTOCONFIG_FILE.search(path):
                continue
            module = path.partition("src/main/resources/")[0].rstrip("/") or "."
            if module not in modules:
                continue
            if path.endswith(".imports"):
                names = [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]
            else:
                joined = re.sub(r"\\\s*\n", "", text)
                found = re.search(r"org\.springframework\.boot\.autoconfigure\.EnableAutoConfiguration\s*=\s*(.*)", joined)
                names = [name.strip() for name in found.group(1).split(",")] if found else []
            for name in names:
                out.setdefault(name, path)
        return out

    def imports_of(self, annotation: tuple[str, str, int], owner: JavaClass) -> list[JavaClass]:
        """Classes an annotation imports: @Import(X.class), or the @Import on an annotation type such as @EnableX."""
        name, raw, _ = annotation
        if name == "Import":
            return [t for n in re.findall(r"([\w.]+)\.class", raw) if (t := _resolve_class(self.classes, owner, n)) is not None]
        return self.meta_imports.get(name, [])

    def turned_on(self, application: ApplicationContext) -> tuple[dict[str, dict], dict[str, dict]]:
        """({class: why}, {package: why}) an application turns on beyond its component scan: auto-configurations of the
        modules it runs, @Import targets (directly or through an @EnableX annotation) and @Bean types."""
        key = application.source_file
        if key in self._turned_on:
            return self._turned_on[key]
        classes: dict[str, dict] = {}
        packages: dict[str, dict] = {}
        excluded = self.excluded(application)
        for clazz in self.scanned(application):
            if any(name in CONFIGURATION or self.meta_imports.get(name) for name, _, _ in clazz.annotations):
                self.reach(clazz, None, classes, packages, application)
        for name, file in self.autoconfigurations(application).items():
            clazz = self.by_fqn.get(name)
            if clazz is not None and name not in excluded and clazz.name not in excluded:
                self.reach(clazz, {"by": "auto-configuration", "configuration": name, "file": file}, classes, packages, application)
        self._turned_on[key] = classes, packages
        return classes, packages

    def scanned(self, application: ApplicationContext) -> list[JavaClass]:
        """What the application's component scan reaches; a library module's own configuration counts only when turned on."""
        return [clazz for clazz in self.own_classes(application)
                if (verdict := application.scans(clazz)) is True or verdict is None and clazz.module == application.module]

    def excluded(self, application: ApplicationContext) -> set[str]:
        """Auto-configurations the application excludes, by setting or on @SpringBootApplication / @EnableAutoConfiguration."""
        get, _ = self.settings(application.module)
        excluded = set(as_list(get("spring.autoconfigure.exclude")))
        for clazz in self.scanned(application):
            boot = _annotation(clazz.annotations, "SpringBootApplication", "EnableAutoConfiguration")
            if boot:      # exclude = X.class names a type; excludeName a fully qualified name
                exclude = re.search(r"\bexclude\s*=\s*(\{[^}]*\}|[\w.]+\.class)", boot[1])
                for name in re.findall(r"([\w.]+)\.class", exclude.group(1) if exclude else ""):
                    target = _resolve_class(self.classes, clazz, name)
                    excluded.add(fqn(target) if target else name)
                excluded.update(_annotation_attribute(boot[1], "excludeName"))
        return excluded

    def reach(self, clazz: JavaClass, why: dict | None, classes: dict, packages: dict, application: ApplicationContext,
              depth: int = 0) -> None:
        """Mark what configuration class `clazz` turns on: itself, its @ComponentScan packages, @Import targets and @Bean types.
        `why` is None for the application's own classes: what they import is then recorded as an @Import."""
        if depth > 4:
            return
        if why is not None:
            off = self.condition_off(clazz, application.module)
            if off:
                self.issues.append({"code": "LIBRARY_CONTROLLER_CONDITION_OFF", "at": "/apis",
                                    "detail": f"{fqn(clazz)} is off: {off['property']} = {off['value']}"})
                return
            classes.setdefault(fqn(clazz), why)
            scan = _annotation(clazz.annotations, "ComponentScan")
            if scan:
                for package in _annotation_attribute(scan[1], "basePackages") or _annotation_attribute(scan[1], "value") or [clazz.package]:
                    packages.setdefault(package, {**why, "package": package})
        for annotation in clazz.annotations:
            for target in self.imports_of(annotation, clazz):
                self.reach(target, why or {"by": "@Import", "from": fqn(clazz), "file": clazz.file, "line": annotation[2]},
                           classes, packages, application, depth + 1)
        if why is not None:
            for methods in clazz.methods.values():
                for method in methods:
                    if _annotation(method.annotations, "Bean") and (target := _resolve_class(self.classes, clazz, method.returns)):
                        classes.setdefault(fqn(target), {**why, "bean_method": f"{clazz.name}.{method.name}"})

    def condition_off(self, clazz: JavaClass, module: str) -> dict | None:
        """{'property', 'value'} when the class's @ConditionalOnProperty is false for this configuration, else None."""
        found = _annotation(clazz.annotations, "ConditionalOnProperty")
        if found is None:
            return None
        raw = found[1]
        prefix = (_attribute(raw, "prefix") or "").rstrip(".")
        having = _attribute(raw, "havingValue")
        missing = _boolean(raw, "matchIfMissing") is True
        get, _ = self.settings(module)
        for name in _annotation_attribute(raw, "name") or _annotation_attribute(raw, "value") or (
                [_attribute(raw, "value")] if _attribute(raw, "value") else []):
            key = f"{prefix}.{name}" if prefix else name
            value = get(key)
            if value is None and not missing:
                # unset in the repository: an environment variable or a config server may still set it
                self.issues.append({"code": "LIBRARY_CONTROLLER_CONDITION_UNKNOWN", "at": "/apis",
                                    "detail": f"{fqn(clazz)} runs only when {key} is set; the repository does not set it."})
                continue
            if value is not None and (
                    str(value).lower() != str(having).lower() if having else str(value).lower() == "false"):
                return {"property": key, "value": value}
        return None

    def activation(self, application: ApplicationContext, clazz: JavaClass) -> dict | None:
        """Why a controller outside the application's component scan still runs in it, or None."""
        classes, packages = self.turned_on(application)
        name = fqn(clazz)
        return classes.get(name) or next((why for package, why in packages.items() if name.startswith(package + ".")), None)

    # ---------- output ----------
    def api(self, application: ApplicationContext, library: str, method: str, path: str, name: str,
            source: dict, dependency: dict, used: list[dict], **registration: Any) -> tuple[dict, dict]:
        path = re.sub(r"\{\*([^}]+)\}", r"{\1}", join_path(path))
        names = re.findall(r"\{([^}:]+)\}", path)
        api = {"service": {"name": self.service_name(application.module)}, "method": method, "path": path,
               "fields": {"request": {"parameters": [{"in": "path", "name": n, "schema": {"type": "string"}} for n in names],
                                      "body": {"state": "absent"}},
                          # the library writes the body; its shape is not in this repository (the builder reports it)
                          "responses": [{"status_code": "200" if method == "GET" else None, "headers": None,
                                         "body": {"state": "unresolved"}}]},
               "code": {"file": source["file"], "line": source["line"], "handler": f"{library}:{name}", "access": [],
                        "registration": {"kind": "library-generated", "library": library,
                                         "dependency": {k: dependency[k] for k in ("file", "line", "artifact") if k in dependency},
                                         "settings": [dict(u) for u in used], **{k: v for k, v in registration.items() if v is not None}}}}
        return api, {"parameters_required": [True] * len(names)}

    # ---------- generators ----------
    def generate(self, applications: list[ApplicationContext], existing: set[tuple[str, str | None, str | None]]
                 ) -> list[tuple[dict, dict]]:
        out, seen = [], set(existing)
        for application in applications:
            for generator in (self.actuator, self.data_rest, self.api_docs, self.security, self.error_page):
                try:
                    found = generator(application)
                except Exception as error:     # extra evidence: it must never lose the controller APIs already read
                    self.issues.append({"code": "LIBRARY_API_FAILED", "at": "/apis",
                                        "detail": f"{generator.__name__} for {application.source_file}: {type(error).__name__}: {str(error)[:200]}"})
                    continue
                for api, meta in found:
                    key = (api["service"]["name"], api["method"], api["path"])
                    if key not in seen:
                        seen.add(key)
                        out.append((api, meta))
        return out

    def actuator(self, application: ApplicationContext) -> list[tuple[dict, dict]]:
        dep = self.dep(application, "spring-boot-starter-actuator", "spring-boot-actuator-autoconfigure")
        if not dep:
            return []
        get, used = self.settings(application.module)
        boot = self.boot_version(application)
        if boot and boot[0] == 1:
            return self.actuator_1(application, dep, get, used)
        port = get("management.server.port")
        if str(port).strip() == "-1":
            return []
        # Boot 2.0-2.4 exposed health and info over HTTP by default; 2.5+ only health
        default = "health,info" if boot and boot < (2, 5) else "health"
        include = [item.lower() for item in as_list(get("management.endpoints.web.exposure.include", default=default))]
        exclude = {item.lower() for item in as_list(get("management.endpoints.web.exposure.exclude"))}
        base = get("management.endpoints.web.base-path", "management.endpoints.web.basePath", default="/actuator")
        by_default = not falsy(get("management.endpoints.enabled-by-default", "management.endpoints.access.default", default="true"))
        custom = self.custom_endpoints(application)
        if "*" in include:
            ids = list(ALWAYS) + [eid for eid, lib in NEEDS.items() if self.dep(application, lib)] + sorted(custom)
            if get("logging.file.name", "logging.file.path", "logging.file"):
                ids.append("logfile")
            ids.append("shutdown")                # kept only when enabled below (off by default)
        else:
            ids = include
        server_port = get("server.port")
        separate = port is not None and str(port) != str(server_port or 8080)
        management_base = get("management.server.base-path", "management.server.servlet.context-path", default="") if separate else ""
        out = []
        for eid in dict.fromkeys(ids):
            if "*" in exclude or eid in exclude:
                continue
            enabled, access = get(f"management.endpoint.{eid}.enabled"), get(f"management.endpoint.{eid}.access")
            if falsy(enabled) or falsy(access):
                continue
            if (eid == "shutdown" or not by_default) and enabled is None and access is None:
                continue
            # the same rule for include "*" and a named endpoint: one that needs another library is registered only
            # when that library is in the build. Named in the settings without it: a declaration, not an API
            needed = NEEDS.get(eid) if eid not in custom else None
            requires = self.dep(application, needed) if needed else None
            if needed and requires is None:
                self.issues.append({"code": "ACTUATOR_ENDPOINT_NOT_REGISTERED", "at": "/apis",
                                    "detail": f"management.endpoints.web.exposure.include names {eid} in {application.module}, but "
                                              f"{needed} is not in the build: Spring does not register the endpoint; not listed"})
                continue
            routes = ACTUATOR.get(eid) or custom.get(eid)
            if not routes:
                self.issues.append({"code": "ACTUATOR_ENDPOINT_UNKNOWN", "at": "/apis",
                                    "detail": f"Actuator endpoint {eid} is exposed in {application.module} but its operations are not known; not listed"})
                continue
            mapped = get(f"management.endpoints.web.path-mapping.{eid}", default=eid)
            for route in routes:
                method, sub, source = route if len(route) == 3 else (*route, None)
                if str(access).lower() == "read-only" and method != "GET":
                    continue
                extra = {"endpoint_id": eid, **({"sensitive": SENSITIVE[eid]} if eid in SENSITIVE else {}),
                         **({"management_port": port} if separate else {}), **({"custom_endpoint": True} if source else {}),
                         # registered at runtime only because this library is in the build (the build line)
                         **({"requires": {k: requires[k] for k in ("file", "line", "artifact")}} if requires else {})}
                out.append(self.api(application, "spring-boot-actuator", method, join_path(management_base, base, mapped, sub),
                                    "actuator-" + eid, source or dep, dep, used, **extra))
        # the discovery page lists the exposed endpoints (off when the base path is "/")
        if out and join_path(base) != "/" and not falsy(get("management.endpoints.web.discovery.enabled", default="true")):
            out.append(self.api(application, "spring-boot-actuator", "GET", join_path(management_base, base), "actuator-discovery",
                                dep, dep, used, endpoint_id="discovery", **({"management_port": port} if separate else {})))
        return out

    def actuator_1(self, application: ApplicationContext, dep: dict, get, used: list[dict]) -> list[tuple[dict, dict]]:
        """Spring Boot 1.x: every endpoint on (shutdown off) at management.context-path, endpoints.<id>.path renames."""
        port = get("management.port")
        if str(port).strip() == "-1":
            return []
        base = get("management.context-path", "management.contextPath", default="")
        by_default = not falsy(get("endpoints.enabled", default="true"))
        separate = port is not None and str(port) != str(get("server.port") or 8080)
        out = []
        for eid, routes in ACTUATOR_1.items():
            enabled = get(f"endpoints.{eid}.enabled")
            if falsy(enabled) or ((eid == "shutdown" or not by_default) and enabled is None):
                continue
            path = get(f"endpoints.{eid}.path", default="/" + eid)
            for method, sub in routes:
                extra = {"endpoint_id": eid, "boot_major": 1, **({"sensitive": SENSITIVE[eid]} if eid in SENSITIVE else {}),
                         **({"management_port": port} if separate else {})}
                out.append(self.api(application, "spring-boot-actuator", method, join_path(base, path, sub),
                                    "actuator-" + eid, dep, dep, used, **extra))
        return out

    def custom_endpoints(self, application: ApplicationContext) -> dict[str, list[tuple[str, str, dict]]]:
        """@Endpoint / @WebEndpoint beans: id -> [(method, sub-path from @Selector parameters, source)]."""
        out: dict[str, list] = {}
        for clazz in self.own_classes(application):
            found = _annotation(clazz.annotations, "Endpoint", "WebEndpoint")
            eid = _attribute(found[1], "id", "value") if found else None
            if not eid:
                continue
            for methods in clazz.methods.values():
                for method in methods:
                    verb = next((v for k, v in (("ReadOperation", "GET"), ("WriteOperation", "POST"), ("DeleteOperation", "DELETE"))
                                 if _annotation(method.annotations, k)), None)
                    if not verb:
                        continue
                    sub = "".join("/{" + name + "}" for name, _, annotations in method.params if _annotation(annotations, "Selector"))
                    out.setdefault(eid.lower(), []).append(
                        (verb, sub, clazz.source_ref(method.node.start_point.row + 1)))
        return out

    # ---------- Spring Data REST ----------
    def repository(self, clazz: JavaClass) -> tuple[str | None, str | None]:
        """(Spring Data base interface, domain type) of a repository interface, directly or through one own base interface."""
        names = CRUD | PAGING | {"Repository"}
        match = re.search(r"\b(" + "|".join(sorted(names, key=len, reverse=True)) + r")\s*<\s*([A-Za-z_][\w.]*)", clazz.extends)
        if match:
            return match.group(1), match.group(2).rsplit(".", 1)[-1]
        for parent in re.findall(r"([A-Za-z_][\w.]*)\s*<\s*([A-Za-z_][\w.]*)", clazz.extends):
            own = _resolve_class(self.classes, clazz, parent[0])
            if own is not None and own.kind == "interface_declaration":
                base = re.search(r"\b(" + "|".join(sorted(names, key=len, reverse=True)) + r")\b", own.extends)
                if base:
                    return base.group(1), parent[1].rsplit(".", 1)[-1]
        return None, None

    def associations(self, entity: JavaClass | None, exported: set[str]) -> list[tuple[str, bool]]:
        """[(property path, collection?)] of entity fields that point at another exported domain type (JPA relations,
        Mongo @DBRef): Data REST serves them as association resources, not inline."""
        # shortcut: fields declared on the entity only; relations inherited from a @MappedSuperclass are not listed
        out = []
        for name, typ in (entity.fields.items() if entity else []):
            annotations = entity.field_annotations.get(name, [])
            if not _annotation(annotations, *RELATIONS):
                continue
            inner = re.findall(r"[A-Za-z_][\w.]*", typ)
            many = "<" in typ or typ.endswith("[]")
            target = _resolve_class(self.classes, entity, inner[-1]) if inner else None
            if target is None or target.file + ":" + target.name not in exported:
                continue
            rest = _annotation(annotations, "RestResource")
            if rest and _boolean(rest[1], "exported") is False:
                continue
            out.append(((_attribute(rest[1], "path") if rest else None) or name, many))
        return out

    def data_rest(self, application: ApplicationContext) -> list[tuple[dict, dict]]:
        dep = self.dep(application, "spring-boot-starter-data-rest", "spring-data-rest-webmvc")
        if not dep:
            return []
        get, used = self.settings(application.module)
        base = get("spring.data.rest.base-path", "spring.data.rest.basePath", default="/")
        strategy = str(get("spring.data.rest.detection-strategy", default="default")).lower()
        repos, exported = [], set()
        for clazz in self.own_classes(application):
            if clazz.kind != "interface_declaration":
                continue
            kind, domain = self.repository(clazz)
            if not kind:
                continue
            resource = _annotation(clazz.annotations, "RepositoryRestResource", "RestResource")
            if resource and _boolean(resource[1], "exported") is False:
                continue
            public = re.search(r"\bpublic\s+(?:[\w@.()\s]+\s+)?interface\s+" + re.escape(clazz.name) + r"\b",
                               clazz.source.decode("utf-8", "replace")) is not None
            if strategy == "annotated" and not resource:
                continue
            if strategy in ("default", "visibility") and not public and not (resource and strategy == "default"):
                continue
            name = (_attribute(resource[1], "path") if resource else None) or (plural(domain) if domain else None)
            if not name:
                self.issues.append({"code": "DATA_REST_PATH_UNKNOWN", "at": "/apis",
                                    "detail": f"{clazz.file}:{clazz.line}: the domain type is not written, so the exported path is not known"})
                continue
            hidden = {m.name for methods in clazz.methods.values() for m in methods
                      if (r := _annotation(m.annotations, "RestResource")) and _boolean(r[1], "exported") is False}
            declared = set(clazz.methods)
            crud, paging = kind in CRUD, kind in CRUD | PAGING

            def has(*names: str, inherited: bool) -> bool:
                return not hidden & set(names) and (inherited or bool(declared & set(names)))

            collection, item = join_path(base, name), join_path(base, name, "{id}")
            routes = []
            if has("findAll", inherited=paging):
                routes.append(("GET", collection, "findAll"))
            if has("save", inherited=crud):
                routes += [("POST", collection, "save"), ("PUT", item, "save"), ("PATCH", item, "save")]
            if has("findById", inherited=crud):
                routes.append(("GET", item, "findById"))
            if has("delete", "deleteById", inherited=crud):
                routes.append(("DELETE", item, "delete"))
            queries = [m for methods in clazz.methods.values() for m in methods
                       if m.name not in CRUD_METHODS and m.name not in hidden and m.node.child_by_field_name("body") is None]
            if queries:
                routes.append(("GET", join_path(collection, "search"), "search"))
            for method in queries:
                rest = _annotation(method.annotations, "RestResource")
                routes.append(("GET", join_path(collection, "search", (_attribute(rest[1], "path") if rest else None) or method.name),
                               method.name))
            entity = _resolve_class(self.classes, clazz, domain) if domain else None
            if entity:
                exported.add(entity.file + ":" + entity.name)
            repos.append((clazz, name, domain, entity, item, routes))
        out = []
        for clazz, name, domain, entity, item, routes in repos:
            if any(what == "findById" for _, _, what in routes):
                for prop, many in self.associations(entity, exported):
                    one = join_path(item, prop)
                    routes += [(m, one, "association-" + prop) for m in ("GET", "PUT", "PATCH", "DELETE")]
                    if many:
                        routes += [(m, join_path(one, "{propertyId}"), "association-" + prop) for m in ("GET", "DELETE")]
            routes.append(("GET", join_path(base, "profile", name), "profile"))
            for method, path, what in routes:
                out.append(self.api(application, "spring-data-rest", method, path, f"data-rest-{name}-{what}", clazz.source_ref(),
                                    dep, used, repository=clazz.name, domain_type=domain, repository_method=what))
        if repos:                    # the root resource lists every collection; /profile lists their ALPS documents
            for path, what in ((base, "root"), (join_path(base, "profile"), "profile")):
                out.append(self.api(application, "spring-data-rest", "GET", path, "data-rest-" + what, dep, dep, used,
                                    repository_method=what))
        return out

    # ---------- springdoc / springfox ----------
    def api_docs(self, application: ApplicationContext) -> list[tuple[dict, dict]]:
        get, used = self.settings(application.module)
        out = []

        def add(dep: dict, library: str, method: str, path: str, name: str) -> None:
            out.append(self.api(application, library, method, path, name, dep, dep, used))

        springdoc = self.dep(application, "springdoc-openapi")
        if springdoc and not falsy(get("springdoc.api-docs.enabled", default="true")):
            docs = str(get("springdoc.api-docs.path", default="/v3/api-docs"))
            for path in (docs, docs + ".yaml", join_path(docs, "swagger-config")):
                add(springdoc, "springdoc", "GET", path, "api-docs")
            grouped = get("springdoc.group-configs.0.group", "springdoc.group-configs[0].group") or any(
                "GroupedOpenApi" in clazz.source.decode("utf-8", "replace") for clazz in self.own_classes(application))
            if grouped:
                for path in (join_path(docs, "{group}"), join_path(docs + ".yaml", "{group}")):
                    add(springdoc, "springdoc", "GET", path, "api-docs-group")
            ui = self.dep(application, "springdoc-openapi-starter-webmvc-ui", "springdoc-openapi-starter-webflux-ui",
                          "springdoc-openapi-ui", "springdoc-openapi-webflux-ui")
            if ui and not falsy(get("springdoc.swagger-ui.enabled", default="true")):
                for path in dict.fromkeys((str(get("springdoc.swagger-ui.path", default="/swagger-ui.html")), "/swagger-ui/index.html")):
                    add(ui, "springdoc", "GET", path, "swagger-ui")
        springfox = self.dep(application, "springfox-boot-starter", "springfox-swagger2", "springfox-oas")
        if springfox:
            add(springfox, "springfox", "GET", str(get("springfox.documentation.swagger.v2.path", default="/v2/api-docs")), "api-docs")
            add(springfox, "springfox", "GET", "/swagger-resources", "swagger-resources")
            if springfox["artifact"] != "springfox-swagger2":
                add(springfox, "springfox", "GET", "/v3/api-docs", "api-docs-v3")
                add(springfox, "springfox", "GET", "/swagger-ui/index.html", "swagger-ui")
            elif self.dep(application, "springfox-swagger-ui"):
                add(springfox, "springfox", "GET", "/swagger-ui.html", "swagger-ui")
        return out

    # ---------- Spring Security ----------
    def security(self, application: ApplicationContext) -> list[tuple[dict, dict]]:
        get, used = self.settings(application.module)
        out = []
        dep = self.dep(application, "spring-boot-starter-security", "spring-security-config")
        if dep:
            texts = {clazz.file: _COMMENTS.sub(lambda m: m.group(0) if m.group(0)[0] in "\"'" else "\n" * m.group(0).count("\n"), clazz.source.decode("utf-8", "replace"))
                     for clazz in self.own_classes(application)}
            configs = [(file, text) for file, text in texts.items() if HTTP_SECURITY.search(text) or RESOURCE_SERVER.search(text)]
            code = "\n".join(text for _, text in configs)

            def where(name: str) -> dict:
                for file, text in configs:
                    match = re.search(r"\b" + name + r"\s*[({]", text)
                    if match:
                        return {"file": file, "line": text.count("\n", 0, match.start()) + 1}
                return dep      # on by default (logout) or from Boot's default chain

            def on(name: str) -> bool:     # some call of the configurer leaves it on
                return not all(configurer_calls(code, name) or [True])

            def value(name: str) -> str | None:      # Java / Kotlin loginPage("/x"), Kotlin DSL loginPage = "/x"
                match = re.search(r"\b" + name + r"\s*(?:\(|=)\s*\"([^\"]+)\"", code)
                return match.group(1) if match else None

            uncertain = None
            if not configs:          # Spring Boot's default chain: form login with the generated page, HTTP basic, logout
                form, oauth, saml, logout, csrf_off = True, False, False, True, False
                page = processing = logout_url = None
                unread = next((file for file, text in texts.items() if SECURITY_UNREAD.search(text)), None)
                if unread:           # a configuration is there but not read: keep the default chain, say it is a guess
                    uncertain = f"security configuration in {unread} is not read; Spring Boot's default chain assumed"
                    self.issues.append({"code": "SECURITY_CHAIN_UNREAD", "at": "/apis",
                                        "detail": f"{application.module}: {uncertain}; its login and logout APIs may not exist"})
            else:
                # Spring Security 6 adds form login only when a chain calls formLogin (Boot's default chain is gone once
                # the application declares its own); logout is on in every HttpSecurity unless turned off
                form, oauth, saml = on("formLogin"), on("oauth2Login"), on("saml2Login")
                logout = not any(configurer_calls(code, "logout"))
                csrf_off = any(configurer_calls(code, "csrf")) or any(RESOURCE_SERVER.search(text) for _, text in configs)
                page, processing, logout_url = value("loginPage"), value("loginProcessingUrl"), value("logoutUrl")
                # a WebSecurityConfigurerAdapter that does not override configure(HttpSecurity) keeps form login
                if any("WebSecurityConfigurerAdapter" in text and not re.search(r"\bHttpSecurity\b", text)
                       for _, text in configs):
                    form = True
            default_page = (form or oauth or saml) and not page
            # Servlet LogoutConfigurer without CSRF matches GET, POST, PUT and DELETE on the logout URL; WebFlux: POST only
            logout_get = csrf_off and re.search(r"\bHttpSecurity\b|WebSecurityConfigurerAdapter|" + RESOURCE_SERVER.pattern,
                                                code) is not None

            def add(method: str, path: str, name: str, source: dict, **extra: Any) -> None:
                out.append(self.api(application, "spring-security", method, path, name, source, dep, used,
                                    uncertain=uncertain, **extra))

            if default_page:
                add("GET", "/login", "login-page", where("formLogin"))
            if form:
                add("POST", processing or page or "/login", "form-login", where("formLogin"))
            if logout:
                add("POST", logout_url or "/logout", "logout", where("logout"))
                if logout_get:       # shortcut: PUT and DELETE also log out then; only GET is listed
                    add("GET", logout_url or "/logout", "logout", where("logout"), csrf="disabled")
                elif default_page:
                    add("GET", logout_url or "/logout", "logout-page", where("logout"))
            if oauth:
                prefix = "spring.security.oauth2.client.registration."
                ids = sorted({fact.key[len(prefix):].split(".")[0] for fact in self.config.facts
                              if fact.module == application.module and fact.key.startswith(prefix)
                              and len(fact.key[len(prefix):].split(".")) > 1}) or ["{registrationId}"]
                for rid in ids:
                    add("GET", "/oauth2/authorization/" + rid, "oauth2-authorization", where("oauth2Login"))
                    add("GET", "/login/oauth2/code/" + rid, "oauth2-callback", where("oauth2Login"))
            if saml:
                for method, path in (("GET", "/saml2/authenticate/{registrationId}"), ("POST", "/login/saml2/sso/{registrationId}"),
                                     ("GET", "/saml2/service-provider-metadata/{registrationId}")):
                    add(method, path, "saml2", where("saml2Login"))
        server = self.dep(application, "spring-boot-starter-oauth2-authorization-server", "spring-security-oauth2-authorization-server")
        if server:
            for method, path in AUTH_SERVER:
                out.append(self.api(application, "spring-authorization-server", method, path, "authorization-server" + path,
                                    server, server, used))
        return out

    # ---------- BasicErrorController ----------
    def error_page(self, application: ApplicationContext) -> list[tuple[dict, dict]]:
        """Spring MVC's /error (server.error.path) unless the application has its own ErrorController."""
        # Boot 4 renamed the starter to spring-boot-starter-webmvc; some builds name spring-webmvc directly.
        # WebFlux has no /error controller (an exception handler answers instead).
        dep = self.dep(application, "spring-boot-starter-web", "spring-boot-starter-webmvc", "spring-webmvc", exact=True)
        if not dep:
            return []
        if any(name.rsplit(".", 1)[-1] in ("ErrorController", "AbstractErrorController", "BasicErrorController")
               for clazz in self.own_classes(application) for name in [*clazz.interfaces, clazz.superclass or ""]):
            return []
        get, used = self.settings(application.module)
        if any(name.rsplit(".", 1)[-1] == "ErrorMvcAutoConfiguration" for name in self.excluded(application)):
            return []
        # shortcut: listed as GET; BasicErrorController answers every method, which OpenAPI cannot write as one operation
        return [self.api(application, "spring-boot-error", "GET", str(get("server.error.path", "error.path", default="/error")),
                         "basic-error-controller", dep, dep, used, all_methods=True,
                         controller="org.springframework.boot.autoconfigure.web.servlet.error.BasicErrorController")]
