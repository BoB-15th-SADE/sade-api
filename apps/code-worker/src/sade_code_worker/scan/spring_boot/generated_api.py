"""Interfaces and controllers an OpenAPI code generator (openapi-generator `spring` / `kotlin-spring`) writes at build
time. They are not in the source, so the Java the generator would write is rebuilt from the build configuration and the
spec it reads, with each method on the line of its operation in the spec (evidence points at the spec). Controllers in
the source that implement these interfaces are then read as usual."""

import json
import posixpath
import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from urllib.parse import urlparse

from sade_code_worker.scan._yaml import documents

_SERVER_GENERATORS = {"spring", "kotlin-spring"}
_CLIENT_LIBRARIES = {"spring-cloud", "spring-http-interface"}
_VERBS = ("get", "post", "put", "patch", "delete")


@dataclass
class GeneratorConfig:
    build_file: str
    line: int
    module: str
    spec: str
    api_package: str
    options: dict[str, str]
    plugin_major: int | None


def _option(block: str, key: str) -> str | None:
    """`key` in mapOf("k" to "v"), Groovy [k: "v"], put("k", "v"), Maven <k>v</k>, or `k.set("v")` / `k = "v"`."""
    for pattern in (rf"<{key}>\s*([^<]+?)\s*</{key}>",
                    rf"""["']?\b{key}\b["']?\s*(?:to|:|,)\s*["']([^"']*)["']""",
                    rf"""\b{key}\s*(?:\.set\s*\(|=)\s*["']([^"']*)["']"""):
        match = re.search(pattern, block)
        if match:
            return match.group(1).strip()
    return None


def _enclosing_block(text: str, at: int, maven: bool) -> str:
    if maven:
        start = max(text.rfind("<execution>", 0, at), text.rfind("<plugin>", 0, at))
        ends = [index for index in (text.find("</execution>", at), text.find("</plugin>", at)) if index >= 0]
        return text[max(start, 0):min(ends) if ends else len(text)]
    depth, start = 0, 0
    for index in range(at, -1, -1):
        if text[index] == "}":
            depth += 1
        elif text[index] == "{":
            if depth == 0:
                start = index
                break
            depth -= 1
    depth, end = 0, len(text)
    for index in range(at, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            if depth == 0:
                end = index
                break
            depth -= 1
    # the line that opens the block names the task (tasks.register<GenerateTask>("..."), openApiGenerate)
    return text[text.rfind("\n", 0, start) + 1:end]


def _settings_root(module: str, files: dict[str, str]) -> str:
    roots = [str(PurePosixPath(path).parent) for path in files
             if PurePosixPath(path).name in {"settings.gradle", "settings.gradle.kts"}]
    owners = [root for root in roots if root == "." or module == root or module.startswith(root + "/")]
    return max(owners, key=len) if owners else "."


def _spec_path(raw: str, module: str, files: dict[str, str]) -> str | None:
    value = re.sub(r"""^(?:file|layout\.projectDirectory\.file|project\.file)\s*\(\s*["']|["']\s*\).*$""", "", raw.strip())
    root = _settings_root(module, files)
    for variable, base in ((r"\$\{?(?:project\.)?rootDir\}?|\$\{?rootProject\.projectDir\}?|\$\{maven\.multiModuleProjectDirectory\}", root),
                           (r"\$\{?(?:project\.)?projectDir\}?|\$\{project\.basedir\}|\$\{basedir\}", module)):
        if re.match(variable, value):
            value = posixpath.join(base, re.sub(variable, "", value, count=1).lstrip("/"))
            break
    else:
        if "$" in value or "://" in value:
            return None
        value = posixpath.join(module, value)
    value = posixpath.normpath(value)
    if value in files:
        return value
    same_name = [path for path in files if PurePosixPath(path).name == PurePosixPath(value).name]
    return same_name[0] if len(same_name) == 1 else None


def generator_configs(files: dict[str, str]) -> list[GeneratorConfig]:
    configs = []
    for path, content in sorted(files.items()):
        name = PurePosixPath(path).name
        maven = name == "pom.xml"
        if name not in {"build.gradle", "build.gradle.kts", "pom.xml"} or "openapi" not in content.lower():
            continue
        module = str(PurePosixPath(path).parent)
        version = re.search(r"""org\.openapi\.generator["']\)?\s*version\s*["'](\d+)|openapi-generator(?:-maven-plugin|-gradle-plugin)?[:"'<>\w/-]*?(\d+)\.\d+""",
                            content)
        major = int(version.group(1) or version.group(2)) if version else None
        for match in re.finditer(r"\binputSpec\b", content):
            block = _enclosing_block(content, match.start(), maven)
            raw = (re.search(r"<inputSpec>\s*([^<]+?)\s*</inputSpec>", block) if maven else
                   re.search(r"""\binputSpec\s*(?:\.set\s*\(|=)\s*((?:file|layout\.projectDirectory\.file|project\.file)\s*\(\s*)?["']([^"']+)["']""",
                             block))
            if raw is None:
                continue
            spec = _spec_path(raw.group(1) if maven else raw.group(2), module, files)
            generator = _option(block, "generatorName") or ""
            library = _option(block, "library") or ""
            if spec is None or generator not in _SERVER_GENERATORS or library in _CLIENT_LIBRARIES:
                continue
            options = {key: value for key in ("interfaceOnly", "useTags", "requestMappingMode", "delegatePattern",
                                              "useRequestMappingOnInterface", "modelPackage", "modelNamePrefix",
                                              "modelNameSuffix", "generateModels")
                       if (value := _option(block, key)) is not None}
            configs.append(GeneratorConfig(path, content.count("\n", 0, match.start()) + 1, module, spec,
                                           _option(block, "apiPackage") or "org.openapitools.api", options, major))
    return list({(config.spec, config.api_package): config for config in configs}.values())


def _camel(value: str, upper: bool) -> str:
    words = [word for word in re.split(r"[^A-Za-z0-9]+", value) if word]
    if not words:
        return ""
    text = words[0] + "".join(word[:1].upper() + word[1:] for word in words[1:])
    return text[:1].upper() + text[1:] if upper else text[:1].lower() + text[1:]


def _resolve(spec: dict, value):
    for _ in range(5):
        if isinstance(value, dict) and isinstance(value.get("$ref"), str) and value["$ref"].startswith("#/"):
            target = spec
            for part in value["$ref"][2:].split("/"):
                target = target.get(part, {}) if isinstance(target, dict) else {}
            value = target
    return value if isinstance(value, dict) else {}


def _java_string(value: str) -> str:
    return json.dumps(value)


_JAVA_TYPES = {("string", "date"): "java.time.LocalDate", ("string", "date-time"): "java.time.OffsetDateTime",
               ("string", "uuid"): "java.util.UUID", ("integer", "int64"): "Long", ("number", "float"): "Float",
               ("number", "double"): "Double"}
_PLAIN_TYPES = {"string": "String", "integer": "Integer", "number": "java.math.BigDecimal", "boolean": "Boolean"}
_JAVA_KEYWORDS = {"class", "default", "package", "private", "public", "static", "interface", "enum", "new", "return"}


def _model_name(ref: str, options: dict[str, str]) -> str:
    return options.get("modelNamePrefix", "") + _camel(ref.rsplit("/", 1)[-1], upper=True) + options.get("modelNameSuffix", "")


def _java_type(schema, options: dict[str, str]) -> str:
    if not isinstance(schema, dict):
        return "Object"
    if isinstance(schema.get("$ref"), str):
        return _model_name(schema["$ref"], options)
    kind = schema.get("type")
    if kind == "array":
        return f"java.util.List<{_java_type(schema.get('items'), options)}>"
    return _JAVA_TYPES.get((kind, schema.get("format")), _PLAIN_TYPES.get(kind, "Object"))


def _models(spec: dict, lines: dict[str, int], config: "GeneratorConfig") -> list[tuple[str, str, str]]:
    """The model classes the generator writes (fields only): request objects a controller in the source takes."""
    options = config.options
    if options.get("generateModels", "true").lower() == "false":
        return []
    package = options.get("modelPackage") or "org.openapitools.model"
    sources = []
    for name, schema in ((spec.get("components") or {}).get("schemas") or {}).items():
        if not isinstance(schema, dict):
            continue
        parts = schema.get("allOf") if isinstance(schema.get("allOf"), list) else [schema]
        parent = next((part["$ref"] for part in parts if isinstance(part, dict) and isinstance(part.get("$ref"), str)), None)
        fields = {}
        for part in parts:
            if isinstance(part, dict) and not part.get("$ref"):
                for prop, prop_schema in (part.get("properties") or {}).items():
                    field = _camel(str(prop), upper=False)
                    if field and field.isidentifier() and field not in _JAVA_KEYWORDS:
                        fields[field] = (_java_type(prop_schema, options), str(prop))
        here = lines.get(f"components.schemas.{name}", 1)
        prefix = f"components.schemas.{name}."
        placed = [(next((line for key, line in lines.items() if key.startswith(prefix)
                         and key.endswith(f".properties.{prop}")), here), field, kind)
                  for field, (kind, prop) in fields.items()]
        body = [""] * (max([here, *(at for at, _, _ in placed)]) + 2)
        body[0] = (f"package {package}; public class {_model_name(str(name), options)}"
                   + (f" extends {_model_name(parent, options)}" if parent else "") + " {")
        for at, field, kind in placed:
            body[max(at - 1, 1)] += f" private {kind} {field};"
        body[-1] = "}"
        sources.append((config.spec, "\n".join(body), config.module))
    return sources


def generated_sources(files: dict[str, str]) -> tuple[list[tuple[str, str, str]], list[dict]]:
    """[(spec path, Java text, module)] for each interface (and controller) the generator writes, and issues."""
    sources, issues = [], []
    for config in generator_configs(files):
        try:
            loaded = documents(files[config.spec])
        except Exception as error:   # a spec the reader cannot load must not stop the scan
            issues.append({"code": "OPENAPI_SPEC_UNREADABLE", "at": "/apis",
                           "detail": f"{config.spec} ({config.build_file}:{config.line}): {type(error).__name__}"})
            continue
        if not loaded or not isinstance(loaded[0][0], dict):
            continue
        spec, lines = loaded[0]
        sources.extend(_models(spec, lines, config))
        options = config.options
        interface_only = options.get("interfaceOnly", "false").lower() == "true"
        use_tags = options.get("useTags", "false").lower() == "true"
        mode = options.get("requestMappingMode") or (
            "api_interface" if options.get("useRequestMappingOnInterface", "").lower() == "true"
            or (config.plugin_major is not None and config.plugin_major < 7) else "controller")
        servers = spec.get("servers") or [{}]
        server_url = str(servers[0].get("url") or "") if isinstance(servers[0], dict) else ""
        for variable, definition in ((servers[0].get("variables") or {}) if isinstance(servers[0], dict) else {}).items():
            server_url = server_url.replace("{" + variable + "}", str((definition or {}).get("default", "")))
        base_path = urlparse(server_url).path.rstrip("/")
        title = _camel(str((spec.get("info") or {}).get("title") or ""), upper=False)
        mapping = f"${{openapi.{title}.base-path:{base_path}}}" if title else base_path
        groups: dict[str, list[tuple[int, str]]] = {}
        for path, item in (spec.get("paths") or {}).items():
            if not isinstance(item, dict):
                continue
            shared = item.get("parameters") or []
            for verb in _VERBS:
                operation = item.get(verb)
                if not isinstance(operation, dict):
                    continue
                # the operationId line names the generated method; a block mapping's own line is its first key
                line = lines.get(f"paths.{path}.{verb}.operationId", lines.get(f"paths.{path}.{verb}", 1))
                if not operation.get("operationId"):
                    issues.append({"code": "OPENAPI_OPERATION_UNNAMED", "at": "/apis",
                                   "detail": f"{verb.upper()} {path} in {config.spec}:{line} has no operationId; its generated method name is not derived"})
                    continue
                if use_tags:
                    group = _camel(str((operation.get("tags") or ["default"])[0]), upper=True)
                else:
                    first = next((part for part in str(path).split("/") if part), "")
                    group = "Default" if not first or first.startswith("{") else _camel(first, upper=True)
                params = []
                for parameter in [*shared, *(operation.get("parameters") or [])]:
                    parameter = _resolve(spec, parameter)
                    name, where = parameter.get("name"), parameter.get("in")
                    annotation = {"path": "PathVariable", "query": "RequestParam", "header": "RequestHeader",
                                  "cookie": "CookieValue"}.get(where)
                    if not name or not annotation:
                        continue
                    required = "true" if parameter.get("required") or where == "path" else "false"
                    params.append(f"@{annotation}(value = {_java_string(str(name))}, required = {required}) String "
                                  f"{_camel(str(name), upper=False) or 'p' + str(len(params))}")
                if operation.get("requestBody"):
                    params.append("@RequestBody Object body")
                signature = (f"@{verb.capitalize()}Mapping({_java_string(str(path))}) "
                             f"Object {_camel(str(operation['operationId']), upper=False)}({', '.join(params)});")
                groups.setdefault(group + "Api", []).append((line, signature))
        for name, methods in groups.items():
            methods.sort()
            body = [""] * (methods[-1][0] + 2)
            head = (f"package {config.api_package}; import org.springframework.web.bind.annotation.*; "
                    + (f"@RequestMapping({_java_string(mapping)}) " if mode == "api_interface" and mapping else "")
                    + f"public interface {name} {{")
            body[0] = head
            for line, signature in methods:
                # two operations on one spec line stay apart in Java by sharing the line
                body[max(line - 1, 1)] += (" " if body[max(line - 1, 1)] else "") + signature
            body[-1] = "}"
            sources.append((config.spec, "\n".join(body), config.module))
            if not interface_only:
                # the generated XApiController implements the interface; its default methods answer the requests
                controller = (f"package {config.api_package}; import org.springframework.web.bind.annotation.*; "
                              "@org.springframework.stereotype.Controller "
                              + (f"@RequestMapping({_java_string(mapping)}) " if mode == "controller" and mapping else "")
                              + f"public class {name}Controller implements {name} {{")
                lines_out = [controller, *[""] * (methods[-1][0]), "}"]
                for line, signature in methods:
                    method = re.sub(r"@\w+(\([^)]*\))?\s*", "", signature.split(" Object ", 1)[1]).rstrip(";")
                    lines_out[max(line - 1, 1)] += f" public Object {method} {{ return null; }}"
                sources.append((config.spec, "\n".join(lines_out), config.module))
    return sources, issues
