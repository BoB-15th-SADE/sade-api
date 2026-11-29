"""6-8 for Node.js: APIs a library serves without a handler in the repository.

  swagger-ui-express   app.use('/docs', swaggerUi.serve, swaggerUi.setup(doc))  -> GET /docs
  @nestjs/swagger      SwaggerModule.setup('docs', app, document)                -> UI and OpenAPI documents
Only a package named in package.json `dependencies` counts (devDependencies are tools and tests, never the running
service), like the Spring scanner reads only the runtime dependencies of a build file. @nestjs/terminus health
checks are ordinary controllers and are listed as such; express.static serves files, not APIs.
"""

import re

from sade_code_worker.scan.node.convert import documentation_apis
from sade_code_worker.scan.node.engine.node_eval import Const, ObjV
from sade_code_worker.scan.node.engine.node_index import line_of
from sade_code_worker.scan.node.express_version import package_versions


def _runtime(packages, path: str, name: str) -> bool:
    owner = next((package for package in sorted(packages, key=lambda p: len(p.directory), reverse=True)
                  if package.directory == "." or path.startswith(package.directory + "/")), None)
    return owner is not None and name in (owner.manifest.get("dependencies") or {})


def _row(service, path, evidence, library, language, framework):
    return {"service": {"name": service}, "method": "GET", "path": path,
            "fields": {"request": {"parameters": [], "body": {"state": "absent"}},
                       "responses": [{"status_code": "200", "headers": [], "body": {"state": "unresolved"}}]},
            "code": {"file": evidence["file"], "line": evidence["line"], "handler": library,
                     "access": [], "access_declarations": {"schema_version": "code-access-declarations-v1", "items": []},
                     "registration": {"kind": "library-generated", "library": library},
                     "language": language, "framework": framework}}


_UNKNOWN = object()


def _swagger_release(value):
    # All 37 stable releases through 7.4.2 serve both definitions. 7.4.0 added swaggerUiEnabled.
    match = re.fullmatch(r"7\.([0-4])\.(\d+)(?:\([^)]*\))*", value) if isinstance(value, str) else None
    if match and int(match[2]) <= (12, 17, 0, 1, 2)[int(match[1])]:
        return (7, int(match[1]), int(match[2]))
    return None


def _option(ev, obj, name):
    if isinstance(obj, Const) and obj.value is None:
        return None
    if isinstance(obj, ObjV):
        if obj.complete and not obj.spreads and name not in obj.props:
            return None
        value = ev.deref(ev.obj_get(obj, name))
        if isinstance(value, Const):
            return value.value
    return _UNKNOWN


def _paths(ev, base, options, configuration, release):
    if not isinstance(base, Const) or not isinstance(base.value, str):
        yield None
        return
    use_prefix = _option(ev, options, 'useGlobalPrefix')
    prefix = ''
    for method, _, ctx, values in configuration:
        if method == 'setGlobalPrefix':
            prefix = (values[0].value if values and isinstance(values[0], Const)
                      and isinstance(values[0].value, str) and not ctx.conditions else _UNKNOWN)
    if use_prefix is False or use_prefix is None:
        prefix = ''
    elif prefix and (prefix is _UNKNOWN or use_prefix is not True or not release):
        yield None
        return
    prefix = '/' + prefix.strip('/') if prefix.strip('/') else ''
    base_path = re.sub(r'/{2,}', '/', prefix + '/' + base.value.lstrip('/'))
    ui = _option(ev, options, 'swaggerUiEnabled')
    if release and release < (7, 4, 0):
        ui = True
    elif not release and _option(ev, options, 'ui') not in (None, True):
        ui = _UNKNOWN
    if ui is None or ui is True:
        yield base_path.rstrip('/') or '/'
    elif ui is not False or not release:
        yield None
    for suffix, option in (('json', 'jsonDocumentUrl'), ('yaml', 'yamlDocumentUrl')):
        if suffix == 'yaml' and not release:
            continue
        location = _option(ev, options, option)
        if not release and (_option(ev, options, 'raw') not in (None, True) or location):
            yield None
        elif location is None or location == '':
            yield base_path + '-' + suffix
        elif isinstance(location, str):
            yield re.sub(r'/{2,}', '/', prefix + '/' + location.lstrip('/'))
        else:
            yield None


def library_apis(adapter, report, packages, files, language_of, issues) -> list[dict]:
    rows = []
    for service, path, evidence in documentation_apis(report):
        if _runtime(packages, evidence["file"], "swagger-ui-express"):
            rows.append(_row(service, path, evidence, "swagger-ui-express",
                             language_of.get(evidence["file"], "javascript"), "express"))
    version = package_versions(files, "@nestjs/swagger", _swagger_release)
    for app in adapter.applications or ():
        for node, ctx, base, options, config in app.instance.documentation:
            rel = ctx.file.rel
            if not _runtime(packages, rel, "@nestjs/swagger"):
                continue
            evidence = {"file": rel, "line": line_of(node)}
            release = version.get(adapter.ix.package_of(rel))
            paths = set(_paths(adapter.ev, base, options, config, release)) if not ctx.conditions else {None}
            if None in paths:
                issues.append({"code": "API_MAPPING_UNRESOLVED", "at": "/apis",
                               "detail": f"{rel}:{evidence['line']}: Swagger setup options or activation are unresolved"})
            for path in sorted(p for p in paths if p is not None):
                row = _row(adapter.service_of(app.instance.site), path, evidence, "@nestjs/swagger",
                           language_of.get(rel, "typescript"), "nestjs")
                row["code"]["registration_chain"] = [
                    {"kind": "application", "file": app.root_file, "line": app.root_line},
                    {"kind": "declaration", **evidence}]
                rows.append(row)
    return rows
