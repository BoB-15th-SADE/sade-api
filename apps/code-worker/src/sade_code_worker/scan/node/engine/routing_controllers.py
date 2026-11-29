"""Express registrations produced by routing-controllers in the scanned source."""
import fnmatch
from functools import lru_cache
from pathlib import PurePosixPath
import posixpath
import re

from .node_eval import ArrV, ClassV, Const, Ctx, ExtV, FuncV, InstV, ObjV, ROOT_MARK
from .node_index import line_of
from .node_schema import decorators_of


HTTP_ACTIONS = {'Get', 'Post', 'Put', 'Patch', 'Delete', 'Head', 'Options', 'All'}


def _glob_matches(path, pattern):
    # A star matches one path component, a ** component zero or more. Match repository paths only.
    alternatives = re.search(r"\{([^{}]+)\}", pattern)
    if alternatives:
        suffixes = alternatives.group(1).split(',')
        if len(suffixes) < 2 or len(suffixes) > 16 or '{' in pattern[alternatives.end():]:
            return False
        return any(_glob_matches(path, pattern[:alternatives.start()] + suffix + pattern[alternatives.end():])
                   for suffix in suffixes)
    components, parts = path.split('/'), pattern.split('/')

    @lru_cache(None)
    def match(i, j):
        if j == len(parts):
            return i == len(components)
        if parts[j] == '**':
            return match(i, j + 1) or (i < len(components) and match(i + 1, j))
        return i < len(components) and fnmatch.fnmatchcase(components[i], parts[j]) and match(i + 1, j + 1)
    return match(0, 0)


def _decorations(ev, node, ctx, wanted):
    for dec in decorators_of(node):
        call = dec.named_children[0] if dec.named_children else None
        if call is None or call.type != 'call_expression':
            continue
        binding = ev.deref(ev.ev(call.child_by_field_name('function'), ctx))
        if isinstance(binding, ExtV) and binding.module == 'routing-controllers' and binding.path[-1:] and binding.path[-1] in wanted:
            args = ev.args_of(call)
            arg = ev.deref(ev.ev(args[0], ctx)) if args else Const('')
            yield binding.path[-1], dec, arg.value if isinstance(arg, Const) and isinstance(arg.value, str) else None


def _legacy_loader(version):
    """0.6.0-beta.1 recursively imports JS directories. Later 0.6 releases glob files."""
    if version == '0.6.0-beta.1':
        return 'recursive'
    if version in ('^0.6.0-beta.1', '~0.6.0-beta.1'):
        return 'version-dependent'
    if re.fullmatch(r'[~^]?0\.6\.\d+(?:-beta\.[3456])?', version or ''):
        return 'files'
    return None


def _module_paths(ix, file, config, package):
    yield file.rel
    if ix.package_of(file.rel) != package or not {'rootDir', 'outDir'} <= config.keys():
        return
    source = ix.root / file.rel
    if source.suffix == '.ts' and not file.rel.endswith('.d.ts') and source.is_relative_to(config['rootDir']):
        emitted = config['outDir'] / source.relative_to(config['rootDir']).with_suffix('.js')
        if emitted.is_relative_to(ix.root):
            yield emitted.relative_to(ix.root).as_posix()


def register_controllers(ev, target, options, call, ctx):
    def unresolved(reason, file=ctx.file, node=call):
        ev.diagnostics.append({'code': 'DYNAMIC_ROUTE', 'file': file.rel, 'line': line_of(node),
                               'message': 'routing-controllers: ' + reason})

    if ev.source_startup and not ev.from_entry:
        return
    package = ev.ix.package_of(ctx.file.rel)
    ev.routing_controller_factories.add(package)
    prefix = ev.obj_get(options, 'routePrefix') if isinstance(options, ObjV) else Const(None)
    if not isinstance(prefix, Const) or not (prefix.value is None or isinstance(prefix.value, str)):
        unresolved('routePrefix could not be resolved for this configuration')
        return
    selected = ev.obj_get(options, 'controllers') if isinstance(options, ObjV) else None
    arrays = [(selected, None)] if isinstance(selected, ArrV) else []
    dirs = ev.obj_get(options, 'controllerDirs') if isinstance(options, ObjV) else None
    version = ev.routing_controller_versions.get(package)
    mode = _legacy_loader(version)
    if isinstance(dirs, ArrV) and mode:
        arrays.append((dirs, mode))
    if not arrays:
        unresolved('controller selection not statically known')
        return
    config = ev.ix.tsconfig_for(ctx.file.rel)
    classes = {}
    def include(value, condition=None):
        cls = ev.deref(value)
        if isinstance(cls, ClassV):
            key = (cls.file.rel, cls.node.id)
            if condition is None or key not in classes:
                classes[key] = (cls, condition)
            return True
        return False

    for value, loader in ((item, kind) for array, kind in arrays for item in array.items):
        if loader is None and include(value):
            continue
        if not isinstance(value, Const) or not isinstance(value.value, str):
            unresolved('controller selector is not a class or repository glob')
            continue
        pattern = value.value
        if pattern.startswith(ROOT_MARK + '/'):
            pattern = pattern[len(ROOT_MARK) + 1:]
        elif ev.entry_directory is not None and not PurePosixPath(pattern).is_absolute():
            pattern = posixpath.normpath(posixpath.join(ev.entry_directory, pattern))
        elif not ev.source_startup and not PurePosixPath(pattern).is_absolute():
            pattern = posixpath.normpath(pattern)
        else:
            unresolved('controller glob has no repository-relative base')
            continue
        found = False
        for f in ev.ix.files.values():
            condition = None
            for rel in _module_paths(ev.ix, f, config, package):
                file_match = _glob_matches(rel, pattern)
                directory_match = rel.endswith('.js') and any(_glob_matches(d.as_posix(), pattern)
                                                               for d in PurePosixPath(rel).parents)
                if loader is None and file_match:
                    break
                if loader in ('files', 'version-dependent') and file_match and rel.endswith(('.js', '.ts')) and not rel.endswith('.d.ts'):
                    if loader == 'version-dependent':
                        condition = 'routing-controllers file loader (resolved version required: ' + version + ')'
                    break
                if loader in ('recursive', 'version-dependent') and directory_match:
                    if loader == 'version-dependent':
                        condition = 'routing-controllers 0.6.0-beta.1 recursive directory loader (declared ' + version + ')'
                    break
            else:
                continue
            found = True
            for name in f.es_exports.keys() | f.cjs_props.keys():
                include(ev.export_value(f.rel, name), condition)
            if f.cjs_whole is not None:
                include(ev.module_value(f), condition)
        if not found:
            unresolved('no scanned module matches controller selector ' + pattern)

    if any(not array.complete for array, _ in arrays):
        unresolved('controller array contains an unresolved selection')
    for cls, condition in classes.values():
        profile, source = ev.env_values.get(package, {}).get('NODE_ENV', (None, {}))
        conditions = ctx.conditions
        if source.get('origin') == 'scan_request':
            conditions += (f'NODE_ENV={profile} (selected profile)',)
        if condition:
            conditions += (condition,)
        local = Ctx(cls.file, cls.env, conditions=conditions)
        for _, class_dec, base in _decorations(ev, cls.node, local, {'Controller', 'JsonController'}):
            if base is None:
                unresolved('controller base path unresolved', cls.file, class_dec)
                continue
            instance = InstV(cls)
            for method in ev.class_body_members(cls):
                if method.type != 'method_definition' or ev.is_static(method):
                    continue
                for verb, dec, suffix in _decorations(ev, method, local, HTTP_ACTIONS):
                    if suffix is None:
                        unresolved('action path unresolved', cls.file, dec)
                        continue
                    path = '/' + '/'.join(part.strip('/') for part in [prefix.value, base, suffix] if part and part.strip('/'))
                    handler = FuncV(method, cls.file, cls.env, instance, ev.member_name(method, cls.file.src), cls)
                    event = ev.record(target.router, 'route', verb.lower(), [Const(path)], dec, [(method, handler)], local)
                    if event is not None:
                        site = ctx.file.evidence(call, 'application')
                        if conditions:
                            site['condition'] = ' AND '.join(conditions)
                        event['registration_sites'] = [site, cls.file.evidence(class_dec, 'controller')]
