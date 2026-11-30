"""Read explicit Spring route declarations from packaged JVM class files."""

import re
from collections import Counter
from dataclasses import dataclass
from zipfile import BadZipFile, ZipFile, ZipInfo
from zlib import error as ZlibError

from sade_code_worker.scan.library_routes import (
    LIBRARY_HTTP_METHODS,
    MAX_LIBRARY_ROUTES,
    is_library_handler,
    is_library_route_path,
)


_MAX_CLASS_BYTES = 512 * 1024
_MAX_METADATA_BYTES = 128 * 1024
_MAX_CONFIGURATIONS = 256
_MAX_CLASS_ROUTES = 512
_MAX_ELEMENT_DEPTH = 12
_IMPORTS_RESOURCE = "META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports"
_FACTORIES_RESOURCE = "META-INF/spring.factories"
_FACTORIES_KEY = "org.springframework.boot.autoconfigure.EnableAutoConfiguration"
_WEB = "Lorg/springframework/web/bind/annotation/"
_CONTROLLERS = {_WEB + "RestController;", "Lorg/springframework/stereotype/Controller;"}
_CONTROLLER_MARKERS = tuple(name.encode("ascii") for name in _CONTROLLERS)
_REQUEST_MAPPING = _WEB + "RequestMapping;"
_REQUEST_METHOD = _WEB + "RequestMethod;"
_MAPPINGS = {_WEB + name.title() + "Mapping;": name for name in ("GET", "POST", "PUT", "PATCH", "DELETE")}
_IMPORT = "Lorg/springframework/context/annotation/Import;"
_BEAN = "Lorg/springframework/context/annotation/Bean;"
_NAME = r"[A-Za-z_$][A-Za-z0-9_$]*"
_BINARY_NAME = re.compile(rf"{_NAME}(?:\.{_NAME})*")
_INTERNAL_NAME = re.compile(rf"{_NAME}(?:/{_NAME})*")
_VERSIONED_CLASS = re.compile(r"META-INF/versions/[0-9]+/(.+)\.class")
_POOL_WIDTHS = {3: 4, 4: 4, 5: 8, 6: 8, 8: 2, 9: 4, 10: 4, 11: 4, 12: 4,
                15: 3, 16: 2, 17: 4, 18: 4, 19: 2, 20: 2}


@dataclass
class BytecodeBudget:
    remaining_bytes: int = 128 * 1024**2
    remaining_classes: int = 60_000
    remaining_routes: int = MAX_LIBRARY_ROUTES
    complete: bool = True

    def take_metadata(self, size: int) -> bool:
        if size > _MAX_METADATA_BYTES or size > self.remaining_bytes:
            self.complete = False
            return False
        self.remaining_bytes -= size
        return True

    def take_class(self, size: int) -> bool:
        if size > _MAX_CLASS_BYTES or size > self.remaining_bytes or not self.remaining_classes:
            self.complete = False
            return False
        self.remaining_bytes -= size
        self.remaining_classes -= 1
        return True


@dataclass(frozen=True)
class _EnumValue:
    type_name: str
    name: str


@dataclass(frozen=True)
class _ClassValue:
    descriptor: str


class _Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.offset = 0

    def skip(self, size: int) -> None:
        if size > len(self.data) - self.offset:
            raise ValueError("Truncated class metadata")
        self.offset += size

    def read(self, size: int) -> bytes:
        start = self.offset
        self.skip(size)
        return self.data[start:self.offset]

    def number(self, size: int) -> int:
        return int.from_bytes(self.read(size), "big")

    def at_end(self) -> bool:
        return self.offset == len(self.data)


class _ClassFile:
    def __init__(self, data: bytes):
        self.reader = _Reader(data)
        if self.reader.read(4) != b"\xca\xfe\xba\xbe":
            raise ValueError("Invalid class header")
        self.reader.skip(4)
        self.pool = self._read_pool()
        self.access = self.reader.number(2)
        class_index = self.reader.number(2)
        name_index = self._pool_at(class_index)
        if type(name_index) is not int:
            raise ValueError("Invalid class name reference")
        self.name = self.utf8(name_index)
        self.reader.skip(2)  # superclass
        self.reader.skip(self.reader.number(2) * 2)  # interfaces
        for _ in range(self.reader.number(2)):
            self.reader.skip(6)
            self._attributes(read_annotations=False)
        self.methods = []
        self.member_signatures = set()
        for _ in range(self.reader.number(2)):
            access, name, descriptor = (self.reader.number(2) for _ in range(3))
            annotations = self._attributes()
            self.member_signatures.add((self.utf8(name), self.utf8(descriptor)))
            if annotations:
                self.methods.append((access, self.utf8(name), self.utf8(descriptor), annotations))
        self.annotations = self._attributes()
        if not self.reader.at_end():
            raise ValueError("Unexpected bytes after class metadata")

    def _read_pool(self) -> list:
        count = self.reader.number(2)
        pool = [None] * count
        index = 1
        while index < count:
            tag = self.reader.number(1)
            if tag == 1:
                pool[index] = self.reader.read(self.reader.number(2))
            elif tag == 7:
                pool[index] = self.reader.number(2)
            elif tag in _POOL_WIDTHS:
                self.reader.skip(_POOL_WIDTHS[tag])
                if tag in (5, 6):
                    index += 1  # long and double occupy two entries
                    if index >= count:
                        raise ValueError("Invalid double slot")
            else:
                raise ValueError("Unsupported constant pool tag")
            index += 1
        return pool

    def _pool_at(self, index: int):
        if not 0 < index < len(self.pool):
            raise ValueError("Invalid constant pool reference")
        return self.pool[index]

    def utf8(self, index: int) -> str:
        value = self._pool_at(index)
        if not isinstance(value, bytes):
            raise ValueError("Invalid constant pool string")
        # The JVM uses modified UTF-8. The ASCII identifiers we consume below
        # keep their original bytes, including the allowance for a Java '$'.
        return value.replace(b"\xc0\x80", b"\x00").decode("utf-8", errors="surrogatepass")

    def _attributes(self, *, read_annotations: bool = True) -> dict:
        annotations = {}
        for _ in range(self.reader.number(2)):
            name, length = self.reader.number(2), self.reader.number(4)
            if not read_annotations or self.utf8(name) != "RuntimeVisibleAnnotations":
                self.reader.skip(length)
                continue
            reader = _Reader(self.reader.read(length))
            for _ in range(reader.number(2)):
                annotation, values = self._annotation(reader, 0)
                if annotation in annotations:
                    raise ValueError("Duplicate annotation")
                annotations[annotation] = values
            if not reader.at_end():
                raise ValueError("Invalid annotation attribute length")
        return annotations

    def _annotation(self, reader: _Reader, depth: int) -> tuple[str, dict]:
        annotation = self.utf8(reader.number(2))
        values = {}
        for _ in range(reader.number(2)):
            name = self.utf8(reader.number(2))
            if name in values:
                raise ValueError("Duplicate annotation member")
            values[name] = self._value(reader, depth + 1)
        return annotation, values

    def _value(self, reader: _Reader, depth: int):
        if depth > _MAX_ELEMENT_DEPTH:
            raise ValueError("Annotation nesting limit reached")
        tag = reader.read(1)
        if tag == b"s":
            return self.utf8(reader.number(2))
        if tag == b"e":
            return _EnumValue(self.utf8(reader.number(2)), self.utf8(reader.number(2)))
        if tag == b"c":
            return _ClassValue(self.utf8(reader.number(2)))
        if tag == b"[":
            return tuple(self._value(reader, depth + 1) for _ in range(reader.number(2)))
        if tag == b"@":
            self._annotation(reader, depth)
            return None
        if tag in (b"B", b"C", b"D", b"F", b"I", b"J", b"S", b"Z"):
            reader.skip(2)
            return None
        raise ValueError("Unsupported annotation value")


def _metadata_lines(entries: list[ZipInfo], archive: ZipFile, path: str, budget: BytecodeBudget) -> list[str]:
    sources = [entry for entry in entries if entry.filename == path]
    if not sources:
        return []
    entry = sources[0]
    if len(sources) != 1 or entry.filename != entry.orig_filename:
        budget.complete = False
        return []
    if not budget.take_metadata(entry.file_size):
        return []
    try:
        with archive.open(entry) as source:
            data = source.read(_MAX_METADATA_BYTES + 1)
        if len(data) > _MAX_METADATA_BYTES:
            raise ValueError("Oversized auto-configuration metadata")
        return data.decode("utf-8").splitlines()
    except (BadZipFile, OSError, RuntimeError, ValueError, ZlibError):
        budget.complete = False
        return []


def _configuration_names(archive: ZipFile, entries: list[ZipInfo], budget: BytecodeBudget) -> set[str]:
    names = [line.split("#", 1)[0].strip() for line in _metadata_lines(entries, archive, _IMPORTS_RESOURCE, budget)]
    # The Spring Boot 2.x registry uses a Java properties value, commonly
    # split over several lines with backslash continuations.
    pending = []
    for line in _metadata_lines(entries, archive, _FACTORIES_RESOURCE, budget):
        line = line.strip()
        if not pending and line.startswith(("#", "!")):
            continue
        trailing_slashes = len(line) - len(line.rstrip("\\"))
        if trailing_slashes % 2:
            pending.append(line[:-1])
            continue
        pending.append(line)
        property_line = "".join(pending)
        match = re.fullmatch(re.escape(_FACTORIES_KEY) + r"\s*(?:[=:]|\s)\s*(.*)", property_line)
        if match:
            names.extend(item.strip() for item in match[1].split(","))
        pending.clear()
    valid = sorted({name for name in names if len(name) <= 512 and _BINARY_NAME.fullmatch(name)})
    if len(valid) > _MAX_CONFIGURATIONS:
        budget.complete = False
    return set(valid[:_MAX_CONFIGURATIONS])


def _mapped_paths(values: dict) -> tuple[str, ...] | None:
    path, value = values.get("path", ()), values.get("value", ())
    if (not isinstance(path, tuple) or not isinstance(value, tuple) or
            any(not isinstance(item, str) for item in (*path, *value)) or
            path and value and set(path) != set(value)):
        return None
    return tuple(dict.fromkeys(path or value)) or ("",)


def _explicit_mapping(annotations: dict) -> tuple[tuple[str, ...], tuple[str, ...]] | None:
    mappings = [(name, values) for name, values in annotations.items() if name in _MAPPINGS or name == _REQUEST_MAPPING]
    if len(mappings) != 1:
        return None
    mapping, values = mappings[0]
    paths = _mapped_paths(values)
    if paths is None:
        return None
    if mapping in _MAPPINGS:
        return (_MAPPINGS[mapping],), paths
    requested = values.get("method", ())
    if not isinstance(requested, tuple) or any(
        not isinstance(item, _EnumValue) or item.type_name != _REQUEST_METHOD for item in requested
    ):
        return None
    return tuple(sorted({item.name for item in requested if item.name in LIBRARY_HTTP_METHODS})), paths


def _combine_paths(base: str, local: str) -> str:
    base = "/" + base if base and not base.startswith("/") else base
    local = "/" + local if local and not local.startswith("/") else local
    return ((base.removesuffix("/") + local) if base and local else (base or local)) or "/"


def _routes(controller: _ClassFile, archive_name: str, budget: BytecodeBudget) -> list[dict]:
    if controller.access & (0x0200 | 0x0400 | 0x1000 | 0x2000) or not _CONTROLLERS.intersection(controller.annotations):
        return []
    prefix = _mapped_paths(controller.annotations.get(_REQUEST_MAPPING, {}))
    if prefix is None or controller.annotations.get(_REQUEST_MAPPING, {}).get("method"):
        return []
    result = {}
    class_name = controller.name.replace("/", ".")
    for access, name, _, annotations in controller.methods:
        if access & (0x0040 | 0x0400 | 0x1000):  # bridge, abstract, synthetic
            continue
        mapping = _explicit_mapping(annotations)
        if mapping is None or not mapping[0]:
            continue
        handler = f"{class_name}#{name}"
        if not is_library_handler(handler):
            continue
        methods, paths = mapping
        if len(prefix) * len(paths) * len(methods) > _MAX_CLASS_ROUTES:
            budget.complete = False
            continue
        for base in prefix:
            for local in paths:
                path = _combine_paths(base, local)
                if not is_library_route_path(path):
                    continue
                for method in methods:
                    result[method, path, handler] = {"method": method, "path": path, "handler": handler, "archive": archive_name}
                    if len(result) > min(_MAX_CLASS_ROUTES, budget.remaining_routes):
                        budget.complete = False
                        return list(result.values())[:min(_MAX_CLASS_ROUTES, budget.remaining_routes)]
    return list(result.values())


def _configured_controller_names(configuration: _ClassFile) -> set[str]:
    imports = configuration.annotations.get(_IMPORT, {}).get("value", ())
    declarations = [
        item.descriptor for item in imports if isinstance(item, _ClassValue)
    ] if isinstance(imports, tuple) else []
    for _, _, descriptor, annotations in configuration.methods:
        if _BEAN in annotations and descriptor.startswith("(") and ")" in descriptor:
            declarations.append(descriptor.rpartition(")")[2])
    return {
        descriptor[1:-1].replace("/", ".")
        for descriptor in declarations
        if descriptor.startswith("L") and descriptor.endswith(";") and _INTERNAL_NAME.fullmatch(descriptor[1:-1])
    }


def inspect_library_bytecode(
    archive: ZipFile, entries: list[ZipInfo], archive_name: str, budget: BytecodeBudget,
) -> tuple[list[dict], list[str]]:
    """Return static route candidates and in-archive auto-configuration entries."""
    configurations = _configuration_names(archive, entries, budget)
    counts = Counter(entry.filename for entry in entries)
    versioned = {match[1] for entry in entries if (match := _VERSIONED_CLASS.fullmatch(entry.filename))}
    verified = {}
    routes = []
    for entry in entries:
        internal_name = entry.filename.removesuffix(".class")
        if (entry.filename == internal_name or len(internal_name) > 512
                or entry.filename != entry.orig_filename or not _INTERNAL_NAME.fullmatch(internal_name)):
            continue
        if counts[entry.filename] != 1 or internal_name in versioned:
            budget.complete = False
            continue
        if not budget.remaining_bytes or not budget.remaining_classes:
            budget.complete = False
            break
        if not budget.take_class(entry.file_size):
            continue
        binary = internal_name.replace("/", ".")
        try:
            with archive.open(entry) as source:
                data = source.read(_MAX_CLASS_BYTES + 1)
            if len(data) > _MAX_CLASS_BYTES:
                raise ValueError("Oversized class file")
            if binary not in configurations and not any(marker in data for marker in _CONTROLLER_MARKERS):
                continue
            parsed = _ClassFile(data)
            if parsed.name != internal_name:
                raise ValueError("Class file and entry names differ")
        except (BadZipFile, OSError, RuntimeError, ValueError, ZlibError):
            budget.complete = False
            continue
        if binary in configurations:
            verified[binary] = _configured_controller_names(parsed)
        found = _routes(parsed, archive_name, budget)
        budget.remaining_routes -= len(found)
        routes.extend(found)

    configured_by = {}
    for name, controllers in verified.items():
        for controller in controllers:
            configured_by.setdefault(controller, []).append(name)
    for candidate in routes:
        controller = candidate["handler"].split("#", 1)[0]
        if controller in configured_by:
            candidate["auto_configurations"] = sorted(configured_by[controller])
    return sorted(routes, key=lambda route: (route["method"], route["path"], route["handler"])), sorted(verified)
