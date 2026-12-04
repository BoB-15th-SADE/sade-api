"""OpenAPI definition names come from per-table name counts made once, not from walking every class for every name.

The names must stay what the walk gave (a unique simple name, else the package-qualified name, with the module when
two modules declare the same type, hex-encoded when it is not ASCII), and naming every definition of a large scan must
not walk the class table once per class: that cost the square of the class count (a Kotlin repository with about two
thousand classes took three times as long once top-level functions got holder classes)."""

import re

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.spring_boot import analyzer, java_mapping
from sade_code_worker.scan.spring_boot.java_mapping import (
    DefinitionNames, JavaClass, _definition_base, _definition_candidates, _openapi_constraints,
)


def _walked_base(clazz, classes):
    """The definition base as it was computed before the counts: two walks over the class table."""
    if (sum(item.name == clazz.name for item in classes.values()) == 1
            and re.fullmatch(r"[A-Za-z0-9_]+", clazz.name)):
        return clazz.name
    qualified = ".".join(filter(None, (clazz.package, clazz.qualified_name)))
    value = qualified
    if sum(".".join(filter(None, (item.package, item.qualified_name))) == qualified
           for item in classes.values()) > 1:
        value = clazz.module + "." + qualified
    if not re.fullmatch(r"[A-Za-z0-9_./-]+", value):
        return f"java-{value.encode('utf-8').hex()}"
    return re.sub(r"[^A-Za-z0-9_]+", "_", value).strip("_")


def _class(module, package, qualified_name):
    return JavaClass(module, qualified_name.rsplit(".", 1)[-1], f"{module}/{qualified_name}.kt", 1, b"", [],
                     package=package, qualified_name=qualified_name)


def _table():
    classes = [
        _class("api", "x", "Unique"),
        _class("api", "x", "Dto"), _class("api", "y", "Dto"),               # simple name shared: qualified
        _class("api", "x", "Outer.Dto"),                                    # nested, same simple name
        _class("api", "z", "Same"), _class("worker", "z", "Same"),          # same type in two modules
        _class("api", "", "NoPackage"), _class("worker", "", "NoPackage"),
        _class("api", "x", "Página"), _class("api", "y", "Página"),         # not ASCII: encoded
        _class("api", "x", "ÜberOnly"),
        _class("api", "x", "Page"), _class("api", "x", "Page_Holder"),      # a base that prefixes another
    ]
    return {(clazz.module, ".".join(filter(None, (clazz.package, clazz.qualified_name)))): clazz for clazz in classes}


def test_counted_names_match_the_walked_names():
    classes = _table()
    names = DefinitionNames.of(classes)
    for clazz in classes.values():
        expected = _walked_base(clazz, classes)
        assert _definition_base(clazz, classes, names) == expected
        assert _definition_base(clazz, classes) == expected


def test_candidates_keep_class_order_and_generic_suffixes():
    classes = _table()
    definitions = {"Page": {}, "Page_Holder": {}, "Page_String": {}, "x_Dto": {}, "Unique": {}, "Missing": {}}
    walked = {name: [clazz for clazz in classes.values()
                     if name == _walked_base(clazz, classes) or name.startswith(_walked_base(clazz, classes) + "_")]
              for name in definitions}
    assert _definition_candidates(classes, definitions) == walked
    assert [clazz.qualified_name for clazz in walked["Page_Holder"]] == ["Page", "Page_Holder"]


def test_naming_all_definitions_counts_the_table_once(monkeypatch):
    classes = _table()
    definitions = {_walked_base(clazz, classes): {} for clazz in classes.values()}
    counted = []
    original = DefinitionNames.of
    monkeypatch.setattr(java_mapping.DefinitionNames, "of",
                        classmethod(lambda cls, table: counted.append(1) or original(table)))
    _openapi_constraints(classes, definitions)
    assert len(counted) == 1


def _many_dtos(count):
    dtos = "\n".join(f"data class Dto{i}(val id: String, val next: Dto{(i + 1) % count}?)" for i in range(count))
    handlers = "\n".join(f'    @PostMapping("/d{i}") fun d{i}(@RequestBody r: Dto{i}): Dto{i} = r' for i in range(count))
    helpers = "\n".join(f"fun helper{i}(value: String) = value" for i in range(count))  # top-level: holder classes
    return {"build.gradle.kts": 'dependencies { implementation("org.springframework.boot:spring-boot-starter-web") }',
            "src/main/kotlin/t/Dtos.kt": "package t\n" + dtos + "\n",
            "src/main/kotlin/t/Helpers.kt": "package t\n" + helpers + "\n",
            "src/main/kotlin/t/C.kt": "package t\nimport org.springframework.web.bind.annotation.*\n"
                                      "@RestController\nclass C {\n" + handlers + "\n}\n"}


def _definition_base_calls(monkeypatch, count):
    calls = []
    original = java_mapping._definition_base

    def counting(*args, **kwargs):
        calls.append(1)
        return original(*args, **kwargs)

    monkeypatch.setattr(java_mapping, "_definition_base", counting)
    monkeypatch.setattr(analyzer, "_definition_base", counting, raising=False)
    artifacts = scan_snapshot(SourceSnapshot("local/demo", "https://example.invalid/demo", "a" * 40, None,
                                             _many_dtos(count)), "demo")
    spec = next(value for name, value in artifacts.items() if name.startswith("OpenAPI/"))
    assert {f"Dto{i}" for i in range(count)} <= set(spec["components"]["schemas"])
    return len(calls)


def test_naming_a_scan_grows_with_the_class_count_not_its_square(monkeypatch):
    """Twice the DTOs, holders and APIs: about twice the naming, not four times (each definition used to name every
    class, and each naming walked every class again)."""
    small = _definition_base_calls(monkeypatch, 20)
    large = _definition_base_calls(monkeypatch, 40)
    assert large <= 2.5 * small
    assert large <= 10 * 40
