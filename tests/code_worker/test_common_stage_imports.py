"""Stage 2 of the shared-IR refactor: the language-independent stages do not depend on the Spring analyzer.

Every import of sade_code_worker.scan.spring_boot from a module outside it is listed here by kind. The common stages
(the shared model, API matching, artifact building, build reports, library routes, API history, the
gateway route map, the shared IR and its calculators, and the Node.js / PHP analyzers' result type) import none; what
is left is the Spring dispatch itself, the language layer handing the Spring adapter's readers to common stages, and
helpers the PHP analyzer and the config repository borrow. A new import fails this test.
"""

import ast
from pathlib import Path

import sade_code_worker

ROOT = Path(sade_code_worker.__file__).parent
SPRING = "sade_code_worker.scan.spring_boot"
COMMON = ("scan/model.py", "scan/api_matching.py", "scan/artifact_builder.py",
          "scan/build_reports.py", "scan/library_routes.py", "scan/node/__init__.py", "scan/php/__init__.py",
          "scan/api_provenance.py", "scan/routing/gateway_routes.py", "scan/routing/__init__.py")

ALLOWED = {
    # Spring dispatch: the scan entry points call the Spring analyzer and its Spring-only artifact steps
    ("scan/__init__.py", "analyzer"), ("scan/__init__.py", "ci_enrichment"), ("scan/__init__.py", "code_declarations"),
    ("scan/__init__.py", "spring_config"), ("scan/languages.py", "analyzer"), ("scan/languages.py", "ci_enrichment"),
    ("scan/languages.py", "code_declarations"), ("scan/languages.py", "spring_config"),
    # the language layer hands the Spring adapter's readers to common stages: Java / Kotlin route identity for API
    # history, and Spring Cloud Gateway route declarations read from code
    ("scan/languages.py", "history"), ("scan/languages.py", "gateway_dsl"),
    # helpers the PHP analyzer and the config repository borrow
    ("scan/php/plain.py", "jdbc_access"), ("scan/php/privacy.py", "privacy_flows"),
    # the FastAPI analyzer reads SQL text with the same statement reader
    ("scan/python/__init__.py", "sql_statements"),
    # its privacy engine shares the person-type reader with PHP, and the SQL statement reader
    ("scan/python/privacy.py", "privacy_flows"), ("scan/python/privacy.py", "sql_statements"),
    ("config_repository.py", "spring_config"),
}


def _common(name: str) -> bool:
    return name in COMMON or name.startswith("scan/ir/")


def _spring_imports() -> set[tuple[str, str]]:
    found = set()
    for path in ROOT.rglob("*.py"):
        name = path.relative_to(ROOT).as_posix()
        if name.startswith("scan/spring_boot/"):
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            modules = [node.module or ""] if isinstance(node, ast.ImportFrom) else \
                [alias.name for alias in node.names] if isinstance(node, ast.Import) else []
            for module in modules:
                if module == SPRING and isinstance(node, ast.ImportFrom):
                    found |= {(name, alias.name) for alias in node.names}
                elif module.startswith(SPRING + "."):
                    found.add((name, module[len(SPRING) + 1:].split(".")[0]))
    return found


def test_common_stages_import_nothing_from_spring_boot():
    assert sorted(item for item in _spring_imports() if _common(item[0])) == []


def test_every_other_spring_boot_import_is_a_listed_kind():
    assert _spring_imports() == ALLOWED
