import io
import shutil
import subprocess
from zipfile import ZipFile

import pytest

from sade_code_worker.scan.library_bytecode import BytecodeBudget, inspect_library_bytecode


_WEB = "org.springframework.web.bind.annotation"
_CONFIG = "org.springframework.context.annotation"
_ARCHIVE = "BOOT-INF/lib/shared-api-1.0.jar"
_IMPORTS = "META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports"


@pytest.fixture(scope="module")
def classes(tmp_path_factory):
    javac = shutil.which("javac")
    if javac is None or subprocess.run([javac, "-version"], capture_output=True).returncode:
        pytest.skip("JDK required for compiled Spring annotation fixtures")   # macOS ships a javac stub
    directory = tmp_path_factory.mktemp("library-bytecode")
    annotations = {
        f"{_WEB}.RestController": "",
        f"{_WEB}.GetMapping": "String[] value() default {}; String[] path() default {};",
        f"{_WEB}.RequestMapping": (
            "String[] value() default {}; String[] path() default {}; RequestMethod[] method() default {};"
        ),
        f"{_CONFIG}.Import": "Class<?>[] value();",
        f"{_CONFIG}.Bean": "",
    }
    java = {}
    for name, methods in annotations.items():
        package, _, type_name = name.rpartition(".")
        java[name] = (f"package {package}; import java.lang.annotation.*;"
                      f"@Retention(RetentionPolicy.RUNTIME) public @interface {type_name} {{{methods}}}")
    java[f"{_WEB}.RequestMethod"] = f"package {_WEB}; public enum RequestMethod {{ GET, POST, PUT }}"
    java["demo.LibController"] = f"""
        package demo;
        import {_WEB}.*;
        @RestController @RequestMapping(path="/library")
        public class LibController {{
            @GetMapping("/items/{{id}}") public String get() {{ return ""; }}
            @RequestMapping(path="items", method={{RequestMethod.POST, RequestMethod.PUT}})
            public void update() {{}}
            @RequestMapping("/method-not-specified") public void unknown() {{}}
            @GetMapping("/wildcard/**") public void wildcard() {{}}
            @GetMapping(path="/bad%2fpath") public void encoded() {{}}
            @GetMapping("/regex/{{id:[0-9]+}}") public void constrained() {{}}
        }}
    """
    java["demo.UnrelatedController"] = f"""
        package demo;
        import {_WEB}.*;
        @RestController @RequestMapping("/other/")
        public class UnrelatedController {{ @GetMapping public void get() {{}} }}
    """
    java["demo.ImportConfiguration"] = f"""
        package demo;
        import {_CONFIG}.Import;
        @Import(LibController.class)
        public class ImportConfiguration {{}}
    """
    java["demo.BeanConfiguration"] = f"""
        package demo;
        import {_CONFIG}.Bean;
        public class BeanConfiguration {{
            @Bean public LibController libController() {{ return new LibController(); }}
        }}
    """
    sources = []
    for name, contents in java.items():
        path = directory / "src" / (name.replace(".", "/") + ".java")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents, encoding="utf-8")
        sources.append(str(path))
    output = directory / "classes"
    subprocess.run([javac, "-d", str(output), *sources], check=True, capture_output=True, timeout=45)
    return {path.relative_to(output).as_posix(): path.read_bytes() for path in (output / "demo").glob("*.class")}


def _inspect(files, budget):
    payload = io.BytesIO()
    with ZipFile(payload, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    with ZipFile(payload) as archive:
        return inspect_library_bytecode(archive, archive.infolist(), _ARCHIVE, budget)


def test_bytecode_reads_literal_routes_and_links_auto_configuration(classes):
    files = {
        **classes,
        _IMPORTS: "# generated list\ndemo.ImportConfiguration\ndemo.AbsentConfiguration\n",
        "META-INF/spring.factories": (
            "org.springframework.boot.autoconfigure.EnableAutoConfiguration=\\\n"
            "  demo.BeanConfiguration\n"
        ),
    }
    budget = BytecodeBudget()
    routes, configs = _inspect(files, budget)
    assert budget.complete
    assert configs == ["demo.BeanConfiguration", "demo.ImportConfiguration"]
    assert {(route["method"], route["path"]) for route in routes} == {
        ("GET", "/library/items/{id}"), ("POST", "/library/items"), ("PUT", "/library/items"),
        ("GET", "/other/"),
    }
    for route in routes:
        assert route["archive"] == _ARCHIVE
        if route["handler"].startswith("demo.LibController#"):
            assert route["auto_configurations"] == configs
        else:
            assert "auto_configurations" not in route


def test_bytecode_keeps_valid_classes_after_bad_or_ambiguous_input(classes):
    files = {
        **classes,
        "demo/Truncated.class": b"\xca\xfe\xba\xbeLorg/springframework/web/bind/annotation/RestController;",
        "META-INF/versions/21/demo/LibController.class": classes["demo/LibController.class"],
    }
    budget = BytecodeBudget()
    routes, configs = _inspect(files, budget)
    assert not budget.complete
    assert not configs
    assert [route["path"] for route in routes] == ["/other/"]


def test_bytecode_respects_shared_size_and_route_limits(classes):
    budget = BytecodeBudget(remaining_classes=0)
    assert _inspect(classes, budget) == ([], [])
    assert not budget.complete

    budget = BytecodeBudget(remaining_routes=1)
    routes, _ = _inspect(classes, budget)
    assert len(routes) == 1
    assert budget.remaining_routes == 0
    assert not budget.complete
