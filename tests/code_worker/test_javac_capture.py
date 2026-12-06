"""Exercise the real javac plugin around annotation processing."""

import json
import re
import shutil
import subprocess
from hashlib import sha1, sha256
from pathlib import Path

import pytest

from sade_common.ci_capture import package_compiler_capture
from sade_common.ci_symbols import MODULE_SOURCE_SCOPE


COMPILER = Path(__file__).resolve().parents[2] / "deploy/integrations/spring/compiler/src/main"
EXPORTS = [f"--add-exports=jdk.compiler/com.sun.tools.javac.{part}=ALL-UNNAMED"
           for part in ("api", "processing", "tree", "util")]
PROCESSOR = """
import com.sun.tools.javac.api.JavacTrees;
import com.sun.tools.javac.processing.JavacProcessingEnvironment;
import com.sun.tools.javac.tree.JCTree.JCClassDecl;
import com.sun.tools.javac.tree.JCTree.JCMethodDecl;
import com.sun.tools.javac.tree.TreeMaker;
import com.sun.tools.javac.util.List;
import com.sun.tools.javac.util.Names;
import javax.annotation.processing.*;
import javax.lang.model.element.TypeElement;
import java.util.Set;

@SupportedAnnotationTypes("*")
@SupportedOptions("removeSourceCall")
public class RewriteCalls extends AbstractProcessor {
    @Override
    public javax.lang.model.SourceVersion getSupportedSourceVersion() {
        return javax.lang.model.SourceVersion.latestSupported();
    }

    @Override
    public boolean process(Set<? extends TypeElement> annotations, RoundEnvironment round) {
        var context = ((JavacProcessingEnvironment) processingEnv).getContext();
        var trees = JavacTrees.instance(processingEnv);
        var names = Names.instance(context);
        for (var root : round.getRootElements()) {
            if (!(trees.getTree(root) instanceof JCClassDecl clazz) || !clazz.name.contentEquals("Example")) continue;
            for (var child : clazz.defs) {
                if (!(child instanceof JCMethodDecl method) || !method.name.contentEquals("work")) continue;
                if (processingEnv.getOptions().containsKey("removeSourceCall")) {
                    method.body.stats = List.of(method.body.stats.head);
                    continue;
                }
                var maker = TreeMaker.instance(context).at(method.body.stats.head.pos);
                var generated = maker.Exec(maker.Apply(List.nil(), maker.Select(
                    maker.Ident(method.params.head.name), names.fromString("generated")), List.nil()));
                method.body.stats = method.body.stats.prepend(generated);
            }
        }
        return false;
    }
}
"""


@pytest.fixture(scope="module")
def javac_tools(tmp_path_factory):
    javac = shutil.which("javac")
    version = subprocess.run([javac, "-version"], capture_output=True, text=True) if javac else None
    major = re.search(r"\bjavac (\d+)", version.stdout + version.stderr) if version and not version.returncode else None
    if not major or int(major[1]) < 21:
        pytest.skip("The javac plugin requires JDK 21 or later")
    root = tmp_path_factory.mktemp("javac-tools")
    classes = root / "classes"
    processor = root / "RewriteCalls.java"
    processor.write_text(PROCESSOR)
    subprocess.run([javac, *EXPORTS, "-d", str(classes), str(processor),
                    str(COMPILER / "java/example/sade/ci/Plugin.java")], check=True, capture_output=True, text=True)
    service = classes / "META-INF/services/com.sun.source.util.Plugin"
    service.parent.mkdir(parents=True)
    service.write_bytes((COMPILER / "resources/META-INF/services/com.sun.source.util.Plugin").read_bytes())
    return javac, classes


@pytest.mark.parametrize("remove_source_call", [False, True])
def test_javac_counts_only_original_calls_in_coverage(tmp_path, javac_tools, remove_source_call):
    javac, classes = javac_tools
    source = tmp_path / "Example.java"
    source.write_text("""class Example {
    void work(Example target) {
        target.kept();
        target.original();
    }
    void kept() {}
    void original() {}
    void generated() {}
}
""")
    data = source.read_bytes()
    digest = sha256(data).hexdigest()
    allowlist, report = tmp_path / "approved.tsv", tmp_path / "capture.tsv"
    allowlist.write_text(f"{source.name}\t{digest}\n")
    options = ["-AremoveSourceCall"] if remove_source_call else []
    subprocess.run([javac, *(f"-J{flag}" for flag in EXPORTS), "-processorpath", str(classes),
                    "-processor", "RewriteCalls", *options,
                    f"-Xplugin:SadeCiSymbols {tmp_path} {allowlist} {report} {MODULE_SOURCE_SCOPE}",
                    "-d", str(tmp_path / "out"), str(source)], check=True, capture_output=True, text=True)
    manifest, symbols = package_compiler_capture(
        build={"module": "."}, toolchain={}, source_manifest_sha256=digest,
        approved_sources={source.name: {"source_sha256": digest,
                                       "source_blob_hash": sha1(f"blob {len(data)}\0".encode() + data).hexdigest()}},
        raw_report=report.read_bytes(), resolved_gavs=set(), approved_dependencies=[], approved_attachments={},
        source_manifest_scope=MODULE_SOURCE_SCOPE, symbol_ref="test:symbols",
    )
    assert {row["declaration"]["signature"] for row in json.loads(symbols)["calls"]} == (
        {"kept():void"} if remove_source_call else {"kept():void", "original():void"})
    has_missing_call = f"U\t{source.name}" in report.read_text().splitlines()
    assert has_missing_call is remove_source_call
    assert manifest["payload"]["coverage"] == ("partial" if remove_source_call else "complete")
