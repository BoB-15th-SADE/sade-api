"""The CI proof packages a build report and compares it with the same source scan."""

import importlib.util
from hashlib import sha256
from pathlib import Path


def test_kotlin_proof_keeps_source_and_compiler_scans_separate(tmp_path, monkeypatch):
    path = Path(__file__).parent / "fixtures/kotlin_scan_proof/run_proof.py"
    spec = importlib.util.spec_from_file_location("kotlin_scan_proof", path)
    proof = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(proof)
    source = (proof.FIXTURE / proof.SOURCE).read_text()
    lines = source.splitlines()
    local_line = next(i for i, line in enumerate(lines, 1) if "val client" in line)
    call_line = next(i for i, line in enumerate(lines, 1) if "client.send" in line)
    digest = sha256(source.encode()).hexdigest()

    def compiled(command, **kwargs):
        options = {part.partition("=")[0]: part.partition("=")[2]
                   for part in command if part.startswith("-Psade")}
        report = Path(options["-PsadeKotlinReport"])
        report.write_text("\n".join([
            "sade-kotlin-symbols-v2", f"F\t{proof.SOURCE}\t{digest}",
            "\t".join(["T", str(proof.SOURCE), str(local_line),
                       str(lines[local_line - 1].index("client =") + 1), digest,
                       "client", "demo.EmailClient"]),
            "\t".join(["C", str(proof.SOURCE), str(call_line),
                       str(lines[call_line - 1].index("client.send") + 1), digest,
                       "demo.EmailClient", "demo.EmailClient", "send(java.lang.String):void", "module"]),
        ]) + "\n")
        Path(options["-PsadeResolvedGavs"]).write_text("[]\n")

    monkeypatch.setattr(proof.subprocess, "run", compiled)
    plugin = tmp_path / "plugin.jar"
    plugin.write_bytes(b"fixture")
    result = proof.run(plugin, "a" * 40, tmp_path / "proof")
    assert result["source_only"]["api_recall"] == result["build_enriched"]["api_recall"] == 1
    assert result["source_only"]["call_recall"] == 0.5
    assert result["build_enriched"]["call_recall"] == 1
    assert result["build_enriched"]["call_precision"] == 1
    assert (tmp_path / "proof/sade-ci-input.json").is_file()
