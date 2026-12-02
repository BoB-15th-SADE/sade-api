"""Build one Maven Spring Boot module and package the exact compiler and JAR evidence."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
import time
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from zipfile import ZIP_DEFLATED, ZipFile

from ci_scan import load_inputs, policy, scan_request
from sade_code_worker.scan.build_evidence import main as collect_jar


NS = {"m": "http://maven.apache.org/POM/4.0.0"}
FILE_LIMIT = 4 * 1024**2
TRANSFER_FAILURE = re.compile(r"(?:could not|failed to) transfer (?:artifact|metadata)", re.IGNORECASE)
TRANSIENT_HTTP_STATUS = re.compile(r"\b(?:HTTP\s+|status(?:\s+code)?\s*:\s*)(429|502|503|504)\b", re.IGNORECASE)


def pom_value(pom, path):
    return pom.findtext("/".join(f"m:{part}" for part in path.split("/")), None, NS)


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def resolved_jars(report):
    resolved = {}
    for line in report.read_text().splitlines():
        row = line.strip().partition(" -- module ")[0].split(":")
        if len(row) != 6 or row[2] != "jar" or row[4] not in ("compile", "runtime"):
            continue
        group, artifact, _, version, _, path = row
        file = Path(path.removesuffix(" (optional)"))
        if not file.is_absolute() or not file.is_file():
            raise ValueError(f"Resolved JAR is missing for {group}:{artifact}:{version}")
        gav = f"{group}:{artifact}:{version}"
        if gav in resolved and resolved[gav] != file:
            raise ValueError(f"Maven selected multiple JARs for {gav}")
        resolved[gav] = file
    return resolved


def reactor_projects(file):
    root = ET.parse(file).getroot()
    return [root] if root.tag.endswith("}project") else root.findall("m:project", NS)


def gav(project):
    return ":".join(pom_value(project, field) for field in ("groupId", "artifactId", "version"))


def reactor_dependency(project, binary, output, repository):
    group, artifact, version = gav(project).split(":")
    root = Path(pom_value(project, "build/sourceDirectory")).resolve()
    sources = sorted(root.rglob("*.java")) if root.is_relative_to(repository) else []
    result = {"binary": {"path": str(binary.resolve()), "sha256": sha256(binary)}}
    if sources:
        archive_path = output / f"{group}-{artifact}-{version}-sources.jar"
        with ZipFile(archive_path, "x", ZIP_DEFLATED) as archive:
            for source in sources:
                if not source.resolve().is_relative_to(root):
                    raise ValueError("Dependency source must be inside its Maven source directory")
                archive.write(source, source.relative_to(root))
            archive.writestr(f"META-INF/maven/{group}/{artifact}/pom.properties",
                             f"groupId={group}\nartifactId={artifact}\nversion={version}\n")
        result["sources"] = {"path": str(archive_path.resolve()), "sha256": sha256(archive_path)}
    return result


def service_name(project, module, requested):
    properties = module / "src/main/resources/application.properties"
    match = re.search(r"^\s*spring\.application\.name\s*[:=]\s*([^\s]+)", properties.read_text(), re.M
                      ) if properties.is_file() else None
    name = requested or (match[1] if match else pom_value(project, "artifactId"))
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", name):
        raise ValueError("Set the service input to the service name reported by CodeScan")
    return name


def prepare(work, repository, module, service, revision):
    projects = reactor_projects(work / "effective-pom.xml")
    selected = [project for project in projects
                if Path(pom_value(project, "build/sourceDirectory")).resolve() == module / "src/main/java"]
    if len(selected) != 1:
        raise ValueError("Expected one reactor project with standard module Java sources")
    project = selected[0]
    resolved = resolved_jars(work / "resolved-jars.txt")
    dependencies = {
        coordinate: reactor_dependency(dependency, resolved[coordinate], work, repository)
        for dependency in projects if (coordinate := gav(dependency)) in resolved and dependency is not project
    }

    approved = {}
    for directory, suffix in (("src/main/java", "*.java"), ("src/main/java", "*.kt"), ("src/main/kotlin", "*.kt")):
        for source in sorted((module / directory).rglob(suffix)):
            if not source.resolve().is_relative_to(module):
                raise ValueError("Approved source must be inside its Maven module")
            data = source.read_bytes()
            approved[source.relative_to(module).as_posix()] = {
                "source_sha256": hashlib.sha256(data).hexdigest(),
                "source_blob_hash": hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest(),
            }
    if not approved:
        raise ValueError("No module JVM sources were found")

    versions = (work / "maven-version.txt").read_text()
    jdk = re.search(r"^Java version: ([^,\s]+)", versions, re.M)
    maven = re.search(r"Apache Maven ([^\s]+)", versions)
    spring = next((pom_value(plugin, "version") for plugin in project.findall("m:build/m:plugins/m:plugin", NS)
                   if pom_value(plugin, "artifactId") == "spring-boot-maven-plugin"), None)
    if not jdk or not maven or not spring:
        raise ValueError("Could not determine the Java, Maven and Spring Boot versions")

    jar = Path(pom_value(project, "build/directory")) / (pom_value(project, "build/finalName") + ".jar")
    if not jar.resolve().is_relative_to(module):
        raise ValueError("Expected the packaged Maven JAR in the selected module")
    host = urlsplit(os.environ.get("GITHUB_SERVER_URL", "https://github.com")).netloc.lower()
    repo = os.environ["GITHUB_REPOSITORY"]
    approval = {
        "repo": repo,
        "branch": os.environ["GITHUB_REF_NAME"],
        "scan_root": None,
        "build": {"repository_id": f"{host}/{repo.lower()}", "commit": revision,
                  "module": module.relative_to(repository).as_posix(),
                  "build_id": f"{os.environ['GITHUB_RUN_ID']}-{os.environ['GITHUB_RUN_ATTEMPT']}",
                  "artifact_sha256": None},
        "source_manifest_scope": "module-jvm-main-v1",
        "approved_sources": approved,
        "approved_dependencies": dependencies,
        "toolchain": {"jdk": jdk[1], "spring_boot": spring, "build_tool": {"name": "maven", "version": maven[1]}},
    }
    (work / "approval.json").write_text(json.dumps(approval, separators=(",", ":")))
    (work / "resolved-gavs.json").write_text(json.dumps(sorted(resolved), separators=(",", ":")))

    return jar.resolve(), service_name(project, module, service)


def maven_runner(repository, module):
    wrapper = next((path for folder in (module, repository) if (path := folder / "mvnw").is_file()), None)
    command = ["sh", str(wrapper)] if wrapper else ["mvn"]
    cwd = wrapper.parent if wrapper else repository

    def run(*args, stdout=None):
        arguments = [*command, "-B", "-Dstyle.color=never", "-f", str(repository / "pom.xml"), *args]
        if stdout is not None:
            subprocess.run(arguments, cwd=cwd, stdout=stdout, check=True)
            return
        for delay in (5, 15, None):
            transient = None
            with subprocess.Popen(arguments, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  text=True, errors="replace") as process:
                for line in process.stdout:
                    print(line, end="", flush=True)
                    if "[ERROR]" in line and TRANSFER_FAILURE.search(line):
                        transient = TRANSIENT_HTTP_STATUS.search(line) or transient
                status = process.wait()
            if status == 0:
                return
            if transient is None or delay is None:
                reason = f"Maven dependency transfer returned HTTP {transient[1]} after three attempts" if transient else None
                raise subprocess.CalledProcessError(status, arguments, stderr=reason)
            print(f"Maven dependency transfer returned HTTP {transient[1]}; retrying in {delay}s", flush=True)
            time.sleep(delay)

    return run


@contextmanager
def capture_profile(repository, module, profile, install_missing):
    if not install_missing:
        yield
        return
    path = module / "pom.xml"
    original = path.read_bytes()
    project = ET.fromstring(original)
    parent_path, parent = path, project
    seen = set()
    while parent_path not in seen:
        seen.add(parent_path)
        if any(pom_value(item, "id") == profile for item in parent.findall("m:profiles/m:profile", NS)):
            yield
            return
        relative = pom_value(parent, "parent/relativePath")
        if parent.find("m:parent", NS) is None or relative == "":
            break
        parent_path = (parent_path.parent / (relative or "../pom.xml")).resolve()
        if parent_path.is_dir():
            parent_path /= "pom.xml"
        if not parent_path.is_relative_to(repository) or not parent_path.is_file():
            break
        parent_id = pom_value(parent, "parent/artifactId")
        parent = ET.parse(parent_path).getroot()
        if pom_value(parent, "artifactId") != parent_id:
            break
    if profile != "sade-ci" or project.tag != f"{{{NS['m']}}}project":
        raise ValueError("An automatic sade-ci profile requires a standard Maven POM")
    profiles = project.find("m:profiles", NS)
    if profiles is None:
        profiles = ET.SubElement(project, f"{{{NS['m']}}}profiles")
    template = ET.parse(Path(__file__).parent / "compiler/examples/maven-pom.xml").getroot()
    for item in template.iter():
        item.tag = f"{{{NS['m']}}}{item.tag}"
    profiles.append(template)
    ET.register_namespace("", NS["m"])
    try:
        path.write_bytes(ET.tostring(project, encoding="utf-8", xml_declaration=True))
        yield
    finally:
        path.write_bytes(original)


def collect_maven(repository, name, service, revision, profile, flatten, output, *, install_profile=False):
    module = (repository / name).resolve()
    if not module.is_relative_to(repository) or not (module / "pom.xml").is_file():
        raise ValueError("Select a Maven module in this repository")
    selection = module.relative_to(repository).as_posix()
    if not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", selection):
        raise ValueError("Expected a Maven module path without whitespace or control characters")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", profile):
        raise ValueError("Expected a Maven profile name")
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repository, text=True).strip()
    if head != revision:
        raise ValueError("Maven evidence must be produced from the selected source checkout")

    run = maven_runner(repository, module)
    with TemporaryDirectory(prefix="sade-maven-evidence-") as directory:
        work = Path(directory).resolve()
        goals = ["org.codehaus.mojo:flatten-maven-plugin:1.6.0:flatten",
                 "-DflattenMode=resolveCiFriendlies", "-DupdatePomFile=true"] if flatten else []
        run("-pl", selection, "-am", *goals, "-DskipTests", "clean", "install")
        with (work / "maven-version.txt").open("w") as versions:
            run("--version", stdout=versions)
        run("-pl", selection, "-am", "org.apache.maven.plugins:maven-help-plugin:3.5.1:effective-pom",
            f"-Doutput={work / 'effective-pom.xml'}")
        run("-pl", selection, "org.apache.maven.plugins:maven-dependency-plugin:3.7.1:list",
            "-DincludeScope=runtime", "-DoutputAbsoluteArtifactFilename=true",
            f"-DoutputFile={work / 'resolved-jars.txt'}")
        jar, service = prepare(work, repository, module, service, revision)
        approval, build = load_inputs(work / "approval.json")
        report = work / "compiler-symbols.tsv"
        allowlist = work / "approved.tsv"
        allowlist.write_text(policy(approval, report))
        with capture_profile(repository, module, profile, install_profile):
            run("-pl", selection, "-P" + profile, "clean", "package", "-Dmaven.test.skip=true",
                f"-Dsade.source.root={module}", f"-Dsade.approved.tsv={allowlist}", f"-Dsade.report.out={report}")
        if not report.is_file():
            raise ValueError("Maven did not produce a compiler report. Enable the SADE javac plugin in the Maven profile.")

        collected = work / "sade-build-evidence.json"
        collect_jar(["--jar", str(jar), "--service", service, "--revision", revision, "--out", str(collected)])
        evidence = json.loads(collected.read_text())
        packaged = [dep["sha256"] for dep in evidence["dependencies"]]
        if any(packaged.count(dep["binary"]["sha256"]) != 1 for dep in approval["approved_dependencies"].values()):
            raise ValueError("A packaged reactor JAR differs from the compiler dependency")
        build["artifact_sha256"] = evidence["build"]["sha256"]
        record = scan_request(approval, build, report, work / "resolved-gavs.json")
        if not any(item["kind"] == "compiler_symbols" for item in record["ci"]["manifest"]["payload"]["attachments"]):
            raise ValueError("Could not package the Maven compiler capture")
        encoded = (json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n").encode()
        if len(encoded) > FILE_LIMIT:
            raise ValueError("The packaged compiler input exceeds the artifact reader's 4 MiB limit")
        ci_input = output.with_name("sade-ci-input.json")
        ci_input.write_bytes(encoded)
        output.write_bytes(collected.read_bytes())
    return jar, service, ci_input
