"""Choose a supported collector and build the selected application modules."""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "libs/sade-common/src"))
from sade_common.ci_maven import MODULE_PATH, _modules, _projects, needs_flatten


def plan(root, module, tool):
    if not MODULE_PATH.fullmatch(module) or ".." in PurePosixPath(module).parts:
        raise ValueError("Set module to a repository-relative directory")
    selected = (root / module).resolve()
    if not selected.is_relative_to(root):
        raise ValueError("The build module must be inside the source checkout")
    tracked = set(subprocess.check_output(["git", "ls-files", "-z"], cwd=root, text=True).rstrip("\0").split("\0"))
    maven = "pom.xml" in tracked and (PurePosixPath(module) / "pom.xml").as_posix() in tracked
    npm = all((PurePosixPath(module) / name).as_posix() in tracked for name in ("package.json", "package-lock.json"))
    if tool == "auto":
        if maven == npm:
            raise ValueError("Choose a Spring Boot Maven or npm module using the module and build-tool inputs")
        tool = "maven" if maven else "npm"
    if tool == "npm" and npm:
        return {"tool": "npm", "modules": [module]}
    if tool != "maven" or not maven:
        raise ValueError("The selected module does not match a supported build tool")

    def read_pom(relative):
        path = (root / relative).resolve()
        if not path.is_relative_to(root):
            raise ValueError("POM files must be inside the source checkout")
        return path.read_bytes()

    projects = _projects(tracked, read_pom)
    modules = _modules(tracked, projects, selected=module)
    return {"tool": "maven", "modules": [item.path for item in modules],
            "java": max(item.java for item in modules), "flatten": needs_flatten(projects)}


def build(env, directory, build_plan):
    root = Path.cwd().resolve()
    if build_plan["tool"] == "maven":
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "spring"))
        from maven_evidence import collect_maven

        modules = build_plan["modules"]
        allow_partial = env.get("SADE_ALLOW_PARTIAL") == "true"
        failures = []
        jar = None
        for module in modules:
            with tempfile.TemporaryDirectory(prefix="sade-module-", dir=directory.parent) as temporary:
                report = Path(temporary) / "sade-build-evidence.json"
                compiler = report.with_name("sade-ci-input.json")
                try:
                    jar, _, _ = collect_maven(root, module, env.get("SERVICE", ""), env["GITHUB_SHA"], "sade-ci",
                                              build_plan["flatten"], report, install_profile=True)
                    if not report.is_file() or not compiler.is_file():
                        raise ValueError("The module did not produce both JAR and compiler evidence")
                except (OSError, ValueError, subprocess.CalledProcessError) as exc:
                    if not allow_partial:
                        raise
                    reason = "Evidence collection failed"
                    if isinstance(exc, subprocess.CalledProcessError):
                        reason = exc.stderr or f"Maven command exited with code {exc.returncode}"
                    failures.append((module, reason))
                    print(f"{module}: {exc}", file=sys.stderr, flush=True)
                    continue
                target = directory / module
                target.mkdir(parents=True, exist_ok=True)
                report.replace(target / report.name)
                compiler.replace(target / compiler.name)
        if failures:
            succeeded = len(modules) - len(failures)
            with Path(env["GITHUB_STEP_SUMMARY"]).open("a") as summary:
                print(f"### SADE Maven evidence\nCollected evidence for {succeeded} of {len(modules)} modules.", file=summary)
                for module, reason in failures:
                    print(f"- {module}: {reason}. See the Maven output in the collection step.", file=summary)
            if not succeeded:
                raise ValueError("No Maven modules produced build evidence")
        return jar if len(modules) == 1 else None

    from action import collect

    module = root / build_plan["modules"][0]
    package = json.loads((module / "package.json").read_text())
    service = env.get("SERVICE") or package["name"].rsplit("/", 1)[-1]
    subprocess.run(["npm", "ci"], cwd=module, check=True)
    subprocess.run(["npm", "run", "build", "--if-present"], cwd=module, check=True)
    with tempfile.TemporaryDirectory(prefix="sade-npm-") as target:
        subprocess.run(["npm", "pack", "--ignore-scripts", "--pack-destination", target], cwd=module, check=True)
        packages = list(Path(target).glob("*.tgz"))
        if len(packages) != 1:
            raise ValueError("Expected npm to produce one package from the selected module")
        collect({**env, "ARTIFACT_FILE": str(packages[0]), "SERVICE": service}, directory)


if __name__ == "__main__":
    try:
        result = plan(Path.cwd().resolve(), os.environ["MODULE"], os.environ["BUILD_TOOL"])
        with Path(os.environ["GITHUB_OUTPUT"]).open("a") as stream:
            print(f"tool={result['tool']}\njava={result.get('java', '')}\nplan={json.dumps(result)}", file=stream)
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
