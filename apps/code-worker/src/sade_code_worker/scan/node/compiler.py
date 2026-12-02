"""Use an optional TypeChecker receipt only for the very same source AST in this scan."""
from collections import defaultdict
from hashlib import sha256
from pathlib import PurePosixPath

from sade_code_worker.scan.build_reports import BUILD_EVIDENCE_FILE, DEPLOY_PATH, MAX_INDEXED_REPORTS, _parse
from sade_code_worker.scan.node.engine.node_eval import FuncV
from sade_code_worker.scan.node.engine.node_index import FUNCTION_TYPES, line_of


def compiler_reports(snapshot):
    """Repository files cannot attest to a build. Bind GitHub CI receipts to the selected revision."""
    by_service = defaultdict(list)
    paths = sorted(path for path in snapshot.workflow_evidence_files if path.startswith(".sade-ci/")
                   and not DEPLOY_PATH.match(path) and path not in snapshot.blob_shas
                   and PurePosixPath(path).name == BUILD_EVIDENCE_FILE and path in snapshot.files)
    if len(paths) > MAX_INDEXED_REPORTS:
        return {}
    for path in paths:
        try:
            report = _parse(snapshot.files[path])
        except (ValueError, RecursionError):
            continue
        if (report["schema_version"] != 3 or "capture" in report or not report["build"].get("digest_kind")
                or report["source"]["repo"].lower() != snapshot.repo.lower()
                or report["source"]["commit"] != snapshot.commit):
            continue
        # Even another CI receipt without symbols can make the service build ambiguous.
        by_service[report["service"]].append(report.get("typescript_evidence"))
    selected = {}
    for service, receipts in by_service.items():
        if len(receipts) != 1:
            continue
        receipt = receipts[0]
        if (not isinstance(receipt, dict) or type(receipt.get("version")) is not int or receipt["version"] != 1
                or not isinstance(receipt.get("repo"), str) or receipt["repo"].lower() != snapshot.repo.lower()
                or receipt.get("commit") != snapshot.commit or not isinstance(receipt.get("workspace"), str)
                or not isinstance(receipt.get("typescript_version"), str) or not 0 < len(receipt["typescript_version"]) <= 64
                or not isinstance(receipt.get("calls"), list) or len(receipt["calls"]) > 1000):
            continue
        config = receipt.get("tsconfig")
        path = config.get("file") if isinstance(config, dict) else None
        if (isinstance(path, str) and set(config) == {"file", "sha256"} and path in snapshot.files
                and path not in snapshot.workflow_evidence_files
                and sha256(snapshot.files[path].encode()).hexdigest() == config.get("sha256")):
            selected[service] = receipt
    return selected


def _source_node(file, row, kinds):
    start, end = row.get("start_byte"), row.get("end_byte")
    if type(start) is not int or type(end) is not int or not 0 <= start < end <= len(file.src):
        return None
    node = file.root.named_descendant_for_byte_range(start, end - 1)
    while node is not None and node.start_byte >= start and node.end_byte <= end:
        if (node.type in kinds and node.start_byte == start and node.end_byte == end
                and type(row.get("line")) is int and line_of(node) == row["line"]):
            return node
        node = node.parent
    return None


class CompilerCalls:
    def __init__(self, adapter, services, reports, flow_issues):
        self.rows = {}
        self.applied = {}
        for directory, settings in services.items():
            receipt = reports.get(settings.name)
            if not receipt or receipt["workspace"] != directory or adapter.ix.package_of(receipt["tsconfig"]["file"]) != directory:
                continue
            if receipt.get("truncated") is True:
                flow_issues.append({"code": "TYPESCRIPT_EVIDENCE_TRUNCATED", "at": "/call_graph",
                                    "detail": f"TypeScript call evidence for {settings.name} "
                                              f"({receipt['tsconfig']['file']}) reached the CI report limit. "
                                              "Only the retained records are available."})
            for row in receipt["calls"]:
                if not isinstance(row, dict) or row.get("kind") != "implementation":
                    continue
                path = row.get("file")
                if not isinstance(path, str) or path not in adapter.ix.files or adapter.ix.package_of(path) != directory:
                    continue
                file = adapter.ix.files[path]
                if adapter.ix.manifest.get(path) != row.get("sha256"):
                    continue
                node = _source_node(file, row, {"call_expression"})
                if node is None or sha256(file.src[node.start_byte:node.end_byte]).hexdigest() != row.get("call_sha256"):
                    continue
                line_start = node.start_byte - node.start_point.column
                prefix = file.src[line_start:node.start_byte]
                if line_start == 0:
                    prefix = prefix.removeprefix(b"\xef\xbb\xbf")
                column = len(prefix.decode().encode("utf-16-le")) // 2
                if type(row.get("column_utf16")) is not int or row["column_utf16"] != column:
                    continue
                declaration, target = row.get("declaration"), row.get("implementation")
                if not all(self._exact_file(adapter.ix, ref) for ref in (declaration, target)):
                    continue
                dest = adapter.ix.files[target["file"]]
                fn = _source_node(dest, target, FUNCTION_TYPES)
                declared = _source_node(adapter.ix.files[declaration["file"]], declaration,
                                        FUNCTION_TYPES | {"function_signature", "method_signature", "call_signature",
                                                          "function_type"})
                signature = row.get("signature")
                if (fn is None or declared is None or fn.child_by_field_name("body") is None or not isinstance(signature, str)
                        or not 0 < len(signature) <= 1000):
                    continue
                name = fn.child_by_field_name("name")
                if name and name.text.decode() != target["name"]:
                    continue
                proof = {"kind": "typescript_compiler", "version": receipt["typescript_version"],
                         "tsconfig": receipt["tsconfig"], "workspace": directory, "signature": signature,
                         "call": {"file": path, "line": row["line"], "start_byte": row["start_byte"],
                                  "end_byte": row["end_byte"], "sha256": row["sha256"]},
                         "declaration": declaration, "implementation": target}
                key = (settings.name, path, node.start_byte, node.end_byte)
                # A contradictory receipt cannot replace a target with its last row.
                self.rows[key] = None if key in self.rows else (FuncV(fn, dest, {}, name=target["name"]), proof)

    @staticmethod
    def _exact_file(index, ref):
        if not isinstance(ref, dict) or not isinstance(ref.get("file"), str):
            return False
        required = {"file", "sha256", "workspace", "start_byte", "end_byte", "line", "name"}
        if not required <= ref.keys() <= required | {"package"}:
            return False
        path = ref["file"]
        if (path not in index.files or "node_modules" in PurePosixPath(path).parts
                or index.manifest.get(path) != ref.get("sha256")
                or index.package_of(path) != ref.get("workspace") or not isinstance(ref.get("name"), str)
                or not 0 < len(ref["name"]) <= 256):
            return False
        if "package" in ref:
            manifest = index.packages.get(ref["workspace"]) or {}
            if ref["package"] != {"name": manifest.get("name"), "version": manifest.get("version")}:
                return False
        return True

    def lookup(self, service, file, node):
        return self.rows.get((service, file, node.start_byte, node.end_byte))
