"""Finding result APIs from code_flow edges, and what sensitive labels they carry (mapping_rules.md chapter 9)."""

from typing import Any, Iterable, Mapping

from sade_common.paths import make_path_key

from .model import Json
from .paths import code_path_key


class ApiIndex:
    """Looks up result APIs by the (method, path) code_flow writes in `entry_api` / `target_api`.

    That path is the service's Inventory path (no context path), but a caller's `http_call` path may
    carry it, so the raw code path, the customer spec path and the full path are all accepted.
    """

    def __init__(self, entries: Iterable[Any], apis: list[Json]):
        self.apis = {api["sade.api_key"]: api for api in apis}
        self._paths: dict[tuple[str, str], list[tuple[str, set[str]]]] = {}
        self._next_paths: dict[tuple[str, str, str], set[str]] = {}
        self._unknown_methods = set()
        for entry in entries:
            keys = {entry.path_key}
            if entry.code:
                for ref in entry.codes:
                    if "next_route" in ref.api["code"]:
                        if ref.api["code"]["next_route"].get("method_resolved") is False:
                            self._unknown_methods.add(entry.key)
                        for path in (ref.api["path"], ref.full_path):
                            self._next_paths.setdefault((entry.group, entry.method, path), set()).add(entry.key)
                    keys |= {code_path_key(ref.api["path"], ref.api), code_path_key(ref.full_path, ref.api)}
            if entry.spec:
                keys |= {make_path_key(entry.spec.path, "declared"), make_path_key(entry.spec.full_path, "declared")}
            self._paths.setdefault((entry.group, entry.method), []).append((entry.key, keys))

    def find(self, group: str, api: Mapping[str, Any] | None) -> str | None:
        """api_key for {method, path} in this service group, None if missing or not one API."""
        if not api or not api.get("method") or not api.get("path"):
            return None
        method, key = api["method"].upper(), make_path_key(api["path"], "declared")
        exact = self._next_paths.get((group, method, api["path"]))
        if exact and len(exact) == 1:
            return next(iter(exact))
        for wanted in (method, "*"):
            found = sorted({k for k, keys in self._paths.get((group, wanted), [])
                            if key in keys and (wanted == method or k not in self._unknown_methods)})
            if len(found) == 1:
                return found[0]
            if found:
                return None
        return None

    def keys_of(self, group: str) -> list[tuple[str, str, str]]:
        """(api_key, method, path_key) of every API of a service group."""
        return sorted((k, m, self.apis[k]["sade.path_key"]) for (g, m), items in self._paths.items() if g == group for k, _ in items)

    def labels(self, api_key: str | None, direction: str) -> set[str]:
        api = self.apis.get(api_key) if api_key else None
        if not api:
            return set()
        return {label for f in api["sade.fields"] if f["direction"] == direction for label in f["sensitive"]["labels"]}
