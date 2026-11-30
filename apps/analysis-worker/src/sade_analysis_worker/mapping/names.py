"""Service names across sources (mapping_rules.md chapter 2)."""

from typing import Any, Iterable, Mapping

SOURCE_ORDER = ("code", "spec", "log")


class ServiceNames:
    """Groups names that mean the same service: equal as written, or equal after `service_aliases`.

    Nothing is guessed: case and suffixes like `-service` are kept. The display name of a group is
    the code name, else the spec name, else the log name (alphabetical within one source).
    """

    def __init__(self, settings: Mapping[str, Any]):
        self._alias = {a["alias"]: a["service"] for a in settings.get("service_aliases") or []}
        self._seen: dict[str, dict[str, set[str]]] = {}

    def group(self, name: str) -> str:
        return self._alias.get(name, name)

    def add(self, name: str, source: str) -> None:
        self._seen.setdefault(self.group(name), {s: set() for s in SOURCE_ORDER})[source].add(name)

    def add_all(self, names: Iterable[str], source: str) -> None:
        for name in names:
            self.add(name, source)

    def display(self, name: str) -> str:
        """Result service name for any name in a group."""
        seen = self._seen.get(self.group(name))
        if not seen:
            return self.group(name)
        for source in SOURCE_ORDER:
            if seen[source]:
                return sorted(seen[source])[0]
        return self.group(name)

    def has(self, name: str, source: str) -> bool:
        seen = self._seen.get(self.group(name))
        return bool(seen and seen[source])

    def written(self, name: str, source: str) -> bool:
        """Was this exact name written by that source (not only another name of its group)?"""
        seen = self._seen.get(self.group(name))
        return bool(seen and name in seen[source])

    def known(self, name: str) -> bool:
        return self.group(name) in self._seen

    def all_display(self) -> list[str]:
        return sorted({self.display(group) for group in self._seen})

    def sources(self, name: str) -> dict[str, bool]:
        return {source: self.has(name, source) for source in SOURCE_ORDER}
