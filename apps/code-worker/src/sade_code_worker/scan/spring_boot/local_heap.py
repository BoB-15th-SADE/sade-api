"""Frame-local allocation sites and immutable field snapshots.

The frame still carries flattened traces for whole-object sinks. A lookup may
use a slot only while it is known on every incoming path, including clean writes.
An absent slot means fall back to the conservative flattened value.
"""
from dataclasses import dataclass, field


@dataclass
class LocalHeap:
    sites: dict[str, int] = field(default_factory=dict)
    slots: dict[tuple[int, str], tuple] = field(default_factory=dict)
    types: dict[int, str] = field(default_factory=dict)

    # Distinguish a field, a map key and a list index, even on the same allocation.
    # None in the target set denotes a path without a proven local reference.
    links: dict[tuple[int, str, str | int | None], frozenset[int | None]] = field(default_factory=dict)
    lengths: dict[int, int] = field(default_factory=dict)

    def fork(self):
        return LocalHeap(self.sites.copy(), self.slots.copy(), self.types.copy(),
                         self.links.copy(), self.lengths.copy())

    def link(self, site, kind, key, targets):
        slot = site, kind, key
        if key is None:
            # A non-literal key might match an existing entry.
            targets = self.links.get(slot, frozenset()) | targets | {None}
        if targets - {None}:
            self.links[slot] = targets
        else:
            self.links.pop(slot, None)

    def targets(self, site, kind, key):
        if key is None:
            return frozenset({None}).union(*(v for (s, k, _), v in self.links.items()
                                             if s == site and k == kind))
        return self.links.get((site, kind, key), frozenset()) | self.links.get((site, kind, None), frozenset())

    def shift(self, site, index, delta):
        """Move references along with their enclosing list, or forget only their positions."""
        entries = {k: self.links.pop(k) for k in list(self.links) if k[:2] == (site, "index")}
        for (_, _, key), value in entries.items():
            if key is None or index is None:
                self.link(site, "index", None, value)
            elif delta >= 0 or key != index:
                self.link(site, "index", key + delta if key >= index else key, value)
        if index is None:
            self.lengths.pop(site, None)
        elif site in self.lengths:
            self.lengths[site] += delta

    def reachable(self, roots):
        """Only objects reachable through the escaping arguments can be affected."""
        edges = {}
        for (parent, _, _), children in self.links.items():
            edges.setdefault(parent, set()).update(children - {None})
        pending = set(roots) - {None}
        seen = set()
        while pending:
            site = pending.pop()
            seen.add(site)
            pending.update(edges.get(site, set()) - seen)
        return seen

    def reorder(self, site, reverse=False):
        size = self.lengths.get(site)
        if reverse and size is not None:
            self.links = {(s, kind, size - i - 1 if s == site and kind == "index" and i is not None else i): refs
                          for (s, kind, i), refs in self.links.items()}
        else:
            self.shift(site, None, 0)

    def allocate(self, name, site, declared):
        for old in [n for n, previous in self.sites.items() if previous == site]:
            self.sites.pop(old, None)
        if site in self.types:
            self.lengths.pop(site, None)
            self.links = {k: (v - {site}) | {None} if site in v else v
                          for k, v in self.links.items() if k[0] != site}
        self.sites[name] = site
        self.types[site] = declared
        # Re-entering an allocation in a loop creates a fresh object.
        self.slots = {k: v for k, v in self.slots.items() if k[0] != site}

    def bind(self, name, source):
        if source in self.sites:
            self.sites[name] = self.sites[source]
        else:
            self.sites.pop(name, None)

    def aliases(self, name):
        if name not in self.sites:
            return [name]
        return [other for other, site in self.sites.items() if site == self.sites[name]]

    def write(self, name, key, traces):
        self.slots[self.sites[name], key] = traces

    def read(self, name, key, fallback):
        return self.slots.get((self.sites.get(name), key), fallback)

    @classmethod
    def join(cls, heaps, merge):
        first = heaps[0]
        sites = {n: s for n, s in first.sites.items() if all(h.sites.get(n) == s for h in heaps)}
        known = set(sites.values())
        slots = {k: merge(*(h.slots[k] for h in heaps)) for k in first.slots
                 if k[0] in known and all(k in h.slots for h in heaps)}
        # A conditional write is a possible alias, never a definite replacement.
        links = {k: frozenset().union(*(h.links.get(k, frozenset({None})) for h in heaps))
                 for k in set().union(*(h.links for h in heaps)) if k[0] in known}
        lengths = {s: size for s, size in first.lengths.items() if s in known and
                   all(h.lengths.get(s) == size for h in heaps)}
        return cls(sites, slots, {s: first.types[s] for s in known}, links, lengths)
