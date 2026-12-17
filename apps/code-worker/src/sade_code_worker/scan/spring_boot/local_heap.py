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

    def fork(self):
        return LocalHeap(self.sites.copy(), self.slots.copy(), self.types.copy())

    def allocate(self, name, site, declared):
        for old in [n for n, previous in self.sites.items() if previous == site]:
            self.sites.pop(old, None)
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
        return cls(sites, slots, {s: first.types[s] for s in known})
