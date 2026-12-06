"""Shared IR (stage 4 of the code-worker refactor): framework adapters record facts, shared calculators join paths,
resolve values and link services. It runs in shadow mode only: the new path is computed and compared with the
existing output, which it never changes.

SADE_IR_SHADOW turns it on per adapter: a comma list of express, koa, nestjs, spring, or node (= express, koa, nestjs)
or all. Unset or empty: off, and no adapter records anything.
"""

import os

ADAPTERS = ("express", "koa", "nestjs", "spring")
_GROUPS = {"node": ("express", "koa", "nestjs"), "all": ADAPTERS}


def enabled_adapters() -> set[str]:
    found: set[str] = set()
    for item in os.environ.get("SADE_IR_SHADOW", "").replace(" ", "").lower().split(","):
        found.update(_GROUPS.get(item, (item,) if item in ADAPTERS else ()))
    return found


def enabled(*adapters: str) -> bool:
    return bool(enabled_adapters() & set(adapters))
