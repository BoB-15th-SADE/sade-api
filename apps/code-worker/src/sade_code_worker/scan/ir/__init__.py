"""Shared IR (stage 4 of the code-worker refactor): framework adapters record facts, shared calculators join paths,
resolve values and link services. It runs in shadow mode only: the new path is computed and compared with the
existing output, which it never changes.

SADE_IR_SHADOW turns it on per adapter: a comma list of express, koa, nestjs, fastify, nextjs, spring, laravel, symfony,
slim, or node (= the five Node.js ones), php (= laravel, symfony, slim) or all. Unset or empty: off, and no adapter records anything.
"""

import os
from contextvars import ContextVar

# The Spring analyzer's recorder (spring_boot/ir_facts.py) while one scan runs in shadow mode. Kept here so the analyzer
# can ask for it without importing the IR modules when shadow mode is off.
SPRING_RECORDER: ContextVar = ContextVar("spring_ir_recorder", default=None)

NODE = ("express", "koa", "nestjs", "fastify", "nextjs")
PHP = ("laravel", "symfony", "slim")
ADAPTERS = (*NODE, "spring", *PHP)
_GROUPS = {"node": NODE, "php": PHP, "all": ADAPTERS}


def enabled_adapters() -> set[str]:
    found: set[str] = set()
    for item in os.environ.get("SADE_IR_SHADOW", "").replace(" ", "").lower().split(","):
        found.update(_GROUPS.get(item, (item,) if item in ADAPTERS else ()))
    return found


def enabled(*adapters: str) -> bool:
    return bool(enabled_adapters() & set(adapters))
