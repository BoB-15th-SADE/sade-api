"""Shared IR: framework adapters record facts, shared calculators join paths, resolve values and link services.
Since stage 9 the IR is the only linker of HTTP calls (ir/output.py): every adapter always records, and the old per-language
output flags (SADE_IR_OUTPUT_<LANG>) are ignored.

SADE_IR_SHADOW (any non-empty value) adds the shadow comparison of the IR routes with the analyzers' routes (ir/shadow.py).
"""

import os
from contextvars import ContextVar

# The Spring analyzer's recorder (spring_boot/ir_facts.py) while one scan runs.
SPRING_RECORDER: ContextVar = ContextVar("spring_ir_recorder", default=None)

NODE = ("express", "koa", "nestjs", "fastify", "nextjs")
PHP = ("laravel", "symfony", "slim")
ADAPTERS = (*NODE, "spring", *PHP, "fastapi", "rust")
# Calls the IR alone turns into edges (FastAPI, Rust: decision G6): no analyzer edge, no replay of the old linker
IR_EMITTED = ("fastapi", "rust")


def shadow_requested() -> bool:
    return bool(os.environ.get("SADE_IR_SHADOW", "").strip())


def enabled_adapters() -> set[str]:
    return set(ADAPTERS)


def enabled(*adapters: str) -> bool:
    return bool(enabled_adapters() & set(adapters))
