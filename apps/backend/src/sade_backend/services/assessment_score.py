"""Aggregate actual framework item results only. No evaluation, persistence or legacy policy conversion."""
from collections.abc import Sequence
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from sade_backend.models import AssessmentScore


class FrameworkItemResult(BaseModel):
    """Minimal read input for one framework version; this is not an execution/storage API schema."""
    model_config = ConfigDict(strict=True, extra="forbid")
    framework_version: str = Field(min_length=1)
    item_id: str = Field(min_length=1)
    status: Literal["completed", "pending", "partial", "unassessed", "failed", "not_applicable"]
    satisfied: bool | None


def aggregate_score(items: Sequence[FrameworkItemResult]) -> AssessmentScore:
    unique: dict[str, FrameworkItemResult] = {}
    if len({item.framework_version for item in items}) > 1:
        raise ValueError("cannot combine framework versions")
    for item in items:
        if item.item_id in unique and unique[item.item_id] != item:
            raise ValueError("conflicting results for one framework item")
        unique[item.item_id] = item
    evaluated = [item for item in unique.values() if item.status == "completed" and item.satisfied is not None]
    satisfied = sum(item.satisfied is True for item in evaluated)
    return AssessmentScore(score=satisfied / len(evaluated) * 100 if evaluated else None,
                           evaluated=len(evaluated), satisfied=satisfied, excluded=len(unique) - len(evaluated),
                           status="ready" if evaluated else "not_assessed")
