"""The analysis result every language analyzer returns and every language-independent stage reads.

A language keeps the facts only it needs in its own subclass (Spring: spring_boot.analyzer.SpringAnalysis).
"""

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Analysis:
    apis: list[dict]
    definitions: dict[str, dict]
    nodes: dict[str, dict]
    edges: list[dict]
    inventory_issues: list[dict]
    flow_issues: list[dict]
    server_urls: dict[str, dict[str, str]] = field(default_factory=dict)
    server_issues: dict[str, list[dict[str, str]]] = field(default_factory=dict)
    openapi_meta: list[dict[str, Any]] = field(default_factory=list)
    openapi_constraints: dict[str, dict[str, Any]] = field(default_factory=dict)
    definition_sources: dict[str, dict[str, Any]] = field(default_factory=dict)
    api_history_eligible: list[bool] = field(default_factory=list)
    routing: dict[str, Any] = field(default_factory=dict)
    call_graph: dict[str, Any] = field(default_factory=dict)
    privacy_flows: dict[str, Any] = field(default_factory=dict)
    # (module, declaration, source locations, request bindings, reason) per annotated mapping: code_evidence.json
    code_declarations: list[tuple] = field(default_factory=list)
    inactive_apis: list[dict] = field(default_factory=list)
    active_profiles: dict[str, dict] = field(default_factory=dict)
    # Spring module -> (service name, other names it is deployed under): the indexed build evidence reads it
    spring_service_aliases: dict[str, tuple[str, frozenset[str]]] = field(default_factory=dict)
