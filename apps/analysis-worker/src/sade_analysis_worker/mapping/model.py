"""Mapper inputs (mapping_rules.md chapter 1). Picking which staging rows to read is the DB step, not here."""

from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, NamedTuple, Protocol, Sequence

Json = dict[str, Any]


class OriginAddress(NamedTuple):
    node_id: str
    ip: str
    count: int


OriginAddressSink = Callable[[OriginAddress], None]


class MappingRetryableError(RuntimeError):
    """The mapping must stop and the `mapping` job may be retried (e.g. ClickHouse count failed)."""


class CountCallsByPath(Protocol):
    """Role 4's ClickHouse query, passed in by the caller.

    Counts the calls of ONE log API (`log_inventory` row) inside `window` (implementation_guide.md 4):
        service, method: the log API's own `sade.service` and `http.request.method`
        path_key: the log API's observed path key (`make_path_key(..., "observed")`)
        exact_paths: fixed paths to count apart, in the log's own shape (before gateway rewrite)
        window: `log_inventory` `sade.window` ({"from", "to"})
    Returns {"exact": {path: Stats}, "other": Stats}, where "other" is every other call of the
    path_key and Stats = {"calls", "status_counts", "first_seen", "last_seen"}.
    Raise on failure; the mapper turns it into MappingRetryableError.
    """

    def __call__(
        self, *, service: str, method: str, path_key: str, exact_paths: Sequence[str], window: Mapping[str, Any]
    ) -> Mapping[str, Any]: ...


@dataclass(frozen=True)
class SpecUpload:
    """A customer-uploaded OpenAPI document (`openapi_spec` row with source `upload`)."""

    service: str  # the service name given at upload time
    document: Json
    sensitive: Sequence[Json] | None = None  # sensitive_result items for the current rule version, None = not classified yet
    analysis: Json | None = None  # minimal completeness/provenance; legacy missing = unknown
    input_ref: str | None = None  # selected upload UUID/file, never a generated specification


@dataclass(frozen=True)
class MappingInputs:
    run_id: str
    code_inventory: Json | None = None
    code_flow: Json | None = None
    generated_specs: Sequence[Json] = ()  # OpenAPI/{service}.json from the same scan (source `generated`)
    code_sensitive: Sequence[Json] | None = None  # sensitive_result items of the code_inventory row, None = not classified yet
    spec_uploads: Sequence[SpecUpload] = ()
    log_inventory: Json | None = None
    log_flow: Json | None = None
    settings: Json = field(default_factory=dict)  # ops.settings, api.md 3-2 shape
    code_analysis: Json | None = None
    code_bundles: Sequence["MappingInputs"] = ()
    settings_version: int | None = None  # version of this run's supplied settings snapshot
    data_impacts: Json = field(default_factory=dict)  # {type_id: high|medium|low} saved on Data Types; the rest default
    data_types: Json | None = None  # ops.sensitive_rules payload saved on Data Types; None = the built-in rules only
    log_input_ref: str | None = None
    code_input_ref: str | None = None
    code_flow_input_ref: str | None = None
    code_sensitive_input_ref: str | None = None

    original_services: Json = field(default_factory=dict)  # bound deployment name -> service in the original scan

    def codes(self) -> Sequence["MappingInputs"]:
        """Separate scan contexts; never concatenate their original JSON documents."""
        return self.code_bundles or ((self,) if self.code_inventory is not None or self.code_flow is not None else ())
