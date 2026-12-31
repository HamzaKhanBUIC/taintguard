"""Zero-tool, zero-private-context quarantine extraction helpers."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from .schema import StrictSchema, UnsafeSchemaError, _is_strict_int


@dataclass(frozen=True)
class QuarantineSchemaDescriptor:
    """Deeply frozen schema descriptor exposed to an isolated extractor callback."""

    fields: tuple[Mapping[str, Any], ...]
    total_bits: int


@dataclass(frozen=True)
class QuarantineResult:
    """Validated extraction output paired with Go sidecar bit-budget accounting."""

    value: dict[str, Any]
    bits_charged: int
    session_bits_total: int
    session_calls_total: int
    schema_hash: str
    declassify_response: dict[str, Any]


QuarantineExtractorFn = Callable[
    [str, QuarantineSchemaDescriptor],
    Mapping[str, Any],
]


def _freeze_wire_field(wire_field: Mapping[str, Any]) -> Mapping[str, Any]:
    frozen: dict[str, Any] = {}
    for key, val in wire_field.items():
        frozen[key] = tuple(val) if isinstance(val, list) else val
    return MappingProxyType(frozen)


def _build_descriptor(strict_schema: StrictSchema) -> tuple[list[dict[str, Any]], QuarantineSchemaDescriptor]:
    wire_fields = strict_schema.to_wire_fields()
    descriptor = QuarantineSchemaDescriptor(
        fields=tuple(_freeze_wire_field(fld) for fld in wire_fields),
        total_bits=strict_schema.total_bits,
    )
    return wire_fields, descriptor


def quarantine_extract_with_meta(
    untrusted_blob: str,
    strict_schema: StrictSchema,
    extractor_fn: QuarantineExtractorFn,
    client: Any,
) -> QuarantineResult:
    """Run an isolated extractor, validate locally, and charge the Go sidecar bit-budget."""
    from .client import TaintGuardDeniedError

    if not isinstance(untrusted_blob, str):
        raise TaintGuardDeniedError(
            "quarantine_extract requires a string untrusted_blob",
            rule_id="INVALID_QUARANTINE_INPUT",
            decision="DENY",
        )
    if not callable(extractor_fn):
        raise TaintGuardDeniedError(
            "quarantine_extract requires a callable extractor_fn",
            rule_id="INVALID_QUARANTINE_EXTRACTOR",
            decision="DENY",
        )
    if not isinstance(strict_schema, StrictSchema):
        raise UnsafeSchemaError("Expected a StrictSchema instance")

    # Validate schema and freeze descriptor BEFORE invoking extractor.
    wire_fields, descriptor = _build_descriptor(strict_schema)

    # Zero-tool, zero-private-context boundary: ONLY untrusted_blob and descriptor enter.
    try:
        raw_extracted = extractor_fn(untrusted_blob, descriptor)
    except Exception as exc:
        raise TaintGuardDeniedError(
            f"Quarantine extractor failed: {exc}",
            rule_id="QUARANTINE_EXTRACTOR_ERROR",
            decision="DENY",
        ) from exc

    # Strict local validation rejects undeclared keys, wrong types, regex/range mismatches.
    validated = strict_schema.validate(raw_extracted)

    # Authoritative sidecar verification and session Shannon bit-budget charge.
    resp = client.declassify(wire_fields, validated)
    if not isinstance(resp, Mapping):
        raise TaintGuardDeniedError(
            "Malformed /v1/declassify response payload",
            rule_id="INVALID_SIDECAR_RESPONSE",
            decision="DENY",
        )

    bits_charged = resp.get("bits_charged")
    session_bits_total = resp.get("session_bits_total")
    session_calls_total = resp.get("session_calls_total")
    schema_hash = resp.get("schema_hash")
    if (
        not _is_strict_int(bits_charged)
        or bits_charged < 0
        or not _is_strict_int(session_bits_total)
        or session_bits_total < 0
        or not _is_strict_int(session_calls_total)
        or session_calls_total < 0
        or not isinstance(schema_hash, str)
        or not schema_hash
    ):
        raise TaintGuardDeniedError(
            "Malformed /v1/declassify ALLOW response payload",
            rule_id="INVALID_SIDECAR_RESPONSE",
            decision="DENY",
        )

    return QuarantineResult(
        value=validated,
        bits_charged=bits_charged,
        session_bits_total=session_bits_total,
        session_calls_total=session_calls_total,
        schema_hash=schema_hash,
        declassify_response=dict(resp),
    )


def quarantine_extract(
    untrusted_blob: str,
    strict_schema: StrictSchema,
    extractor_fn: QuarantineExtractorFn,
    client: Any,
) -> dict[str, Any]:
    """Convenience wrapper returning only the validated, declassified dict value."""
    return quarantine_extract_with_meta(
        untrusted_blob,
        strict_schema,
        extractor_fn,
        client,
    ).value
