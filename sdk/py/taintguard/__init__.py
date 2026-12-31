"""Zero-dependency Python 3.12+ SDK for the TaintGuard runtime security sidecar."""

from .client import ModelInfo, TaintGuard, TaintGuardDeniedError
from .jcs import canonicalize_jcs, hash_jcs_value
from .quarantine import (
    QuarantineResult,
    QuarantineSchemaDescriptor,
    quarantine_extract,
    quarantine_extract_with_meta,
)
from .schema import (
    BooleanField,
    BoundedIntField,
    EnumField,
    IsoDateField,
    RegexIdField,
    StrictSchema,
    UnsafeSchemaError,
)

__all__ = [
    "TaintGuard",
    "TaintGuardDeniedError",
    "UnsafeSchemaError",
    "ModelInfo",
    "StrictSchema",
    "EnumField",
    "BooleanField",
    "BoundedIntField",
    "IsoDateField",
    "RegexIdField",
    "quarantine_extract",
    "quarantine_extract_with_meta",
    "QuarantineResult",
    "QuarantineSchemaDescriptor",
    "canonicalize_jcs",
    "hash_jcs_value",
]
