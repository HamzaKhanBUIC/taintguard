"""RFC 8785 JSON Canonicalization Scheme (JCS) and SHA-256 helpers (stdlib-only)."""

from __future__ import annotations

import hashlib
import math
from collections.abc import Mapping
from typing import Any


def _utf16_sort_key(text: str) -> tuple[int, ...]:
    """Return UTF-16 code units for RFC 8785 §3.2.3 lexicographic ordering."""
    encoded = text.encode("utf-16-be")
    return tuple(
        int.from_bytes(encoded[i : i + 2], "big")
        for i in range(0, len(encoded), 2)
    )


def _encode_string(text: str) -> str:
    """Encode a JSON string per RFC 8785 §3.2.2.2 without HTML escaping."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("JCS cannot serialize invalid UTF-8 string") from exc

    out = ['"']
    for ch in text:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\r":
            out.append("\\r")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _encode_number(value: int | float) -> str:
    """Format an IEEE 754 binary64 number per ECMAScript Number::toString (RFC 8785 §3.2.2.3)."""
    try:
        num = float(value)
    except OverflowError as exc:
        raise ValueError(f"JCS number out of IEEE 754 float64 range: {value!r}") from exc

    if math.isnan(num) or math.isinf(num):
        raise ValueError(f"JCS cannot serialize non-finite number: {value!r}")
    if num == 0.0:
        return "0"

    sign = ""
    if num < 0.0:
        sign = "-"
        num = -num

    # Python repr(float) returns the shortest round-trip decimal representation.
    raw = repr(num).lower()
    if "e" in raw:
        mantissa, exp_str = raw.split("e", 1)
        exp = int(exp_str)
    else:
        mantissa, exp = raw, 0

    if "." in mantissa:
        int_part, frac_part = mantissa.split(".", 1)
        combined = int_part + frac_part
        dot_pos = len(int_part)
    else:
        combined = mantissa
        dot_pos = len(mantissa)

    stripped_left = combined.lstrip("0")
    leading_zeros = len(combined) - len(stripped_left)
    digits = stripped_left.rstrip("0")
    if not digits:
        return "0"

    k = len(digits)
    n = dot_pos - leading_zeros + exp  # value = 0.<digits> * 10^n

    if k <= n <= 21:
        body = digits + ("0" * (n - k))
    elif 0 < n <= 21:
        body = f"{digits[:n]}.{digits[n:]}"
    elif -6 < n <= 0:
        body = f"0.{'0' * (-n)}{digits}"
    else:
        mant = digits[0] if k == 1 else f"{digits[0]}.{digits[1:]}"
        e_val = n - 1
        e_sign = "+" if e_val >= 0 else "-"
        body = f"{mant}e{e_sign}{abs(e_val)}"

    return f"{sign}{body}"


def _encode_value(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _encode_number(value)
    if isinstance(value, str):
        return _encode_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_encode_value(item) for item in value) + "]"
    if isinstance(value, Mapping):
        for key in value:
            if not isinstance(key, str):
                raise TypeError(f"JCS object keys must be strings, got {type(key).__name__}")
        sorted_keys = sorted(value.keys(), key=_utf16_sort_key)
        pairs = (f"{_encode_string(k)}:{_encode_value(value[k])}" for k in sorted_keys)
        return "{" + ",".join(pairs) + "}"
    raise TypeError(f"JCS cannot serialize value of type: {type(value).__name__}")


def canonicalize_jcs(value: Any) -> str:
    """Serialize value into RFC 8785 canonical JSON text."""
    return _encode_value(value)


def sha256_prefixed(data: bytes | str) -> str:
    """Return lowercase SHA-256 digest formatted as 'sha256:<64 hex chars>'."""
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def hash_jcs_value(value: Any) -> str:
    """Canonicalize value with RFC 8785 JCS and return its 'sha256:<hex>' digest."""
    return sha256_prefixed(canonicalize_jcs(value))
