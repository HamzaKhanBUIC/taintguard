"""Strict typed declassification schema DSL with conservative Shannon entropy bounds."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date
from types import MappingProxyType
from typing import Any

MAX_ENUM_VALUES = 32
MAX_BOUNDED_INT_SPAN = 1_048_576  # 2^20 -> 20 bits
MAX_ISO_DATE_YEAR_SPAN = 100
MAX_REGEX_LENGTH = 32
MAX_REGEX_FIELD_BITS = 40
MAX_REGEX_STATES = 1 << MAX_REGEX_FIELD_BITS
_MAX_CHAR_CLASS_RANGE_SPAN = 256

ALLOWED_KINDS = frozenset({"enum", "boolean", "bounded_int", "iso_date", "regex_id"})

_ALLOWED_ESCAPED_LITERALS = frozenset(
    {"\\", "/", "-", ".", "^", "$", "[", "]", "(", ")", "{", "}", "|", "+", "*", "?"}
)

_ISO_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z", re.ASCII)
_EXACT_QUANT_RE = re.compile(r"\A\d+\Z", re.ASCII)
_OPEN_QUANT_RE = re.compile(r"\A\d+,\Z", re.ASCII)
_RANGE_QUANT_RE = re.compile(r"\A(\d+),(\d+)\Z", re.ASCII)
_DISALLOWED_WS_ESCAPE_RE = re.compile(r"\\s|\\S", re.ASCII)
_OPEN_QUANT_SCAN_RE = re.compile(r"\{\d+,\s*\}", re.ASCII)


class UnsafeSchemaError(ValueError):
    """Raised when a declassification schema or extracted value violates safety rules."""


def _ceil_log2_int(n: int) -> int:
    if n <= 1:
        return 1
    return (n - 1).bit_length()


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_whitespace_char(ch: str) -> bool:
    return ch == "\ufeff" or ch.isspace() or unicodedata.category(ch) == "Zs"


def _is_disallowed_pattern_char(ch: str) -> bool:
    code = ord(ch)
    return _is_whitespace_char(ch) or code < 0x20 or code == 0x7F


def _add_code_points(target: set[int], start: int, end: int) -> None:
    if end < start:
        raise UnsafeSchemaError("Invalid character range in regex class")
    if end - start > _MAX_CHAR_CLASS_RANGE_SPAN:
        raise UnsafeSchemaError("Unsafe regex pattern: character class range is too broad")
    for cp in range(start, end + 1):
        ch = chr(cp)
        if _is_disallowed_pattern_char(ch):
            raise UnsafeSchemaError(
                f"Unsafe regex pattern: character class includes whitespace or control char (U+{cp:04x})"
            )
        target.add(cp)


def _add_digit_chars(target: set[int]) -> None:
    _add_code_points(target, 0x30, 0x39)  # 0-9


def _add_word_chars(target: set[int]) -> None:
    _add_code_points(target, 0x30, 0x39)  # 0-9
    _add_code_points(target, 0x41, 0x5A)  # A-Z
    _add_code_points(target, 0x61, 0x7A)  # a-z
    target.add(0x5F)  # _


def _parse_escape_single_char(body: str, pos: int) -> tuple[str, int]:
    if pos >= len(body):
        raise UnsafeSchemaError("Unsafe regex pattern: trailing backslash")
    ch = body[pos]
    if ch not in _ALLOWED_ESCAPED_LITERALS:
        raise UnsafeSchemaError(
            f"Unsafe regex pattern: escape \\{ch} is not in the strict allowlist"
        )
    if _is_disallowed_pattern_char(ch):
        raise UnsafeSchemaError("Unsafe regex pattern: escaped whitespace literal is forbidden")
    return ch, pos + 1


def _parse_quantifier(body: str, pos: int) -> tuple[int, int, bool, int]:
    if pos >= len(body):
        return 1, 1, False, pos
    ch = body[pos]
    if ch in ("*", "+"):
        raise UnsafeSchemaError(f"Unsafe regex pattern: unbounded quantifier '{ch}' is forbidden")
    if ch == "?":
        return 0, 1, True, pos + 1
    if ch == "{":
        close_idx = body.find("}", pos + 1)
        if close_idx == -1:
            raise UnsafeSchemaError("Unsafe regex pattern: unclosed '{' quantifier")
        inner = body[pos + 1 : close_idx]
        if _OPEN_QUANT_RE.fullmatch(inner):
            raise UnsafeSchemaError(
                f"Unsafe regex pattern: open quantifier '{{{inner}}}' is forbidden"
            )
        if _EXACT_QUANT_RE.fullmatch(inner):
            n = int(inner)
            if n < 1 or n > MAX_REGEX_LENGTH:
                raise UnsafeSchemaError(
                    f"Unsafe regex pattern: quantifier {{{n}}} must be between 1 and {MAX_REGEX_LENGTH}"
                )
            return n, n, True, close_idx + 1
        range_match = _RANGE_QUANT_RE.fullmatch(inner)
        if range_match:
            q_min = int(range_match.group(1))
            q_max = int(range_match.group(2))
            if q_max < q_min or q_max < 1 or q_max > MAX_REGEX_LENGTH:
                raise UnsafeSchemaError(
                    f"Unsafe regex pattern: quantifier '{{{inner}}}' exceeds bounds "
                    f"(0 <= min <= max <= {MAX_REGEX_LENGTH})"
                )
            return q_min, q_max, True, close_idx + 1
        raise UnsafeSchemaError(f"Unsafe regex pattern: invalid quantifier '{{{inner}}}'")
    return 1, 1, False, pos


def _checked_pow_sum(base: int, q_min: int, q_max: int) -> int:
    total = 0
    current = 1
    for k in range(q_max + 1):
        if k >= q_min:
            total += current
            if total > MAX_REGEX_STATES:
                raise UnsafeSchemaError(
                    f"Unsafe regex pattern: field entropy exceeds {MAX_REGEX_FIELD_BITS} bits"
                )
        if k < q_max:
            current *= base
            if current > MAX_REGEX_STATES and k + 1 >= q_min:
                raise UnsafeSchemaError(
                    f"Unsafe regex pattern: field entropy exceeds {MAX_REGEX_FIELD_BITS} bits"
                )
    return total


@dataclass(frozen=True)
class _RegexStats:
    states: int
    min_len: int
    max_len: int
    has_alternation: bool
    has_quantifier: bool


def _parse_regex_body(
    body: str,
    start_pos: int,
    stop_at_paren: bool,
) -> tuple[_RegexStats, int]:
    pos = start_pos
    branches: list[_RegexStats] = []
    seq_states = 1
    seq_min = 0
    seq_max = 0
    seq_has_alt = False
    seq_has_quant = False

    def commit_branch() -> None:
        nonlocal seq_states, seq_min, seq_max, seq_has_alt, seq_has_quant
        branches.append(
            _RegexStats(
                states=seq_states,
                min_len=seq_min,
                max_len=seq_max,
                has_alternation=seq_has_alt,
                has_quantifier=seq_has_quant,
            )
        )
        seq_states = 1
        seq_min = 0
        seq_max = 0
        seq_has_alt = False
        seq_has_quant = False

    while pos < len(body):
        ch = body[pos]
        if ch == ")":
            if not stop_at_paren:
                raise UnsafeSchemaError("Unsafe regex pattern: unmatched ')'")
            break
        if ch == "|":
            commit_branch()
            pos += 1
            continue
        if _is_disallowed_pattern_char(ch):
            raise UnsafeSchemaError(
                "Unsafe regex pattern: literal whitespace or control character is forbidden"
            )
        if ch == ".":
            raise UnsafeSchemaError("Unsafe regex pattern: wildcard '.' is forbidden")
        if ch in ("^", "$"):
            raise UnsafeSchemaError(
                f"Unsafe regex pattern: unescaped anchor '{ch}' inside body"
            )
        if ch in ("*", "+", "?", "{", "}"):
            raise UnsafeSchemaError(f"Unsafe regex pattern: unexpected quantifier '{ch}'")

        if ch == "(":
            if pos + 1 < len(body) and body[pos + 1] == "?":
                if pos + 2 < len(body) and body[pos + 2] == ":":
                    atom, next_pos = _parse_regex_body(body, pos + 3, True)
                    if next_pos >= len(body) or body[next_pos] != ")":
                        raise UnsafeSchemaError("Unsafe regex pattern: unclosed group")
                    pos = next_pos + 1
                else:
                    raise UnsafeSchemaError(
                        "Unsafe regex pattern: lookaround/flags groups '(?...' forbidden"
                    )
            else:
                atom, next_pos = _parse_regex_body(body, pos + 1, True)
                if next_pos >= len(body) or body[next_pos] != ")":
                    raise UnsafeSchemaError("Unsafe regex pattern: unclosed group")
                pos = next_pos + 1
        elif ch == "[":
            pos += 1
            if pos >= len(body):
                raise UnsafeSchemaError("Unsafe regex pattern: unclosed '[' character class")
            if body[pos] == "^":
                raise UnsafeSchemaError(
                    "Unsafe regex pattern: negated character class '[^...]' is forbidden"
                )
            chars: set[int] = set()
            prev_char: int | None = None
            closed = False
            while pos < len(body):
                c = body[pos]
                if c == "]":
                    closed = True
                    pos += 1
                    break
                if c == "[" and pos + 1 < len(body) and body[pos + 1] == ":":
                    raise UnsafeSchemaError(
                        "Unsafe regex pattern: POSIX character classes are forbidden"
                    )
                if _is_disallowed_pattern_char(c):
                    raise UnsafeSchemaError(
                        "Unsafe regex pattern: literal whitespace in character class is forbidden"
                    )
                if (
                    c == "-"
                    and prev_char is not None
                    and pos + 1 < len(body)
                    and body[pos + 1] != "]"
                ):
                    pos += 1
                    if body[pos] == "\\":
                        esc_char, pos = _parse_escape_single_char(body, pos + 1)
                        end_code = ord(esc_char)
                    else:
                        if _is_disallowed_pattern_char(body[pos]):
                            raise UnsafeSchemaError(
                                "Unsafe regex pattern: whitespace range endpoint in character class is forbidden"
                            )
                        end_code = ord(body[pos])
                        pos += 1
                    _add_code_points(chars, prev_char, end_code)
                    prev_char = None
                    continue
                if c == "\\":
                    pos += 1
                    if pos >= len(body):
                        raise UnsafeSchemaError(
                            "Unsafe regex pattern: trailing backslash in class"
                        )
                    esc_char = body[pos]
                    if esc_char == "d":
                        _add_digit_chars(chars)
                        prev_char = None
                        pos += 1
                        continue
                    if esc_char == "w":
                        _add_word_chars(chars)
                        prev_char = None
                        pos += 1
                        continue
                    lit, pos = _parse_escape_single_char(body, pos)
                    cp = ord(lit)
                    chars.add(cp)
                    prev_char = cp
                    continue
                cp = ord(c)
                chars.add(cp)
                prev_char = cp
                pos += 1
            if not closed:
                raise UnsafeSchemaError("Unsafe regex pattern: unclosed '[' character class")
            if not chars:
                raise UnsafeSchemaError("Unsafe regex pattern: empty character class '[]'")
            atom = _RegexStats(
                states=len(chars),
                min_len=1,
                max_len=1,
                has_alternation=False,
                has_quantifier=False,
            )
        elif ch == "\\":
            pos += 1
            if pos >= len(body):
                raise UnsafeSchemaError("Unsafe regex pattern: trailing backslash")
            esc_char = body[pos]
            if esc_char == "d":
                atom = _RegexStats(10, 1, 1, False, False)
                pos += 1
            elif esc_char == "w":
                atom = _RegexStats(63, 1, 1, False, False)
                pos += 1
            else:
                _, pos = _parse_escape_single_char(body, pos)
                atom = _RegexStats(1, 1, 1, False, False)
        else:
            atom = _RegexStats(1, 1, 1, False, False)
            pos += 1

        q_min, q_max, applied, pos = _parse_quantifier(body, pos)

        if applied:
            if atom.has_alternation:
                raise UnsafeSchemaError(
                    "Unsafe regex pattern: quantified group containing alternation '|' is forbidden (ReDoS)"
                )
            if atom.has_quantifier:
                raise UnsafeSchemaError(
                    "Unsafe regex pattern: nested quantifiers are forbidden (ReDoS)"
                )
            seq_has_quant = True
        elif atom.has_quantifier:
            seq_has_quant = True
        if atom.has_alternation:
            seq_has_alt = True

        if q_min == 1 and q_max == 1:
            seq_states *= atom.states
            seq_min += atom.min_len
            seq_max += atom.max_len
        else:
            seq_states *= _checked_pow_sum(atom.states, q_min, q_max)
            seq_min += atom.min_len * q_min
            seq_max += atom.max_len * q_max

        if seq_max > MAX_REGEX_LENGTH:
            raise UnsafeSchemaError(
                f"Unsafe regex pattern: max match length {seq_max} exceeds limit {MAX_REGEX_LENGTH}"
            )
        if seq_states > MAX_REGEX_STATES:
            raise UnsafeSchemaError(
                f"Unsafe regex pattern: field entropy exceeds {MAX_REGEX_FIELD_BITS} bits"
            )

    commit_branch()

    if len(branches) == 1:
        return branches[0], pos

    total_states = 0
    min_len: int | None = None
    max_len = 0
    any_quant = False
    for branch in branches:
        if branch.min_len == 0 and branch.max_len == 0:
            raise UnsafeSchemaError(
                "Unsafe regex pattern: empty alternation branch is forbidden"
            )
        total_states += branch.states
        if total_states > MAX_REGEX_STATES:
            raise UnsafeSchemaError(
                f"Unsafe regex pattern: field entropy exceeds {MAX_REGEX_FIELD_BITS} bits"
            )
        if min_len is None or branch.min_len < min_len:
            min_len = branch.min_len
        if branch.max_len > max_len:
            max_len = branch.max_len
        if branch.has_quantifier:
            any_quant = True

    return (
        _RegexStats(
            states=total_states,
            min_len=0 if min_len is None else min_len,
            max_len=max_len,
            has_alternation=True,
            has_quantifier=any_quant,
        ),
        pos,
    )


def _ends_with_unescaped_dollar(pattern: str) -> bool:
    if not pattern.endswith("$"):
        return False
    backslashes = 0
    idx = len(pattern) - 2
    while idx >= 0 and pattern[idx] == "\\":
        backslashes += 1
        idx -= 1
    return backslashes % 2 == 0


def _validate_and_measure_regex(
    pattern_input: str | re.Pattern[str],
    max_length: int | None = None,
) -> tuple[str, int, int, re.Pattern[str]]:
    if isinstance(pattern_input, re.Pattern):
        disallowed_flags = pattern_input.flags & ~(re.UNICODE | re.ASCII)
        if disallowed_flags != 0:
            raise UnsafeSchemaError(
                f"Unsafe regex pattern: flags {pattern_input.flags!r} are forbidden on RegexIdField"
            )
        pattern = pattern_input.pattern
    elif isinstance(pattern_input, str):
        pattern = pattern_input
    else:
        raise UnsafeSchemaError("RegexIdField pattern must be a string or compiled Pattern")

    if not pattern.startswith("^") or not _ends_with_unescaped_dollar(pattern) or len(pattern) <= 2:
        raise UnsafeSchemaError(
            f"Unsafe regex pattern {pattern!r}: must be anchored with ^...$ and non-empty"
        )
    if ".*" in pattern or ".+" in pattern:
        raise UnsafeSchemaError(
            f"Unsafe regex pattern {pattern!r}: wildcard '.*' or '.+' is forbidden"
        )
    if _DISALLOWED_WS_ESCAPE_RE.search(pattern):
        raise UnsafeSchemaError(
            f"Unsafe regex pattern {pattern!r}: whitespace class \\s is forbidden"
        )
    if _OPEN_QUANT_SCAN_RE.search(pattern):
        raise UnsafeSchemaError(
            f"Unsafe regex pattern {pattern!r}: open quantifier {{n,}} is forbidden"
        )

    body = pattern[1:-1]
    parsed, next_pos = _parse_regex_body(body, 0, False)
    if next_pos != len(body):
        raise UnsafeSchemaError(
            f"Unsafe regex pattern {pattern!r}: unexpected trailing characters"
        )

    if parsed.max_len > MAX_REGEX_LENGTH:
        raise UnsafeSchemaError(
            f"Unsafe regex pattern {pattern!r}: max length {parsed.max_len} exceeds {MAX_REGEX_LENGTH}"
        )

    if max_length is None:
        effective_max_len = parsed.max_len
    else:
        if not _is_strict_int(max_length) or max_length < 1 or max_length > MAX_REGEX_LENGTH:
            raise UnsafeSchemaError(
                f"Unsafe regex max_length {max_length!r}: must be an integer between 1 and {MAX_REGEX_LENGTH}"
            )
        if max_length < parsed.min_len:
            raise UnsafeSchemaError(
                f"Unsafe regex max_length {max_length} is shorter than minimum pattern length {parsed.min_len}"
            )
        if max_length < parsed.max_len:
            raise UnsafeSchemaError(
                f"Unsafe regex max_length {max_length} is shorter than maximum pattern length {parsed.max_len}"
            )
        effective_max_len = max_length

    # _parse_regex_body() strictly enforces anchored ^...$, max_len <= 32,
    # non-nested bounded quantifiers (ReDoS-free), no wildcards/whitespace,
    # and a strict escape allowlist before compilation.
    try:
        compiled = re.compile(pattern, re.ASCII)  # nosemgrep
    except re.error as exc:
        raise UnsafeSchemaError(f"Invalid regex pattern {pattern!r}: {exc}") from exc

    bits = _ceil_log2_int(parsed.states)
    if bits > MAX_REGEX_FIELD_BITS:
        raise UnsafeSchemaError(
            f"Unsafe regex pattern {pattern!r}: entropy {bits} bits exceeds limit {MAX_REGEX_FIELD_BITS} bits"
        )

    return pattern, effective_max_len, bits, compiled


@dataclass(frozen=True)
class EnumField:
    """Finite string literal enumeration (1..32 unique values)."""

    values: tuple[str, ...]
    kind: str = field(default="enum", init=False)
    bits: int = field(init=False)

    def __post_init__(self) -> None:
        if isinstance(self.values, (str, bytes)) or not isinstance(self.values, Sequence):
            raise UnsafeSchemaError(
                f"EnumField values must be a sequence of 1..{MAX_ENUM_VALUES} strings"
            )
        vals = tuple(self.values)
        if len(vals) < 1 or len(vals) > MAX_ENUM_VALUES:
            raise UnsafeSchemaError(
                f"EnumField must have between 1 and {MAX_ENUM_VALUES} string literals"
            )
        seen: set[str] = set()
        for item in vals:
            if not isinstance(item, str):
                raise UnsafeSchemaError("EnumField values must all be strings")
            if item in seen:
                raise UnsafeSchemaError(f"EnumField contains duplicate value {item!r}")
            seen.add(item)
        object.__setattr__(self, "values", vals)
        object.__setattr__(self, "bits", _ceil_log2_int(len(vals)))

    def to_wire(self, name: str) -> dict[str, Any]:
        return {"name": name, "kind": "enum", "values": list(self.values)}

    def validate_value(self, name: str, val: Any) -> str:
        if not isinstance(val, str) or val not in self.values:
            raise UnsafeSchemaError(
                f"Field {name!r} value {val!r} is not in allowed enum {list(self.values)}"
            )
        return val


@dataclass(frozen=True)
class BooleanField:
    """Single-bit boolean field."""

    kind: str = field(default="boolean", init=False)
    bits: int = field(default=1, init=False)

    def to_wire(self, name: str) -> dict[str, Any]:
        return {"name": name, "kind": "boolean"}

    def validate_value(self, name: str, val: Any) -> bool:
        if not isinstance(val, bool):
            raise UnsafeSchemaError(f"Field {name!r} must be a boolean")
        return val


@dataclass(frozen=True)
class BoundedIntField:
    """Bounded integer field with span <= 1,048,576 (<= 20 bits). Rejects booleans."""

    min: int
    max: int
    kind: str = field(default="bounded_int", init=False)
    bits: int = field(init=False)

    def __post_init__(self) -> None:
        if not _is_strict_int(self.min) or not _is_strict_int(self.max):
            raise UnsafeSchemaError("BoundedIntField requires integer min and max (booleans rejected)")
        if self.max < self.min:
            raise UnsafeSchemaError("BoundedIntField requires max >= min")
        span = self.max - self.min
        if span > MAX_BOUNDED_INT_SPAN:
            raise UnsafeSchemaError(
                f"BoundedIntField span {span} exceeds maximum {MAX_BOUNDED_INT_SPAN}"
            )
        object.__setattr__(self, "bits", _ceil_log2_int(span + 1))

    def to_wire(self, name: str) -> dict[str, Any]:
        return {"name": name, "kind": "bounded_int", "min": self.min, "max": self.max}

    def validate_value(self, name: str, val: Any) -> int:
        if not _is_strict_int(val) or val < self.min or val > self.max:
            raise UnsafeSchemaError(
                f"Field {name!r} value {val!r} must be an integer in [{self.min}, {self.max}]"
            )
        return val


@dataclass(frozen=True)
class IsoDateField:
    """Calendar-valid YYYY-MM-DD date within a <= 100-year span."""

    min_year: int = 2020
    max_year: int = 2030
    kind: str = field(default="iso_date", init=False)
    bits: int = field(init=False)

    def __post_init__(self) -> None:
        if not _is_strict_int(self.min_year) or not _is_strict_int(self.max_year):
            raise UnsafeSchemaError("IsoDateField requires integer min_year and max_year")
        if self.min_year < 1 or self.max_year > 9999:
            raise UnsafeSchemaError("IsoDateField years must be within 1..9999")
        if self.max_year < self.min_year or self.max_year - self.min_year > MAX_ISO_DATE_YEAR_SPAN:
            raise UnsafeSchemaError(
                f"IsoDateField year span must be between 0 and {MAX_ISO_DATE_YEAR_SPAN}"
            )
        days = (date(self.max_year, 12, 31) - date(self.min_year, 1, 1)).days + 1
        object.__setattr__(self, "bits", _ceil_log2_int(days))

    def to_wire(self, name: str) -> dict[str, Any]:
        return {
            "name": name,
            "kind": "iso_date",
            "min_year": self.min_year,
            "max_year": self.max_year,
        }

    def validate_value(self, name: str, val: Any) -> str:
        if not isinstance(val, str) or not _ISO_DATE_RE.fullmatch(val):
            raise UnsafeSchemaError(f"Field {name!r} value {val!r} must match YYYY-MM-DD")
        year, month, day = (int(part) for part in val.split("-"))
        if year < self.min_year or year > self.max_year:
            raise UnsafeSchemaError(
                f"Field {name!r} year {year} outside allowed range [{self.min_year}, {self.max_year}]"
            )
        try:
            date(year, month, day)
        except ValueError as exc:
            raise UnsafeSchemaError(
                f"Field {name!r} value {val!r} is not a valid calendar date"
            ) from exc
        return val


@dataclass(frozen=True)
class RegexIdField:
    """Anchored, whitespace-free, wildcard-free bounded regex ID (<= 32 chars, <= 40 bits)."""

    pattern: str
    max_length: int | None = None
    kind: str = field(default="regex_id", init=False)
    bits: int = field(init=False)
    _compiled: re.Pattern[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        normalized, eff_max_len, bits, compiled = _validate_and_measure_regex(
            self.pattern,
            self.max_length,
        )
        object.__setattr__(self, "pattern", normalized)
        object.__setattr__(self, "max_length", eff_max_len)
        object.__setattr__(self, "bits", bits)
        object.__setattr__(self, "_compiled", compiled)

    def to_wire(self, name: str) -> dict[str, Any]:
        return {
            "name": name,
            "kind": "regex_id",
            "pattern": self.pattern,
            "max_length": self.max_length,
        }

    def validate_value(self, name: str, val: Any) -> str:
        if not isinstance(val, str):
            raise UnsafeSchemaError(
                f"Field {name!r} must be a string matching {self.pattern!r}"
            )
        assert self.max_length is not None
        byte_len = len(val.encode("utf-8"))
        if byte_len > self.max_length:
            raise UnsafeSchemaError(
                f"Field {name!r} UTF-8 byte length {byte_len} exceeds max_length {self.max_length}"
            )
        if any(_is_whitespace_char(ch) for ch in val):
            raise UnsafeSchemaError(f"Field {name!r} value must not contain whitespace")
        if self._compiled.fullmatch(val) is None:
            raise UnsafeSchemaError(
                f"Field {name!r} value {val!r} does not match pattern {self.pattern!r}"
            )
        return val


StrictField = EnumField | BooleanField | BoundedIntField | IsoDateField | RegexIdField
_STRICT_FIELD_TYPES = (EnumField, BooleanField, BoundedIntField, IsoDateField, RegexIdField)


def _assert_strict_field(name: str, field_def: Any) -> StrictField:
    if not isinstance(name, str) or not name:
        raise UnsafeSchemaError("Schema field names must be non-empty strings")
    if isinstance(field_def, _STRICT_FIELD_TYPES):
        return field_def
    if isinstance(field_def, Mapping):
        kind = field_def.get("kind")
        if not isinstance(kind, str) or kind not in ALLOWED_KINDS:
            raise UnsafeSchemaError(
                f"Disallowed schema field kind {kind!r} on field {name!r} (free-text string is forbidden)"
            )
        if kind == "enum":
            return EnumField(field_def.get("values"))  # type: ignore[arg-type]
        if kind == "boolean":
            return BooleanField()
        if kind == "bounded_int":
            return BoundedIntField(
                min=field_def.get("min"),  # type: ignore[arg-type]
                max=field_def.get("max"),  # type: ignore[arg-type]
            )
        if kind == "iso_date":
            return IsoDateField(
                min_year=field_def.get("min_year", 2020),  # type: ignore[arg-type]
                max_year=field_def.get("max_year", 2030),  # type: ignore[arg-type]
            )
        if kind == "regex_id":
            return RegexIdField(
                pattern=field_def.get("pattern"),  # type: ignore[arg-type]
                max_length=field_def.get("max_length"),  # type: ignore[arg-type]
            )
    raise UnsafeSchemaError(
        f"Disallowed schema field definition on field {name!r} (free-text string is forbidden)"
    )


class StrictSchema:
    """Immutable strict declassification object schema with no free-text string type."""

    __slots__ = ("_fields", "_total_bits")

    def __init__(
        self,
        fields: Mapping[str, StrictField] | Sequence[tuple[str, StrictField]],
    ) -> None:
        items: list[tuple[str, Any]]
        if isinstance(fields, Mapping):
            items = list(fields.items())
        elif isinstance(fields, Sequence) and not isinstance(fields, (str, bytes)):
            items = []
            for entry in fields:
                if not isinstance(entry, tuple) or len(entry) != 2:
                    raise UnsafeSchemaError(
                        "StrictSchema sequence entries must be (field_name, strict_field) tuples"
                    )
                items.append((entry[0], entry[1]))
        else:
            raise UnsafeSchemaError(
                "StrictSchema requires a mapping or sequence of (field_name, strict_field) pairs"
            )

        if not items:
            raise UnsafeSchemaError("StrictSchema must define at least one field")

        validated: dict[str, StrictField] = {}
        total_bits = 0
        for name, field_def in items:
            if not isinstance(name, str) or not name:
                raise UnsafeSchemaError("Schema field names must be non-empty strings")
            if name in validated:
                raise UnsafeSchemaError(f"Duplicate schema field {name!r}")
            strict_field = _assert_strict_field(name, field_def)
            validated[name] = strict_field
            total_bits += strict_field.bits

        self._fields: Mapping[str, StrictField] = MappingProxyType(validated)
        self._total_bits = total_bits

    @property
    def fields(self) -> Mapping[str, StrictField]:
        return self._fields

    @property
    def total_bits(self) -> int:
        return self._total_bits

    def to_wire_fields(self) -> list[dict[str, Any]]:
        """Convert schema to Go sidecar POST /v1/declassify wire format."""
        return [fld.to_wire(name) for name, fld in self._fields.items()]

    def validate(self, raw_value: Any) -> dict[str, Any]:
        """Strictly validate extracted data; reject missing/extra keys and mismatches."""
        if not isinstance(raw_value, dict):
            raise UnsafeSchemaError("Extracted value must be a JSON object (dict)")

        for extra_key in raw_value:
            if not isinstance(extra_key, str) or extra_key not in self._fields:
                raise UnsafeSchemaError(
                    f"Extracted value contains unexpected undeclared field {extra_key!r}"
                )

        clean: dict[str, Any] = {}
        for name, fld in self._fields.items():
            if name not in raw_value:
                raise UnsafeSchemaError(
                    f"Extracted value is missing required field {name!r}"
                )
            clean[name] = fld.validate_value(name, raw_value[name])
        return clean
