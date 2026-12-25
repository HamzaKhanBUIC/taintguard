export const MAX_ENUM_VALUES = 32;
export const MAX_BOUNDED_INT_SPAN = 1_048_576; // 2^20 -> 20 bits
export const MAX_ISO_DATE_YEAR_SPAN = 100;
export const MAX_REGEX_LENGTH = 32;
export const MAX_REGEX_FIELD_BITS = 40;
const MAX_REGEX_STATES = 1n << BigInt(MAX_REGEX_FIELD_BITS);

const ALLOWED_KINDS = new Set([
  "enum",
  "boolean",
  "bounded_int",
  "iso_date",
  "regex_id",
]);

export class UnsafeSchemaError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UnsafeSchemaError";
  }
}

export interface EnumField<T extends string = string> {
  readonly kind: "enum";
  readonly values: readonly T[];
  readonly bits: number;
  readonly _type?: T;
}

export interface BooleanField {
  readonly kind: "boolean";
  readonly bits: 1;
  readonly _type?: boolean;
}

export interface BoundedIntField {
  readonly kind: "bounded_int";
  readonly min: number;
  readonly max: number;
  readonly bits: number;
  readonly _type?: number;
}

export interface IsoDateField {
  readonly kind: "iso_date";
  readonly min_year: number;
  readonly max_year: number;
  readonly bits: number;
  readonly _type?: string;
}

export interface RegexIdField {
  readonly kind: "regex_id";
  readonly pattern: string;
  readonly max_length: number;
  readonly bits: number;
  readonly _type?: string;
}

export type StrictField =
  | EnumField<any>
  | BooleanField
  | BoundedIntField
  | IsoDateField
  | RegexIdField;

export type StrictShape = Record<string, StrictField>;

export interface StrictObjectSchema<S extends StrictShape = StrictShape> {
  readonly kind: "object";
  readonly shape: S;
}

export type InferStrictObject<S extends StrictObjectSchema<any>> = {
  [K in keyof S["shape"]]: S["shape"][K] extends EnumField<infer E>
    ? E
    : S["shape"][K] extends BooleanField
      ? boolean
      : S["shape"][K] extends BoundedIntField
        ? number
        : S["shape"][K] extends IsoDateField
          ? string
          : S["shape"][K] extends RegexIdField
            ? string
            : never;
};

export type WireSchemaField =
  | { name: string; kind: "enum"; values: string[] }
  | { name: string; kind: "boolean" }
  | { name: string; kind: "bounded_int"; min: number; max: number }
  | { name: string; kind: "iso_date"; min_year: number; max_year: number }
  | { name: string; kind: "regex_id"; pattern: string; max_length: number };

interface RegexParseResult {
  states: bigint;
  minLen: number;
  maxLen: number;
  hasAlternation: boolean;
  hasQuantifier: boolean;
}

const UNICODE_WHITESPACE_RE = /^\s$/u;

const ALLOWED_ESCAPED_LITERALS = new Set([
  "\\",
  "/",
  "-",
  ".",
  "^",
  "$",
  "[",
  "]",
  "(",
  ")",
  "{",
  "}",
  "|",
  "+",
  "*",
  "?",
]);

function ceilLog2BigInt(n: bigint): number {
  if (n <= 1n) return 1;
  let bits = 0;
  let power = 1n;
  while (power < n) {
    power <<= 1n;
    bits++;
  }
  return bits;
}

function ceilLog2Number(n: number): number {
  if (n <= 1) return 1;
  return Math.max(1, Math.ceil(Math.log2(n)));
}

function isWhitespaceCharCode(code: number): boolean {
  return code === 0xfeff || UNICODE_WHITESPACE_RE.test(String.fromCodePoint(code));
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function addCodePoints(target: Set<number>, start: number, end: number): void {
  if (end < start) {
    throw new UnsafeSchemaError(`Invalid character range in regex class`);
  }
  for (let cp = start; cp <= end; cp++) {
    if (isWhitespaceCharCode(cp)) {
      throw new UnsafeSchemaError(
        `Unsafe regex pattern: character class includes whitespace (U+${cp.toString(16)})`,
      );
    }
    target.add(cp);
  }
}

function addDigitChars(target: Set<number>): void {
  addCodePoints(target, 0x30, 0x39); // 0-9
}

function addWordChars(target: Set<number>): void {
  addCodePoints(target, 0x30, 0x39); // 0-9
  addCodePoints(target, 0x41, 0x5a); // A-Z
  addCodePoints(target, 0x61, 0x7a); // a-z
  target.add(0x5f); // _
}

function parseEscapeSingleChar(body: string, pos: number): { char: string; nextPos: number } {
  if (pos >= body.length) {
    throw new UnsafeSchemaError("Unsafe regex pattern: trailing backslash");
  }
  const ch = body[pos];
  if (!ALLOWED_ESCAPED_LITERALS.has(ch)) {
    throw new UnsafeSchemaError(
      `Unsafe regex pattern: escape \\${ch} is not in the strict allowlist`,
    );
  }
  const code = ch.codePointAt(0)!;
  if (isWhitespaceCharCode(code)) {
    throw new UnsafeSchemaError("Unsafe regex pattern: escaped whitespace literal is forbidden");
  }
  return { char: ch, nextPos: pos + 1 };
}

function parseQuantifier(
  body: string,
  pos: number,
): { min: number; max: number; applied: boolean; nextPos: number } {
  if (pos >= body.length) {
    return { min: 1, max: 1, applied: false, nextPos: pos };
  }
  const ch = body[pos];
  if (ch === "*" || ch === "+") {
    throw new UnsafeSchemaError(`Unsafe regex pattern: unbounded quantifier '${ch}' is forbidden`);
  }
  if (ch === "?") {
    return { min: 0, max: 1, applied: true, nextPos: pos + 1 };
  }
  if (ch === "{") {
    const closeIdx = body.indexOf("}", pos + 1);
    if (closeIdx === -1) {
      throw new UnsafeSchemaError("Unsafe regex pattern: unclosed '{' quantifier");
    }
    const inner = body.slice(pos + 1, closeIdx);
    if (/^\d+,$/.test(inner)) {
      throw new UnsafeSchemaError(`Unsafe regex pattern: open quantifier '{${inner}}' is forbidden`);
    }
    const exactMatch = /^(\d+)$/.exec(inner);
    if (exactMatch) {
      const n = Number(exactMatch[1]);
      if (n < 1 || n > MAX_REGEX_LENGTH) {
        throw new UnsafeSchemaError(
          `Unsafe regex pattern: quantifier {${n}} must be between 1 and ${MAX_REGEX_LENGTH}`,
        );
      }
      return { min: n, max: n, applied: true, nextPos: closeIdx + 1 };
    }
    const rangeMatch = /^(\d+),(\d+)$/.exec(inner);
    if (rangeMatch) {
      const min = Number(rangeMatch[1]);
      const max = Number(rangeMatch[2]);
      if (max < min || max < 1 || max > MAX_REGEX_LENGTH) {
        throw new UnsafeSchemaError(
          `Unsafe regex pattern: quantifier {${inner}} exceeds bounds (0 <= min <= max <= ${MAX_REGEX_LENGTH})`,
        );
      }
      return { min, max, applied: true, nextPos: closeIdx + 1 };
    }
    throw new UnsafeSchemaError(`Unsafe regex pattern: invalid quantifier '{${inner}}'`);
  }
  return { min: 1, max: 1, applied: false, nextPos: pos };
}

function checkedPowSum(base: bigint, min: number, max: number): bigint {
  let total = 0n;
  let current = 1n;
  for (let k = 0; k <= max; k++) {
    if (k >= min) {
      total += current;
      if (total > MAX_REGEX_STATES) {
        throw new UnsafeSchemaError(
          `Unsafe regex pattern: field entropy exceeds ${MAX_REGEX_FIELD_BITS} bits`,
        );
      }
    }
    if (k < max) {
      current *= base;
      if (current > MAX_REGEX_STATES && k + 1 >= min) {
        throw new UnsafeSchemaError(
          `Unsafe regex pattern: field entropy exceeds ${MAX_REGEX_FIELD_BITS} bits`,
        );
      }
    }
  }
  return total;
}

function parseRegexBody(
  body: string,
  startPos: number,
  stopAtParen: boolean,
): { result: RegexParseResult; nextPos: number } {
  let pos = startPos;
  let branches: RegexParseResult[] = [];
  let seqStates = 1n;
  let seqMin = 0;
  let seqMax = 0;
  let seqHasAlternation = false;
  let seqHasQuantifier = false;

  const commitBranch = () => {
    branches.push({
      states: seqStates,
      minLen: seqMin,
      maxLen: seqMax,
      hasAlternation: seqHasAlternation,
      hasQuantifier: seqHasQuantifier,
    });
    seqStates = 1n;
    seqMin = 0;
    seqMax = 0;
    seqHasAlternation = false;
    seqHasQuantifier = false;
  };

  while (pos < body.length) {
    const ch = body[pos];
    if (ch === ")") {
      if (!stopAtParen) {
        throw new UnsafeSchemaError("Unsafe regex pattern: unmatched ')'");
      }
      break;
    }
    if (ch === "|") {
      commitBranch();
      pos++;
      continue;
    }
    if (isWhitespaceCharCode(ch.codePointAt(0)!)) {
      throw new UnsafeSchemaError("Unsafe regex pattern: literal whitespace is forbidden");
    }
    if (ch === ".") {
      throw new UnsafeSchemaError("Unsafe regex pattern: wildcard '.' is forbidden");
    }
    if (ch === "^" || ch === "$") {
      throw new UnsafeSchemaError(`Unsafe regex pattern: unescaped anchor '${ch}' inside body`);
    }
    if (ch === "*" || ch === "+" || ch === "?" || ch === "{") {
      throw new UnsafeSchemaError(`Unsafe regex pattern: unexpected quantifier '${ch}'`);
    }

    let atom: RegexParseResult;
    if (ch === "(") {
      if (body[pos + 1] === "?") {
        if (body[pos + 2] === ":") {
          const inner = parseRegexBody(body, pos + 3, true);
          if (body[inner.nextPos] !== ")") {
            throw new UnsafeSchemaError("Unsafe regex pattern: unclosed group");
          }
          atom = inner.result;
          pos = inner.nextPos + 1;
        } else {
          throw new UnsafeSchemaError("Unsafe regex pattern: lookaround/flags groups '(?...' forbidden");
        }
      } else {
        const inner = parseRegexBody(body, pos + 1, true);
        if (body[inner.nextPos] !== ")") {
          throw new UnsafeSchemaError("Unsafe regex pattern: unclosed group");
        }
        atom = inner.result;
        pos = inner.nextPos + 1;
      }
    } else if (ch === "[") {
      pos++;
      if (pos >= body.length) {
        throw new UnsafeSchemaError("Unsafe regex pattern: unclosed '[' character class");
      }
      if (body[pos] === "^") {
        throw new UnsafeSchemaError("Unsafe regex pattern: negated character class '[^...]' is forbidden");
      }
      const chars = new Set<number>();
      let prevChar: number | null = null;
      let closed = false;
      while (pos < body.length) {
        const c = body[pos];
        if (c === "]") {
          closed = true;
          pos++;
          break;
        }
        if (isWhitespaceCharCode(c.codePointAt(0)!)) {
          throw new UnsafeSchemaError(
            "Unsafe regex pattern: literal whitespace in character class is forbidden",
          );
        }
        if (c === "-" && prevChar !== null && pos + 1 < body.length && body[pos + 1] !== "]") {
          pos++;
          let endCode: number;
          if (body[pos] === "\\") {
            const esc = parseEscapeSingleChar(body, pos + 1);
            endCode = esc.char.codePointAt(0)!;
            pos = esc.nextPos;
          } else {
            endCode = body[pos].codePointAt(0)!;
            if (isWhitespaceCharCode(endCode)) {
              throw new UnsafeSchemaError(
                "Unsafe regex pattern: whitespace range endpoint in character class is forbidden",
              );
            }
            pos++;
          }
          addCodePoints(chars, prevChar, endCode);
          prevChar = null;
          continue;
        }
        if (c === "\\") {
          pos++;
          if (pos >= body.length) {
            throw new UnsafeSchemaError("Unsafe regex pattern: trailing backslash in class");
          }
          const escChar = body[pos];
          if (escChar === "d") {
            addDigitChars(chars);
            prevChar = null;
            pos++;
            continue;
          }
          if (escChar === "w") {
            addWordChars(chars);
            prevChar = null;
            pos++;
            continue;
          }
          const esc = parseEscapeSingleChar(body, pos);
          const cp = esc.char.codePointAt(0)!;
          chars.add(cp);
          prevChar = cp;
          pos = esc.nextPos;
          continue;
        }
        const cp = c.codePointAt(0)!;
        chars.add(cp);
        prevChar = cp;
        pos++;
      }
      if (!closed) {
        throw new UnsafeSchemaError("Unsafe regex pattern: unclosed '[' character class");
      }
      if (chars.size === 0) {
        throw new UnsafeSchemaError("Unsafe regex pattern: empty character class '[]'");
      }
      atom = {
        states: BigInt(chars.size),
        minLen: 1,
        maxLen: 1,
        hasAlternation: false,
        hasQuantifier: false,
      };
    } else if (ch === "\\") {
      pos++;
      if (pos >= body.length) {
        throw new UnsafeSchemaError("Unsafe regex pattern: trailing backslash");
      }
      const escChar = body[pos];
      if (escChar === "d") {
        atom = { states: 10n, minLen: 1, maxLen: 1, hasAlternation: false, hasQuantifier: false };
        pos++;
      } else if (escChar === "w") {
        atom = { states: 63n, minLen: 1, maxLen: 1, hasAlternation: false, hasQuantifier: false };
        pos++;
      } else {
        const esc = parseEscapeSingleChar(body, pos);
        atom = { states: 1n, minLen: 1, maxLen: 1, hasAlternation: false, hasQuantifier: false };
        pos = esc.nextPos;
      }
    } else {
      atom = { states: 1n, minLen: 1, maxLen: 1, hasAlternation: false, hasQuantifier: false };
      pos++;
    }

    const q = parseQuantifier(body, pos);
    pos = q.nextPos;

    if (q.applied) {
      if (atom.hasAlternation) {
        throw new UnsafeSchemaError(
          "Unsafe regex pattern: quantified group containing alternation '|' is forbidden (ReDoS)",
        );
      }
      if (atom.hasQuantifier) {
        throw new UnsafeSchemaError(
          "Unsafe regex pattern: nested quantifiers are forbidden (ReDoS)",
        );
      }
      seqHasQuantifier = true;
    } else if (atom.hasQuantifier) {
      seqHasQuantifier = true;
    }
    if (atom.hasAlternation) {
      seqHasAlternation = true;
    }

    if (q.min === 1 && q.max === 1) {
      seqStates *= atom.states;
      seqMin += atom.minLen;
      seqMax += atom.maxLen;
    } else {
      const quantifiedStates = checkedPowSum(atom.states, q.min, q.max);
      seqStates *= quantifiedStates;
      seqMin += atom.minLen * q.min;
      seqMax += atom.maxLen * q.max;
    }

    if (seqMax > MAX_REGEX_LENGTH) {
      throw new UnsafeSchemaError(
        `Unsafe regex pattern: max match length ${seqMax} exceeds limit ${MAX_REGEX_LENGTH}`,
      );
    }
    if (seqStates > MAX_REGEX_STATES) {
      throw new UnsafeSchemaError(
        `Unsafe regex pattern: field entropy exceeds ${MAX_REGEX_FIELD_BITS} bits`,
      );
    }
  }

  commitBranch();

  if (branches.length === 1) {
    return { result: branches[0], nextPos: pos };
  }

  let totalStates = 0n;
  let minLen = Infinity;
  let maxLen = 0;
  let anyQuantifier = false;
  for (const branch of branches) {
    if (branch.minLen === 0 && branch.maxLen === 0) {
      throw new UnsafeSchemaError("Unsafe regex pattern: empty alternation branch is forbidden");
    }
    totalStates += branch.states;
    if (totalStates > MAX_REGEX_STATES) {
      throw new UnsafeSchemaError(
        `Unsafe regex pattern: field entropy exceeds ${MAX_REGEX_FIELD_BITS} bits`,
      );
    }
    if (branch.minLen < minLen) minLen = branch.minLen;
    if (branch.maxLen > maxLen) maxLen = branch.maxLen;
    if (branch.hasQuantifier) anyQuantifier = true;
  }
  return {
    result: {
      states: totalStates,
      minLen,
      maxLen,
      hasAlternation: true,
      hasQuantifier: anyQuantifier,
    },
    nextPos: pos,
  };
}

function validateAndMeasureRegex(
  patternInput: string | RegExp,
  maxLength?: number,
): { pattern: string; maxLength: number; bits: number } {
  let pattern: string;
  if (patternInput instanceof RegExp) {
    if (patternInput.flags.length > 0) {
      throw new UnsafeSchemaError(
        `Unsafe regex pattern: flags '${patternInput.flags}' are forbidden on regexId`,
      );
    }
    pattern = patternInput.source;
  } else if (typeof patternInput === "string") {
    pattern = patternInput;
  } else {
    throw new UnsafeSchemaError("regexId pattern must be a string or RegExp");
  }

  if (!pattern.startsWith("^") || !pattern.endsWith("$") || pattern.length <= 2) {
    throw new UnsafeSchemaError(
      `Unsafe regex pattern '${pattern}': must be anchored with ^...$ and non-empty`,
    );
  }
  if (pattern.includes(".*") || pattern.includes(".+")) {
    throw new UnsafeSchemaError(
      `Unsafe regex pattern '${pattern}': wildcard '.*' or '.+' is forbidden`,
    );
  }
  if (/\\s|\\S/.test(pattern)) {
    throw new UnsafeSchemaError(
      `Unsafe regex pattern '${pattern}': whitespace class \\s is forbidden`,
    );
  }
  if (/\{\d+,\s*\}/.test(pattern)) {
    throw new UnsafeSchemaError(
      `Unsafe regex pattern '${pattern}': open quantifier {n,} is forbidden`,
    );
  }

  const body = pattern.slice(1, -1);
  const parsed = parseRegexBody(body, 0, false);
  if (parsed.nextPos !== body.length) {
    throw new UnsafeSchemaError(`Unsafe regex pattern '${pattern}': unexpected trailing characters`);
  }

  let effectiveMaxLen: number;
  if (maxLength === undefined) {
    effectiveMaxLen = parsed.result.maxLen;
  } else {
    if (!Number.isInteger(maxLength) || maxLength < 1 || maxLength > MAX_REGEX_LENGTH) {
      throw new UnsafeSchemaError(
        `Unsafe regex maxLength ${String(maxLength)}: must be an integer between 1 and ${MAX_REGEX_LENGTH}`,
      );
    }
    if (maxLength < parsed.result.minLen) {
      throw new UnsafeSchemaError(
        `Unsafe regex maxLength ${maxLength} is shorter than minimum pattern length ${parsed.result.minLen}`,
      );
    }
    effectiveMaxLen = maxLength;
  }

  if (parsed.result.maxLen > MAX_REGEX_LENGTH) {
    throw new UnsafeSchemaError(
      `Unsafe regex pattern '${pattern}': max length ${parsed.result.maxLen} exceeds ${MAX_REGEX_LENGTH}`,
    );
  }

  // Ensure pattern compiles cleanly as a JS RegExp.
  // parseRegexBody() above strictly enforces anchored ^...$, maxLen <= 32,
  // non-nested bounded quantifiers (ReDoS-free), no wildcards/whitespace,
  // and a strict escape allowlist before compilation.
  try {
    // nosemgrep: javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp, javascript.lang.security.audit.detect-non-literal-regexp
    new RegExp(pattern);
  } catch (err) {
    throw new UnsafeSchemaError(
      `Invalid regex pattern '${pattern}': ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  const bits = ceilLog2BigInt(parsed.result.states);
  if (bits > MAX_REGEX_FIELD_BITS) {
    throw new UnsafeSchemaError(
      `Unsafe regex pattern '${pattern}': entropy ${bits} bits exceeds limit ${MAX_REGEX_FIELD_BITS} bits`,
    );
  }

  return { pattern, maxLength: effectiveMaxLen, bits };
}

function assertValidField(name: string, field: unknown): StrictField {
  if (!isPlainObject(field)) {
    throw new UnsafeSchemaError(`Schema field '${name}' must be a strict field descriptor object`);
  }
  const kind = field.kind;
  if (typeof kind !== "string" || !ALLOWED_KINDS.has(kind)) {
    throw new UnsafeSchemaError(
      `Disallowed schema field kind '${String(kind)}' on field '${name}' (free-text string is forbidden)`,
    );
  }

  switch (kind) {
    case "enum": {
      const values = field.values;
      if (!Array.isArray(values) || values.length < 1 || values.length > MAX_ENUM_VALUES) {
        throw new UnsafeSchemaError(
          `Enum field '${name}' must have between 1 and ${MAX_ENUM_VALUES} string literals`,
        );
      }
      const seen = new Set<string>();
      for (const v of values) {
        if (typeof v !== "string") {
          throw new UnsafeSchemaError(`Enum field '${name}' values must all be strings`);
        }
        if (seen.has(v)) {
          throw new UnsafeSchemaError(`Enum field '${name}' contains duplicate value '${v}'`);
        }
        seen.add(v);
      }
      const bits = ceilLog2Number(values.length);
      return { kind: "enum", values: Object.freeze([...values]), bits };
    }
    case "boolean": {
      return { kind: "boolean", bits: 1 };
    }
    case "bounded_int": {
      const min = field.min;
      const max = field.max;
      if (
        typeof min !== "number" ||
        typeof max !== "number" ||
        !Number.isSafeInteger(min) ||
        !Number.isSafeInteger(max)
      ) {
        throw new UnsafeSchemaError(`bounded_int field '${name}' requires safe integer min and max`);
      }
      if (max < min) {
        throw new UnsafeSchemaError(`bounded_int field '${name}' requires max >= min`);
      }
      const span = max - min;
      if (span > MAX_BOUNDED_INT_SPAN) {
        throw new UnsafeSchemaError(
          `bounded_int field '${name}' span ${span} exceeds maximum ${MAX_BOUNDED_INT_SPAN}`,
        );
      }
      const bits = ceilLog2Number(span + 1);
      return { kind: "bounded_int", min, max, bits };
    }
    case "iso_date": {
      const minYear = field.min_year;
      const maxYear = field.max_year;
      if (
        typeof minYear !== "number" ||
        typeof maxYear !== "number" ||
        !Number.isInteger(minYear) ||
        !Number.isInteger(maxYear) ||
        minYear < 1 ||
        maxYear > 9999
      ) {
        throw new UnsafeSchemaError(`iso_date field '${name}' requires valid integer years`);
      }
      if (maxYear < minYear || maxYear - minYear > MAX_ISO_DATE_YEAR_SPAN) {
        throw new UnsafeSchemaError(
          `iso_date field '${name}' year span must be between 0 and ${MAX_ISO_DATE_YEAR_SPAN}`,
        );
      }
      const days =
        Math.floor((Date.UTC(maxYear, 11, 31) - Date.UTC(minYear, 0, 1)) / 86_400_000) + 1;
      const bits = ceilLog2Number(days);
      return { kind: "iso_date", min_year: minYear, max_year: maxYear, bits };
    }
    case "regex_id": {
      const validated = validateAndMeasureRegex(
        field.pattern as string | RegExp,
        field.max_length as number | undefined,
      );
      return {
        kind: "regex_id",
        pattern: validated.pattern,
        max_length: validated.maxLength,
        bits: validated.bits,
      };
    }
    default:
      throw new UnsafeSchemaError(`Disallowed schema field kind '${kind}' on field '${name}'`);
  }
}

function assertValidObjectSchema<S extends StrictShape>(schema: StrictObjectSchema<S>): StrictShape {
  if (!isPlainObject(schema) || schema.kind !== "object" || !isPlainObject(schema.shape)) {
    throw new UnsafeSchemaError("Expected a zStrict.object(...) schema");
  }
  const keys = Object.keys(schema.shape);
  if (keys.length === 0) {
    throw new UnsafeSchemaError("zStrict.object schema must define at least one field");
  }
  const validated: StrictShape = {};
  for (const key of keys) {
    validated[key] = assertValidField(key, schema.shape[key]);
  }
  return validated;
}

/**
 * Strict declassification schema DSL.
 * Explicitly omits any free-text `string` builder.
 */
export const zStrict = Object.freeze({
  enum<const T extends readonly [string, ...string[]]>(values: T): EnumField<T[number]> {
    return assertValidField("enum", { kind: "enum", values }) as EnumField<T[number]>;
  },

  boolean(): BooleanField {
    return { kind: "boolean", bits: 1 };
  },

  boundedInt(min: number, max: number): BoundedIntField {
    return assertValidField("boundedInt", { kind: "bounded_int", min, max }) as BoundedIntField;
  },

  isoDate(minYear = 2020, maxYear = 2030): IsoDateField {
    return assertValidField("isoDate", {
      kind: "iso_date",
      min_year: minYear,
      max_year: maxYear,
    }) as IsoDateField;
  },

  regexId(pattern: string | RegExp, maxLength?: number): RegexIdField {
    const validated = validateAndMeasureRegex(pattern, maxLength);
    return {
      kind: "regex_id",
      pattern: validated.pattern,
      max_length: validated.maxLength,
      bits: validated.bits,
    };
  },

  object<S extends StrictShape>(shape: S): StrictObjectSchema<S> {
    if (!isPlainObject(shape)) {
      throw new UnsafeSchemaError("zStrict.object requires a plain object shape");
    }
    const keys = Object.keys(shape);
    if (keys.length === 0) {
      throw new UnsafeSchemaError("zStrict.object requires at least one field");
    }
    const frozenShape: Record<string, StrictField> = {};
    for (const key of keys) {
      frozenShape[key] = Object.freeze(assertValidField(key, shape[key]));
    }
    return Object.freeze({
      kind: "object" as const,
      shape: Object.freeze(frozenShape) as S,
    });
  },
});

/**
 * Converts a validated StrictObjectSchema into the Go sidecar /v1/declassify wire format.
 */
export function toWireSchemaFields(schema: StrictObjectSchema<any>): WireSchemaField[] {
  const shape = assertValidObjectSchema(schema);
  return Object.entries(shape).map(([name, field]): WireSchemaField => {
    switch (field.kind) {
      case "enum":
        return { name, kind: "enum", values: [...field.values] };
      case "boolean":
        return { name, kind: "boolean" };
      case "bounded_int":
        return { name, kind: "bounded_int", min: field.min, max: field.max };
      case "iso_date":
        return { name, kind: "iso_date", min_year: field.min_year, max_year: field.max_year };
      case "regex_id":
        return {
          name,
          kind: "regex_id",
          pattern: field.pattern,
          max_length: field.max_length,
        };
    }
  });
}

/**
 * Sums the conservative Shannon bit entropy across all fields in a StrictObjectSchema.
 */
export function computeSchemaBits(schema: StrictObjectSchema<any>): number {
  const shape = assertValidObjectSchema(schema);
  let total = 0;
  for (const field of Object.values(shape)) {
    total += field.bits;
  }
  return total;
}

/**
 * Strictly validates an extracted raw object against a StrictObjectSchema.
 * Rejects extra keys, missing keys, and any type/range/regex mismatch.
 */
export function validateExtractedValue<S extends StrictObjectSchema<any>>(
  schema: S,
  rawObj: unknown,
): InferStrictObject<S> {
  const shape = assertValidObjectSchema(schema);
  if (!isPlainObject(rawObj)) {
    throw new UnsafeSchemaError("Extracted value must be a plain JSON object");
  }

  const schemaKeys = new Set(Object.keys(shape));
  for (const extraKey of Object.keys(rawObj)) {
    if (!schemaKeys.has(extraKey)) {
      throw new UnsafeSchemaError(
        `Extracted value contains unexpected undeclared field '${extraKey}'`,
      );
    }
  }

  const clean: Record<string, unknown> = {};
  for (const [name, field] of Object.entries(shape)) {
    if (!Object.prototype.hasOwnProperty.call(rawObj, name)) {
      throw new UnsafeSchemaError(`Extracted value is missing required field '${name}'`);
    }
    const val = rawObj[name];
    switch (field.kind) {
      case "enum": {
        if (typeof val !== "string" || !field.values.includes(val)) {
          throw new UnsafeSchemaError(
            `Field '${name}' value '${String(val)}' is not in allowed enum [${field.values.join(", ")}]`,
          );
        }
        clean[name] = val;
        break;
      }
      case "boolean": {
        if (typeof val !== "boolean") {
          throw new UnsafeSchemaError(`Field '${name}' must be a boolean`);
        }
        clean[name] = val;
        break;
      }
      case "bounded_int": {
        if (typeof val !== "number" || !Number.isSafeInteger(val) || val < field.min || val > field.max) {
          throw new UnsafeSchemaError(
            `Field '${name}' value '${String(val)}' must be an integer in [${field.min}, ${field.max}]`,
          );
        }
        clean[name] = val;
        break;
      }
      case "iso_date": {
        if (typeof val !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(val)) {
          throw new UnsafeSchemaError(`Field '${name}' value '${String(val)}' must match YYYY-MM-DD`);
        }
        const [y, m, d] = val.split("-").map(Number);
        if (y < field.min_year || y > field.max_year) {
          throw new UnsafeSchemaError(
            `Field '${name}' year ${y} outside allowed range [${field.min_year}, ${field.max_year}]`,
          );
        }
        const dt = new Date(Date.UTC(y, m - 1, d));
        if (
          dt.getUTCFullYear() !== y ||
          dt.getUTCMonth() !== m - 1 ||
          dt.getUTCDate() !== d
        ) {
          throw new UnsafeSchemaError(`Field '${name}' value '${val}' is not a valid calendar date`);
        }
        clean[name] = val;
        break;
      }
      case "regex_id": {
        if (typeof val !== "string") {
          throw new UnsafeSchemaError(`Field '${name}' must be a string matching '${field.pattern}'`);
        }
        if (val.length > field.max_length) {
          throw new UnsafeSchemaError(
            `Field '${name}' length ${val.length} exceeds max_length ${field.max_length}`,
          );
        }
        const re = new RegExp(field.pattern);
        if (!re.test(val)) {
          throw new UnsafeSchemaError(
            `Field '${name}' value '${val}' does not match pattern '${field.pattern}'`,
          );
        }
        clean[name] = val;
        break;
      }
    }
  }

  return clean as InferStrictObject<S>;
}
