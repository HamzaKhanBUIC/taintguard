import {
  type DeclassifyResponse,
  type TaintGuard,
  TaintGuardDeniedError,
} from "./client.ts";
import {
  computeSchemaBits,
  type InferStrictObject,
  type StrictObjectSchema,
  toWireSchemaFields,
  validateExtractedValue,
  type WireSchemaField,
} from "./schema.ts";

export interface QuarantineSchemaDescriptor {
  readonly fields: readonly WireSchemaField[];
  readonly totalBits: number;
}

/**
 * Isolated zero-tool, zero-private-context extractor callback.
 * Receives ONLY the untrusted text blob and the strict schema descriptor.
 */
export type QuarantineExtractorFn = (
  untrustedBlob: string,
  schema: QuarantineSchemaDescriptor,
) => Promise<Record<string, unknown>> | Record<string, unknown>;

export interface QuarantineResult<T> {
  value: T;
  bitsCharged: number;
  sessionBitsTotal: number;
  sessionCallsTotal: number;
  schemaHash: string;
  declassifyResponse: DeclassifyResponse;
}

export interface DeclassifyClient {
  declassify(
    schemaFields: WireSchemaField[],
    extractedValue: Record<string, unknown>,
  ): Promise<DeclassifyResponse>;
}

/**
 * Runs an isolated zero-tool, zero-private-context extraction callback, validates the
 * result locally against strictSchema, then charges the session Shannon bit-budget via
 * POST /v1/declassify on the Go sidecar. Fails closed on any schema or sidecar denial.
 */
export async function quarantineExtractWithMeta<S extends StrictObjectSchema<any>>(
  untrustedBlob: string,
  strictSchema: S,
  extractorFn: QuarantineExtractorFn,
  client: DeclassifyClient | TaintGuard,
): Promise<QuarantineResult<InferStrictObject<S>>> {
  if (typeof untrustedBlob !== "string") {
    throw new TaintGuardDeniedError("quarantineExtract requires a string untrustedBlob", {
      ruleId: "INVALID_QUARANTINE_INPUT",
      decision: "DENY",
    });
  }
  if (typeof extractorFn !== "function") {
    throw new TaintGuardDeniedError("quarantineExtract requires an extractor callback function", {
      ruleId: "INVALID_QUARANTINE_EXTRACTOR",
      decision: "DENY",
    });
  }

  // Validate schema strictly and compute wire descriptor BEFORE invoking extractor.
  const wireFields = toWireSchemaFields(strictSchema);
  const totalBits = computeSchemaBits(strictSchema);
  const descriptor: QuarantineSchemaDescriptor = Object.freeze({
    fields: Object.freeze(wireFields.map((f) => Object.freeze({ ...f }))),
    totalBits,
  });

  // Zero-tool, zero-private-context boundary: only untrustedBlob + schema descriptor enter.
  let rawExtracted: unknown;
  try {
    rawExtracted = await extractorFn(untrustedBlob, descriptor);
  } catch (err) {
    throw new TaintGuardDeniedError(
      `Quarantine extractor failed: ${err instanceof Error ? err.message : String(err)}`,
      {
        ruleId: "QUARANTINE_EXTRACTOR_ERROR",
        decision: "DENY",
      },
    );
  }

  // Strict local validation (rejects undeclared keys, wrong types, regex/range mismatches).
  const validated = validateExtractedValue(strictSchema, rawExtracted);

  // Authoritative sidecar verification & session Shannon bit-budget charge.
  const declassifyResponse = await client.declassify(
    wireFields,
    validated as Record<string, unknown>,
  );

  return {
    value: validated,
    bitsCharged: declassifyResponse.bits_charged,
    sessionBitsTotal: declassifyResponse.session_bits_total,
    sessionCallsTotal: declassifyResponse.session_calls_total,
    schemaHash: declassifyResponse.schema_hash,
    declassifyResponse,
  };
}

/**
 * Convenience wrapper returning only the validated, declassified typed value.
 */
export async function quarantineExtract<S extends StrictObjectSchema<any>>(
  untrustedBlob: string,
  strictSchema: S,
  extractorFn: QuarantineExtractorFn,
  client: DeclassifyClient | TaintGuard,
): Promise<InferStrictObject<S>> {
  const result = await quarantineExtractWithMeta(untrustedBlob, strictSchema, extractorFn, client);
  return result.value;
}
