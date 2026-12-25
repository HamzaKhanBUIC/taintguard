import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign,
  verify,
  type KeyObject,
} from "node:crypto";

export const APPROVAL_DOMAIN_SEP = "tg-approval-v1";
const APPROVAL_DOMAIN_BYTES = Buffer.from(`${APPROVAL_DOMAIN_SEP}\x00`, "utf8");
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export interface ApprovalPayload {
  domain_sep: "tg-approval-v1";
  approval_nonce: string;
  tenant_id: string;
  session_id: string;
  tool_name: string;
  tool_version: string;
  args_jcs_sha256: string;
  issued_at: string;
  expires_at: string;
  approver_id: string;
}

export interface ApprovalToken {
  payload: ApprovalPayload;
  signature: string;
}

export interface TestEd25519Keypair {
  publicKeyEncoded: string;
  publicKeyObject: KeyObject;
  privateKeyObject: KeyObject;
}

/**
 * Pure-TS RFC 8785 JSON Canonicalization Scheme (JCS) serializer.
 * - Object keys sorted lexicographically by UTF-16 code units.
 * - Zero extraneous whitespace.
 * - Canonical ECMAScript number & string formatting.
 */
export function canonicalizeJcs(value: unknown): string {
  if (value === null) {
    return "null";
  }

  const t = typeof value;
  if (t === "boolean") {
    return value ? "true" : "false";
  }
  if (t === "number") {
    if (!Number.isFinite(value as number)) {
      throw new TypeError(`JCS cannot serialize non-finite number: ${String(value)}`);
    }
    if (Object.is(value, -0)) {
      return "0";
    }
    return JSON.stringify(value);
  }
  if (t === "string") {
    return JSON.stringify(value);
  }
  if (t === "undefined" || t === "function" || t === "symbol" || t === "bigint") {
    throw new TypeError(`JCS cannot serialize value of type: ${t}`);
  }

  const obj = value as Record<string, unknown>;
  if (typeof obj.toJSON === "function") {
    return canonicalizeJcs((obj.toJSON as () => unknown)());
  }

  if (Array.isArray(value)) {
    const items = value.map((item) => {
      if (item === undefined || typeof item === "function" || typeof item === "symbol") {
        return "null";
      }
      return canonicalizeJcs(item);
    });
    return `[${items.join(",")}]`;
  }

  const keys = Object.keys(obj)
    .filter((k) => {
      const v = obj[k];
      return v !== undefined && typeof v !== "function" && typeof v !== "symbol";
    })
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  const pairs = keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJcs(obj[k])}`);
  return `{${pairs.join(",")}}`;
}

/**
 * Computes lowercase SHA-256 digest formatted as "sha256:<64 hex chars>".
 */
export function sha256Prefixed(data: string | Uint8Array): string {
  const hex = createHash("sha256").update(data).digest("hex");
  return `sha256:${hex}`;
}

/**
 * Generates an ephemeral TEST_ONLY Ed25519 keypair for local tests and demos.
 */
export function generateTestEd25519Keypair(): TestEd25519Keypair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const spkiDer = publicKey.export({ format: "der", type: "spki" });
  if (
    spkiDer.length !== ED25519_SPKI_PREFIX.length + 32 ||
    !spkiDer.subarray(0, ED25519_SPKI_PREFIX.length).equals(ED25519_SPKI_PREFIX)
  ) {
    throw new Error("Unexpected Ed25519 SPKI DER structure");
  }
  const rawPub32 = spkiDer.subarray(ED25519_SPKI_PREFIX.length);
  return {
    publicKeyEncoded: `ed25519:${rawPub32.toString("base64url")}`,
    publicKeyObject: publicKey,
    privateKeyObject: privateKey,
  };
}

/**
 * Parses an "ed25519:<base64url>" (or raw 32-byte base64url) public key string into a KeyObject.
 */
export function parseEd25519PublicKey(encoded: string): KeyObject {
  const trimmed = encoded.trim();
  const rawB64 = trimmed.startsWith("ed25519:") ? trimmed.slice("ed25519:".length) : trimmed;
  const rawBytes = Buffer.from(rawB64, "base64url");
  if (rawBytes.length !== 32) {
    throw new Error(`Invalid Ed25519 public key length: expected 32 bytes, got ${rawBytes.length}`);
  }
  const spkiDer = Buffer.concat([ED25519_SPKI_PREFIX, rawBytes]);
  return createPublicKey({ key: spkiDer, format: "der", type: "spki" });
}

function toPrivateKeyObject(privKey: KeyObject | string | Buffer): KeyObject {
  if (typeof privKey === "object" && privKey !== null && "type" in privKey && "asymmetricKeyType" in privKey) {
    return privKey as KeyObject;
  }
  if (typeof privKey === "string") {
    return createPrivateKey({ key: privKey, format: "pem" });
  }
  if (Buffer.isBuffer(privKey)) {
    return createPrivateKey({ key: privKey, format: "der", type: "pkcs8" });
  }
  throw new TypeError("Unsupported private key input type");
}

/**
 * Builds domain-separated signing input: "tg-approval-v1\x00" || JCS(payload).
 */
export function approvalSigningInput(payload: ApprovalPayload): Buffer {
  const jcsBytes = Buffer.from(canonicalizeJcs(payload), "utf8");
  return Buffer.concat([APPROVAL_DOMAIN_BYTES, jcsBytes]);
}

/**
 * Signs an approval payload with Ed25519 using domain separation "tg-approval-v1\x00" || JCS(payload).
 */
export function signApprovalToken(
  payload: ApprovalPayload,
  privKeyDerOrPem: KeyObject | string | Buffer,
): ApprovalToken {
  const keyObj = toPrivateKeyObject(privKeyDerOrPem);
  const input = approvalSigningInput(payload);
  const sigBytes = sign(null, input, keyObj);
  return {
    payload,
    signature: `base64url:${sigBytes.toString("base64url")}`,
  };
}

/**
 * Verifies a tg-approval-v1 Ed25519 approval token against a public key.
 */
export function verifyApprovalToken(token: ApprovalToken, pubKey: KeyObject | string): boolean {
  if (!token || !token.payload || typeof token.signature !== "string") {
    return false;
  }
  if (token.payload.domain_sep !== APPROVAL_DOMAIN_SEP) {
    return false;
  }
  if (!token.signature.startsWith("base64url:")) {
    return false;
  }
  const sigBytes = Buffer.from(token.signature.slice("base64url:".length), "base64url");
  if (sigBytes.length !== 64) {
    return false;
  }
  const keyObj = typeof pubKey === "string" ? parseEd25519PublicKey(pubKey) : pubKey;
  const input = approvalSigningInput(token.payload);
  return verify(null, input, keyObj, sigBytes);
}
