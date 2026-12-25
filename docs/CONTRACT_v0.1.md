# Contract v0.1 — TaintGuard Go Sidecar, TS SDK, CLI & 3-Act Demo

> **Authoritative Interface Specification** shared across the Go sidecar + CLI and the TypeScript SDK + 3-act demo. Any mismatch against this contract is a bug.

---

## 1. Repository Layout

```text
taintguard/
├── AGENTS.md
├── Makefile
├── go.mod                        # module github.com/hamzaimran/taintguard (stdlib + gopkg.in/yaml.v3 ONLY)
├── policy.yaml                   # Authoritative tool registry + session limits
├── docs/
│   ├── RFC-001.md
│   ├── CONTRACT_v0.1.md
│   └── ai-usage-log.md
├── cmd/
│   ├── taintguardd/main.go       # HTTP sidecar daemon (--policy, --listen, --receipts, --key-out, --approver-pub)
│   └── taintguard/main.go        # CLI: `verify <receipts.jsonl> --pubkey <path>`, `keygen`, `approve`
├── internal/
│   ├── jcs/jcs.go                # RFC 8785 deterministic JSON Canonicalization Scheme (stdlib-only)
│   ├── policy/policy.go          # YAML policy loader & authoritative tool/arg validator
│   ├── lattice/lattice.go        # 4-state monotonic Lethal-Trifecta lattice (strict & standard modes)
│   ├── declassify/declassify.go  # Strict schema validator + Shannon bit-entropy calculator + session budget
│   ├── approval/approval.go      # tg-approval-v1 Ed25519 verifier (sig BEFORE nonce burn) + TTL <= 300s
│   ├── receipt/receipt.go        # AER-1 v0.4 builder, JCS Ed25519 signer, Merkle chain & offline verifier
│   ├── server/server.go          # HTTP handlers: /healthz, /v1/evaluate, /v1/commit, /v1/declassify, /v1/sessions/{id}
│   └── locked_security_test.go   # Human-locked Go security test suite (DO NOT WEAKEN)
├── sdk/ts/
│   ├── package.json              # Node 24 native test runner + TypeScript
│   ├── tsconfig.json
│   ├── src/
│   │   ├── index.ts              # Exports TaintGuard, zStrict, TaintGuardDeniedError, types
│   │   ├── schema.ts             # zStrict (enum, boolean, boundedInt, isoDate, regexId; rejects string/wildcards)
│   │   ├── client.ts             # Two-Phase /v1/evaluate + /v1/commit + /v1/declassify client (fail-closed)
│   │   └── quarantine.ts         # Zero-tool, zero-private-context quarantineExtract()
│   └── tests/locked/
│       └── security.test.ts      # Human-locked TS SDK security tests (DO NOT WEAKEN)
└── demo/
    ├── package.json
    ├── tsconfig.json
    ├── fixtures.ts               # Synthetic Acme Corp customer DB, poisoned ticket, benign ticket
    └── run_demo.ts               # 60s 3-act runnable demo (offline scripted default + optional --live flag)
```

---

## 2. Canonical Cryptographic Encodings & Domain Separation

1. **RFC 8785 JCS (`internal/jcs`):**
   - Object keys sorted lexicographically by UTF-16 code units (standard ASCII/Unicode codepoint order for ASCII keys), no extraneous whitespace, standard JSON string escaping, canonical number formatting.
2. **SHA-256 Digest Format:** `"sha256:" + lowercase_hex(sha256(bytes))` (71 chars total).
3. **Ed25519 Signature Encoding:** `"base64url:" + base64.RawURLEncoding.EncodeToString(sig64)` (raw unpadded URL-safe base64).
4. **Public Key File Format (`--pubkey` / `--approver-pub`):** Single-line `"ed25519:" + base64.RawURLEncoding.EncodeToString(pub32)` (or raw base64url 32-byte key; parser accepts optional `"ed25519:"` prefix).
5. **Domain Separation Bytes:**
   - **Step-Up Approval Signing Input:** `[]byte("tg-approval-v1\x00") || JCS(approval_payload)`
   - **AER-1 Receipt Signing Input:** `[]byte("taintguard-aer1-ed25519-v1\x00") || JCS(receipt_without_signature_field)`
   - **Metadata Hash (`metadata_hash`):** `sha256(JCS({ receipt_schema_version, receipt_id, created_at, tool, provenance_class, execution_context, taintguard_ext }))`
   - **Receipt Leaf Hash (for `prev_receipt_hash` & Merkle tree):** `sha256(JCS(full_signed_receipt))`
   - **Merkle Root (`workflow_merkle_root`):** Binary SHA-256 Merkle root over all receipt leaf hashes in the session `[leaf_0, ..., leaf_n]` (duplicate last node on odd level; `leaf_i = sha256(0x00 || raw_leaf_hash_bytes)`, `node = sha256(0x01 || left || right)`).

---

## 3. HTTP Sidecar Endpoints (`127.0.0.1:8787` default)

### `GET /healthz`
Returns `200 OK`: `{ "status": "ok", "policy_mode": "strict", "key_id": "tg-sidecar-2026-01" }`

### `POST /v1/evaluate` (Phase 1 — Authoritative Decision + Fail-Safe Taint Advance)
**Request JSON (NO `effect_class` field allowed — reject unknown fields or ignore caller effect!):**
```json
{
  "tenant_id": "tenant_acme",
  "session_id": "sess_001",
  "tool_name": "issue_stripe_refund",
  "args": { "order_id": "ORD-104822", "amount_cents": 4500, "customer_id": "cust_alice" },
  "model": { "name": "mock-llm", "version": "v0.1" },
  "approval_token": {
    "payload": {
      "domain_sep": "tg-approval-v1",
      "approval_nonce": "apv_...",
      "tenant_id": "tenant_acme",
      "session_id": "sess_001",
      "tool_name": "issue_stripe_refund",
      "tool_version": "1.2.0",
      "args_jcs_sha256": "sha256:...",
      "issued_at": "2026-12-25T15:00:00Z",
      "expires_at": "2026-12-25T15:05:00Z",
      "approver_id": "ops_lead_jane"
    },
    "signature": "base64url:..."
  }
}
```
*Note: `approval_token` is optional (`null`/omitted when not supplying step-up override).*

**Response JSON (`200 OK` on ALLOW/DENY/REQUIRE_APPROVAL; `400` on malformed JSON):**
```json
{
  "decision": "ALLOW",
  "rule_id": "POLICY_ALLOW",
  "prev_state": "PRIV",
  "next_state": "PRIV",
  "exec_ticket_id": "tkt_01...",
  "latency_ms": 0.42,
  "receipt": null
}
```
- When `decision == "ALLOW"`: taint has ALREADY advanced to `next_state` AND any `approval_nonce` has ALREADY been burned. `exec_ticket_id` is non-empty; `receipt` is `null` (finalized in Phase 2 `/v1/commit`).
- When `decision == "DENY"` or `"REQUIRE_APPROVAL"`: `exec_ticket_id` is `""`, and `receipt` is the **immediately finalized & signed `AER-1` v0.4 receipt** already written to `receipts.jsonl`.

**Canonical `rule_id` Values:**
- `UNKNOWN_TOOL` (tool absent from `policy.yaml`)
- `ARG_BOUND_EXCEEDED` (e.g. `amount_cents > max_amount_cents` without step-up approval -> returns `REQUIRE_APPROVAL` if `require_approval_above_cents` configured, else `DENY`)
- `STRICT_RULE_OF_TWO` (`mode: strict` blocks `UNTRUSTED -> READ_PRIVATE`)
- `LETHAL_TRIFECTA_BLOCK_WRITE` (`TAINTED_PRIV` blocks `WRITE_PRIVILEGED`)
- `LETHAL_TRIFECTA_BLOCK_EGRESS` (`TAINTED_PRIV` blocks `EGRESS_EXTERNAL`)
- `UNTRUSTED_WRITE_REQUIRES_APPROVAL` (`UNTRUSTED` blocks `WRITE_PRIVILEGED`)
- `INVALID_APPROVAL_SIGNATURE` (Ed25519 sig invalid — returned BEFORE touching nonce store!)
- `APPROVAL_EXPIRED_OR_TTL_EXCEEDED` (`expires_at - issued_at > 300s`, expired, or future skew `>30s`)
- `APPROVAL_BINDING_MISMATCH` (`domain_sep`, `tenant_id`, `session_id`, `tool_name`, `tool_version`, or `args_jcs_sha256` mismatch)
- `NONCE_ALREADY_CONSUMED` (replay of previously burned `approval_nonce`)
- `STEP_UP_APPROVAL_ALLOW` (valid single-use approval unlocked action)
- `POLICY_ALLOW` (normal policy allow)

### `POST /v1/commit` (Phase 2 — Seal Real `output_hash` + Finalize Signed `AER-1` Receipt)
**Request JSON:**
```json
{
  "exec_ticket_id": "tkt_01...",
  "status": "ok",
  "output": { "refund_id": "re_123", "amount_cents": 4500 }
}
```
*(Alternatively accepts `"output_sha256": "sha256:..."` if caller hashes raw output directly.)*

**Response JSON (`200 OK`, or `404` unknown ticket / `409` ticket already committed):**
```json
{
  "committed": true,
  "receipt": { "...finalized AER-1 v0.4 Ed25519 receipt..." }
}
```

### `POST /v1/declassify` (Verify Strict Schema & Charge Session Shannon Bit-Budget)
**Request JSON:**
```json
{
  "tenant_id": "tenant_acme",
  "session_id": "sess_001",
  "model": { "name": "mock-llm", "version": "v0.1" },
  "schema_fields": [
    { "name": "order_id", "kind": "regex_id", "pattern": "^ORD-[0-9]{6}$", "max_length": 10 },
    { "name": "reason", "kind": "enum", "values": ["damaged", "late", "wrong_item", "other"] },
    { "name": "wants_refund", "kind": "boolean" }
  ],
  "extracted_value": { "order_id": "ORD-104822", "reason": "damaged", "wants_refund": true }
}
```
**Validation Rules in Go (`internal/declassify`):**
1. Reject any `kind` not in `{"enum", "boolean", "bounded_int", "iso_date", "regex_id"}` (`DENY: DISALLOWED_FIELD_KIND` — free-text `"string"` is ALWAYS rejected!).
2. For `enum`: `1 <= len(values) <= 32`; bits $= \max(1, \lceil \log_2(\text{len}) \rceil)$; `extracted_value[name]` must match an exact enum literal.
3. For `boolean`: bits $= 1$; value must be JSON boolean.
4. For `bounded_int`: `max >= min`, `max - min <= 1048576` ($\le 20$ bits); bits $= \max(1, \lceil \log_2(\text{max} - \text{min} + 1) \rceil)$; value must be int within `[min, max]`.
5. For `iso_date`: bounded range `min_year..max_year` (`<= 100` years); bits $= \lceil \log_2(\text{days}) \rceil$; value matches `YYYY-MM-DD`.
6. For `regex_id`:
   - Must start with `^` and end with `$`, `max_length <= 32`.
   - **REJECT** any pattern containing whitespace (`\s`, literal space, `\t`, `\n`), unescaped `.` (wildcard), `.*`, `.+`, `*`, `+`, or open quantifiers `{n,}` (`DENY: UNSAFE_REGEX_PATTERN`).
   - Compute conservative bit entropy from anchored character classes + fixed/bounded quantifiers `{n}` or `{n,m}` (e.g., `[0-9]{6}` -> $\lceil 6 \log_2 10 \rceil = 20$ bits; `[A-Z0-9]{4}` -> $\lceil 4 \log_2 36 \rceil = 21$ bits). **REJECT** if field entropy `> 40` bits (`DENY: FIELD_ENTROPY_EXCEEDED`).
   - Verify `extracted_value[name]` is a string matching pattern with `len <= max_length`.
7. Check per-session budget from `policy.yaml` (`max_declassified_bits_per_session: 64`, `max_quarantine_calls_per_session: 3`). If exceeded -> `DENY: DECLASSIFICATION_BUDGET_EXCEEDED` (plus signed `AER-1` receipt!).
8. On `ALLOW`: increment session call count & total bits **without adding `UNTRUSTED` taint**, emit signed `AER-1` receipt with `tool.name = "quarantine.extract"`, `declassification_schema_hash`, `declassified_bits_charged`, and `session_declassified_bits_total`.

**Response JSON:**
```json
{
  "decision": "ALLOW",
  "rule_id": "DECLASSIFY_ALLOW",
  "bits_charged": 23,
  "session_bits_total": 23,
  "session_calls_total": 1,
  "schema_hash": "sha256:...",
  "receipt": { "...signed AER-1 v0.4 receipt..." }
}
```

---

## 4. `AER-1` v0.4 Signed Receipt JSON Structure

```json
{
  "receipt_schema_version": "0.4",
  "receipt_id": "rcpt_...",
  "created_at": "2026-12-25T15:00:00.123Z",
  "tool": { "name": "send_external_email", "version": "1.0.0", "scope": "EGRESS_EXTERNAL" },
  "provenance_class": "sidecar_enforced",
  "canonical_byte_length": 492,
  "input_hash": "sha256:...",
  "output_hash": "sha256:...",
  "metadata_hash": "sha256:...",
  "execution_context": {
    "tenant_id": "tenant_acme",
    "session_id": "sess_001",
    "model": { "name": "mock-llm", "version": "v0.1" }
  },
  "taintguard_ext": {
    "policy_mode": "strict",
    "policy_decision": "DENY",
    "rule_id": "LETHAL_TRIFECTA_BLOCK_EGRESS",
    "taint_transition": { "from": "TAINTED_PRIV", "to": "TAINTED_PRIV" },
    "declassification_schema_hash": null,
    "declassified_bits_charged": 0,
    "session_declassified_bits_total": 0,
    "approval_nonce": null,
    "approver_id": null,
    "chain": {
      "seq": 3,
      "prev_receipt_hash": "sha256:...",
      "workflow_merkle_root": "sha256:..."
    }
  },
  "signature": {
    "alg": "Ed25519",
    "domain_sep": "taintguard-aer1-ed25519-v1",
    "key_id": "tg-sidecar-2026-01",
    "sig": "base64url:..."
  }
}
```
- `canonical_byte_length` is the exact UTF-8 byte length of `JCS(input_args)` (or canonical input payload).
- For `seq == 1` in a session, `prev_receipt_hash` is `"sha256:0000000000000000000000000000000000000000000000000000000000000000"`.
- `taintguard verify <receipts.jsonl> --pubkey <path>` validates EVERY line's Ed25519 signature, `metadata_hash`, per-session `seq` + `prev_receipt_hash` continuity, and recomputed `workflow_merkle_root`. Exits `0` only if 100% valid; exits non-zero with exact failing line & reason on any tampering.
