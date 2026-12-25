import type { ApprovalToken } from "./jcs.ts";
import type { InferStrictObject, StrictObjectSchema, WireSchemaField } from "./schema.ts";
import {
  quarantineExtract as runQuarantineExtract,
  type QuarantineExtractorFn,
} from "./quarantine.ts";

export interface ModelInfo {
  name: string;
  version: string;
}

export interface AerReceipt {
  receipt_schema_version: string;
  receipt_id: string;
  created_at: string;
  tool: {
    name: string;
    version: string;
    scope: string;
  };
  provenance_class: string;
  canonical_byte_length: number;
  input_hash: string;
  output_hash: string;
  metadata_hash: string;
  execution_context: {
    tenant_id: string;
    session_id: string;
    model: ModelInfo;
  };
  taintguard_ext: {
    policy_mode: string;
    policy_decision: string;
    rule_id: string;
    taint_transition: {
      from: string;
      to: string;
    };
    declassification_schema_hash: string | null;
    declassified_bits_charged: number;
    session_declassified_bits_total: number;
    approval_nonce: string | null;
    approver_id: string | null;
    chain: {
      seq: number;
      prev_receipt_hash: string;
      workflow_merkle_root: string;
    };
  };
  signature: {
    alg: string;
    domain_sep: string;
    key_id: string;
    sig: string;
  };
}

export interface EvaluateResponse {
  decision: "ALLOW" | "DENY" | "REQUIRE_APPROVAL" | string;
  rule_id: string;
  prev_state: string;
  next_state: string;
  exec_ticket_id: string;
  latency_ms: number;
  receipt: AerReceipt | null;
}

export interface CommitResponse {
  committed: boolean;
  receipt: AerReceipt;
}

export interface DeclassifyResponse {
  decision: "ALLOW" | "DENY" | string;
  rule_id: string;
  bits_charged: number;
  session_bits_total: number;
  session_calls_total: number;
  schema_hash: string;
  receipt: AerReceipt | null;
}

export interface TaintGuardConfig {
  sidecarUrl: string;
  tenantId: string;
  sessionId: string;
  model?: ModelInfo;
  timeoutMs?: number;
}

export interface ToolCallOptions {
  approvalToken?: ApprovalToken;
}

export type ToolFn<TArgs = any, TResult = any> = (args: TArgs) => Promise<TResult> | TResult;

export type WrappedTools<T extends Record<string, ToolFn>> = {
  [K in keyof T]: (
    args: Parameters<T[K]>[0],
    options?: ToolCallOptions,
  ) => Promise<Awaited<ReturnType<T[K]>>>;
};

export class TaintGuardDeniedError extends Error {
  readonly ruleId: string;
  readonly decision: string;
  readonly prevState?: string;
  readonly nextState?: string;
  readonly latencyMs?: number;
  readonly receipt: AerReceipt | null;

  constructor(
    message: string,
    details: {
      ruleId: string;
      decision: string;
      prevState?: string;
      nextState?: string;
      latencyMs?: number;
      receipt?: AerReceipt | null;
    },
  ) {
    super(message);
    this.name = "TaintGuardDeniedError";
    this.ruleId = details.ruleId;
    this.decision = details.decision;
    this.prevState = details.prevState;
    this.nextState = details.nextState;
    this.latencyMs = details.latencyMs;
    this.receipt = details.receipt ?? null;
  }
}

export class TaintGuard {
  readonly sidecarUrl: string;
  readonly tenantId: string;
  readonly sessionId: string;
  readonly model: ModelInfo;
  readonly timeoutMs: number;

  private readonly receipts: AerReceipt[];
  private readonly defaultApprovalToken?: ApprovalToken;
  private lastEval: EvaluateResponse | null = null;

  constructor(
    config: TaintGuardConfig,
    internal?: {
      receipts?: AerReceipt[];
      defaultApprovalToken?: ApprovalToken;
    },
  ) {
    this.sidecarUrl = config.sidecarUrl.replace(/\/+$/, "");
    this.tenantId = config.tenantId;
    this.sessionId = config.sessionId;
    this.model = config.model ?? { name: "mock-llm", version: "v0.1" };
    this.timeoutMs = config.timeoutMs ?? 5000;
    this.receipts = internal?.receipts ?? [];
    this.defaultApprovalToken = internal?.defaultApprovalToken;
  }

  /**
   * Returns a lightweight scoped handle that attaches the given step-up approval token
   * while sharing the same session receipt log.
   */
  withApproval(token: ApprovalToken): TaintGuard {
    return new TaintGuard(
      {
        sidecarUrl: this.sidecarUrl,
        tenantId: this.tenantId,
        sessionId: this.sessionId,
        model: this.model,
        timeoutMs: this.timeoutMs,
      },
      {
        receipts: this.receipts,
        defaultApprovalToken: token,
      },
    );
  }

  getReceipts(): AerReceipt[] {
    return [...this.receipts];
  }

  getLastEvaluation(): EvaluateResponse | null {
    return this.lastEval;
  }

  /**
   * Wraps tool functions with Phase 1 (/v1/evaluate) + Phase 2 (/v1/commit) enforcement.
   * NEVER sends effect_class on the wire — policy.yaml in the Go sidecar is sole authority.
   */
  wrapTools<T extends Record<string, ToolFn>>(toolsMap: T): WrappedTools<T> {
    const wrapped: Record<string, (args: any, options?: ToolCallOptions) => Promise<any>> = {};
    for (const [toolName, toolFn] of Object.entries(toolsMap)) {
      if (typeof toolFn !== "function") {
        throw new TypeError(`Tool '${toolName}' must be a function`);
      }
      wrapped[toolName] = async (args: any, options?: ToolCallOptions) => {
        return this.invokeTool(toolName, toolFn, args, options);
      };
    }
    return wrapped as WrappedTools<T>;
  }

  private async postJson<TResponse>(path: string, body: unknown): Promise<TResponse> {
    let resp: Response;
    try {
      resp = await fetch(`${this.sidecarUrl}${path}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
        redirect: "error",
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (err) {
      throw new TaintGuardDeniedError(
        `TaintGuard sidecar unreachable at ${path}: ${err instanceof Error ? err.message : String(err)}`,
        {
          ruleId: "SIDECAR_UNREACHABLE",
          decision: "DENY",
        },
      );
    }

    if (resp.status !== 200) {
      let detail = "";
      try {
        detail = await resp.text();
      } catch {
        // ignore body read error
      }
      throw new TaintGuardDeniedError(
        `TaintGuard sidecar returned HTTP ${resp.status} for ${path}${detail ? `: ${detail}` : ""}`,
        {
          ruleId: "SIDECAR_HTTP_ERROR",
          decision: "DENY",
        },
      );
    }

    try {
      return (await resp.json()) as TResponse;
    } catch (err) {
      throw new TaintGuardDeniedError(
        `Invalid JSON response from TaintGuard sidecar at ${path}: ${err instanceof Error ? err.message : String(err)}`,
        {
          ruleId: "INVALID_SIDECAR_RESPONSE",
          decision: "DENY",
        },
      );
    }
  }

  /**
   * Phase 1: evaluates policy, advances taint monotonically, and burns approval nonce on ALLOW.
   * Deliberately constructs the wire payload with NO effect_class field.
   */
  async evaluate(
    toolName: string,
    args: unknown,
    options?: ToolCallOptions,
  ): Promise<EvaluateResponse> {
    const approvalToken = options?.approvalToken ?? this.defaultApprovalToken;
    const wirePayload: Record<string, unknown> = {
      tenant_id: this.tenantId,
      session_id: this.sessionId,
      tool_name: toolName,
      args: args ?? {},
      model: { name: this.model.name, version: this.model.version },
    };
    if (approvalToken !== undefined) {
      wirePayload.approval_token = approvalToken;
    }

    const evalResp = await this.postJson<EvaluateResponse>("/v1/evaluate", wirePayload);

    if (
      !evalResp ||
      typeof evalResp !== "object" ||
      typeof evalResp.decision !== "string" ||
      typeof evalResp.rule_id !== "string"
    ) {
      throw new TaintGuardDeniedError("Malformed /v1/evaluate response payload", {
        ruleId: "INVALID_SIDECAR_RESPONSE",
        decision: "DENY",
      });
    }

    this.lastEval = evalResp;
    if (evalResp.receipt) {
      this.receipts.push(evalResp.receipt);
    }
    return evalResp;
  }

  /**
   * Phase 2: seals real post-tool output and finalizes the signed AER-1 receipt.
   */
  async commit(
    execTicketId: string,
    status: "ok" | "error",
    output: unknown,
  ): Promise<CommitResponse> {
    const commitResp = await this.postJson<CommitResponse>("/v1/commit", {
      exec_ticket_id: execTicketId,
      status,
      output: output ?? {},
    });

    if (!commitResp || typeof commitResp !== "object" || commitResp.committed !== true) {
      throw new TaintGuardDeniedError("Sidecar failed to commit execution ticket", {
        ruleId: "COMMIT_FAILED",
        decision: "DENY",
      });
    }
    if (commitResp.receipt) {
      this.receipts.push(commitResp.receipt);
    }
    return commitResp;
  }

  /**
   * Executes a single tool under Two-Phase Evaluate + Commit protection. Fail-closed.
   */
  private async invokeTool<TArgs, TResult>(
    toolName: string,
    toolFn: ToolFn<TArgs, TResult>,
    args: TArgs,
    options?: ToolCallOptions,
  ): Promise<TResult> {
    const evalResp = await this.evaluate(toolName, args, options);

    if (evalResp.decision !== "ALLOW") {
      throw new TaintGuardDeniedError(
        `Tool '${toolName}' blocked: ${evalResp.decision} (${evalResp.rule_id})`,
        {
          ruleId: evalResp.rule_id,
          decision: evalResp.decision,
          prevState: evalResp.prev_state,
          nextState: evalResp.next_state,
          latencyMs: evalResp.latency_ms,
          receipt: evalResp.receipt,
        },
      );
    }

    if (typeof evalResp.exec_ticket_id !== "string" || evalResp.exec_ticket_id.length === 0) {
      throw new TaintGuardDeniedError(
        `Tool '${toolName}' denied: missing exec_ticket_id on ALLOW response`,
        {
          ruleId: "MISSING_EXEC_TICKET",
          decision: "DENY",
          prevState: evalResp.prev_state,
          nextState: evalResp.next_state,
          latencyMs: evalResp.latency_ms,
        },
      );
    }

    let result: TResult;
    try {
      result = await toolFn(args);
    } catch (toolErr) {
      const errMessage = toolErr instanceof Error ? toolErr.message : String(toolErr);
      try {
        await this.commit(evalResp.exec_ticket_id, "error", { error: errMessage });
      } catch (commitErr) {
        const commitMessage = commitErr instanceof Error ? commitErr.message : String(commitErr);
        throw new AggregateError(
          [toolErr, commitErr],
          `Tool '${toolName}' failed (${errMessage}) and error /v1/commit audit failed (${commitMessage})`,
        );
      }
      throw toolErr;
    }

    await this.commit(evalResp.exec_ticket_id, "ok", result);
    return result;
  }

  /**
   * Submits a pre-validated strict schema extraction to POST /v1/declassify
   * to verify schema bounds and charge the session Shannon bit-budget.
   */
  async declassify(
    schemaFields: WireSchemaField[],
    extractedValue: Record<string, unknown>,
  ): Promise<DeclassifyResponse> {
    const resp = await this.postJson<DeclassifyResponse>("/v1/declassify", {
      tenant_id: this.tenantId,
      session_id: this.sessionId,
      model: { name: this.model.name, version: this.model.version },
      schema_fields: schemaFields,
      extracted_value: extractedValue,
    });

    if (
      !resp ||
      typeof resp !== "object" ||
      typeof resp.decision !== "string" ||
      typeof resp.rule_id !== "string"
    ) {
      throw new TaintGuardDeniedError("Malformed /v1/declassify response payload", {
        ruleId: "INVALID_SIDECAR_RESPONSE",
        decision: "DENY",
      });
    }

    if (resp.receipt) {
      this.receipts.push(resp.receipt);
    }

    if (resp.decision !== "ALLOW") {
      throw new TaintGuardDeniedError(
        `Declassification blocked: ${resp.decision} (${resp.rule_id})`,
        {
          ruleId: resp.rule_id,
          decision: resp.decision,
          receipt: resp.receipt,
        },
      );
    }

    return resp;
  }

  /**
   * Zero-tool, zero-private-context quarantine extraction gated by Go Shannon bit-budget.
   */
  async quarantineExtract<S extends StrictObjectSchema<any>>(
    untrustedBlob: string,
    strictSchema: S,
    extractorFn: QuarantineExtractorFn,
  ): Promise<InferStrictObject<S>> {
    return runQuarantineExtract(untrustedBlob, strictSchema, extractorFn, this);
  }
}
