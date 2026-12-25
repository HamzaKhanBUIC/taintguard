# Security Policy

## Supported Versions

Security updates and advisories are currently provided for the following release line:

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |
| `< 0.1.0` | No |

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities via public GitHub issues, pull requests, or discussions.**

Report vulnerabilities privately through GitHub Security Advisories:

- **Private Advisory Form:** <https://github.com/HamzaKhanBUIC/taintguard/security/advisories/new>

When submitting a report, please include:

1. Affected component (`taintguardd`, `taintguard` CLI, `@taintguard/sdk`, policy parser, JCS canonicalizer, receipt verifier, or benchmark harness).
2. Exact version or commit SHA and runtime environment (OS, Go/Node.js/Python versions).
3. Minimal reproduction steps, proof-of-concept payload, or failing test case (using **synthetic test data only** — never include real customer PII, production API keys, or private keys).
4. Impact assessment (e.g., taint-lattice bypass, nonce replay, bit-budget bypass, signature forgery, receipt chain forgery, or denial of service).

### Coordinated Disclosure Expectations

- **Initial acknowledgement:** Within 72 hours of submission.
- **Triage & remediation:** Confirmed issues are assigned a severity rating, patched alongside a regression test in the locked security test suites, and released with a GitHub Security Advisory.
- **Credit:** Reporters are credited in the advisory unless they prefer anonymity.

## Scope & Honest Threat Model

TaintGuard's architecture, security guarantees, and explicit limitations are documented in [`docs/RFC-001.md`](docs/RFC-001.md) and [`docs/CONTRACT_v0.1.md`](docs/CONTRACT_v0.1.md).

### In Scope

- **Go Policy Sidecar (`cmd/taintguardd`, `internal/**`):** Authoritative `policy.yaml` enforcement (fail-closed `UNKNOWN_TOOL`), 4-state monotonic session taint lattice (`strict` and `standard` modes), two-phase `/v1/evaluate` + `/v1/commit` crash safety, Shannon bit-budget accounting (`/v1/declassify`), `tg-approval-v1` signature-before-nonce verification (`TTL <= 300s`), RFC 8785 JCS canonicalization, durable receipt/nonce recovery, and loopback bind guardrails.
- **Offline CLI (`cmd/taintguard`):** `AER-1` v0.4 Ed25519 signature verification, `metadata_hash` verification, per-session `prev_receipt_hash` continuity, `workflow_merkle_root` recomputation, signed checkpoint head verification, key generation, and approval signing.
- **TypeScript SDK (`sdk/ts/src/**`):** Fail-closed sidecar client (never sending `effect_class`), `zStrict` schema validation (rejecting free-text `string`, whitespace, wildcards, ReDoS patterns, and `> 40`-bit regex fields), and `quarantineExtract()` isolation wrapper.

### Trust Boundary (`v0.1` vs. `v0.2+`)

- **`v0.1` Trust Boundary:** The **host application process** (agent orchestrator + TypeScript SDK) is trusted to route tool invocations through `taintguardd`. The **LLM outputs and ingested external tool data** are untrusted. Only Go's `policy.yaml` is authoritative for tool capability classification and argument bounds; caller-supplied `effect_class` values are never trusted.
- **`v0.2+` Planned Hardening:** Moving downstream API credentials (e.g., Stripe, SQL, SMTP) and privileged tool execution directly behind the Go sidecar/broker so that even a compromised host application process cannot bypass policy enforcement or access credentials directly.
- **Deployment Network Hygiene:** `taintguardd` binds exclusively to loopback (`127.0.0.1:8787`) by default and refuses non-loopback addresses unless `--allow-non-loopback` is explicitly supplied. Never expose the sidecar directly to untrusted networks without mutual authentication and transport encryption.

### Bounded Residual Semantic Risk

As documented in [`docs/RFC-001.md`](docs/RFC-001.md) §4, `quarantine.extract()` eliminates arbitrary indirect prompt-injection hijacking and free-text/Base64/hex/paraphrased data exfiltration (the quarantined sub-LLM receives zero private context and zero tools; the privileged session never ingests raw untrusted prose). However, it **does not eliminate bounded semantic manipulation inside a valid finite domain** (for example, an attacker falsely claiming that an eligible, owned low-value order arrived `"damaged"` within a 4-value `enum`).

Mitigate residual semantic risk in production by combining TaintGuard with:
- Tight `policy.yaml` argument bounds (e.g., low auto-allow thresholds and mandatory step-up approval above threshold),
- Application-layer tenant and customer ownership verification on every extracted identifier, and
- Domain-specific fraud detection and rate limiting.

### Out of Scope for `v0.1`

- Compromise of the host application process or OS kernel bypassing the SDK in `v0.1`.
- Model accuracy or hallucination issues that remain strictly within allowed policy bounds.
- Synthetic `TEST_ONLY` fixtures, RFC 2606 `.invalid` addresses, or ephemeral Ed25519 keys generated at runtime for demos and unit tests.

## Offline Receipt Verification (`AER-1` v0.4)

Audit logs emitted by `taintguardd` can be verified completely offline without contacting the sidecar or any external service:

```bash
./bin/taintguard verify <receipts.jsonl> --pubkey <issuer.pub>
```

To also verify against a signed checkpoint anchor (detecting log truncation or rollback), pass `--head`:

```bash
./bin/taintguard verify <receipts.jsonl> --pubkey <issuer.pub> --head <receipts.jsonl.head.json>
```

Verification checks every receipt's domain-separated RFC 8785 JCS Ed25519 signature (`taintguard-aer1-ed25519-v1`), `metadata_hash`, per-session `seq` and `prev_receipt_hash` continuity, and recomputed `workflow_merkle_root`, exiting non-zero on any single-bit tamper or missing line.
