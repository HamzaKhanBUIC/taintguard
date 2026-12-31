# AGENTS.md — taintguard

> **Single Source of Truth** for all AI coding agents. Aligned with **DS-930 (v1.0, Dec 2026)**. Strictly `<200` lines.

## 1. Project Overview
- **Project**: `taintguard` (v0.1 PoC)
- **Stack**: Go 1.24+ (`cmd/taintguardd`, `cmd/taintguard`, `internal/**`) + TypeScript / Node 24 (`sdk/ts`, `demo/`) + Python 3.12+ (`sdk/py`, `benchmarks/`)
- **Purpose**: Developer-first deterministic runtime security sidecar & SDK for production action-taking AI agents: authoritative `policy.yaml`, monotonic Lethal-Trifecta session taint lattice (`mode: strict` Rule-of-Two default), Shannon bit-budgeted `quarantine.extract()`, single-use argument-bound Ed25519 step-up approvals, and offline-verifiable `AER-1` v0.4 Ed25519 Merkle execution receipts.
- **Explicit Non-Goals (v0.1)**: NO web dashboard, NO billing, NO multi-tenant SaaS auth UI, NO custom domain, NO IDE/editor hook scanner, NO LLM-as-a-judge guardrail inside the policy engine.

## 2. Canonical Commands
- **Go Vet & Race Tests**: `go vet ./...` and `go test -race -v ./...`
- **Go Build**: `go build -o bin/taintguardd ./cmd/taintguardd` and `go build -o bin/taintguard ./cmd/taintguard`
- **TS SDK Typecheck & Tests**: `cd sdk/ts && npm run typecheck && npm test`
- **Python SDK Locked Tests (stdlib-only)**: `make build && python3 -m unittest discover -s sdk/py/tests/locked -p 'test_*.py' -v`
- **3-Act Demo (Offline Zero-API-Key Default)**: `npm run demo` (optional `-- --live` with env API key)
- **Receipt Verification**: `./bin/taintguard verify demo/out/receipts.jsonl --pubkey demo/out/issuer.pub`
- Never claim a check passed without running it and reporting real output.

## 3. Data Classification & Secrets (Non-Negotiable)
- **Class 1 (Public)**: OSS code, RFC, synthetic dummy demo fixtures — OK.
- **Class 3 (Secret)**: Real API keys, real PII, production private keys — **NEVER read, print, or commit**.
- Never inspect `.env`, `.env.*`, `secrets/**`, `~/.ssh`, `~/.aws`, `~/.config/gcloud`, `~/.azure`, `~/.kube/config`, or `~/.gnupg`.
- Demo & test Ed25519 keys must be **ephemeral generated at runtime or synthetic test-only fixtures** clearly labeled `TEST_ONLY`.

## 4. Hard Security Invariants (NEVER VIOLATE)
1. **Authoritative Policy Registry**: `POST /v1/evaluate` MUST NEVER trust a caller-supplied `effect_class`. Only `policy.yaml` maps `tool_name -> effect_class + arg bounds`. Unknown tools fail closed (`DENY: UNKNOWN_TOOL`).
2. **Fail-Closed Everywhere**: Sidecar unreachable, malformed JSON, invalid schema, unknown tool, invalid signature, or budget exhaustion MUST deny execution.
3. **Two-Phase Commit Crash Safety**: `POST /v1/evaluate` monotonically advances session taint AND burns single-use `approval_nonce` **BEFORE** returning `ALLOW` + `exec_ticket_id`. `POST /v1/commit` seals post-tool `output_hash` and finalizes the Merkle-chained `AER-1` receipt.
4. **Signature-Before-Nonce DoS Protection**: Step-up Ed25519 signature MUST verify BEFORE checking or mutating the consumed-nonce store; enforce `expires_at - issued_at <= 300s`.
5. **Bounded Declassification (`quarantine.extract()`)**: Hard per-session Shannon bit-budget (`max_declassified_bits_per_session: 64`, `max_quarantine_calls: 3`). Reject free-text `string`, whitespace (`\s`/space), wildcards (`.*`/`.+`), and regex fields `> 40` bits or `maxLength > 32`.
6. **Domain-Separated JCS Signing**:
   - Approvals: `"tg-approval-v1\x00" || JCS(approval_payload)`
   - Receipts: `"taintguard-aer1-ed25519-v1\x00" || JCS(receipt_without_signature)`

## 5. Human-Locked Tests & 2-Strike Stop Rule
- **DO NOT edit, weaken, delete, or skip locked security tests** (`internal/locked_security_test.go`, `sdk/ts/tests/locked/**`, `sdk/py/tests/locked/**`). If one fails, stop and fix the implementation.
- **2-Strike Stop Rule**: If the same fix fails twice, STOP and report both attempts + observed facts.
- **Dependency Minimalism**: Go core uses Go stdlib + `gopkg.in/yaml.v3` ONLY. No unapproved dependencies.

## 6. Key References
- Architecture & Threat Model: `docs/RFC-001.md`
- Exact Wire & Receipt Contract: `docs/CONTRACT_v0.1.md`
- Authoritative Demo Policy: `policy.yaml`
- AI Usage Log: `docs/ai-usage-log.md`
