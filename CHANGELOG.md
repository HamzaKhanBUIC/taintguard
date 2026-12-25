# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-25

Initial public proof-of-concept release of TaintGuard: deterministic runtime capability and session-taint enforcement, Shannon bit-budgeted `quarantine.extract()`, single-use Ed25519 step-up approvals, and offline-verifiable `AER-1` v0.4 Ed25519 Merkle receipts for AI agents.

### Added

- **Go Policy Sidecar (`cmd/taintguardd`) & Core Engine (`internal/**`):**
  - Authoritative [`policy.yaml`](policy.yaml) tool registry and argument-bound validator (`internal/policy`) failing closed on unknown tools (`DENY: UNKNOWN_TOOL`) and rejecting caller-supplied `effect_class`.
  - 4-state monotonic Lethal-Trifecta session taint lattice (`CLEAN`, `PRIV`, `UNTRUSTED`, `TAINTED_PRIV`) in `internal/lattice` supporting `mode: strict` (Meta Agents Rule of Two default) and opt-in `mode: standard`.
  - Crash-safe two-phase `POST /v1/evaluate` and `POST /v1/commit` HTTP endpoints (`internal/server`), monotonically advancing session taint and atomically burning approval nonces before returning `ALLOW`.
  - Hardened `tg-approval-v1` single-use Ed25519 step-up approval verifier (`internal/approval`) enforcing signature verification before nonce-store access, exact JCS `args_jcs_sha256` binding, and `TTL <= 300s`.
  - Strict schema validator and per-session Shannon bit-budget tracker (`internal/declassify`, `POST /v1/declassify`) enforcing `<= 64` bits and `<= 3` calls per session, `<= 40` bits and `<= 32` characters per anchored wildcard/whitespace-free `regex_id`, and banning free-text `string` fields.
  - Zero-external-crypto RFC 8785 JSON Canonicalization Scheme (`internal/jcs`) and `AER-1` v0.4 Ed25519 Merkle receipt store (`internal/receipt`) with domain-separated signatures (`taintguard-aer1-ed25519-v1`), signed checkpoint head anchors (`.head.json`), and durable crash recovery.
  - Loopback-by-default bind protection (`127.0.0.1:8787`, requiring explicit `--allow-non-loopback` to bind externally) and minimal Go dependencies (stdlib + `gopkg.in/yaml.v3`).
  - Locked Go security, tamper, checkpoint, and durability test suite (`internal/locked_security_test.go`).
- **Offline Verification & Key CLI (`cmd/taintguard`):**
  - `taintguard verify <receipts.jsonl> --pubkey <path> [--head <path>]` for fully offline verification of Ed25519 JCS signatures, `metadata_hash`, per-session `prev_receipt_hash` continuity, `workflow_merkle_root`, and optional checkpoint anchors.
  - `taintguard keygen` and `taintguard approve` utilities for Ed25519 keypair generation and `tg-approval-v1` token signing.
- **TypeScript SDK (`sdk/ts`) & 60-Second 3-Act Demo (`demo`):**
  - Zero-runtime-dependency `@taintguard/sdk` exporting `TaintGuard`, `TaintGuardDeniedError`, `zStrict`, `quarantineExtract`, `quarantineExtractWithMeta`, and RFC 8785 JCS / Ed25519 helpers.
  - Fail-closed `wrapTools()` two-phase wrapper and `quarantineExtract()` zero-tool, zero-private-context extraction interface with compile-time and runtime schema guards.
  - 16 locked TypeScript SDK security tests (`sdk/ts/tests/locked/security.test.ts`).
  - Offline zero-API-key 3-act attack & defense demo (`demo/run_demo.ts`, plus optional `--live` mode) demonstrating unprotected Base64 exfiltration + unauthorized `$500` refund (Act 1), deterministic `<2ms` lattice blocking (Act 2), and safe autonomy with `quarantine.extract()`, tenant/customer ownership checks, `$45` auto-allow, `$250` step-up approval, and replay rejection (Act 3), verified offline by `taintguard verify`.
- **Reproducible Adversarial Benchmark Harness & Colab GPU Notebook (`benchmarks/`):**
  - Template-disjoint synthetic dataset generator (`benchmarks/dataset.py`, dataset `v0.1.0`, MIT, seed `20261225`, `70` validation / `170` held-out test, `template_overlap = 0`, `skeleton_overlap = 0`) using RFC 2606 `.invalid` domains and zero real PII.
  - Benchmark runner (`benchmarks/run_benchmark.py`) comparing Unprotected, Exact-Byte DLP, Probabilistic Guard (CPU lexical baseline locally; `protectai/deberta-v3-base-prompt-injection-v2` + `Qwen/Qwen2.5-7B-Instruct` on GPU), and real Go `taintguardd` (`mode: strict`) with offline `AER-1` verification and honest separation of `Residual Semantic Manip.`.
  - Restartable Google Colab GPU notebook (`benchmarks/colab_taintguard_eval.ipynb`) with auto 4-bit NF4 quantization on `< 20 GiB` GPUs and dataset-bound checkpointing (`--resume --checkpoint-every 25`).
  - Locked benchmark reproducibility and invariant test suite (`benchmarks/locked_benchmark_test.py`).
- **Static-First CI & Open-Source Documentation:**
  - 6-job DS-930 static-first GitHub Actions pipeline (`.github/workflows/ds930-ci.yml`): Lint & Typecheck, Semgrep SAST, gitleaks Secret Scan, Trivy Dependency & Misconfig Scan, Go/TS/Demo/Benchmark Tests + Go Coverage Gate, and CycloneDX/SPDX SBOM artifacts, with all third-party actions pinned to full 40-char commit SHAs.
  - Architecture RFC ([`docs/RFC-001.md`](docs/RFC-001.md)), wire & receipt contract ([`docs/CONTRACT_v0.1.md`](docs/CONTRACT_v0.1.md)), benchmark guide ([`benchmarks/README.md`](benchmarks/README.md)), [`LICENSE`](LICENSE) (MIT), [`SECURITY.md`](SECURITY.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), GitHub Issue Forms, and PR template.

[Unreleased]: https://github.com/HamzaKhanBUIC/taintguard/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/HamzaKhanBUIC/taintguard/releases/tag/v0.1.0
