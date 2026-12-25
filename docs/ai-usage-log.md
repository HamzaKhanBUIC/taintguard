# AI Usage Log — taintguard

> DS-930 §1.4.3: Log **per task or PR** (not every individual chat turn).
> Do **NOT** paste secrets, API keys, passwords, or raw PII. A prompt hash alone is **insufficient** — write a 1–2 sentence summary.

## Risk Tiers
- **Low**: Inline autocomplete / minor formatting
- **Medium**: Design-impacting code, refactors, or docs
- **High**: Class 2 confidential data, autonomous edits/commands, auth/billing/PII/security changes

## Log Entries

| Timestamp (ISO) | User ID | Tool & Model | Prompt Summary (1–2 sentences, no secrets) | Max Data Class (+ PII Note) | Output Summary (Adopted/Modified/Rejected) | Linked Project / REQ / PR / Commit | Autonomous Actions (cmds, ext calls, approvals) | Risk Tier |
|---|---|---|---|---|---|---|---|---|
| `YYYY-MM-DDTHH:MMZ` | `@owner` | `ExampleTool / model-v1` | Initialized repo using DS-930 starter template. | `Class 1 (Public, no PII)` | Adopted starter files; verified JSON/YAML. | `PR #1 / init` | Local bootstrap script approved by human. | `Low` |
| `2026-12-25T15:11Z` | `@hamzaimran` | `Antigravity / Gemini Neon` | Bootstrapped DS-930 repo, wrote patched `docs/RFC-001.md`, authoritative `policy.yaml`, and `docs/CONTRACT_v0.1.md`. | `Class 1 (Public, no PII)` | Adopted and committed as root contract. | `main / 7430ed3` | Local DS-930 init script + git init. | `Medium` |
| `2026-12-25T15:19Z` | `@hamzaimran` | `Hydrogen Swarm / agy2 (Gemini Helium)` | Implemented Slice 1 Go policy sidecar (`cmd/taintguardd`), offline verifier/approver CLI (`cmd/taintguard`), core security packages (`internal/**`), and locked Go security tests; applied all Grok Review #2 hardening fixes. | `Class 1 (Public, synthetic test fixtures only)` | Adopted after DS-930 review + `go vet` + `go test -race` pass. | `wt/agy2-tg-v01 -> main` | Isolated git worktree build, `go test -race`, CLI smoke test. | `High` |
| `2026-12-25T15:24Z` | `@hamzaimran` | `Hydrogen Swarm / agy2 (Gemini Helium)` | Implemented Slice 2 TypeScript SDK (`sdk/ts`), locked TS security tests, and 60-second offline/live 3-act demo (`demo/`); applied all Grok Review #1 High/Medium regex/ReDoS/Unicode/commit hardening fixes. | `Class 1 (Public, synthetic test fixtures only)` | Adopted after DS-930 review + `tsc --noEmit` + 16/16 locked tests pass. | `wt/grok-tg-v01 -> main` | Isolated git worktree build, `npm test`, live 3-act demo verification. | `High` |
| `2026-12-25T15:25Z` | `@hamzaimran` | `Hydrogen Swarm / grok (grok-4.7)` | Executed read-only DS-930 cross-model security reviews of Slice 1 (Go) and Slice 2 (TS SDK + Demo), catching regex escape/ReDoS holes, tail-truncation checkpoint gap, restart state durability, and non-loopback bind risk. | `Class 1 (Public, no secrets)` | Adopted all Critical/High/Medium findings as locked regression fixes. | `main / pre-merge reviews` | Read-only cross-model audit (`mode="review"`). | `High` |
| `2026-12-25T15:44Z` | `@hamzaimran` | `Hydrogen Swarm / agy2 (Gemini Helium)` | Built reproducible adversarial benchmark harness (`benchmarks/dataset.py`, `benchmarks/run_benchmark.py`, `benchmarks/locked_benchmark_test.py`), restartable Colab GPU notebook (`benchmarks/colab_taintguard_eval.ipynb`), wired DS-930 GitHub Actions CI, and updated `README.md`. | `Class 1 (Public, synthetic benchmark fixtures only)` | Adopted after Grok Review #3 hardening fixes (`0d90f0b`), 8/8 locked tests, and fresh CPU baseline verification. | `wt/agy2-tg-bench-ci -> main / d6ec880` | Isolated git worktree build, `go test -race`, Python `unittest`, local CPU benchmark against compiled `taintguardd`. | `Medium` |
| `2026-12-25T15:46Z` | `@hamzaimran` | `Hydrogen Swarm / grok (grok-4.7)` | Executed read-only DS-930 cross-model Review #3 on benchmark harness, Colab GPU notebook, and `.github/workflows/ds930-ci.yml`, catching Python-only cross-tenant deny accounting, Colab CUDA/T4/resume hazards, undrained daemon pipes, and unpinned CI actions / Semgrep container Node bug. | `Class 1 (Public, no secrets)` | Adopted all 8 High, 12 Medium, and 3 Low fixes in `0d90f0b` with added locked regression tests. | `wt/agy2-tg-bench-ci / 0d90f0b` | Read-only cross-model audit (`mode="review"`). | `Medium` |
