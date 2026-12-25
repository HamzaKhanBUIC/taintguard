# Contributing to TaintGuard

Thank you for your interest in contributing to TaintGuard. This project enforces deterministic security invariants for action-taking AI agents, so clarity, minimal dependencies, and strict verification matter on every change.

> **Security issues:** Never open a public issue or PR for a vulnerability. Follow [`SECURITY.md`](SECURITY.md) and report privately via [GitHub Security Advisories](https://github.com/HamzaKhanBUIC/taintguard/security/advisories/new).

## Prerequisites

- **Go `1.24+`** — Sidecar (`cmd/taintguardd`), offline CLI (`cmd/taintguard`), and core packages (`internal/**`). Core Go code uses the Go standard library plus `gopkg.in/yaml.v3` only.
- **Node.js `24+`** — TypeScript SDK (`sdk/ts`) and 3-act demo (`demo`).
- **Python `3.12+`** — Reproducible adversarial benchmark harness (`benchmarks/`; Python stdlib only for CPU baseline and unit tests).
- **GNU Make** *(optional)* — Convenience targets in [`Makefile`](Makefile); all underlying commands also run directly on Linux, macOS, WSL2, and Windows PowerShell.

## Local Setup & Commands

1. Clone the repository and install Node.js dev dependencies for the SDK and demo:

```bash
git clone https://github.com/HamzaKhanBUIC/taintguard.git
cd taintguard
(cd sdk/ts && npm ci)
(cd demo && npm ci)
```

2. Build, test, run the offline 3-act demo, and run the Local CPU benchmark baseline:

```bash
make build       # Compile bin/taintguardd and bin/taintguard
make test        # Run Go vet + race tests, TS SDK typecheck + tests, and locked benchmark tests
make demo        # Run offline zero-API-key 3-act attack/defense demo + offline AER-1 verify
make bench-cpu   # Run 240-episode Local CPU Baseline against real compiled taintguardd
make verify      # Re-run offline AER-1 verification on demo/out/receipts.jsonl
```

Individual targets are also available (`make test-go`, `make test-ts`, `make test-bench`, `make demo-live`, `make clean`).

On Windows PowerShell without `make`, run the equivalent commands directly:

```powershell
go vet ./...
go test -v ./...
go build -o bin/taintguardd.exe ./cmd/taintguardd
go build -o bin/taintguard.exe ./cmd/taintguard
Push-Location sdk/ts; npm run typecheck; npm test; Pop-Location
Push-Location demo; npx tsc --noEmit; npm run demo; Pop-Location
python -m unittest discover -s benchmarks -p "locked_*_test.py" -v
```

*(Note: `go test -race ./...` requires CGO/GCC on Windows or can be run under WSL2 / Linux.)*

## Architecture & Core Invariants

Before changing policy, wire formats, or receipt schemas, read:

- [`docs/RFC-001.md`](docs/RFC-001.md) — Architecture, taint lattice semantics, declassification bit-budget, and honest threat model.
- [`docs/CONTRACT_v0.1.md`](docs/CONTRACT_v0.1.md) — Authoritative HTTP sidecar contract, canonical encodings, rule IDs, and `AER-1` v0.4 receipt schema.
- [`policy.yaml`](policy.yaml) — Authoritative tool registry and session limits.

Key non-negotiable invariants:

1. **Authoritative policy registry:** Callers never specify `effect_class`; unknown tools always fail closed (`DENY: UNKNOWN_TOOL`).
2. **Fail-closed everywhere:** Network errors, malformed JSON, invalid schemas, bad signatures, or exhausted bit budgets must deny execution.
3. **Two-phase crash safety:** `POST /v1/evaluate` monotonically advances taint and burns any single-use `approval_nonce` *before* returning `ALLOW`.
4. **Signature-before-nonce verification:** Step-up Ed25519 signatures must verify *before* checking or mutating the consumed-nonce store, enforcing `TTL <= 300s`.
5. **Bounded declassification:** Free-text `string`, whitespace, wildcards, and regexes exceeding `40` bits or `32` chars are rejected at both SDK and Go sidecar layers.
6. **Minimal Go dependencies:** Do not introduce new Go module dependencies without prior discussion and clear security justification.

## Locked Security Tests Invariant

The following test suites encode core security and reproducibility invariants:

- [`internal/locked_security_test.go`](internal/locked_security_test.go) — Go lattice, JCS, approval replay/DoS, declassification budget, receipt tamper, checkpoint head, and durability tests.
- [`sdk/ts/tests/locked/security.test.ts`](sdk/ts/tests/locked/security.test.ts) — TypeScript `zStrict` schema, fail-closed client, wire-payload hygiene, and quarantine tests.
- [`benchmarks/locked_benchmark_test.py`](benchmarks/locked_benchmark_test.py) — Disjoint split, calibration hygiene, sidecar-only enforcement, and checkpoint-integrity tests.

**Never weaken, skip, delete, or relax assertions in locked security tests.** If a locked test fails after your change, treat it as a bug in your implementation and fix the implementation. Adding new regression tests is strongly encouraged.

## Commit Convention

Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) for clear, scannable history:

```text
<type>(<optional-scope>): <concise imperative summary>
```

Common types: `feat`, `fix`, `docs`, `test`, `refactor`, `ci`, `chore`, `perf`.
Common scopes: `sidecar`, `cli`, `sdk`, `demo`, `benchmarks`, `rfc`, `policy`.

Examples:
- `fix(sidecar): reject negative bounded_int spans before bit accounting`
- `test(sdk): add regression test for non-loopback redirect rejection`
- `docs(rfc): clarify v0.2 credential broker trust boundary`

## Pull Request Checklist

Before opening a pull request, verify every item below:

- [ ] **Focused scope:** Changes are kept small and logically scoped; unrelated refactors are split into separate PRs.
- [ ] **Tests & lint pass locally:** `make test` and `make demo` pass cleanly, with Go statement coverage at or above the CI floor (`55.0%`), and CI static checks (`go vet`, TypeScript `tsc --noEmit`, Python `py_compile`, Semgrep, gitleaks, Trivy) succeed.
- [ ] **Locked security tests intact:** No assertions in `internal/locked_security_test.go`, `sdk/ts/tests/locked/security.test.ts`, or `benchmarks/locked_benchmark_test.py` were weakened, skipped, or removed.
- [ ] **No secrets or generated artifacts:** No real API keys, real PII, private keys, `.env` files, `bin/`, `demo/out/`, `benchmarks/out/`, or `coverage.out` files are staged.
- [ ] **Contract & docs updated:** Any public CLI flag, HTTP contract, or policy schema change is reflected in `docs/CONTRACT_v0.1.md`, `README.md`, and `CHANGELOG.md` (`[Unreleased]`).
- [ ] **PR template completed:** Fill out [`.github/pull_request_template.md`](.github/pull_request_template.md) with real verification output and rollback notes.
