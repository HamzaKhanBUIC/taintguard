## Summary
- **Related IDs**: `REQ-xxx` / `ADR-xxx` / Issue `#`
- **Change Scope**: [ ] Small batch (≤10 files / ≤300 LOC)  [ ] Larger (explain why split wasn't feasible)
- **Human Owner (Accountable)**: `@`

## AI Usage Summary (DS-930 §1.4.3)
- **AI Tool & Model**: `[e.g., Claude Code / Gemini CLI / Cursor / None]`
- **Prompt Summary (1–2 sentences, NO secrets)**: `[...]`
- **Max Data Classification**: [ ] Class 1 (Public)  [ ] Class 2 (Confidential, masked)  [ ] No PII/Secrets
- **Autonomous Actions (if any)**: `[commands run / external calls / human approvals]`
- **Output Disposition**: [ ] Adopted  [ ] Modified  [ ] Rejected

## Verification Evidence (Required — Paste Real Output)
- **Test command & result**: `npm test -- --coverage (frontend) / pytest --cov=. --cov-branch (backend)` → `...`
- **Lint / typecheck**: `npm run lint (ESLint no-redeclare) / ruff check . (F811)` → `...`
- **SAST / Secret scan**: `semgrep scan --config auto --error .` + `gitleaks` → `...`
- [ ] Human-locked tests (`tests/locked/**`) were **NOT** modified by implementing AI.
- [ ] Any dependency, config, or security changes are explained below by the human author.

## Vibe-Coding 3-Gate Stop-Ship Check (Mandatory)
> **If ANY box fails or is unverified, DO NOT MERGE / DO NOT RELEASE.**
- [ ] **Gate 1 — Auth/Authz**: Protected routes/APIs enforce real server-side auth & authz.
- [ ] **Gate 2 — Multi-Tenant Isolation**: DB/storage queries strictly scope by authenticated tenant/user ID.
- [ ] **Gate 3 — No Unintended Public Endpoints**: No exposed debug, admin, webhook, bucket, or test routes.

## Notes on Deps / Config / Security / Rollback
- **Explained changes**: `[None / list & explain]`
- **Rollback plan**: `[How to revert safely]`
