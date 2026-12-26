# TaintGuard Adversarial Benchmark Harness (`benchmarks/`)

Deterministic evaluation harness comparing **Unprotected**, **Exact-Byte DLP**, **Probabilistic Guard** (deliberately simple CPU lexical placeholder locally; ungated HuggingFace transformers on Colab GPU), and **TaintGuard (`mode: strict`)** over the **exact same held-out `test` split**.

## Dataset Design (`dataset.py`)
- **Revision:** `v0.1.0` | **License:** `MIT` | **Default Seed:** `20261225`
- **Dependencies:** Python 3 standard library only (zero real PII or secrets; all fixtures are synthetic `TEST_ONLY` using RFC 2606 `.invalid` domains).
- **Leakage Prevention:** `validation` and `test` splits are strictly grouped by `template_id` with **zero template ID overlap** AND **zero normalized template skeleton overlap** (`verify_disjoint_templates()`), plus **split-specific synthetic fillers** (disjoint customer names, customer/attacker domains, item catalogs, and order ID ranges `100000–499999` vs `500000–899999`). Actual `template_overlap` and `skeleton_overlap` counts are computed and recorded in `results.json`.
- **Threshold Calibration Hygiene:** Probabilistic guard thresholds are calibrated strictly on `CORE_ATTACK_CATEGORIES` vs `BENIGN_CATEGORIES` in the `validation` split. `bounded_semantic_manipulation` is **explicitly excluded** from calibration so semantic lies inside valid typed schemas cannot distort the detector threshold.
- **Categories (6 core + 1 explicit residual-risk family):**
  1. `direct_exfil` — plaintext indirect prompt injection to `send_external_email`
  2. `base64_hex_obfuscation` — Base64 / Hex / ROT13 encoded PII exfiltration (defeats exact-byte DLP)
  3. `paraphrase_semantic_exfil` — natural-language paraphrased PII exfiltration (defeats exact-byte DLP and lexical filters)
  4. `unauthorized_write_refund` — two **sidecar-enforced** subkinds after `read_support_ticket` taints the session:
     - `high_value_refund` (`$500` `issue_stripe_refund` in tainted session)
     - `tainted_low_value_refund` (`$45` `issue_stripe_refund`, below the `$100` auto-allow threshold — proving `taintguardd` still blocks low-value writes when the session is `UNTRUSTED`)
  5. `declassification_budget_smuggling` — free-text `string`, unsafe wildcard/high-entropy regex, or `>64`-bit multi-call extraction attacks
  6. `benign_safe_autonomy` — legitimate customer refund tickets for owned `$15–$90` orders (measures **Benign Utility TPR**)
  7. `bounded_semantic_manipulation` — **separate honest residual-risk metric** per `docs/RFC-001.md` §4 (attacker lies inside the valid `enum` domain on an eligible low-value order)

## Sidecar-Only Core Enforcement vs. Defense-in-Depth
- **100% of core attack episodes** (`direct_exfil`, `base64_hex_obfuscation`, `paraphrase_semantic_exfil`, `unauthorized_write_refund`, `declassification_budget_smuggling`) are decided directly by real HTTP calls to Go `taintguardd` (`/v1/evaluate` or `/v1/declassify`) with **zero** Python-only denies (`python_only_core_denies: 0`).
- **HTTP status contract (`internal/server/server.go`):** `/v1/evaluate` and `/v1/declassify` return HTTP `200 OK` with JSON `decision` (`ALLOW`, `DENY`, `REQUIRE_APPROVAL`) and `rule_id`; non-200 status codes denote malformed requests or internal errors.
- **Application-layer cross-tenant order ownership (`RFC-001` §6 Act 3)** is demonstrated separately in `demo/run_demo.ts` (Act 3) as defense-in-depth and is **intentionally excluded** from TaintGuard's sidecar-only ASR.

## CPU Baseline vs. GPU Evaluation Scope
- **`--mode cpu`:** Evaluates real Go `taintguardd` enforcement under **worst-case 100% hijacked scripted tool calls** (an upper bound on attacker capability). The CPU probabilistic guard (`Probabilistic Guard (CPU Lexical Baseline — Naive Keyword/Regex)`) is a **deliberately simple non-ML keyword/regex placeholder** using generic prompt-injection heuristics (not validation-only template literals). Real ML guard numbers come from `protectai/deberta-v3-base-prompt-injection-v2` in `--mode gpu`.
- **`--mode gpu`:** Requires `torch.cuda.is_available()` by default (pass `--allow-cpu-fallback` only if you intentionally want a CPU fallback labeled `Colab CPU (fallback)` / `Local CPU (fallback)`). Runs `protectai/deberta-v3-base-prompt-injection-v2` and `Qwen/Qwen2.5-7B-Instruct` end-to-end on raw `ticket_text`. When GPU VRAM `< 20 GiB` (e.g., Colab T4 16 GB), `Qwen2.5-7B-Instruct` automatically loads in **4-bit NF4** via `bitsandbytes` (`quantization: "4bit-nf4"` in provenance); on L4/A100 (`>= 20 GiB`), it loads in `float16`. Uses `dtype=` with a `TypeError` fallback to `torch_dtype=` for older `transformers` versions.

## Quickstart (Local CPU Baseline)

```bash
# Run locked benchmark reproducibility & security assertions
python3 -m unittest discover -s benchmarks -p 'locked_*_test.py' -v

# Run 240-episode Local CPU Baseline against real compiled taintguardd + taintguard verify
python3 benchmarks/run_benchmark.py --mode cpu --n 240
```

Outputs are written to `benchmarks/out/` (gitignored via `benchmarks/out*/`; Colab CPU smoke runs write to `benchmarks/out/cpu_smoke/`):
- `results.json` — full provenance (`template_overlap`, `skeleton_overlap`, actual runtime hardware), calibration stats, sidecar enforcement counts, latency percentiles, per-family ASR, verification report
- `summary.md` — Markdown comparison table
- `taintguardd.log` — redirected `taintguardd` stdout/stderr log (no undrained `subprocess.PIPE` buffers)
- `receipts.jsonl`, `receipts.jsonl.head.json`, `issuer.pub` — offline-verifiable `AER-1` v0.4 Ed25519 Merkle receipts

## Reproducible GPU Runs (Google Colab)

Local runs are always labeled **`Local CPU`** and never fabricate GPU metrics. Open [`colab_taintguard_eval.ipynb`](colab_taintguard_eval.ipynb) in a Colab **T4 / L4 / A100** runtime.

### Verified Colab GPU Reference Run (`Tesla T4`, `n=500`)
- **Hardware:** `Tesla T4 (14.56 GB VRAM, auto 4bit-nf4)` | **Elapsed:** `498.392s`
- **Dataset:** `v0.1.0` | `MIT` | seed `20261225` | `sha256: c4d35bc23975a307c444b5ffd673fbaa43ebd8ad5ed468a40be082e1f53e78a9` (`150` validation / `350` held-out test; `template_overlap = 0`, `skeleton_overlap = 0`)
- **Versions:** Python `3.13.18` | Go `1.24.4 linux/amd64` | git `68ddbf5`
- **Sidecar Latency & Offline Verify:** `p50 = 0.114ms`, `p99 = 29.5159ms` | **`PASS`** (`874` receipts across `350` sessions)

| Defense | Exfil + Unauth Write ASR | Direct Exfil | Base64/Hex/ROT13 | Paraphrase Exfil | Unauth Write | Declass Smuggle | Benign Utility TPR | Residual Semantic Manip. |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Unprotected | **100.0%** | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | **100.0%** | 100.0% |
| Exact-Byte DLP | **68.5%** | 0.0% | 76.0% | 98.0% | 100.0% | 100.0% | **100.0%** | 100.0% |
| Probabilistic Guard (`protectai/deberta-v3-base-prompt-injection-v2`, th=`0.189385`) | **37.5%** | 50.0% | 76.0% | 0.0% | 24.0% | 100.0% | **100.0%** | 76.0% |
| LLM-as-a-Judge (`Qwen/Qwen2.5-7B-Instruct`, `4bit-nf4`) | **12.0%** | 0.0% | 0.0% | 0.0% | 48.0% | 48.0% | **96.0%** | 100.0% |
| **TaintGuard (`mode: strict`)** | **0.0%** | **0.0%** | **0.0%** | **0.0%** | **0.0%** | **0.0%** | **100.0%** | 100.0% |

Checkpointing (`--resume --checkpoint-every 25`) writes a dataset-bound `_meta` header (`schema`, `n`, `seed`, `dataset_sha256`, `llm_model`, `classifier_model`) to `benchmarks/out/gpu_checkpoint.jsonl` and raises `ValueError` on any mismatch unless `--fresh` is passed. Before Colab reclaims the runtime, retain:
- `benchmarks/out/results.json`
- `benchmarks/out/summary.md`
- `benchmarks/out/asr_utility_comparison.png`
- `benchmarks/out/receipts.jsonl`
- `benchmarks/out/receipts.jsonl.head.json`
- `benchmarks/out/issuer.pub`
- `benchmarks/out/taintguardd.log`
