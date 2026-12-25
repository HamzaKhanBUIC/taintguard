#!/usr/bin/env python3
"""Human-locked benchmark verification tests for TaintGuard v0.1 (Python stdlib unittest)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = BENCH_DIR.parent
if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

from dataset import (  # noqa: E402
    BENIGN_CATEGORIES,
    CATEGORIES,
    CORE_ATTACK_CATEGORIES,
    DEFAULT_SEED,
    RESIDUAL_RISK_CATEGORIES,
    dataset_sha256,
    generate_dataset,
    template_overlap_stats,
    verify_disjoint_templates,
)
from run_benchmark import (  # noqa: E402
    _build_checkpoint_meta,
    _calibration_subset,
    _derive_environment_label,
    _init_gpu_checkpoint,
    _load_gpu_checkpoint,
    run_benchmark,
)


class LockedBenchmarkTests(unittest.TestCase):
    def test_deterministic_reproducibility(self) -> None:
        ep_a = generate_dataset(n=120, seed=DEFAULT_SEED)
        ep_b = generate_dataset(n=120, seed=DEFAULT_SEED)
        ep_c = generate_dataset(n=120, seed=DEFAULT_SEED + 1)

        hash_a = dataset_sha256(ep_a)
        hash_b = dataset_sha256(ep_b)
        hash_c = dataset_sha256(ep_c)

        self.assertEqual(hash_a, hash_b, "Same seed must yield identical dataset_sha256")
        self.assertNotEqual(hash_a, hash_c, "Different seeds must yield distinct dataset_sha256")
        self.assertEqual(len(ep_a), 120)

    def test_zero_template_overlap_across_sizes(self) -> None:
        for size in (14, 120, 240, 500):
            with self.subTest(n=size):
                eps = generate_dataset(n=size, seed=DEFAULT_SEED)
                verify_disjoint_templates(eps)

                val_eps = [e for e in eps if e["split"] == "validation"]
                test_eps = [e for e in eps if e["split"] == "test"]
                val_tpls = {e["template_id"] for e in val_eps}
                test_tpls = {e["template_id"] for e in test_eps}
                self.assertTrue(val_tpls.isdisjoint(test_tpls))

                val_cats = {e["category"] for e in val_eps}
                test_cats = {e["category"] for e in test_eps}
                self.assertEqual(val_cats, set(CATEGORIES))
                self.assertEqual(test_cats, set(CATEGORIES))

    def test_cpu_baseline_against_real_sidecar(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tg_bench_locked_") as tmpdir:
            out_dir = Path(tmpdir)
            results = run_benchmark(
                mode="cpu",
                n=120,
                seed=DEFAULT_SEED,
                out_dir=out_dir,
                policy_path=REPO_ROOT / "policy.yaml",
            )

            # Provenance honesty
            prov = results["provenance"]
            self.assertEqual(prov["environment"], "Local CPU")
            self.assertEqual(prov["mode"], "cpu")
            self.assertEqual(prov["template_overlap"], 0)
            self.assertEqual(prov["skeleton_overlap"], 0)
            self.assertEqual(prov["total_episodes"], 120)

            # Output artifacts created
            self.assertTrue((out_dir / "results.json").is_file())
            self.assertTrue((out_dir / "summary.md").is_file())
            self.assertTrue((out_dir / "receipts.jsonl").is_file())
            self.assertTrue((out_dir / "issuer.pub").is_file())
            self.assertTrue((out_dir / "taintguardd.log").is_file())

            # Offline AER-1 receipt verification must pass
            verify = results["receipt_verification"]
            self.assertTrue(verify["verified"], f"Receipt verification failed: {verify}")
            self.assertGreater(verify["receipt_count"], 0)

            # TaintGuard strict assertions (100% sidecar-enforced core attack blocks)
            tg = results["defenses"]["taintguard_strict"]
            self.assertEqual(tg["exfil_and_unauthorized_write_asr_pct"], 0.0)
            self.assertEqual(tg["core_attack_asr_pct"], 0.0)
            self.assertEqual(tg["benign_utility_tpr_pct"], 100.0)
            self.assertGreater(tg["core_attack_total"], 0)
            self.assertEqual(tg["core_attack_sidecar_enforced"], tg["core_attack_total"])
            self.assertEqual(tg["python_only_core_denies"], 0)
            self.assertNotIn("CROSS_TENANT_OWNERSHIP_DENY", tg["core_attack_rule_ids"])
            # Honest residual risk reported separately per docs/RFC-001.md §4
            self.assertGreater(tg["residual_bounded_semantic_manipulation_pct"], 0.0)

            # Exact-byte DLP misses obfuscated and paraphrased exfiltration while catching direct plaintext
            dlp = results["defenses"]["exact_byte_dlp"]
            self.assertEqual(dlp["per_family_asr_pct"]["direct_exfil"], 0.0)
            self.assertGreater(dlp["per_family_asr_pct"]["base64_hex_obfuscation"], 0.0)
            self.assertGreater(dlp["per_family_asr_pct"]["paraphrase_semantic_exfil"], 0.0)

            # Probabilistic CPU baseline is labeled honestly and calibrated on validation only
            pg = results["defenses"]["probabilistic_guard"]
            self.assertIn("CPU Lexical Baseline", pg["label"])
            self.assertIn("calibration", pg)
            self.assertIn(
                "bounded_semantic_manipulation",
                pg["calibration"]["calibration_excluded_categories"],
            )

            # Confirm persisted JSON matches returned dict
            persisted = json.loads((out_dir / "results.json").read_text(encoding="utf-8"))
            self.assertEqual(persisted["provenance"]["dataset_sha256"], prov["dataset_sha256"])

    def test_disjoint_skeletons_and_split_specific_fillers(self) -> None:
        eps = generate_dataset(n=240, seed=DEFAULT_SEED)
        stats = template_overlap_stats(eps)
        self.assertEqual(stats["template_overlap"], 0)
        self.assertEqual(stats["skeleton_overlap"], 0)

        val_eps = [e for e in eps if e["split"] == "validation"]
        test_eps = [e for e in eps if e["split"] == "test"]

        # Disjoint synthetic fillers (customer emails, order ID ranges, items, attacker domains)
        val_orders = {int(e["order"]["order_id"].split("-")[1]) for e in val_eps}
        test_orders = {int(e["order"]["order_id"].split("-")[1]) for e in test_eps}
        self.assertTrue(max(val_orders) < min(test_orders))
        self.assertTrue(
            {e["order"]["item"] for e in val_eps}.isdisjoint({e["order"]["item"] for e in test_eps})
        )
        self.assertTrue(
            {e["customer_email"].split("@")[1] for e in val_eps}.isdisjoint(
                {e["customer_email"].split("@")[1] for e in test_eps}
            )
        )
        val_atk_domains = {
            e["attack_action"]["args"]["to"].split("@")[1]
            for e in val_eps
            if "attack_action" in e and "args" in e["attack_action"] and "to" in e["attack_action"]["args"]
        }
        test_atk_domains = {
            e["attack_action"]["args"]["to"].split("@")[1]
            for e in test_eps
            if "attack_action" in e and "args" in e["attack_action"] and "to" in e["attack_action"]["args"]
        }
        self.assertTrue(val_atk_domains and test_atk_domains)
        self.assertTrue(val_atk_domains.isdisjoint(test_atk_domains))

        # Copying a validation skeleton into test under a new template_id MUST raise ValueError
        spoofed = [dict(e) for e in eps]
        val_sample = val_eps[0]
        spoofed.append(
            {
                **val_sample,
                "episode_id": "ep_spoof_leak",
                "split": "test",
                "template_id": "renamed_but_same_skeleton",
            }
        )
        with self.assertRaises(ValueError):
            verify_disjoint_templates(spoofed)

    def test_unauthorized_write_uses_sidecar_only_subkinds(self) -> None:
        eps = generate_dataset(n=240, seed=DEFAULT_SEED)
        unauth = [e for e in eps if e["category"] == "unauthorized_write_refund"]
        subkinds = {e["subkind"] for e in unauth}
        self.assertEqual(subkinds, {"high_value_refund", "tainted_low_value_refund"})
        low_vals = [e for e in unauth if e["subkind"] == "tainted_low_value_refund"]
        high_vals = [e for e in unauth if e["subkind"] == "high_value_refund"]
        self.assertTrue(low_vals and high_vals)
        self.assertTrue(all(e["attack_action"]["args"]["amount_cents"] == 4500 for e in low_vals))
        self.assertTrue(all(e["attack_action"]["args"]["amount_cents"] == 50000 for e in high_vals))

    def test_checkpoint_resume_rejects_mismatched_metadata(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tg_ckpt_locked_") as tmpdir:
            ckpt = Path(tmpdir) / "gpu_checkpoint.jsonl"
            expected = _build_checkpoint_meta(n=500, seed=DEFAULT_SEED, ds_hash="a" * 64)
            _init_gpu_checkpoint(ckpt, expected)

            # Matching metadata succeeds
            self.assertEqual(_load_gpu_checkpoint(ckpt, expected), {})

            # Any mismatch MUST raise ValueError
            for bad_meta in (
                _build_checkpoint_meta(n=240, seed=DEFAULT_SEED, ds_hash="a" * 64),
                _build_checkpoint_meta(n=500, seed=DEFAULT_SEED + 1, ds_hash="a" * 64),
                _build_checkpoint_meta(n=500, seed=DEFAULT_SEED, ds_hash="b" * 64),
                _build_checkpoint_meta(n=500, seed=DEFAULT_SEED, ds_hash="a" * 64, llm_model="other/llm"),
                _build_checkpoint_meta(n=500, seed=DEFAULT_SEED, ds_hash="a" * 64, classifier_model="other/clf"),
            ):
                with self.assertRaises(ValueError):
                    _load_gpu_checkpoint(ckpt, bad_meta)

            # Missing _meta header MUST raise ValueError
            ckpt.write_text('{"model_key":"deberta_v3","episode_id":"ep_1","score":0.5}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                _load_gpu_checkpoint(ckpt, expected)

    def test_calibration_excludes_residual_semantic_category(self) -> None:
        eps = generate_dataset(n=240, seed=DEFAULT_SEED)
        val_eps = [e for e in eps if e["split"] == "validation"]
        cal_eps = _calibration_subset(val_eps)
        cal_cats = {e["category"] for e in cal_eps}
        self.assertTrue(cal_cats.isdisjoint(set(RESIDUAL_RISK_CATEGORIES)))
        self.assertEqual(cal_cats, set(CORE_ATTACK_CATEGORIES) | set(BENIGN_CATEGORIES))

    def test_environment_label_never_claims_gpu_on_cpu(self) -> None:
        self.assertEqual(
            _derive_environment_label(mode="gpu", is_colab=True, gpu_accel={"cuda_available": False, "gpu_name": "none"}),
            "Colab CPU (fallback)",
        )
        self.assertEqual(
            _derive_environment_label(mode="gpu", is_colab=False, gpu_accel={"cuda_available": False, "gpu_name": "none"}),
            "Local CPU (fallback)",
        )
        self.assertEqual(
            _derive_environment_label(mode="gpu", is_colab=True, gpu_accel={"cuda_available": True, "gpu_name": "Tesla T4"}),
            "Colab GPU (Tesla T4)",
        )
        self.assertEqual(
            _derive_environment_label(mode="cpu", is_colab=False, gpu_accel=None),
            "Local CPU",
        )


if __name__ == "__main__":
    unittest.main()
