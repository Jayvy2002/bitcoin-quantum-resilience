"""Offline tests for the issue #38 reproducible prototype benchmark suite.

Runs in CI without building Bitcoin Core or downloading upstream archives:
verifies witness/weight/vsize/fee arithmetic, statistical summaries, Bitcoin Core
bench-log parsing, path sanitization, environment disclosure, schema enforcement
(separating serialization-only, library-only, and executed-node measurements),
external-figure non-reproduction labeling, the single reproduction command, and
consistency of the committed raw outputs under benchmarks/.
"""

import csv
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
for part in ("experiments", "protocol", "cryptography"):
    sys.path.insert(0, str(ROOT / part))
try:
    from regtest_p2mr_pq import pins
finally:
    del sys.path[:3]

from benchmarks import prototype_bench as bench  # noqa: E402

BENCH_DIR = ROOT / "benchmarks"
RAW_JSON = BENCH_DIR / "r38-prototype-bench.json"
RAW_CSV = BENCH_DIR / "r38-prototype-bench.csv"
RAW_TXT = BENCH_DIR / "r38-prototype-bench.txt"
REPORT_MD = BENCH_DIR / "R38-prototype-benchmarks.md"
REPRODUCE_SH = BENCH_DIR / "reproduce_r38.sh"


class SerializationAndFeesTests(unittest.TestCase):
    def test_witness_sizes_match_spec_and_depth_boundaries(self):
        # P2MR-PQ-REGTEST-v0 section 5 and section 8.
        self.assertEqual(bench.witness_size_bytes("E1", "SLH-DSA-SHA2-128s", 0), 7896)
        self.assertEqual(bench.witness_size_bytes("E1", "SLH-DSA-SHA2-128f", 0), 17128)
        self.assertEqual(bench.witness_size_bytes("E2", "SLH-DSA-SHA2-128s", 0), 7939)
        self.assertEqual(bench.witness_size_bytes("E2", "SLH-DSA-SHA2-128f", 0), 17224)
        # Depth 1 adds 32 bytes; depth 8 crosses control block 257 B (+2 CompactSize bytes).
        self.assertEqual(bench.witness_size_bytes("E1", "SLH-DSA-SHA2-128s", 1), 7928)
        self.assertEqual(bench.witness_size_bytes("E1", "SLH-DSA-SHA2-128s", 7), 7896 + 7 * 32)
        self.assertEqual(bench.witness_size_bytes("E1", "SLH-DSA-SHA2-128s", 8), 7896 + 8 * 32 + 2)
        # Worst-case control block m = 128 for E2 128f: 17224 + 4096 + 2 = 21322 (spec section 8).
        self.assertEqual(bench.witness_size_bytes("E2", "SLH-DSA-SHA2-128f", 128), 21322)

    def test_single_input_shapes_match_r10_executed_weights(self):
        # Matches R10 functional weights in benchmarks/r10-functional.json.
        expected = [
            ("E1", "SLH-DSA-SHA2-128s", 0, 7896, 8274, 2069),
            ("E1", "SLH-DSA-SHA2-128f", 0, 17128, 17506, 4377),
            ("E2", "SLH-DSA-SHA2-128s", 0, 7939, 8317, 2080),
            ("E2", "SLH-DSA-SHA2-128f", 0, 17224, 17602, 4401),
            ("E1", "SLH-DSA-SHA2-128s", 1, 7928, 8306, 2077),
        ]
        for enc, param, depth, wit, wu, vb in expected:
            with self.subTest(enc=enc, param=param, depth=depth):
                row = bench.serialize_tx_shape(enc, param, inputs=1, outputs=1, merkle_depth=depth)
                self.assertEqual(row["measurement_kind"], "serialization_only")
                self.assertEqual(row["witness_bytes_per_input"], wit)
                self.assertEqual(row["weight_wu"], wu)
                self.assertEqual(row["vsize_vb"], vb)
                self.assertEqual(row["stripped_bytes"], 94)
                self.assertEqual(row["total_bytes"], 94 + 2 + wit)
                self.assertEqual(row["marginal_input_weight_wu"], 164 + wit)

    def test_serialization_suite_covers_shapes_baselines_and_limits(self):
        suite = bench.build_serialization_suite()
        self.assertEqual(suite["measurement_kind"], "serialization_only")
        self.assertEqual(tuple(suite["feerates_sat_per_vb"]), bench.EXAMPLE_FEERATES_SAT_PER_VB)
        self.assertIn("feerate_rationale", suite)
        self.assertIn("illustrative", suite["feerate_rationale"].lower())
        rows = suite["rows"]
        self.assertGreaterEqual(len(rows), 20)
        shapes = {r["shape"] for r in rows}
        for required_shape in ("1-in-1-out", "1-in-2-out", "2-in-2-out", "10-in-1-out",
                               "max-standard-tx", "max-block-single-tx"):
            self.assertIn(required_shape, shapes)
        # Check max-block E1-128f equals R10 C366 (231 inputs, 3,995,602 WU block weight).
        e1f_blk = next(r for r in rows if r["scheme"] == "E1-SLH-DSA-SHA2-128f"
                       and r["merkle_depth"] == 0 and r["shape"] == "max-block-single-tx")
        self.assertEqual(e1f_blk["inputs"], 231)
        self.assertEqual(e1f_blk["block_weight_wu"], 3995602)
        self.assertLessEqual(e1f_blk["block_weight_wu"], 4_000_000)
        self.assertGreater(e1f_blk["block_weight_plus_one_input_wu"], 4_000_000)
        # Check max-standard-tx stays under 400,000 WU and +1 input exceeds it.
        for r in rows:
            if r["shape"] == "max-standard-tx":
                self.assertLessEqual(r["weight_wu"], 400_000)
                self.assertGreater(r["weight_plus_one_input_wu"], 400_000)
        # Classical serialization-only reference rows exist for fee ratio comparisons.
        schemes = {r["scheme"] for r in rows}
        self.assertIn("classical-P2TR-keypath", schemes)
        self.assertIn("classical-BIP360-P2MR-Schnorr", schemes)

    def test_fee_calculation_is_exact_and_unit_labeled(self):
        fees = bench.compute_fees(2069, (1, 10, 50))
        self.assertEqual(len(fees), 3)
        self.assertEqual(fees[0]["feerate_sat_per_vb"], 1)
        self.assertEqual(fees[0]["fee_sats"], 2069)
        self.assertAlmostEqual(fees[0]["fee_btc"], 2069 / 1e8, places=12)
        self.assertEqual(fees[2]["feerate_sat_per_vb"], 50)
        self.assertEqual(fees[2]["fee_sats"], 103450)
        self.assertTrue(fees[0]["is_illustrative_example"])


class StatsParsingAndEnvironmentTests(unittest.TestCase):
    def test_summarize_samples_exact_percentiles_and_validation(self):
        stats = bench.summarize_samples([10.0, 20.0, 30.0, 40.0, 50.0])
        self.assertEqual(stats["count"], 5)
        self.assertEqual(stats["min"], 10.0)
        self.assertEqual(stats["p50"], 30.0)
        self.assertEqual(stats["max"], 50.0)
        self.assertEqual(stats["mean"], 30.0)
        self.assertGreaterEqual(stats["p95"], stats["p50"])
        self.assertLessEqual(stats["p95"], stats["max"])
        self.assertGreaterEqual(stats["p99"], stats["p95"])
        self.assertLessEqual(stats["p99"], stats["max"])
        with self.assertRaises(ValueError):
            bench.summarize_samples([])

    def test_parse_bitcoind_bench_lines_valid_and_invalid_blocks(self):
        valid_log = "\n".join((
            "2026-12-19T23:21:43Z [bench]     - Verify 231 txins: 77.35ms (0.335ms/txin) [0.14s]",
            "2026-12-19T23:21:43Z [bench]   - Connect total: 80.23ms [0.32s (1.21ms/blk)]",
            "2026-12-19T23:21:43Z [bench] - Connect block: 81.39ms [0.41s (1.54ms/blk)]",
        ))
        parsed = bench.parse_bitcoind_bench_lines(valid_log)
        self.assertEqual(parsed["verify_txins"], 231)
        self.assertAlmostEqual(parsed["verify_txins_ms"], 77.35)
        self.assertAlmostEqual(parsed["verify_ms_per_txin"], 0.335)
        self.assertAlmostEqual(parsed["connect_total_ms"], 80.23)
        self.assertAlmostEqual(parsed["connect_block_ms"], 81.39)

        invalid_log = (
            "2026-12-20T13:28:52Z [bench]       - Connect 2 transactions: "
            "312.40ms (156.200ms/tx, 1.352ms/txin) [0.31s (0.31ms/blk)]\n"
        )
        parsed_inv = bench.parse_bitcoind_bench_lines(invalid_log)
        self.assertAlmostEqual(parsed_inv["connect_txs_ms"], 312.40)
        self.assertAlmostEqual(parsed_inv["connect_txs_ms_per_txin"], 1.352)

    def test_sanitize_host_paths_removes_repo_work_and_tmp(self):
        text = "bitcoind at /tmp/bqr-work/patched/bitcoind in /mnt/c/Users/x/repo using /tmp/bqr-r38-1"
        cleaned = bench.sanitize_host_paths(text, {
            "/tmp/bqr-work": "WORK",
            "/mnt/c/Users/x/repo": "REPO",
            "/tmp/bqr-r38-1": "TMP",
        })
        self.assertEqual(cleaned, "bitcoind at WORK/patched/bitcoind in REPO using TMP")
        self.assertNotIn("/mnt/c/", cleaned)

    def test_environment_record_discloses_required_fields(self):
        env = bench.collect_environment(pin_cpu=None)
        for key in ("utc", "cpu_model", "architecture", "logical_cpus", "os", "kernel",
                    "python", "compiler", "bitcoin_core_commit", "slhdsa_c_commit",
                    "patch_sha256", "cpu_affinity_controlled", "cpu_affinity_note",
                    "cpu_governor_controlled", "cpu_governor_note"):
            self.assertIn(key, env, f"missing environment key: {key}")
        self.assertEqual(env["bitcoin_core_commit"], pins.BITCOIN_COMMIT)
        self.assertEqual(env["slhdsa_c_commit"], pins.SLHDSA_COMMIT)
        self.assertEqual(env["patch_sha256"], sha256(pins.PATCH.read_bytes()).hexdigest())
        self.assertIsInstance(env["cpu_affinity_controlled"], bool)
        self.assertIsInstance(env["cpu_governor_controlled"], bool)


class SchemaSeparationAndComparisonTests(unittest.TestCase):
    def test_schema_rejects_mixed_measurement_kinds_and_missing_units(self):
        bad_doc = {
            "schema_version": bench.SCHEMA_VERSION,
            "environment": {},
            "units": {},
            "serialization_only": {"measurement_kind": "executed_node", "rows": []},
            "library_only": {"measurement_kind": "library_only", "series": []},
            "executed_node": {"measurement_kind": "serialization_only", "mempool": [], "blocks": []},
            "comparisons": [],
            "limitations": [],
        }
        errors = bench.validate_report_schema(bad_doc)
        self.assertTrue(errors, "schema validator must reject mismatched measurement kinds")
        joined = "\n".join(errors)
        self.assertIn("serialization_only", joined)
        self.assertIn("executed_node", joined)
        self.assertIn("units", joined)

    def test_comparisons_mark_external_and_shrincs_as_not_reproduced(self):
        suite = bench.build_serialization_suite()
        comps = bench.build_comparisons(suite)
        self.assertGreaterEqual(len(comps), 6)
        by_id = {c["id"]: c for c in comps}
        self.assertIn("shrincs-s04-s203", by_id)
        self.assertFalse(by_id["shrincs-s04-s203"]["reproduced"])
        self.assertIn("not_reproduced", by_id["shrincs-s04-s203"]["reproduction_status"])
        self.assertIn("delving-3446", by_id)
        self.assertFalse(by_id["delving-3446"]["reproduced"])
        self.assertEqual(by_id["delving-3446"]["reproduction_status"], "unpinned_not_reproduced")
        self.assertIn("s05-op-checkshrincs", by_id)
        self.assertFalse(by_id["s05-op-checkshrincs"]["reproduced"])
        self.assertIn("s03-eprint-2025-2203", by_id)
        self.assertFalse(by_id["s03-eprint-2025-2203"]["reproduced"])

    def test_single_command_script_and_serialization_cli(self):
        self.assertTrue(REPRODUCE_SH.is_file(), "missing benchmarks/reproduce_r38.sh")
        raw = REPRODUCE_SH.read_bytes()
        self.assertNotIn(b"\r", raw, "reproduce_r38.sh must use LF endings")
        text = raw.decode("utf-8")
        self.assertIn("benchmarks.prototype_bench", text)
        proc = subprocess.run(
            [sys.executable, "-m", "benchmarks.prototype_bench", "--serialization-only"],
            cwd=ROOT, capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["measurement_kind"], "serialization_only")
        self.assertGreaterEqual(len(payload["rows"]), 20)


class CommittedEvidenceTests(unittest.TestCase):
    """Checks the committed raw outputs and report of the executed WSL2 run."""

    def test_committed_json_exists_passes_schema_and_is_isolated(self):
        self.assertTrue(RAW_JSON.is_file(), f"missing {RAW_JSON}")
        doc = json.loads(RAW_JSON.read_text(encoding="utf-8"))
        errors = bench.validate_report_schema(doc)
        self.assertEqual(errors, [], f"schema validation failed: {errors}")

        env = doc["environment"]
        self.assertEqual(env["bitcoin_core_commit"], pins.BITCOIN_COMMIT)
        self.assertEqual(env["slhdsa_c_commit"], pins.SLHDSA_COMMIT)
        self.assertEqual(env["patch_sha256"], sha256(pins.PATCH.read_bytes()).hexdigest())
        self.assertTrue(env["bitcoind_sha256"])
        self.assertTrue(env["libslhdsa_sha256"])

        iso = doc["executed_node"]["isolation"]
        self.assertEqual(iso["chain"], "regtest")
        self.assertEqual(iso["connections"], 0)
        self.assertEqual(iso["totalbytesrecv"], 0)
        self.assertEqual(iso["totalbytessent"], 0)

        # Verify executed node weights match exact serialization-only weights.
        ser_index = {(r["scheme"], r["merkle_depth"], r["shape"]): r
                     for r in doc["serialization_only"]["rows"]}
        for entry in doc["executed_node"]["tx_shapes"]:
            self.assertEqual(entry["measurement_kind"], "executed_node")
            key = (entry["scheme"], entry["merkle_depth"], entry["shape"])
            self.assertIn(key, ser_index, f"unmatched executed shape: {key}")
            self.assertEqual(entry["node_weight_wu"], ser_index[key]["weight_wu"])
            self.assertEqual(entry["node_vsize_vb"], ser_index[key]["vsize_vb"])

        # Verify all 4 full-block valid configs and invalid DoS blocks were executed cold-cache.
        blocks = doc["executed_node"]["blocks"]
        block_keys = {(b["scheme"], b["validity"], b["par"], b["cache_mode"]) for b in blocks}
        for scheme in ("E1-SLH-DSA-SHA2-128s", "E1-SLH-DSA-SHA2-128f",
                       "E2-SLH-DSA-SHA2-128s", "E2-SLH-DSA-SHA2-128f"):
            self.assertIn((scheme, "valid", 1, "cold_script_cache"), block_keys)
            self.assertIn((scheme, "valid", 0, "cold_script_cache"), block_keys)
        self.assertIn(("E1-SLH-DSA-SHA2-128s", "invalid_last_input_R12", 1, "cold_script_cache"), block_keys)
        self.assertIn(("E1-SLH-DSA-SHA2-128f", "invalid_last_input_R12", 1, "cold_script_cache"), block_keys)
        for b in blocks:
            self.assertEqual(b["measurement_kind"], "executed_node")
            if b["cache_mode"] == "cold_script_cache" and b["validity"] in ("valid", "invalid_last_input_R12"):
                self.assertGreaterEqual(b["repetitions"], 5)
                if b["validity"] == "valid":
                    self.assertGreater(b["verify_txins_ms"]["p50"], 20.0,
                                       f"suspiciously low cold full-block verify time: {b['id']}")
                else:
                    self.assertIn("P2MR-PQ R12", b["expected_reject_reason"])
                    self.assertGreater(b["wall_submitblock_ms"]["p50"], 20.0)
                    if b["par"] == 1:
                        self.assertGreater(b["connect_txs_ms"]["p50"], 20.0)
            self.assertGreater(b["peak_rss_kib"]["max"], 0)
        # Verify genuine mempool-warmed script cache hit vs cold for standard 23-input E1-128f tx.
        by_blk_id = {b["id"]: b for b in blocks}
        cold_std = by_blk_id["E1-SLH-DSA-SHA2-128f/valid_max_standard_tx/par1/cold_script_cache"]
        warm_std = by_blk_id["E1-SLH-DSA-SHA2-128f/valid_max_standard_tx/par1/warm_mempool_script_cache"]
        self.assertGreater(cold_std["verify_txins_ms"]["p50"], 20.0)
        self.assertLess(warm_std["verify_txins_ms"]["p50"], 5.0)
        self.assertEqual(
            doc["comparisons"],
            bench.build_comparisons(doc["serialization_only"], doc["library_only"], doc["executed_node"]),
        )

    def test_committed_csv_and_txt_have_no_host_paths_and_match_json(self):
        self.assertTrue(RAW_CSV.is_file(), f"missing {RAW_CSV}")
        self.assertTrue(RAW_TXT.is_file(), f"missing {RAW_TXT}")
        for path in (RAW_JSON, RAW_CSV, RAW_TXT, REPORT_MD):
            self.assertTrue(path.is_file(), f"missing {path}")
            content = path.read_text(encoding="utf-8")
            for leaked in ("/mnt/c/", "C:\\Users\\", "/home/ci", "/tmp/bqr-"):
                self.assertNotIn(leaked, content, f"host path leaked in {path.name}: {leaked}")
        with RAW_CSV.open(encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))
        self.assertGreater(len(rows), 50)
        kinds = {r["measurement_kind"] for r in rows}
        self.assertIn("library_only", kinds)
        self.assertIn("executed_node", kinds)

    def test_committed_report_covers_required_sections_and_disclaimers(self):
        self.assertTrue(REPORT_MD.is_file(), f"missing {REPORT_MD}")
        text = REPORT_MD.read_text(encoding="utf-8")
        for needle in (
            "serialization_only", "executed_node", "not reproduced", "SHRINCS",
            "Delving #3446", "Self-custody", "Censorship resistance", "Fungibility",
            "ordinary hardware", "unmigrated", "G2", "G5", "reproduce_r38.sh",
            "sat/vB", "WU", "vB", "MiB", "ms",
        ):
            self.assertIn(needle, text, f"report missing required term: {needle}")


if __name__ == "__main__":
    unittest.main()
