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
import tempfile
import unittest
from unittest import mock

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
        self.assertFalse(env["cpu_governor_controlled"])
        self.assertIn("cpu_governor_observed", env)

    def test_cpu_governor_observed_is_not_labeled_controlled(self):
        orig_is_file = Path.is_file
        orig_read_text = Path.read_text

        def fake_is_file(self_path):
            if str(self_path).replace("\\", "/").endswith("cpufreq/scaling_governor"):
                return True
            return orig_is_file(self_path)

        def fake_read_text(self_path, *args, **kwargs):
            if str(self_path).replace("\\", "/").endswith("cpufreq/scaling_governor"):
                return "powersave\n"
            return orig_read_text(self_path, *args, **kwargs)

        with mock.patch.object(Path, "is_file", fake_is_file), \
                mock.patch.object(Path, "read_text", fake_read_text):
            controlled, observed, note = bench._read_cpu_governor()
        self.assertFalse(controlled, "observing scaling_governor must not report controlled=True")
        self.assertEqual(observed, "powersave")
        self.assertIn("powersave", note)

    def test_write_csv_uses_lf_line_endings(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_csv = Path(tmp) / "sample.csv"
            bench.write_csv(out_csv, [{
                "measurement_kind": "library_only",
                "benchmark_id": "SLH-DSA-SHA2-128s/verify_valid",
                "scheme": "SLH-DSA-SHA2-128s",
                "operation": "verify_valid",
                "par": 1,
                "cache_mode": "warm_process",
                "cpu_pinned": 0,
                "repetition": 1,
                "metric": "wall_ms",
                "value": 0.5,
                "unit": "ms",
            }])
            raw = out_csv.read_bytes()
            self.assertNotIn(b"\r", raw, "write_csv must write LF-only line endings")

    def test_ensure_reference_lib_requires_verified_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            fake_lib = tmp_dir / "libslhdsa.so"
            fake_lib.write_bytes(b"synthetic-test-library-bytes")

            # Unverified external library without provenance manifest must be rejected by default.
            with self.assertRaises(ValueError):
                bench.ensure_reference_lib(fake_lib)

            # Matching provenance manifest allows reuse.
            manifest = tmp_dir / "libslhdsa.provenance.json"
            manifest.write_text(json.dumps({
                "slhdsa_c_commit": pins.SLHDSA_COMMIT,
                "slhdsa_c_archive_sha256": pins.SLHDSA_ARCHIVE["sha256"],
                "libslhdsa_sha256": sha256(fake_lib.read_bytes()).hexdigest(),
            }), encoding="utf-8")
            self.assertEqual(bench.ensure_reference_lib(fake_lib), fake_lib)

            # Tampered library bytes after manifest creation must be rejected.
            fake_lib.write_bytes(b"tampered-test-library-bytes")
            with self.assertRaises(ValueError):
                bench.ensure_reference_lib(fake_lib)

    def test_mempool_reps_123_all_transactions_are_final_and_distinct(self):
        # Simulates bitcoind at tip height 123 (matching P3-4 reproduction of --mempool-reps 123).
        tip_height = 123
        seen_txids = set()

        class StopAfterFirstMempoolCase(Exception):
            pass

        class FakeNode:
            def __init__(self, *args, **kwargs):
                self.process = mock.MagicMock(pid=1)

            def start(self):
                pass

            def cleanup(self):
                pass

            def call(self, method, *args):
                if method == "getnetworkinfo":
                    return {"connections": 0, "localaddresses": []}
                if method == "getnettotals":
                    return {"totalbytesrecv": 0, "totalbytessent": 0}
                if method == "getblockchaininfo":
                    return {"chain": "regtest"}
                if method == "sendrawtransaction":
                    return "00" * 32
                if method == "getblock":
                    return {"tx": []}
                if method == "testmempoolaccept":
                    raw_hex = args[0][0]
                    raw = bytes.fromhex(raw_hex)
                    # Parse locktime (last 4 bytes LE) and first input nSequence.
                    locktime = int.from_bytes(raw[-4:], "little")
                    # SegWit tx: version(4) marker(1) flag(1) vin_cnt(1) txid(32) vout(4) scriptlen(1=0) seq(4)
                    seq = int.from_bytes(raw[44:48], "little")
                    if locktime > tip_height and seq != 0xffffffff:
                        return [{"allowed": False, "reject-reason": "non-final"}]
                    if not (seq & 0x80000000):
                        return [{"allowed": False, "reject-reason": "bip68-relative-locktime"}]
                    seen_txids.add(sha256(raw).hexdigest())
                    return [{"allowed": True}]
                raise AssertionError(f"unexpected RPC {method}")

        class FakeChain:
            def __init__(self, node):
                self.node = node
                self.counter = 0

            def fund(self, specs):
                out = []
                for amt, spk in specs:
                    self.counter += 1
                    out.append((self.counter.to_bytes(32, "big"), 0, amt, spk))
                return out

            def mine(self):
                return ["00" * 32]

        class FakeKey:
            def __init__(self, backend, suite_id, label):
                self.parameter_set = "SLH-DSA-SHA2-128s" if suite_id == 1 else "SLH-DSA-SHA2-128f"
                self.secret = b"\x01" * 64
                self.public = b"\x02" * 32
                self.suite_id = suite_id

        class FakeLeaf:
            def __init__(self, key, enc, path=()):
                self.version = bench.ENCODING_VERSIONS[enc]
                self.script = bytes([key.suite_id]) + key.public
                self.control = bytes([self.version | 1]) + b"".join(path)
                self.leaf = b"\x03" * 32
                self.spk = bench.P2MR_SPK_DUMMY

        def fake_sign(lib_path, param, secret, digests, jobs):
            sig_len = bench.PARAM_SUITES[param][1]
            return [sha256(d).digest() + bytes(sig_len - 32) for d in digests]

        mempool_case_done = {"count": 0}
        orig_proc_rss = bench._proc_rss_kib

        def stop_after_first_case(pid):
            mempool_case_done["count"] += 1
            if mempool_case_done["count"] >= 1:
                raise StopAfterFirstMempoolCase()
            return orig_proc_rss(pid)

        # Bypass tx_shapes mining assertions by keeping shape_plan minimal via mocked getblock.
        orig_build_tx = bench._build_multi_input_tx
        mined_map = {}

        def tracking_build_tx(*args, **kwargs):
            tx = orig_build_tx(*args, **kwargs)
            mined_map[sha256(tx.serialize()).hexdigest()] = tx
            return tx

        def fake_sendraw(self_node, raw_hex):
            txid = sha256(bytes.fromhex(raw_hex)).hexdigest()
            return txid

        orig_call = FakeNode.call

        def patched_call(self_node, method, *args):
            if method == "sendrawtransaction":
                return fake_sendraw(self_node, args[0])
            if method == "getblock":
                return {
                    "tx": [
                        {"txid": tid, "weight": tx.weight(), "vsize": tx.vsize(), "size": len(tx.serialize())}
                        for tid, tx in mined_map.items()
                    ]
                }
            return orig_call(self_node, method, *args)

        FakeNode.call = patched_call

        with mock.patch.object(bench.nodes, "Node", FakeNode), \
                mock.patch.object(bench.functional, "Chain", FakeChain), \
                mock.patch.object(bench.functional, "Key", FakeKey), \
                mock.patch.object(bench.functional, "Leaf", FakeLeaf), \
                mock.patch.object(bench, "_parallel_sign", fake_sign), \
                mock.patch.object(bench, "_build_multi_input_tx", tracking_build_tx), \
                mock.patch.object(bench, "_proc_rss_kib", stop_after_first_case), \
                mock.patch("slh_dsa_baseline.adapter.Reference", return_value=object()):
            with self.assertRaises(StopAfterFirstMempoolCase):
                bench.run_node_benchmarks(
                    Path("/nonexistent/bitcoind"), Path("/nonexistent/libslhdsa.so"),
                    pin_cpu=None, jobs=1, mempool_reps=125, block_reps=1,
                )

        # 11 shape txs + 126 distinct mempool txs (1 warmup + 125 reps)
        self.assertGreaterEqual(len(seen_txids), 11 + 126)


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
        gitattributes = (ROOT / ".gitattributes").read_text(encoding="utf-8")
        self.assertIn("benchmarks/*.sh text eol=lf", gitattributes)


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
        self.assertEqual(env.get("libslhdsa_provenance"), "verified_pinned_s16")
        self.assertFalse(env["cpu_governor_controlled"])
        self.assertIn("cpu_governor_observed", env)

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
        # All 4 cache-comparison entries must include complete raw arrays (P3-3).
        cache_ids = (
            "E1-SLH-DSA-SHA2-128s/valid/par1/no_restart_nonstandard",
            "E1-SLH-DSA-SHA2-128f/valid/par1/no_restart_nonstandard",
            "E1-SLH-DSA-SHA2-128f/valid_max_standard_tx/par1/cold_script_cache",
            "E1-SLH-DSA-SHA2-128f/valid_max_standard_tx/par1/warm_mempool_script_cache",
        )
        for cid in cache_ids:
            entry = by_blk_id[cid]
            reps = entry["repetitions"]
            for raw_key in ("raw_verify_txins_ms", "raw_connect_block_ms",
                            "raw_wall_submitblock_ms", "raw_peak_rss_kib"):
                self.assertIn(raw_key, entry, f"{cid} missing {raw_key}")
                self.assertEqual(len(entry[raw_key]), reps, f"{cid} {raw_key} length mismatch")
        self.assertEqual(
            doc["comparisons"],
            bench.build_comparisons(doc["serialization_only"], doc["library_only"], doc["executed_node"]),
        )

    def test_committed_csv_and_txt_have_no_host_paths_and_match_json(self):
        self.assertTrue(RAW_CSV.is_file(), f"missing {RAW_CSV}")
        self.assertTrue(RAW_TXT.is_file(), f"missing {RAW_TXT}")
        doc = json.loads(RAW_JSON.read_text(encoding="utf-8"))
        for path in (RAW_JSON, RAW_CSV, RAW_TXT, REPORT_MD):
            self.assertTrue(path.is_file(), f"missing {path}")
            content = path.read_text(encoding="utf-8")
            for leaked in ("/mnt/c/", "C:\\Users\\", "/home/ci", "/tmp/bqr-"):
                self.assertNotIn(leaked, content, f"host path leaked in {path.name}: {leaked}")
        # CSV must be LF-only (P2-2).
        self.assertNotIn(b"\r", RAW_CSV.read_bytes(), "committed CSV must use LF line endings")
        with RAW_CSV.open(encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))
        self.assertGreater(len(rows), 50)
        kinds = {r["measurement_kind"] for r in rows}
        self.assertIn("library_only", kinds)
        self.assertIn("executed_node", kinds)
        # Every benchmark series in JSON (including the 4 cache-comparison entries) must appear in CSV (P3-3).
        expected_counts = {}
        for s in doc["library_only"]["series"]:
            expected_counts[s["id"]] = s["repetitions"]
        for m in doc["executed_node"]["mempool"]:
            expected_counts[m["id"]] = m["repetitions"]
        for b in doc["executed_node"]["blocks"]:
            expected_counts[b["id"]] = b["repetitions"]
        actual_counts = {}
        for r in rows:
            actual_counts[r["benchmark_id"]] = actual_counts.get(r["benchmark_id"], 0) + 1
        self.assertEqual(actual_counts, expected_counts)

    def test_committed_artifact_hashes_and_sizes_match_report_and_sources(self):
        report_text = REPORT_MD.read_text(encoding="utf-8")
        sources_text = (ROOT / "research" / "SOURCES.md").read_text(encoding="utf-8")
        marker = "## Prototype benchmark suite (#38)"
        self.assertIn(marker, sources_text)
        sources_r38 = sources_text.split(marker, 1)[1]

        for path in (RAW_JSON, RAW_CSV, RAW_TXT):
            raw = path.read_bytes()
            self.assertNotIn(b"\r", raw, f"{path.name} must use LF line endings")
            digest = sha256(raw).hexdigest()
            size_fmt = f"{len(raw):,}"
            # Check artifact table in R38-prototype-benchmarks.md
            m_rep = re.search(
                rf"\|\s*\[{re.escape(path.name)}\]\({re.escape(path.name)}\)\s*\|[^|]+\|\s*([\d,]+)\s*\|\s*`([0-9a-f]{{64}})`\s*\|",
                report_text,
            )
            self.assertIsNotNone(m_rep, f"missing artifact row for {path.name} in report")
            self.assertEqual(m_rep.group(1), size_fmt, f"report byte count mismatch for {path.name}")
            self.assertEqual(m_rep.group(2), digest, f"report SHA-256 mismatch for {path.name}")
            # Check SOURCES.md #38 entry
            m_src = re.search(
                rf"`{re.escape(path.name)}`\s+`([0-9a-f]{{64}})`\s+\(([\d,]+)\s+bytes\)",
                sources_r38,
            )
            self.assertIsNotNone(m_src, f"missing hash/size entry for {path.name} in SOURCES.md")
            self.assertEqual(m_src.group(1), digest, f"SOURCES.md SHA-256 mismatch for {path.name}")
            self.assertEqual(m_src.group(2), size_fmt, f"SOURCES.md byte count mismatch for {path.name}")

    def test_committed_report_tables_match_json_cells_and_rounding(self):
        doc = json.loads(RAW_JSON.read_text(encoding="utf-8"))
        report_text = REPORT_MD.read_text(encoding="utf-8")

        def strip_md(cell):
            return cell.replace("`", "").replace("*", "").replace(",", "").strip()

        def assert_fmt_match(cell_str, expected_val, label):
            cleaned = strip_md(cell_str)
            decimals = len(cleaned.split(".", 1)[1]) if "." in cleaned else 0
            with self.subTest(cell=label):
                self.assertEqual(cleaned, f"{expected_val:.{decimals}f}", f"report cell mismatch for {label}")

        def parse_section_table(heading):
            idx = report_text.index(heading)
            lines = report_text[idx:].splitlines()
            table_rows = []
            started = False
            for line in lines[1:]:
                if line.startswith("|"):
                    started = True
                    table_rows.append([c.strip() for c in line.strip().strip("|").split("|")])
                elif started:
                    break
            # Skip header and separator rows
            return table_rows[2:]

        # Tier 2: library_only
        lib_by_id = {s["id"]: s for s in doc["library_only"]["series"]}
        lib_rows = parse_section_table("### Tier 2: `library_only`")
        self.assertEqual(len(lib_rows), len(lib_by_id))
        for row in lib_rows:
            param = strip_md(row[0])
            op = strip_md(row[1]).split()[0]
            sid = f"{param}/{op}"
            s = lib_by_id[sid]
            self.assertEqual(int(strip_md(row[2])), s["repetitions"])
            assert_fmt_match(row[3], s["wall_ms"]["min"], f"{sid} wall min")
            assert_fmt_match(row[4], s["wall_ms"]["p50"], f"{sid} wall p50")
            assert_fmt_match(row[5], s["wall_ms"]["p95"], f"{sid} wall p95")
            assert_fmt_match(row[6], s["wall_ms"]["p99"], f"{sid} wall p99")
            assert_fmt_match(row[7], s["wall_ms"]["max"], f"{sid} wall max")
            assert_fmt_match(row[8], s["cpu_ms"]["p50"], f"{sid} cpu p50")
            assert_fmt_match(row[9], s["peak_rss_kib"] / 1024.0, f"{sid} rss MiB")

        # Tier 3a: mempool
        mp_by_key = {(m["scheme"], m["shape"], m["validity"]): m for m in doc["executed_node"]["mempool"]}
        mp_rows = parse_section_table("### Tier 3a: `executed_node` mempool")
        self.assertEqual(len(mp_rows), len(mp_by_key))
        for row in mp_rows:
            scheme_parts = strip_md(row[0]).split()
            scheme = f"{scheme_parts[0]}-{scheme_parts[1]}"
            shape = strip_md(row[1])
            outcome_cell = strip_md(row[2])
            if outcome_cell == "valid":
                validity = "valid"
            elif "R12" in outcome_cell:
                validity = "invalid_R12_sig_bitflip"
            else:
                validity = "invalid_R6_merkle_mismatch"
            m = mp_by_key[(scheme, shape, validity)]
            self.assertEqual(int(strip_md(row[3])), m["repetitions"])
            assert_fmt_match(row[4], m["wall_ms"]["min"], f"{m['id']} min")
            assert_fmt_match(row[5], m["wall_ms"]["p50"], f"{m['id']} p50")
            assert_fmt_match(row[6], m["wall_ms"]["p95"], f"{m['id']} p95")
            assert_fmt_match(row[7], m["wall_ms"]["max"], f"{m['id']} max")
            assert_fmt_match(row[8], m["node_peak_rss_kib"] / 1024.0, f"{m['id']} rss")

        # Tier 3b: cold full blocks (12 rows, including invalid -par=1 p95/max -> catches P2-1)
        blk_by_id = {b["id"]: b for b in doc["executed_node"]["blocks"]}
        blk_rows = parse_section_table("### Tier 3b: `executed_node` full near-4,000,000 WU block validation")
        self.assertEqual(len(blk_rows), 12)
        for row in blk_rows:
            enc, short_p = strip_md(row[0]).split()
            scheme = f"{enc}-SLH-DSA-SHA2-{short_p}"
            validity = "valid" if strip_md(row[1]) == "valid" else "invalid_last_input_R12"
            par = int(strip_md(row[4]).split("=")[1])
            bid = f"{scheme}/{validity}/par{par}/cold"
            b = blk_by_id[bid]
            self.assertEqual(int(strip_md(row[2])), b["inputs"])
            self.assertEqual(int(strip_md(row[3])), b["block_weight_wu"])
            self.assertEqual(int(strip_md(row[6])), b["repetitions"])
            nums_primary = re.findall(r"\d+\.\d+", row[7])
            if validity == "valid":
                self.assertEqual(len(nums_primary), 3, f"{bid} primary cell missing p50/p95/max")
                assert_fmt_match(nums_primary[0], b["verify_txins_ms"]["p50"], f"{bid} verify p50")
                assert_fmt_match(nums_primary[1], b["verify_txins_ms"]["p95"], f"{bid} verify p95")
                assert_fmt_match(nums_primary[2], b["verify_txins_ms"]["max"], f"{bid} verify max")
                assert_fmt_match(row[8], b["verify_ms_per_txin"]["p50"], f"{bid} verify ms/txin")
            elif par == 1:
                self.assertEqual(len(nums_primary), 3, f"{bid} invalid par1 missing p50/p95/max")
                assert_fmt_match(nums_primary[0], b["connect_txs_ms"]["p50"], f"{bid} connect_txs p50")
                assert_fmt_match(nums_primary[1], b["connect_txs_ms"]["p95"], f"{bid} connect_txs p95")
                assert_fmt_match(nums_primary[2], b["connect_txs_ms"]["max"], f"{bid} connect_txs max")
            else:
                self.assertEqual(len(nums_primary), 1, f"{bid} invalid par0 enqueue cell")
                assert_fmt_match(nums_primary[0], b["connect_txs_ms"]["p50"], f"{bid} enqueue p50")
            wall_nums = re.findall(r"\d+\.\d+", row[9])
            self.assertEqual(len(wall_nums), 2, f"{bid} wall cell missing p50/max")
            assert_fmt_match(wall_nums[0], b["wall_submitblock_ms"]["p50"], f"{bid} wall p50")
            assert_fmt_match(wall_nums[1], b["wall_submitblock_ms"]["max"], f"{bid} wall max")
            assert_fmt_match(row[10], b["node_cpu_delta_ms"]["p50"], f"{bid} cpu p50")
            assert_fmt_match(row[11], b["peak_rss_kib"]["max"] / 1024.0, f"{bid} rss MiB")

        # Tier 3c: cache comparisons (4 rows)
        cache_rows = parse_section_table("### Tier 3c: Script-cache behavior")
        self.assertEqual(len(cache_rows), 4)
        for row in cache_rows:
            case_txt = strip_md(row[0])
            mode = strip_md(row[3])
            if "max-standard-tx" in case_txt:
                bid = f"E1-SLH-DSA-SHA2-128f/valid_max_standard_tx/par1/{mode}"
            elif "128s" in case_txt:
                bid = f"E1-SLH-DSA-SHA2-128s/valid/par1/{mode}"
            else:
                bid = f"E1-SLH-DSA-SHA2-128f/valid/par1/{mode}"
            b = blk_by_id[bid]
            self.assertEqual(int(strip_md(row[1])), b["inputs"])
            self.assertEqual(int(strip_md(row[2])), b["block_weight_wu"])
            assert_fmt_match(row[4], b["verify_txins_ms"]["p50"], f"{bid} verify p50")
            assert_fmt_match(row[5], b["connect_block_ms"]["p50"], f"{bid} connect_block p50")
            assert_fmt_match(row[6], b["peak_rss_kib"]["max"] / 1024.0, f"{bid} rss MiB")

    def test_committed_report_and_claims_respect_variance_and_resolution_caveats(self):
        report_text = REPORT_MD.read_text(encoding="utf-8")
        claims_text = (ROOT / "research" / "CLAIMS.md").read_text(encoding="utf-8")
        claims_r38 = claims_text.split("## Prototype benchmark suite (#38)", 1)[1]
        # P2-3: neither report takeaway 1 nor C385 may claim an unsupported < 2% / < 1-2% E2 overhead bound.
        for bad_bound in ("< 2%", "< 1–2%", "< 1-2%"):
            self.assertNotIn(bad_bound, report_text, f"unsupported E2 overhead bound in report: {bad_bound}")
            self.assertNotIn(bad_bound, claims_r38, f"unsupported E2 overhead bound in CLAIMS.md: {bad_bound}")
        self.assertIn("variance", report_text.lower())
        self.assertIn("variance", claims_r38.lower())
        # P3-3: cold/warm script-cache ratio must be stated as a lower bound with 0.01 ms resolution caveat.
        self.assertIn("lower bound", report_text.lower())
        self.assertIn("0.01 ms", report_text)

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
