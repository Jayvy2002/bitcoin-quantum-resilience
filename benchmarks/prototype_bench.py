"""Reproducible benchmark suite for the P2MR-PQ-REGTEST-v0 prototype (issue #38).

Measures and separates three distinct evidence tiers on synthetic regtest data only:
  1. serialization_only : exact wire bytes, weight (WU), virtual size (vB),
                          illustrative fees at explicit feerates, and arithmetic
                          block-weight bounds (no cryptography, no bitcoind).
  2. library_only       : pinned slhdsa-c (S16) keygen, sign, valid verify, and
                          corrupted-signature verify with wall/CPU time and peak RSS.
  3. executed_node      : isolated patched Bitcoin Core v29.0 (-regtest
                          -p2mrpqregtest=1) mempool acceptance, transaction-shape
                          weight cross-checks, and cold-cache / warm-cache /
                          worst-case-invalid near-4,000,000 WU block validations
                          under single-thread (-par=1, CPU-pinned) and default
                          multi-thread (-par=0) configurations.

Regtest and synthetic data only. Selects no final primitive, makes no security
claim, and changes no Bitcoin consensus or mainnet rules.
"""

import argparse
from concurrent.futures import ProcessPoolExecutor
import csv
from datetime import datetime, timezone
from hashlib import sha256
import io
import json
import math
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import time

try:
    import resource
except ImportError:  # Windows offline unit tests
    resource = None

ROOT = Path(__file__).resolve().parents[1]
for _part in ("experiments", "protocol", "cryptography"):
    _path = str(ROOT / _part)
    if _path not in sys.path:
        sys.path.insert(0, _path)

from p2mr_pq_exp import rules  # noqa: E402
from regtest_p2mr_pq import functional, node as nodes, pins, txutil  # noqa: E402
from regtest_p2mr_pq.txutil import Tx, TxIn, TxOut  # noqa: E402

SCHEMA_VERSION = "r38-bench-v1"
LABEL = "bqr-r38-bench"
EXAMPLE_FEERATES_SAT_PER_VB = (1, 5, 10, 20, 50, 100)
FEERATE_RATIONALE = (
    "Illustrative arithmetic examples only, not fee predictions: 1 sat/vB is "
    "Bitcoin Core v29.0 DEFAULT_MIN_RELAY_TX_FEE (1000 sat/kvB, S40 "
    "src/policy/policy.h); 5, 10, 20, 50, and 100 sat/vB span illustrative "
    "low-to-congested fee-market regimes."
)
MAX_STANDARD_TX_WEIGHT = 400_000
MAX_BLOCK_WEIGHT = 4_000_000
P2MR_SPK_DUMMY = b"\x52\x20" + bytes(32)  # 34-byte witness v2 output
P2TR_SPK_DUMMY = b"\x51\x20" + bytes(32)  # 34-byte witness v1 output

UNITS = {
    "stripped_bytes": "bytes",
    "witness_bytes_per_input": "bytes",
    "witness_bytes_total": "bytes",
    "total_bytes": "bytes",
    "weight_wu": "wu",
    "marginal_input_weight_wu": "wu",
    "block_weight_wu": "wu",
    "vsize_vb": "vb",
    "feerate_sat_per_vb": "sat_per_vb",
    "fee_sats": "sats",
    "fee_btc": "btc",
    "fee_ratio_vs_p2tr_same_shape": "ratio",
    "homogeneous_tx_per_block_upper_bound": "tx_per_block",
    "illustrative_tps_upper_bound": "tps",
    "wall_ms": "ms",
    "cpu_ms": "ms",
    "verify_txins_ms": "ms",
    "verify_ms_per_txin": "ms_per_txin",
    "connect_total_ms": "ms",
    "connect_block_ms": "ms",
    "connect_txs_ms": "ms",
    "connect_txs_ms_per_txin": "ms_per_txin",
    "peak_rss_kib": "kib",
}

ENCODING_VERSIONS = {"E1": rules.LEAF_SINGLE, "E2": rules.LEAF_CHUNKED}
PARAM_SUITES = {name: (suite_id, sig_len) for suite_id, (name, sig_len) in rules.SUITES.items()}
PROTOTYPE_CONFIGS = (
    ("E1", "SLH-DSA-SHA2-128s"),
    ("E1", "SLH-DSA-SHA2-128f"),
    ("E2", "SLH-DSA-SHA2-128s"),
    ("E2", "SLH-DSA-SHA2-128f"),
)


# --- Tier A: exact wire serialization, weights, fees (serialization_only) -----------------

def _prototype_witness_items(encoding, parameter_set, merkle_depth=0):
    if encoding not in ENCODING_VERSIONS:
        raise ValueError(f"unknown encoding: {encoding}")
    if parameter_set not in PARAM_SUITES:
        raise ValueError(f"unknown parameter set: {parameter_set}")
    if type(merkle_depth) is not int or not (0 <= merkle_depth <= rules.MAX_PATH):
        raise ValueError(f"merkle_depth must be an int in 0..{rules.MAX_PATH}")
    version = ENCODING_VERSIONS[encoding]
    suite_id, sig_len = PARAM_SUITES[parameter_set]
    sig_items = rules.signature_elements(version, bytes(sig_len))
    leaf_script = bytes([suite_id]) + bytes(32)
    control_block = bytes([version | 1]) + bytes(32 * merkle_depth)
    return sig_items + [leaf_script, control_block]


def witness_size_bytes(encoding, parameter_set, merkle_depth=0):
    """Exact serialized per-input witness length (bytes) for E1/E2 at Merkle depth m."""
    return len(rules.serialize_witness(_prototype_witness_items(encoding, parameter_set, merkle_depth)))


def compute_fees(vsize_vb, feerates=EXAMPLE_FEERATES_SAT_PER_VB):
    """Illustrative transaction fees derived strictly from vsize_vb * feerate."""
    if type(vsize_vb) is not int or vsize_vb <= 0:
        raise ValueError(f"vsize_vb must be a positive int, got {vsize_vb!r}")
    out = []
    for rate in feerates:
        if type(rate) is not int or rate <= 0:
            raise ValueError(f"feerate must be a positive int, got {rate!r}")
        sats = vsize_vb * rate
        out.append({
            "feerate_sat_per_vb": rate,
            "fee_sats": sats,
            "fee_btc": round(sats / 100_000_000, 8),
            "is_illustrative_example": True,
        })
    return out


def _serialize_tx_from_witness(scheme, encoding, parameter_set, merkle_depth, witness_items,
                               inputs, outputs, output_spk, shape_name, feerates,
                               p2tr_vsize=None, note=""):
    tx = Tx(
        2,
        [TxIn(bytes(32), idx, 0xfffffffd, b"", list(witness_items)) for idx in range(inputs)],
        [TxOut(100_000, output_spk) for _ in range(outputs)],
        0,
    )
    stripped = len(tx.serialize(with_witness=False))
    total = len(tx.serialize(with_witness=True))
    wit_per_input = len(rules.serialize_witness(witness_items))
    wit_total = total - stripped  # includes 2-byte SegWit marker+flag
    weight = tx.weight()
    vsize = tx.vsize()
    marginal_wu = 4 * 41 + wit_per_input
    per_block = MAX_BLOCK_WEIGHT // weight
    row = {
        "measurement_kind": "serialization_only",
        "scheme": scheme,
        "encoding": encoding,
        "parameter_set": parameter_set,
        "merkle_depth": merkle_depth,
        "shape": shape_name,
        "inputs": inputs,
        "outputs": outputs,
        "stripped_bytes": stripped,
        "witness_bytes_per_input": wit_per_input,
        "witness_bytes_total": wit_total,
        "total_bytes": total,
        "weight_wu": weight,
        "vsize_vb": vsize,
        "marginal_input_weight_wu": marginal_wu,
        "marginal_input_vsize_vb": round(marginal_wu / 4.0, 2),
        "homogeneous_tx_per_block_upper_bound": per_block,
        "illustrative_tps_upper_bound": round(per_block / 600.0, 4),
        "fees": compute_fees(vsize, feerates),
        "note": note,
    }
    if p2tr_vsize is not None:
        row["fee_ratio_vs_p2tr_same_shape"] = round(vsize / p2tr_vsize, 2)
    return row


def serialize_tx_shape(encoding, parameter_set, inputs, outputs, merkle_depth=0,
                       shape_name=None, feerates=EXAMPLE_FEERATES_SAT_PER_VB, p2tr_vsize=None):
    """Exact wire-serialized transaction metrics for a prototype E1/E2 shape."""
    witness_items = _prototype_witness_items(encoding, parameter_set, merkle_depth)
    name = shape_name or f"{inputs}-in-{outputs}-out"
    scheme = f"{encoding}-{parameter_set}"
    return _serialize_tx_from_witness(
        scheme, encoding, parameter_set, merkle_depth, witness_items,
        inputs, outputs, P2MR_SPK_DUMMY, name, feerates, p2tr_vsize=p2tr_vsize,
    )


def _block_weight_for_inputs(witness_items, inputs, height=120):
    tx = Tx(
        2,
        [TxIn(bytes(32), idx, 0xfffffffd, b"", list(witness_items)) for idx in range(inputs)],
        [TxOut(100_000, P2MR_SPK_DUMMY)],
        0,
    )
    cb = txutil.coinbase(height + 1, [tx], value=0)
    blk = txutil.Block(0x20000000, bytes(32), 1_700_000_000, 0x207fffff, [cb, tx])
    return tx.weight(), blk.weight()


def max_inputs_under_standard_tx(encoding, parameter_set, merkle_depth=0):
    """Largest input count (1 output) with tx weight <= MAX_STANDARD_TX_WEIGHT."""
    items = _prototype_witness_items(encoding, parameter_set, merkle_depth)
    n = 1
    while True:
        tx = Tx(2, [TxIn(bytes(32), i, 0xfffffffd, b"", list(items)) for i in range(n + 1)],
                [TxOut(100_000, P2MR_SPK_DUMMY)], 0)
        if tx.weight() > MAX_STANDARD_TX_WEIGHT:
            return n, tx.weight()
        n += 1


def max_inputs_under_block_weight(encoding, parameter_set, merkle_depth=0, height=120):
    """Largest single-tx input count (1 output + regtest coinbase) <= MAX_BLOCK_WEIGHT."""
    items = _prototype_witness_items(encoding, parameter_set, merkle_depth)
    lo, hi = 1, 600
    while lo < hi:
        mid = (lo + hi + 1) // 2
        _, bw = _block_weight_for_inputs(items, mid, height=height)
        if bw <= MAX_BLOCK_WEIGHT:
            lo = mid
        else:
            hi = mid - 1
    _, bw_fit = _block_weight_for_inputs(items, lo, height=height)
    _, bw_over = _block_weight_for_inputs(items, lo + 1, height=height)
    return lo, bw_fit, bw_over


def build_serialization_suite(feerates=EXAMPLE_FEERATES_SAT_PER_VB):
    """Complete Tier A serialization-only dataset across schemes, depths, and shapes."""
    rows = []
    standard_shapes = (
        ("1-in-1-out", 1, 1),
        ("1-in-2-out", 1, 2),
        ("2-in-2-out", 2, 2),
        ("10-in-1-out", 10, 1),
    )

    # Classical baselines (serialization-only arithmetic for fee/weight ratios).
    p2tr_vsizes = {}
    for shape_name, nin, nout in standard_shapes:
        r = _serialize_tx_from_witness(
            "classical-P2TR-keypath", "P2TR-keypath", "BIP340-Schnorr", 0,
            [bytes(64)], nin, nout, P2TR_SPK_DUMMY, shape_name, feerates,
            p2tr_vsize=None, note="Classical Taproot key-path baseline (64 B Schnorr sig, 66 B witness/in).",
        )
        r["fee_ratio_vs_p2tr_same_shape"] = 1.0
        p2tr_vsizes[shape_name] = r["vsize_vb"]
        rows.append(r)

    for depth in (0, 1):
        # BIP 360 C03/C242: [sig(64), <pk(32) OP_CHECKSIG>(34), control(1+32m)]
        p2mr_schnorr_wit = [bytes(64), bytes(34), bytes([0xc1]) + bytes(32 * depth)]
        for shape_name, nin, nout in (("1-in-1-out", 1, 1), ("2-in-2-out", 2, 2)):
            rows.append(_serialize_tx_from_witness(
                "classical-BIP360-P2MR-Schnorr", "BIP360-0xc0", "BIP340-Schnorr", depth,
                p2mr_schnorr_wit, nin, nout, P2MR_SPK_DUMMY, shape_name, feerates,
                p2tr_vsize=p2tr_vsizes[shape_name],
                note=f"BIP 360 S65 depth-{depth} Schnorr script-path baseline (C03/C242; arithmetic only).",
            ))

    # R04 C103 historical depth-zero fixture (serialization-only; invalid under BIP 360 0.13.0 C241).
    for param, sig_len in (("SLH-DSA-SHA2-128s", 7856), ("SLH-DSA-SHA2-128f", 17088)):
        c103_wit = [bytes(sig_len), bytes(32), b"\xac", b"\xc1"]
        rows.append(_serialize_tx_from_witness(
            f"R04-C103-fixture-{param}", "R04-C103", param, 0,
            c103_wit, 1, 1, P2MR_SPK_DUMMY, "1-in-1-out", feerates,
            p2tr_vsize=p2tr_vsizes["1-in-1-out"],
            note="R04 C103 4-item placeholder fixture (7,897 / 17,129 B witness); invalid under BIP 360 0.13.0 (C241).",
        ))

    # Prototype E1 and E2 shapes across R04 SLH-DSA parameter sets.
    for enc, param in PROTOTYPE_CONFIGS:
        for shape_name, nin, nout in standard_shapes:
            rows.append(serialize_tx_shape(
                enc, param, nin, nout, merkle_depth=0, shape_name=shape_name,
                feerates=feerates, p2tr_vsize=p2tr_vsizes[shape_name],
            ))
        # Depth m = 1 and m = 128 sensitivity (1-in-1-out).
        for depth in (1, 128):
            rows.append(serialize_tx_shape(
                enc, param, 1, 1, merkle_depth=depth, shape_name="1-in-1-out",
                feerates=feerates, p2tr_vsize=p2tr_vsizes["1-in-1-out"],
            ))
        # Depth m = 8 CompactSize boundary for E1-128s and E2-128f.
        if (enc, param) in (("E1", "SLH-DSA-SHA2-128s"), ("E2", "SLH-DSA-SHA2-128f")):
            rows.append(serialize_tx_shape(
                enc, param, 1, 1, merkle_depth=8, shape_name="1-in-1-out",
                feerates=feerates, p2tr_vsize=p2tr_vsizes["1-in-1-out"],
            ))
        # Max standard transaction (<= 400,000 WU, 1 output).
        max_std_n, std_over_wu = max_inputs_under_standard_tx(enc, param, merkle_depth=0)
        std_row = serialize_tx_shape(
            enc, param, max_std_n, 1, merkle_depth=0, shape_name="max-standard-tx",
            feerates=feerates,
        )
        std_row["max_standard_tx_weight_wu"] = MAX_STANDARD_TX_WEIGHT
        std_row["weight_plus_one_input_wu"] = std_over_wu
        std_row["note"] = "Largest single transaction fitting MAX_STANDARD_TX_WEIGHT (400,000 WU) with 1 output."
        rows.append(std_row)

        # Max single-tx block (<= 4,000,000 WU, 1 output + BIP 34 height>=120 coinbase).
        max_blk_n, blk_wu, blk_over_wu = max_inputs_under_block_weight(enc, param, merkle_depth=0)
        blk_row = serialize_tx_shape(
            enc, param, max_blk_n, 1, merkle_depth=0, shape_name="max-block-single-tx",
            feerates=feerates,
        )
        blk_row["max_block_weight_wu"] = MAX_BLOCK_WEIGHT
        blk_row["block_weight_wu"] = blk_wu
        blk_row["block_weight_plus_one_input_wu"] = blk_over_wu
        blk_row["note"] = (
            "Largest single-tx block fitting MAX_BLOCK_WEIGHT (4,000,000 WU) with 1 output "
            "and a BIP 34/141 regtest coinbase (non-standard > 400,000 WU, consensus-valid)."
        )
        rows.append(blk_row)

    return {
        "measurement_kind": "serialization_only",
        "feerates_sat_per_vb": list(feerates),
        "feerate_rationale": FEERATE_RATIONALE,
        "rows": rows,
    }


# --- Statistics, log parsing, sanitization, environment -----------------------------------

def _percentile(sorted_vals, pct):
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    pos = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return sorted_vals[lo]
    frac = pos - lo
    return sorted_vals[lo] + frac * (sorted_vals[hi] - sorted_vals[lo])


def summarize_samples(samples):
    """Compute count, min, p50, p95, p99, max, mean for a non-empty numeric sequence."""
    vals = [float(x) for x in samples]
    if not vals:
        raise ValueError("samples must be non-empty")
    vals.sort()
    return {
        "count": len(vals),
        "min": round(vals[0], 4),
        "p50": round(_percentile(vals, 50), 4),
        "p95": round(_percentile(vals, 95), 4),
        "p99": round(_percentile(vals, 99), 4),
        "max": round(vals[-1], 4),
        "mean": round(sum(vals) / len(vals), 4),
    }


def parse_bitcoind_bench_lines(log_text):
    """Parse Bitcoin Core -debug=bench timings for valid and invalid block connects."""
    parsed = {}
    for line in log_text.splitlines():
        m = re.search(r"Verify (\d+) txins:\s+([\d.]+)ms\s+\(([\d.]+)ms/txin\)", line)
        if m:
            parsed["verify_txins"] = int(m.group(1))
            parsed["verify_txins_ms"] = float(m.group(2))
            parsed["verify_ms_per_txin"] = float(m.group(3))
        m = re.search(r"- Connect total:\s+([\d.]+)ms", line)
        if m:
            parsed["connect_total_ms"] = float(m.group(1))
        m = re.search(r"- Connect block:\s+([\d.]+)ms", line)
        if m:
            parsed["connect_block_ms"] = float(m.group(1))
        m = re.search(r"- Connect (\d+) transactions:\s+([\d.]+)ms\s+\(([\d.]+)ms/tx,\s+([\d.]+)ms/txin\)", line)
        if m:
            parsed["connect_txs_count"] = int(m.group(1))
            parsed["connect_txs_ms"] = float(m.group(2))
            parsed["connect_txs_ms_per_txin"] = float(m.group(4))
    return parsed


def sanitize_host_paths(text, replacements):
    """Replace host-specific directory prefixes with portable placeholders (longest first)."""
    out = text
    for raw_prefix, label in sorted(replacements.items(), key=lambda kv: len(kv[0]), reverse=True):
        if raw_prefix:
            out = out.replace(raw_prefix, label)
    return out


def _cmd_line(*cmd):
    try:
        out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=10,
                                      env={**os.environ, "LC_ALL": "C"})
        return out.splitlines()[0].strip() if out.splitlines() else "unavailable"
    except (OSError, subprocess.SubprocessError):
        return "unavailable"


def _read_lscpu():
    try:
        raw = subprocess.check_output(["lscpu", "--json"], text=True, stderr=subprocess.DEVNULL,
                                      timeout=10, env={**os.environ, "LC_ALL": "C"})
        data = json.loads(raw)
        return {row["field"].rstrip(":"): row["data"] for row in data.get("lscpu", [])}
    except (OSError, subprocess.SubprocessError, ValueError):
        return {}


def _read_cpu_governor():
    gov_path = Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
    if gov_path.is_file():
        try:
            val = gov_path.read_text(encoding="utf-8").strip()
            return False, val, (
                f"observed '{val}' from {gov_path}; CPU frequency governor is NOT "
                "controlled by this harness."
            )
        except OSError:
            pass
    if "WSL" in platform.release() or "microsoft" in platform.release().lower():
        return False, "unavailable", (
            "CPU frequency governor is not exposed or controlled inside WSL2 "
            "(/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor absent; "
            "frequency scaling is managed by the host OS)."
        )
    return False, "unavailable", (
        "CPU frequency governor is not controlled "
        "(/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor unavailable)."
    )


def _sha256_if_exists(path):
    if path and Path(path).is_file():
        return sha256(Path(path).read_bytes()).hexdigest()
    return None


def collect_environment(pin_cpu=None, work_dir=None, bitcoind_path=None, reference_lib=None,
                        lib_provenance=None):
    """Record full hardware, OS, toolchain, commit, affinity, and governor metadata."""
    lscpu = _read_lscpu()
    flags = lscpu.get("Flags", "")
    sha_ni = "sha_ni" in flags.split() if flags else None
    gov_ctrl, gov_val, gov_note = _read_cpu_governor()
    if lib_provenance is None:
        lib_provenance = reference_lib_provenance(reference_lib) if reference_lib else "not_loaded"
    slhdsa_commit = None if lib_provenance == "unverified_external" else pins.SLHDSA_COMMIT
    slhdsa_archive_sha = None if lib_provenance == "unverified_external" else pins.SLHDSA_ARCHIVE["sha256"]

    os_name = platform.platform()
    if hasattr(platform, "freedesktop_os_release"):
        try:
            os_name = platform.freedesktop_os_release().get("PRETTY_NAME", os_name)
        except OSError:
            pass

    affinity_supported = hasattr(os, "sched_setaffinity")
    if pin_cpu is not None and affinity_supported:
        aff_ctrl = True
        aff_note = (
            f"Single-threaded measurements (library_only and bitcoind -par=1) pinned to "
            f"logical CPU {pin_cpu} via sched_setaffinity; multi-threaded (-par=0) runs "
            f"use all visible logical CPUs (unpinned)."
        )
    else:
        aff_ctrl = False
        aff_note = "CPU affinity was not controlled (all visible CPUs available to OS scheduler)."

    return {
        "utc": datetime.now(timezone.utc).isoformat(),
        "cpu_model": lscpu.get("Model name", platform.processor() or "unknown"),
        "architecture": platform.machine(),
        "logical_cpus": os.cpu_count(),
        "cores_per_socket": lscpu.get("Core(s) per socket", "unknown"),
        "threads_per_core": lscpu.get("Thread(s) per core", "unknown"),
        "l1d_cache": lscpu.get("L1d cache", "unknown"),
        "l2_cache": lscpu.get("L2 cache", "unknown"),
        "l3_cache": lscpu.get("L3 cache", "unknown"),
        "sha_ni_present": sha_ni,
        "avx2_present": ("avx2" in flags.split()) if flags else None,
        "os": os_name,
        "kernel": platform.release(),
        "libc": _cmd_line("ldd", "--version"),
        "python": platform.python_version(),
        "compiler": _cmd_line("c++", "--version"),
        "c_compiler": _cmd_line("cc", "--version"),
        "cmake": _cmd_line("cmake", "--version"),
        "bitcoin_core_tag": pins.BITCOIN_TAG,
        "bitcoin_core_commit": pins.BITCOIN_COMMIT,
        "bitcoin_core_archive_sha256": pins.BITCOIN_ARCHIVE["sha256"],
        "slhdsa_c_commit": slhdsa_commit,
        "slhdsa_c_archive_sha256": slhdsa_archive_sha,
        "patch_sha256": sha256(pins.PATCH.read_bytes()).hexdigest(),
        "bitcoind_sha256": _sha256_if_exists(bitcoind_path),
        "libslhdsa_sha256": _sha256_if_exists(reference_lib),
        "libslhdsa_provenance": lib_provenance,
        "cpu_affinity_controlled": aff_ctrl,
        "cpu_affinity_pinned_cpu": pin_cpu if aff_ctrl else None,
        "cpu_affinity_note": aff_note,
        "cpu_governor_controlled": gov_ctrl,
        "cpu_governor_observed": gov_val,
        "cpu_governor_note": gov_note,
    }


# --- Comparisons & Schema Validation ------------------------------------------------------

def build_comparisons(serialization_suite, library_results=None, node_results=None):
    """Compare measured results with pinned sources and explicitly mark un-reproduced claims."""
    rows_by_key = {
        (r["scheme"], r["merkle_depth"], r["shape"]): r
        for r in serialization_suite.get("rows", [])
    }
    e1s = rows_by_key.get(("E1-SLH-DSA-SHA2-128s", 0, "1-in-1-out"), {})
    e1s_2x2 = rows_by_key.get(("E1-SLH-DSA-SHA2-128s", 0, "2-in-2-out"), {})
    e1f = rows_by_key.get(("E1-SLH-DSA-SHA2-128f", 0, "1-in-1-out"), {})
    e1f_blk = rows_by_key.get(("E1-SLH-DSA-SHA2-128f", 0, "max-block-single-tx"), {})
    p2tr_1x1 = rows_by_key.get(("classical-P2TR-keypath", 0, "1-in-1-out"), {})
    p2mr_m0_1x1 = rows_by_key.get(("classical-BIP360-P2MR-Schnorr", 0, "1-in-1-out"), {})
    e1s_vs_p2tr = round(e1s["vsize_vb"] / p2tr_1x1["vsize_vb"], 2) if e1s and p2tr_1x1 else None
    e1s_vs_p2mr = round(e1s["vsize_vb"] / p2mr_m0_1x1["vsize_vb"], 2) if e1s and p2mr_m0_1x1 else None

    lib_note = "Not run in serialization-only mode."
    if library_results and library_results.get("series"):
        by_id = {s["id"]: s for s in library_results["series"]}
        s_v = by_id.get("SLH-DSA-SHA2-128s/verify_valid", {}).get("wall_ms", {}).get("p50")
        f_v = by_id.get("SLH-DSA-SHA2-128f/verify_valid", {}).get("wall_ms", {}).get("p50")
        lib_note = (
            f"R38 library_only verify medians (CPU-pinned, 32 B msg, empty ctx): "
            f"128s={s_v} ms, 128f={f_v} ms vs R04 medians 0.490 ms and 1.656 ms."
        )

    node_note = "Not run in serialization-only mode."
    if node_results and node_results.get("blocks"):
        by_id = {b["id"]: b for b in node_results["blocks"]}
        par0 = by_id.get("E1-SLH-DSA-SHA2-128f/valid/par0/cold", {}).get("verify_txins_ms", {}).get("p50")
        par1 = by_id.get("E1-SLH-DSA-SHA2-128f/valid/par1/cold", {}).get("verify_txins_ms", {}).get("p50")
        node_note = (
            f"R38 cold-cache 231-input E1-128f block verify medians: "
            f"-par=0 {par0} ms, -par=1 {par1} ms vs R10 single warm sample 77.35 ms."
        )

    return [
        {
            "id": "r04-slh-dsa-baseline",
            "source_ids": ["S08", "S16", "C100", "C103", "C104", "C230", "C231"],
            "description": "R04 SLH-DSA-SHA2-128s/128f library timings, C103 fixture (7,897 / 17,129 B), and serial block projections (248 ms / 386 ms).",
            "reproduced": bool(library_results),
            "reproduction_status": "reproduced_and_extended" if library_results else "arithmetic_only",
            "comparison_note": (
                f"Prototype E1 witness at m=0 is 1 byte smaller than C103 (7,896 vs 7,897 B; "
                f"17,128 vs 17,129 B) because leaf_script packs suite_id||pk (33 B) in one item. {lib_note}"
            ),
        },
        {
            "id": "r10-regtest-prototype",
            "source_ids": ["S40", "S16", "C364", "C366", "C367"],
            "description": "R10 functional spend weights (8,274 / 17,506 / 8,317 / 17,602 / 8,306 WU) and single-sample 231-input E1-128f block (3,995,602 WU, 77.35 ms verify).",
            "reproduced": bool(node_results),
            "reproduction_status": "reproduced_and_extended" if node_results else "arithmetic_only",
            "comparison_note": (
                f"Serialization matches R10 exactly (E1-128s={e1s.get('weight_wu')} WU, "
                f"E1-128f={e1f.get('weight_wu')} WU, E1-128f max-block={e1f_blk.get('block_weight_wu')} WU). {node_note}"
            ),
        },
        {
            "id": "bip360-s65-schnorr",
            "source_ids": ["S01", "S65", "C03", "C242"],
            "description": "BIP 360 0.13.0 P2MR Schnorr script-path witness: 103 B (m=0), 135 B (m=1).",
            "reproduced": True,
            "reproduction_status": "arithmetic_only",
            "comparison_note": (
                "Reproduced via exact wire serialization only (no BIP 360 0xc0 tapscript execution in this prototype). "
                f"E1-128s 1-in-1-out vsize ({e1s.get('vsize_vb')} vB) is {e1s_vs_p2tr}x classical P2TR key-path "
                f"({p2tr_1x1.get('vsize_vb')} vB) and {e1s_vs_p2mr}x BIP 360 m=0 Schnorr ({p2mr_m0_1x1.get('vsize_vb')} vB)."
            ),
        },
        {
            "id": "shrincs-s04-s203",
            "source_ids": ["S04", "S07", "S203", "C16", "C21", "C34", "C268", "C345"],
            "description": "SHRINCS draft (S04 / draft BIP 363 S203): 48 B pk, 548 B stateful / 5,777 B stateless fallback signatures, 2,792 SHA-256 compressions, 4-16x faster per byte than Schnorr.",
            "reproduced": False,
            "reproduction_status": "pinned_not_reproduced",
            "comparison_note": (
                "External draft-stated figures ONLY; NOT reproduced by this project (R05 #5 and R07 #7 remain open). "
                "SHRINCS witness encoding and regtest node verification are open questions; no SHRINCS timings are fabricated here."
            ),
        },
        {
            "id": "s03-eprint-2025-2203",
            "source_ids": ["S03", "C09", "C10", "C14"],
            "description": "Kudinov & Nick (ePrint 2025/2203): 7,856 B SLH-DSA-128s baseline; reduced-budget 3,888 B (2^30) and 4,144 B (2^40) signatures; per-byte verification competitiveness.",
            "reproduced": False,
            "reproduction_status": "pinned_not_reproduced",
            "comparison_note": (
                "Only the 7,856 B FIPS 205 baseline size is reproduced (C100); reduced-budget sizes and verification claims "
                "are NOT reproduced (companion scripts U2 unpinned / no license; R05/R06 open)."
            ),
        },
        {
            "id": "s05-op-checkshrincs",
            "source_ids": ["S05", "C22", "C23", "N3"],
            "description": "Blockstream OP_CHECKSHRINCS post: 7,872 B SLH-DSA (+16 B unexplained vs FIPS 205, N3); throughput 0.36 TPS SLH-DSA, 0.48 TPS (2^40), 3 TPS SHRINCS (580 B), 6.5 TPS Schnorr at 2.27-in/2.64-out.",
            "reproduced": False,
            "reproduction_status": "pinned_not_reproduced",
            "comparison_note": (
                "Throughput model and 90-day input data in S05 are unpinned and NOT reproduced. "
                f"For reference only, this suite's arithmetic 2-in-2-out E1-128s upper bound is "
                f"{e1s_2x2.get('illustrative_tps_upper_bound')} TPS "
                f"({e1s_2x2.get('homogeneous_tx_per_block_upper_bound')} tx/block) under homogeneous 4 MWU weight arithmetic."
            ),
        },
        {
            "id": "s36-sp800-230-ipd",
            "source_ids": ["S36", "C66", "C67", "C79"],
            "description": "NIST SP 800-230 ipd (draft): SLH-DSA-128-24 (32 B pk, 3,856 B sig, strict 2^24 signature/key ceiling).",
            "reproduced": False,
            "reproduction_status": "pinned_not_reproduced",
            "comparison_note": (
                "Signature byte formula verified arithmetically in R02 (C66), but NOT implemented or benchmarked in slhdsa-c or bitcoind."
            ),
        },
        {
            "id": "s64-bip-pr2398-mldsa65",
            "source_ids": ["S64", "C204"],
            "description": "Open draft bitcoin/bips#2398 (P2MR ML-DSA-65): 1,952 B pk, 3,309 B sig (total 5,261 B raw key+sig).",
            "reproduced": False,
            "reproduction_status": "pinned_not_reproduced",
            "comparison_note": "Unmerged draft; neither ML-DSA-65 vectors nor verification costs are reproduced here (R06 open).",
        },
        {
            "id": "delving-3446",
            "source_ids": [],
            "description": "Delving Bitcoin #3446 (mentioned in issue #38 as an example of external post-quantum benchmark figures).",
            "reproduced": False,
            "reproduction_status": "unpinned_not_reproduced",
            "comparison_note": (
                "Unpinned in research/SOURCES.md and NOT reproduced by this project. "
                "No figures are quoted or fabricated from Delving #3446."
            ),
        },
    ]


def validate_report_schema(doc):
    """Validate structure, explicit units, and strict separation of measurement tiers."""
    errors = []
    if not isinstance(doc, dict):
        return ["document must be a JSON object"]
    if doc.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"unexpected schema_version: {doc.get('schema_version')!r}")
    for section in ("environment", "units", "serialization_only", "library_only",
                    "executed_node", "comparisons", "limitations"):
        if section not in doc:
            errors.append(f"missing top-level section: {section}")
    units = doc.get("units", {})
    for required_unit in ("weight_wu", "vsize_vb", "fee_sats", "feerate_sat_per_vb",
                          "wall_ms", "cpu_ms", "verify_txins_ms", "peak_rss_kib"):
        if required_unit not in units:
            errors.append(f"units missing required key: {required_unit}")

    ser = doc.get("serialization_only", {})
    if ser.get("measurement_kind") != "serialization_only":
        errors.append(f"serialization_only has wrong measurement_kind: {ser.get('measurement_kind')!r}")
    for row in ser.get("rows", []):
        if row.get("measurement_kind") != "serialization_only":
            errors.append(f"serialization_only row has wrong measurement_kind: {row.get('scheme')}")

    lib = doc.get("library_only", {})
    if lib.get("measurement_kind") != "library_only":
        errors.append(f"library_only has wrong measurement_kind: {lib.get('measurement_kind')!r}")
    for s in lib.get("series", []):
        if s.get("measurement_kind") != "library_only":
            errors.append(f"library_only series has wrong measurement_kind: {s.get('id')}")

    node = doc.get("executed_node", {})
    if node.get("measurement_kind") != "executed_node":
        errors.append(f"executed_node has wrong measurement_kind: {node.get('measurement_kind')!r}")
    for item in node.get("tx_shapes", []) + node.get("mempool", []) + node.get("blocks", []):
        if item.get("measurement_kind") != "executed_node":
            errors.append(f"executed_node item has wrong measurement_kind: {item.get('id')}")

    if not doc.get("comparisons"):
        errors.append("comparisons must be non-empty")
    if not doc.get("limitations"):
        errors.append("limitations must be non-empty")
    return errors


# --- Process & Affinity Helpers (Linux/WSL2) ----------------------------------------------

def _set_affinity_if_requested(cpu_id):
    if cpu_id is None or not hasattr(os, "sched_setaffinity"):
        return None
    prev = os.sched_getaffinity(0)
    os.sched_setaffinity(0, {cpu_id})
    return prev


def _restore_affinity(prev):
    if prev is not None and hasattr(os, "sched_setaffinity"):
        os.sched_setaffinity(0, prev)


def _proc_cpu_ms(pid):
    """Return process (utime + stime) in milliseconds from /proc/<pid>/stat."""
    stat_path = Path(f"/proc/{pid}/stat")
    if not stat_path.is_file():
        return None
    fields = stat_path.read_text(encoding="utf-8").rsplit(")", 1)[1].split()
    ticks = int(fields[11]) + int(fields[12])
    hz = os.sysconf("SC_CLK_TCK")
    return (ticks / hz) * 1000.0


def _proc_rss_kib(pid):
    """Return (VmHWM_kib, VmRSS_kib) from /proc/<pid>/status."""
    status_path = Path(f"/proc/{pid}/status")
    if not status_path.is_file():
        return None, None
    hwm = rss = None
    for line in status_path.read_text(encoding="utf-8").splitlines():
        if line.startswith("VmHWM:"):
            hwm = int(line.split()[1])
        elif line.startswith("VmRSS:"):
            rss = int(line.split()[1])
    return hwm, rss


def _restart_node_same_datadir(node_obj, pin_cpu=None):
    """Stop and restart bitcoind on its existing datadir to clear in-memory script cache."""
    node_obj.stop()
    cmd = nodes.bitcoind_command(
        node_obj.binary, node_obj.datadir, node_obj.port, node_obj.rpcport,
        node_obj.p2mr, node_obj.extra,
    )
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(node_obj.home),
        "LC_ALL": "C",
        "TMPDIR": str(node_obj.tmp),
    }
    prev = _set_affinity_if_requested(pin_cpu)
    try:
        node_obj.process = subprocess.Popen(
            cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, cwd=node_obj.tmp,
        )
    finally:
        _restore_affinity(prev)
    deadline = time.time() + 60
    while time.time() < deadline:
        if node_obj.process.poll() is not None:
            raise RuntimeError(f"bitcoind exited on restart: {node_obj.process.stderr.read().decode()}")
        try:
            node_obj.call("getblockcount")
            return
        except (OSError, nodes.RPCError, FileNotFoundError):
            time.sleep(0.05)
    raise RuntimeError("bitcoind did not restart within 60 s")


# --- Parallel deterministic signing helper ------------------------------------------------

_WORKER_BACKEND = None


def _init_signer_worker(lib_path_str):
    global _WORKER_BACKEND
    from slh_dsa_baseline import adapter
    _WORKER_BACKEND = adapter.Reference(Path(lib_path_str))


def _sign_worker_task(args):
    parameter_set, secret_key, digest_bytes = args
    return _WORKER_BACKEND.sign(parameter_set, secret_key, digest_bytes, b"", None)


def _parallel_sign(lib_path, parameter_set, secret_key, digests, jobs):
    if len(digests) <= 2 or jobs <= 1:
        from slh_dsa_baseline import adapter
        backend = adapter.Reference(Path(lib_path))
        return [backend.sign(parameter_set, secret_key, d, b"", None) for d in digests]
    tasks = [(parameter_set, secret_key, d) for d in digests]
    with ProcessPoolExecutor(max_workers=jobs, initializer=_init_signer_worker,
                             initargs=(str(lib_path),)) as pool:
        return list(pool.map(_sign_worker_task, tasks))


# --- Tier B: library_only benchmarks (slhdsa-c) -------------------------------------------

def run_library_benchmarks(reference_lib, pin_cpu=0, verify_reps=31, sign_reps_128s=11,
                           sign_reps_128f=15, keygen_reps=15):
    """Run CPU-pinned slhdsa-c microbenchmarks (wall ms, CPU ms, peak RSS)."""
    from slh_dsa_baseline import adapter

    backend = adapter.Reference(Path(reference_lib))
    message = sha256(f"{LABEL}/sighash-32b".encode()).digest()  # 32-byte digest matching P2MR-PQ
    context = b""  # empty context matching P2MR-PQ-REGTEST-v0
    seeds = tuple(sha256(f"{LABEL}/{s}".encode()).digest()[:16] for s in ("sk_seed", "sk_prf", "pk_seed"))

    series = []
    csv_rows = []
    prev_aff = _set_affinity_if_requested(pin_cpu)
    try:
        for param in ("SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f"):
            pk, sk = backend.keygen(param, *seeds)
            sig = backend.sign(param, sk, message, context, None)
            bad_sig = bytes([sig[0] ^ 1]) + sig[1:]
            assert adapter.verify(backend, param, pk, message, sig, context) is True
            assert adapter.verify(backend, param, pk, message, bad_sig, context) is False

            ops = (
                ("keygen", keygen_reps, lambda p=param: backend.keygen(p, *seeds), (pk, sk)),
                ("sign", sign_reps_128s if param.endswith("128s") else sign_reps_128f,
                 lambda p=param, s=sk: backend.sign(p, s, message, context, None), sig),
                ("verify_valid", verify_reps,
                 lambda p=param, k=pk, g=sig: adapter.verify(backend, p, k, message, g, context), True),
                ("verify_invalid_sig_bitflip", verify_reps,
                 lambda p=param, k=pk, g=bad_sig: adapter.verify(backend, p, k, message, g, context), False),
            )
            for op_name, reps, fn, expected in ops:
                # 1 warmup call
                if fn() != expected:
                    raise RuntimeError(f"library warmup mismatch: {param}/{op_name}")
                wall_samples, cpu_samples = [], []
                for idx in range(1, reps + 1):
                    c0 = time.process_time_ns()
                    t0 = time.perf_counter_ns()
                    res = fn()
                    dt_wall = (time.perf_counter_ns() - t0) / 1_000_000.0
                    dt_cpu = (time.process_time_ns() - c0) / 1_000_000.0
                    if res != expected:
                        raise RuntimeError(f"library rep {idx} mismatch: {param}/{op_name}")
                    wall_samples.append(round(dt_wall, 4))
                    cpu_samples.append(round(dt_cpu, 4))
                    csv_rows.append({
                        "measurement_kind": "library_only",
                        "benchmark_id": f"{param}/{op_name}",
                        "scheme": param,
                        "operation": op_name,
                        "par": 1,
                        "cache_mode": "warm_process",
                        "cpu_pinned": pin_cpu if pin_cpu is not None else "unpinned",
                        "repetition": idx,
                        "metric": "wall_ms",
                        "value": round(dt_wall, 4),
                        "unit": "ms",
                    })
                peak_rss_kib = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss if resource else 0
                entry = {
                    "id": f"{param}/{op_name}",
                    "measurement_kind": "library_only",
                    "parameter_set": param,
                    "operation": op_name,
                    "message_bytes": len(message),
                    "context_bytes": len(context),
                    "deterministic_signing": True,
                    "warmups": 1,
                    "repetitions": reps,
                    "cpu_pinned": pin_cpu if hasattr(os, "sched_setaffinity") else None,
                    "wall_ms": summarize_samples(wall_samples),
                    "cpu_ms": summarize_samples(cpu_samples),
                    "peak_rss_kib": peak_rss_kib,
                    "raw_wall_ms": wall_samples,
                    "raw_cpu_ms": cpu_samples,
                }
                series.append(entry)
                print(
                    f"[lib] {entry['id']}: n={reps} wall p50={entry['wall_ms']['p50']} ms "
                    f"(min={entry['wall_ms']['min']}, p95={entry['wall_ms']['p95']}, max={entry['wall_ms']['max']}) "
                    f"cpu p50={entry['cpu_ms']['p50']} ms rss={peak_rss_kib} KiB",
                    flush=True,
                )
    finally:
        _restore_affinity(prev_aff)

    return {
        "measurement_kind": "library_only",
        "backend": "slhdsa-c (S16) via Python ctypes adapter",
        "series": series,
    }, csv_rows


# --- Tier C: executed_node benchmarks (bitcoind -regtest -p2mrpqregtest=1) ----------------

def mempool_distinct_tx_params(rep):
    """Return (sequence, locktime) producing distinct final txs for any rep >= 0.

    Keeps locktime=0 (always final at any chain height) and bit 31 of nSequence set
    (SEQUENCE_LOCKTIME_DISABLE_FLAG=0x80000000, disabling BIP 68 relative locktime)
    while varying nSequence so every transaction has a distinct txid and sighash.
    """
    if type(rep) is not int or rep < 0 or rep > 0x7ffffffd:
        raise ValueError(f"mempool repetition index out of range: {rep!r}")
    return 0xfffffffd - rep, 0


def _build_multi_input_tx(utxos, leaf, key, lib_path, jobs, outputs=1, fee=50_000,
                          locktime=0, sequence=0xfffffffd):
    total_in = sum(u[2] for u in utxos)
    if outputs == 1:
        tx_outs = [TxOut(total_in - fee, txutil.P2WSH_OP_TRUE)]
    else:
        each = (total_in - fee) // outputs
        rem = (total_in - fee) - each * outputs
        tx_outs = [TxOut(each + (rem if i == 0 else 0), txutil.P2WSH_OP_TRUE) for i in range(outputs)]
    tx = Tx(2, [TxIn(u[0], u[1], sequence) for u in utxos], tx_outs, locktime)
    spent = [(u[2], u[3]) for u in utxos]
    digests = [txutil.spend_digest(tx, i, spent, leaf.leaf) for i in range(len(utxos))]
    sigs = _parallel_sign(lib_path, key.parameter_set, key.secret, digests, jobs)
    for i, sig in enumerate(sigs):
        tx.inputs[i].witness = rules.signature_elements(leaf.version, sig) + [leaf.script, leaf.control]
    return tx


def _build_distinct_block(tip_hash_hex, tip_height, tip_time, bits, txs, tag_index):
    cb = txutil.coinbase(tip_height + 1, txs, value=0)
    cb.locktime = tag_index
    blk = txutil.Block(0x20000000, txutil.from_display(tip_hash_hex), tip_time + 1,
                       bits, [cb] + list(txs))
    return blk.solve()


def run_node_benchmarks(bitcoind_path, reference_lib, pin_cpu=0, jobs=None,
                        mempool_reps=11, block_reps=11):
    """Run isolated regtest bitcoind benchmarks (tx shapes, mempool, full blocks)."""
    from slh_dsa_baseline import adapter

    jobs = jobs or os.cpu_count() or 2
    backend = adapter.Reference(Path(reference_lib))
    k_s = functional.Key(backend, 1, "r38-128s")
    k_f = functional.Key(backend, 2, "r38-128f")
    leaves = {
        "E1-SLH-DSA-SHA2-128s": (k_s, functional.Leaf(k_s, "E1"), "E1", "SLH-DSA-SHA2-128s", 0),
        "E1-SLH-DSA-SHA2-128f": (k_f, functional.Leaf(k_f, "E1"), "E1", "SLH-DSA-SHA2-128f", 0),
        "E2-SLH-DSA-SHA2-128s": (k_s, functional.Leaf(k_s, "E2"), "E2", "SLH-DSA-SHA2-128s", 0),
        "E2-SLH-DSA-SHA2-128f": (k_f, functional.Leaf(k_f, "E2"), "E2", "SLH-DSA-SHA2-128f", 0),
    }
    e1s_m1_leaf = functional.Leaf(k_s, "E1", path=(leaves["E2-SLH-DSA-SHA2-128s"][1].leaf,))

    tx_shape_results = []
    mempool_results = []
    block_results = []
    csv_rows = []
    isolation_info = None

    # --- Node 1: transaction shapes + mempool latency (-par=1, CPU-pinned) ---
    node_mp = nodes.Node(bitcoind_path, "r38-mempool", p2mr=True, extra=("-debug=bench", "-par=1"))
    prev = _set_affinity_if_requested(pin_cpu)
    try:
        node_mp.start()
    finally:
        _restore_affinity(prev)
    try:
        chain = functional.Chain(node_mp)
        net = node_mp.call("getnetworkinfo")
        totals = node_mp.call("getnettotals")
        isolation_info = {
            "chain": node_mp.call("getblockchaininfo")["chain"],
            "connections": net["connections"],
            "localaddresses": net["localaddresses"],
            "totalbytesrecv": totals["totalbytesrecv"],
            "totalbytessent": totals["totalbytessent"],
        }
        assert isolation_info["chain"] == "regtest" and isolation_info["connections"] == 0
        assert isolation_info["totalbytesrecv"] == 0 and isolation_info["totalbytessent"] == 0

        # Fund UTXOs for executed tx shapes (1-in-1-out, 1-in-2-out, 2-in-2-out, m=1).
        shape_plan = [
            ("E1-SLH-DSA-SHA2-128s", 0, "1-in-1-out", 1, 1, leaves["E1-SLH-DSA-SHA2-128s"][0], leaves["E1-SLH-DSA-SHA2-128s"][1]),
            ("E1-SLH-DSA-SHA2-128f", 0, "1-in-1-out", 1, 1, leaves["E1-SLH-DSA-SHA2-128f"][0], leaves["E1-SLH-DSA-SHA2-128f"][1]),
            ("E2-SLH-DSA-SHA2-128s", 0, "1-in-1-out", 1, 1, leaves["E2-SLH-DSA-SHA2-128s"][0], leaves["E2-SLH-DSA-SHA2-128s"][1]),
            ("E2-SLH-DSA-SHA2-128f", 0, "1-in-1-out", 1, 1, leaves["E2-SLH-DSA-SHA2-128f"][0], leaves["E2-SLH-DSA-SHA2-128f"][1]),
            ("E1-SLH-DSA-SHA2-128s", 1, "1-in-1-out", 1, 1, k_s, e1s_m1_leaf),
            ("E1-SLH-DSA-SHA2-128s", 0, "1-in-2-out", 1, 2, leaves["E1-SLH-DSA-SHA2-128s"][0], leaves["E1-SLH-DSA-SHA2-128s"][1]),
            ("E1-SLH-DSA-SHA2-128f", 0, "1-in-2-out", 1, 2, leaves["E1-SLH-DSA-SHA2-128f"][0], leaves["E1-SLH-DSA-SHA2-128f"][1]),
            ("E1-SLH-DSA-SHA2-128s", 0, "2-in-2-out", 2, 2, leaves["E1-SLH-DSA-SHA2-128s"][0], leaves["E1-SLH-DSA-SHA2-128s"][1]),
            ("E1-SLH-DSA-SHA2-128f", 0, "2-in-2-out", 2, 2, leaves["E1-SLH-DSA-SHA2-128f"][0], leaves["E1-SLH-DSA-SHA2-128f"][1]),
            ("E2-SLH-DSA-SHA2-128s", 0, "2-in-2-out", 2, 2, leaves["E2-SLH-DSA-SHA2-128s"][0], leaves["E2-SLH-DSA-SHA2-128s"][1]),
            ("E2-SLH-DSA-SHA2-128f", 0, "2-in-2-out", 2, 2, leaves["E2-SLH-DSA-SHA2-128f"][0], leaves["E2-SLH-DSA-SHA2-128f"][1]),
        ]
        # Fund all shape UTXOs in one batch.
        fund_specs = []
        for _, _, _, nin, _, _, leaf in shape_plan:
            fund_specs.extend([(500_000, leaf.spk)] * nin)
        all_shape_utxos = chain.fund(fund_specs)
        cursor = 0
        mined_txids = []
        for scheme, depth, shape_name, nin, nout, key, leaf in shape_plan:
            utxos = all_shape_utxos[cursor:cursor + nin]
            cursor += nin
            tx = _build_multi_input_tx(utxos, leaf, key, reference_lib, jobs, outputs=nout)
            raw_hex = tx.serialize().hex()
            acc = node_mp.call("testmempoolaccept", [raw_hex])[0]
            assert acc["allowed"], f"shape {scheme} {shape_name} rejected: {acc}"
            txid = node_mp.call("sendrawtransaction", raw_hex)
            mined_txids.append((scheme, depth, shape_name, nin, nout, tx, txid))
        blk_hash = chain.mine()[0]
        blk_info = node_mp.call("getblock", blk_hash, 2)
        by_txid = {t["txid"]: t for t in blk_info["tx"]}
        for scheme, depth, shape_name, nin, nout, tx, txid in mined_txids:
            onchain = by_txid[txid]
            assert onchain["weight"] == tx.weight(), f"weight mismatch {scheme} {shape_name}"
            assert onchain["vsize"] == tx.vsize(), f"vsize mismatch {scheme} {shape_name}"
            entry = {
                "id": f"{scheme}/m{depth}/{shape_name}",
                "measurement_kind": "executed_node",
                "scheme": scheme,
                "merkle_depth": depth,
                "shape": shape_name,
                "inputs": nin,
                "outputs": nout,
                "node_weight_wu": onchain["weight"],
                "node_vsize_vb": onchain["vsize"],
                "node_size_bytes": onchain["size"],
                "serialized_weight_wu": tx.weight(),
                "serialized_vsize_vb": tx.vsize(),
                "matches_serialization": True,
                "mined_in_block": True,
            }
            tx_shape_results.append(entry)
            print(f"[node-shape] {entry['id']}: weight={onchain['weight']} WU vsize={onchain['vsize']} vB (matches serialization)", flush=True)

        # Mempool testmempoolaccept timing on distinct synthetic transactions (uncached).
        mp_cases = [
            ("E1-SLH-DSA-SHA2-128s", "valid", 1, 1),
            ("E1-SLH-DSA-SHA2-128f", "valid", 1, 1),
            ("E2-SLH-DSA-SHA2-128s", "valid", 1, 1),
            ("E2-SLH-DSA-SHA2-128f", "valid", 1, 1),
            ("E1-SLH-DSA-SHA2-128s", "valid", 2, 2),
            ("E1-SLH-DSA-SHA2-128f", "valid", 2, 2),
            ("E1-SLH-DSA-SHA2-128s", "invalid_R12_sig_bitflip", 1, 1),
            ("E1-SLH-DSA-SHA2-128f", "invalid_R12_sig_bitflip", 1, 1),
            ("E1-SLH-DSA-SHA2-128s", "invalid_R6_merkle_mismatch", 1, 1),
        ]
        for scheme, kind, nin, nout in mp_cases:
            key, leaf, _, _, _ = leaves[scheme]
            utxos = chain.fund([(500_000, leaf.spk)] * nin)
            # Build mempool_reps + 1 distinct final transactions (varying nSequence with BIP 68
            # disabled and locktime=0) so no script-cache reuse and no non-final rejection at any tip height.
            tx_list = []
            for rep in range(mempool_reps + 1):
                seq, lt = mempool_distinct_tx_params(rep)
                tx = _build_multi_input_tx(utxos, leaf, key, reference_lib, jobs, outputs=nout,
                                           locktime=lt, sequence=seq)
                if kind == "invalid_R12_sig_bitflip":
                    w0 = tx.inputs[0].witness[0]
                    tx.inputs[0].witness[0] = bytes([w0[0] ^ 1]) + w0[1:]
                elif kind == "invalid_R6_merkle_mismatch":
                    scr = tx.inputs[0].witness[-2]
                    tx.inputs[0].witness[-2] = scr[:-1] + bytes([scr[-1] ^ 1])
                tx_list.append(tx.serialize().hex())

            # Warmup call (index 0)
            w_res = node_mp.call("testmempoolaccept", [tx_list[0]])[0]
            if kind == "valid":
                assert w_res["allowed"], f"mempool warmup failed: {w_res}"
            else:
                assert not w_res["allowed"], f"mempool negative unexpectedly allowed: {w_res}"

            wall_samples = []
            reject_reason = None
            for idx in range(1, mempool_reps + 1):
                t0 = time.perf_counter_ns()
                res = node_mp.call("testmempoolaccept", [tx_list[idx]])[0]
                dt = (time.perf_counter_ns() - t0) / 1_000_000.0
                if kind == "valid":
                    assert res["allowed"], f"mempool valid failed: {res}"
                else:
                    assert not res["allowed"], f"mempool negative allowed: {res}"
                    reject_reason = res.get("reject-reason", "")
                    expected_rule = "P2MR-PQ R12" if "R12" in kind else "P2MR-PQ R6"
                    assert expected_rule in reject_reason, f"unexpected reject: {reject_reason}"
                wall_samples.append(round(dt, 4))
                csv_rows.append({
                    "measurement_kind": "executed_node",
                    "benchmark_id": f"mempool/{scheme}/{nin}in-{nout}out/{kind}",
                    "scheme": scheme,
                    "operation": f"testmempoolaccept_{nin}in_{nout}out_{kind}",
                    "par": 1,
                    "cache_mode": "distinct_tx_uncached",
                    "cpu_pinned": pin_cpu if pin_cpu is not None else "unpinned",
                    "repetition": idx,
                    "metric": "wall_ms",
                    "value": round(dt, 4),
                    "unit": "ms",
                })
            hwm_kib, rss_kib = _proc_rss_kib(node_mp.process.pid)
            mp_entry = {
                "id": f"mempool/{scheme}/{nin}in-{nout}out/{kind}",
                "measurement_kind": "executed_node",
                "scheme": scheme,
                "shape": f"{nin}-in-{nout}-out",
                "validity": kind,
                "par": 1,
                "cpu_pinned": pin_cpu if hasattr(os, "sched_setaffinity") else None,
                "cache_mode": "distinct_tx_uncached",
                "repetitions": mempool_reps,
                "reject_reason": reject_reason,
                "wall_ms": summarize_samples(wall_samples),
                "node_peak_rss_kib": hwm_kib or 0,
                "raw_wall_ms": wall_samples,
            }
            mempool_results.append(mp_entry)
            print(
                f"[node-mempool] {mp_entry['id']}: p50={mp_entry['wall_ms']['p50']} ms "
                f"(min={mp_entry['wall_ms']['min']}, max={mp_entry['wall_ms']['max']})",
                flush=True,
            )
    finally:
        node_mp.cleanup()

    # --- Node 2: full near-4,000,000 WU blocks (cold cache, -par=1 & -par=0, valid & invalid) ---
    node_blk = nodes.Node(bitcoind_path, "r38-blocks", p2mr=True, extra=("-debug=bench", "-par=1"))
    node_blk.start()
    try:
        chain = functional.Chain(node_blk)
        # Pre-fund UTXOs for each of the 4 full-block schemes (all outputs on the same funding tip).
        full_block_txs = {}
        over_weight_checks = {}
        for scheme in ("E1-SLH-DSA-SHA2-128s", "E1-SLH-DSA-SHA2-128f",
                       "E2-SLH-DSA-SHA2-128s", "E2-SLH-DSA-SHA2-128f"):
            key, leaf, enc, param, _ = leaves[scheme]
            fits, expected_bw, expected_over_bw = max_inputs_under_block_weight(enc, param, merkle_depth=0)
            utxos = []
            need = fits + 1
            while len(utxos) < need:
                chunk = min(120, need - len(utxos))
                utxos.extend(chain.fund([(200_000, leaf.spk)] * chunk))
            print(f"[sign-block] signing {scheme}: {fits} inputs in parallel (jobs={jobs})...", flush=True)
            t_sign = time.perf_counter()
            valid_tx = _build_multi_input_tx(utxos[:fits], leaf, key, reference_lib, jobs, outputs=1, fee=500_000)
            sign_secs = round(time.perf_counter() - t_sign, 2)
            print(f"[sign-block] {scheme}: signed {fits} inputs in {sign_secs} s (tx weight={valid_tx.weight()} WU)", flush=True)

            # Verify fits+1 inputs exceeds 4,000,000 WU and is rejected with bad-blk-weight (unsigned dummy sigs OK for weight check).
            over_tx = Tx(2, [TxIn(u[0], u[1], 0xfffffffd, b"", valid_tx.inputs[0].witness) for u in utxos[:fits + 1]],
                         [TxOut(sum(u[2] for u in utxos[:fits + 1]) - 500_000, txutil.P2WSH_OP_TRUE)], 0)
            over_weight_checks[scheme] = (fits + 1, over_tx)

            # Worst-case invalid full block: clone valid_tx and flip 1 bit in the LAST input's signature (R12).
            invalid_tx = None
            if scheme in ("E1-SLH-DSA-SHA2-128s", "E1-SLH-DSA-SHA2-128f"):
                bad_inputs = [
                    TxIn(inp.txid, inp.vout, inp.sequence, inp.script_sig, list(inp.witness))
                    for inp in valid_tx.inputs
                ]
                last_sig = bad_inputs[-1].witness[0]
                bad_inputs[-1].witness[0] = bytes([last_sig[0] ^ 1]) + last_sig[1:]
                invalid_tx = Tx(valid_tx.version, bad_inputs, list(valid_tx.outputs), valid_tx.locktime)

            full_block_txs[scheme] = {
                "inputs": fits,
                "valid_tx": valid_tx,
                "invalid_tx": invalid_tx,
                "sign_seconds": sign_secs,
                "expected_block_weight": expected_bw,
                "expected_over_weight": expected_over_bw,
            }

        tip_hash, tip_h, tip_t, tip_bits = chain.tip()

        # Verify over-weight rejection on the node for each scheme once.
        for scheme, (over_n, over_tx) in over_weight_checks.items():
            over_blk = _build_distinct_block(tip_hash, tip_h, tip_t, tip_bits, [over_tx], 900)
            res = node_blk.call("submitblock", over_blk.serialize().hex())
            assert res == "bad-blk-weight", f"{scheme} over-weight block expected bad-blk-weight, got {res}"
            print(f"[node-limit] {scheme} ({over_n} inputs, {over_blk.weight()} WU): rejected with {res}", flush=True)

        # Build benchmark schedule: all 4 valid schemes + 2 worst-case invalid blocks,
        # each under -par=1 (CPU-pinned) and -par=0 (default multi-thread, unpinned).
        tag_counter = 1
        for par_val, cpu_pin in ((1, pin_cpu), (0, None)):
            node_blk.extra = ("-debug=bench", f"-par={par_val}")
            for scheme in ("E1-SLH-DSA-SHA2-128s", "E1-SLH-DSA-SHA2-128f",
                           "E2-SLH-DSA-SHA2-128s", "E2-SLH-DSA-SHA2-128f"):
                info = full_block_txs[scheme]
                validities = [("valid", info["valid_tx"])]
                if info["invalid_tx"] is not None:
                    validities.append(("invalid_last_input_R12", info["invalid_tx"]))

                for validity, tx_obj in validities:
                    verify_ms_list = []
                    verify_per_txin_list = []
                    connect_total_ms_list = []
                    connect_block_ms_list = []
                    connect_txs_ms_list = []
                    wall_ms_list = []
                    cpu_ms_list = []
                    peak_rss_list = []
                    sample_bench_lines = []
                    observed_reject = None
                    block_weight = None

                    for rep in range(1, block_reps + 1):
                        tag_counter += 1
                        blk = _build_distinct_block(tip_hash, tip_h, tip_t, tip_bits, [tx_obj], tag_counter)
                        blk_hex = blk.serialize().hex()
                        block_weight = blk.weight()
                        assert block_weight <= MAX_BLOCK_WEIGHT

                        # Cold script cache: restart bitcoind on same datadir before every repetition.
                        _restart_node_same_datadir(node_blk, pin_cpu=cpu_pin)
                        pid = node_blk.process.pid
                        log_off = len(node_blk.debug_log())
                        cpu0 = _proc_cpu_ms(pid)
                        t0 = time.perf_counter_ns()
                        res = node_blk.call("submitblock", blk_hex)
                        wall_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
                        cpu1 = _proc_cpu_ms(pid)
                        hwm_kib, _ = _proc_rss_kib(pid)
                        new_log = node_blk.debug_log()[log_off:]
                        parsed = parse_bitcoind_bench_lines(new_log)
                        if rep == 1:
                            sample_bench_lines = [
                                l.strip() for l in new_log.splitlines()
                                if "[bench]" in l and any(k in l for k in ("Verify", "Connect"))
                            ]

                        if validity == "valid":
                            assert res is None, f"{scheme} valid block failed: {res}"
                            assert "verify_txins_ms" in parsed, f"missing bench Verify line: {new_log}"
                            assert parsed["verify_txins"] == info["inputs"]
                            verify_ms_list.append(round(parsed["verify_txins_ms"], 4))
                            verify_per_txin_list.append(round(parsed["verify_ms_per_txin"], 4))
                            connect_total_ms_list.append(round(parsed["connect_total_ms"], 4))
                            connect_block_ms_list.append(round(parsed["connect_block_ms"], 4))
                            # Disconnect block so UTXOs are unspent for next repetition.
                            node_blk.call("invalidateblock", txutil.display(blk.hash()))
                        else:
                            assert res and "P2MR-PQ R12" in res, f"expected P2MR-PQ R12 reject, got {res}"
                            observed_reject = res
                            assert "connect_txs_ms" in parsed, f"missing bench Connect transactions line: {new_log}"
                            connect_txs_ms_list.append(round(parsed["connect_txs_ms"], 4))

                        wall_ms_list.append(round(wall_ms, 4))
                        if cpu0 is not None and cpu1 is not None:
                            cpu_ms_list.append(round(max(0.0, cpu1 - cpu0), 4))
                        if hwm_kib is not None:
                            peak_rss_list.append(hwm_kib)

                        primary_metric = (
                            "verify_txins_ms" if validity == "valid"
                            else ("connect_txs_ms" if par_val == 1 else "wall_submitblock_ms")
                        )
                        primary_val = (
                            verify_ms_list[-1] if validity == "valid"
                            else (connect_txs_ms_list[-1] if par_val == 1 else wall_ms_list[-1])
                        )
                        csv_rows.append({
                            "measurement_kind": "executed_node",
                            "benchmark_id": f"{scheme}/{validity}/par{par_val}/cold",
                            "scheme": scheme,
                            "operation": f"block_{validity}",
                            "par": par_val,
                            "cache_mode": "cold_script_cache",
                            "cpu_pinned": cpu_pin if cpu_pin is not None else "unpinned",
                            "repetition": rep,
                            "metric": primary_metric,
                            "value": primary_val,
                            "unit": "ms",
                        })

                    entry = {
                        "id": f"{scheme}/{validity}/par{par_val}/cold",
                        "measurement_kind": "executed_node",
                        "scheme": scheme,
                        "validity": validity,
                        "inputs": info["inputs"],
                        "tx_weight_wu": tx_obj.weight(),
                        "block_weight_wu": block_weight,
                        "par": par_val,
                        "par_description": "single-threaded (-par=1)" if par_val == 1 else f"default multi-threaded (-par=0 on {os.cpu_count()} logical CPUs)",
                        "cpu_pinned": cpu_pin if (cpu_pin is not None and hasattr(os, "sched_setaffinity")) else None,
                        "cache_mode": "cold_script_cache",
                        "repetitions": block_reps,
                        "expected_reject_reason": observed_reject,
                        "wall_submitblock_ms": summarize_samples(wall_ms_list),
                        "node_cpu_delta_ms": summarize_samples(cpu_ms_list) if cpu_ms_list else {},
                        "peak_rss_kib": summarize_samples(peak_rss_list) if peak_rss_list else {"max": 0},
                        "sample_bench_log": sample_bench_lines,
                        "raw_wall_submitblock_ms": wall_ms_list,
                        "raw_node_cpu_delta_ms": cpu_ms_list,
                        "raw_peak_rss_kib": peak_rss_list,
                    }
                    if validity == "valid":
                        entry["verify_txins_ms"] = summarize_samples(verify_ms_list)
                        entry["verify_ms_per_txin"] = summarize_samples(verify_per_txin_list)
                        entry["connect_total_ms"] = summarize_samples(connect_total_ms_list)
                        entry["connect_block_ms"] = summarize_samples(connect_block_ms_list)
                        entry["raw_verify_txins_ms"] = verify_ms_list
                        entry["raw_connect_block_ms"] = connect_block_ms_list
                        print(
                            f"[node-block] {entry['id']}: inputs={info['inputs']} bw={block_weight} WU "
                            f"verify p50={entry['verify_txins_ms']['p50']} ms "
                            f"(p95={entry['verify_txins_ms']['p95']}, max={entry['verify_txins_ms']['max']}) "
                            f"connect p50={entry['connect_block_ms']['p50']} ms "
                            f"cpu p50={entry['node_cpu_delta_ms'].get('p50')} ms "
                            f"peak_rss={entry['peak_rss_kib']['max']} KiB",
                            flush=True,
                        )
                    else:
                        entry["connect_txs_ms"] = summarize_samples(connect_txs_ms_list)
                        entry["raw_connect_txs_ms"] = connect_txs_ms_list
                        if par_val == 0:
                            entry["note"] = (
                                "Under -par=0 (multi-threaded), Bitcoin Core -debug=bench 'Connect 2 transactions' "
                                "times only CCheckQueue job enqueueing; full parallel rejection work is captured by "
                                "wall_submitblock_ms and node_cpu_delta_ms."
                            )
                        print(
                            f"[node-block] {entry['id']}: inputs={info['inputs']} bw={block_weight} WU "
                            f"reject_connect p50={entry['connect_txs_ms']['p50']} ms "
                            f"wall p50={entry['wall_submitblock_ms']['p50']} ms "
                            f"cpu p50={entry['node_cpu_delta_ms'].get('p50')} ms",
                            flush=True,
                        )
                    block_results.append(entry)

        # Warm-cache vs no-restart comparison (-par=1, CPU-pinned):
        # (a) Non-standard 3.99 MWU single-tx blocks submitted back-to-back without restarting bitcoind:
        #     exceeds MAX_STANDARD_TX_WEIGHT (400,000 WU), so invalidateblock cannot re-admit to mempool
        #     and ConnectBlock re-verifies every input without a script-cache hit.
        # (b) Standard max-standard-tx (23-input E1-128f, 397,930 WU <= 400,000 WU) pre-accepted via
        #     sendrawtransaction before submitblock: demonstrates a genuine whole-tx script-cache hit.
        node_blk.extra = ("-debug=bench", "-par=1")
        for scheme in ("E1-SLH-DSA-SHA2-128s", "E1-SLH-DSA-SHA2-128f"):
            info = full_block_txs[scheme]
            tx_obj = info["valid_tx"]
            _restart_node_same_datadir(node_blk, pin_cpu=pin_cpu)
            tag_counter += 1
            warm_blk = _build_distinct_block(tip_hash, tip_h, tip_t, tip_bits, [tx_obj], tag_counter)
            assert node_blk.call("submitblock", warm_blk.serialize().hex()) is None
            node_blk.call("invalidateblock", txutil.display(warm_blk.hash()))

            verify_ms_list, connect_block_ms_list, wall_ms_list, peak_rss_list = [], [], [], []
            for rep in range(1, 4):
                tag_counter += 1
                blk = _build_distinct_block(tip_hash, tip_h, tip_t, tip_bits, [tx_obj], tag_counter)
                log_off = len(node_blk.debug_log())
                t0 = time.perf_counter_ns()
                res = node_blk.call("submitblock", blk.serialize().hex())
                wall_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
                assert res is None
                parsed = parse_bitcoind_bench_lines(node_blk.debug_log()[log_off:])
                hwm_kib, _ = _proc_rss_kib(node_blk.process.pid)
                verify_ms_list.append(round(parsed["verify_txins_ms"], 4))
                connect_block_ms_list.append(round(parsed["connect_block_ms"], 4))
                wall_ms_list.append(round(wall_ms, 4))
                if hwm_kib is not None:
                    peak_rss_list.append(hwm_kib)
                csv_rows.append({
                    "measurement_kind": "executed_node",
                    "benchmark_id": f"{scheme}/valid/par1/no_restart_nonstandard",
                    "scheme": scheme,
                    "operation": "block_valid_no_restart_nonstandard",
                    "par": 1,
                    "cache_mode": "no_restart_nonstandard",
                    "cpu_pinned": pin_cpu if pin_cpu is not None else "unpinned",
                    "repetition": rep,
                    "metric": "verify_txins_ms",
                    "value": verify_ms_list[-1],
                    "unit": "ms",
                })
                node_blk.call("invalidateblock", txutil.display(blk.hash()))

            no_restart_entry = {
                "id": f"{scheme}/valid/par1/no_restart_nonstandard",
                "measurement_kind": "executed_node",
                "scheme": scheme,
                "validity": "valid",
                "inputs": info["inputs"],
                "tx_weight_wu": tx_obj.weight(),
                "block_weight_wu": warm_blk.weight(),
                "par": 1,
                "par_description": "single-threaded (-par=1), repeated submitblock without restart (non-standard >400k WU tx)",
                "cpu_pinned": pin_cpu if hasattr(os, "sched_setaffinity") else None,
                "cache_mode": "no_restart_nonstandard",
                "repetitions": 3,
                "expected_reject_reason": None,
                "verify_txins_ms": summarize_samples(verify_ms_list),
                "connect_block_ms": summarize_samples(connect_block_ms_list),
                "wall_submitblock_ms": summarize_samples(wall_ms_list),
                "peak_rss_kib": summarize_samples(peak_rss_list) if peak_rss_list else {"max": 0},
                "raw_verify_txins_ms": verify_ms_list,
                "raw_connect_block_ms": connect_block_ms_list,
                "raw_wall_submitblock_ms": wall_ms_list,
                "raw_peak_rss_kib": peak_rss_list,
                "note": (
                    "Single >400,000 WU transactions bypass mempool admission on invalidateblock, so Bitcoin Core "
                    "does not cache their script execution across re-submissions; verification time stays cold-equivalent."
                ),
            }
            block_results.append(no_restart_entry)
            print(
                f"[node-block-norestart] {no_restart_entry['id']}: verify p50={no_restart_entry['verify_txins_ms']['p50']} ms "
                f"rss_max={no_restart_entry['peak_rss_kib']['max']} KiB",
                flush=True,
            )

        # Standard max-standard-tx (23-input E1-128f, <= 400,000 WU) mempool-warmed vs cold block comparison.
        key_f, leaf_f, _, _, _ = leaves["E1-SLH-DSA-SHA2-128f"]
        std_n, _ = max_inputs_under_standard_tx("E1", "SLH-DSA-SHA2-128f", merkle_depth=0)
        std_utxos = chain.fund([(200_000, leaf_f.spk)] * std_n)
        tip_hash_std, tip_h_std, tip_t_std, tip_bits_std = chain.tip()
        std_tx = _build_multi_input_tx(std_utxos, leaf_f, key_f, reference_lib, jobs, outputs=1, fee=200_000)
        assert std_tx.weight() <= MAX_STANDARD_TX_WEIGHT
        for mode_label, pre_admit in (("cold_script_cache", False), ("warm_mempool_script_cache", True)):
            verify_ms_list, connect_block_ms_list, wall_ms_list, peak_rss_list = [], [], [], []
            for rep in range(1, 4):
                _restart_node_same_datadir(node_blk, pin_cpu=pin_cpu)
                if pre_admit:
                    node_blk.call("sendrawtransaction", std_tx.serialize().hex())
                tag_counter += 1
                blk = _build_distinct_block(tip_hash_std, tip_h_std, tip_t_std, tip_bits_std, [std_tx], tag_counter)
                log_off = len(node_blk.debug_log())
                t0 = time.perf_counter_ns()
                res = node_blk.call("submitblock", blk.serialize().hex())
                wall_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
                assert res is None
                parsed = parse_bitcoind_bench_lines(node_blk.debug_log()[log_off:])
                hwm_kib, _ = _proc_rss_kib(node_blk.process.pid)
                verify_ms_list.append(round(parsed["verify_txins_ms"], 4))
                connect_block_ms_list.append(round(parsed["connect_block_ms"], 4))
                wall_ms_list.append(round(wall_ms, 4))
                if hwm_kib is not None:
                    peak_rss_list.append(hwm_kib)
                csv_rows.append({
                    "measurement_kind": "executed_node",
                    "benchmark_id": f"E1-SLH-DSA-SHA2-128f/valid_max_standard_tx/par1/{mode_label}",
                    "scheme": "E1-SLH-DSA-SHA2-128f",
                    "operation": f"block_valid_max_standard_tx_{mode_label}",
                    "par": 1,
                    "cache_mode": mode_label,
                    "cpu_pinned": pin_cpu if pin_cpu is not None else "unpinned",
                    "repetition": rep,
                    "metric": "verify_txins_ms",
                    "value": verify_ms_list[-1],
                    "unit": "ms",
                })
                node_blk.call("invalidateblock", txutil.display(blk.hash()))
            std_entry = {
                "id": f"E1-SLH-DSA-SHA2-128f/valid_max_standard_tx/par1/{mode_label}",
                "measurement_kind": "executed_node",
                "scheme": "E1-SLH-DSA-SHA2-128f",
                "validity": "valid_max_standard_tx",
                "inputs": std_n,
                "tx_weight_wu": std_tx.weight(),
                "block_weight_wu": blk.weight(),
                "par": 1,
                "par_description": f"single-threaded (-par=1), 23-input standard tx ({mode_label})",
                "cpu_pinned": pin_cpu if hasattr(os, "sched_setaffinity") else None,
                "cache_mode": mode_label,
                "repetitions": 3,
                "expected_reject_reason": None,
                "verify_txins_ms": summarize_samples(verify_ms_list),
                "connect_block_ms": summarize_samples(connect_block_ms_list),
                "wall_submitblock_ms": summarize_samples(wall_ms_list),
                "peak_rss_kib": summarize_samples(peak_rss_list) if peak_rss_list else {"max": 0},
                "raw_verify_txins_ms": verify_ms_list,
                "raw_connect_block_ms": connect_block_ms_list,
                "raw_wall_submitblock_ms": wall_ms_list,
                "raw_peak_rss_kib": peak_rss_list,
                "note": (
                    "23-input E1-128f standard transaction (397,930 WU <= 400,000 WU) comparing cold block "
                    "validation against a block whose transaction was pre-validated in the mempool (script cache hit)."
                ),
            }
            block_results.append(std_entry)
            print(
                f"[node-block-std] {std_entry['id']}: inputs={std_n} verify p50={std_entry['verify_txins_ms']['p50']} ms "
                f"connect p50={std_entry['connect_block_ms']['p50']} ms",
                flush=True,
            )
    finally:
        node_blk.cleanup()

    return {
        "measurement_kind": "executed_node",
        "isolation": isolation_info,
        "tx_shapes": tx_shape_results,
        "mempool": mempool_results,
        "blocks": block_results,
    }, csv_rows


# --- Build & Artifact Orchestration -------------------------------------------------------

def _reference_lib_manifest_path(lib_path):
    return Path(lib_path).parent / "libslhdsa.provenance.json"


def _write_reference_lib_manifest(lib_path):
    lib = Path(lib_path)
    manifest = {
        "slhdsa_c_commit": pins.SLHDSA_COMMIT,
        "slhdsa_c_archive_sha256": pins.SLHDSA_ARCHIVE["sha256"],
        "libslhdsa_sha256": _sha256_if_exists(lib),
        "built_by": "cryptography/slh_dsa_baseline/prepare.py --reference-only",
    }
    _reference_lib_manifest_path(lib).write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8",
    )
    return manifest


def reference_lib_provenance(lib_path):
    """Verify libslhdsa.so against its pinned S16 provenance manifest."""
    if not lib_path or not Path(lib_path).is_file():
        return "not_loaded"
    lib = Path(lib_path)
    manifest_path = _reference_lib_manifest_path(lib)
    if not manifest_path.is_file():
        return "unverified_external"
    try:
        info = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "unverified_external"
    actual_sha = _sha256_if_exists(lib)
    if (
        info.get("slhdsa_c_commit") == pins.SLHDSA_COMMIT
        and info.get("slhdsa_c_archive_sha256") == pins.SLHDSA_ARCHIVE["sha256"]
        and info.get("libslhdsa_sha256") == actual_sha
    ):
        return "verified_pinned_s16"
    return "unverified_external"


def ensure_reference_lib(reference_lib=None, rebuild=False, allow_unverified=False):
    """Return path to pinned slhdsa-c shared library with verified S16 provenance."""
    if reference_lib is not None:
        lib = Path(reference_lib)
        if not lib.is_file():
            raise FileNotFoundError(f"reference library not found: {lib}")
        if reference_lib_provenance(lib) == "verified_pinned_s16":
            print(
                f"[reuse] verified libslhdsa.so sha256={_sha256_if_exists(lib)} "
                f"(manifest matches S16 {pins.SLHDSA_COMMIT[:12]}...)",
                flush=True,
            )
            return lib
        if not allow_unverified:
            raise ValueError(
                f"unverified reference library {lib}: missing or mismatched "
                f"{_reference_lib_manifest_path(lib).name} for pinned S16 commit "
                f"{pins.SLHDSA_COMMIT}. Omit --reference-lib to build from the pinned "
                "archive, or pass --allow-unverified-reference-lib to opt in explicitly."
            )
        print(
            f"[warn] using unverified external libslhdsa.so sha256={_sha256_if_exists(lib)} "
            "(not attributed to pinned S16 commit)",
            flush=True,
        )
        return lib

    lib = ROOT / "build" / "r04" / "libslhdsa.so"
    if not rebuild and lib.is_file() and reference_lib_provenance(lib) == "verified_pinned_s16":
        print(
            f"[reuse] verified libslhdsa.so sha256={_sha256_if_exists(lib)} "
            f"(manifest matches S16 {pins.SLHDSA_COMMIT[:12]}...)",
            flush=True,
        )
        return lib
    if lib.is_file() and not rebuild:
        print(
            "[rebuild] build/r04/libslhdsa.so lacks a matching S16 provenance manifest; "
            "rebuilding from pinned S16 archive...",
            flush=True,
        )
    prepare_py = ROOT / "cryptography" / "slh_dsa_baseline" / "prepare.py"
    subprocess.run([sys.executable, str(prepare_py), "fetch", "--reference-only"], cwd=ROOT, check=True)
    subprocess.run([sys.executable, str(prepare_py), "build", "--reference-only"], cwd=ROOT, check=True)
    if not lib.is_file():
        raise SystemExit(f"expected built library at {lib}")
    _write_reference_lib_manifest(lib)
    print(
        f"[build] verified libslhdsa.so sha256={_sha256_if_exists(lib)} "
        f"(built from pinned S16 {pins.SLHDSA_COMMIT[:12]}...)",
        flush=True,
    )
    return lib


def ensure_patched_bitcoind(work_dir, jobs, rebuild=False):
    """Return path to patched bitcoind, verifying pins/patch hash or building via build.py."""
    work = Path(work_dir).resolve()
    bitcoind = work / "patched" / "build" / "bin" / "bitcoind"
    info_path = work / "build-info.json"
    expected_patch = sha256(pins.PATCH.read_bytes()).hexdigest()
    if not rebuild and bitcoind.is_file() and info_path.is_file():
        info = json.loads(info_path.read_text(encoding="utf-8"))
        recorded_bin = info.get("binaries", {}).get("patched/bitcoind", {}).get("sha256")
        actual_bin = _sha256_if_exists(bitcoind)
        if (info.get("bitcoin_core", {}).get("commit") == pins.BITCOIN_COMMIT
                and info.get("slhdsa_c", {}).get("commit") == pins.SLHDSA_COMMIT
                and info.get("patch_sha256") == expected_patch
                and recorded_bin == actual_bin):
            print(f"[reuse] verified patched bitcoind sha256={actual_bin} (patch {expected_patch[:12]}...)", flush=True)
            return bitcoind
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(
        str(ROOT / p) for p in ("experiments", "protocol", "cryptography")
    ))
    subprocess.run(
        [sys.executable, "-m", "regtest_p2mr_pq.build", "--work", str(work),
         "--jobs", str(jobs), "--skip-upstream"],
        cwd=ROOT, env=env, check=True,
    )
    if not bitcoind.is_file():
        raise SystemExit(f"expected built bitcoind at {bitcoind}")
    return bitcoind


def default_limitations():
    return [
        "Single host (x86-64 WSL2 Ubuntu 24.04 without SHA-NI hardware acceleration). Cross-architecture (ARM/modest hardware), native Linux, and non-glibc measurements remain open (C235, C332).",
        "CPU frequency governor is uncontrolled inside WSL2 (managed by the Windows host OS). Single-threaded runs (-par=1 and library_only) control core affinity (CPU 0); multi-threaded (-par=0) runs use all logical CPUs.",
        "This prototype is an experimental regtest-only candidate: it selects no final cryptographic primitive, parameter set, or witness/leaf format, makes no security claim, and changes no Bitcoin consensus or mainnet rules.",
        "Independent human expert review (gates G2 and G5) has not occurred. AI-authored code and benchmarks are never a substitute for independent human cryptographer and Bitcoin consensus review.",
        "Full-block benchmarks test synthetic homogeneous single-transaction blocks with OP_TRUE outputs and no P2P relay, disk IBD history, or mixed mempool contention.",
        "SHRINCS (S04/S203), SP 800-230 ipd (S36), ePrint 2025/2203 reduced-budget sets (S03), ML-DSA-65 (S64), and external threads such as Delving #3446 are NOT reproduced or executed here.",
        "Feerates (1, 5, 10, 20, 50, 100 sat/vB) are illustrative arithmetic examples, not fee-market predictions.",
    ]


def write_csv(path, rows):
    fields = [
        "measurement_kind", "benchmark_id", "scheme", "operation", "par",
        "cache_mode", "cpu_pinned", "repetition", "metric", "value", "unit",
    ]
    with Path(path).open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--serialization-only", action="store_true",
                        help="print Tier A serialization-only JSON to stdout and exit (offline, fast)")
    parser.add_argument("--work", type=Path, default=ROOT / "build" / "r38-work",
                        help="work directory for Bitcoin Core build (default: build/r38-work)")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "build" / "r38-out",
                        help="output directory for raw JSON/CSV/TXT artifacts")
    parser.add_argument("--reference-lib", type=Path, default=None,
                        help="optional path to pinned libslhdsa.so (otherwise build/r04/libslhdsa.so)")
    parser.add_argument("--allow-unverified-reference-lib", action="store_true",
                        help="allow an external --reference-lib lacking a matching S16 provenance manifest (marks provenance unverified)")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 2,
                        help="parallel jobs for building and pre-signing")
    parser.add_argument("--pin-cpu", type=int, default=0,
                        help="logical CPU index for single-threaded affinity pinning (default: 0; -1 to disable)")
    parser.add_argument("--mempool-reps", type=int, default=11)
    parser.add_argument("--block-reps", type=int, default=11)
    parser.add_argument("--rebuild", action="store_true", help="force rebuild of patched bitcoind and libslhdsa.so")
    args = parser.parse_args(argv)

    serialization_suite = build_serialization_suite()
    if args.serialization_only:
        print(json.dumps(serialization_suite, indent=2, sort_keys=True))
        return 0

    if platform.system() != "Linux":
        raise SystemExit("Full benchmark suite requires Linux (WSL2 or native Linux).")

    pin_cpu = None if args.pin_cpu < 0 else args.pin_cpu
    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    work_dir = args.work.resolve()

    # Tee stdout into an in-memory buffer so we can write a sanitized transcript log.
    transcript = io.StringIO()
    orig_stdout = sys.stdout

    class _Tee:
        def write(self, data):
            orig_stdout.write(data)
            transcript.write(data)

        def flush(self):
            orig_stdout.flush()

    sys.stdout = _Tee()
    started = time.perf_counter()
    try:
        print("== Issue #38 reproducible prototype benchmark suite ==", flush=True)
        print(f"command: benchmarks/reproduce_r38.sh WORK OUT --mempool-reps {args.mempool_reps} --block-reps {args.block_reps}", flush=True)
        lib_path = ensure_reference_lib(
            args.reference_lib, rebuild=args.rebuild,
            allow_unverified=args.allow_unverified_reference_lib,
        )
        lib_prov = reference_lib_provenance(lib_path)
        bitcoind_path = ensure_patched_bitcoind(work_dir, args.jobs, rebuild=args.rebuild)
        env = collect_environment(pin_cpu=pin_cpu, work_dir=work_dir,
                                  bitcoind_path=bitcoind_path, reference_lib=lib_path,
                                  lib_provenance=lib_prov)
        print(f"[env] cpu={env['cpu_model']} arch={env['architecture']} cpus={env['logical_cpus']} "
              f"sha_ni={env['sha_ni_present']} avx2={env['avx2_present']}", flush=True)
        print(f"[env] os={env['os']} kernel={env['kernel']} compiler={env['compiler']}", flush=True)
        print(f"[env] affinity_controlled={env['cpu_affinity_controlled']} "
              f"governor_controlled={env['cpu_governor_controlled']} "
              f"governor_observed={env['cpu_governor_observed']} "
              f"libslhdsa_provenance={env['libslhdsa_provenance']}", flush=True)

        library_results, lib_csv = run_library_benchmarks(lib_path, pin_cpu=pin_cpu)
        node_results, node_csv = run_node_benchmarks(
            bitcoind_path, lib_path, pin_cpu=pin_cpu, jobs=args.jobs,
            mempool_reps=args.mempool_reps, block_reps=args.block_reps,
        )
        comparisons = build_comparisons(serialization_suite, library_results, node_results)
        doc = {
            "schema_version": SCHEMA_VERSION,
            "reproduction_command": "benchmarks/reproduce_r38.sh WORK_DIR OUT_DIR",
            "environment": env,
            "units": UNITS,
            "serialization_only": serialization_suite,
            "library_only": library_results,
            "executed_node": node_results,
            "comparisons": comparisons,
            "limitations": default_limitations(),
        }
        schema_errors = validate_report_schema(doc)
        if schema_errors:
            raise RuntimeError(f"internal schema validation failed: {schema_errors}")

        elapsed = round(time.perf_counter() - started, 2)
        print(f"== Completed issue #38 benchmark suite in {elapsed} s ==", flush=True)
    finally:
        sys.stdout = orig_stdout

    replacements = {
        str(work_dir): "WORK",
        str(ROOT.resolve()): "REPO",
        str(out_dir): "OUT",
        str(Path(tempfile.gettempdir()).resolve()): "TMP",
        str(Path.home().resolve()): "HOME",
    }
    json_text = sanitize_host_paths(json.dumps(doc, indent=1, sort_keys=True) + "\n", replacements)
    txt_text = sanitize_host_paths(transcript.getvalue(), replacements)

    with (out_dir / "r38-prototype-bench.json").open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(json_text)
    write_csv(out_dir / "r38-prototype-bench.csv", lib_csv + node_csv)
    with (out_dir / "r38-prototype-bench.txt").open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(txt_text)
    print(f"Wrote {out_dir / 'r38-prototype-bench.json'}, .csv, .txt")
    return 0


if __name__ == "__main__":
    sys.exit(main())
