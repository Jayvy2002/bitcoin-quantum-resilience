"""Reproducible benchmark suite for the P2MR-PQ-REGTEST-v0 prototype (issue #38).

Minimal skeleton for the fail-first (red) commit. All functions exist with their
public signatures so behavioral tests execute and fail on assertions rather than
ImportError.
"""

from pathlib import Path
import sys

SCHEMA_VERSION = "r38-bench-v1"
EXAMPLE_FEERATES_SAT_PER_VB = (1, 5, 10, 20, 50, 100)


def witness_size_bytes(encoding, parameter_set, merkle_depth=0):
    return 0


def serialize_tx_shape(encoding, parameter_set, inputs, outputs, merkle_depth=0):
    return {
        "measurement_kind": "unimplemented",
        "witness_bytes_per_input": 0,
        "weight_wu": 0,
        "vsize_vb": 0,
        "stripped_bytes": 0,
        "total_bytes": 0,
        "marginal_input_weight_wu": 0,
    }


def build_serialization_suite(feerates=EXAMPLE_FEERATES_SAT_PER_VB):
    return {"measurement_kind": "unimplemented", "feerates_sat_per_vb": [], "rows": []}


def compute_fees(vsize_vb, feerates=EXAMPLE_FEERATES_SAT_PER_VB):
    return []


def summarize_samples(samples):
    return {"count": 0, "min": 0.0, "p50": 0.0, "p95": 0.0, "p99": 0.0, "max": 0.0, "mean": 0.0}


def parse_bitcoind_bench_lines(log_text):
    return {"verify_txins": 0, "verify_txins_ms": 0.0, "connect_total_ms": 0.0, "connect_block_ms": 0.0}


def sanitize_host_paths(text, replacements):
    return text


def collect_environment(pin_cpu=None, work_dir=None):
    return {}


def build_comparisons(serialization_suite, library_results=None, node_results=None):
    return []


def validate_report_schema(doc):
    return ["unimplemented"]


def main(argv=None):
    print("r38 prototype_bench skeleton: not yet implemented", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
