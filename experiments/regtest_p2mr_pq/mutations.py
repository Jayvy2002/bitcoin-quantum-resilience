"""Targeted source mutations of the patched C++ rules; each must be caught by the vectors.

Every mutation edits one line of the patched tree, rebuilds only the differential driver
and reruns the 69-vector differential. A mutation is *killed* when the run reports at
least one mismatch (or the driver crashes). Surviving mutations are reported and make
the command fail. The tree is restored after each mutation, even on error.

    PYTHONPATH=experiments:protocol:cryptography python3 -m regtest_p2mr_pq.mutations \
        --source SRC --build BUILD [--reference-lib build/r04/libslhdsa.so]
"""

import argparse
import json
from pathlib import Path
import subprocess
import sys

from p2mr_pq_exp import vectors

from . import differential

# (name, file, original text, mutated text): one rule or sighash field each.
MUTATIONS = (
    ("R3 two-item annex check removed", "src/script/p2mr_pq.cpp",
     "if (stack.size() == 2 && starts_with_annex(stack.back())) return Reject(Rule::R3);", ""),
    ("R4 maximum path length 129", "src/script/p2mr_pq.cpp",
     "control.size() > CONTROL_MAX_SIZE ||", "control.size() > CONTROL_MAX_SIZE + CONTROL_NODE_SIZE ||"),
    ("R5 control bit ignored", "src/script/p2mr_pq.cpp",
     "if ((control[0] & 1) == 0) return Reject(Rule::R5);", ""),
    ("R6 Merkle root not compared", "src/script/p2mr_pq.cpp",
     "if (!std::equal(node.begin(), node.end(), program.begin(), program.end())) return Reject(Rule::R6);", ""),
    ("D any leaf version dispatched", "src/script/p2mr_pq.cpp",
     "if (leaf_version != LEAF_SINGLE && leaf_version != LEAF_CHUNKED) return {Outcome::OUTSIDE_SPEC, Rule::D};",
     ""),
    ("R7 annex allowed", "src/script/p2mr_pq.cpp", "if (annex_present) return Reject(Rule::R7);", ""),
    ("R8 longer leaf script allowed", "src/script/p2mr_pq.cpp",
     "if (leaf_script.size() != LEAF_SCRIPT_SIZE) return Reject(Rule::R8);",
     "if (leaf_script.size() < LEAF_SCRIPT_SIZE) return Reject(Rule::R8);"),
    ("R9 unknown suite treated as 128s", "src/script/p2mr_pq.cpp",
     "    return std::nullopt;\n}", "    return 7856;\n}"),
    ("R10 extra elements allowed", "src/script/p2mr_pq.cpp",
     "if (stack.size() != lengths.size()) return Reject(Rule::R10);",
     "if (stack.size() < lengths.size()) return Reject(Rule::R10);"),
    ("R11 element lengths unchecked", "src/script/p2mr_pq.cpp",
     "if (stack[i].size() != lengths[i]) return Reject(Rule::R11);", ""),
    ("R12 signature result ignored", "src/script/p2mr_pq.cpp",
     "if (!checker.CheckP2MRPQSignature(suite_id, public_key, signature, tapleaf_hash)) return Reject(Rule::R12);",
     "(void)checker.CheckP2MRPQSignature(suite_id, public_key, signature, tapleaf_hash);"),
    ("E2 chunk size 521", "src/script/p2mr_pq.h",
     "static constexpr size_t CHUNK_SIZE = 520;", "static constexpr size_t CHUNK_SIZE = 521;"),
    ("sighash tag changed", "src/script/p2mr_pq.h",
     'SIGHASH_TAG[] = "BQR/regtest-experimental/P2MR-PQ/sighash/v0";',
     'SIGHASH_TAG[] = "BQR/regtest-experimental/P2MR-PQ/sighash/v1";'),
    ("sighash input index dropped", "src/script/interpreter.cpp",
     "    ss << in_pos;\n    ss << tapleaf_hash;", "    ss << tapleaf_hash;"),
    ("sighash spent amounts dropped", "src/script/interpreter.cpp",
     "    ss << cache.m_spent_amounts_single_hash;\n    ss << cache.m_spent_scripts_single_hash;\n"
     "    ss << cache.m_sequences_single_hash;\n    ss << cache.m_outputs_single_hash;\n    ss << uint8_t{2};",
     "    ss << cache.m_spent_scripts_single_hash;\n"
     "    ss << cache.m_sequences_single_hash;\n    ss << cache.m_outputs_single_hash;\n    ss << uint8_t{2};"),
    ("sighash spend_type 0x03", "src/script/interpreter.cpp",
     "ss << uint8_t{2};               // spend_type", "ss << uint8_t{3};               // spend_type"),
    ("BIP341 precompute for OP_2 removed", "src/script/interpreter.cpp",
     "                    uses_bip341_taproot = true;\n                }\n            }",
     "                }\n            }"),
    ("verifier uses the 128f parameters for suite 0x01", "src/script/p2mr_pq.cpp",
     "case SUITE_SHA2_128S: params = &slh_dsa_sha2_128s; break;",
     "case SUITE_SHA2_128S: params = &slh_dsa_sha2_128f; break;"),
)


def build_driver(build):
    subprocess.run(["cmake", "--build", str(build), "-j8", "--target", "bqr-p2mr-pq-check"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT, timeout=1200)


def run_one(source, build, driver, oracle, doc, name, rel, old, new):
    path = source / rel
    original = path.read_text()
    if original.count(old) != 1:
        return name, "not-applied", f"pattern found {original.count(old)} times"
    try:
        path.write_text(original.replace(old, new))
        build_driver(build)
        try:
            _, mismatches, total = differential.run(driver, oracle, doc)
        except subprocess.CalledProcessError as error:
            return name, "killed", f"driver exited with {error.returncode}"
        return name, ("killed" if mismatches else "SURVIVED"), f"{mismatches}/{total} cases differ"
    finally:
        path.write_text(original)


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source", type=Path, required=True, help="patched Bitcoin Core tree")
    parser.add_argument("--build", type=Path, required=True, help="its CMake build directory")
    parser.add_argument("--reference-lib", type=Path)
    args = parser.parse_args()
    doc = json.loads(differential.VECTORS.read_bytes())
    oracle = vectors.recorded_oracle(doc)
    if args.reference_lib:
        from slh_dsa_baseline import adapter
        backend = adapter.Reference(args.reference_lib)
        oracle = lambda *a: adapter.verify(backend, *a, b"")  # noqa: E731
    driver = args.build / "bin" / "bqr-p2mr-pq-check"
    rows = []
    try:
        for name, rel, old, new in MUTATIONS:
            row = run_one(args.source, args.build, driver, oracle, doc, name, rel, old, new)
            rows.append(row)
            print(f"{row[1]:11} {row[0]}: {row[2]}", flush=True)
    finally:
        build_driver(args.build)  # rebuild the unmutated driver
    _, mismatches, total = differential.run(driver, oracle, doc)
    print(f"unmutated driver after restore: {mismatches}/{total} cases differ")
    killed = sum(row[1] == "killed" for row in rows)
    print(f"P2MR-PQ C++ mutations: {killed}/{len(rows)} killed")
    return 0 if killed == len(rows) and mismatches == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
