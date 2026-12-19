"""Differential test: the 69 P2MR-PQ-REGTEST-v0 vectors through the patched Bitcoin Core.

For every vector the witness, transaction and input index are materialized with
protocol/p2mr_pq_exp/vectors.py, then judged three ways:

1. the expected result recorded in the vector file;
2. the Python oracle protocol/p2mr_pq_exp/rules.py, with the real slhdsa-c (S16)
   library for R12 when `--reference-lib` is given, else the recorded-tuple oracle;
3. the C++ driver `bqr-p2mr-pq-check`, compiled from the patched tree: the rule set
   inside bitcoind (p2mr_pq::Evaluate) and the node's VerifyScript() under the regtest
   block flags and the mempool policy flags with SCRIPT_VERIFY_P2MR_PQ_REGTEST.

A case passes when (1), (2) and (3) give the same (outcome, rule), and the node verdicts
agree with that outcome: accept -> both accept; reject or outside-spec D -> both reject
with the script error of that rule (outside-spec fails closed in the node); outside-spec
R2 -> the spent output is not P2MR and the node applies its upstream rules; R1 -> the
witness cannot be deserialized by the node at all.

    PYTHONPATH=experiments:protocol:cryptography python3 -m regtest_p2mr_pq.differential \
        --driver BUILD/bin/bqr-p2mr-pq-check [--reference-lib build/r04/libslhdsa.so]
"""

import argparse
import json
from pathlib import Path
import subprocess
import sys

from p2mr_pq_exp import rules, vectors

from . import txutil

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "protocol" / "vectors" / "p2mr-pq-regtest-v0.json"

# Script error strings of the patch (src/script/script_error.cpp), spaces as underscores.
RULE_ERRORS = {
    "R3": "P2MR-PQ_R3:_witness_stack_too_small_or_annex-only",
    "R4": "P2MR-PQ_R4:_control_block_size_is_not_1_+_32m_(m_<=_128)",
    "R5": "P2MR-PQ_R5:_control_byte_low_bit_is_not_1",
    "R6": "P2MR-PQ_R6:_Merkle_root_does_not_match_the_witness_program",
    "D": "P2MR-PQ_D:_leaf_version_outside_the_experiment_(fail_closed)",
    "R7": "P2MR-PQ_R7:_annex_present",
    "R8": "P2MR-PQ_R8:_leaf_script_is_not_33_bytes",
    "R9": "P2MR-PQ_R9:_unknown_suite_identifier",
    "R10": "P2MR-PQ_R10:_wrong_number_of_signature_elements",
    "R11": "P2MR-PQ_R11:_wrong_signature_element_length",
    "R12": "P2MR-PQ_R12:_SLH-DSA_signature_verification_failed",
}
NO_ERROR = "No_error"


def unsigned_tx_hex(tx):
    """Serialize a rules.Tx without witness (empty scriptSigs)."""
    inputs = [txutil.TxIn(i.txid, i.vout, i.sequence) for i in tx.inputs]
    outputs = [txutil.TxOut(o.amount, o.script_pubkey) for o in tx.outputs]
    return txutil.Tx(tx.version, inputs, outputs, tx.locktime).serialize(with_witness=False).hex()


def driver_line(case_id, witness, tx, index):
    spent = ",".join(f"{i.amount}:{i.script_pubkey.hex()}" for i in tx.inputs)
    return f"{case_id} {unsigned_tx_hex(tx)} {index} {spent} {witness.hex()}"


def cases(doc):
    """Yield (id, expected (outcome, rule), witness, tx, index) for all 69 vectors."""
    by_id = {}
    for case in doc["valid"]:
        by_id[case["id"]] = case
        witness, tx, index = vectors.materialize(doc, case)
        yield case["id"], ("accept", None), witness, tx, index
    for case in doc["invalid"]:
        witness, tx, index = vectors.materialize(doc, by_id[case["base"]], case["ops"])
        yield case["id"], (case["expect"], case["rule"]), witness, tx, index


def parse_driver_output(line):
    """'<id> <outcome> <rule> <cons> <cons_err> <pol> <pol_err>' -> dict."""
    fields = line.split(" ")
    if len(fields) != 7:
        raise ValueError(f"unexpected driver line: {line!r}")
    case_id, outcome, rule, consensus, consensus_error, policy, policy_error = fields
    return {"id": case_id, "outcome": outcome, "rule": None if rule == "-" else rule,
            "consensus": consensus, "consensus_error": consensus_error,
            "policy": policy, "policy_error": policy_error}


def node_consistency(result):
    """Problems between the C++ rule result and the node's own VerifyScript verdicts."""
    outcome, rule = result["outcome"], result["rule"]
    verdicts = [(result["consensus"], result["consensus_error"]), (result["policy"], result["policy_error"])]
    if outcome == "accept":
        expected = [("accept", NO_ERROR)] * 2
    elif rule == "R1":
        expected = [("n/a", "-")] * 2
    elif rule == "R2":
        return []  # not a P2MR output: upstream rules apply, reported but not constrained
    else:
        expected = [("reject", RULE_ERRORS[rule])] * 2
    return [] if verdicts == expected else [f"node verdicts {verdicts} != {expected}"]


def compare(expected, oracle, result):
    problems = []
    if oracle != expected:
        problems.append(f"python oracle {oracle} != vector {expected}")
    got = (result["outcome"], result["rule"])
    if got != expected:
        problems.append(f"bitcoind rules {got} != vector {expected}")
    return problems + node_consistency(result)


def run(driver, oracle_verify, doc):
    """Return (report lines, mismatching cases, total cases); `driver` is a path or a command list."""
    rows = list(cases(doc))
    request = "".join(driver_line(case_id, w, tx, i) + "\n" for case_id, _, w, tx, i in rows)
    command = [str(part) for part in driver] if isinstance(driver, (list, tuple)) else [str(driver)]
    completed = subprocess.run(command, input=request, capture_output=True, text=True,
                               check=True, timeout=600)
    results = {r["id"]: r for r in map(parse_driver_output, completed.stdout.splitlines())}
    report, mismatches = [], 0
    for case_id, expected, witness, tx, index in rows:
        oracle = rules.evaluate(witness, tx, index, oracle_verify)
        result = results.get(case_id)
        problems = ["no driver result"] if result is None else compare(expected, oracle, result)
        mismatches += bool(problems)
        status = "MISMATCH " + "; ".join(problems) if problems else "ok"
        if result is None:
            report.append(f"{case_id}: expected={expected[0]}/{expected[1] or '-'} {status}")
            continue
        report.append(f"{case_id}: expected={expected[0]}/{expected[1] or '-'} "
                      f"oracle={oracle[0]}/{oracle[1] or '-'} "
                      f"bitcoind={result['outcome']}/{result['rule'] or '-'} "
                      f"consensus={result['consensus']}({result['consensus_error']}) "
                      f"policy={result['policy']}({result['policy_error']}) {status}")
    return report, mismatches, len(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--vectors", type=Path, default=VECTORS)
    parser.add_argument("--reference-lib", type=Path,
                        help="libslhdsa.so (S16) for the oracle's R12; default: recorded tuples")
    args = parser.parse_args()
    doc = json.loads(args.vectors.read_bytes())
    if args.reference_lib:
        from slh_dsa_baseline import adapter
        backend = adapter.Reference(args.reference_lib)

        def oracle_verify(parameter_set, public_key, message, signature):
            return adapter.verify(backend, parameter_set, public_key, message, signature, b"")
        oracle_name = f"rules.py + slhdsa-c ({args.reference_lib.name})"
    else:
        oracle_verify = vectors.recorded_oracle(doc)
        oracle_name = "rules.py + recorded tuples"
    report, mismatches, total = run(args.driver, oracle_verify, doc)
    print("\n".join(report))
    print(f"P2MR-PQ differential: {total} cases ({len(doc['valid'])} valid, {len(doc['invalid'])} invalid), "
          f"oracle: {oracle_name}, {mismatches} mismatches")
    return 1 if mismatches else 0


if __name__ == "__main__":
    sys.exit(main())
