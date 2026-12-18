"""Offline tests for the experimental P2MR post-quantum rules (issue #37).

Signatures are checked here against the recorded tuples only (no cryptography). The CI job
`p2mr-pq-vectors` regenerates and verifies the vector file with the pinned slhdsa-c library.
"""

import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "protocol"))
try:
    from p2mr_pq_exp import rules, vectors
finally:
    sys.path.pop(0)

VECTOR_BYTES = (ROOT / "protocol/vectors/p2mr-pq-regtest-v0.json").read_bytes()
DOC = json.loads(VECTOR_BYTES)
BIP360 = json.loads((ROOT / "tests/data/bip360-s65-excerpt.json").read_bytes())


def parse_unsigned_tx(raw, spent):
    """Minimal parser for the unsigned (witness-free) transactions of the BIP 360 excerpt."""
    data = bytes.fromhex(raw)
    position = 0

    def take(size):
        nonlocal position
        part = data[position:position + size]
        position += size
        return part

    def number(size):
        return int.from_bytes(take(size), "little")

    version = number(4)
    inputs = []
    for index in range(number(1)):
        txid, vout, script = take(32), number(4), take(number(1))
        assert script == b""
        inputs.append(rules.TxIn(txid, vout, number(4), spent[index]["amountSats"],
                                 bytes.fromhex(spent[index]["scriptPubKey"])))
    outputs = []
    for _ in range(number(1)):
        amount = number(8)
        outputs.append(rules.TxOut(amount, take(number(1))))
    locktime = number(4)
    assert position == len(data)
    return rules.Tx(version, locktime, tuple(inputs), tuple(outputs))


class Bip360CrossCheck(unittest.TestCase):
    """SigMsg, TapLeaf and TapBranch against the BIP 360 (S65) vectors."""

    def test_sigmsg_merkle_and_sighash_match_published_vectors(self):
        self.assertEqual(len(BIP360["cases"]), 3)
        for case in BIP360["cases"]:
            with self.subTest(group=case["group"], input=case["txinIndex"]):
                tx = parse_unsigned_tx(case["rawUnsignedTx"], case["utxosSpent"])
                control = bytes.fromhex(case["controlBlock"])
                leaf = rules.leaf_hash(case["leafVersion"], bytes.fromhex(case["script"]))
                path = [control[i:i + 32] for i in range(1, len(control), 32)]
                self.assertEqual(leaf.hex(), case["leafHash"])
                self.assertEqual(rules.merkle_root(leaf, path).hex(), case["merkleRoot"])
                preimage = rules.signing_preimage(tx, case["txinIndex"], leaf)
                self.assertEqual(preimage.hex(), case["sigMsg"])
                self.assertEqual(rules.digest(tx, case["txinIndex"], leaf, b"TapSighash").hex(),
                                 case["sigHash"])


class VectorTests(unittest.TestCase):
    def test_every_vector_has_the_specified_outcome(self):
        self.assertEqual(vectors.check(DOC, vectors.recorded_oracle(DOC)), [])

    def test_every_rule_is_needed_by_some_vector(self):
        oracle = vectors.recorded_oracle(DOC)
        self.assertEqual(vectors.check(DOC, oracle), [])
        for rule in rules.RULES:
            with self.subTest(rule=rule):
                self.assertNotEqual(vectors.check(DOC, oracle, skip={rule}), [])

    def test_accept_all_verifier_is_reported(self):
        problems = vectors.check(DOC, lambda *arguments: True)
        for case_id in (
            "signature-first-byte",
            "wrong-sighash-tag",
            "binding-output-amount",
            "binding-tx-version-high-bit",
            "binding-own-txid",
            "binding-other-txid",
        ):
            self.assertIn(f"{case_id}: expected reject R12, got accept None", problems)

    def test_generator_reproduces_the_committed_bytes(self):
        first = vectors.encode(vectors.generate(vectors.ReplaySigner(DOC)))
        second = vectors.encode(vectors.generate(vectors.ReplaySigner(DOC)))
        self.assertEqual(first, second)
        self.assertEqual(first, VECTOR_BYTES)

    def test_witness_sizes_match_the_specification(self):
        sizes = {case["id"]: case["witness_bytes"] for case in DOC["valid"]}
        self.assertEqual(sizes, {"E1-128s-m0": 7896, "E1-128f-m0": 17128,
                                 "E2-128s-m0": 7939, "E2-128f-m0": 17224,
                                 "E1-128s-m1": 7928, "E2-128s-m1": 7971})

    def test_control_block_depth_128_is_accepted(self):
        # Parsing bound only: the signature check is replaced by a stub that always succeeds.
        witness, tx, index = vectors.materialize(DOC, DOC["valid"][0])
        items = rules.parse_witness(witness)
        path = [bytes([n]) * 32 for n in range(rules.MAX_PATH)]
        items[-1] += b"".join(path)
        leaf = rules.leaf_hash(rules.LEAF_SINGLE, items[-2])
        spk = rules.script_pubkey(rules.merkle_root(leaf, path))
        spent = rules.TxIn(tx.inputs[1].txid, 1, tx.inputs[1].sequence, tx.inputs[1].amount, spk)
        deep = rules.Tx(tx.version, tx.locktime, (tx.inputs[0], spent), tx.outputs)
        got = rules.evaluate(rules.serialize_witness(items), deep, index, lambda *arguments: True)
        self.assertEqual(got, ("accept", None))

    def test_chunk_layout(self):
        for size, count, last in ((7856, 16, 56), (17088, 33, 448)):
            elements = rules.signature_elements(rules.LEAF_CHUNKED, bytes(size))
            self.assertEqual([len(e) for e in elements], [520] * (count - 1) + [last])

    def test_experimental_leaf_versions_avoid_reserved_values(self):
        for version in (rules.LEAF_SINGLE, rules.LEAF_CHUNKED):
            self.assertEqual(version & 1, 0)
            self.assertNotIn(version, (0x50, 0xc0, 0xc2, 0xc4))

    def test_tx_version_uint32_encoding_and_bounds(self):
        witness, tx, index = vectors.materialize(DOC, DOC["valid"][0])
        leaf = rules.leaf_hash(rules.LEAF_SINGLE, bytes.fromhex(DOC["valid"][0]["script"]))
        for version, expected in (
            (0, b"\x00\x00\x00\x00"),
            ((1 << 31) - 1, b"\xff\xff\xff\x7f"),
            (1 << 31, b"\x00\x00\x00\x80"),
            ((1 << 32) - 1, b"\xff\xff\xff\xff"),
        ):
            with self.subTest(version=version):
                mutated = rules.Tx(version, tx.locktime, tx.inputs, tx.outputs)
                preimage = rules.signing_preimage(mutated, index, leaf)
                self.assertEqual(preimage[2:6], expected)
                self.assertEqual(
                    rules.evaluate(witness, mutated, index, vectors.recorded_oracle(DOC)),
                    ("reject", "R12"),
                )
        for bad_version in (-1, 1 << 32, True, False):
            with self.subTest(bad_version=bad_version):
                bad_tx = rules.Tx(bad_version, tx.locktime, tx.inputs, tx.outputs)
                with self.assertRaises(ValueError):
                    rules.signing_preimage(bad_tx, index, leaf)

    def test_txid_binding_and_empty_leaf_vectors_present(self):
        invalid_by_id = {case["id"]: case for case in DOC["invalid"]}
        for case_id, rule in (
            ("binding-tx-version-high-bit", "R12"),
            ("binding-own-txid", "R12"),
            ("binding-other-txid", "R12"),
            ("leaf-script-empty", "R8"),
        ):
            with self.subTest(case_id=case_id):
                self.assertIn(case_id, invalid_by_id)
                self.assertEqual(invalid_by_id[case_id]["expect"], "reject")
                self.assertEqual(invalid_by_id[case_id]["rule"], rule)
        self.assertEqual(
            invalid_by_id["binding-tx-version-high-bit"]["ops"],
            [{"op": "set_tx", "path": ["version"], "value": 4294967295}],
        )

    def test_bips_2387_empty_leaf_script_conformance(self):
        # Values pinned from bitcoin/bips#2387 (merge commit 01b72c1d, p2mr_empty_leaf_script).
        script_0 = bytes.fromhex(
            "20387671353e273264c495656e27e39ba899ea8fee3bb69fb2a680e22093447d48ac"
        )
        leaf_0 = rules.leaf_hash(0xc0, script_0)
        leaf_empty = rules.leaf_hash(0xc0, b"")
        self.assertEqual(
            leaf_0.hex(),
            "8ad69ec7cf41c2a4001fd1f738bf1e505ce2277acdcaa63fe4765192497f47a7",
        )
        self.assertEqual(
            leaf_empty.hex(),
            "83d956a5b36109f8f667aa9b366e8479942e32396455b5f43b6df917768e4d45",
        )
        root = rules.merkle_root(leaf_empty, [leaf_0])
        self.assertEqual(
            root.hex(),
            "cf770796ccfd52aa4af352bed8740666b0b0dfafd0e06c1897c43a32fe871edb",
        )
        # Under 0xc0, an empty leaf script satisfies R6 and dispatches outside-spec at D.
        tx = vectors.synthetic_tx(rules.script_pubkey(root))
        witness_c0 = rules.serialize_witness([b"\x01", b"", b"\xc1" + leaf_0])
        self.assertEqual(
            rules.evaluate(witness_c0, tx, 1, lambda *arguments: True),
            ("outside-spec", "D"),
        )
        # Under E1 (0xfa) and E2 (0xfc), an empty leaf script passes R6 but is rejected by R8.
        for leaf_ver in (rules.LEAF_SINGLE, rules.LEAF_CHUNKED):
            with self.subTest(leaf_ver=hex(leaf_ver)):
                empty_leaf = rules.leaf_hash(leaf_ver, b"")
                tx_pq = vectors.synthetic_tx(rules.script_pubkey(empty_leaf))
                witness_pq = rules.serialize_witness([b"", bytes([leaf_ver | 1])])
                self.assertEqual(
                    rules.evaluate(witness_pq, tx_pq, 1, lambda *arguments: True),
                    ("reject", "R8"),
                )


if __name__ == "__main__":
    unittest.main()
