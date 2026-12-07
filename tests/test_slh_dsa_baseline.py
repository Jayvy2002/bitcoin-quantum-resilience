import hashlib
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cryptography"))
try:
    from slh_dsa_baseline import adapter, vectors, witness
finally:
    sys.path.pop(0)


PARAMETER = "SLH-DSA-SHA2-128s"
PUBLIC_KEY = bytes(32)
SIGNATURE = bytes(7856)
MESSAGE = b"synthetic\x00message"
CONTEXT = b"R04\x00test"


class AdapterTests(unittest.TestCase):
    def test_forwards_exact_bytes_and_preserves_native_decision(self):
        backend = Mock()
        for decision in (True, False):
            with self.subTest(decision=decision):
                backend.verify.reset_mock()
                backend.verify.return_value = decision
                result = adapter.verify(backend, PARAMETER, PUBLIC_KEY, MESSAGE, SIGNATURE, CONTEXT)
                self.assertIs(result, decision)
                backend.verify.assert_called_once_with(PARAMETER, PUBLIC_KEY, MESSAGE, SIGNATURE, CONTEXT)

    def assert_rejected(self, public_key=PUBLIC_KEY, message=MESSAGE,
                        signature=SIGNATURE, context=CONTEXT):
        backend = Mock()
        backend.verify.return_value = True
        self.assertIs(adapter.verify(backend, PARAMETER, public_key, message, signature, context), False)
        backend.verify.assert_not_called()

    def test_public_key_length(self):
        for key in (PUBLIC_KEY[:-1], PUBLIC_KEY + b"\0"):
            with self.subTest(length=len(key)):
                self.assert_rejected(public_key=key)

    def test_signature_length(self):
        for signature in (SIGNATURE[:-1], SIGNATURE + b"\0"):
            with self.subTest(length=len(signature)):
                self.assert_rejected(signature=signature)

    def test_context_length(self):
        self.assert_rejected(context=bytes(256))

    def test_public_key_encoding(self):
        self.assert_rejected(public_key=bytearray(PUBLIC_KEY))

    def test_message_encoding(self):
        self.assert_rejected(message=MESSAGE.decode("ascii"))

    def test_signature_encoding(self):
        self.assert_rejected(signature="0" * len(SIGNATURE))

    def test_context_encoding(self):
        self.assert_rejected(context=memoryview(CONTEXT))


class VectorTests(unittest.TestCase):
    def test_hex_preserves_bytes_and_accepts_empty(self):
        self.assertEqual(vectors.decode_hex("00aBfF"), b"\x00\xab\xff")
        self.assertEqual(vectors.decode_hex(""), b"")

    def test_hex_rejects_malformed_encodings(self):
        for value in ("0", "GG", "00  ff", "00\n\n", "0x00", 0, b"00"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "hex"):
                vectors.decode_hex(value)

    def test_vector_identity_and_digest(self):
        sample = dict(algorithm="SLH-DSA", revision="FIPS205", mode="keyGen",
                      vsId=53, isSample=True, testGroups=[])
        payload = json.dumps(sample).encode()
        digest = hashlib.sha256(payload).hexdigest()
        with TemporaryDirectory() as work:
            path = Path(work) / "prompt.json"
            path.write_bytes(payload)
            self.assertEqual(vectors.read_vectors(path, digest, "keyGen"), sample)
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                vectors.read_vectors(path, "0" * 64, "keyGen")
            with self.assertRaisesRegex(ValueError, "identity"):
                vectors.read_vectors(path, digest, "sigVer")

    def test_pairs_by_group_and_case_id(self):
        first, second = {"tcId": 2}, {"tcId": 3}
        first_answer, second_answer = {"tcId": 2, "ok": True}, {"tcId": 3, "ok": False}
        group = {"tgId": 1, "tests": [first, second]}
        prompt = {"testGroups": [group]}
        expected = {"testGroups": [{"tgId": 1, "tests": [second_answer, first_answer]}]}
        self.assertEqual(list(vectors.pair_cases(prompt, expected)),
                         [(group, first, first_answer), (group, second, second_answer)])

    def test_rejects_unmatched_ids(self):
        group = {"tgId": 1, "tests": [{"tcId": 2}]}
        prompt = {"testGroups": [group]}
        for expected in ({"testGroups": [group, {"tgId": 2, "tests": []}]},
                         {"testGroups": [{"tgId": 1, "tests": [{"tcId": 2}, {"tcId": 3}]}]}):
            with self.subTest(expected=expected), self.assertRaisesRegex(ValueError, "IDs"):
                list(vectors.pair_cases(prompt, expected))

    def test_rejects_duplicate_group_or_case(self):
        group = {"tgId": 1, "tests": [{"tcId": 2}]}
        valid = {"testGroups": [group]}
        bad_case = {"tgId": 1, "tests": [{"tcId": 2}, {"tcId": 2}]}
        for bad in ({"testGroups": [group, group]}, {"testGroups": [bad_case]}):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "duplicate"):
                list(vectors.pair_cases(valid, bad))


class WitnessTests(unittest.TestCase):
    def test_compact_size_boundaries(self):
        for value, encoded in ((0, "00"), (252, "fc"), (253, "fdfd00"),
                               (65535, "fdffff"), (65536, "fe00000100"),
                               (2**32, "ff0000000001000000")):
            with self.subTest(value=value):
                self.assertEqual(witness.compact_size(value), bytes.fromhex(encoded))

    def test_compact_size_rejects_out_of_range(self):
        for value in (-1, 2**64, True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                witness.compact_size(value)

    def test_complete_witness_encoding(self):
        for length, prefix, size in ((7856, "fdb01e", 7897), (17088, "fdc042", 17129)):
            with self.subTest(length=length):
                signature = b"\xaa" * length
                public_key = b"\xbb" * 32
                serialized = witness.serialize_witness(signature, public_key)
                expected = (b"\x04" + bytes.fromhex(prefix) + signature
                            + b"\x20" + public_key + b"\x01\xac\x01\xc1")
                self.assertEqual(len(serialized), size)
                self.assertEqual(serialized, expected)
