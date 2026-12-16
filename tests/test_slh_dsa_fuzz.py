"""Offline tests of the issue #36 fuzz harness: generator, oracle and regression corpus."""

import hashlib
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cryptography"))
try:
    from slh_dsa_baseline import adapter, fuzz
finally:
    sys.path.pop(0)


SEED = fuzz.DEFAULT_SEED.encode("ascii")
# Recipe digest for the first 2,000 cases of the default seed; the native logs print the same value.
RECIPES_2000 = "9f515c7caacb842fb6dcdcbbc24d41af31f87989790f67fc57fbf68a44ceb6f3"


class ModelBackend:
    """Accepts exactly the fixture tuples, as an ideal verifier would on these inputs."""

    def __init__(self, fixtures):
        self.valid = {(f.parameter, f.public_key, f.message, f.signature, f.context) for f in fixtures.values()}

    def verify(self, parameter, public_key, message, signature, context):
        return (parameter, public_key, message, signature, context) in self.valid


def finding_kinds(result):
    return {finding.split(" ", 1)[0] for _, findings in result.findings for finding in findings}


class StreamTests(unittest.TestCase):
    def test_counter_mode_matches_independent_computation(self):
        key = hashlib.sha256(b"\x00\x00\x00\x01a" + b"\x00\x00\x00\x02bc").digest()
        expected = b"".join(hashlib.sha256(key + i.to_bytes(8, "big")).digest() for i in range(2))
        stream = fuzz.Stream(b"a", b"bc")
        self.assertEqual(stream.read(5) + stream.read(35), expected[:40])

    def test_labels_are_length_prefixed(self):
        self.assertNotEqual(fuzz.Stream(b"ab", b"c").read(8), fuzz.Stream(b"a", b"bc").read(8))

    def test_below_stays_in_range_and_rejects_empty_bound(self):
        stream = fuzz.Stream(b"range")
        self.assertEqual({stream.below(3) for _ in range(200)}, {0, 1, 2})
        with self.assertRaises(ValueError):
            stream.below(0)


class MutationTests(unittest.TestCase):
    def setUp(self):
        self.fixtures = fuzz.offline_fixtures()

    def apply(self, value, op, *args, field="message"):
        return fuzz.apply_op(value, op, args, self.fixtures, field)

    def test_concrete_operations(self):
        value = b"\x00\x01\x02\x03"
        self.assertEqual(self.apply(value, "flip_bits", 0, 31), b"\x01\x01\x02\x83")
        self.assertEqual(self.apply(value, "set_byte", 1, 0xff), b"\x00\xff\x02\x03")
        self.assertEqual(self.apply(value, "truncate", 1), b"\x00")
        self.assertEqual(self.apply(value, "append", 2, 0xaa), value + b"\xaa\xaa")
        self.assertEqual(self.apply(value, "insert", 4, 0xaa), value + b"\xaa")
        self.assertEqual(self.apply(value, "delete", 0), b"\x01\x02\x03")
        self.assertEqual(self.apply(value, "fill", 0xff), b"\xff" * 4)
        self.assertEqual(len(self.apply(value, "randomize", "00" * 8)), 4)
        self.assertEqual(self.apply(value, "splice", "SLH-DSA-SHA2-128s/empty"), b"")

    def test_retype_produces_non_bytes_encodings(self):
        for kind in fuzz.RETYPES:
            with self.subTest(kind=kind):
                self.assertIsNot(type(self.apply(b"\x01\x02", "retype", kind)), bytes)

    def test_out_of_range_recipes_are_rejected(self):
        for op, args in (("flip_bits", (32,)), ("set_byte", (4, 0)), ("truncate", (4,)),
                         ("append", (0, 0)), ("insert", (5, 0)), ("delete", (4,)), ("nope", ())):
            with self.subTest(op=op), self.assertRaises(ValueError):
                self.apply(b"\x00" * 4, op, *args)


class GeneratorTests(unittest.TestCase):
    def setUp(self):
        self.fixtures = fuzz.offline_fixtures()
        self.cases = [fuzz.generate_case(SEED, index, self.fixtures) for index in range(2000)]

    def test_generation_is_deterministic_and_pinned(self):
        self.assertEqual(fuzz.recipe_digest(SEED, 2000, self.fixtures), RECIPES_2000)
        self.assertNotEqual(fuzz.recipe_digest(b"other seed", 2000, self.fixtures), RECIPES_2000)
        self.assertEqual([recipe for _, recipe in self.cases[:6]], [()] * 6)

    def test_recipes_depend_only_on_fixture_names_and_sizes(self):
        # Regression: set_byte once inspected fixture bytes, so native and offline digests differed.
        altered = {name: fuzz.Fixture(name, f.parameter, bytes(32), f.message,
                                      bytes(len(f.signature)), f.context)
                   for name, f in self.fixtures.items()}
        self.assertEqual(fuzz.recipe_digest(SEED, 2000, altered), RECIPES_2000)

    def test_covers_every_field_family_and_encoding_class(self):
        seen, shapes = set(), set()
        for name, recipe in self.cases:
            fixture = self.fixtures[name]
            _, values, _ = fuzz.build_inputs(self.fixtures, name, recipe)
            for field, op, _ in recipe:
                seen.add((field, op))
                value, original = values[field], getattr(fixture, field)
                if type(value) is not bytes:
                    shapes.add((field, "malformed"))
                elif len(value) < len(original):
                    shapes.add((field, "truncated"))
                elif len(value) > len(original):
                    shapes.add((field, "oversized"))
                if field == "context" and type(value) is bytes:
                    shapes.add(("context", len(value)))
                if field == "signature" and type(value) is bytes and len(value) in adapter.SIGNATURE_SIZES.values():
                    shapes.add(("signature", len(value) == len(original)))
        self.assertEqual(seen, {(field, op) for field in fuzz.FIELDS for op in fuzz.FAMILIES})
        for field in fuzz.FIELDS:
            for shape in ("malformed", "truncated", "oversized"):
                self.assertIn((field, shape), shapes)
        self.assertTrue({("context", 255), ("context", 256), ("signature", False)} <= shapes)


class EncodingTests(unittest.TestCase):
    def test_input_digest_handles_every_retyped_signature(self):
        # Regression: str() of a 7,856-byte signature retyped to int exceeded CPython's
        # 4,300-digit conversion limit and crashed the harness in the first red run.
        signature = b"\xff" * adapter.SIGNATURE_SIZES["SLH-DSA-SHA2-128f"]
        digests = set()
        for kind in fuzz.RETYPES:
            values = dict(public_key=bytes(32), message=b"", context=b"", signature=fuzz.retype(signature, kind))
            digests.add(fuzz.input_digest(values))
        self.assertEqual(len(digests), len(fuzz.RETYPES))


class OracleTests(unittest.TestCase):
    def test_classifies_outcomes(self):
        self.assertEqual(fuzz.check_outcomes(False, {"a": ("reject", "reject")}), [])
        self.assertEqual(fuzz.check_outcomes(True, {"a": ("accept", "accept"), "b": ("accept", "accept")}), [])
        self.assertEqual(fuzz.check_outcomes(False, {"a": ("accept", "accept")}),
                         ["wrong_decision a accept expected=reject"])
        self.assertEqual(fuzz.check_outcomes(True, {"a": ("reject", "reject")}),
                         ["wrong_decision a reject expected=accept"])
        self.assertIn("nondeterministic a reject/accept",
                      fuzz.check_outcomes(False, {"a": ("reject", "accept")}))
        self.assertEqual(fuzz.check_outcomes(False, {"a": ("error:ValueError",) * 2}),
                         ["crash a error:ValueError"])
        self.assertEqual(fuzz.check_outcomes(False, {"a": ("nonbool:int",) * 2}),
                         ["non_bool a nonbool:int"])
        self.assertIn("disagreement", fuzz.check_outcomes(False, {"a": ("reject",) * 2,
                                                                  "b": ("accept",) * 2}))

    def test_model_backend_campaign_has_no_findings(self):
        fixtures = fuzz.offline_fixtures()
        backends = {"model": ModelBackend(fixtures), "copy": ModelBackend(fixtures)}
        result = fuzz.run_campaign(backends, fixtures, SEED, 600, log=lambda line: None)
        self.assertEqual(result.findings, [])
        self.assertEqual(result.cases, 600)
        self.assertGreaterEqual(result.counts["expected", "accept"], 6)
        self.assertGreater(result.counts["dispatch", "native"], 200)
        self.assertGreater(result.counts["dispatch", "boundary"], 100)

    def test_detects_each_injected_fault(self):
        fixtures = fuzz.offline_fixtures()
        for fault, kind in fuzz.Faulty.EXPECTED.items():
            with self.subTest(fault=fault):
                backends = {"faulty": fuzz.Faulty(ModelBackend(fixtures), fault, fixtures)}
                result = fuzz.run_campaign(backends, fixtures, SEED, 2000, log=lambda line: None,
                                           stop_on_finding=True)
                self.assertIn(kind, finding_kinds(result), f"{fault} not detected")

    def test_detects_disagreement_between_backends(self):
        fixtures = fuzz.offline_fixtures()
        backends = {"model": ModelBackend(fixtures),
                    "faulty": fuzz.Faulty(ModelBackend(fixtures), "ignores_context", fixtures)}
        result = fuzz.run_campaign(backends, fixtures, SEED, 2000, log=lambda line: None,
                                   stop_on_finding=True)
        self.assertIn("disagreement", finding_kinds(result))

    def test_adapter_mutant_is_detected_with_a_truncating_backend(self):
        # Models the R04 slhdsa-c wrapper, which copies only the first 32 key bytes.
        fixtures = fuzz.offline_fixtures()
        model = ModelBackend(fixtures)
        truncating = Mock()
        truncating.verify.side_effect = lambda p, pk, m, s, c: model.verify(p, pk[:32], m, s, c)
        mutant = fuzz.adapter_mutants()["adapter_without_public_key_length"]
        result = fuzz.run_campaign({"truncating": truncating}, fixtures, SEED, 2000, verify=mutant.verify,
                                   log=lambda line: None, stop_on_finding=True)
        self.assertIn("wrong_decision", finding_kinds(result))
        clean = fuzz.run_campaign({"truncating": truncating}, fixtures, SEED, 600, log=lambda line: None)
        self.assertEqual(clean.findings, [])


class CorpusTests(unittest.TestCase):
    def setUp(self):
        self.fixtures = fuzz.offline_fixtures()
        self.corpus = fuzz.load_corpus()

    def test_entries_are_unique_and_match_the_oracle(self):
        identifiers = [identifier for identifier, *_ in self.corpus]
        self.assertEqual(len(identifiers), len(set(identifiers)))
        for identifier, name, recipe, expected in self.corpus:
            with self.subTest(identifier=identifier):
                self.assertEqual(fuzz.build_inputs(self.fixtures, name, recipe)[2], expected)

    def test_covers_negative_classes_for_each_parameter_set(self):
        for parameter in adapter.SIGNATURE_SIZES:
            shapes = set()
            for _, name, recipe, expected in self.corpus:
                if not name.startswith(parameter + "/"):
                    continue
                _, values, _ = fuzz.build_inputs(self.fixtures, name, recipe)
                original = self.fixtures[name]
                for field, op, _ in recipe:
                    value = values[field]
                    if type(value) is not bytes:
                        shapes.add((field, "malformed"))
                    elif len(value) != len(getattr(original, field)):
                        shapes.add((field, "truncated" if len(value) < len(getattr(original, field)) else "oversized"))
                    else:
                        shapes.add((field, "altered"))
                shapes.add(("expected", expected))
            for field in fuzz.FIELDS:
                for shape in ("malformed", "truncated", "oversized", "altered"):
                    self.assertIn((field, shape), shapes, parameter)
            self.assertTrue({("expected", True), ("expected", False)} <= shapes)

    def test_boundary_entries_are_rejected_before_dispatch(self):
        for identifier, name, recipe, _ in self.corpus:
            parameter, values, _ = fuzz.build_inputs(self.fixtures, name, recipe)
            if fuzz.reaches_native(parameter, values):
                continue
            with self.subTest(identifier=identifier):
                backend = Mock()
                backend.verify.return_value = True
                self.assertIs(adapter.verify(backend, parameter, values["public_key"], values["message"],
                                             values["signature"], values["context"]), False)
                backend.verify.assert_not_called()

    def test_replay_with_model_backend_has_no_findings(self):
        lines = []
        result = fuzz.replay_corpus({"model": ModelBackend(self.fixtures)}, self.fixtures, log=lines.append)
        self.assertEqual(result.findings, [])
        self.assertEqual(result.cases, len(self.corpus))
