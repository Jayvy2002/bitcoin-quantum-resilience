"""R04 targeted source mutation runner, version 1."""

import importlib
import io
from pathlib import Path
from types import ModuleType
import unittest
from unittest.mock import patch

from . import adapter, vectors
from .prepare import WORK
from .reproduce import check, flip_bit, negative_cases, selected_cases, signature_offsets, verification_vector


UNIT_MUTANTS = (
    (adapter, "type(public_key) is not bytes or ", "", "AdapterTests.test_public_key_encoding"),
    (adapter, " or len(public_key) != PUBLIC_KEY_SIZE", "", "AdapterTests.test_public_key_length"),
    (adapter, "if type(message) is not bytes:", "if False:", "AdapterTests.test_message_encoding"),
    (adapter, "type(signature) is not bytes or ", "", "AdapterTests.test_signature_encoding"),
    (adapter, " or len(signature) != SIGNATURE_SIZES[parameter_set]", "", "AdapterTests.test_signature_length"),
    (adapter, "type(context) is not bytes or ", "", "AdapterTests.test_context_encoding"),
    (adapter, " or len(context) > 255:\n        return False", ":\n        return False",
     "AdapterTests.test_context_length"),
    (vectors, ' or re.fullmatch(r"[0-9a-fA-F]*", value) is None', "", "VectorTests.test_hex_rejects_malformed_encodings"),
    (vectors, "if hashlib.sha256(payload).hexdigest() != digest:", "if False:",
     "VectorTests.test_vector_identity_and_digest"),
    (vectors, '("SLH-DSA", "FIPS205", mode, 53, True)', '("SLH-DSA", "FIPS205", vectors["mode"], 53, True)',
     "VectorTests.test_vector_identity_and_digest"),
    (vectors, "if identifier in indexed:", "if False:", "VectorTests.test_rejects_duplicate_group_or_case"),
    (vectors, "if groups.keys() != answers.keys():", "if False:", "VectorTests.test_rejects_unmatched_ids"),
    (vectors, "if cases.keys() != results.keys():", "if False:", "VectorTests.test_rejects_unmatched_ids"),
)


def mutated(module, old, new):
    source = Path(module.__file__).read_text(encoding="utf-8")
    if source.count(old) != 1:
        raise RuntimeError(f"mutation anchor must appear once in {Path(module.__file__).name}: {old!r}")
    copy = ModuleType(module.__name__)
    exec(compile(source.replace(old, new, 1), f"<{module.__name__} mutant>", "exec"), vars(copy))
    return copy


def run_unit_mutants():
    loader = unittest.TestLoader()
    loader.discover("tests", pattern="test_slh_dsa_baseline.py")
    tests = importlib.import_module("test_slh_dsa_baseline")
    killed = 0
    for module, old, new, test in UNIT_MUTANTS:
        baseline = unittest.TextTestRunner(stream=io.StringIO()).run(loader.loadTestsFromName(test, tests))
        if not baseline.wasSuccessful() or baseline.testsRun != 1:
            raise RuntimeError(f"baseline test failed: {test}")
        copy = mutated(module, old, new)
        with patch.object(tests, module.__name__.rsplit(".", 1)[-1], copy):
            result = unittest.TextTestRunner(stream=io.StringIO()).run(loader.loadTestsFromName(test, tests))
        if result.errors:
            raise RuntimeError(result.errors[0][1])
        if result.failures:
            killed += 1
            for case, failure in result.failures:
                print(f"KILLED {old!r} {case}: {failure.splitlines()[-1]}")
        else:
            print(f"SURVIVED {old!r} {test}")
    return killed, len(UNIT_MUTANTS)


def run_native_mutants():
    reference = adapter.Reference(WORK / "libslhdsa.so")
    fixtures = {}
    for group, case, result in selected_cases("sigVer"):
        fixture = verification_vector(group, case)
        if result["testPassed"] and fixture.context and fixture.message:
            fixtures.setdefault(fixture.parameter, fixture)
    killed = total = 0
    for parameter in adapter.SIGNATURE_SIZES:
        fixture = fixtures[parameter]
        offsets = signature_offsets(parameter)
        check(f"{parameter} positive", fixture.check(reference), True)
        for name, negative in negative_cases(fixture):
            total += 1
            label = f"{parameter} {name}"
            check(label, negative.check(reference), False)
            argument = {"wrong_key": "public_key", "wrong_message": "message",
                        "wrong_context": "context"}.get(name, "signature")
            offset = offsets.get(name, 0)
            arguments = "parameter_set, public_key, message, signature, context"
            replacement = arguments.replace(argument, f"flip_bit({argument}, {offset})")
            copy = mutated(adapter, f"return backend.verify({arguments})", f"return backend.verify({replacement})")
            copy.flip_bit = flip_bit
            decision = negative.check(reference, copy.verify)
            try:
                check(label, decision, False)
            except AssertionError as error:
                print(f"KILLED {error}")
                killed += 1
            else:
                print(f"SURVIVED {label}")
    return killed, total


def main():
    print("R04 targeted source mutation runner v1")
    offline_killed, offline_total = run_unit_mutants()
    native_killed, native_total = run_native_mutants()
    killed, total = offline_killed + native_killed, offline_total + native_total
    print(f"Unit mutants killed: {offline_killed}/{offline_total}")
    print(f"Native input mutants killed: {native_killed}/{native_total}")
    print(f"Mutation score: {killed}/{total}")
    if killed != total:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
