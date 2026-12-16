"""Deterministic mutation fuzzer for SLH-DSA verification inputs (issue #36), version 1.

Every case is derived from (seed, index) with SHA-256 in counter mode and reduces to a
printable recipe of concrete mutations, so any case can be replayed on its own. Fixtures
are synthetic keys and deterministic signatures that every selected backend must regenerate
byte for byte. The oracle expects acceptance only for an unmodified fixture tuple.
"""

import argparse
from collections import Counter
from dataclasses import dataclass, field as dataclass_field
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import sys
from time import perf_counter, perf_counter_ns

from . import adapter


VERSION = "bqr-slhdsa-fuzz-v1"
FIELDS = ("signature", "public_key", "message", "context")
# FIPS 205 Table 2 (C224, C225): n, a and k for the two R04 parameter sets.
LAYOUT = {"SLH-DSA-SHA2-128s": (16, 12, 14), "SLH-DSA-SHA2-128f": (16, 6, 33)}
VARIANTS = {
    "basic": (b"BQR #36 synthetic fuzz message", b"BQR #36"),
    "empty": (b"", b""),
    "max_context": (bytes(range(256)) * 4, bytes(range(255))),
}
RETYPES = ("bytearray", "memoryview", "str", "none", "int", "list")
FAMILIES = ("flip_bits", "set_byte", "truncate", "append", "insert", "delete",
            "fill", "randomize", "splice", "retype")
MAX_MESSAGE = 65536
CORPUS = Path(__file__).with_name("fuzz_regression.json")
DEFAULT_SEED = "bqr-issue-36-v1"


class Stream:
    """Deterministic byte stream: SHA-256(key || counter) blocks, key from labels."""

    def __init__(self, *labels):
        material = b"".join(len(label).to_bytes(4, "big") + label for label in labels)
        self._key = hashlib.sha256(material).digest()
        self._counter = 0
        self._buffer = b""

    def read(self, size):
        while len(self._buffer) < size:
            self._buffer += hashlib.sha256(self._key + self._counter.to_bytes(8, "big")).digest()
            self._counter += 1
        data, self._buffer = self._buffer[:size], self._buffer[size:]
        return data

    def below(self, bound):
        if bound < 1:
            raise ValueError("bound must be positive")
        limit = (1 << 64) - (1 << 64) % bound
        while True:
            value = int.from_bytes(self.read(8), "big")
            if value < limit:
                return value % bound

    def choice(self, items):
        return items[self.below(len(items))]


@dataclass(frozen=True)
class Fixture:
    name: str
    parameter: str
    public_key: bytes
    message: bytes
    signature: bytes
    context: bytes


def retype(value, kind):
    if kind == "bytearray":
        return bytearray(value)
    if kind == "memoryview":
        return memoryview(value)
    if kind == "str":
        return value.hex()
    if kind == "none":
        return None
    if kind == "int":
        return int.from_bytes(value, "big")
    if kind == "list":
        return list(value)
    raise ValueError(f"unknown retype kind {kind}")


def apply_op(value, op, args, fixtures, field):
    """Apply one concrete mutation; raises ValueError for an out-of-range recipe."""
    size = len(value)
    if op == "flip_bits":
        data = bytearray(value)
        for bit in args:
            if not 0 <= bit < 8 * size:
                raise ValueError("bit offset out of range")
            data[bit // 8] ^= 1 << (bit % 8)
        return bytes(data)
    if op in ("set_byte", "insert"):
        offset, byte = args
        if not 0 <= offset < size + (op == "insert") or not 0 <= byte < 256:
            raise ValueError("offset or byte out of range")
        return value[:offset] + bytes([byte]) + value[offset + (op == "set_byte"):]
    if op == "truncate":
        (length,) = args
        if not 0 <= length < size:
            raise ValueError("truncation must shorten the value")
        return value[:length]
    if op == "append":
        count, byte = args
        if count < 1 or not 0 <= byte < 256:
            raise ValueError("append count or byte out of range")
        return value + bytes([byte]) * count
    if op == "delete":
        (offset,) = args
        if not 0 <= offset < size:
            raise ValueError("offset out of range")
        return value[:offset] + value[offset + 1:]
    if op == "fill":
        (byte,) = args
        return bytes([byte]) * size
    if op == "randomize":
        (tag,) = args
        return Stream(b"BQR #36 randomize v1", bytes.fromhex(tag)).read(size)
    if op == "splice":
        (source,) = args
        return getattr(fixtures[source], field)
    if op == "retype":
        (kind,) = args
        return retype(value, kind)
    raise ValueError(f"unknown mutation {op}")


def pick_offset(stream, fixture, field, size):
    """Uniform offsets, plus FIPS 205 region edges for signatures and value edges otherwise."""
    if stream.below(2) == 0:
        return stream.below(size)
    if field == "signature":
        n, a, k = LAYOUT[fixture.parameter]
        fors_end = n + k * (a + 1) * n
        edges = (0, n - 1, n, fors_end - 1, fors_end, size - n, size - 1,
                 stream.below(n), size - 1 - stream.below(n))
    else:
        edges = (0, size - 1, size // 2)
    return stream.choice(edges)


def pick_byte(stream):
    return stream.choice((0x00, 0xff, 0x80, 0x01, stream.below(256)))


def mutate_field(stream, fixture, field, fixtures):
    value = getattr(fixture, field)
    size = len(value)
    family = stream.choice(FAMILIES)
    if size == 0 and family in ("flip_bits", "set_byte", "truncate", "delete", "fill", "randomize"):
        family = "append"
    if family == "flip_bits":
        count = 1 + stream.below(4)
        bits = {8 * pick_offset(stream, fixture, field, size) + stream.below(8) for _ in range(count)}
        return field, family, tuple(sorted(bits))
    if family == "set_byte":
        offset = pick_offset(stream, fixture, field, size)
        byte = pick_byte(stream)
        if byte == value[offset]:
            byte ^= 0x01
        return field, family, (offset, byte)
    if family == "truncate":
        lengths = [0, size - 1, stream.below(size)]
        lengths += [length for length in adapter.SIGNATURE_SIZES.values() if length < size]
        return field, family, (stream.choice([length for length in lengths if length < size]),)
    if family == "append":
        limit = MAX_MESSAGE - size if field == "message" else 4096
        counts = [1, 16, 32, 1 + stream.below(64), 1 + stream.below(limit)]
        if field == "context":
            counts += [target - size for target in (255, 256) if target > size]
        if field == "signature":
            counts += [length - size for length in adapter.SIGNATURE_SIZES.values() if length > size]
        if field == "message":
            counts.append(MAX_MESSAGE - size)
        return field, family, (stream.choice(counts), pick_byte(stream))
    if family == "insert":
        return field, family, (stream.below(size + 1), pick_byte(stream))
    if family == "delete":
        return field, family, (pick_offset(stream, fixture, field, size),)
    if family == "fill":
        return field, family, (stream.choice((0x00, 0xff)),)
    if family == "randomize":
        return field, family, (stream.read(8).hex(),)
    if family == "splice":
        return field, family, (stream.choice([name for name in sorted(fixtures) if name != fixture.name]),)
    return field, family, (stream.choice(RETYPES),)


def generate_case(seed, index, fixtures):
    """Return (fixture name, recipe). The first cases are unmodified positive controls."""
    names = sorted(fixtures)
    if index < len(names):
        return names[index], ()
    stream = Stream(b"BQR #36 fuzz case v1", seed, index.to_bytes(8, "big"))
    name = stream.choice(names)
    fields = [stream.choice(FIELDS)]
    if stream.below(8) == 0:
        fields.append(stream.choice([field for field in FIELDS if field != fields[0]]))
    return name, tuple(mutate_field(stream, fixtures[name], field, fixtures) for field in fields)


def build_inputs(fixtures, name, recipe):
    """Apply a recipe; the oracle accepts only an exact, bytes-typed fixture tuple."""
    fixture = fixtures[name]
    values = {field: getattr(fixture, field) for field in FIELDS}
    for field, op, args in recipe:
        values[field] = apply_op(values[field], op, args, fixtures, field)
    expected = any(
        other.parameter == fixture.parameter
        and all(type(values[field]) is bytes and values[field] == getattr(other, field) for field in FIELDS)
        for other in fixtures.values())
    return fixture.parameter, values, expected


def reaches_native(parameter, values):
    """Mirror of the adapter's pre-dispatch checks, used only to report coverage."""
    sizes = {"public_key": adapter.PUBLIC_KEY_SIZE, "signature": adapter.SIGNATURE_SIZES[parameter]}
    return (all(type(values[field]) is bytes for field in FIELDS) and len(values["context"]) <= 255
            and all(len(values[field]) == size for field, size in sizes.items()))


def format_recipe(recipe):
    if not recipe:
        return "identity"
    return "+".join(f"{field}:{op}({','.join(str(arg) for arg in args)})" for field, op, args in recipe)


def encode_value(value):
    if isinstance(value, (bytes, bytearray, memoryview)):
        payload = bytes(value)
    elif isinstance(value, list):
        payload = bytes(value)
    elif value is None:
        payload = b""
    elif type(value) is int:  # str() of a retyped signature exceeds CPython's digit limit
        payload = value.to_bytes((value.bit_length() + 7) // 8, "big")
    else:
        payload = str(value).encode("ascii")
    return type(value).__name__.encode("ascii") + len(payload).to_bytes(8, "big") + payload


def input_digest(values):
    return hashlib.sha256(b"".join(encode_value(values[field]) for field in FIELDS)).hexdigest()[:16]


def observe(backend, verify, parameter, values):
    start = perf_counter_ns()
    try:
        result = verify(backend, parameter, values["public_key"], values["message"],
                        values["signature"], values["context"])
    except Exception as error:  # recorded as a crash finding, never as a decision
        outcome = f"error:{type(error).__name__}"
    else:
        if type(result) is bool:
            outcome = "accept" if result else "reject"
        else:
            outcome = f"nonbool:{type(result).__name__}"
    return outcome, perf_counter_ns() - start


def check_outcomes(expected, observed):
    """Classify outcomes: observed maps backend name -> (first run, second run)."""
    findings = []
    want = "accept" if expected else "reject"
    for name, runs in observed.items():
        if len(set(runs)) > 1:
            findings.append(f"nondeterministic {name} {'/'.join(runs)}")
        for outcome in sorted(set(runs)):
            if outcome.startswith("error:"):
                findings.append(f"crash {name} {outcome}")
            elif outcome.startswith("nonbool:"):
                findings.append(f"non_bool {name} {outcome}")
            elif outcome != want:
                findings.append(f"wrong_decision {name} {outcome} expected={want}")
    if len({outcome for runs in observed.values() for outcome in runs}) > 1 and len(observed) > 1:
        findings.append("disagreement")
    return findings


@dataclass
class Result:
    cases: int = 0
    findings: list = dataclass_field(default_factory=list)
    counts: Counter = dataclass_field(default_factory=Counter)
    max_ns: Counter = dataclass_field(default_factory=Counter)
    slow: list = dataclass_field(default_factory=list)
    transcript: str = ""
    recipes: str = ""


def consensus(observed):
    outcomes = {outcome for runs in observed.values() for outcome in runs}
    if len(outcomes) == 1:
        return outcomes.pop()
    return "split:" + ",".join(f"{name}={'/'.join(runs)}" for name, runs in observed.items())


def evaluate(backends, verify, parameter, values, result, slow_ns):
    """Run every backend twice on one input; record per-call maxima and slow calls."""
    observed, slow = {}, []
    for name, backend in backends.items():
        runs = [observe(backend, verify, parameter, values) for _ in range(2)]
        observed[name] = tuple(outcome for outcome, _ in runs)
        for _, elapsed in runs:
            result.max_ns[name, parameter] = max(result.max_ns[name, parameter], elapsed)
            if elapsed > slow_ns:
                slow.append(f"slow {name} {elapsed} ns")
    return observed, slow


def run_campaign(backends, fixtures, seed, cases, verify=adapter.verify, log=print,
                 stop_on_finding=False, slow_ns=5_000_000_000):
    result = Result()
    transcript, recipes = hashlib.sha256(), hashlib.sha256()
    for index in range(cases):
        name, recipe = generate_case(seed, index, fixtures)
        parameter, values, expected = build_inputs(fixtures, name, recipe)
        observed, slow = evaluate(backends, verify, parameter, values, result, slow_ns)
        findings = check_outcomes(expected, observed)
        text = format_recipe(recipe)
        line = (f"{index} {name} {text} input={input_digest(values)} "
                f"expected={'accept' if expected else 'reject'} observed={consensus(observed)}")
        transcript.update(line.encode("ascii") + b"\n")
        recipes.update(f"{index} {name} {text}\n".encode("ascii"))
        result.cases += 1
        result.counts["expected", "accept" if expected else "reject"] += 1
        result.counts["dispatch", "native" if reaches_native(parameter, values) else "boundary"] += 1
        for field, op, _ in recipe:
            result.counts[parameter, field, op] += 1
        result.slow += [f"{line} :: {entry}" for entry in slow]
        if findings:
            result.findings.append((line, findings))
            log(f"FINDING {line} :: {'; '.join(findings)}")
            if stop_on_finding:
                break
    result.transcript, result.recipes = transcript.hexdigest(), recipes.hexdigest()
    return result


def recipe_digest(seed, cases, fixtures):
    digest = hashlib.sha256()
    for index in range(cases):
        name, recipe = generate_case(seed, index, fixtures)
        digest.update(f"{index} {name} {format_recipe(recipe)}\n".encode("ascii"))
    return digest.hexdigest()


def load_corpus(path=CORPUS):
    entries = json.loads(Path(path).read_text(encoding="utf-8"))
    recipes = []
    for entry in entries:
        recipe = tuple((field, op, tuple(args)) for field, op, args in entry["mutations"])
        recipes.append((entry["id"], entry["fixture"], recipe, entry["expected"]))
    return recipes


def replay_corpus(backends, fixtures, verify=adapter.verify, log=print, path=CORPUS,
                  slow_ns=5_000_000_000):
    result = Result()
    for identifier, name, recipe, stored in load_corpus(path):
        parameter, values, expected = build_inputs(fixtures, name, recipe)
        observed, slow = evaluate(backends, verify, parameter, values, result, slow_ns)
        result.slow += slow
        findings = check_outcomes(expected, observed)
        if stored != expected:
            findings.append(f"corpus_expectation stored={stored} oracle={expected}")
        line = (f"corpus {identifier} {name} {format_recipe(recipe)} input={input_digest(values)} "
                f"expected={'accept' if expected else 'reject'} observed={consensus(observed)}")
        log(line)
        result.cases += 1
        if findings:
            result.findings.append((line, findings))
            log(f"FINDING {line} :: {'; '.join(findings)}")
    return result


class Faulty:
    """Simulated verifier defects used to show that the harness detects them."""

    SUBSTITUTIONS = {
        "ignores_pk_seed": ("public_key", lambda value, valid: value[16:] == valid[16:]),
        "ignores_randomizer": ("signature", lambda value, valid: value[16:] == valid[16:]),
        "ignores_last_signature_byte": ("signature", lambda value, valid: value[:-1] == valid[:-1]),
        "ignores_context": ("context", lambda value, valid: True),
        "ignores_message_suffix": ("message", lambda value, valid: value.startswith(valid)),
    }
    EXPECTED = {**{name: "wrong_decision" for name in SUBSTITUTIONS},
                "nondeterministic": "nondeterministic", "raises_on_long_message": "crash",
                "returns_int": "non_bool"}

    def __init__(self, inner, fault, fixtures):
        if fault not in self.EXPECTED:
            raise ValueError(f"unknown fault {fault}")
        self._inner, self._fault, self._fixtures, self._calls = inner, fault, fixtures, 0

    def verify(self, parameter, public_key, message, signature, context):
        self._calls += 1
        values = {"public_key": public_key, "message": message, "signature": signature, "context": context}
        if self._fault in self.SUBSTITUTIONS:
            target, matches = self.SUBSTITUTIONS[self._fault]
            for fixture in self._fixtures.values():
                valid = getattr(fixture, target)
                if (fixture.parameter == parameter and matches(values[target], valid)
                        and all(values[field] == getattr(fixture, field) for field in FIELDS if field != target)):
                    values[target] = valid
        if self._fault == "raises_on_long_message" and len(message) > 2048:
            raise RuntimeError("simulated native fault")
        decision = self._inner.verify(parameter, values["public_key"], values["message"],
                                      values["signature"], values["context"])
        if self._fault == "nondeterministic" and self._calls % 7 == 0:
            return not decision
        if self._fault == "returns_int":
            return int(decision)
        return decision


def adapter_mutants():
    """Adapter copies with one boundary check removed, reusing the R04 mutation helper."""
    from .mutations import mutated
    return {
        "adapter_without_public_key_length": mutated(
            adapter, " or len(public_key) != PUBLIC_KEY_SIZE", ""),
    }


def inject_faults(backends, fixtures, seed, cases, log=print):
    """Return the number of injected faults the campaign failed to detect."""
    survived = 0
    trials = [(fault, {name: Faulty(backend, fault, fixtures) for name, backend in backends.items()},
               adapter.verify, Faulty.EXPECTED[fault]) for fault in Faulty.EXPECTED]
    trials += [(name, backends, copy.verify, None) for name, copy in adapter_mutants().items()]
    for fault, wrapped, verify, kind in trials:
        result = run_campaign(wrapped, fixtures, seed, cases, verify=verify,
                              log=lambda line: None, stop_on_finding=True)
        kinds = {finding.split(" ", 1)[0] for _, findings in result.findings for finding in findings}
        if result.findings and (kind is None or kind in kinds):
            line, findings = result.findings[0]
            log(f"fault {fault} DETECTED after {result.cases} cases: {line} :: {'; '.join(findings)}")
        else:
            survived += 1
            log(f"fault {fault} SURVIVED {result.cases} cases")
    return survived


def probe_native_boundaries(backends, fixtures, log=print):
    """Call backends directly, without the adapter, on boundary encodings (informational)."""
    for name in sorted(fixtures):
        fixture = fixtures[name]
        if not name.endswith("/basic"):
            continue
        other = [size for parameter, size in adapter.SIGNATURE_SIZES.items() if parameter != fixture.parameter][0]
        probes = (
            ("signature", "truncate", (len(fixture.signature) - 1,)),
            ("signature", "append", (1, 0)),
            ("signature", "append" if other > len(fixture.signature) else "truncate",
             (other - len(fixture.signature), 0) if other > len(fixture.signature) else (other,)),
            ("public_key", "truncate", (31,)),
            ("public_key", "append", (1, 0)),
            ("context", "append", (256 - len(fixture.context), 0)),
        )
        for probe in probes:
            parameter, values, _ = build_inputs(fixtures, name, (probe,))
            outcomes = []
            for backend_name, backend in backends.items():
                try:
                    decision = backend.verify(parameter, values["public_key"], values["message"],
                                              values["signature"], values["context"])
                    outcome = repr(decision)
                except Exception as error:
                    outcome = f"error:{type(error).__name__}"
                outcomes.append(f"{backend_name}={outcome}")
            log(f"native-probe {name} {format_recipe((probe,))} {' '.join(outcomes)}")


def synthetic_seed(label):
    return hashlib.sha256(b"BQR #36 fuzz fixture seed v1/" + label.encode("ascii")).digest()[:16]


def native_fixtures(backends, log=print):
    fixtures = {}
    for parameter in adapter.SIGNATURE_SIZES:
        for variant, (message, context) in VARIANTS.items():
            name = f"{parameter}/{variant}"
            seeds = [synthetic_seed(f"{name}/{label}") for label in ("skSeed", "skPrf", "pkSeed")]
            outputs = []
            for backend in backends.values():
                public_key, private_key = backend.keygen(parameter, *seeds)
                outputs.append((public_key, private_key,
                                backend.sign(parameter, private_key, message, context, None)))
            if any(output != outputs[0] for output in outputs):
                raise RuntimeError(f"{name}: backends regenerated different keys or signatures")
            public_key, _, signature = outputs[0]
            fixtures[name] = Fixture(name, parameter, public_key, message, signature, context)
            log(f"fixture {name} message_bytes={len(message)} context_bytes={len(context)} "
                f"public_key_sha256={hashlib.sha256(public_key).hexdigest()} "
                f"signature_sha256={hashlib.sha256(signature).hexdigest()} "
                f"regenerated_identically_by={','.join(backends)}")
    return fixtures


def offline_fixtures():
    """Same names and sizes as the native fixtures, with placeholder key and signature bytes."""
    fixtures = {}
    for parameter, signature_size in adapter.SIGNATURE_SIZES.items():
        for variant, (message, context) in VARIANTS.items():
            name = f"{parameter}/{variant}"
            fixtures[name] = Fixture(name, parameter, Stream(b"offline pk", name.encode()).read(32),
                                     message, Stream(b"offline sig", name.encode()).read(signature_size),
                                     context)
    return fixtures


def sanitizer_canary(library):
    """Deliberate one-byte over-read through the raw slhdsa-c API, bypassing the adapter.

    The buffer is one byte shorter than the declared signature length. An AddressSanitizer
    build (with PYTHONMALLOC=malloc) must abort here; returning means the read went unseen.
    """
    import ctypes as C
    library = C.CDLL(str(Path(library).resolve()))
    parameter = "SLH-DSA-SHA2-128s"
    size = adapter.SIGNATURE_SIZES[parameter]
    params = C.c_char.in_dll(library, parameter.lower().replace("-", "_"))
    verify = adapter.bind(library, "slh_verify", C.c_int, C.c_char_p, C.c_size_t, C.c_void_p,
                          C.c_size_t, C.c_char_p, C.c_size_t, C.c_void_p, C.c_void_p)
    signature, key = C.create_string_buffer(size - 1), C.create_string_buffer(adapter.PUBLIC_KEY_SIZE)
    print(f"canary: slh_verify with a {size - 1}-byte buffer declared as {size} bytes", flush=True)
    result = verify(b"canary", 6, signature, size, b"", 0, key, C.byref(params))
    print(f"CANARY NOT DETECTED: slh_verify returned {result} without a sanitizer report")
    return 1


def file_sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    from .prepare import OPENSSL, REFERENCE, WORK

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seed", default=DEFAULT_SEED)
    parser.add_argument("--cases", type=int, default=2000)
    parser.add_argument("--fault-cases", type=int, default=2000)
    parser.add_argument("--backends", default="reference,openssl")
    parser.add_argument("--reference-lib", type=Path, default=WORK / "libslhdsa.so")
    parser.add_argument("--expect-transcript", help="fail unless the transcript SHA-256 matches")
    parser.add_argument("--max-rss-growth-mib", type=int, default=256)
    parser.add_argument("--canary", action="store_true",
                        help="only run the deliberate over-read; a sanitizer build must abort")
    args = parser.parse_args()
    if args.canary:
        return sanitizer_canary(args.reference_lib)
    names = args.backends.split(",")
    if not names or set(names) - {"reference", "openssl"} or args.cases < 1 or args.fault_cases < 0:
        parser.error("invalid backends or case counts")

    import resource  # Linux-only; the native libraries are built for Linux

    started, clock = datetime.now(timezone.utc), perf_counter()
    backends = {}
    print(f"harness={VERSION} seed={args.seed} cases={args.cases} fault_cases={args.fault_cases}")
    print(f"utc_start={started.isoformat()}")
    print(f"python={platform.python_version()} machine={platform.machine()} "
          f"system={platform.system()} release={platform.release()}")
    if "reference" in names:
        backends["reference"] = adapter.Reference(args.reference_lib)
        print(f"reference=slhdsa-c {REFERENCE} library={args.reference_lib.name} "
              f"library_sha256={file_sha256(args.reference_lib)}")
    if "openssl" in names:
        from .openssl import OpenSSL
        backends["openssl"] = OpenSSL(WORK / "libcrypto.so.3")
        print(f"openssl={OPENSSL} ({backends['openssl'].version}) "
              f"library_sha256={file_sha256(WORK / 'libcrypto.so.3')}")
    seed = args.seed.encode("ascii")
    fixtures = native_fixtures(backends)
    probe_native_boundaries(backends, fixtures)
    rss_before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    corpus = replay_corpus(backends, fixtures)
    campaign = run_campaign(backends, fixtures, seed, args.cases)
    rss_after = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    survived = inject_faults(backends, fixtures, seed, args.fault_cases) if args.fault_cases else 0

    for key, count in sorted(campaign.counts.items()):
        print(f"count {' '.join(key)} {count}")
    for (name, parameter), elapsed in sorted(campaign.max_ns.items()):
        print(f"max_call_ns {name} {parameter} {elapsed}")
    growth = rss_after - rss_before
    print(f"max_rss_kib before_campaign={rss_before} after_campaign={rss_after} growth={growth}")
    print(f"corpus_entries={corpus.cases} corpus_findings={len(corpus.findings)}")
    print(f"campaign_cases={campaign.cases} campaign_findings={len(campaign.findings)} "
          f"slow_calls={len(campaign.slow)}")
    print(f"recipe_sha256={campaign.recipes}")
    print(f"transcript_sha256={campaign.transcript}")
    print(f"faults_survived={survived}")
    print(f"utc_end={datetime.now(timezone.utc).isoformat()} duration_s={perf_counter() - clock:.1f}")
    failed = (corpus.findings or corpus.slow or campaign.findings or campaign.slow or survived
              or growth > args.max_rss_growth_mib * 1024
              or (args.expect_transcript and args.expect_transcript != campaign.transcript))
    if args.expect_transcript:
        print(f"expected_transcript_match={args.expect_transcript == campaign.transcript}")
    print("RESULT " + ("FAIL" if failed else "PASS"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
