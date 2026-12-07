"""Run the offline R04 vectors and cross-check two FIPS 205 implementations."""

from collections import Counter
from dataclasses import dataclass, replace
from hashlib import sha256

from . import adapter, vectors
from .openssl import OpenSSL
from .prepare import ACVP, OPENSSL, REFERENCE, VECTOR_PINS, WORK
from .witness import serialize_witness


@dataclass(frozen=True)
class Verification:
    parameter: str
    public_key: bytes
    message: bytes
    signature: bytes
    context: bytes

    def check(self, backend, verify=adapter.verify):
        return verify(backend, self.parameter, self.public_key, self.message, self.signature, self.context)


def selected_cases(mode):
    documents = [
        vectors.read_vectors(WORK / f"{mode}-{kind}.json", VECTOR_PINS[mode, kind][1], mode)
        for kind in ("prompt", "expectedResults")
    ]
    for group, case, expected in vectors.pair_cases(*documents):
        if group["parameterSet"] not in adapter.SIGNATURE_SIZES:
            continue
        if mode != "keyGen" and (group["signatureInterface"], group.get("preHash")) != ("external", "pure"):
            continue
        yield group, case, expected


def verification_vector(group, case):
    return Verification(group["parameterSet"], *(vectors.decode_hex(case[name])
                        for name in ("pk", "message", "signature", "context")))


def flip_bit(data, offset):
    return data[:offset] + bytes([data[offset] ^ 1]) + data[offset + 1:]


def signature_offsets(parameter):
    # FIPS 205: R, k FORS trees of (a+1) n-byte nodes, then WOTS+ and HT auth.
    a, k = (12, 14) if parameter == "SLH-DSA-SHA2-128s" else (6, 33)
    return {"randomizer": 0, "fors_node": 2 * 16, "ht_auth": 16 + (a + 1) * k * 16 + 35 * 16}


def negative_cases(fixture):
    for region, offset in signature_offsets(fixture.parameter).items():
        yield region, replace(fixture, signature=flip_bit(fixture.signature, offset))
    yield "wrong_key", replace(fixture, public_key=flip_bit(fixture.public_key, 0))
    yield "wrong_message", replace(fixture, message=flip_bit(fixture.message, 0))
    yield "wrong_context", replace(fixture, context=flip_bit(fixture.context, 0))


def check(name, actual, expected):
    if actual != expected:
        if type(expected) is bool:
            raise AssertionError(f"{name}: expected {expected}, got {actual}")
        raise AssertionError(f"{name}: byte-for-byte mismatch")


def run(implementations):
    counts = Counter()
    positive = {}
    for mode in ("keyGen", "sigGen", "sigVer"):
        for group, case, expected in selected_cases(mode):
            parameter = group["parameterSet"]
            name = f"{mode} {parameter} tgId={group['tgId']} tcId={case['tcId']}"
            counts[mode, parameter] += 1
            if mode == "keyGen":
                seeds = [vectors.decode_hex(case[field]) for field in ("skSeed", "skPrf", "pkSeed")]
                pk, sk = (vectors.decode_hex(expected[field]) for field in ("pk", "sk"))
                for backend in implementations:
                    check(name + " key bytes", backend.keygen(parameter, *seeds), (pk, sk))
                print(f"{name} PASS public_key_sha256={sha256(pk).hexdigest()}")
            elif mode == "sigGen":
                sk, message, context = (vectors.decode_hex(case[field])
                                        for field in ("sk", "message", "context"))
                randomness = None if group["deterministic"] else vectors.decode_hex(case["additionalRandomness"])
                signature = vectors.decode_hex(expected["signature"])
                fixture = Verification(parameter, sk[-adapter.PUBLIC_KEY_SIZE:], message, signature, context)
                for backend in implementations:
                    check(name + " signature bytes", backend.sign(parameter, sk, message, context, randomness),
                          signature)
                    check(name + " verify", fixture.check(backend), True)
                print(f"{name} PASS deterministic={group['deterministic']} verify=True "
                      f"signature_sha256={sha256(signature).hexdigest()}")
            else:
                fixture = verification_vector(group, case)
                decision = expected["testPassed"]
                native = len(fixture.signature) == adapter.SIGNATURE_SIZES[parameter]
                for backend in implementations:
                    check(name + " verify", fixture.check(backend), decision)
                if decision and fixture.context and fixture.message:
                    positive.setdefault(parameter, (case["tcId"], fixture))
                print(f"{name} PASS decision={decision} verification={'native' if native else 'length-guard'}")

    for parameter, signature_size in adapter.SIGNATURE_SIZES.items():
        for mode, expected in (("keyGen", 10), ("sigGen", 14), ("sigVer", 14)):
            check(f"{parameter} {mode} vector count", counts[mode, parameter], expected)
        case_id, fixture = positive[parameter]
        for reason, negative in negative_cases(fixture):
            for backend in implementations:
                check(f"{parameter} {reason} tcId={case_id}", negative.check(backend), False)
            print(f"negative {parameter} tcId={case_id} {reason} PASS decision=False")
        witness = serialize_witness(fixture.signature, fixture.public_key)
        calculated = 1 + (3 + signature_size) + (1 + 32) + (1 + 1) + (1 + 1)
        check(f"{parameter} complete witness", len(witness), calculated)
        print(f"witness {parameter} tcId={case_id} bytes={len(witness)} "
              f"with_marker_and_flag={len(witness) + 2} sha256={sha256(witness).hexdigest()}")
    print(f"ACVP cases passed per implementation: {sum(counts.values())}")


def main():
    review = OpenSSL(WORK / "libcrypto.so.3")
    print(f"ACVP={ACVP}\nslhdsa-c={REFERENCE}\nOpenSSL={OPENSSL} ({review.version})")
    run((adapter.Reference(WORK / "libslhdsa.so"), review))


if __name__ == "__main__":
    main()
