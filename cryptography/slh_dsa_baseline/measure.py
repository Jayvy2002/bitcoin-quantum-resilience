"""Record local steady-state slhdsa-c calls over documented synthetic inputs."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
import platform
import subprocess
from time import perf_counter_ns

from .adapter import Reference, SIGNATURE_SIZES, verify
from .prepare import REFERENCE, WORK


def command_output(*command):
    return subprocess.check_output(command, text=True, timeout=10,
                                   env={**os.environ, "LC_ALL": "C"}).splitlines()[0]


def synthetic_seed(label):
    return hashlib.sha256(b"BQR R04 public benchmark seed v1/" + label).digest()[:16]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repetitions", type=int, default=11)
    args = parser.parse_args()
    if not 1 <= args.repetitions <= 100:
        parser.error("--repetitions must be between 1 and 100")
    cpu_info = json.loads(command_output_json())
    cpu = {row["field"]: row["data"] for row in cpu_info["lscpu"]}
    print(f"utc={datetime.now(timezone.utc).isoformat()}")
    print(f"slhdsa-c={REFERENCE}")
    print(f"CPU={cpu['Model name:']} architecture={platform.machine()} visible CPUs={os.cpu_count()}")
    print(f"OS={platform.freedesktop_os_release()['PRETTY_NAME']} kernel={platform.release()}")
    print(f"Python={platform.python_version()} compiler={command_output('cc', '--version')}")
    print(f"libc={command_output('ldd', '--version')}")
    print(f"clock=perf_counter_ns units=ns repetitions={args.repetitions} warmups=1")

    backend = Reference(WORK / "libslhdsa.so")
    seeds = tuple(synthetic_seed(label) for label in (b"skSeed", b"skPrf", b"pkSeed"))
    message, context = b"BQR R04 benchmark message", b"BQR R04"
    print(f"message_bytes={len(message)} context_bytes={len(context)} deterministic_signing=True")
    print("parameter,operation,repetition,elapsed_ns")
    for parameter in SIGNATURE_SIZES:
        pk, sk = backend.keygen(parameter, *seeds)
        signature = backend.sign(parameter, sk, message, context, None)
        operations = (
            ("keygen", lambda: backend.keygen(parameter, *seeds), (pk, sk)),
            ("sign", lambda: backend.sign(parameter, sk, message, context, None), signature),
            ("verify", lambda: verify(backend, parameter, pk, message, signature, context), True),
        )
        for name, operation, expected in operations:
            if operation() != expected:
                raise RuntimeError(f"{parameter} {name} warmup failed")
            for repetition in range(1, args.repetitions + 1):
                start = perf_counter_ns()
                result = operation()
                elapsed = perf_counter_ns() - start
                if result != expected:
                    raise RuntimeError(f"{parameter} {name} repetition {repetition} failed")
                print(f"{parameter},{name},{repetition},{elapsed}")


def command_output_json():
    return subprocess.check_output(["lscpu", "--json"], text=True, timeout=10,
                                   env={**os.environ, "LC_ALL": "C"})


if __name__ == "__main__":
    main()
