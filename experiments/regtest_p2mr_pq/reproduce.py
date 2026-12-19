"""Run the whole R10 prototype evidence chain and write one log per step.

    experiments/regtest_p2mr_pq/reproduce.sh WORK [LOGS]

Steps: (1) fetch, verify, patch and build (build.py) and the pinned slhdsa-c library of
the R04 baseline; (2) Bitcoin Core unit tests of the patched tree; (3) 69-vector
differential; (4) functional regtest scenarios; (5) C++ mutation campaign. Stops at the
first failing step. Linux only; run from the repository root.
"""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from . import pins

ROOT = Path(__file__).resolve().parents[2]


def step(title, command, log, env, cwd=ROOT, timeout=7200):
    print(f"== {title}", flush=True)
    started = time.time()
    with open(log, "a", encoding="utf-8") as handle:
        handle.write(f"$ {' '.join(str(c) for c in command)}\n")
        handle.flush()
        result = subprocess.run([str(c) for c in command], cwd=cwd, env=env, stdout=handle,
                                stderr=subprocess.STDOUT, timeout=timeout)
        handle.write(f"# exit {result.returncode} after {time.time() - started:.1f} s\n")
    print(f"   exit {result.returncode} after {time.time() - started:.1f} s -> {log}", flush=True)
    if result.returncode:
        raise SystemExit(f"step failed: {title}")


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("work", type=Path)
    parser.add_argument("logs", type=Path, nargs="?", default=ROOT / "build" / "r10-logs")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 2)
    args = parser.parse_args()
    work, logs = args.work.resolve(), args.logs.resolve()
    logs.mkdir(parents=True, exist_ok=True)
    for old in logs.glob("r10-*"):
        old.unlink()
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(str(ROOT / p) for p in ("experiments", "protocol",
                                                                             "cryptography")))
    python = sys.executable
    patched = work / "patched"
    lib = ROOT / "build" / "r04" / "libslhdsa.so"

    build_log = logs / "r10-build.txt"
    step("build", [python, "-m", "regtest_p2mr_pq.build", "--work", work, "--jobs", args.jobs], build_log, env)
    step("slhdsa-c library for the Python oracle and signer",
         [python, "cryptography/slh_dsa_baseline/prepare.py", "fetch", "--reference-only"], build_log, env)
    step("slhdsa-c library build", [python, "cryptography/slh_dsa_baseline/prepare.py", "build",
                                     "--reference-only"], build_log, env)
    with open(build_log, "a", encoding="utf-8") as handle:
        handle.write("# build-info.json\n" + (work / "build-info.json").read_text())

    tests_log = logs / "r10-core-unit-tests.txt"
    test_bitcoin = patched / "build" / "bin" / "test_bitcoin"
    step("Bitcoin Core unit tests: new suite", [test_bitcoin, "--run_test=p2mr_pq_tests", "--report_level=detailed",
                                                 "--color_output=false"],
         tests_log, env)
    step("Bitcoin Core unit tests: complete test_bitcoin through ctest",
         ["ctest", "--test-dir", patched / "build", f"-j{args.jobs}", "--output-on-failure"], tests_log, env)

    driver = patched / "build" / "bin" / "bqr-p2mr-pq-check"
    step("differential", [python, "-m", "regtest_p2mr_pq.differential", "--driver", driver,
                          "--reference-lib", lib], logs / "r10-differential.txt", env)
    step("functional", [python, "-m", "regtest_p2mr_pq.functional", "--bitcoind", patched / "build" / "bin" / "bitcoind",
                        "--upstream-bitcoind", work / "upstream" / "build" / "bin" / "bitcoind",
                        "--reference-lib", lib, "--out", logs / "r10-functional.json"],
         logs / "r10-functional.txt", env)
    step("mutations", [python, "-m", "regtest_p2mr_pq.mutations", "--source", patched / "src",
                       "--build", patched / "build", "--reference-lib", lib], logs / "r10-mutations.txt", env)
    summary = {"patch": str(pins.PATCH.relative_to(ROOT)), "logs": sorted(p.name for p in logs.glob("r10-*"))}
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
