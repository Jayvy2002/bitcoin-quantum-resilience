"""Pinned upstream inputs of the regtest prototype (fetch-only, never committed).

Bitcoin Core is `S40` and slhdsa-c is `S16` in research/SOURCES.md; the slhdsa-c pin is
shared with cryptography/slh_dsa_baseline/prepare.py.
"""

from pathlib import Path

HERE = Path(__file__).resolve().parent

BITCOIN_TAG = "v29.0"
BITCOIN_COMMIT = "f490f5562d4b20857ef8d042c050763795fd43da"
BITCOIN_ARCHIVE = {
    "name": "bitcoin-v29.0.tar.gz",
    "url": f"https://codeload.github.com/bitcoin/bitcoin/tar.gz/{BITCOIN_COMMIT}",
    "size": 12_941_163,
    "sha256": "0411727f61e013b11effe21275d9b36950b9f7e86ae301ab67c830a0bf7e9075",
    "root": f"bitcoin-{BITCOIN_COMMIT}",
}

SLHDSA_COMMIT = "4d41884ab277ad7511fdc54123744a565b79b9a1"
SLHDSA_ARCHIVE = {
    "name": "slhdsa-c.tar.gz",
    "url": f"https://codeload.github.com/pq-code-package/slhdsa-c/tar.gz/{SLHDSA_COMMIT}",
    "size": 108_096,
    "sha256": "65ee67e78b341f0f258563b26c8b4167055f805ee2f0b4cef90a09c86cd70025",
    "root": f"slhdsa-c-{SLHDSA_COMMIT}",
}

PATCH = HERE / "patches" / "bitcoin-core-v29.0-p2mr-pq-regtest.patch"

# Every file the patch may touch. Anything else is a scope violation (see tests).
PATCH_FILES = (
    "src/CMakeLists.txt",
    "src/bqr_p2mr_pq_check.cpp",
    "src/chainparams.cpp",
    "src/chainparamsbase.cpp",
    "src/consensus/params.h",
    "src/kernel/chainparams.cpp",
    "src/kernel/chainparams.h",
    "src/policy/policy.cpp",
    "src/policy/policy.h",
    "src/script/interpreter.cpp",
    "src/script/interpreter.h",
    "src/script/p2mr_pq.cpp",
    "src/script/p2mr_pq.h",
    "src/script/script_error.cpp",
    "src/script/script_error.h",
    "src/test/CMakeLists.txt",
    "src/test/p2mr_pq_tests.cpp",
    "src/validation.cpp",
)

# Configure options for both trees: no wallet, GUI, ZMQ, IPC or bench (smaller attack
# surface and build); unit tests only for the patched tree.
CMAKE_OPTIONS = (
    "-DCMAKE_BUILD_TYPE=RelWithDebInfo",
    "-DBUILD_GUI=OFF",
    "-DENABLE_WALLET=OFF",
    "-DWITH_ZMQ=OFF",
    "-DBUILD_BENCH=OFF",
    "-DBUILD_FUZZ_BINARY=OFF",
    "-DBUILD_TX=OFF",
    "-DBUILD_UTIL=OFF",
    "-DBUILD_CLI=OFF",
    "-DWITH_CCACHE=ON",
)

# Core unit-test suites run on the patched tree: the new suite plus the existing suites
# that exercise script, sighash, transaction, policy and chain-parameter code.
CORE_TEST_SUITES = (
    "p2mr_pq_tests", "script_tests", "script_standard_tests", "sighash_tests", "transaction_tests",
    "txvalidationcache_tests", "policyestimator_tests", "validation_tests", "versionbits_tests",
    "argsman_tests", "miner_tests", "txvalidation_tests", "script_p2sh_tests", "script_segwit_tests",
)
