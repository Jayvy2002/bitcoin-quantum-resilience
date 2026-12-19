# Isolated regtest prototype: P2MR-PQ-REGTEST-v0 on Bitcoin Core v29.0 (R10)

**Tracking:** [issue #10](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/10) (R10), build track step (b) in the [roadmap](../../docs/ROADMAP.md). **Specification implemented:** [P2MR-PQ-REGTEST-v0.md](../../protocol/P2MR-PQ-REGTEST-v0.md) with its [69 vectors](../../protocol/vectors/p2mr-pq-regtest-v0.json). **Scope boundary:** [ADR 0003](../../docs/decisions/0003-regtest-prototype-scope.md) and [ADR 0002](../../docs/decisions/0002-verification-first.md).

> **Experimental, regtest-only candidate.** This prototype selects no final primitive, parameter set, leaf version or witness version, proposes no consensus change and makes no security claim. It was written and checked by AI agents; that is not independent review. Independent human expert review (gates G2 and G5 in [security/README.md](../../security/README.md)) has not taken place and remains required before any security claim or upstream step. Nothing here was run on mainnet, testnet, testnet4 or signet, or with real coins, wallets or keys.

## What it is

A patch against the pinned Bitcoin Core `v29.0` archive (`S40`, commit `f490f5562d4b20857ef8d042c050763795fd43da`) that evaluates spends of 32-byte witness v2 outputs (`52 20 <merkle_root>`) with the rules `R1`–`R12` and `D` of the specification, verifying SLH-DSA-SHA2-128s and SLH-DSA-SHA2-128f signatures (FIPS 205 external Pure mode, empty context) with the pinned `slhdsa-c` sources (`S16`) compiled into `bitcoind`. Both encodings of the specification are implemented: E1 (leaf version `0xfa`, one signature element) and E2 (`0xfc`, 520-byte elements). The sighash is the BIP 341/342 `SIGHASH_DEFAULT` message under the tag `BQR/regtest-experimental/P2MR-PQ/sighash/v0`.

Neither upstream tree is committed. The build script fetches both archives, checks their size and SHA-256 against the pins, extracts them outside the repository, checks the patch with `git apply --check` and applies it.

| File | Role |
|---|---|
| [patches/bitcoin-core-v29.0-p2mr-pq-regtest.patch](patches/bitcoin-core-v29.0-p2mr-pq-regtest.patch) | The whole upstream diff (18 files) |
| [pins.py](pins.py) | Archive URLs, sizes and SHA-256 (`S40`, `S16`), allowed patch files, CMake options |
| [build.py](build.py) | Fetch, verify, extract, `git apply --check`, configure and build the patched tree and an unmodified tree |
| [differential.py](differential.py) | 69 vectors through the C++ driver compiled from the patched tree, against the vector file and the Python oracle |
| [mutations.py](mutations.py) | 18 targeted C++ source mutations; each must make the differential fail |
| [functional.py](functional.py) | End-to-end scenarios on isolated `bitcoind -regtest` nodes |
| [node.py](node.py) | Isolated node launcher, JSON-RPC client, `strace` file and network audit |
| [txutil.py](txutil.py) | Transaction and block serialization (BIP 34 height, BIP 141 commitment, proof of work) |
| [reproduce.sh](reproduce.sh), [reproduce.py](reproduce.py) | One command for the whole chain, one log per step |

Logs of the executed run are in [benchmarks/](../../benchmarks/): `r10-build.txt`, `r10-core-unit-tests.txt`, `r10-differential.txt`, `r10-functional.txt`, `r10-functional.json`, `r10-mutations.txt`. [tests/test_regtest_prototype.py](../../tests/test_regtest_prototype.py) runs in CI without building Bitcoin Core: patch scope, switch gating, pins, isolation logic, serialization known answers, the differential harness against fake drivers, and consistency of the committed logs.

## The patch

| Upstream file | Change |
|---|---|
| `src/script/p2mr_pq.{h,cpp}` (new) | Constants, `R1` parser (the node's own witness deserializer), `R2` output test, `Evaluate()` for `R3`–`R12` and `D` in specification order, SLH-DSA call into `slhdsa-c`, script errors |
| `src/script/interpreter.{h,cpp}` | Flag `SCRIPT_VERIFY_P2MR_PQ_REGTEST` (bit 21); a branch for native 32-byte witness v2 programs taken only when the flag is set; `SignatureHashP2MRPQ()`; `CheckP2MRPQSignature()` on the signature checkers; BIP 341 single-hash precomputation also for 34-byte `OP_2` outputs (extra hashing only, no validation change) |
| `src/script/script_error.{h,cpp}` | One error per rule (`P2MR-PQ R3: …` to `P2MR-PQ R12: …`, `P2MR-PQ D: …`) |
| `src/consensus/params.h`, `src/kernel/chainparams.{h,cpp}`, `src/chainparams.cpp`, `src/chainparamsbase.cpp` | `-p2mrpqregtest` (default `0`, debug-only help). Only the regtest constructor copies it; `CreateChainParams()` throws if it is set (even to `0`) for any other chain |
| `src/validation.cpp` | The flag is added to block script flags and mempool policy flags only when the option is on **and** the chain is regtest; `AreInputsStandard()` then accepts `52 20 <32>` inputs |
| `src/policy/policy.{h,cpp}` | `AreInputsStandard(…, allow_p2mr_pq_regtest = false)` |
| `src/CMakeLists.txt`, `src/test/CMakeLists.txt` | Static library from the extracted `slhdsa-c` sources (`BQR_SLHDSA_C_DIR`), linked into the consensus library; driver `bqr-p2mr-pq-check`; unit-test suite `p2mr_pq_tests` |
| `src/bqr_p2mr_pq_check.cpp` (new) | Differential driver: reads cases on stdin, prints the rule result and the node's `VerifyScript()` verdict under the regtest block flags and the policy flags. No network, no files |

No monetary, subsidy, proof-of-work, block-weight, sigop, script-size or stack-element rule is touched; `tests/test_regtest_prototype.py` checks the patch text for this and lists the only four upstream lines that are replaced.

### Prototype choices beyond the specification **[D]**

These are choices for this prototype only; each is a hypothesis, not validated by human review.

1. **Outside-spec fails closed in the node.** The specification says an input outside its scope (`D`, leaf version other than `0xfa`/`0xfc`) is governed by other rules. With the switch on, this node rejects it (`P2MR-PQ D`), in blocks and in the mempool, including committed `0xc0` leaves: no BIP 360 tapscript execution is implemented, and accepting unknown versions would add a spend path with no signature check. BIP 360 itself lets unknown leaf versions succeed (`S65` line 239), so this node is stricter than a BIP 360 node.
2. **Other witness v2 programs keep upstream behaviour.** P2SH-wrapped v2, and v2 programs that are not 32 bytes, are untouched (`R2`: outside the specification).
3. **`R1` is the existing transaction deserializer.** A witness with a non-minimal CompactSize or a length past the data cannot be decoded, so it never reaches the rules.
4. **Relay.** With the switch on, P2MR inputs are standard and the mempool runs the same rules; without it they stay non-standard as upstream. Weight limits are unchanged: 4,000,000 WU per block and 400,000 WU per standard transaction. No new resource pricing is introduced (R09 remains open).
5. **No SLH-DSA signature cache.** Only the existing whole-transaction script cache applies.

## Behaviour summary (executed)

| Input | Patched, `-regtest -p2mrpqregtest=1` | Patched without the switch, and unpatched `v29.0` |
|---|---|---|
| Valid E1/E2 spend of `52 20 <root>` | accepted in mempool and blocks | mempool `bad-txns-nonstandard-inputs`; block accepted |
| Spend breaking `R3`–`R12` | rejected in mempool, relay and blocks, `P2MR-PQ R<n>` | mempool `bad-txns-nonstandard-inputs`; block **accepted** (anyone-can-spend) |
| Committed leaf version outside the experiment | rejected, `P2MR-PQ D` (fail closed) | same as above |
| Non-canonical witness encoding | `TX decode failed` / `Block decode failed` | same |
| `-p2mrpqregtest` on another chain | refused (`CreateChainParams` throws; unit test) | unknown option, node does not start |

## Reproduce

Linux (executed on WSL2 Ubuntu 24.04, x86-64). Packages: `build-essential cmake pkgconf python3 libevent-dev libboost-dev ccache strace` (`strace` is only needed for the syscall audit). From the repository root:

```sh
experiments/regtest_p2mr_pq/reproduce.sh WORK_DIR [LOG_DIR]
```

`WORK_DIR` receives the downloads and both builds (about 2 GB); use a directory outside the repository (for example under `/tmp`) or under the ignored `build/`. Relative paths may be given: `node.py` resolves the binary, `strace` log and `strace` program paths before it starts `bitcoind` with its temporary directory as working directory. `LOG_DIR` defaults to `build/r10-logs`. The steps can also be run one by one; each module has a `--help`:

```sh
export PYTHONPATH=experiments:protocol:cryptography
python3 -m regtest_p2mr_pq.build --work WORK_DIR
python3 cryptography/slh_dsa_baseline/prepare.py fetch --reference-only
python3 cryptography/slh_dsa_baseline/prepare.py build --reference-only
WORK_DIR/patched/build/bin/test_bitcoin --run_test=p2mr_pq_tests
python3 -m regtest_p2mr_pq.differential --driver WORK_DIR/patched/build/bin/bqr-p2mr-pq-check --reference-lib build/r04/libslhdsa.so
python3 -m regtest_p2mr_pq.functional --bitcoind WORK_DIR/patched/build/bin/bitcoind \
    --upstream-bitcoind WORK_DIR/upstream/build/bin/bitcoind --reference-lib build/r04/libslhdsa.so
python3 -m regtest_p2mr_pq.mutations --source WORK_DIR/patched/src --build WORK_DIR/patched/build --reference-lib build/r04/libslhdsa.so
```

Every node runs with `-regtest -datadir=<fresh temporary directory> -conf=<empty file there> -noconnect -listen=0 -dnsseed=0 -fixedseeds=0 -discover=0 -natpmp=0 -onlynet=ipv4 -rpcbind=127.0.0.1 -rpcallowip=127.0.0.1 -port=<ephemeral> -rpcport=<ephemeral>`, with `HOME` and `TMPDIR` pointing inside the temporary directory and RPC cookie authentication from that directory. `node.py` refuses any extra option that would select another chain, add peers or proxies, read another configuration, or override these settings. The build has no wallet. Coins come from regtest mining to an `OP_TRUE` P2WSH output; keys are derived from SHA-256 of public labels (`bqr-r10-functional/...`) and are synthetic.

## Results

One run of `reproduce.sh` on 2026-12-19 (WSL2 Ubuntu 24.04, x86-64, 10 logical CPUs, GCC 13.3.0, CMake 3.28.3, `--jobs 10`), with `WORK_DIR` under `/tmp`: every step exited 0, 14 min 12 s wall clock (696 s of it for the two builds, `ccache` partly warm). This run replaces the first one of the same day after the fixes of the first review round of PR #49 (script-error fallthrough, relative paths in `node.py`, the `strace` audit outside `/home`). Host paths in the committed logs are replaced by `WORK`, `LOGS`, `REPO` and `TMP`.

| Step | Result | Log |
|---|---|---|
| Fetch and patch | Both archives matched their pinned size and SHA-256; `git apply --check` passed for the 18 files; patch SHA-256 `f7974a484ea6465083fd22ee61808007b2ad115951ad522f8c04e0b31c62766a` | [r10-build.txt](../../benchmarks/r10-build.txt) |
| Binaries | patched `bitcoind` `2a1ac761…7530`, `test_bitcoin` `113c5152…047a`, `bqr-p2mr-pq-check` `2b281daf…7f99`; unpatched `bitcoind` `eee7ce5a…9a38` (full hashes in the log) | same |
| Unit tests | new suite `p2mr_pq_tests`: 6 cases, 131 assertions passed; complete `ctest` of the patched tree: 123 of 123 passed | [r10-core-unit-tests.txt](../../benchmarks/r10-core-unit-tests.txt) |
| Differential | 69 of 69 cases agree, 0 mismatches: vector file, Python oracle (`rules.py` + `slhdsa-c`), C++ rules, and the node's `VerifyScript()` under block and policy flags | [r10-differential.txt](../../benchmarks/r10-differential.txt) |
| Mutations | 18 of 18 C++ mutations detected by the differential (1 to 22 cases differ each); unmutated driver after restore: 0 of 69 differ | [r10-mutations.txt](../../benchmarks/r10-mutations.txt) |
| Functional | 36 checks, 0 failures | [r10-functional.txt](../../benchmarks/r10-functional.txt), [r10-functional.json](../../benchmarks/r10-functional.json) |

In the differential, the 6 valid cases are accepted under both flag sets; the 5 `R1` cases cannot be decoded and give no node verdict; `witness-v1-output` (`R2`) gets the upstream Taproot error; the 2 `D` cases are rejected (prototype choice 1); every other invalid case is rejected under both flag sets with its rule's script error.

Functional results with the switch on (one synthetic chain, 120 mined blocks, fee 50,000 sat per spend):

| Spend (mempool, then mined) | Witness bytes (= specification §5) | Weight (WU) | vsize (vB) |
|---|---|---|---|
| E1, SLH-DSA-SHA2-128s, m = 0 | 7,896 | 8,274 | 2,069 |
| E1, SLH-DSA-SHA2-128f, m = 0 | 17,128 | 17,506 | 4,377 |
| E2, SLH-DSA-SHA2-128s, m = 0 | 7,939 | 8,317 | 2,080 |
| E2, SLH-DSA-SHA2-128f, m = 0 | 17,224 | 17,602 | 4,401 |
| E1, SLH-DSA-SHA2-128s, m = 1 | 7,928 | 8,306 | 2,077 |

- The five spends entered the mempool, were mined in one block (60,941 WU), returned to the mempool after `invalidateblock` and were mined again after `reconsiderblock`. A separate E2-128f spend was accepted through `submitblock`.
- 14 invalid spends were each rejected by `testmempoolaccept`, `sendrawtransaction` and `submitblock` with the expected rule: `R3`, `R4`, `R5`, `R6` (×2), `R7`, `R10`, `R11`, `R12` (×5: corrupted signature, other key, and three sighash mutations) and `D`. A non-canonical CompactSize (`R1`) fails decoding in all three.
- Weight limits unchanged: 231 E1-128f inputs in one transaction (3,994,666 WU) are refused by policy (`tx-size`) but fit in a block of 3,995,602 WU, which was accepted; 232 inputs (4,012,894 WU) give `bad-blk-weight`. Validation of that 231-input block, one warm sample, default `-par`: `Verify 231 txins: 77.35ms (0.335ms/txin)`, `Connect block: 81.39ms` (Bitcoin Core `-debug=bench`).
- Isolation: 0 connections, 0 bytes sent or received, no local addresses. Under `strace` (file and network calls of the patched node in scenario A): no write outside the temporary directory, no path under any `.bitcoin` directory, no successful `inet` `connect()`, `bind()` only on `127.0.0.1`; outside the temporary directory, apart from paths under `/lib`, `/lib64`, `/usr/lib`, `/usr/lib64`, `/usr/share`, `/usr/local/lib`, `/etc`, `/proc`, `/sys` and `/dev`, only the binary itself was opened or looked up. The audit exempts one thing, listed in the log: a successful `stat()` of exactly `/`, `/tmp`, `/home` or `/proc`, which Bitcoin Core's `RandAddStaticEnv()` (`src/randomenv.cpp`, `AddPath`) makes at startup to feed file metadata into its entropy pool, wherever the data directory and `HOME` are. It reads no file content and lists no directory; opening those directories, or any path below them, is still reported.
- Without the switch, the patched node and the unpatched `v29.0` node gave identical results on a valid spend, a corrupted-signature spend and a garbage witness: mempool `bad-txns-nonstandard-inputs`, block accepted, output type `witness_unknown`. The unpatched node refuses to start with `-p2mrpqregtest=1` (`Invalid parameter`); the patched node refuses the option on mainnet, testnet, testnet4 and signet (unit test). The unit test `script_error_strings_keep_upstream_values` checks that the new script errors leave every upstream string unchanged, including `"unknown error"` for `SCRIPT_ERR_UNKNOWN_ERROR` and `SCRIPT_ERR_ERROR_COUNT`.

## Limitations and open questions

- **One host.** Everything ran on one x86-64 laptop under WSL2. Other architectures, operating systems and compilers are untested, and the build was not checked for bit-identical output across hosts.
- **Not independent.** The C++ rules were written by an AI agent from the specification; the Python oracle and the vectors were written earlier by another agent session. Agreement shows consistency, not correctness. In both paths `R12` uses the same `slhdsa-c` library (`S16`); the OpenSSL (`S17`) cross-check of the vectors (issue #37) is not repeated through the node.
- **No fuzzing of the C++ path.** ADR 0003 requires fuzzing with sanitizers of witness parsing, rule dispatch and the sighash (gate G3). Only the 69 vectors, 18 targeted mutations and the functional cases were run against the C++ code.
- **Timing is one sample.** The block-validation figure above is a single warm run with Bitcoin Core's default script-check threads; it is not a p50/p95/p99 series, not a worst-case invalid block, not memory or bandwidth, and not ordinary-hardware evidence (`C332` stays open; issue #38).
- **Design questions stay open:** resource pricing (R09), network domain separation of the sighash, strong unforgeability and multi-user security of SLH-DSA, multisig and composition, wallet, descriptor and PSBT support, soft-fork compatibility (not claimed: an unmodified node accepts every such spend, as executed above), and the treatment of unmigrated coins without holder consent. This prototype adds no freeze, burn or sunset rule.

## ADR 0002 criteria

1. **Self-custody:** keys are generated, used and checked locally with stateless SLH-DSA; no custodian or service is involved. Wallet backup, derivation and hardware-signer support are not addressed (R07).
2. **Censorship resistance:** verification depends on no certifier or external service. Witnesses of 7.9–17.2 kB (2.1–4.4 kvB per input) make fees per input much higher than for a Schnorr spend; whether that degrades access to block space is not measured.
3. **Fungibility:** these outputs and their witness sizes are distinguishable on chain from other output types; no mitigation is proposed.
4. **No control point:** the rules use public specifications and open-source code; no allowlist, key or approval gate exists. The regtest switch is a local test option only.
5. **Full-node cost:** the 4,000,000 WU limit is unchanged and holds for these witnesses (executed). One block of 231 E1-128f inputs was measured once on one host (above); worst-case and ordinary-hardware costs remain open.
6. **Unmigrated coins without holder consent:** out of scope and unchanged; this prototype introduces no migration, freeze or confiscation rule.
