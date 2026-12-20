# Reproducible prototype benchmarks: witness weight, verification cost, and fees (issue #38)

**Tracking:** [issue #38](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/38), build track step (c) in [docs/ROADMAP.md](../docs/ROADMAP.md) (Milestone M3; supports M4 / R13). **Prototype benchmarked:** [experiments/regtest_p2mr_pq/](../experiments/regtest_p2mr_pq/README.md) implementing [P2MR-PQ-REGTEST-v0.md](../protocol/P2MR-PQ-REGTEST-v0.md). **Governance and criteria:** [CHARTER.md](../docs/CHARTER.md), [ADR 0002](../docs/decisions/0002-verification-first.md), [ADR 0003](../docs/decisions/0003-regtest-prototype-scope.md), and [security/README.md](../security/README.md).

> **Experimental, regtest-only candidate.** These benchmarks measure an experimental regtest prototype on synthetic data only. They select no final cryptographic primitive, parameter set, witness layout, or leaf version; they make no security claim; and they change no Bitcoin consensus or mainnet rules. A benchmark is not a security proof. Independent human expert review (gates G2 and G5 in [security/README.md](../security/README.md)) has not taken place and remains required before any security claim or upstream step.

## Single reproduction command and raw artifacts

Run from the repository root on Linux (executed on WSL2 Ubuntu 24.04, x86-64). The command fetches and verifies the pinned `slhdsa-c` (`S16`) and Bitcoin Core `v29.0` (`S40`) archives, builds if absent (or reuses a verified build matching the pinned commits and patch SHA-256), executes all three measurement tiers on isolated synthetic regtest data, sanitizes host paths, and writes raw outputs to `OUT_DIR`:

```sh
benchmarks/reproduce_r38.sh WORK_DIR OUT_DIR
```

To verify Tier A (`serialization_only`) offline without building Bitcoin Core:

```sh
python3 -m benchmarks.prototype_bench --serialization-only
```

Committed raw outputs of the 2026-12-20 run (`303.9 s` total wall clock using verified pre-built `bitcoind` from `S40` + `S16` patch):

| Artifact | Role | Bytes | SHA-256 |
|---|---|---:|---|
| [r38-prototype-bench.json](r38-prototype-bench.json) | Complete structured results (all 3 tiers, environment, raw arrays, comparisons, limitations) | 139,054 | `5f8d8a77a8d666241b6e4c8fe70d12108ac4f4d6bacbb94cb964d90a791e4bdd` |
| [r38-prototype-bench.csv](r38-prototype-bench.csv) | Flat per-repetition raw sample log (`library_only` + `executed_node`) | 58,317 | `6c73d111d7a4569b7a1fe07db055bad9564102fcc0c324ce3035667ee2e40d58` |
| [r38-prototype-bench.txt](r38-prototype-bench.txt) | Sanitized console transcript of the reproduction run | 7,450 | `0e8df227d789a67b20ea823dcc1ced752c4ee37ecb9ce55ec86422f1dd84e96b` |
| [prototype_bench.py](prototype_bench.py), [reproduce_r38.sh](reproduce_r38.sh) | Benchmark harness and single entrypoint script | — | Tracked in Git |

## Measurement environment and controls

| Field | Recorded value |
|---|---|
| Timestamp (UTC) | `2026-12-20T13:41:11.391968+00:00` |
| CPU | `Intel(R) Core(TM) i7-10875H CPU @ 2.30GHz` (`x86_64`, 5 cores / 10 logical CPUs visible to WSL2) |
| CPU caches & ISA flags | L1d 160 KiB (×5), L2 1.3 MiB (×5), L3 16 MiB; **`SHA-NI`: absent (`False`)**, `AVX2`: present (`True`) |
| OS / kernel / libc | `Ubuntu 24.04.5 LTS`, kernel `6.18.58.1-microsoft-standard-WSL2`, glibc `2.39` (`2.39-0ubuntu8.13`) |
| Toolchain / Python | `c++` / `cc` GCC `13.3.0` (`13.3.0-6ubuntu2~24.04.2`), CMake `3.28.3`, Python `3.12.3` |
| Bitcoin Core pin (`S40`) | Tag `v29.0`, commit `f490f5562d4b20857ef8d042c050763795fd43da`, archive SHA-256 `0411727f…7e9075` |
| `slhdsa-c` pin (`S16`) | Commit `4d41884ab277ad7511fdc54123744a565b79b9a1`, archive SHA-256 `65ee67e7…d70025` |
| Regtest patch SHA-256 | `f7974a484ea6465083fd22ee61808007b2ad115951ad522f8c04e0b31c62766a` (unchanged from R10) |
| Measured binary SHA-256 | Patched `bitcoind`: `2a1ac76146fee70f8fee7733e2363b3f72135180c73b729d427350d49f737530`; `libslhdsa.so`: `588c26bb22ecb67171a4487357b9128d8a83d66ff2a4edf60c6b9445cbef9308` |
| **CPU affinity control** | **Controlled (`True`) for single-threaded runs:** `library_only` and `bitcoind -par=1` are pinned to logical CPU `0` via `sched_setaffinity`. Multi-threaded `-par=0` runs use all 10 logical CPUs (unpinned). |
| **CPU governor control** | **Not controlled (`False`):** `/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor` is absent under WSL2; CPU frequency scaling and turbo boost are managed by the host OS. |
| Node isolation (executed) | `chain=regtest`, `connections=0`, `localaddresses=[]`, `totalbytesrecv=0`, `totalbytessent=0` (`node.py` loopback-only isolated temporary directories). |

## Separation of evidence tiers

Every result in this suite carries an explicit `measurement_kind` tag:

1. **`serialization_only`**: exact Bitcoin wire-format arithmetic via `txutil.Tx` and `rules.serialize_witness` (bytes, WU, vB, illustrative fees, weight-only block ceilings). No cryptographic verification and no `bitcoind` execution.
2. **`library_only`**: direct calls to the pinned `slhdsa-c` (`S16`) shared library via the Python `ctypes` adapter over a 32-byte synthetic digest and empty context (matching `P2MR-PQ-REGTEST-v0`). Includes Python adapter overhead; does not exercise `bitcoind`.
3. **`executed_node`**: isolated patched Bitcoin Core `v29.0` (`-regtest -p2mrpqregtest=1`) executing mempool validation (`testmempoolaccept`, `sendrawtransaction`), block mining (`getblock`), weight-limit rejections (`bad-blk-weight`), and repeated cold-cache / warm-cache / worst-case-invalid near-4,000,000 WU block validations (`submitblock` + `-debug=bench` + `/proc/<pid>` CPU and RSS).

## 1. Witness weight, virtual size, and transaction shapes (`serialization_only`, cross-checked in `executed_node`)

### Per-input witness size by encoding and Merkle depth (`serialization_only`)

| Scheme | Encoding / leaf | Raw sig (bytes) | `m = 0` witness (bytes) | `m = 1` witness (bytes) | `m = 8` witness (bytes) | `m = 128` witness (bytes) | Marginal input weight at `m = 0` (WU) |
|---|---|---:|---:|---:|---:|---:|---:|
| Classical P2TR key-path (reference) | `0x51 0x20` | 64 | 66 | — | — | — | 230 |
| Classical BIP 360 P2MR Schnorr (`C03`/`C242`, arithmetic) | `0xc0` | 64 | 103 | 135 | 361 | 4,201 | 267 |
| R04 `C103` fixture (`128s`, invalid under BIP 360 0.13.0 `C241`) | `0xc0` placeholder | 7,856 | 7,897 | — | — | — | 8,061 |
| R04 `C103` fixture (`128f`, invalid under BIP 360 0.13.0 `C241`) | `0xc0` placeholder | 17,088 | 17,129 | — | — | — | 17,293 |
| **E1 `SLH-DSA-SHA2-128s`** | `0xfa` (1 sig item) | 7,856 | **7,896** | **7,928** | **8,154** | **11,994** | **8,060** |
| **E2 `SLH-DSA-SHA2-128s`** | `0xfc` (16 items ≤520 B) | 7,856 | **7,939** | **7,971** | 8,197 | **12,037** | **8,103** |
| **E1 `SLH-DSA-SHA2-128f`** | `0xfa` (1 sig item) | 17,088 | **17,128** | **17,160** | 17,386 | **21,226** | **17,292** |
| **E2 `SLH-DSA-SHA2-128f`** | `0xfc` (33 items ≤520 B) | 17,088 | **17,224** | **17,256** | **17,482** | **21,322** | **17,388** |

Notes: Each Merkle level adds 32 bytes; at `m = 8` (`control_block = 257 B`), the CompactSize prefix grows from 1 to 3 bytes (+2 B). E2 adds +43 B (`128s`) or +96 B (`128f`) over E1 (`C268`, `C323`). Marginal input weight is `4 × 41 + witness_bytes` WU (for `< 253` inputs).

### Transaction shapes (`m = 0`, 34-byte outputs; `serialization_only` with `executed_node` cross-checks)

All 11 executed shapes (`1-in-1-out` for all 4 schemes + `E1-128s m=1`; `1-in-2-out` for `E1-128s`/`E1-128f`; `2-in-2-out` for all 4 schemes) were mined on patched `bitcoind -regtest -p2mrpqregtest=1` and matched `serialization_only` weight and vsize byte-for-byte.

| Scheme (`m = 0`) | Shape | Inputs | Outputs | Stripped (bytes) | Total wire (bytes) | Weight (WU) | vsize (vB) | Ratio vs P2TR (same shape) | Executed in `bitcoind`? |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| Classical P2TR key-path | `1-in-1-out` | 1 | 1 | 94 | 162 | 444 | 111 | 1.00× | no (`serialization_only`) |
| Classical P2TR key-path | `1-in-2-out` | 1 | 2 | 137 | 205 | 616 | 154 | 1.00× | no (`serialization_only`) |
| Classical P2TR key-path | `2-in-2-out` | 2 | 2 | 178 | 312 | 846 | 212 | 1.00× | no (`serialization_only`) |
| Classical P2TR key-path | `10-in-1-out` | 10 | 1 | 463 | 1,125 | 2,514 | 629 | 1.00× | no (`serialization_only`) |
| Classical BIP 360 P2MR Schnorr | `1-in-1-out` | 1 | 1 | 94 | 199 | 481 | 121 | 1.09× | no (`serialization_only`) |
| Classical BIP 360 P2MR Schnorr | `2-in-2-out` | 2 | 2 | 178 | 386 | 920 | 230 | 1.08× | no (`serialization_only`) |
| **E1 `SLH-DSA-SHA2-128s`** | `1-in-1-out` | 1 | 1 | 94 | 7,992 | **8,274** | **2,069** | **18.64×** | **yes** (exact match) |
| **E1 `SLH-DSA-SHA2-128s`** | `1-in-2-out` | 1 | 2 | 137 | 8,035 | **8,446** | **2,112** | **13.71×** | **yes** (exact match) |
| **E1 `SLH-DSA-SHA2-128s`** | `2-in-2-out` | 2 | 2 | 178 | 15,972 | **16,506** | **4,127** | **19.47×** | **yes** (exact match) |
| **E1 `SLH-DSA-SHA2-128s`** | `10-in-1-out` | 10 | 1 | 463 | 79,425 | **80,814** | **20,204** | **32.12×** | no (`serialization_only`) |
| **E1 `SLH-DSA-SHA2-128s`** | `max-standard-tx` | 49 | 1 | 2,062 | 388,968 | **395,154** | **98,789** | — | no (`serialization_only`) |
| **E1 `SLH-DSA-SHA2-128s`** | `max-block-single-tx` | **496** | 1 | 20,391 | 3,936,809 | **3,997,982** | **999,496** | — | **yes** (block `3,998,922` WU; 497 -> `bad-blk-weight`) |
| **E2 `SLH-DSA-SHA2-128s`** | `1-in-1-out` | 1 | 1 | 94 | 8,035 | **8,317** | **2,080** | **18.74×** | **yes** (exact match) |
| **E2 `SLH-DSA-SHA2-128s`** | `2-in-2-out` | 2 | 2 | 178 | 16,058 | **16,592** | **4,148** | **19.57×** | **yes** (exact match) |
| **E2 `SLH-DSA-SHA2-128s`** | `max-standard-tx` | 49 | 1 | 2,062 | 391,075 | **397,261** | **99,316** | — | no (`serialization_only`) |
| **E2 `SLH-DSA-SHA2-128s`** | `max-block-single-tx` | **493** | 1 | 20,268 | 3,934,197 | **3,995,001** | **998,751** | — | **yes** (block `3,995,941` WU; 494 -> `bad-blk-weight`) |
| **E1 `SLH-DSA-SHA2-128f`** | `1-in-1-out` | 1 | 1 | 94 | 17,224 | **17,506** | **4,377** | **39.43×** | **yes** (exact match) |
| **E1 `SLH-DSA-SHA2-128f`** | `1-in-2-out` | 1 | 2 | 137 | 17,267 | **17,678** | **4,420** | **28.70×** | **yes** (exact match) |
| **E1 `SLH-DSA-SHA2-128f`** | `2-in-2-out` | 2 | 2 | 178 | 34,436 | **34,970** | **8,743** | **41.24×** | **yes** (exact match) |
| **E1 `SLH-DSA-SHA2-128f`** | `10-in-1-out` | 10 | 1 | 463 | 171,745 | **173,134** | **43,284** | **68.81×** | no (`serialization_only`) |
| **E1 `SLH-DSA-SHA2-128f`** | `max-standard-tx` | 23 | 1 | 996 | 394,942 | **397,930** | **99,483** | — | **yes** (cold & mempool-warmed block) |
| **E1 `SLH-DSA-SHA2-128f`** | `max-block-single-tx` | **231** | 1 | 9,524 | 3,966,094 | **3,994,666** | **998,667** | — | **yes** (block `3,995,606` WU; 232 -> `bad-blk-weight`) |
| **E2 `SLH-DSA-SHA2-128f`** | `1-in-1-out` | 1 | 1 | 94 | 17,320 | **17,602** | **4,401** | **39.65×** | **yes** (exact match) |
| **E2 `SLH-DSA-SHA2-128f`** | `2-in-2-out` | 2 | 2 | 178 | 34,628 | **35,162** | **8,791** | **41.47×** | **yes** (exact match) |
| **E2 `SLH-DSA-SHA2-128f`** | `max-standard-tx` | 22 | 1 | 955 | 379,885 | **382,750** | **95,688** | — | no (`serialization_only`) |
| **E2 `SLH-DSA-SHA2-128f`** | `max-block-single-tx` | **229** | 1 | 9,442 | 3,953,740 | **3,982,066** | **995,517** | — | **yes** (block `3,983,006` WU; 230 -> `bad-blk-weight`) |

*Block-weight detail:* On regtest at heights `> 127`, the BIP 34 coinbase height push adds 1 byte (`+4 WU`) compared with height `121`, so the executed blocks are `3,998,922`, `3,995,606`, `3,995,941`, and `3,983,006` WU. For `E2-128f`, the specification §8 arithmetic ceiling ignoring header/outputs/coinbase is `230`, whereas an actual block with 230 inputs reaches `4,000,394 WU` and is rejected by `bitcoind` with `bad-blk-weight` (`229` inputs is the real single-tx block maximum).

## 2. Illustrative fees at explicit example feerates (`serialization_only`)

**Feerate selection rationale (examples only, not fee predictions):** `1 sat/vB` is Bitcoin Core `v29.0` `DEFAULT_MIN_RELAY_TX_FEE` (`1,000 sat/kvB`, `S40` `src/policy/policy.h`). `5, 10, 20, 50, 100 sat/vB` are round illustrative points spanning quiet to congested fee markets. Fees are exact `vsize × feerate` arithmetic in satoshis (`sats`).

| Scheme (`m = 0`) | Shape | vsize (vB) | 1 sat/vB (sats) | 5 sat/vB (sats) | 10 sat/vB (sats) | 20 sat/vB (sats) | 50 sat/vB (sats) | 100 sat/vB (sats) | 100 sat/vB (BTC) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Classical P2TR key-path | `1-in-1-out` | 111 | 111 | 555 | 1,110 | 2,220 | 5,550 | 11,100 | 0.00011100 |
| Classical P2TR key-path | `2-in-2-out` | 212 | 212 | 1,060 | 2,120 | 4,240 | 10,600 | 21,200 | 0.00021200 |
| Classical BIP 360 P2MR Schnorr | `1-in-1-out` | 121 | 121 | 605 | 1,210 | 2,420 | 6,050 | 12,100 | 0.00012100 |
| E1 `SLH-DSA-SHA2-128s` | `1-in-1-out` | 2,069 | 2,069 | 10,345 | 20,690 | 41,380 | 103,450 | 206,900 | 0.00206900 |
| E1 `SLH-DSA-SHA2-128s` | `1-in-2-out` | 2,112 | 2,112 | 10,560 | 21,120 | 42,240 | 105,600 | 211,200 | 0.00211200 |
| E1 `SLH-DSA-SHA2-128s` | `2-in-2-out` | 4,127 | 4,127 | 20,635 | 41,270 | 82,540 | 206,350 | 412,700 | 0.00412700 |
| E1 `SLH-DSA-SHA2-128s` | `10-in-1-out` | 20,204 | 20,204 | 101,020 | 202,040 | 404,080 | 1,010,200 | 2,020,400 | 0.02020400 |
| E2 `SLH-DSA-SHA2-128s` | `1-in-1-out` | 2,080 | 2,080 | 10,400 | 20,800 | 41,600 | 104,000 | 208,000 | 0.00208000 |
| E2 `SLH-DSA-SHA2-128s` | `2-in-2-out` | 4,148 | 4,148 | 20,740 | 41,480 | 82,960 | 207,400 | 414,800 | 0.00414800 |
| E1 `SLH-DSA-SHA2-128f` | `1-in-1-out` | 4,377 | 4,377 | 21,885 | 43,770 | 87,540 | 218,850 | 437,700 | 0.00437700 |
| E1 `SLH-DSA-SHA2-128f` | `1-in-2-out` | 4,420 | 4,420 | 22,100 | 44,200 | 88,400 | 221,000 | 442,000 | 0.00442000 |
| E1 `SLH-DSA-SHA2-128f` | `2-in-2-out` | 8,743 | 8,743 | 43,715 | 87,430 | 174,860 | 437,150 | 874,300 | 0.00874300 |
| E1 `SLH-DSA-SHA2-128f` | `10-in-1-out` | 43,284 | 43,284 | 216,420 | 432,840 | 865,680 | 2,164,200 | 4,328,400 | 0.04328400 |
| E2 `SLH-DSA-SHA2-128f` | `1-in-1-out` | 4,401 | 4,401 | 22,005 | 44,010 | 88,020 | 220,050 | 440,100 | 0.00440100 |
| E2 `SLH-DSA-SHA2-128f` | `2-in-2-out` | 8,791 | 8,791 | 43,955 | 87,910 | 175,820 | 439,550 | 879,100 | 0.00879100 |

## 3. Verification and signing cost (`library_only` vs `executed_node`)

### Tier 2: `library_only` (`slhdsa-c` `S16`, CPU 0 pinned, 32-byte message, empty context, 1 warmup)

| Parameter set | Operation | Samples (`n`) | Wall min (ms) | Wall p50 (ms) | Wall p95 (ms) | Wall p99 (ms) | Wall max (ms) | CPU p50 (ms) | Python proc peak RSS (MiB) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `SLH-DSA-SHA2-128s` | `keygen` | 15 | 68.47 | 81.94 | 93.05 | 97.38 | 98.46 | 81.22 | 234.9 |
| `SLH-DSA-SHA2-128s` | `sign` (deterministic) | 11 | 557.39 | 581.78 | 599.28 | 600.78 | 601.16 | 581.68 | 234.9 |
| `SLH-DSA-SHA2-128s` | `verify_valid` | 31 | 0.490 | **0.567** | 0.623 | 0.638 | 0.642 | 0.568 | 234.9 |
| `SLH-DSA-SHA2-128s` | `verify_invalid_sig_bitflip` | 31 | 0.475 | **0.548** | 0.667 | 0.799 | 0.852 | 0.548 | 234.9 |
| `SLH-DSA-SHA2-128f` | `keygen` | 15 | 1.518 | 1.612 | 1.862 | 1.887 | 1.893 | 1.615 | 234.9 |
| `SLH-DSA-SHA2-128f` | `sign` (deterministic) | 15 | 25.05 | 27.40 | 29.81 | 30.72 | 30.95 | 27.40 | 234.9 |
| `SLH-DSA-SHA2-128f` | `verify_valid` | 31 | 1.610 | **1.797** | 1.887 | 1.908 | 1.915 | 1.799 | 234.9 |
| `SLH-DSA-SHA2-128f` | `verify_invalid_sig_bitflip` | 31 | 1.433 | **1.559** | 1.780 | 1.972 | 2.055 | 1.561 | 234.9 |

*Note on RSS:* The `234.9 MiB` (`240,580 KiB`) figure is `RUSAGE_SELF` peak RSS of the Python benchmark runner process (not `slhdsa-c` alone); `bitcoind` process RSS is measured separately via `/proc/<pid>/status` below. Invalid single-bit-flipped signatures cost nearly the same verification CPU as valid signatures (SLH-DSA reconstructs the full FORS + hypertree root before final equality comparison).

### Tier 3a: `executed_node` mempool acceptance (`testmempoolaccept`, `-par=1`, CPU 0 pinned, 11 distinct transactions per case)

Includes local loopback HTTP/JSON-RPC round-trip plus full node parsing, UTXO lookup, P2MR rules `R1`–`R12`, and SLH-DSA verification.

| Case (`m = 0`) | Shape | Outcome | Samples (`n`) | Wall min (ms) | Wall p50 (ms) | Wall p95 (ms) | Wall max (ms) | `bitcoind` peak RSS (MiB) |
|---|---|---|---:|---:|---:|---:|---:|---:|
| E1 `SLH-DSA-SHA2-128s` | `1-in-1-out` | valid | 11 | 1.885 | **1.960** | 2.076 | 2.077 | 58.5 |
| E2 `SLH-DSA-SHA2-128s` | `1-in-1-out` | valid | 11 | 1.815 | **1.932** | 2.034 | 2.077 | 58.5 |
| E1 `SLH-DSA-SHA2-128f` | `1-in-1-out` | valid | 11 | 3.832 | **4.040** | 4.249 | 4.268 | 58.5 |
| E2 `SLH-DSA-SHA2-128f` | `1-in-1-out` | valid | 11 | 3.886 | **4.307** | 4.853 | 4.914 | 58.5 |
| E1 `SLH-DSA-SHA2-128s` | `2-in-2-out` | valid | 11 | 3.320 | **3.476** | 3.759 | 3.788 | 58.5 |
| E1 `SLH-DSA-SHA2-128f` | `2-in-2-out` | valid | 11 | 7.924 | **10.169** | 11.209 | 11.256 | 58.5 |
| E1 `SLH-DSA-SHA2-128s` | `1-in-1-out` | reject `R12` (sig bitflip) | 11 | 1.852 | **2.070** | 2.641 | 2.855 | 58.5 |
| E1 `SLH-DSA-SHA2-128f` | `1-in-1-out` | reject `R12` (sig bitflip) | 11 | 4.508 | **5.215** | 6.085 | 6.338 | 58.5 |
| E1 `SLH-DSA-SHA2-128s` | `1-in-1-out` | reject `R6` (Merkle mismatch) | 11 | 0.691 | **0.726** | 1.006 | 1.034 | 58.5 |

`R6` Merkle mismatch rejects in `0.726 ms` (before invoking SLH-DSA), whereas `R12` corrupted signatures incur the full SLH-DSA verification cost (`2.070 ms` for `128s`, `5.215 ms` for `128f`).

### Tier 3b: `executed_node` full near-4,000,000 WU block validation (cold script cache, `bitcoind` restarted between repetitions)

| Scheme | Validity | Inputs | Block weight (WU) | Threads (`-par`) | Affinity | Samples (`n`) | Core `Verify` / `Connect txs` p50 (p95 / max), ms | Core `Verify` p50 (ms/txin) | RPC `submitblock` wall p50 (max), ms | `bitcoind` CPU delta p50 (ms) | `bitcoind` peak RSS max (MiB) |
|---|---|---:|---:|---|---|---:|---:|---:|---:|---:|---:|
| E1 `128s` | valid | 496 | 3,998,922 | `-par=1` | CPU 0 | 11 | **296.29** (310.46 / 312.54) | 0.597 | 425.88 (448.81) | 410.0 | 79.6 |
| E2 `128s` | valid | 493 | 3,995,941 | `-par=1` | CPU 0 | 11 | **300.63** (315.97 / 322.59) | 0.610 | 429.84 (453.66) | 410.0 | 79.6 |
| E1 `128f` | valid | 231 | 3,995,606 | `-par=1` | CPU 0 | 11 | **408.76** (456.39 / 458.48) | 1.770 | 555.91 (619.79) | 540.0 | 79.8 |
| E2 `128f` | valid | 229 | 3,983,006 | `-par=1` | CPU 0 | 11 | **389.99** (422.03 / 426.07) | 1.703 | 523.01 (559.05) | 500.0 | 79.8 |
| E1 `128s` | **invalid last input (`R12`)** | 496 | 3,998,922 | `-par=1` | CPU 0 | 11 | **301.99** (307.61 / 310.17)† | — | 440.84 (470.47) | 420.0 | 79.7 |
| E1 `128f` | **invalid last input (`R12`)** | 231 | 3,995,606 | `-par=1` | CPU 0 | 11 | **405.98** (433.04 / 447.34)† | — | 544.16 (620.53) | 530.0 | 79.9 |
| E1 `128s` | valid | 496 | 3,998,922 | `-par=0` | all 10 | 11 | **56.79** (71.66 / 77.42) | 0.114 | 196.24 (216.84) | 660.0 | 79.6 |
| E2 `128s` | valid | 493 | 3,995,941 | `-par=0` | all 10 | 11 | **55.75** (69.40 / 72.07) | 0.113 | 193.45 (215.78) | 670.0 | 79.6 |
| E1 `128f` | valid | 231 | 3,995,606 | `-par=0` | all 10 | 11 | **78.18** (83.54 / 83.67) | 0.338 | 213.69 (222.31) | 890.0 | 79.8 |
| E2 `128f` | valid | 229 | 3,983,006 | `-par=0` | all 10 | 11 | **78.68** (89.50 / 95.22) | 0.344 | 208.69 (230.78) | 900.0 | 79.8 |
| E1 `128s` | **invalid last input (`R12`)** | 496 | 3,998,922 | `-par=0` | all 10 | 11 | *1.37 enqueue only*‡ | — | **184.79** (215.64) | 520.0 | 79.5 |
| E1 `128f` | **invalid last input (`R12`)** | 231 | 3,995,606 | `-par=0` | all 10 | 11 | *0.78 enqueue only*‡ | — | **206.31** (236.71) | 650.0 | 79.8 |

†For `-par=1` invalid blocks, Bitcoin Core runs script checks synchronously inside `-debug=bench` `Connect 2 transactions` and omits the `Verify N txins` line upon failure.
‡For `-par=0` invalid blocks, `Connect 2 transactions` (`1.37 ms` / `0.78 ms`) times only `CCheckQueue` job enqueueing before worker threads fail and abort; actual parallel rejection work is shown in `submitblock` wall time (`184.79 ms` / `206.31 ms`) and process CPU delta (`520 ms` / `650 ms`).

### Tier 3c: Script-cache behavior (`executed_node`, `-par=1`, CPU 0 pinned, `n = 3`)

| Case | Inputs | Block weight (WU) | Cache mode | Core `Verify` p50 (ms) | Core `Connect block` p50 (ms) | Peak RSS max (MiB) | Observation |
|---|---:|---:|---|---:|---:|---:|---|
| E1 `128f` `max-standard-tx` | 23 | 398,870 | `cold_script_cache` | **44.44** | 44.70 | 55.5 | Full uncached verification of all 23 inputs |
| E1 `128f` `max-standard-tx` | 23 | 398,870 | `warm_mempool_script_cache` | **0.03** | 0.17 | 58.9 | Pre-admitted via `sendrawtransaction`: ~1,480× faster `Verify` via whole-tx script cache |
| E1 `128s` full block | 496 | 3,998,922 | `no_restart_nonstandard` | **319.79** | 320.32 | 187.3 | Single `>400,000 WU` tx bypasses mempool on `invalidateblock`; no script-cache hit; RSS grows across stored blocks |
| E1 `128f` full block | 231 | 3,995,606 | `no_restart_nonstandard` | **389.11** | 389.42 | 187.5 | Same: non-standard full-block tx stays cold-equivalent on re-submission |

### Key empirical takeaways (verified facts on this single host)

1. **E1 vs E2 runtime overhead is negligible (< 1–2%):** Chunk reassembly in E2 (`16` or `33` elements ≤ 520 B) adds negligible verification latency compared with SLH-DSA hashing (`0.610` vs `0.597 ms/txin` for `128s`, `1.703` vs `1.770 ms/txin` for `128f` under `-par=1`), while E2 reduces max-block capacity by 3 inputs (`496 -> 493`) for `128s` and 2 inputs (`231 -> 229`) for `128f`.
2. **Full-block validation is sub-second on this laptop CPU even without `SHA-NI`:** Cold single-threaded (`-par=1`) verification of a full 4,000,000 WU block takes ~`296 ms` (`128s`, 496 inputs) and ~`409 ms` (`128f`, 231 inputs); default multi-threaded (`-par=0`, 10 logical CPUs) cuts `Verify` latency to ~`57 ms` (`128s`) and ~`78 ms` (`128f`, matching R10's single sample `77.35 ms`).
3. **Worst-case invalid full blocks (`T5`) match valid-block CPU cost under `-par=1`:** Corrupting the last input (`R12`) forces `301.99 ms` (`128s`) and `405.98 ms` (`128f`) of serial verification before rejection, and `520–650 ms` of aggregate CPU across threads under `-par=0`.
4. **Bandwidth/weight—not single-block CPU on this CPU—is the dominant scaling constraint for SLH-DSA:** Every 1-in-1-out spend is `18.6×` (`E1-128s`) to `39.7×` (`E2-128f`) the virtual size of a classical P2TR key-path spend, and `10-in-1-out` consolidation reaches `32.1×` to `69.2×`.

## 4. Comparison with pinned sources and external figures

| Source / ID | Claimed or recorded figure | Status in this project | Comparison with issue #38 measurements |
|---|---|---|---|
| **R04** (`S08`, `S16`, `C100`, `C103`, `C104`, `C230`, `C231`) | `slhdsa-c` verify medians `0.490 ms` (`128s`), `1.656 ms` (`128f`); `C103` witness `7,897` / `17,129 B`; witness-only serial block projections `248 ms` (506 in) / `386 ms` (233 in). | **Reproduced and extended** | R38 CPU-pinned `library_only` medians are `0.567 ms` (`128s`) and `1.797 ms` (`128f`); actual cold `-par=1` `bitcoind` full-block verification is `296.29 ms` (496 in) and `408.76 ms` (231 in) (`+19%` and `+6%` above the R04 witness-only projections, reflecting real header/input framing, P2MR rules, and `RelWithDebInfo` build flags). |
| **R10** (`S40`, `S16`, `C364`, `C366`, `C367`) | Functional weights `8,274 / 17,506 / 8,317 / 17,602 / 8,306 WU`; 231-input `E1-128f` block `3,995,602 WU`, single sample `Verify: 77.35 ms (0.335 ms/txin)`. | **Reproduced and extended** | Every R10 weight matches exactly. R38 cold `-par=0` 231-input `E1-128f` median across 11 restarts is `78.18 ms (0.338 ms/txin)`, closely corroborating R10's single sample while adding p95/max (`83.54 / 83.67 ms`), `-par=1`, CPU/RSS, E1/E2 `128s`/`128f`, and invalid-block worst cases. |
| **BIP 360** (`S01`, `S65`, `C03`, `C242`) | Classical P2MR Schnorr witness `103 B` (`m=0`), `135 B` (`m=1`). | **Arithmetic reproduced** (`serialization_only`; no `0xc0` execution in prototype) | `E1-128s` `1-in-1-out` (`2,069 vB`) is `17.10×` BIP 360 `m=0` Schnorr (`121 vB`) and `18.64×` P2TR key-path (`111 vB`). |
| **SHRINCS** (`S04`, `S07`, `S203`, `C16`, `C21`, `C34`, `C268`, `C345`) | Draft-stated `48 B` pk, `548 B` stateful / `5,777 B` stateless signatures, `2,792` SHA-256 compressions, "4–16× faster per byte than Schnorr". | **Not reproduced** (`pinned_not_reproduced`; R05 #5 and R07 #7 open) | Listed for pinned-source comparison only. Neither SHRINCS vectors (`S04`/`S203`) nor a regtest SHRINCS witness layout or verifier have been reproduced or timed here; SHRINCS benchmarking remains an **open question**. |
| **ePrint 2025/2203** (`S03`, `C09`, `C10`, `C14`) | `7,856 B` SLH-DSA baseline; reduced-budget `3,888 B` (`2^30`) and `4,144 B` (`2^40`); per-byte verification competitiveness. | **Not reproduced** (except `7,856 B` FIPS 205 size `C100`; companion scripts `U2` unpinned / no license) | Reduced-budget sizes and verification claims remain unverified (R05/R06 open). |
| **Blockstream `OP_CHECKSHRINCS`** (`S05`, `C22`, `C23`, `N3`) | `7,872 B` SLH-DSA (`+16 B` unexplained vs FIPS 205, `N3`); `0.36 TPS` SLH-DSA, `0.48 TPS` (`2^40`), `3 TPS` SHRINCS (`580 B`), `6.5 TPS` Schnorr at `2.27`-in/`2.64`-out. | **Not reproduced** (`pinned_not_reproduced`; model and input data unpinned) | For arithmetic orientation only, this suite's homogeneous `2-in-2-out` `E1-128s` weight-only ceiling is `0.4033 TPS` (`242 tx/block` at 600 s/block). |
| **NIST SP 800-230 ipd** (`S36`, `C66`, `C67`, `C79`) | Draft `SLH-DSA-128-24`: `32 B` pk, `3,856 B` sig, strict `2^24` signatures/key limit. | **Not reproduced** (size formula checked in R02 `C66`; not implemented or timed) | Not executed in `slhdsa-c` or `bitcoind`. |
| **`bitcoin/bips#2398`** (`S64`, `C204`) | Open draft P2MR `ML-DSA-65`: `1,952 B` pk + `3,309 B` sig (`5,261 B` raw). | **Not reproduced** (`pinned_not_reproduced`; R06 open) | Unmerged draft; no vectors or verification timings executed here. |
| **Delving #3446** | Mentioned in issue #38 as an example of external post-quantum benchmark figures. | **Unpinned, not reproduced** (`unpinned_not_reproduced`) | Not pinned in [research/SOURCES.md](../research/SOURCES.md); zero figures are quoted or fabricated from it. |

## 5. Evaluation against ADR 0002 criteria

1. **Self-custody:** Keys, stateless signing, and verification run entirely locally without any third-party service. However, `SLH-DSA-SHA2-128s` signing took `581.78 ms` median per input on one laptop core (`21.2×` slower than `128f`'s `27.40 ms`), and `18.6×`–`69.2×` larger virtual sizes directly raise the satoshi fee required for holders to spend or consolidate UTXOs (e.g., a `10-in-1-out` consolidation costs `202,040`–`432,840 sats` at `10 sat/vB`, vs `6,290 sats` for P2TR). Hardware-signer CPU/RAM costs and backup/derivation formats remain unmeasured (R07).
2. **Censorship resistance:** Verification depends on no certifier, allowlist, or trusted setup. Nevertheless, large witness sizes (`7.9`–`17.2 kB` per input) reduce homogeneous `2-in-2-out` block throughput from `7.88 TPS` (P2TR arithmetic ceiling) to `0.403 TPS` (`E1-128s`) or `0.190 TPS` (`E1-128f`); higher fee pressure per spend can price small holders out of direct L1 block space.
3. **Fungibility:** At spend time, P2MR-PQ witnesses are `~120×` to `~260×` larger than a 66-byte P2TR key-path witness and expose the leaf version (`0xfa`/`0xfc`) and suite ID (`0x01`/`0x02`), making them trivially distinguishable for differential relay or mining policy. No mitigation is proposed by this prototype.
4. **No control point or allowlist:** All code, pinned sources (`S40`, `S16`), parameters, and benchmark scripts are open and locally verifiable with zero privileged keys, allowlists, or institutional endorsement assumptions.
5. **Full-node cost on ordinary hardware:** On this x86-64 laptop CPU (without `SHA-NI`), worst-case valid and invalid 4,000,000 WU blocks verified in `~296–409 ms` single-threaded (`-par=1`) and `~56–80 ms` multi-threaded (`-par=0`), with `bitcoind` peak RSS of `~80 MiB` per cold validation (rising to `~188 MiB` across repeated non-standard block storage). **This does not establish ordinary-hardware feasibility (`C332` stays open):** a laptop i7-10875H is faster than constrained ARM/SBC full nodes (e.g., Raspberry Pi class), and multi-year IBD bandwidth, storage, pruning, and mixed-mempool CPU/bandwidth costs remain unmeasured.
6. **Unmigrated coins without holder consent (open question):** The treatment of unmigrated coins without the holder's consent is out of scope and unchanged by this prototype or benchmark suite. Sourced arguments remain documented on both sides ([CLAIMS.md](../research/CLAIMS.md) `C06`, `C35`, `C82`–`C84`, `C180`, `C233`): draft BIP 361 (`S02`) argues spend restrictions could limit theft by an early quantum attacker if rescue coverage is broad, while `S02` itself leaves P2PK rescue unsolved and Optech reports (`S07`, `S41`) document confiscation concerns, the essential-vs-accidental secret dilemma, and loss of access for long-timelocked holders.

## 6. Limitations and open questions

- **Single host and virtualized kernel:** Measured on one Intel i7-10875H x86-64 laptop under WSL2 (`SHA-NI` absent, CPU governor uncontrolled by guest Linux). Native Linux, ARM (`aarch64` with/without SHA-2 crypto extensions), low-power SBC nodes, and cross-compiler comparisons remain open (`C235`, `C332`).
- **Not bit-for-bit timing reproducible:** Wall and CPU timings depend on host microarchitecture, host OS frequency scaling/turbo boost, background load, and compiler flags (`RelWithDebInfo` for `bitcoind` vs `-O3` for `libslhdsa.so`). Exact byte counts, weights, vsizes, and fee arithmetic are deterministic.
- **Homogeneous synthetic blocks only:** Full-block runs measure single-transaction blocks with `OP_TRUE` outputs, no P2P block/compact-block relay latency, no full IBD chain history, and no disk/pruning I/O growth study.
- **SHRINCS and other candidates not executed:** SHRINCS (`S04`/`S203`), SP 800-230 ipd (`S36`), ePrint 2025/2203 reduced-budget sets (`S03`), and lattice comparators (`S64`) are not benchmarked here (R05, R06 open).
- **No independent human expert review:** Authored and executed by an AI implementation agent (`gemini-4-neon`). Independent human cryptographer and Bitcoin consensus review (gates G2 and G5) remains mandatory before any security claim or upstream step.
