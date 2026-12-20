# Reproducible prototype benchmarks: witness weight, verification cost, and fees (issue #38)

**Tracking:** [issue #38](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/38), build track step (c) in [docs/ROADMAP.md](../docs/ROADMAP.md) (Milestone M3; supports M4 / R13). **Prototype benchmarked:** [experiments/regtest_p2mr_pq/](../experiments/regtest_p2mr_pq/README.md) implementing [P2MR-PQ-REGTEST-v0.md](../protocol/P2MR-PQ-REGTEST-v0.md). **Governance and criteria:** [CHARTER.md](../docs/CHARTER.md), [ADR 0002](../docs/decisions/0002-verification-first.md), [ADR 0003](../docs/decisions/0003-regtest-prototype-scope.md), and [security/README.md](../security/README.md).

> **Experimental, regtest-only candidate.** These benchmarks measure an experimental regtest prototype on synthetic data only. They select no final cryptographic primitive, parameter set, witness layout, or leaf version; they make no security claim; and they change no Bitcoin consensus or mainnet rules. A benchmark is not a security proof. Independent human expert review (gates G2 and G5 in [security/README.md](../security/README.md)) has not taken place and remains required before any security claim or upstream step.

## Single reproduction command and raw artifacts

Run from the repository root on Linux (executed on WSL2 Ubuntu 24.04, x86-64). The command fetches and verifies the pinned `slhdsa-c` (`S16`) and Bitcoin Core `v29.0` (`S40`) archives, builds if absent (or reuses a verified build only when its recorded manifest matches the pinned commits, archive/patch SHA-256, and binary SHA-256—rebuilding `libslhdsa.so` from pinned `S16` if its provenance manifest is absent or mismatched, and rejecting unverified external `--reference-lib` paths by default), executes all three measurement tiers on isolated synthetic regtest data, sanitizes host paths, and writes LF-normalized raw outputs to `OUT_DIR`:

```sh
benchmarks/reproduce_r38.sh WORK_DIR OUT_DIR
```

To verify Tier A (`serialization_only`) offline without building Bitcoin Core:

```sh
python3 -m benchmarks.prototype_bench --serialization-only
```

Committed raw outputs of the 2026-12-20 run (`299.2 s` total wall clock; freshly rebuilt `libslhdsa.so` from pinned `S16` archive and reused manifest-verified patched `bitcoind` from `S40` + `S16` + R10 patch):

| Artifact | Role | Bytes | SHA-256 |
|---|---|---:|---|
| [r38-prototype-bench.json](r38-prototype-bench.json) | Complete structured results (all 3 tiers, environment, raw arrays for all 33 series, comparisons, limitations) | 139,998 | `32fb4f3af78ada187258c3107163b687e683c04b1d2f79ecaf8a16fc402a2d2d` |
| [r38-prototype-bench.csv](r38-prototype-bench.csv) | Flat LF-normalized per-repetition raw sample log (all 33 `library_only` + `executed_node` series) | 60,208 | `5e35d6359a9c667678cbe94e2d4d82d877d8c19d35c347a35cd7efd9bd60efbf` |
| [r38-prototype-bench.txt](r38-prototype-bench.txt) | Sanitized console transcript of the reproduction run | 7,561 | `cce140d63269e1fb1f7f9bcc30a8338e6ed05e9dbc469eea2c06bb5fcce5241a` |
| [prototype_bench.py](prototype_bench.py), [reproduce_r38.sh](reproduce_r38.sh) | Benchmark harness and single entrypoint script | — | Tracked in Git |

## Measurement environment and controls

| Field | Recorded value |
|---|---|
| Timestamp (UTC) | `2026-12-20T22:49:52.317367+00:00` |
| CPU | `Intel(R) Core(TM) i7-10875H CPU @ 2.30GHz` (`x86_64`, 5 cores / 10 logical CPUs visible to WSL2) |
| CPU caches & ISA flags | L1d 160 KiB (×5), L2 1.3 MiB (×5), L3 16 MiB; **`SHA-NI`: absent (`False`)**, `AVX2`: present (`True`) |
| OS / kernel / libc | `Ubuntu 24.04.5 LTS`, kernel `6.18.58.1-microsoft-standard-WSL2`, glibc `2.39` (`2.39-0ubuntu8.13`) |
| Toolchain / Python | `c++` / `cc` GCC `13.3.0` (`13.3.0-6ubuntu2~24.04.2`), CMake `3.28.3`, Python `3.12.3` |
| Bitcoin Core pin (`S40`) | Tag `v29.0`, commit `f490f5562d4b20857ef8d042c050763795fd43da`, archive SHA-256 `0411727f…7e9075` |
| `slhdsa-c` pin (`S16`) | Commit `4d41884ab277ad7511fdc54123744a565b79b9a1`, archive SHA-256 `65ee67e7…d70025` |
| Regtest patch SHA-256 | `f7974a484ea6465083fd22ee61808007b2ad115951ad522f8c04e0b31c62766a` (unchanged from R10) |
| Measured binary SHA-256 & provenance | Patched `bitcoind`: `2a1ac76146fee70f8fee7733e2363b3f72135180c73b729d427350d49f737530` (manifest-verified); `libslhdsa.so`: `588c26bb22ecb67171a4487357b9128d8a83d66ff2a4edf60c6b9445cbef9308` (`verified_pinned_s16`, freshly built from pinned `S16` archive and recorded in `libslhdsa.provenance.json`) |
| **CPU affinity control** | **Controlled (`True`) for single-threaded runs:** `library_only` and `bitcoind -par=1` are pinned to logical CPU `0` via `sched_setaffinity`. Multi-threaded `-par=0` runs use all 10 logical CPUs (unpinned). |
| **CPU governor control** | **Not controlled (`False`); observed: `unavailable`.** Even on native Linux where `scaling_governor` is readable, the harness records `cpu_governor_observed` separately and keeps `cpu_governor_controlled = False` because it does not configure CPU frequency scaling. Under WSL2, `scaling_governor` is absent and frequency scaling/turbo boost are managed by the host OS. |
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
| `SLH-DSA-SHA2-128s` | `keygen` | 15 | 66.31 | 71.20 | 77.08 | 77.26 | 77.31 | 72.20 | 235.7 |
| `SLH-DSA-SHA2-128s` | `sign` (deterministic) | 11 | 550.52 | 568.24 | 602.81 | 617.03 | 620.59 | 574.34 | 235.7 |
| `SLH-DSA-SHA2-128s` | `verify_valid` | 31 | 0.530 | **0.557** | 0.586 | 0.620 | 0.633 | 0.565 | 235.7 |
| `SLH-DSA-SHA2-128s` | `verify_invalid_sig_bitflip` | 31 | 0.491 | **0.529** | 0.560 | 0.570 | 0.570 | 0.536 | 235.7 |
| `SLH-DSA-SHA2-128f` | `keygen` | 15 | 0.957 | 1.036 | 1.171 | 1.233 | 1.249 | 1.049 | 235.7 |
| `SLH-DSA-SHA2-128f` | `sign` (deterministic) | 15 | 24.27 | 26.86 | 30.90 | 31.00 | 31.03 | 27.18 | 235.7 |
| `SLH-DSA-SHA2-128f` | `verify_valid` | 31 | 1.679 | **1.763** | 1.867 | 1.878 | 1.879 | 1.786 | 235.7 |
| `SLH-DSA-SHA2-128f` | `verify_invalid_sig_bitflip` | 31 | 1.703 | **1.749** | 1.911 | 1.930 | 1.931 | 1.772 | 235.7 |

*Note on RSS:* The `235.7 MiB` (`241,328 KiB`) figure is `RUSAGE_SELF` peak RSS of the Python benchmark runner process (not `slhdsa-c` alone); `bitcoind` process RSS is measured separately via `/proc/<pid>/status` below. Invalid single-bit-flipped signatures cost nearly the same verification CPU as valid signatures (SLH-DSA reconstructs the full FORS + hypertree root before final equality comparison).

### Tier 3a: `executed_node` mempool acceptance (`testmempoolaccept`, `-par=1`, CPU 0 pinned, 11 distinct transactions per case)

Includes local loopback HTTP/JSON-RPC round-trip plus full node parsing, UTXO lookup, P2MR rules `R1`–`R12`, and SLH-DSA verification. Distinct transactions vary `nSequence` with BIP 68 disabled (`0xfffffffd - rep`) and `locktime = 0` so arbitrarily large `--mempool-reps` remain final at any tip height without script-cache reuse.

| Case (`m = 0`) | Shape | Outcome | Samples (`n`) | Wall min (ms) | Wall p50 (ms) | Wall p95 (ms) | Wall max (ms) | `bitcoind` peak RSS (MiB) |
|---|---|---|---:|---:|---:|---:|---:|---:|
| E1 `SLH-DSA-SHA2-128s` | `1-in-1-out` | valid | 11 | 1.660 | **1.732** | 1.957 | 1.975 | 58.5 |
| E1 `SLH-DSA-SHA2-128f` | `1-in-1-out` | valid | 11 | 3.842 | **4.032** | 4.264 | 4.278 | 58.5 |
| E2 `SLH-DSA-SHA2-128s` | `1-in-1-out` | valid | 11 | 1.750 | **1.805** | 1.949 | 1.988 | 58.5 |
| E2 `SLH-DSA-SHA2-128f` | `1-in-1-out` | valid | 11 | 3.774 | **4.133** | 4.303 | 4.394 | 58.5 |
| E1 `SLH-DSA-SHA2-128s` | `2-in-2-out` | valid | 11 | 2.824 | **3.052** | 3.260 | 3.340 | 58.5 |
| E1 `SLH-DSA-SHA2-128f` | `2-in-2-out` | valid | 11 | 7.577 | **8.094** | 8.363 | 8.428 | 58.5 |
| E1 `SLH-DSA-SHA2-128s` | `1-in-1-out` | reject `R12` (sig bitflip) | 11 | 1.578 | **1.762** | 2.060 | 2.240 | 58.5 |
| E1 `SLH-DSA-SHA2-128f` | `1-in-1-out` | reject `R12` (sig bitflip) | 11 | 4.014 | **4.175** | 4.257 | 4.271 | 58.5 |
| E1 `SLH-DSA-SHA2-128s` | `1-in-1-out` | reject `R6` (Merkle mismatch) | 11 | 0.755 | **0.774** | 0.867 | 0.906 | 58.5 |

`R6` Merkle mismatch rejects in `0.774 ms` (before invoking SLH-DSA), whereas `R12` corrupted signatures incur the full SLH-DSA verification cost (`1.762 ms` for `128s`, `4.175 ms` for `128f`).

### Tier 3b: `executed_node` full near-4,000,000 WU block validation (cold script cache, `bitcoind` restarted between repetitions)

| Scheme | Validity | Inputs | Block weight (WU) | Threads (`-par`) | Affinity | Samples (`n`) | Core `Verify` / `Connect txs` p50 (p95 / max), ms | Core `Verify` p50 (ms/txin) | RPC `submitblock` wall p50 (max), ms | `bitcoind` CPU delta p50 (ms) | `bitcoind` peak RSS max (MiB) |
|---|---|---:|---:|---|---|---:|---:|---:|---:|---:|---:|
| E1 `128s` | valid | 496 | 3,998,922 | `-par=1` | CPU 0 | 11 | **297.95** (318.08 / 324.99) | 0.601 | 434.22 (471.91) | 420.0 | 79.7 |
| E2 `128s` | valid | 493 | 3,995,941 | `-par=1` | CPU 0 | 11 | **294.08** (303.44 / 305.75) | 0.597 | 416.42 (434.49) | 410.0 | 79.6 |
| E1 `128f` | valid | 231 | 3,995,606 | `-par=1` | CPU 0 | 11 | **395.49** (423.83 / 427.87) | 1.712 | 529.92 (572.97) | 520.0 | 79.9 |
| E2 `128f` | valid | 229 | 3,983,006 | `-par=1` | CPU 0 | 11 | **388.53** (411.29 / 416.24) | 1.697 | 516.83 (550.02) | 510.0 | 79.9 |
| E1 `128s` | **invalid last input (`R12`)** | 496 | 3,998,922 | `-par=1` | CPU 0 | 11 | **282.43** (298.98 / 299.81)† | — | 407.25 (430.25) | 410.0 | 79.6 |
| E1 `128f` | **invalid last input (`R12`)** | 231 | 3,995,606 | `-par=1` | CPU 0 | 11 | **391.29** (415.50 / 426.55)† | — | 527.74 (558.56) | 520.0 | 80.0 |
| E1 `128s` | valid | 496 | 3,998,922 | `-par=0` | all 10 | 11 | **54.30** (65.97 / 68.19) | 0.109 | 192.01 (209.48) | 650.0 | 79.6 |
| E2 `128s` | valid | 493 | 3,995,941 | `-par=0` | all 10 | 11 | **55.23** (75.33 / 89.35) | 0.112 | 195.60 (240.32) | 660.0 | 79.6 |
| E1 `128f` | valid | 231 | 3,995,606 | `-par=0` | all 10 | 11 | **76.06** (97.26 / 97.58) | 0.329 | 205.56 (242.32) | 850.0 | 79.8 |
| E2 `128f` | valid | 229 | 3,983,006 | `-par=0` | all 10 | 11 | **72.85** (83.59 / 87.73) | 0.318 | 208.74 (226.84) | 840.0 | 79.8 |
| E1 `128s` | **invalid last input (`R12`)** | 496 | 3,998,922 | `-par=0` | all 10 | 11 | *1.34 enqueue only*‡ | — | **170.10** (192.15) | 480.0 | 79.5 |
| E1 `128f` | **invalid last input (`R12`)** | 231 | 3,995,606 | `-par=0` | all 10 | 11 | *0.70 enqueue only*‡ | — | **189.83** (224.78) | 630.0 | 79.9 |

†For `-par=1` invalid blocks, Bitcoin Core runs script checks synchronously inside `-debug=bench` `Connect 2 transactions` and omits the `Verify N txins` line upon failure.
‡For `-par=0` invalid blocks, `Connect 2 transactions` (`1.34 ms` / `0.70 ms`) times only `CCheckQueue` job enqueueing before worker threads fail and abort; actual parallel rejection work is shown in `submitblock` wall time (`170.10 ms` / `189.83 ms`) and process CPU delta (`480 ms` / `630 ms`).

### Tier 3c: Script-cache behavior (`executed_node`, `-par=1`, CPU 0 pinned, `n = 3`)

| Case | Inputs | Block weight (WU) | Cache mode | Core `Verify` p50 (ms) | Core `Connect block` p50 (ms) | Peak RSS max (MiB) | Observation |
|---|---:|---:|---|---:|---:|---:|---|
| E1 `128f` `max-standard-tx` | 23 | 398,870 | `cold_script_cache` | **38.71** | 38.87 | 55.6 | Full uncached verification of all 23 inputs |
| E1 `128f` `max-standard-tx` | 23 | 398,870 | `warm_mempool_script_cache` | **0.03** | 0.16 | 58.7 | Pre-admitted via `sendrawtransaction`: whole-tx script-cache hit; speedup ≥ `1,100×` (lower bound limited by `-debug=bench` `0.01 ms` resolution at the `0.03 ms` floor) |
| E1 `128s` full block | 496 | 3,998,922 | `no_restart_nonstandard` | **292.25** | 292.65 | 187.4 | Single `>400,000 WU` tx bypasses mempool on `invalidateblock`; no script-cache hit; RSS grows across stored blocks |
| E1 `128f` full block | 231 | 3,995,606 | `no_restart_nonstandard` | **396.84** | 397.10 | 187.6 | Same: non-standard full-block tx stays cold-equivalent on re-submission |

### Key empirical takeaways (verified facts on this single host)

1. **E2 vs E1 per-input verification latency is not distinguishable from run-to-run variance on this host:** At `n = 11` without CPU frequency governor control, per-input `-par=1` `Verify` medians were `0.597` (`E2`) vs `0.601 ms/txin` (`E1`, `-0.7%`) for `128s` and `1.697` (`E2`) vs `1.712 ms/txin` (`E1`, `-0.9%`) for `128f` (and `-par=0`: `+2.8%` for `128s`, `-3.3%` for `128f`), whereas within-run `max/min` spread was `1.12×`–`1.15×` under `-par=1` and independent reruns on the same host class exhibited `×1.03`–`×1.56` run-to-run variance across series (with prior runs observing `+2.2%` to `+6.6%` on `128s` `-par=1`). No tight percentage bound on E2 chunk-reassembly overhead is supported by these measurements; deterministically, E2 adds `+43 B` (`128s`) / `+96 B` (`128f`) per input and reduces max-block capacity by 3 inputs (`496 -> 493`) for `128s` and 2 inputs (`231 -> 229`) for `128f`.
2. **Full-block validation is sub-second on this laptop CPU even without `SHA-NI`:** Cold single-threaded (`-par=1`) verification of a full 4,000,000 WU block takes ~`298 ms` (`E1-128s`, 496 inputs) and ~`395 ms` (`E1-128f`, 231 inputs); default multi-threaded (`-par=0`, 10 logical CPUs) cuts `Verify` latency to ~`54 ms` (`E1-128s`) and ~`76 ms` (`E1-128f`, matching R10's single sample `77.35 ms`).
3. **Worst-case invalid full blocks (`T5`) match valid-block CPU cost under `-par=1`:** Corrupting the last input (`R12`) forces `282.43 ms` (`128s`) and `391.29 ms` (`128f`) of serial verification before rejection, and `480–630 ms` of aggregate CPU across threads under `-par=0`.
4. **Bandwidth/weight—not single-block CPU on this CPU—is the dominant scaling constraint for SLH-DSA:** Every 1-in-1-out spend is `18.6×` (`E1-128s`) to `39.7×` (`E2-128f`) the virtual size of a classical P2TR key-path spend, and `10-in-1-out` consolidation reaches `32.1×` to `69.2×`.

## 4. Comparison with pinned sources and external figures

| Source / ID | Claimed or recorded figure | Status in this project | Comparison with issue #38 measurements |
|---|---|---|---|
| **R04** (`S08`, `S16`, `C100`, `C103`, `C104`, `C230`, `C231`) | `slhdsa-c` verify medians `0.490 ms` (`128s`), `1.656 ms` (`128f`); `C103` witness `7,897` / `17,129 B`; witness-only serial block projections `248 ms` (506 in) / `386 ms` (233 in). | **Reproduced and extended** | R38 CPU-pinned `library_only` medians are `0.557 ms` (`128s`) and `1.763 ms` (`128f`); actual cold `-par=1` `bitcoind` full-block verification is `297.95 ms` (496 in) and `395.49 ms` (231 in) (`+20%` and `+2%` above the R04 witness-only projections, reflecting real header/input framing, P2MR rules, `RelWithDebInfo` build flags, and host run-to-run variance). |
| **R10** (`S40`, `S16`, `C364`, `C366`, `C367`) | Functional weights `8,274 / 17,506 / 8,317 / 17,602 / 8,306 WU`; 231-input `E1-128f` block `3,995,602 WU`, single sample `Verify: 77.35 ms (0.335 ms/txin)`. | **Reproduced and extended** | Every R10 weight matches exactly. R38 cold `-par=0` 231-input `E1-128f` median across 11 restarts is `76.06 ms (0.329 ms/txin)`, closely corroborating R10's single sample while adding p95/max (`97.26 / 97.58 ms`), `-par=1`, CPU/RSS, E1/E2 `128s`/`128f`, and invalid-block worst cases. |
| **BIP 360** (`S01`, `S65`, `C03`, `C242`) | Classical P2MR Schnorr witness `103 B` (`m=0`), `135 B` (`m=1`). | **Arithmetic reproduced** (`serialization_only`; no `0xc0` execution in prototype) | `E1-128s` `1-in-1-out` (`2,069 vB`) is `17.10×` BIP 360 `m=0` Schnorr (`121 vB`) and `18.64×` P2TR key-path (`111 vB`). |
| **SHRINCS** (`S04`, `S07`, `S203`, `C16`, `C21`, `C34`, `C268`, `C345`) | Draft-stated `48 B` pk, `548 B` stateful / `5,777 B` stateless signatures, `2,792` SHA-256 compressions, "4–16× faster per byte than Schnorr". | **Not reproduced** (`pinned_not_reproduced`; R05 #5 and R07 #7 open) | Listed for pinned-source comparison only. Neither SHRINCS vectors (`S04`/`S203`) nor a regtest SHRINCS witness layout or verifier have been reproduced or timed here; SHRINCS benchmarking remains an **open question**. |
| **ePrint 2025/2203** (`S03`, `C09`, `C10`, `C14`) | `7,856 B` SLH-DSA baseline; reduced-budget `3,888 B` (`2^30`) and `4,144 B` (`2^40`); per-byte verification competitiveness. | **Not reproduced** (except `7,856 B` FIPS 205 size `C100`; companion scripts `U2` unpinned / no license) | Reduced-budget sizes and verification claims remain unverified (R05/R06 open). |
| **Blockstream `OP_CHECKSHRINCS`** (`S05`, `C22`, `C23`, `N3`) | `7,872 B` SLH-DSA (`+16 B` unexplained vs FIPS 205, `N3`); `0.36 TPS` SLH-DSA, `0.48 TPS` (`2^40`), `3 TPS` SHRINCS (`580 B`), `6.5 TPS` Schnorr at `2.27`-in/`2.64`-out. | **Not reproduced** (`pinned_not_reproduced`; model and input data unpinned) | For arithmetic orientation only, this suite's homogeneous `2-in-2-out` `E1-128s` weight-only ceiling is `0.4033 TPS` (`242 tx/block` at 600 s/block). |
| **NIST SP 800-230 ipd** (`S36`, `C66`, `C67`, `C79`) | Draft `SLH-DSA-128-24`: `32 B` pk, `3,856 B` sig, strict `2^24` signatures/key limit. | **Not reproduced** (size formula checked in R02 `C66`; not implemented or timed) | Not executed in `slhdsa-c` or `bitcoind`. |
| **`bitcoin/bips#2398`** (`S64`, `C204`) | Open draft P2MR `ML-DSA-65`: `1,952 B` pk + `3,309 B` sig (`5,261 B` raw). | **Not reproduced** (`pinned_not_reproduced`; R06 open) | Unmerged draft; no vectors or verification timings executed here. |
| **Delving #3446** | Mentioned in issue #38 as an example of external post-quantum benchmark figures. | **Unpinned, not reproduced** (`unpinned_not_reproduced`) | Not pinned in [research/SOURCES.md](../research/SOURCES.md); zero figures are quoted or fabricated from it. |

## 5. Evaluation against ADR 0002 criteria

1. **Self-custody:** Keys, stateless signing, and verification run entirely locally without any third-party service. However, `SLH-DSA-SHA2-128s` signing took `568.24 ms` median per input on one laptop core (`21.2×` slower than `128f`'s `26.86 ms`), and `18.6×`–`69.2×` larger virtual sizes directly raise the satoshi fee required for holders to spend or consolidate UTXOs (e.g., a `10-in-1-out` consolidation costs `202,040`–`432,840 sats` at `10 sat/vB`, vs `6,290 sats` for P2TR). Hardware-signer CPU/RAM costs and backup/derivation formats remain unmeasured (R07).
2. **Censorship resistance:** Verification depends on no certifier, allowlist, or trusted setup. Nevertheless, large witness sizes (`7.9`–`17.2 kB` per input) reduce homogeneous `2-in-2-out` block throughput from `7.88 TPS` (P2TR arithmetic ceiling) to `0.403 TPS` (`E1-128s`) or `0.190 TPS` (`E1-128f`); higher fee pressure per spend can price small holders out of direct L1 block space.
3. **Fungibility:** At spend time, P2MR-PQ witnesses are `~120×` to `~260×` larger than a 66-byte P2TR key-path witness and expose the leaf version (`0xfa`/`0xfc`) and suite ID (`0x01`/`0x02`), making them trivially distinguishable for differential relay or mining policy. No mitigation is proposed by this prototype.
4. **No control point or allowlist:** All code, pinned sources (`S40`, `S16`), parameters, and benchmark scripts are open and locally verifiable with zero privileged keys, allowlists, or institutional endorsement assumptions.
5. **Full-node cost on ordinary hardware:** On this x86-64 laptop CPU (without `SHA-NI`), worst-case valid and invalid 4,000,000 WU blocks verified in `~282–395 ms` single-threaded (`-par=1`) and `~54–76 ms` multi-threaded (`-par=0`), with `bitcoind` peak RSS of `~80 MiB` per cold validation (rising to `~188 MiB` across repeated non-standard block storage). **This does not establish ordinary-hardware feasibility (`C332` stays open):** a laptop i7-10875H is faster than constrained ARM/SBC full nodes (e.g., Raspberry Pi class), and multi-year IBD bandwidth, storage, pruning, and mixed-mempool CPU/bandwidth costs remain unmeasured.
6. **Unmigrated coins without holder consent (open question):** The treatment of unmigrated coins without the holder's consent is out of scope and unchanged by this prototype or benchmark suite. Sourced arguments remain documented on both sides ([CLAIMS.md](../research/CLAIMS.md) `C06`, `C35`, `C82`–`C84`, `C180`, `C233`): draft BIP 361 (`S02`) argues spend restrictions could limit theft by an early quantum attacker if rescue coverage is broad, while `S02` itself leaves P2PK rescue unsolved and Optech reports (`S07`, `S41`) document confiscation concerns, the essential-vs-accidental secret dilemma, and loss of access for long-timelocked holders.

## 6. Limitations and open questions

- **Single host and virtualized kernel:** Measured on one Intel i7-10875H x86-64 laptop under WSL2 (`SHA-NI` absent, CPU governor uncontrolled by guest Linux). Native Linux, ARM (`aarch64` with/without SHA-2 crypto extensions), low-power SBC nodes, and cross-compiler comparisons remain open (`C235`, `C332`).
- **Not bit-for-bit timing reproducible:** Wall and CPU timings depend on host microarchitecture, host OS frequency scaling/turbo boost, background load, and compiler flags (`RelWithDebInfo` for `bitcoind` vs `-O3` for `libslhdsa.so`). Exact byte counts, weights, vsizes, and fee arithmetic are deterministic.
- **Homogeneous synthetic blocks only:** Full-block runs measure single-transaction blocks with `OP_TRUE` outputs, no P2P block/compact-block relay latency, no full IBD chain history, and no disk/pruning I/O growth study.
- **SHRINCS and other candidates not executed:** SHRINCS (`S04`/`S203`), SP 800-230 ipd (`S36`), ePrint 2025/2203 reduced-budget sets (`S03`), and lattice comparators (`S64`) are not benchmarked here (R05, R06 open).
- **No independent human expert review:** Authored and executed by an AI implementation agent (`gemini-4-neon`). Independent human cryptographer and Bitcoin consensus review (gates G2 and G5) remains mandatory before any security claim or upstream step.
