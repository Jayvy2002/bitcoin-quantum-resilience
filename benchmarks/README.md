# Benchmark plan

The bootstrap weight calculator is illustrative; it models stripped bytes and witness separately, does not serialize transactions and is not a protocol benchmark. Replace with exact transaction serialization once a candidate format exists.

Measure bytes (public key, signature, script, proof, control block, compact-size prefixes), weight, vsize and migration throughput. Record signing/verification p50/p95/p99 and worst observed time, peak RSS, CPU cycles, cold/warm runs, malformed signature costs, IBD and mempool validation. Use pinned commits, parameter sets, CPU/OS/compiler, flags, sample counts and raw data. Compare on x86_64 and ARM, including modest nodes. Test full blocks of costly valid/invalid inputs; do not extrapolate from average signatures only. Publish scripts, fixed synthetic fixtures and negative results.

Run `python benchmarks/weight_model.py --help` for current model. A throughput estimate assumes homogeneous transactions, full weight use and 600-second average blocks; it excludes coinbase, policy and CPU constraints. Never report model outputs as measurements.

The `r10-*` files are the logs of one run of the [regtest prototype](../experiments/regtest_p2mr_pq/README.md) (issue #10): build, unit tests, 69-vector differential, functional regtest checks and C++ mutations. Its one block-validation timing is a single sample, not a benchmark in the sense above.

## Prototype benchmark suite (issue #38, build track step c)

[R38-prototype-benchmarks.md](R38-prototype-benchmarks.md) reports the reproducible benchmark suite ([prototype_bench.py](prototype_bench.py)) covering witness weight, virtual size, illustrative fees, `slhdsa-c` (`S16`) library-only timings, and isolated patched Bitcoin Core `v29.0` (`-regtest -p2mrpqregtest=1`) mempool and cold/warm/invalid near-4,000,000 WU block validations for `E1`/`E2` × `SLH-DSA-SHA2-128s`/`128f`.

Single reproduction command (Linux / WSL2, from repository root):

```sh
benchmarks/reproduce_r38.sh WORK_DIR OUT_DIR
```

Offline serialization-only check (no Bitcoin Core build required):

```sh
python3 -m benchmarks.prototype_bench --serialization-only
```

Committed raw outputs of the 2026-12-20 WSL2 run: [r38-prototype-bench.json](r38-prototype-bench.json), [r38-prototype-bench.csv](r38-prototype-bench.csv), and [r38-prototype-bench.txt](r38-prototype-bench.txt). All measurements are regtest-only on synthetic data, select no final primitive, make no security claim, and require independent human expert review (G2/G5).
