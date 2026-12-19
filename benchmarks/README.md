# Benchmark plan

The bootstrap weight calculator is illustrative; it models stripped bytes and witness separately, does not serialize transactions and is not a protocol benchmark. Replace with exact transaction serialization once a candidate format exists.

Measure bytes (public key, signature, script, proof, control block, compact-size prefixes), weight, vsize and migration throughput. Record signing/verification p50/p95/p99 and worst observed time, peak RSS, CPU cycles, cold/warm runs, malformed signature costs, IBD and mempool validation. Use pinned commits, parameter sets, CPU/OS/compiler, flags, sample counts and raw data. Compare on x86_64 and ARM, including modest nodes. Test full blocks of costly valid/invalid inputs; do not extrapolate from average signatures only. Publish scripts, fixed synthetic fixtures and negative results.

Run `python benchmarks/weight_model.py --help` for current model. A throughput estimate assumes homogeneous transactions, full weight use and 600-second average blocks; it excludes coinbase, policy and CPU constraints. Never report model outputs as measurements.

The `r10-*` files are the logs of one run of the [regtest prototype](../experiments/regtest_p2mr_pq/README.md) (issue #10): build, unit tests, 69-vector differential, functional regtest checks and C++ mutations. Its one block-validation timing is a single sample, not a benchmark in the sense above.
