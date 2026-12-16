# R04 SLH-DSA verifier hardening: fuzzing, official vectors and differential tests (#36)

Build track step (a), issue #36. Scope: the isolated regtest-only prototype baseline accepted in [ADR 0003](../docs/decisions/0003-regtest-prototype-scope.md), which names the R04 SLH-DSA baseline as a candidate reference. This work adds tests and evidence around the existing [R04 adapter](../cryptography/slh_dsa_baseline/adapter.py). It adds no primitive or parameter set, chooses no final primitive and makes no security claim. All keys, messages and contexts are synthetic and derived from published labels. [R04 report](R04-slh-dsa-baseline.md) · [Claims C300–C311](CLAIMS.md#slh-dsa-verifier-hardening-36) · [Sources S160–S162](SOURCES.md#slh-dsa-verifier-hardening-36)

**Prerequisite.** On `origin/main` at `d4a6955b723c7840cdfe46a7d8a323c1d3e7a259` (fetched 2026-12-16), `docs/decisions/0003-regtest-prototype-scope.md` exists with status `accepted, 2026-12-14`.

## What was added

- [`fuzz.py`](../cryptography/slh_dsa_baseline/fuzz.py), harness version `bqr-slhdsa-fuzz-v1`: a deterministic, mutation-based fuzzer over the four verification inputs (signature, public key, message, context). It is in-tree Python under the repository MIT license and uses only the standard library. No third-party fuzzing engine was pinned or used. See [limitations](#limitations).
- [`fuzz_regression.json`](../cryptography/slh_dsa_baseline/fuzz_regression.json): 72 regression entries, 36 per parameter set. They cover truncated, oversized, malformed (non-`bytes`) and altered encodings of every field, cross-parameter and cross-fixture splices, six positive controls and an oracle control.
- [`tests/test_slh_dsa_fuzz.py`](../tests/test_slh_dsa_fuzz.py): 19 offline tests of the generator, oracle, fault detection and corpus. They need no native library and run in the existing `checks` CI job.
- `prepare.py --reference-only` and `build --sanitizers`: fetch and build only the pinned slhdsa-c (`S16`), plus an AddressSanitizer and UndefinedBehaviorSanitizer build. The defaults and the R04 commands are unchanged.
- A CI job, `slh-dsa-fuzz`, in [the workflow](../.github/workflows/bootstrap.yml). See [CI integration](#ci-integration).

### Harness design

- **Fixtures.** Each parameter set has three variants: `basic` (30-byte message, 7-byte context), `empty` (empty message and context) and `max_context` (1,024-byte message, 255-byte context). Keys come from `SHA-256("BQR #36 fuzz fixture seed v1/" + label)` seeds. Signing is deterministic. Every selected backend must regenerate the same public key, private key and signature byte for byte, or the run aborts.
- **Cases.** Case `i` uses a SHA-256 counter-mode stream keyed by the seed and `i`. It reduces to a printable recipe of concrete mutations, for example `signature:set_byte(17087,128)`. Any case can therefore be replayed alone. The first six cases are unmodified positive controls. One field is mutated, or two fields with probability 1/8. The mutation families are `flip_bits`, `set_byte`, `truncate`, `append`, `insert`, `delete`, `fill`, `randomize`, `splice` and `retype`. Signature offsets are half uniform and half drawn from FIPS 205 region edges: the randomizer, the FORS and hypertree boundaries, and the last bytes (`S08` Table 2, `C224`, `C225`). Length targets include the other parameter set's signature length and contexts of 255 and 256 bytes. Messages grow to at most 65,536 bytes. Recipes depend only on fixture names and sizes, so offline and native runs produce the same recipe digest.
- **Oracle.** The expected decision is `accept` only when every field is exactly `bytes` and the tuple equals a fixture tuple of the same parameter set. Each backend runs each input twice through `adapter.verify`. A finding is any of: a wrong decision, a non-`bool` result, an exception (`crash`), different results across the two runs, or disagreement between backends. Calls over 5 s and growth in peak RSS over 256 MiB during the campaign also fail the run.
- **Transcript.** Each case contributes one line to a SHA-256 transcript: index, fixture, recipe, input digest, expected decision and consensus outcome. When all backends agree, the line does not depend on which backends ran. The same seed and case count therefore give the same digest with both backends, with slhdsa-c alone or with the sanitizer build.
- **Fault injection.** The campaign is rerun, stopping at the first finding, against nine simulated defects. Eight are wrappers around each backend: one ignores PK.seed, one ignores the randomizer R, one ignores the last signature byte, one ignores the context, one accepts message extensions, one is nondeterministic, one raises on long messages and one returns `int`. The ninth is the R04 adapter with its public-key length check removed, made with the R04 mutation helper. A defect that the harness does not detect fails the run.
- **Native probe (informational).** Six boundary encodings per parameter set are sent directly to each backend, bypassing the adapter, and the raw outcome is logged.
- **Sanitizer canary.** `--canary` calls `slh_verify` with a buffer one byte shorter than the declared signature length. An ASan build must abort with `heap-buffer-overflow`. This shows that the instrumentation is active, so a clean ASan campaign is not vacuous.

## Reproduction

Run from the repository root on x86-64 Linux or WSL2, as in R04. The commands below wrote the committed logs.

```bash
set -o pipefail
export PYTHONPATH=cryptography
timeout 580 python3 cryptography/slh_dsa_baseline/prepare.py fetch
timeout 590 python3 cryptography/slh_dsa_baseline/prepare.py build --jobs 10 --sanitizers
timeout 570 python3 -m slh_dsa_baseline.reproduce > benchmarks/issue36-r04-vectors-rerun.txt
timeout 300 python3 -m slh_dsa_baseline.mutations > benchmarks/issue36-r04-mutations-rerun.txt
timeout 600 python3 -m slh_dsa_baseline.fuzz --cases 50000 --fault-cases 2000 > benchmarks/issue36-slh-dsa-fuzz.txt 2>&1
timeout 600 env LD_PRELOAD="$(cc -print-file-name=libasan.so)" PYTHONMALLOC=malloc \
  ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:quarantine_size_mb=64 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
  python3 -m slh_dsa_baseline.fuzz --backends reference --reference-lib build/r04/libslhdsa-asan.so \
  --cases 20000 --fault-cases 2000 > benchmarks/issue36-slh-dsa-fuzz-asan.txt 2>&1
timeout 600 python3 -m slh_dsa_baseline.fuzz --cases 2000 --fault-cases 2000 \
  --expect-transcript ba93e2fc1280ac7482849d845fef761cbffab6c87f365962f6db4d224f8fc034 > benchmarks/issue36-slh-dsa-fuzz-2000.txt 2>&1
timeout 60 env LD_PRELOAD="$(cc -print-file-name=libasan.so)" PYTHONMALLOC=malloc ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 \
  python3 -m slh_dsa_baseline.fuzz --canary --reference-lib build/r04/libslhdsa-asan.so   # must abort
python3 -m unittest discover -s tests -v
python3 scripts/check_repo.py
```

The logs were produced at commit `04f10a3186caaf718e58a7cd7801671c1a02b59b` on 2026-12-16 UTC. The host was an x86-64 laptop running Ubuntu 24.04.5 on WSL2 with kernel 6.18.58.1-microsoft-standard-WSL2, CPython 3.12.3, GCC 13.3.0 (`S160`) and glibc 2.39. `PYTHONMALLOC=malloc` routes Python buffers through the ASan allocator. `quarantine_size_mb=64` limits ASan's quarantine so that the RSS bound measures the harness rather than the sanitizer cache.

## Results

| Run | Backends | Seed / cases | Findings | Faults detected | Transcript SHA-256 | Duration |
|---|---|---|---:|---:|---|---:|
| [Main campaign](../benchmarks/issue36-slh-dsa-fuzz.txt) | slhdsa-c + OpenSSL 3.5.6 | `bqr-issue-36-v1` / 50,000 | 0 | 9/9 | `4bd10b17…8b40d` | 189.8 s |
| [Sanitizer campaign](../benchmarks/issue36-slh-dsa-fuzz-asan.txt) | slhdsa-c ASan/UBSan build | `bqr-issue-36-v1` / 20,000 | 0 | 9/9 | `ac2fa584…462f9` | 77.8 s |
| [CI reference run](../benchmarks/issue36-slh-dsa-fuzz-2000.txt) | slhdsa-c + OpenSSL 3.5.6 | `bqr-issue-36-v1` / 2,000 | 0 | 9/9 | `ba93e2fc…ce034` (asserted in CI) | 15.6 s |

Durations include fixture generation, corpus replay and fault injection. The regression corpus (72 entries) had no findings in any run. In the main campaign, 30,663 of 50,000 inputs passed the adapter's pre-dispatch checks and reached both native verifiers twice. The other 19,337 were rejected at the boundary. Of the 50,000 cases, 536 were expected to be accepted. These are the six unmodified fixtures plus mutations that left a fixture tuple unchanged, such as a `set_byte` to the existing value or a splice of an identical empty context. All 536 were accepted, and all 49,464 others were rejected, by both implementations on both runs. The maximum observed single call was 8.4 ms for OpenSSL with SHA2-128f and 4.7 ms for slhdsa-c. Peak RSS did not grow during the main campaign (30,980 KiB). Under ASan it grew by 99,764 KiB. These timings are single observations on one host, not bounds.

The 2,000-case transcript `ba93e2fc…` was identical with both backends, with slhdsa-c alone and with the ASan build. Before the final logs, during development at `b735455`, the generator's recipe digest for 2,000 cases (`9f515c7c…`) matched between placeholder fixtures in the offline tests and native fixtures.

### Regenerated fixtures

slhdsa-c and OpenSSL regenerated identical keypairs and deterministic signatures for all six synthetic fixtures. The SHA-256 of each public key and signature is in the log header. This repeats the cross-implementation regeneration of `C220` on new inputs. It does not use a third implementation or a from-specification implementation.

### Native probe observations (adapter bypassed)

| Input (both parameter sets) | slhdsa-c via R04 `Reference` | OpenSSL via R04 `OpenSSL` |
|---|---|---|
| Signature one byte short, one byte long, or other set's length | `False` | `False` |
| 31-byte public key | `ValueError` (ctypes copy) | `RuntimeError` (key import fails) |
| 33-byte public key (`pk ‖ 00`) | **`True`** | `RuntimeError` |
| 256-byte context | `False` | `RuntimeError` (verify init fails) |

The slhdsa-c `slh_verify` C function takes the public key as a pointer without a length (`S16` `slh_dsa.c` lines 810–812). The R04 `Reference` wrapper copies the first 32 bytes of whatever it receives. Without the adapter, a key with trailing bytes is therefore accepted. The adapter's `len(public_key) != 32` check is load-bearing: removing it is the ninth injected fault, and the harness detects it. slhdsa-c rejects wrong signature lengths and contexts over 255 bytes natively (`slh_dsa.c` lines 818–826). The canary shows that it reads `sig_sz` bytes as declared, so a caller must pass the true buffer length. The adapter passes `len(signature)`. No input sent through the adapter, which is the defined boundary, produced a wrong decision.

### Comparison with R04

The R04 ACVP/differential run (`S16`–`S23`) and the mutation runner were rerun at `d4a6955`, before any change, and again at `04f10a3` after the `prepare.py` change. Both reruns are byte-identical to the committed R04 logs. The vector log has SHA-256 `22f8e4221470e4e0f4c3234ebfb185348bbaedc9b8ddfb628455d79ab061cbe2` and reports 76 ACVP cases per implementation, with the same negatives and witness sizes. The mutation log has SHA-256 `8083e40d1f43c3c91da3f9390a121f023dff2bbf7c962008a75f35bdacd49ecf` and reports 25 of 25 mutants killed. [ACVP/differential rerun](../benchmarks/issue36-r04-vectors-rerun.txt) · [Mutation rerun](../benchmarks/issue36-r04-mutations-rerun.txt) · [Original R04 vector log](../benchmarks/r04-slh-dsa-vectors.txt)

The rebuilt `libslhdsa.so` had SHA-256 `588c26bb…cbef9308` in every build. The OpenSSL `libcrypto.so.3` and the ASan build differed between rebuilds (`1abf05d4…` then `def56535…`, and `d9948db6…` then `af1d0616…`). Build-path or time-dependent content in those builds was not investigated. Their outputs on all vectors and fuzz inputs were unchanged.

## Fail-first evidence

- **Oracle.** At `7795e0d`, `check_outcomes` was a placeholder that returned no findings. `python3 -m unittest discover -s tests -v` exited 1 with 11 `AssertionError` failures, for example `'wrong_decision' not found in set() : ignores_pk_seed not detected`. The native run reported `fault … SURVIVED 2000 cases` for all nine faults, `faults_survived=9` and `RESULT FAIL`. At `ad8156b`, with the oracle implemented, 39 tests passed, all nine faults were `DETECTED` and the run reported `RESULT PASS`.
- **Harness defects found by red runs.** (1) At `d729ac8`, `input_digest` raised `ValueError` (4,300-digit `str()` limit) on a signature retyped to `int`. This was fixed at `7795e0d`, with a regression test. (2) `set_byte` read fixture bytes, so the offline and native recipe digests differed (`e2ee3ac6…` and `2824e23e…`). This was fixed at `b735455`. The new regression test fails on `ad8156b` and passes on `b735455`.
- **Sanitizer.** The canary aborts the ASan build with `heap-buffer-overflow`, exit 134. The plain build returns `0` silently. [Canary excerpt](../benchmarks/issue36-sanitizer-canary.txt)

## CI integration

The offline tests run in the existing `checks` job. The `slh-dsa-fuzz` job on `ubuntu-24.04` fetches only the slhdsa-c tarball and checks its SHA-256 pin (108,096 bytes, `S16`). It builds the plain and sanitizer libraries and runs the 2,000-case campaign with fault injection on each. Both runs must reproduce the transcript `ba93e2fc…` recorded locally with two backends. The job also checks that the canary aborts. The workflow adds no unpinned network download.

These runs stay local, with the commands above:

- **OpenSSL differential.** It needs a 53 MB pinned tarball and a multi-minute library build.
- **ACVP vectors.** They need about 69 MB of pinned JSON, with redistribution terms unresolved under U9 (`C105`, `C229`).
- **The 50,000- and 20,000-case campaigns.** They run for about 3.2 and 1.3 minutes locally.
- **The R04 mutation runner.** It needs the native libraries and the ACVP JSON.

In CI, the cross-implementation check is indirect: slhdsa-c must reproduce a transcript recorded with OpenSSL also present.

## Limitations

- **Parameter sets.** Only SLH-DSA-SHA2-128s and SHA2-128f with external Pure signing, as in R04. SHAKE, the 192/256 sets, prehash and internal interfaces are not covered.
- **Search method.** The harness is a deterministic, structure-aware mutation fuzzer. It is not coverage-guided. No libFuzzer, AFL++ or Atheris campaign was run, and no fuzzing engine was pinned. Coverage of slhdsa-c and OpenSSL code paths was not measured.
- **Inputs reaching native code.** Inputs that reach the native code are bounded by the mutation families above. Messages are at most 64 KiB. Valid signatures under different keys or messages are only spliced from the six fixtures.
- **Crashes and hangs.** A crash inside native code would kill the process and fail the command. A hang is caught only by the external `timeout`. Neither occurred. The per-call 5 s bound and the RSS bound are coarse observations on one host. **No worst-case CPU, memory or bandwidth bound is established** (T5, G3).
- **Side channels and faults.** No side-channel, timing-leak or fault-injection-on-hardware testing was done.
- **OpenSSL instrumentation.** OpenSSL was not built with sanitizers. Only slhdsa-c ran under ASan/UBSan.
- **Platform.** All evidence is from one x86-64 WSL2 host and the GitHub runner. Cross-architecture, non-glibc and native-OS behavior remains open (`C235`). The CI runner image and its compiler packages are not pinned by hash (U36-1).
- **Faults.** The nine injected faults are a finite set chosen by the author. Surviving real defects outside these classes are not excluded.
- **Review.** This is AI-authored evidence. Independent review by a different provider and model family, and independent human expert review, are still required before any security claim (G2, G5).
