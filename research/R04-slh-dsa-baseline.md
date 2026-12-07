# R04 SLH-DSA baseline

This experiment reproduces the FIPS 205 category 1 SHA2-128s and SHA2-128f parameter sets over public synthetic inputs. The two sets share the same hash family and public key length, so they show the standardized small-signature and fast-signing tradeoff. The experiment runs locally as a library harness. A deployable output type, consensus rules and primitive selection are outside its scope. [Source and license pins](SOURCES.md#pinned-evidence-records-s16s24-r04)

## Reproduction

Run from the repository root on x86-64 Linux or WSL2 with Python 3.11+, a C compiler, Make, Perl, tar, `lscpu` and `timeout`. OpenSSL comparison uses glibc's `RTLD_DEEPBIND` to select the pinned shared library even when Python has loaded the system libcrypto. The first command retrieves only public source and test artifacts. Subsequent commands use those files offline. Build products and downloaded inputs go to the ignored `build/r04/` cache.

```bash
set -o pipefail
timeout 580 python3 cryptography/slh_dsa_baseline/prepare.py fetch
timeout 590 python3 cryptography/slh_dsa_baseline/prepare.py build --jobs 10
PYTHONPATH=cryptography timeout 570 python3 -m slh_dsa_baseline.reproduce | tee benchmarks/r04-slh-dsa-vectors.txt
PYTHONPATH=cryptography timeout 300 python3 -m slh_dsa_baseline.mutations | tee benchmarks/r04-slh-dsa-mutations.txt
PYTHONPATH=cryptography timeout 300 python3 -m slh_dsa_baseline.measure --repetitions 11 | tee benchmarks/r04-slh-dsa-raw.txt
python3 scripts/check_repo.py
python3 -m unittest discover -s tests -v
```

The preparation script builds slhdsa-c with `cc -std=c99 -O3 -fPIC -shared` using the eight top-level C files and builds OpenSSL with `./Configure no-tests` and `make -j10 build_libs`. It checks both tarball digests before extraction. The vector loader rehashes the six JSON files before decoding and joins prompts and answers by group and case IDs. NIST provides these artifacts through ACVP. The vector-specific license remains unverified under U9, so R04 includes only case IDs, decisions and hashes of the compared bytes. [Preparation script](../cryptography/slh_dsa_baseline/prepare.py) · [Source register](SOURCES.md#r04-inaccessible-or-unresolved-sources)

Default discovery runs Python tests of the adapter boundary, vector loader and CompactSize encoding with local fixtures. The native KAT, differential and mutation runs are explicit commands above. Missing pinned inputs cause those commands to fail. Bootstrap CI uses the existing `checks` job.

## Known-answer tests and differential results

Both libraries reproduced **76 ACVP cases each**. Per set this comprises 10 key-generation cases, 14 external Pure signature-generation cases (seven deterministic and seven with supplied additional randomness), and 14 external Pure signature-verification cases. Key generation compared the full public and private key encodings. Signing compared every signature byte and verified each matched signature using the public key from the ACVP private key encoding. Of the 28 official verification cases, 20 reached both native verifiers, with four accepted and 16 rejected. The shared boundary rejected eight malformed signature lengths. All decisions matched the expected results. [Raw per-case log](../benchmarks/r04-slh-dsa-vectors.txt)

The primary implementation is the PQ Code Package's slhdsa-c, derived from Saarinen's SLotH driver. The differential implementation is the OpenSSL team's FIPS 205 provider, exercised through EVP. They have separate source trees and native code paths for key generation, signing and verification. Both implement the same standard and consume the same ACVP inputs. The differential is an implementation cross-check. Independent expert review and reproduction are outstanding. [Source register](SOURCES.md#pinned-evidence-records-s16s24-r04)

## Negative tests and fail-first proof

The negative fixtures use ACVP sigVer cases 258 for SHA2-128s and 1 for SHA2-128f. Each backend rejected a one-bit flip in each of the randomizer, FORS authentication data and first hypertree authentication path, plus a one-bit change to the 32-byte public key, message or context. The zero-based signature offsets were 0, 32 and 3,488 for SHA2-128s and 0, 32 and 4,272 for SHA2-128f. The Python boundary also rejects short and long keys or signatures, contexts longer than 255 bytes, and non-byte encodings before dispatch. The ACVP decoder rejects malformed hex and mismatched digest, identity or case IDs. [Raw per-case log](../benchmarks/r04-slh-dsa-vectors.txt)

The targeted source mutation runner v1 at `8cf0ee8cbfa60395c939a16a5fad9e35a7829c21` caught **25 of 25** mutations. Thirteen edits removed adapter or loader checks. Malformed-input tests used a permissive backend to make a missed boundary check observable. Twelve edits in in-memory copies of the adapter restored the original bit of one argument just before calling slhdsa-c, making each corresponding rejection test fail on both parameter sets. This covers the selected argument wiring and rejection cases. It leaves the upstream cryptography untouched and covers only the operators in the runner. [Raw mutation log](../benchmarks/r04-slh-dsa-mutations.txt) · [Mutation runner](../cryptography/slh_dsa_baseline/mutations.py)

At `01afdc68a80b814c87317d79812470532a361b7a`, `python -m unittest discover -s tests -p test_slh_dsa_baseline.py -v` exited 1 on Windows with the placeholder adapter. The positive dispatch test reported `AssertionError: False is not True`, and the complete serialized witness check reported `AssertionError: 0 != 7897` and `AssertionError: 0 != 17129`. At `8cf0ee8cbfa60395c939a16a5fad9e35a7829c21`, `python3 -m unittest discover -s tests -v` ran 21 tests and exited 0 on WSL2. The targeted boundary negatives that the always-reject placeholder could pass have separate red evidence in the mutation log.

## Serialized witness

The fixture follows the single-leaf script-path shape from the pinned BIP 360 draft. The four stack items are the raw signature, raw public key, one-byte placeholder script `ac` and depth-zero control block `c1`. The script byte denotes existing `OP_CHECKSIG` solely to give the fixture a concrete script length. Spending with these bytes would require separate analysis of script semantics and stack-element limits. This fixture does not execute a script or construct a transaction.

| Witness component | SHA2-128s bytes | SHA2-128f bytes |
|---|---:|---:|
| CompactSize stack item count | 1 | 1 |
| CompactSize signature length | 3 | 3 |
| Signature | 7,856 | 17,088 |
| CompactSize public key length and key | 33 | 33 |
| CompactSize script length and script | 2 | 2 |
| CompactSize control block length and control block | 2 | 2 |
| **Complete per-input witness** | **7,897** | **17,129** |
| With one transaction-wide marker and flag | 7,899 | 17,131 |

The harness compared the byte count with the component sum using the actual ACVP signature and public key. The unit tests separately checked every field of the wire encoding. This calculation assumes a single input witness with no annex, no Merkle path nodes and no extra sighash byte. It excludes transaction fields outside the witness, apart from the separately shown marker and flag. Each additional depth level would add a 32-byte node, with a possible CompactSize prefix increase. [Source S01](SOURCES.md#pinned-evidence-records-s01s08-r01) · [Fixture serializer](../cryptography/slh_dsa_baseline/witness.py)

## Benchmark scope and limitations

The raw log records 66 elapsed wall-clock samples on one Intel Core i7-10875H system with 10 logical CPUs visible to Ubuntu 24.04.5 on WSL2, kernel 6.18.58.1-microsoft-standard-WSL2. The measured build used GCC 13.3.0 and glibc 2.39. CPython 3.12.3 used `perf_counter_ns`. Each operation had one warmup and 11 timed calls, with an exact result check after each call. The input was a fixed 25-byte public message and a 7-byte public context. Key generation and signing use published synthetic seed labels in the measurement script, and signing is deterministic. [Raw measurements and environment](../benchmarks/r04-slh-dsa-raw.txt) · [Measurement script](../cryptography/slh_dsa_baseline/measure.py)

| Parameter set | Key generation median (range), ms | Signing median (range), ms | Verification median (range), ms |
|---|---:|---:|---:|
| SHA2-128s | 68.356 (65.782–71.795) | 525.774 (512.419–568.411) | 0.490 (0.483–0.498) |
| SHA2-128f | 1.052 (1.018–1.122) | 24.372 (23.182–27.699) | 1.656 (1.613–1.704) |

Timing includes Python adapter overhead and reflects one steady-state local run. Core affinity, CPU governor and host scheduling were uncontrolled. The experiment does not exercise Bitcoin Core, measure worst-case verification cost, test side channels or establish cross-platform reproducibility. Only external Pure SHA2 category 1 vectors were exercised. ACVP agreement and differential results establish the observed behavior on these inputs. Independent review remains the next gate. [Security gates](../security/README.md)
