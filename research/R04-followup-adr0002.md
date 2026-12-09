# R04 follow-up (ADR 0002)

This follow-up uses the [R04](R04-slh-dsa-baseline.md) harness and the August 2024 FIPS 205 revision (S08) on public synthetic inputs. The repository changes are documentation and test evidence. See the [source pins](SOURCES.md#r04-follow-up-adr-0002) and [claim register](CLAIMS.md#r04-follow-up-adr-0002).

## Status against issue 22

| Item | Status | Evidence and remaining limit |
|---|---|---|
| 1. Local regeneration | Demonstrated for two SHA2 sets | Pinned slhdsa-c and OpenSSL regenerated the same complete keys and signatures from fresh public inputs, using deterministic signing and supplied randomness. C220–C221. |
| 2. Second vector source | Demonstrated for the selected cases | Botan publishes two SHA2 known answers generated outside the ACVP JSON pipeline. The R04 backends matched the key bytes and deterministic signature digests. Botan's separate C++ implementation passed its pinned upstream suite. The exact historical Python generator revision remains unknown. C222–C223. |
| 3. Constants and parameters | Open in part | All Table 2 values for the selected sets are attributed or derived below. The printed search excludes both sets and the exact selection procedure is unavailable. The rationale for several shared encoding assignments is also open. C224–C228. |
| 4. ACVP redistribution (U9) | Open | The pinned project notice addresses software. NIST's general data policy has conditions whose applicability to the six JSON files is unverified. C229. |
| 5. Self-custody and node cost | Demonstrated as a size and time model | The serialized witness and verification samples give byte costs and an illustrative CPU workload. Full-node feasibility and the custody effects of any integration remain open. C230–C233. |
| 6. Portability | Demonstrated across two Linux userspaces | Debian 12 with GCC 12 and glibc 2.36 reproduced the original Ubuntu 24.04.5 outputs byte for byte. The host, WSL2 kernel and x86-64 architecture are shared. C234–C235. |

## Local regeneration and a second source

The fresh inputs are three 16-byte seed strings, a message and context containing a trailing zero byte, and a separate 16-byte string for the supplied-randomness case. FIPS 205 defines the seeded key derivation in Algorithm 18, signing with or without additional randomness in Algorithms 19 and 22, and Pure verification in Algorithm 24. The run drives existing implementations with fixed test entropy. R04's ACVP JSON contributes no input or expected answer to these new cases. The two implementations compared the complete public and private key bytes, and the complete signature bytes for each signing mode. Both accepted each original signature and rejected the one-bit randomizer change. The transcript publishes digests and the exact synthetic inputs needed to obtain the bytes. [C220–C221](CLAIMS.md#r04-follow-up-adr-0002)

Botan's published vector file and generator show a different input path. The generator uses its own fixed message and a synthetic CTR_DRBG seed stream, then calls a Python FIPS 205 implementation with the Pure message prefix. The dataset gives both keys and digests for deterministic and randomized signatures. For the two selected cases, the R04 backends derived the full keys using the three seed fields in the published private key, signed with an empty context, matched the published deterministic digest, compared the complete resulting signatures to one another and verified them. The published SHA2 cases contain signature digests. The upstream Botan suite exercised both signing modes against those digests. [S82](SOURCES.md#r04-follow-up-adr-0002)

The vector-generation script points to a moving Python branch and does not identify the historical revision. The Python generator shares a contributor with the precursor of slhdsa-c, so it provides independent input generation from the ACVP JSON and does not establish fully independent generator provenance. The separate verification path is Botan's C++ implementation in `src/lib/pubkey/sphincsplus/sphincsplus_common/`. Its algorithms, key API and test runner reside in the pinned Botan source tree, and the run links that tree's static library. The OpenSSL EVP provider is also a separate implementation. All three share the standardized design and hash assumptions. [S16, S17 and S82](SOURCES.md#r04-follow-up-adr-0002)

## Parameter provenance

### Parameter-set values

The SPHINCS+ submission team published the following choices by round 3 in 2020 (S80, Table 3). Revision 3.1 retains them (S81, Table 3). NIST specified the same tuples for SLH-DSA in FIPS 205 Table 2, expressing `w=16` as `lg_w=4`. S81 §§7.1–7.1.2 describes the following individual tradeoffs and a joint search. The exact final tuple selection is open.

| Choice | SHA2-128s | SHA2-128f | Public rationale and unresolved selection detail |
|---|---:|---:|---|
| `n`, bytes | 16 | 16 | The submission connects the hash output and node length to the category target and encoded size. The script fixes `hashbytes=16` with a target of 125 in its example. FIPS 205 gives category 1 as the claimed category for `n=16`. The sources give the design target and the chosen length. |
| `h`, hypertree height | 63 | 66 | The submission relates tree height to FORS-key reuse and signature bytes. The exact choices are jointly selected with `d`, `a` and `k`. The printed search excludes even `h=66`. |
| `d`, hypertree layers | 7 | 22 | The submission uses the divisor of `h` to trade subtree computation against the number of WOTS+ signatures. The two divisors give subtree heights of 9 and 3. An exact ranking criterion for the chosen divisors is unverified. |
| `a = log2(t)`, FORS tree height | 12 | 6 | The submission balances FORS tree size against tree count for security, signing work and signature size. No reproducible decision rule for the chosen pair of heights was established. |
| `k`, FORS trees | 14 | 33 | The submission evaluates tree count jointly with tree height. The printed search admits only 30 and 31. Neither chosen count appears in that range. |
| `w = 2^lg_w`, WOTS+ base | 16 | 16 | The submission compares chain count and chain length and lists 16 and 256 as candidates. The sources establish the selected value and tradeoff. An exact rule for choosing 16 from the candidates is unverified. |

The derived entries are reproducible from FIPS 205 §§5, 7–9 and 11 and S81 §§7.1–7.1.1. `h'=h/d` gives 9 and 3. `t=2^a` gives 4,096 and 64. `len1=ceil(8n/lg_w)` and `len2=floor(log_w(len1*(w−1)))+1` give 32 and 3, so `len=35` in both cases. The digest length `m` is the sum of the byte ceilings for `k*a`, `h−h'` and `h'`, giving 30 and 34. The public and private key lengths are `2n` and `4n`. The signature length `n*(1+k*(a+1)+h+d*len)` gives 7,856 and 17,088 bytes. Category 1 is the specification's classification, and `2^64` signatures per key is the design workload described in §11 and used in S81 Appendix A. These labels and workload assumptions give no Bitcoin security or usage bound. [C224–C226](CLAIMS.md#r04-follow-up-adr-0002)

S81 §7.1.2 describes a manual tradeoff informed by the Sage script and a signing time of at most a few seconds in the non-optimized implementation. Both S80 and S81 Appendix A show `range(35,74,2)` and `range(30,32)`. Those ranges rule out the published 128f `h` and both published `k` values before any scoring. The cutoff includes a factor 10 whose inline comment calls for justification. The runnable search settings, exact ranking, cutoff justification and selection record that yielded the two tuples remain open. The derivation below checks the printed ranges without changing them or claiming to reproduce the search. [S80–S81](SOURCES.md#r04-follow-up-adr-0002)

### Shared functions and encoding constants

| Shared choice | Origin and rationale |
|---|---|
| SHA2 function family | The submission's SHA2 simple variant uses SHA-256, MGF1 and HMAC, with compression-block alignment and truncated output (S81 §§7.2, 7.2.2). FIPS 205 §11.2.1 defines the selected instantiation for `n=16`. `Hmsg` expands a SHA-256-based transcript via MGF1 to `m` bytes, `PRFmsg` truncates HMAC-SHA-256 to `n`, and `PRF`, `F`, `H` and `T_l` truncate SHA-256 to `n`. The latter four share a 64-byte prefix with the 16-byte public seed and 48 zero bytes. The submission explains precomputing this prefix and omitting the simple variant's per-call bitmask, and describes the accompanying random-oracle assumption. The comparative selection rule used when standardizing these variants remains open. |
| Underlying fixed constants | FIPS 180-4 §§4.2.2 and 5.3.3 specifies the SHA-256 round and initialization words using the first 32 fractional bits of the cube roots of the first 64 primes and square roots of the first eight primes, respectively. FIPS 198-1 §3 assigns HMAC's `0x36` and `0x5c` repeated-byte pads. RFC 8017 Appendix B.2.1 defines MGF1's four-byte big-endian counter starting at zero. The assignments and their use are public. A historical rationale for the exact HMAC pad bytes and the choice of MGF1 counter width was not established in this trace. |
| Address formatting and type values | S81 §§2.7.3 and 7.2.2 describe positional address domains and compressed SHA2 addresses. FIPS 205 §4.2, footnote 5, and §11.2 specify the 32-byte big-endian layout and the 22-byte SHA2 encoding (`1+8+1+12` bytes), the seven role codes 0–6 and zeroed type-specific fields on type change. The stated purposes include distinct inputs for the per-leaf PRF and separating target domains for hashing. The exact numeric ordering and layout assignments are specified conventions. No independent reconstruction of their historical selection was established. |
| External Pure message framing | FIPS 205 §§9–10 assigns a leading 0 for Pure and a leading 1 for prehash, followed by a one-byte context length that permits at most 255 bytes. This separates the two signing modes. Algorithm 19 uses the public seed as `opt_rand` in deterministic mode and additional `n`-byte randomness otherwise. The choice of these exact domain-byte assignments is specified. No earlier selection rationale for the numeric codes was established. |

The examined construction uses public per-key values, documented hash operations and no global secret setup input. The incompletely justified parameter choices are relevant to malicious parameter selection (T4). Published formulas, exact source pins and separate local implementations make changes to the constants or implementation observable. They do not settle the claimed security, a concealed design weakness or the impact of a future rule that depends on a single certifier or implementation. Local key generation and verification give no technical role to a certifier in these tests. Any such dependency in a deployment would need its own evaluation for censorship and regulatory capture. [C227–C228, C236](CLAIMS.md#r04-follow-up-adr-0002)

## U9: ACVP vector redistribution

The six S18–S23 artifacts at the pinned commit have the same six top-level fields, with no license field. The repository-level license endpoint returned 404. S24 explicitly grants permissions for NIST-developed software. S83 separately describes use of non-SRD data created by NIST employees and the possibility of third-party rights and applicable notices. The examined sources give no artifact-specific statement establishing that all six generated JSON files are covered, their data classification, or the notice to carry on redistribution. U9 retains fetch-only use and needs an explicit primary-source confirmation covering the six files and the applicable terms. [C229](CLAIMS.md#r04-follow-up-adr-0002)

## Node cost and self-custody

S40 gives a 4,000,000 WU block limit and a witness weight of one per serialized witness byte. With R04's single-leaf fixture, the complete input witness contributes 7,897 WU or 17,129 WU under that accounting. This contribution excludes the transaction's non-witness bytes, marker and flag, and other block costs. Each extra input carrying this shape adds the respective raw witness bytes to any peer transfer or retained block data that includes that input. The counts below divide the entire block weight by those witness sizes and assume one check per input. They are ceilings from witness weight alone, and the R04 placeholder script does not define a spend under current rules. [C230–C231](CLAIMS.md#r04-follow-up-adr-0002)

| R04 fixture | Witness bytes/input | Verify median (observed min–max), ms | Witness-only inputs / block | Projected serial verify time at that count |
|---|---:|---:|---:|---:|
| SHA2-128s | 7,897 | 0.490288 (0.482709–0.498464) | 506 | 0.248086 s |
| SHA2-128f | 17,129 | 1.656128 (1.612753–1.703890) | 233 | 0.385878 s |

The time column multiplies the witness-only count by the median of 11 warm slhdsa-c calls on the R04 i7-10875H laptop. It is a projection from one valid input per set, with adapter overhead. Worst-case block time, rejected inputs, transaction parsing and hashing, validation caches, parallel verification, memory, relay overhead, pruning, disk and initial sync require actual regtest measurements on ordinary hardware. The two fixture sizes influence the recurring bandwidth and disk work of full nodes as well as the holder's transaction weight when competing for block space. If those costs price some holders out of validating or transacting directly, they can undermine self-custody and censorship resistance. [R04 raw timing samples](../benchmarks/r04-slh-dsa-raw.txt)

Both signing and verification ran locally. A holder's ability to recover and spend alone also depends on the wallet and spend rules. An integration would need to test recovery and signing without a service, permissionless validation without a control point or allowlist, and whether fees or relay and mining policies lead to differential treatment of coins using different spend paths. The fixture provides no integration evidence on these questions. [C232](CLAIMS.md#r04-follow-up-adr-0002)

The treatment of unmigrated coins without holder consent remains an open policy question. Draft BIP 361 argues that restricting legacy spends could prevent theft from outputs exposed to a sufficiently capable quantum attacker. The same draft leaves rescue coverage uncertain. S41 records the concern that holders whose funds are timelocked beyond a cutoff would lose ordinary access. Neither the witness sizes nor the signature tests resolve whether a holder can recover without consent restrictions, or justify imposing a freeze or confiscation. [S02 and S41](SOURCES.md) · [C233](CLAIMS.md#r04-follow-up-adr-0002)

## Portability and review

The Debian 12.15 container used CPython 3.12.16, GCC 12.2.0 and glibc 2.36. The original run used Ubuntu 24.04.5, CPython 3.12.3, GCC 13.3.0 and glibc 2.39. The Debian run rebuilt both pinned C libraries, reproduced 76 cases per implementation and killed 25 of 25 targeted mutants. Both logs exactly matched the corresponding Git blobs from `2eebee6`. This adds a userspace, compiler and libc version on the same x86-64 workstation and WSL2 kernel. Other machines, architectures, operating-system kernels, and non-glibc builds remain open. No portable timing comparison was run. [C234–C235](CLAIMS.md#r04-follow-up-adr-0002)

The reproducibility results cover only the named inputs and environments. A different provider and model family must review the PR. Independent human expert review under G2/G5 remains required before any security claim or upstream step. [Security gates](../security/README.md)

## Reproduction and raw evidence

Run from the repository root in Bash with Python 3, Docker and the existing R04 prerequisites. The Windows run used WSL2 and Docker's `default` context. The preparation and download steps retrieve public inputs. All container builds and tests run with networking disabled. The image and libraries are pinned by S84 and S16–S17. Downloaded inputs, generated libraries and working logs stay in ignored `build/`.

### Input verification and Debian build

```bash
set -euo pipefail
work=build/r04-followup
mkdir -p "$work"
botan=bc4dc9602d9d919e1336ee119fb68bdd43577082
timeout 570 python3 cryptography/slh_dsa_baseline/prepare.py fetch
curl -fLsS --max-time 50 -o "$work/fips205.pdf" \
    https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf
curl -fLsS --max-time 50 -o "$work/sphincs-r3.pdf" \
    https://sphincs.org/data/sphincs+-round3-specification.pdf
curl -fLsS --max-time 50 -o "$work/sphincs-r31.pdf" \
    https://sphincs.org/data/sphincs+-r3.1-specification.pdf
curl -fLsS --max-time 60 -o "$work/botan.tar.gz" \
    "https://codeload.github.com/randombit/botan/tar.gz/$botan"
curl -fLsS --max-time 45 -o "$work/botan.vec" \
    "https://raw.githubusercontent.com/randombit/botan/$botan/src/tests/data/pubkey/slh_dsa.vec"
sha256sum -c <<'PINS'
8ef34228276f3386d23cb0da8c14592b8cfb0db3358016bba64df7a004f8d13d  build/r04-followup/fips205.pdf
540968e4d58cb582d5f85636beed7a10894622ed8b99a7a863f85996869743c6  build/r04-followup/sphincs-r3.pdf
1169896fff4160e7a294162b8a3e061ffdf1888f3925f5614532c28bd3473c4a  build/r04-followup/sphincs-r31.pdf
7d727e956a725cd845c20a9305270bfaa6d6080ac1cf2ae981b277945d23be8c  build/r04-followup/botan.tar.gz
76c633616aeb866ff677045158d98eb87b29fc5bc1f2da019982388d4d8197e8  build/r04-followup/botan.vec
PINS

image=python@sha256:d1f53c761efb83cc3c238a8ee02e85384c7482f2b282fcbc817e5a38e3d55cd7
timeout 120 docker --context default pull --platform linux/amd64 "$image"
container=(docker --context default run --rm --pull never --network none
           --platform linux/amd64)
timeout 585 "${container[@]}" -v "$PWD:/bqr" -w /bqr "$image" \
    timeout 560 python3 cryptography/slh_dsa_baseline/prepare.py build --jobs 10
timeout 300 "${container[@]}" -v "$PWD:/bqr:ro" -w /bqr -e PYTHONPATH=cryptography \
    "$image" timeout 280 python3 -m slh_dsa_baseline.reproduce | tee "$work/acvp-debian.txt"
timeout 140 "${container[@]}" -v "$PWD:/bqr:ro" -w /bqr -e PYTHONPATH=cryptography \
    "$image" timeout 120 python3 -m slh_dsa_baseline.mutations | tee "$work/mutations-debian.txt"
sha256sum "$work/acvp-debian.txt" "$work/mutations-debian.txt"
```

The build, KAT and mutation commands exited 0. The raw logs from Debian equal the original Git blobs at `2eebee6`, as checked with `subprocess.check_output(["git", "show", f"2eebee6:benchmarks/{baseline}"])` and direct byte comparison on the Git host.

```text
cc -std=c99 -O3 -fPIC -shared sha2_256.c sha2_512.c sha3_api.c sha3_f1600.c slh_dsa.c slh_prehash.c slh_sha2.c slh_shake.c -o libslhdsa.so
Built libslhdsa.so and libcrypto.so.3
ACVP cases passed per implementation: 76
Unit mutants killed: 13/13
Native input mutants killed: 12/12
Mutation score: 25/25
acvp-debian.txt equals 2eebee6:benchmarks/r04-slh-dsa-vectors.txt sha256=22f8e4221470e4e0f4c3234ebfb185348bbaedc9b8ddfb628455d79ab061cbe2
mutations-debian.txt equals 2eebee6:benchmarks/r04-slh-dsa-mutations.txt sha256=8083e40d1f43c3c91da3f9390a121f023dff2bbf7c962008a75f35bdacd49ecf
```

[Complete vector log](../benchmarks/r04-slh-dsa-vectors.txt) · [Complete mutation log](../benchmarks/r04-slh-dsa-mutations.txt)

### Fresh vectors and published SHA2 known answers

Save the following as `build/r04-followup/vectors.sh` and run it using the pinned container and the libraries built above. The command exited 0.

```bash
#!/usr/bin/env bash
set -euo pipefail
PYTHONPATH=cryptography python3 - <<'PY'
from hashlib import sha256
from pathlib import Path

from slh_dsa_baseline.adapter import Reference, SIGNATURE_SIZES, verify
from slh_dsa_baseline.openssl import OpenSSL

work = Path('build/r04')
backends = (Reference(work / 'libslhdsa.so'), OpenSSL(work / 'libcrypto.so.3'))
seeds = tuple(bytes(range(start, start + 16)) for start in (0, 16, 32))
message = b'BQR R04 follow-up\x00'
context = b'R04 follow-up\x00'
print(f'OpenSSL={backends[1].version}')
print('fresh seeds=' + b''.join(seeds).hex())
print(f'fresh message={message.hex()} context={context.hex()}')
for parameter, signature_size in SIGNATURE_SIZES.items():
    keys = [backend.keygen(parameter, *seeds) for backend in backends]
    assert keys[0] == keys[1], f'{parameter} fresh keys differ'
    pk, sk = keys[0]
    print(f'{parameter} fresh keys bytes={len(pk)}/{len(sk)} '
          f'pk_sha256={sha256(pk).hexdigest()} sk_sha256={sha256(sk).hexdigest()}')
    for randomness in (None, bytes(range(48, 64))):
        signatures = [backend.sign(parameter, sk, message, context, randomness)
                      for backend in backends]
        signature = signatures[0]
        assert len(signature) == signature_size and signature == signatures[1]
        altered = bytes([signature[0] ^ 1]) + signature[1:]
        for backend in backends:
            assert verify(backend, parameter, pk, message, signature, context)
            assert not verify(backend, parameter, pk, message, altered, context)
        option = 'deterministic' if randomness is None else randomness.hex()
        print(f'{parameter} fresh option={option} bytes={len(signature)} '
              f'sig_sha256={sha256(signature).hexdigest()} verify=2/2 reject=2/2')

fixture = Path('build/r04-followup/botan.vec').read_bytes()
assert sha256(fixture).hexdigest() == '76c633616aeb866ff677045158d98eb87b29fc5bc1f2da019982388d4d8197e8'
seen = set()
for block in fixture.decode('ascii').split('\n\n'):
    fields = dict(line.split(' = ', 1) for line in block.splitlines() if ' = ' in line)
    parameter = fields.get('SphincsParameterSet')
    if parameter not in SIGNATURE_SIZES:
        continue
    pk, sk, message = (bytes.fromhex(fields[field]) for field in ('pk', 'sk', 'msg'))
    seeds = tuple(sk[offset:offset + 16] for offset in (0, 16, 32))
    signatures = []
    for backend in backends:
        assert backend.keygen(parameter, *seeds) == (pk, sk)
        signature = backend.sign(parameter, sk, message, b'', None)
        assert sha256(signature).digest() == bytes.fromhex(fields['HashSigDet'])
        assert verify(backend, parameter, pk, message, signature)
        signatures.append(signature)
    assert len(signatures[0]) == SIGNATURE_SIZES[parameter] and signatures[0] == signatures[1]
    print(f'{parameter} Botan keys=2/2 bytes={len(signatures[0])} '
          f'sig_sha256={sha256(signatures[0]).hexdigest()} verify=2/2')
    assert parameter not in seen
    seen.add(parameter)
assert seen == set(SIGNATURE_SIZES)
PY
```

```bash
timeout 150 "${container[@]}" -v "$PWD:/bqr:ro" -w /bqr "$image" \
    timeout 130 bash "$work/vectors.sh" | tee "$work/vectors.txt"
```

```text
OpenSSL=OpenSSL 3.5.6 7 Apr 2026
fresh seeds=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f
fresh message=4251522052303420666f6c6c6f772d757000 context=52303420666f6c6c6f772d757000
SLH-DSA-SHA2-128s fresh keys bytes=32/64 pk_sha256=9d5b69aa74c4939468bae5108568a4d0926f2532c96b0742eda0a7eff4c99c3e sk_sha256=c6222658caa895a591af74d9f8c85d160962d253a782edf95875bbb3acee0a07
SLH-DSA-SHA2-128s fresh option=deterministic bytes=7856 sig_sha256=3186eda030c71dadd21417f9dc85c3bc8954dc76eaa7adff625f64b644662a1e verify=2/2 reject=2/2
SLH-DSA-SHA2-128s fresh option=303132333435363738393a3b3c3d3e3f bytes=7856 sig_sha256=c85b82d216931b1e0e4c374fbf795633610972dd76ed4a714a45739544e2f860 verify=2/2 reject=2/2
SLH-DSA-SHA2-128f fresh keys bytes=32/64 pk_sha256=f577b74987c6313ffa546b8885ca8450c7f427c20f0d9b52d166264016b8beba sk_sha256=648556cbd42422219b8f112c3903b244f0e8825a075138dc3ed784cfff8be3b2
SLH-DSA-SHA2-128f fresh option=deterministic bytes=17088 sig_sha256=e4dc9609cd613de5f986f34ea460142e513d83dfc9350b63a22a3cbb3d5dd803 verify=2/2 reject=2/2
SLH-DSA-SHA2-128f fresh option=303132333435363738393a3b3c3d3e3f bytes=17088 sig_sha256=399aa5924075d08e18dc6268493027686475c22b8d37989c58427b095e773651 verify=2/2 reject=2/2
SLH-DSA-SHA2-128s Botan keys=2/2 bytes=7856 sig_sha256=34f54432d5af7acc187bb6221ed7ea6863a6eeddda016849c1ca8b7506251003 verify=2/2
SLH-DSA-SHA2-128f Botan keys=2/2 bytes=17088 sig_sha256=a19e2a5ae585ec140dc8c6910847c1e67ea2a96e6707e96f3f5646c23393ed1e verify=2/2
```

### Botan upstream check

Save the following as `build/r04-followup/botan.sh`. `--run-long-tests` is needed because the upstream suite skips small parameter sets by default.

```bash
#!/usr/bin/env bash
set -euo pipefail
printf '%s  %s\n' 7d727e956a725cd845c20a9305270bfaa6d6080ac1cf2ae981b277945d23be8c build/r04-followup/botan.tar.gz | sha256sum -c -
work=$(mktemp -d)
tar -xzf build/r04-followup/botan.tar.gz -C "$work" --strip-components=1
cd "$work"
python3 configure.py --minimized-build --enable-modules=slh_dsa_sha2,slh_dsa_shake,aes,sha2_32,sha3,system_rng --build-targets=static,tests
make -j4 libs tests > /bqr/build/r04-followup/botan-build.log 2>&1
./botan-test --run-long-tests slh_dsa
```

```bash
timeout 575 "${container[@]}" -v "$PWD:/bqr" -w /bqr "$image" \
    timeout 550 bash "$work/botan.sh" | tee "$work/botan-run.txt"
```

The build and test run exited 0. The final test output was:

```text
Testing Botan 3.15.0 (unreleased)
Properties:
  drbg_seed: 18EFB778090FC0F8
Running tests in multiple threads not enabled in this build
slh_dsa:
SLH-DSA ran 92 tests in 24.12 sec all ok
Tests complete ran 92 tests in 24.12 sec all tests ok
```

### Parameter and node-cost arithmetic

Save the following as `build/r04-followup/derive.py` and run `timeout 30 python3 build/r04-followup/derive.py` from the root. The source values are the two rows of S08 Table 2, the printed S81 Appendix A ranges, and the original R04 wall-clock samples. The command exited 0.

```python
import csv
from pathlib import Path
from statistics import median

raw = Path('benchmarks/r04-slh-dsa-raw.txt').read_text().splitlines()
rows = list(csv.DictReader(raw[raw.index('parameter,operation,repetition,elapsed_ns'):]))
for label, n, h, d, a, k, lg_w in (
    ('128s', 16, 63, 7, 12, 14, 4),
    ('128f', 16, 66, 22, 6, 33, 4),
):
    xmss_height, remainder = divmod(h, d)
    assert remainder == 0
    w = 1 << lg_w
    len1 = (8 * n + lg_w - 1) // lg_w
    len2 = ((len1 * (w - 1)).bit_length() - 1) // lg_w + 1
    digest = sum((bits + 7) // 8 for bits in (k * a, h - xmss_height, xmss_height))
    sig = n * (1 + k * (a + 1) + h + d * (len1 + len2))
    print(f'{label} h_prime={xmss_height} t={1 << a} w={w} len1={len1} len2={len2} '
          f'm={digest} pk={2 * n} sk={4 * n} sig={sig}')
    excluded = [name for name, admitted in (('h', h in range(35, 74, 2)),
                ('k', k in range(30, 32))) if not admitted]
    print(f'{label} Appendix A excludes {", ".join(excluded)}')
    witness = 1 + 3 + sig + (1 + 2 * n) + 2 + 2
    samples = [int(row['elapsed_ns']) for row in rows
               if row['parameter'] == f'SLH-DSA-SHA2-{label}' and row['operation'] == 'verify']
    count = 4_000_000 // witness
    middle = int(median(samples))
    print(f'{label} witness_bytes={witness} samples={len(samples)} '
          f'verify_ns_min_median_max={min(samples)}/{middle}/{max(samples)} '
          f'witness_only_inputs={count} witness_only_total_bytes={count * witness} '
          f'serial_median_projection_ns={count * middle}')
```

```text
128s h_prime=9 t=4096 w=16 len1=32 len2=3 m=30 pk=32 sk=64 sig=7856
128s Appendix A excludes k
128s witness_bytes=7897 samples=11 verify_ns_min_median_max=482709/490288/498464 witness_only_inputs=506 witness_only_total_bytes=3995882 serial_median_projection_ns=248085728
128f h_prime=3 t=64 w=16 len1=32 len2=3 m=34 pk=32 sk=64 sig=17088
128f Appendix A excludes h, k
128f witness_bytes=17129 samples=11 verify_ns_min_median_max=1612753/1656128/1703890 witness_only_inputs=233 witness_only_total_bytes=3991057 serial_median_projection_ns=385877824
```

### ACVP license check

The checked paths are the six hash-pinned files fetched by R04. The license endpoint diagnostic is evidence of the response and supplies no legal conclusion.

```bash
gh api 'repos/usnistgov/ACVP-Server/license?ref=c719d09ba78c58c8a2083f0967c23fafb2e088bc' --jq .license.spdx_id
python3 - <<'PY'
import json
from pathlib import Path

for path in sorted(Path("build/r04").glob("*.json")):
    document = json.loads(path.read_bytes())
    print(path.name, sorted(document))
PY
```

```text
gh: Not Found (HTTP 404)
keyGen-expectedResults.json ['algorithm', 'isSample', 'mode', 'revision', 'testGroups', 'vsId']
keyGen-prompt.json ['algorithm', 'isSample', 'mode', 'revision', 'testGroups', 'vsId']
sigGen-expectedResults.json ['algorithm', 'isSample', 'mode', 'revision', 'testGroups', 'vsId']
sigGen-prompt.json ['algorithm', 'isSample', 'mode', 'revision', 'testGroups', 'vsId']
sigVer-expectedResults.json ['algorithm', 'isSample', 'mode', 'revision', 'testGroups', 'vsId']
sigVer-prompt.json ['algorithm', 'isSample', 'mode', 'revision', 'testGroups', 'vsId']
```
