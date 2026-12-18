# Experimental regtest specification: P2MR spends with post-quantum signatures (v0)

**Tracking:** [issue #37](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/37), build track step (b), input to R09 and R10. **Scope boundary:** [ADR 0003](../docs/decisions/0003-regtest-prototype-scope.md) (accepted) and [ADR 0002](../docs/decisions/0002-verification-first.md). **Mechanism comparison:** [research/P2MR-PQ-mechanisms.md](../research/P2MR-PQ-mechanisms.md). **Vectors:** [vectors/p2mr-pq-regtest-v0.json](vectors/p2mr-pq-regtest-v0.json). **Code:** [p2mr_pq_exp/](p2mr_pq_exp/).

> **Regtest and synthetic data only.** This is not a consensus proposal, not a choice of primitive or security level, and not a security claim. No leaf version, suite identifier or tag here is assigned by anyone. **On any node that does not enforce these rules, outputs built this way are not protected:** under BIP 360 an unknown leaf version succeeds without any signature (`S65` line 239), and Bitcoin Core 29.0, which has no P2MR rules, accepts any spend of an unknown witness program at consensus level (`S40` `src/script/interpreter.cpp` lines 1948–1954). No node was modified or run for this document. No independent human expert review has taken place.

## 0. Labels

- **[F-text]** verified fact read from a pinned source; not executed in a node.
- **[F-exec]** verified by executing code in this repository (the offline checker and the pinned SLH-DSA libraries). Never a Bitcoin Core interpreter or regtest result.
- **[D]** design choice made for this experiment. It is a **hypothesis**: it has not been validated in a node or reviewed by a human expert.
- **[Q]** open question. Unknown is not a pass.

A rule marked [D] is normative for the experiment only.

## 1. Two encodings kept for prototyping

| Name | Leaf version | Signature placement | Role |
|---|---|---|---|
| **E1** | `0xfa` | one witness stack element of the full signature length | implemented **first** (§11) |
| **E2** | `0xfc` | consecutive elements of at most 520 bytes | kept as a comparator for benchmarks |

Both are **[D]**. Under both, the leaf script is data, **not** Bitcoin Script: no opcode is executed and the signature never reaches a general-purpose Script stack. Every other mechanism in the comparison is not specified here.

## 2. Constants and their origin

| Constant | Value | Who chose it and why | Status |
|---|---|---|---|
| Output prefix | `52 20` (`OP_2`, push 32) | BIP 360 draft (`S65`) | **[F-text]** |
| Tags `TapLeaf`, `TapBranch`, control block `1 + 32m`, `m ≤ 128`, odd control byte | — | BIP 341 / BIP 360 drafts (`S100`, `S65`) | **[F-text]** |
| Leaf versions `0xfa`, `0xfc` | 250, 252 | This experiment. Arbitrary picks among the even values BIP 341 recommends (`S100` line 70), avoiding `0xc2` and `0xc4` which appear in pinned discussions and drafts (`S122`, `S64`). No further justification | **[D]**, unjustified beyond that; collisions with unpinned proposals were not checked |
| Suite identifiers `0x01`, `0x02` | SLH-DSA-SHA2-128s, -128f | This experiment; arbitrary counters | **[D]**, arbitrary |
| Signature sizes 7,856 / 17,088; public key 32 | — | FIPS 205 (`S08`), reproduced locally (`C100`). Parameter provenance gaps remain open (`C226`, `C228`) | **[F-exec]** for the lengths; provenance **[Q]** |
| Chunk size | 520 | BIP 342 element limit (`S101` line 132) | **[F-text]** for the limit; its reuse is **[D]** |
| Sighash tag | ASCII `BQR/regtest-experimental/P2MR-PQ/sighash/v0` | This experiment; a descriptive label for domain separation | **[D]** |
| SLH-DSA context string | empty | As in the R04 baseline (external Pure mode). Domain separation is done by the sighash tag | **[D]** |

No constant was chosen with hidden structure in mind; all are short labels or small integers that anyone can change. None comes from a trusted setup, certifier or closed component. **[D]**

## 3. Output format

`scriptPubKey = 52 20 <merkle_root (32)>` (34 bytes). **[F-text]** (`S65`)

Address encoding is not part of this experiment; vectors carry raw `scriptPubKey` bytes. **[D]**

## 4. Leaf and commitment

```text
leaf_script (33 bytes) = suite_id (1) || public_key (32)                                            [D]
tapleaf_hash  = TaggedHash("TapLeaf",  leaf_version || compact_size(len(leaf_script)) || leaf_script)  [F-text]
merkle_root   = BIP 360 path evaluation with TaggedHash("TapBranch", min || max)                    [F-text]
control_block = (leaf_version | 1) || sibling_1 .. sibling_m,  0 <= m <= 128                        [F-text]
```

For valid E1 and E2 leaves, `len(leaf_script) = 33`, so `compact_size(len(leaf_script))` is `compact_size(33)` (`0x21`); keeping the general length encoding matches §6 R6 (which runs before R8 enforces 33 bytes) and BIP 341 / BIP 360 (`S65`, `S204`). `public_key` is the FIPS 205 public key `PK.seed || PK.root`. The suite identifier is inside the committed leaf, so a spender cannot change the parameter set. **[D]**

## 5. Witness layout

The witness stack is listed bottom to top, serialized as `compact_size(count) || (compact_size(len) || bytes)*` with the usual transaction witness encoding. `scriptSig` is empty, as for any native witness program; this existing rule is not exercised by the vectors. **[D]**

```text
E1:  [ signature (N) ] [ leaf_script (33) ] [ control_block (1+32m) ]
E2:  [ chunk_1 (520) ] ... [ chunk_{n-1} (520) ] [ chunk_n (N - 520(n-1)) ] [ leaf_script ] [ control_block ]
     signature = chunk_1 || ... || chunk_n,  n = ceil(N / 520)
```

| Suite | N | E2 elements | Last element | E1 witness, m = 0 | E2 witness, m = 0 | E2 − E1 |
|---|---:|---:|---:|---:|---:|---:|
| `0x01` (128s) | 7,856 | 16 | 56 | 7,896 | 7,939 | +43 |
| `0x02` (128f) | 17,088 | 33 | 448 | 17,128 | 17,224 | +96 |

E1 arithmetic for 128s: `1 (count) + 3 + 7,856 + 1 + 33 + 1 + 1 = 7,896`; for 128f: `1 + 3 + 17,088 + 1 + 33 + 1 + 1 = 17,128`. Relative to E1, E2 adds one 3-byte length for each extra 520-byte element, plus a 1-byte length for the 56-byte tail of 128s (`14 × 3 + 1 = +43`, total `7,939`) or a 3-byte length for the 448-byte tail of 128f (`31 × 3 + 3 = +96`, total `17,224`, since `448 ≥ 253`). Each extra Merkle level adds 32 bytes. **[F-exec]** (the generator records these lengths; the differences match `C268`)

These sizes differ by one byte from the `C103` fixture (7,897 / 17,129), which has a different script.

## 6. Validation rules

Apply in this order and stop at the first failure. The result is **accept**, **reject** (with the rule) or **outside-spec**. Outside-spec is **not** acceptance: other rules govern the input and this specification says nothing about its validity. **[D]**

| Rule | Condition | Result if violated |
|---|---|---|
| **R1** | The witness stack parses: minimal CompactSize values, every length within the remaining bytes, no byte after the last item | reject |
| **R2** | Spent `scriptPubKey` is exactly `52 20 <32 bytes>` | outside-spec |
| **R3** | At least two items; not exactly two items with the last starting `0x50` (`S65` lines 224–225) | reject |
| | *Then, if there are at least three items and the last starts `0x50`, remove it as the annex (`S65` line 226). Pop the control block, then the leaf script.* | |
| **R4** | Control block length is `1 + 32m`, `0 ≤ m ≤ 128` | reject |
| **R5** | Low bit of the control byte is 1 | reject |
| **R6** | The computed Merkle root equals the 32-byte witness program | reject |
| **D** | `leaf_version = c[0] & 0xfe` is `0xfa` or `0xfc` | outside-spec |
| **R7** | No annex | reject |
| **R8** | Leaf script is exactly 33 bytes | reject |
| **R9** | `suite_id` is `0x01` or `0x02` | reject |
| **R10** | Number of remaining items is 1 (E1) or `n` (E2) | reject |
| **R11** | Item lengths are `[N]` (E1) or `[520, …, 520, N − 520(n−1)]` (E2) | reject |
| **R12** | `SLH-DSA.Verify(public_key, sighash, signature, ctx = empty)` succeeds (FIPS 205 external Pure) | reject |

R1 corresponds to transaction deserialization that already exists (`S40` `src/serialize.h` lines 340–363 rejects non-minimal CompactSize) **[F-text]**. R3–R6 are the BIP 360 draft rules **[F-text]**. R7–R12 are this experiment **[D]**.

Consequences of the choices, all **[D]**:

- Unknown suite identifiers fail closed. A new suite needs a new leaf version.
- The annex is rejected, because BIP 341 leaves its meaning undefined.
- Empty leaf scripts: `bitcoin/bips#2387` (`S204`) updates BIP 360's Python reference helper `p2mr.py` so `tapleaf_hash` accepts an empty leaf script (`compact_size(0) = 0x00`) and `compute_control_block` enforces the 128-level depth limit on unspent sibling subtrees during tree construction. In this specification, `TapLeaf` hashing at R6 accepts an empty leaf script (so a `0xc0` empty leaf passes R6 and dispatches as `outside-spec` at D, matching `S204`), whereas E1 (`0xfa`) and E2 (`0xfc`) reject an empty leaf script at R8 because they require the 33-byte `suite_id || public_key` template. The sibling-subtree depth bound of `S204` is a construction-side check; spend validation only observes the revealed 32-byte sibling hashes along the spent path (`0 ≤ m ≤ 128`, R4).
- There is no optional or empty signature, no alternative branch and no ECC path inside E1 or E2. Other leaves of the same tree keep their own rules: an output is only as strong as its weakest committed leaf.

## 7. Sighash transcript

Only `SIGHASH_DEFAULT` behaviour exists: the signature has exactly `N` bytes, with no appended hash-type byte. **[D]**

```text
preimage (212 bytes) =
    00                     epoch                                   (BIP 341)
    00                     hash_type = SIGHASH_DEFAULT
    nVersion (4) || nLockTime (4)
    SHA256(all outpoints) (32)
    SHA256(all spent amounts) (32)
    SHA256(all spent scriptPubKeys, each with its length) (32)
    SHA256(all nSequence) (32)
    SHA256(all outputs) (32)
    02                     spend_type: ext_flag = 1, no annex
    input_index (4)
    tapleaf_hash (32)
    00                     key_version
    ffffffff               codesep_pos
sighash = TaggedHash("BQR/regtest-experimental/P2MR-PQ/sighash/v0", preimage)
```

All integers are little-endian: `nVersion` is serialized as 4-byte little-endian (`uint32_t version` in `S40`, Bitcoin Core ≥ v28, range `0 .. 2^32 − 1`; `int32_t nVersion` before v28; identical wire bytes for all `2^32` values), and the remaining integer fields are unsigned (`uint32` / `uint64`). **[D]** The preimage is byte-identical to the BIP 341 / BIP 342 message for a P2MR leaf (`S100`, `S101`, `S65` line 249); only the outer tag differs. `key_version` and `codesep_pos` are constants here and are kept so that the preimage stays comparable with BIP 342.

- The preimage construction, `TapLeaf` and `TapBranch` code reproduces the three `SIGHASH_DEFAULT`, no-annex cases of the BIP 360 vector file (preimage, leaf hash, root and `TapSighash` digest; excerpt in [tests/data](../tests/data/bip360-s65-excerpt.json)) and the `p2mr_empty_leaf_script` hashes of `bitcoin/bips#2387` (`S204`). **[F-exec]**
- Committed: version (including high-bit `uint32` values such as `4294967295` / `0xffffffff`), locktime, every outpoint (`txid` and `vout`), spent amount, spent script and sequence, every output, the input index and the leaf (so its version, suite and key). **[D]**, each with an invalid vector **[F-exec]**
- Not committed: witness data, sibling hashes (only the root, through the spent script) and any network or chain identifier. Network separation is **[Q]**, as for existing BIP 341 messages.

## 8. Parsing limits and resource bounds

| Quantity | Bound | Label |
|---|---|---|
| Witness items per input | E1: 3. E2: `n + 2` (18 or 35) | **[D]** |
| Largest element | E1: 17,088 bytes. E2: 520 bytes, except a control block of up to 4,097 bytes | **[D]** |
| Witness bytes per input | the `m = 0` size in §5 plus `32m`, plus 2 bytes when the control block length needs a 3-byte CompactSize (`m ≥ 8`); the largest is E2 128f with `m = 128`: 17,224 + 4,096 + 2 = 21,322 | **[D]** (arithmetic) |
| Signature verifications per input | exactly 1, reached only after all structural checks | **[D]** |
| Hashing per input outside verification | 1 `TapLeaf`, up to 128 `TapBranch`, one 212-byte sighash; the five transaction sub-hashes can be computed once per transaction | **[D]** |
| Script opcodes executed | none | **[D]** |

The message passed to SLH-DSA is always 32 bytes, so verification cost does not grow with transaction size. **[D]**

Upper bound on such inputs per block from weight alone (4,000,000 WU; each input has at least 41 non-witness bytes = 164 WU; header, outputs and coinbase ignored): E1 128s `⌊4,000,000 / 8,060⌋ = 496`, E1 128f `231`, E2 128s `493`, E2 128f `230`. Arithmetic only. **Worst-case block validation time, memory and bandwidth were not measured** (`C311`, `C332`). **[Q]**

A tapscript-style signature budget is not needed by this design, since each input allows exactly one verification whose weight is already far above the 50 WU per signature of BIP 342. Block-level pricing is left to R09. **[Q]**

## 9. Malleability

- A third party cannot add, remove or re-split items without failing R7, R10 or R11, and cannot re-encode lengths without failing R1. **[D]**, with invalid vectors **[F-exec]**
- `txid` excludes the witness; `wtxid` includes it (`S40`, `C161`). **[F-text]**
- A signer can produce many different valid signatures for one message (randomized signing), which changes `wtxid`. **[F-text]** (`S08`); the vectors use deterministic signing only.
- Whether a third party can turn one valid SLH-DSA signature into another for the same message (strong unforgeability) is not established here. **[Q]**
- Committing the same key under two leaf versions or two trees does not allow signature reuse: the digest differs. **[F-exec]**

## 10. Wallet and PSBT

- A finalized witness is an ordinary witness stack and fits `PSBT_IN_FINAL_SCRIPTWITNESS` (`S180` line 232). **[F-text]**, not tested with any PSBT software.
- `PSBT_IN_TAP_SCRIPT_SIG` holds a 64- or 65-byte Schnorr signature (`S181` lines 57–61), and BIP 174 says the proprietary type is not to be used by public specifications (`S180` line 383). This document therefore defines **no** PSBT field for partial post-quantum signatures or leaf data. **[F-text]** / **[Q]**
- The BIP 371 taproot fields assume the `33 + 32m` control block; P2MR uses `1 + 32m`. **[F-text]** Field reuse is **[Q]**.
- No descriptor, address, derivation or backup format is defined. No non-hardened public derivation is known for these keys (`C12`). **[Q]**
- Signing is stateless: restoring a backup cannot reuse one-time state (`C18`, `C24`). **[D]**, per ADR 0003.
- The vector signatures come from two software libraries. Hardware signer memory and time are unmeasured. **[Q]**

## 11. Experimental choice for the first regtest implementation: E1

**Decision for the prototype (R10): implement E1 first, then E2 as a comparator.** This is an experimental ordering, not a consensus proposal and not a primitive choice. **[D]**

Reasons:

1. Smallest rule change: one witness-program rule set and one leaf dispatch, one verification call, no change to the Script interpreter, its 520-byte limit for `0xc0`, or any opcode. **[D]**
2. No large element reaches Script opcodes, so the duplication and scanning costs raised in `S122` do not arise inside this leaf. **[D]**, not measured
3. Fewer canonical-encoding rules than E2 and 43 or 96 fewer witness bytes per input at `m = 0`. **[F-exec]** for the bytes
4. It uses the existing leaf-version upgrade point of BIP 360. **[F-text]** (`S65` line 239)

Costs accepted: it needs an element larger than 520 bytes in a witness (within this leaf only), it offers no Script composition (no multisig, timelock or hash condition inside the leaf), and every new suite or policy needs a new leaf version.

Revisit if any of these occurs:

- R10 cannot enforce the large element without touching the limits that apply to other scripts;
- measurements (R09/R10, issue #38) show a relevant cost difference between E1 and E2, or a worst case that is too high on ordinary hardware;
- multisig, timelock or composition requirements show a fixed template is inadequate (then compare a new leaf version with full Script, or `OP_SUCCESSx`);
- a change in BIP 360, BIP 341 or BIP 342 alters the commitment or leaf-version rules;
- a review finds a flaw in the transcript or the rules;
- any ADR 0003 revisit trigger fires.

## 12. Test vectors

[vectors/p2mr-pq-regtest-v0.json](vectors/p2mr-pq-regtest-v0.json) holds 6 valid and 63 invalid cases: 60 expect `reject`, and 3 expect `outside-spec` (another witness version, leaf version `0xfe`, leaf version `0xc0`). Seeds are `SHA-256("bqr-p2mr-pq-regtest-v0/" + label)` truncated: public, synthetic, never to be used for funds. Every `txid` field in the JSON vector file is encoded in **wire / serialization byte order** (matching raw Bitcoin transactions and [rules.py](p2mr_pq_exp/rules.py)), **not** reversed Bitcoin RPC display byte order.

- A **valid** case gives the transaction with its spent outputs, the input index, the leaf script, control block, Merkle root, sighash, signature and the SHA-256 and length of the serialized witness stack. The witness is `signature` (E1) or its 520-byte pieces (E2), then leaf script and control block.
- An **invalid** case is a base case plus ordered operations (`ops`), the expected result and rule, and the SHA-256 of the resulting witness. `materialize()` in [vectors.py](p2mr_pq_exp/vectors.py) defines the operations.

Commands (Linux, after building the pinned R04 libraries with `prepare.py fetch` and `prepare.py build`):

```sh
export PYTHONPATH=protocol:cryptography
python3 -m p2mr_pq_exp.vectors generate --out /tmp/p2mr.json
cmp /tmp/p2mr.json protocol/vectors/p2mr-pq-regtest-v0.json
python3 -m p2mr_pq_exp.vectors check protocol/vectors/p2mr-pq-regtest-v0.json --backends reference,openssl
```

SHA-256 of the committed file: `86a12b1f7561e9c57f29cb7be6727926738f61faf958899091cd7b4547d3214c`.

**Executed on one x86-64 WSL2 host** **[F-exec]**: two `slhdsa-c` (`S16`) generations and one OpenSSL 3.5.6 (`S17`) generation were byte-identical, and each library gave 0 mismatches over all cases. The CI job `p2mr-pq-vectors` regenerates and checks with `slhdsa-c`; the OpenSSL cross-check stays local (long build). The offline unit tests check everything except signature cryptography, using the recorded tuples as an oracle.

The checker was written by the same agent as the specification. Agreement between them is not an independent implementation of the rules. **[Q]** until R10 or a second implementation consumes the vectors.

## 13. Open questions

- Strong unforgeability and multi-user security level (`C70`, `N12`). **[Q]**
- Network or chain domain separation. **[Q]**
- Multisig and threshold policies (`S68`, `C208`, `C271`). **[Q]**
- Hybrid ECC + post-quantum authorization: E1 and E2 have none. **[Q]**
- Relay policy: Core 29.0 applies `DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM` in standard script flags (`S40` `src/policy/policy.h` line 122) **[F-text]**; how the prototype relays or mines these spends is an R10 task. Policy limits such as TRUC sizes are unassessed (`S122`). **[Q]**
- Soft-fork compatibility: the rules only narrow what BIP 360 would accept for `0xfa` and `0xfc` **[D]**, but no compatibility is claimed before old and new node behaviour is executed.
- Treatment of unmigrated coins without holder consent stays open (`C180`, `C233`); see the [comparison](../research/P2MR-PQ-mechanisms.md). These rules add no freeze, burn or sunset. **[Q]**
