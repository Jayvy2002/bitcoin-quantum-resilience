# Claim register

Created in R01 on 2026-12-05 for claims extracted from S01–S08. Subsequent sections cite their own pinned sources and local evidence. Each claim is paraphrased and must be read against the pinned artifact at the stated location. Listing a claim here does not endorse it. [Source register](SOURCES.md)

## How to read this register

**Attribution** is always checked: each row was compared with the text of the pinned artifact. The **status** describes the content of the claim, not whether the source makes it.

| Status | Meaning in this register |
|---|---|
| verified | This project checked the claim itself against pinned normative text, by local arithmetic or by a reproduction under the documented conditions. The status applies to the specific claim and evidence. |
| conditional | The claim holds only under the stated assumptions, or it is an argument or design premise that has not been tested here. |
| disputed | Another pinned source, our recomputation or the same source contradicts the claim, or it has been superseded. |
| unknown | Not reproduced and not checked. Unknown is **not** a pass. Most size, performance and security figures are unknown until R04/R05/R06 reproduce them. |

**Confidence** is in the status assignment, not in the claim: high = checked against the exact pinned bytes or recomputed; medium = depends on reading prose or secondary reporting; low = depends on dynamic or unpinned material. The R01 rows were produced by one AI research agent. **No independent human review has taken place yet**, so no row counts as reviewed under the [security gates](../security/README.md).

Page numbers for PDFs are the printed page numbers. For mediawiki and markdown files, locations are section headings plus line numbers in the pinned file.

## S01 — BIP 360 (P2MR), commit `c597d68e`

| ID | Location | Claim | Status | Assumptions / basis | Conf. | Open objections |
|---|---|---|---|---|---|---|
| C01 | Abstract, lines 18–31 | P2MR protects only against *long-exposure* attacks on EC keys. It does not protect against *short-exposure* attacks, where a key revealed in the mempool is attacked before confirmation. That would need post-quantum signatures, which are left to a separate proposal. | conditional | Holds only if leaf scripts do not reveal EC public keys before spend, and if the tagged-hash Merkle commitment (SHA-256) stays secure against quantum attackers. | medium | The register entry for S01 already says P2MR "does not alone secure keys revealed at spend". Treat as a scoping statement, not a security result. |
| C02 | Specification → Address Format / ScriptPubKey, lines 200–230 | A P2MR output is SegWit version 2 with the 32-byte script-tree Merkle root as witness program (`OP_2 OP_PUSHBYTES_32 <hash>`), encoded as `bc1z…` with Bech32m. | conditional | Draft specification (Status: Draft, v0.12.1). This describes a proposal, not deployed consensus. | high | None for R01. Test vectors (§Test Vectors and Reference Code) are not reproduced. |
| C03 | Transaction Size and Fees, lines 270–310 (note at line 297) | A depth-1 P2MR witness is 135 bytes, 69 bytes larger than a P2TR key-path witness. For a leaf at depth m, the witness is **103 + 32·m bytes for m ≤ 7** and **105 + 32·m bytes for 8 ≤ m ≤ 128**: from m = 8 the control block (1 + 32·m ≥ 257 bytes) needs a 3-byte CompactSize length prefix instead of 1 byte. The BIP's heading "general case (103 + 32*m bytes)" and its "37 + 32 * m bytes larger" are therefore exact only for m ≤ 7; the BIP itself flags this in the note at line 297. A P2MR witness is 32 bytes smaller than the equivalent P2TR script-path witness, or 34 bytes smaller at m = 7 because of the compact-size boundary. | verified | Recomputed locally by serializing the witness length as `CompactSize(3) + (CompactSize(64)+64) + (CompactSize(34)+34) + (CompactSize(1+32m)+1+32m)` for every m from 0 to 128 (BIP 360 line 242 limits m to 0–128, so the prefix never exceeds 3 bytes): m=1 → 135 vs 66 (diff 69); m=7 → 327, saving 34; m=8 → 361, saving 32; m=128 → 4,201. The corrected formula matches for all 129 values. Assumes one 64-byte Schnorr signature and a 34-byte `<pk> OP_CHECKSIG` leaf. | high | This is arithmetic on the stated witness layout only. It is not a serializer test. **Correction (PR #16, fix round 1):** the first version of this row recorded 103 + 32·m as the general case. That gives 359 at m = 8, which is 2 bytes short of the 361 computed in the same log. |
| C04 | Compatibility with BIP 141, lines 266–268 | Nodes that do not recognize witness v2 treat P2MR outputs as anyone-can-spend but generally do not relay or mine such spends. | conditional | Depends on node relay policy and version. Not tested on regtest. | medium | Check in R10 at a pinned Bitcoin Core commit. |

## S02 — BIP 361 (migration and legacy signature sunset), commit `c597d68e`

| ID | Location | Claim | Status | Assumptions / basis | Conf. | Open objections |
|---|---|---|---|---|---|---|
| C05 | Abstract (line 26) and Specification table (lines 78–96) | Phase A (sends only from legacy to PQ scripts) starts 160,000 blocks (~3 years) after activation. Phase B (ECDSA/Schnorr spends restricted to a rescue protocol) starts 2 years after Phase A. The abstract's "five years after activation" agrees with the table. | verified | Internal consistency only: 160,000 × 600 s ≈ 3.04 years, plus 2 years ≈ 5 years. Assumes a 10-minute mean block interval. | high | Says nothing about whether the timeline is adequate. |
| C06 | Abstract line 26 | Phase B "prevent[s] theft of funds in quantum-vulnerable UTXOs" by means of a quantum-safe rescue protocol. | disputed | The rescue protocol is not specified (`Requires: TBD Post Quantum Signature BIP`). S07 reports an argument by Tadge Dryja: requiring "essential" secrets destroys some coins, while accepting "accidental" secrets lets some coins be stolen. See C35. | medium | It is unknown what fraction of coins any concrete rescue protocol could protect. R11 will look at this with synthetic data. |
| C07 | Rationale, line 136 | Any BIP-32 wallet with a hardened derivation step can prove knowledge of a parent xpriv. ZK-STARK rescue proofs "could be efficiently scaled". | conditional | Needs a hardened step in the key path. The cited research threads are not pinned (U7). | low | S07 notes that 2009–2011 P2PK outputs predate BIP 32 (2012), so they cannot satisfy a BIP-32-based rescue. Non-HD and non-hardened wallets are not covered. |

## S03 — Kudinov & Nick, ePrint 2025/2203, revision 2025-12-05

| ID | Location | Claim | Status | Assumptions / basis | Conf. | Open objections |
|---|---|---|---|---|---|---|
| C08 | Abstract, p.1 | The security of hash-based signatures relies only on hash-function assumptions similar to those Bitcoin already relies on. | conditional | Depends on the specific hash properties used (e.g., second-preimage, PRF and multi-target variants) and on the tightness of the reductions. | medium | The THREAT_MODEL's multi-target, whole-UTXO-set risk is not addressed by this sentence. |
| C09 | §13 Parameters (prose), p.35 | Lowering the maximum number of signatures from 2^64 to 2^30 shrinks the SPHINCS+ signature from about 7,856 to 3,888 bytes. For 2^40, the lowest suggested sizes are around 4,144 bytes. | unknown | Not reproduced. The 7,856-byte baseline matches S08 Table 2 (SLH-DSA-*-128s), see C36. | medium | Reproduce with the companion scripts (U2: unpinned, no licence) in R04/R05. |
| C10 | p.35 | Producing 2^40 signatures would take a single 4.5 GHz core about 55 years, using the optimized implementation of ref. [18]. | unknown | Recomputed implied rate ≈ 633 signatures/s. No benchmark run. | medium | Depends on implementation and parameter set. Rate limiting and manual approval are mitigations, not guarantees. |
| C11 | p.33 | Posting 2^64 SPHINCS+ signatures on chain would take "roughly 14.6 billion terabytes". Without a block size increase, 2^27 signatures of 3 KB would fill a year of blocks, and 200 years of blocks hold at most 2^35 signatures. | disputed (first figure only) | Recomputation: 2^64 × 7,856 B ≈ 1.45×10^23 B ≈ 145 billion TB (10^12 B). The stated 14.6 billion TB matches ≈ 792 B per signature, not any SPHINCS+ size in the paper. The 2^27 and 2^35 statements are consistent as upper bounds (≈ 2^26.1 3-KB signatures per year at 4 MWU per block; 200 years ≈ 2^33.7). | medium | Hypothesis, not established: a unit or order-of-magnitude slip. The conclusion that 2^64 signatures can never reach the chain is unaffected. A human should check the PDF. |
| C12 | §14 Hierarchical Deterministic Wallets, p.40, and conclusion, p.45 | The authors did not find a way to do non-hardened (public-key-only) BIP-32-style derivation. Hardened, seed-based derivation is compatible. | unknown (negative result retained) | "Did not find" is not an impossibility proof. Footnote 9 rejects chameleon-hash patching because it enlarges keys and adds non-standard assumptions. | high | Watch-only and xpub workflows have no hash-based equivalent here. S07 (NAEST) proposes a partial alternative that is not compatible with SHRINCS stateful signatures (C34). |
| C13 | Conclusion, p.45 (argument in §12) | NIST security level 1 gives a sufficient margin for Bitcoin. | conditional | Rests on the §12 model of quantum attack cost (Toffoli counts, limits on parallelism). | low | This is a judgment, not a result. It must be checked against the system-wide security budget (R02). |
| C14 | Conclusion, p.45 | The verification cost per byte of the optimized parameter sets is competitive with Schnorr. | unknown | No benchmark reproduced. The paper itself lists performance benchmarks as an open question (p.45). | medium | R04/R06. |
| C15 | Conclusion, p.45 | The smallest ML-DSA parameter set needs about 3,732 bytes for pk + sig. | conditional | 1,312 + 2,420 = 3,732 matches ML-DSA-44 sizes from FIPS 204. S11 is not pinned, so this rests on an unpinned source. | medium | Pin S11 before relying on it. ML-DSA-44 is category 2, while the hash-based sets compared are category 1 (also noted in S04(b)). |

## S04 — SHRINCS first draft: (a) bitcoindev thread (Wayback capture `20261202231608`), (b) `SHRINCS.md` at `a3bd21dc`

The (a) rows cite message 1 of the thread. Every cited passage (the sizes 48, 548 and 5777 bytes, "2792 SHA256 compressions", "4x-16x faster", the "Drawbacks" state-reuse sentence, the "Status" list and the production disclaimer) was found in the pinned archive capture. See S04 in the [source register](SOURCES.md).

| ID | Location | Claim | Status | Assumptions / basis | Conf. | Open objections |
|---|---|---|---|---|---|---|
| C16 | (a) message 1 (conduition, Aug 26, 2026), "Features" | Public keys are 48 bytes. Stateful signatures are at least 548 bytes, and stateless fallback signatures are 5,777 bytes. Worst-case verification costs 2,792 SHA-256 compressions. | unknown | Not reproduced (R05). S07 independently quotes 548 and 5,777 bytes (C34). | medium | Parameters have changed since the first proposals ("New parameter sets"). Re-check against the pinned SHRINCS.md. |
| C17 | (a) message 1; (b) Abstract | SHRINCS targets NIST category 1: about 128-bit classical and 64-bit quantum security, relying only on (truncated) SHA-256. | disputed (as a proven level) | S07 summarizes the first security analysis as follows: proven security of 121.4–122.7 bits classical, a quantum guarantee that stops at about 2^58.0–2^59.2 hash computations, three unproven assumptions, and too little outside review. | medium | The stated *target* is not matched by the currently *proven* bound. The primary analysis is not pinned (U7). |
| C18 | (a) message 1, "Drawbacks" | If wallet software reuses a state counter on two different signatures under one key, anyone who saw both signatures can forge a new one. | conditional (adopted as conservative premise) | Authors' own statement, consistent with S05. Not demonstrated here. | high | Treat as true for wallet safety work (R07). Backup restore, cloning and concurrent signers are the main triggers. |
| C19 | (a) message 1, "Status" | The draft lacks test vectors, unit tests, a security proof and an optimized implementation. | disputed (superseded) | At the pinned commit `a3bd21dc`, the repo contains `test_vectors/` and `tests/` directories, and SHRINCS.md links a "work-in-progress security proof". Only their existence was checked, not their content or correctness. | high | R05 must reproduce the vectors from the pinned commit. |
| C20 | (a) message 1, disclaimer | "Do NOT use in production. SHRINCS is prototype cryptography, still in need of peer review." | disputed (conflicts with S05) | S05 (dated May 12, 2026) says "SHRINCS is already deployable in production: we have demonstrated it on Liquid." The S04 disclaimer is later (Aug 26, 2026). | high | This project follows the later and more conservative statement. No candidate is approved for real funds (README). |
| C21 | (a) message 1 | Per byte, SHRINCS verification is 4–16× faster than BIP-340 Schnorr, depending on SHA-256 hardware acceleration. | unknown | No benchmark reproduced. S05 gives a different figure ("more than 6× lower" per-byte cost) for its own toy proposal. | medium | R04/R06 benchmarks on stated hardware. |

## S05 — Blockstream blog, "OP_CHECKSHRINCS…" (dated May 12, 2026; Wayback capture `20260512150411`)

The rows were first read from a live snapshot taken on 2026-12-05. Every cited passage (the five sizes in C22, the throughput figures and transaction shape in C23, the dedicated-device and "state is public" text in C24, "one thousand signatures" and "about 3000 bytes" in C25, "Taproot v2" in C26, "already deployable in production" in C20 and "more than 6× lower" in C21) was then found in the pinned May 12 capture. See S05 in the [source register](SOURCES.md).

| ID | Location | Claim | Status | Assumptions / basis | Conf. | Open objections |
|---|---|---|---|---|---|---|
| C22 | "Optimizing the Fallback Path" | Stateless signature sizes go 7,872 → 5,792 (2^40 budget) → 5,060 (WOTS+C, PORS+FP) → 4,496 (5× signing time) → 3,896 bytes (≈1.5× Schnorr per-byte verification time). The steps are ≈26 %, 13 %, 11 % and 13 %. | verified (percentages only); sizes unknown | Recomputed: 26.4 %, 12.6 %, 11.1 %, 13.3 %, 50.5 % overall. | medium | The 7,872-byte SLH-DSA baseline differs from S08 Table 2 (7,856 bytes for *-128s) by 16 bytes, with no explanation in the post. Hypothesis: it counts extra framing. This is unverified. |
| C23 | "Standard Candidates", "SHRINCS" | Throughput: Schnorr 6.5 TPS, ML-DSA ≈ 0.5 TPS (level 3), SLH-DSA 0.36 TPS, SLH-DSA at 2^40 0.48 TPS, SHRINCS compact path up to 3 TPS (580-byte signatures). Assumes 2.27 inputs and 2.64 outputs per transaction (90-day average on 2026-03-30, per transactionfee.info). | unknown | Neither the throughput model nor the input data is pinned. | low | Note that 580 B here differs from the 548 B in S04 (later parameters). Use [benchmarks/weight_model.py](../benchmarks/weight_model.py) only as an illustration. |
| C24 | "SHRINCS" | Stateful signing is safe on a dedicated device that creates and keeps the state and never exports it. Restoring a desktop or mobile backup silently rolls the counter back. A software wallet can check that a signature does not reuse state, because the state is public. | conditional | Assumes the device has no faults that roll back state, no cloning, and a correct "load seed into new device" path that always falls back to stateless signing. | medium | Restore, concurrency and hardware-fault scenarios belong to R07. "Localized risk" is still risk to user funds. |
| C25 | "SHRIMPS" | A second compact path for backup devices, with a budget of 1,000 signatures, gives signatures of about 3,000 bytes. | unknown | No specification pinned. | low | — |
| C26 | "What's Next?" | Deployment is largely orthogonal to the choice of signature scheme: an opcode could ship via Taproot, a Taproot v2 or BIP 360 P2MR. | conditional | Requires script resource limits that allow PQ signatures. | medium | S07 reports that no current scheme except isogenies fits the 520-byte stack-element limit (C33). Integration therefore also needs a script-limit change. |

## S06 — Optech topic "Quantum resistance" (source at `4ab88bb0`)

| ID | Location | Claim | Status | Assumptions / basis | Conf. | Open objections |
|---|---|---|---|---|---|---|
| C27 | Body, first bullet | On an idealized quantum computer, Grover's algorithm reduces the second-preimage resistance of SHA-256 from 256 to 128 bits. | conditional | Idealized machine. The figure ignores the real costs of Grover's algorithm (circuit depth, poor parallelization), which S03 §12 discusses. | medium | — |
| C28 | Body, second bullet | ECDSA and Schnorr public keys are vulnerable to "a factorization attack using Shor's algorithm". | conditional | Requires a cryptographically relevant quantum computer. | medium | Wording objection: the relevant attack is Shor's algorithm for the elliptic-curve **discrete logarithm**, not factorization. The conclusion is unchanged. |
| C29 | Body, second bullet and closing paragraph | Most developers seem to prefer to delay upgrading until it is necessary. Quantum capability will probably grow gradually and be publicly trackable. | disputed (possibly outdated) | S07 (2026-12-04) reports nine developers making PQ signatures their top priority. The "gradual, publicly trackable" progression is an assumption and the page gives no evidence for it. | medium | The project's threat model must not rely on public advance warning. |

## S07 — Optech Newsletter #434 (2026-12-04, source at `4ab88bb0`)

All S07 rows are secondary reporting. The primary posts are not pinned (U7).

| ID | Location | Claim | Status | Assumptions / basis | Conf. | Open objections |
|---|---|---|---|---|---|---|
| C30 | News → "Joint statement on post-quantum signature prioritization" | Nine named developers, signing as individuals, made PQ signatures their top priority. They intend to draft proposals by the end of January 2027, covering a PQ signature scheme, its Script integration and at least one new output type. The statement mentions "the discoveries referred to by the US government on December 2nd". The signers say they know of no concrete attack and have no non-public information. | unknown | Secondary report of a Delving Bitcoin post (not pinned). This project has not identified or verified the government reference. | low | This project makes **no claim** that any classical or quantum attack on secp256k1 or SHA-256 exists. Planned proposals are not completed work. |
| C31 | News → census items (block 975,019) | Excluding P2TR, 6,942,209 BTC (34.5 % of 20,109,207 BTC unspent) sits in 47,351,492 outputs whose key or script is already onchain. The headline figure including P2TR is 35.6 %. | unknown (ratio verified) | 6,942,209 / 20,109,207 = 34.52 % (recomputed). The census itself was not reproduced, and this project uses no live chain data. | low | The exposure definition (P2TR handling, reused addresses) changes the figure. Do not freeze it (see note in SOURCES.md). |
| C32 | News → "SHRINCS security analysis" | First SHRINCS security analysis: proven security 121.4–122.7 bits classical; the quantum guarantee stops at about 2^58.0–2^59.2 hash computations. It rests on three unproven assumptions and has had too little outside review. A machine-checked proof is in progress. | unknown | Secondary summary of an unpinned analysis (U7). | low | This row is the basis for disputing C17. The three assumptions need to be listed (R05). |
| C33 | News → "Post-quantum signatures on the stack" | No available scheme except isogeny-based ones fits the 520-byte stack-element limit. A draft would raise the limit to 6 kB in a new tapscript version. Raising it creates a DoS concern: scripts could duplicate and hash large elements. | conditional | Consistent with S04 (smallest stateful SHRINCS signature is 548 B, which is more than 520 B). The draft BIP is "being rewritten". | medium | Resource-bound analysis belongs to R09/R10. |
| C34 | News → "NAEST…" | NAEST signatures are about 7,210 bytes. Jonas Nick's reply puts the SHRINCS stateless signature at 5,777 bytes and the stateful one at 548 bytes, and says NAEST features do not work alongside SHRINCS stateful signatures. | unknown | Cross-source consistency only: 5,777 and 548 match S04 (C16). | low | — |
| C35 | News → "Post-quantum recovery framework" (Dryja) | Recovery must choose between "essential" secrets, which destroy some coins, and "accidental" secrets, which let some coins be stolen. Accepting either kind is equivalent to accidental-only, and requiring both is equivalent to essential-only. Under accidental secrets, a 2-of-3 P2WSH becomes 1-of-3 against an attacker with a CRQC. | conditional | Argument as reported, not formalized. | medium | Basis for disputing C06. Relevant to R11. |

## S08 — FIPS 205 (SLH-DSA), published 2024-08-13

| ID | Location | Claim | Status | Assumptions / basis | Conf. | Open objections |
|---|---|---|---|---|---|---|
| C36 | §11, Table 2, p.43 | SLH-DSA-SHA2-128s / SHAKE-128s: n = 16, h = 63, d = 7, pk = 32 bytes, sig = 7,856 bytes, security category 1. (The 12 approved sets range from 7,856 to 49,856 signature bytes.) | verified | Read from the pinned standard. | high | Normative values only. Known-answer tests are R04. |
| C37 | §11, p.43 | The parameter sets were designed to meet their security categories for EUF-CMA when each key pair signs at most 2^64 messages. | verified (as the standard's design target) | Security itself is conditional on the hash-function assumptions. | high | — |
| C38 | §11, footnote 22, p.43 | At 10^10 signatures per second, signing 2^64 messages would take more than 58 years. | verified | Recomputed: 58.5 years. | high | — |
| C39 | §11, footnote 20, p.43 | SP 800-230 specifies additional approved parameter sets with a lower limit on the number of signatures. | unknown | SP 800-230 is not pinned (U7). Its status (draft or final) and its parameter sets were not checked. | medium | Relevant because reduced-budget sets could make the 2^40 / 2^30 options in S03/S05 standard-aligned. Pin before relying on it. |

## Negative results and inconsistencies retained

- **N1** The S03 live PDF could not be retrieved automatically (Cloudflare challenge). It was pinned through Wayback, and its SHA-1 matches every capture (U1).
- **N2** The S03 storage figure (14.6 billion TB for 2^64 signatures) does not reproduce from the paper's own signature sizes (C11).
- **N3** The S05 SLH-DSA baseline (7,872 B) differs from FIPS 205 Table 2 (7,856 B) by 16 B, with no explanation (C22).
- **N4** S03 authors found no non-hardened derivation for hash-based schemes (C12). This is an open problem, not a solved one.
- **N5** S04 ("do NOT use in production") and S05 ("already deployable in production") contradict each other (C20).
- **N6** The stated SHRINCS security target (NIST-I, ~64-bit quantum) exceeds the currently reported proven bound (~2^58–2^59 quantum) (C17, C32).
- **N7** S06 describes the Shor attack on EC keys as "factorization" (C28). This is a wording error that does not change the conclusion.
- **N8** The live S04(a) hash recorded at first (`6e535a08…`) did not reproduce on re-download, as the independent review of PR #16 found (U3). The live S05 hash (`a7148e5b…`) does reproduce, but not reliably. Each of the two independent reviews reported two matching downloads. In fix round 2, 1 of 9 downloads matched, and the other 8 gave three other digests (U4, "Live S05 measurements" in SOURCES.md). Fix round 1 wrongly said that the S05 hash does not reproduce and that the review confirmed this. Both sources are pinned to Wayback `id_` captures that re-download to identical bytes. The four S05 captures still have four different digests.

## Open questions (not answered by R01)

- What exactly are the three unproven assumptions in the SHRINCS analysis, and does any of them change the security budget (R02)?
- Are the S03 parameter tables reproducible from the companion scripts, and what licence applies to the scripts (U2)?
- Is SP 800-230 final, and do its parameter sets overlap with those discussed in S03/S05 (C39)?
- Did the S05 article body change between its Wayback captures in anything other than the cited passages? All cited passages appear in both the 2026-05-12 and 2026-11-15 captures, but no full text diff was made (U4).

## R04 — Stateless SLH-DSA baseline (S01, S08, S16–S24)

The implementation author observed these results on the documented local setup. Independent expert reproduction is pending. Commands, assumptions and raw evidence are in the [R04 report](R04-slh-dsa-baseline.md).

| ID | Location | Claim | Status | Assumptions / basis | Conf. | Open objections |
|---|---|---|---|---|---|---|
| C100 | S08 §11 Table 2 | SHA2-128s and SHA2-128f are category 1 sets with 32-byte public keys and signatures of 7,856 and 17,088 bytes, respectively. | verified | Normative parameter and length values corroborated by the R04 KATs. | high | Security and operational budgets remain separate questions. |
| C101 | S18–S23 and R04 vector log | For each selected set, 10 key-generation cases and 14 external Pure signing cases matched the pinned public keys, private keys and signatures byte for byte. The 14 external Pure verification cases matched their expected decisions. | verified | Both pinned implementations computed matching outputs. Eight malformed signatures were rejected by the shared adapter length check before either backend. | high | Scope excludes internal and prehash variants, other parameter sets, and certification. |
| C102 | R04 vector and mutation logs | Three signature-region bit flips and single-bit changes to the key, message and context were rejected for each set by both implementations. All 25 targeted source mutations were caught. | verified | Two official positive fixtures, bounded negative checks and the in-tree mutation runner v1. | high | This is a finite set of mutation operators. Independent review and broader fuzzing remain open. |
| C103 | S01 witness layout and R04 witness serialization | The depth-zero four-item fixture serializes to 7,897 bytes for SHA2-128s and 17,129 bytes for SHA2-128f. | verified | 41 bytes above the raw signature length, with a 32-byte key, one-byte script, one-byte control block and CompactSize prefixes. Add two transaction-wide bytes if accounting for the witness marker and flag. | high | The script is illustrative, and these sizes do not predict the final integration layout. |
| C104 | R04 raw benchmark log | The local run recorded 11 wall-clock samples for each key generation, signing and verification operation per set on slhdsa-c. | verified | One WSL2 host, fixed public benchmark seeds, deterministic signing and one warmup before each series. | high | Platform dependence, background load and input-dependent spread limit extrapolation. |
| C105 | S24 license notice and U9 | The redistribution license for S18–S23 is established. | unknown | The pinned README provides a notice for NIST-developed software, with no artifact-specific statement for the vector JSON. | low | Retain fetch-only use pending clarification. |


## R03 — Bitcoin Core cryptographic dependencies

“Verified” denotes static inspection at S40 or a source-reported position explicitly identified as such. The [R03 map](R03-bitcoin-core-dependencies.md) records exact anchors, assumptions and raw evidence. Independent review is pending.

| ID | Status | Evidence | Claim or open question |
|---|---|---|---|
| C160 | Verified | S40 `src/validation.cpp:2116,2163,2440,2701,4046,4267` | Header and commitment checks, then spent-output script checks, form distinct validation edges. |
| C161 | Verified | S40 `src/primitives/transaction.cpp:81,86` | SHA256d txids exclude witnesses, and witness hashes include witness serialization when present. |
| C162 | Verified | S40 `src/consensus/merkle.cpp:57,66,76`, `src/validation.cpp:3965,3998` | The header binds the txid tree. The coinbase output binds a separate witness tree and reserved value. |
| C163 | Verified | S40 `src/primitives/block.cpp:11`, `src/pow.cpp:140,161`, `src/node/blockstorage.cpp:228` | SHA256d header identity also supplies the value compared against the work target, and chainwork accumulates target-derived work. |
| C164 | Verified | S40 `src/script/sigcache.cpp:20,39,45`, `src/validation.cpp:2181,2690,4317`, `src/script/interpreter.cpp:361,1937` | SHA-256 participates in node-local verification caches; block weight, sigop and tapscript limits account for different resources. |
| C165 | Verified | S40 `src/script/interpreter.cpp:1958,2008,2043`, `src/addresstype.cpp:123,128` | P2PKH and P2SH add distinct HASH160 commitments to a key or redeem script, respectively. |
| C166 | Verified | S40 `src/script/interpreter.cpp:1873–1899` | P2WPKH reconstructs a HASH160-and-signature script; P2WSH binds a witness script by single SHA-256. |
| C167 | Verified | S40 `src/script/interpreter.cpp:1828–1939`, `src/pubkey.cpp:238–256` | Taproot key-path verification uses the output key. Script-path verification checks tagged hashes, a curve tweak and parity before leaf-specific execution. |
| C168 | Verified | S40 `src/script/interpreter.cpp:1021–1040` | The five hash opcodes dispatch to RIPEMD-160, SHA-1, SHA-256, HASH160 and SHA256d. |
| C169 | Verified | S40 `src/script/interpreter.cpp:320,346,1083,1104`, `src/pubkey.cpp:230,277` | Legacy and witness-v0 signature checks use secp256k1 ECDSA. Defined Taproot and tapscript key checks use secp256k1 Schnorr with a tagged SHA-256 challenge. |
| C170 | Verified | S40 `src/script/interpreter.cpp:1249,1568,1618–1632` | Legacy sighash uses SHA256d of a mode-dependent serialization, with a fixed result for the out-of-range SINGLE case. |
| C171 | Verified | S40 `src/script/interpreter.cpp:1398,1573–1615` | Witness-v0 sighash includes the current spent amount and uses SHA256d of a different transcript. |
| C172 | Verified | S40 `src/script/interpreter.cpp:1461,1478–1564` | Taproot sighash uses tagged SHA-256 with mode-dependent spent-output data, optional annex hash and the tapscript extension fields. |
| C173 | Hypothesis, conditional | C161–C172 | A feasible same-digest substitution within the relevant encoding can undermine the corresponding commitment or signature transcript. The required adversary capability varies with fixed or chosen inputs, hash mode and still-enforced predicates. |
| C174 | Verified | S40 `src/wallet/wallet.cpp:3785`, `src/key.cpp:161,292,368`, `src/pubkey.cpp:335`, `src/hash.cpp:71` | Local descriptor seed generation uses the strong RNG, and BIP32 uses HMAC-SHA512, chain codes and additive secp256k1 derivation. |
| C175 | Conditional consequence | C174 | An unhardened child secret and its parent extended public key together determine the parent secret under the observed additive derivation relation. No key recovery experiment was run. |
| C176 | Verified | S40 `src/wallet/scriptpubkeyman.cpp:623,2077,2498,2536,2568`, `src/wallet/external_signer_scriptpubkeyman.cpp:82` | Legacy and descriptor wallet paths supply signing material, and external-signer PSBT handling is a separate path. |
| C177 | Verified | S40 `src/script/sign.cpp:37,62,88`, `src/key.cpp:208,272,431`, `src/secp256k1/src/secp256k1.c:471` | Wallet signing uses the verification transcript functions. ECDSA uses RFC6979 nonce generation and Schnorr uses the vendored tagged-hash nonce construction. |
| C178 | Verified | S40 `src/wallet/wallet.cpp:810`, `src/wallet/crypter.cpp:15,41,85,102,132` | Local encrypted wallet storage uses a salted iterative SHA-512 derivation and AES-256-CBC. |
| C179 | Verified | S40 `src/base58.cpp:137`, `src/bech32.cpp:130,327` | Address and key encodings use checksums at wallet interfaces, outside spend authorization. |
| C180 | Open | S02 lines 107–140 and S41 lines 43–88 | How should vulnerable unmigrated coins be treated without holder consent? Sources document theft-prevention arguments and legitimate access concerns, including timelocks beyond the deadline. |
| C181 | Open | C164 and ADR 0002 | How do these dependencies and any proposed replacements affect ordinary-hardware verification, storage, bandwidth and recovery under reproducible workloads? |
