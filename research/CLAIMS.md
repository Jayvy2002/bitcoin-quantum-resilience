# Claim register

Claims extracted from the pinned sources S01–S08 (see [source register](SOURCES.md) for revisions and hashes). Created in R01 on 2026-12-05. Each claim is paraphrased and must be read against the pinned artifact at the stated location. Listing a claim here does not endorse it.

## How to read this register

**Attribution** is always checked: each row was compared with the text of the pinned artifact. The **status** describes the content of the claim, not whether the source makes it.

| Status | Meaning in this register |
|---|---|
| verified | This project checked the claim itself. Either it was recomputed locally from numbers in the pinned sources (arithmetic only), or it is a definitional statement read directly from the normative pinned text (S08). A verified claim says nothing about security beyond what was checked. |
| conditional | The claim holds only under the stated assumptions, or it is an argument or design premise that has not been tested here. |
| disputed | Another pinned source, our recomputation or the same source contradicts the claim, or it has been superseded. |
| unknown | Not reproduced and not checked. Unknown is **not** a pass. Most size, performance and security figures are unknown until R04/R05/R06 reproduce them. |

**Confidence** is in the status assignment, not in the claim: high = checked against the exact pinned bytes or recomputed; medium = depends on reading prose or secondary reporting; low = depends on dynamic or unpinned material. All rows were produced by one AI research agent. **No independent human review has taken place yet**, so no row counts as reviewed under the [security gates](../security/README.md).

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

## R02 additions (2026-12-06): sources S30–S36 and recomputed budget values

Added by the R02 task (AI research agent, claude-sonnet-5-5), same format and status meanings as above (verified / conditional / disputed / unknown; in French: vérifié / conditionnel / contesté / inconnu). C01–C39 were **not** modified. Locations cite printed page numbers of the pinned PDFs (see the R02 records in [SOURCES.md](SOURCES.md)). The text of these PDFs lost superscripts and radical signs in some places (N9); each affected row says so. Rows tagged *derived* are recomputations in [R02-security-budgets.md](R02-security-budgets.md) with the command given there. They are conditional on the rows they use and are not security claims. **No row below has been independently reviewed.**

## S30 — Hülsing & Kudinov, ePrint 2022/346 (revision of 2022-08-19)

| ID | Location | Claim | Status | Assumptions / basis | Conf. | Open objections |
|---|---|---|---|---|---|---|
| C40 | Thm 3, p.20; abstract p.1 | The EU-CMA insecurity of SPHINCS+ is bounded by a sum: PRF(q1) + PRFmsg(qs) + ITSR(Hmsg, qs) + w·SM-UD(F, q2) + SM-TCR(F, q3+q7) + SM-PRE(F, q2) + SM-TCR(H, q4) + SM-TCR(Thk, q5) + SM-TCR(Thl, q6) + 3·SM-TCR(F, q8) + SM-DSPR(F, q8), with q1 < 2^(h+1)(kt+l), q2 < 2^(h+1)·l, q3 < 2^(h+1)·l·w, q4 < 2^(h+1)·k·2t, q5 < 2^h, q6 < 2^(h+1), q7 < 2^(h+1)·k·t, q8 < 2^h·k·t. The abstract says the new bound loses only a factor w against the earlier flawed claim. | conditional | Single key pair. Holds only if each listed property holds with the stated generic bounds. Term count (2 PRF, w×UD, 7 TCR, 1 PRE, 1 DSPR, ITSR) read from the text; some symbols in the extraction were damaged. | medium | Single key only (N12). The proof was not audited here. |
| C41 | Table 1 and caption, p.22 | Generic bounds for a quantum adversary making q quantum queries to the function and p classical queries to the challenge oracle: SM-TCR Θ((q+1)²/2^n) *proven*; SM-DSPR Θ((q+1)²/2^n) *conjectured*; SM-PRE Θ((q+1)²/2^n) *based on a conjecture*; PRF Θ(12q/√2^n) *proven* (cited XY19); SM-UD Θ(12q/√2^n) *proven*; ITSR Θ((q+1)²·X) *conjectured*. | conditional | Read from the raw text extraction, where the radical survived for PRF/SM-UD. Θ hides constants. Statuses are the source's own. | medium | N9, N11. UR02-3 in the report. |
| C42 | Lemma 3, p.24 | For a random hash function, a quantum adversary against SM-UD with p targets and q queries gives a distinguisher with 2q queries and advantage at most 12q/√2^n. As extracted, the bound does not depend on p. | conditional | Proof not audited. The dependence on p is not explained in the extracted text. | medium | N11. |
| C43 | §8.1, p.22–23 | Single-target DSPR has the tight bound O((q+1)²/2^n). For T targets only a factor-T-looser unconditional bound is known (plug-and-pray); the tight multi-target bound depends on a conjecture from the SPHINCS+ paper. SM-PRE inherits this. | conditional (proof loss documented) | Source statement. | medium | The conjecture is unproven. |
| C44 | App. C, p.29–30 | The multi-target games SM-TCR, SM-PRE and SM-UD use one public parameter and allow **one oracle query per tweak**, so the targets have distinct tweaks. | verified | Definitional text read in the pinned PDF. | high | — |
| C45 | App. C, Def. 11, p.30; Table 1 | ITSR: the adversary wins by finding a new (K, M) whose FORS index set lies inside the union of the index sets of earlier signed messages. Its generic bound is (q+1)²·X with X = Σ_{γ=1..p} C(p,γ)·2^(−hγ)·(1−2^(−h))^(p−γ)·(1−(1−1/t)^γ)^k, status *conjectured*. | conditional | The expression for X was reconstructed from damaged glyphs and matches the S03 §13.2 requirement (C51). | medium | N9. |
| C46 | §8 p.22; App. F p.36–37 | Generic attacks on PRF and UD "match the security bound for non-negligible probability": the linear bound is attained when success is constant, not for small advantages. | conditional | Source statement; proofs not audited. | medium | The gap between linear (bound) and quadratic (search) regimes is the origin of the loss computed in C69. |

## S03 — Kudinov & Nick, ePrint 2025/2203 (additional locations)

| ID | Location | Claim | Status | Assumptions / basis | Conf. | Open objections |
|---|---|---|---|---|---|---|
| C47 | §12.2, p.28 | One Grover iteration against SHA-256 has Toffoli depth 2·10 112 + 509 + 509 = 21 242 ≈ 2^14.4, using the smallest SHA-256 circuit of ref. [27] (depth 10 112). | verified (arithmetic only: 2^14.375) | The circuit depths come from ref. [27], which is not pinned. | high | Circuit values unchecked. [B02]. |
| C48 | §12.3, p.29 | At MAXDEPTH = 2^64, a 128-bit preimage search would take (2^(78−64))² = 2^28 ≈ 268 000 000 quantum computers for 10 years, "based on the current circuits". | verified (arithmetic: 2^28.05 with the π/4 factor, which S03 omits) | Conditional on C47 and on the cap. | high | [B02]. |
| C49 | §12.2, p.28 | Shor's algorithm for secp256k1 needs roughly 2^37 Toffoli depth (cited [40], Table 2). | verified (arithmetic against S35 Table 2: 1.16·10^11 = 2^36.76) | The S35 row is for a generic 256-bit prime field (C65). | medium | [B06]. |
| C50 | §13, p.31 | With SLH-DSA parameters and a 2^(−n) bound for all hash properties plus a generic FORS bound, about 123 bits of security. With QROM bounds whose factors reach "32" (exponent glyph lost) the loss is about 10 bits, which would need about a 138-bit hash output. | unknown | Not reproduced. Parameter scripts are unpinned (U2). | low | N10. |
| C51 | §13.2, p.32 | Few-time requirement for FORS-type schemes: 2^(−λ) ≥ Σ_{γ=1..q_s} C(q_s,γ)·2^(−hγ)·(1−2^(−h))^(q_s−γ)·(1−(1−1/t)^γ)^k, with t = 2^a. | conditional | The formula was reconstructed from damaged glyphs. At the design limits it gives 133.7 bits (128s, 2^64), 131.4 bits (128f, 2^64) and 128.6 bits (128-24, 2^24) [B04], all ≥ 128, which supports the reading but does not prove it. | medium | UR02-3 in the report. |
| C52 | §13.2, p.34–35 | A scheme limited to 2^3 signatures "could not be considered stateless". For 2^40 signatures, manual approval makes more than about 2^20 approvals hard to imagine before detection; software rate limiting helps in automated settings. | conditional (judgment) | Argument, not a result. | low | Oracle signatures via devices or L2 flows are not bounded by approvals. |
| C53 | §3, p.6 | Without tweaks a brute-force guess can match any of the public-key elements. With tweaks the guess must include the tweak, so the single-try success drops to 1/|Y|. The public parameter "can help with multi-user security". | verified (reasoning read in the source) | The exact numerator in the untweaked case was lost in extraction. | medium | Basis of F12 and A6 in the report. |
| C74 | §13.2, p.33–34 | Regular wallets typically sign once per key. Reasons to sign more than once under one key: fee-bump replacement, accidental repeated payments, a published single address, L2 protocols, a static address for auditability, proofs of control. | verified | Text read. | high | — |

## S31 — NIST PQC call for proposals (capture 2026-12-03; text dated by its 2017 deadline)

| ID | Location | Claim | Status | Assumptions / basis | Conf. | Open objections |
|---|---|---|---|---|---|---|
| C54 | §4.A.5, p.17 | Plausible MAXDEPTH values: 2^40 logical gates (about a year of presently envisioned quantum architectures), 2^64 (about a decade of classical serial gates), up to 2^96 (atomic-scale qubits with speed-of-light propagation in a millennium). | conditional | Superscripts were lost in extraction (read "240", "264", "296"). The 2^64 value is corroborated by S03 p.29 and the prose labels by the time spans. | medium | N9. Values date from 2016. |
| C55 | §4.A.4, p.15 | Signature security is EUF-CMA; for strength estimates the attacker may be assumed to see signatures on at most 2^64 chosen messages (attacks with more may be considered); NIST "is primarily concerned with attacks that use classical (rather than quantum) queries to the signing oracle". | verified | Text read (exponent "264" read as 2^64, as in S08 C37). | high | Basis of A-QC in the report. |
| C56 | §4.A.5, p.17–18 | NIST's estimates: AES-128 key search costs 2^170/MAXDEPTH quantum gates or 2^143 classical gates; SHA3-256 collision search 2^146 classical gates. Categories 1, 3, 5 give "substantially more quantum security than a naive analysis might suggest". | conditional | 2016 estimates; exponents reconstructed. | medium | S33 argues the multi-key case needs revision. |

## S32 — Zalka, arXiv quant-ph/9711070v2

| ID | Location | Claim | Status | Assumptions / basis | Conf. | Open objections |
|---|---|---|---|---|---|---|
| C57 | Abstract p.1; §1 p.2 | Grover's search takes about (π/4)√N steps and is optimal. Quantum search cannot be parallelized better than assigning disjoint parts of the space to independent quantum computers: S machines of T steps each search O(S·T²) elements, not O(S²·T²). | conditional | Oracle model; theorem as stated, proof not audited here. | medium | Not a statement about structured search. |

## S33 — Banegas & Bernstein, ePrint 2017/789

| ID | Location | Claim | Status | Assumptions / basis | Conf. | Open objections |
|---|---|---|---|---|---|---|
| C58 | §1.1, p.2–3 | For a plain function, a random input is a t-target preimage with probability about t/N, so s evaluations succeed with probability about s·t/N, and high probability after N/t steps. | verified (arithmetic/definitional) | Distinct target images; no per-target tweak. | high | — |
| C59 | §1.2, p.3 | With p ≥ t small classical processors, the parallel rho method needs about N/(p·t) steps; random access to a table of t targets costs time proportional to √t on a mesh, so naive multi-target brute force is communication-limited. | conditional | Asymptotic. | medium | — |
| C60 | §1.5 p.4; Fig. 1.4 p.5; §2 p.6 | Quantum t-target preimage search on p small processors with a 2-D mesh needs roughly √(N/(p·√t)) steps; with free communication √(N/(p·t)); in the oracle model √(N/t). Constants and logarithmic factors are suppressed (§1.6). The authors state that NIST's AES security claims need revision. | conditional | The radical signs were lost in extraction. They are reconstructed from §2 (s ≈ √(N/(p·t^(3/2))) steps of cost about √t each). | low | N9. Not a statement about SHA-256-based signatures. |
| C61 | §1.3, p.3–4 | Bernstein ([4] in S33) concluded that no known quantum collision-finding algorithm is faster than the classical parallel rho method once communication costs are counted; the N^(1/3) algorithm of Brassard–Høyer–Tapp is not faster in that model. | conditional | Secondary report of cited work. | medium | — |

## S34 — Amy et al., ePrint 2016/992

| ID | Location | Claim | Status | Assumptions / basis | Conf. | Open objections |
|---|---|---|---|---|---|---|
| C62 | Abstract, p.1 | A SHA-256 preimage circuit for Grover is about 2^153.8 surface-code cycles deep with about 2^12.6 logical qubits, for 2^166.4 logical-qubit-cycles. For SHA3-256: about 2^146.5 cycles, 2^20 qubits, 2^166.5 in total. Both need about 2^128 queries. | conditional | Surface-code, time-area cost model of 2016. | medium | — |
| C63 | derived [B06] | Per Grover iteration the cost is 2^26.15 surface-code cycles (S34) against 2^14.37 Toffoli depth (S03 C47), a ratio of 2^11.77 (about 3 500). | conditional (derived comparison) | Different circuits, metrics and years; **not like-for-like**. | low | Shows the spread across cost models, not an error in either. |

## S35 — Roetteler, Naehrig, Svore & Lauter, arXiv 1706.06752v3

| ID | Location | Claim | Status | Assumptions / basis | Conf. | Open objections |
|---|---|---|---|---|---|---|
| C64 | Abstract p.1; Table 2 | ECDLP over an n-bit prime field needs at most 9n + 2·⌈log2 n⌉ + 10 logical qubits and 448·n³·log2 n + 4090·n³ Toffoli gates. For n = 256: 2330 qubits, 1.26·10^11 Toffoli gates, Toffoli depth 1.16·10^11. | verified (arithmetic: qubit formula gives 2330; gate formula gives 1.287·10^11, consistent with "at most") | Logical resources only. | high | [B06]. |
| C65 | Table 2; §1 | The 256-bit row was simulated for NIST P-256. Its use for secp256k1 rests on equal bit length, not on a secp256k1-specific analysis. | unknown | Not established for secp256k1. | medium | N13. |

## S36 — NIST SP 800-230 ipd (April 2026)

| ID | Location | Claim | Status | Assumptions / basis | Conf. | Open objections |
|---|---|---|---|---|---|---|
| C66 | Table 1, p.2 | Six SLH-DSA parameter sets for at most 2^24 signatures per key. 128-24: n=16, h=22, d=1, a=24, k=6, lg w=2, m=21, category 1, pk 32 B, sig 3 856 B. 192-24: n=24, h=21, d=1, a=25, k=9, lg w=3, m=32, category 3, pk 48 B, sig 7 752 B. 256-24: n=32, h=21, d=1, a=25, k=12, lg w=2, m=41, category 5, pk 64 B, sig 14 944 B. | verified | Signature sizes recomputed from these parameters with the FIPS 205 formula [B01]. | high | The exponent in "2^24" was read from the set names "-24". |
| C67 | §1, p.1; §3, p.3 | "It is a strict requirement that no more than 2^24 signatures are generated using a single signing key". The assessment must cover devices sharing the key, signing speed, frequency and lifespan. If the limit cannot be guaranteed, the sets "must not be used". The document is an Initial Public Draft. | verified | Text read. It is a draft and may change. | high | Later status unknown (US02-4). Resolves part of C39: SP 800-230 now exists as S36, as a draft. |

## S08 — FIPS 205 (additional locations)

| ID | Location | Claim | Status | Assumptions / basis | Conf. | Open objections |
|---|---|---|---|---|---|---|
| C72 | §11, p.44 | "Security strength is not described by a single number, such as '128 bits of security'." Each parameter set is claimed at least as secure as a generic block cipher of a given key size under any realistic model of computation. | verified | Text read. | high | — |
| C73 | §11, Table 2, p.43 | 128s: n=16, h=63, d=7, h'=9, a=12, k=14, lg w=4, m=30, pk 32 B, sig 7 856 B. 128f: n=16, h=66, d=22, h'=3, a=6, k=33, lg w=4, m=34, sig 17 088 B. Sizes of 128s, 128f, 192s and 256f were recomputed. | verified | Extends C36. Recomputation: [B01]. | high | — |

## Derived values from R02 (conditional on the rows they use)

| ID | Location | Claim | Status | Assumptions / basis | Conf. | Open objections |
|---|---|---|---|---|---|---|
| C68 | [B04], R02 §3.3 | With the C51 formula: the 128-24 set gives 128.6 bits at 2^24 signatures per key, 95.9 bits at 2^30 (a loss of 32.7 bits for 6 extra bits of signatures) and 36.1 bits at 2^40 (mean-field value). The λ = 128 threshold is 2^24.14. 128s gives 133.7 bits and 128f 131.4 bits at 2^64. | conditional (derived) | C51 reading; generic estimate of a conjectured property (C41). | medium | Not a proof; the best attack may differ. |
| C69 | [B05], R02 §4 | The linear proof term of C40–C42 is vacuous at Q* = 2^(n/2)/(12(w+2)) total quantum queries: 2^56.25 (n=128, w=16), 2^57.83 (n=128, w=4), 2^88.25 (n=192, w=16), 2^120.25 (n=256, w=16). Against generic Grover search, (π/4)·2^(n/2), the gap is 5.8–7.4 bits with no depth cap, and up to 21.4 bits at a 2^64 cap for n=128. The Q* values are of the same magnitude as S07's "2^58.0–2^59.2" (C32). | conditional (derived) | Θ-constants set to 1 except the stated 12. Ci from C47. | medium | N10: S03 states about 10 bits for a similar loss. |
| C70 | [B07-A], R02 §3.3 | A hybrid reduction from K keys to the single-key theorem multiplies the bound by K (log2 K bits). No pinned source gives a tighter multi-key bound. | unknown (derived argument, no source) | Standard union/hybrid argument. | low | N12. |
| C71 | [B03], R02 §3.2 | Machines needed for a single-target preimage at per-machine Toffoli depth cap D: n=128: 2^76.1 (D=2^40), 2^28.1 (D=2^64), 1 (D=2^96). n=256: 2^204.1, 2^156.1, 2^92.1. Without per-target tweaks, T targets lower the quantum exponent by log2(T)/2 (oracle model) to log2(T)/4 (mesh model). | conditional (derived) | Exponent-only for T>1 (C60). Ci from C47. | low–medium | Parameter grids, not forecasts. |
| C75 | [B06], R02 §4.1 | At a logical Toffoli-depth rate r, one 256-bit key takes 1.16·10^11 / r seconds (3.22 h at r = 10^7/s). A 600 s window needs r ≥ 1.93·10^8/s, a one-hour window r ≥ 3.2·10^7/s. | conditional (derived) | r is a free parameter, not a forecast. Logical depth only. C65 applies. | low | N13. |

## R02 negative results and inconsistencies retained

- **N9** The text extraction of S30 Table 1, S31 (MAXDEPTH values), S33 Fig. 1.4 and S36 lost superscripts or radical signs. The affected values were reconstructed from context and cross-checked arithmetically (R02 §8). A human must compare them with the PDFs.
- **N10** S03 p.31 states a QROM proof loss of about 10 bits (about 138-bit output). The constant of the linear term computed from S30 is 12·(w+2) = 216 = 2^7.75 bits for w=16. The two are not reconciled (C50, C69).
- **N11** S30 Lemma 3 and Table 1 give an SM-UD bound that, as extracted, does not depend on the number of targets p. How multi-target gain is accounted for was not verified (C42).
- **N12** No pinned source gives a multi-key (many-user) EUF-CMA bound for any hash-based scheme. The factor K in C70 is a derived hybrid, not a source result.
- **N13** No source pinned here gives Shor resources for secp256k1 specifically, or any estimate after 2017 (S35). The S34 and S03 cost models differ by about 2^11.8 for one Grover iteration (C63).
- **N14** SP 800-230 was unpinned in R01 (C39, U7). It is now S36, an Initial Public Draft. Its later status is unknown.
- **N15** Not covered by any pinned source: classical multi-target ECDLP gain over K keys, batching of Shor over K keys, collision attacks on adversary-chosen scripts (R02 UR02-4 to UR02-6).

## R02 open questions

- Is there a many-key EUF-CMA proof for SPHINCS+-like schemes with loss below K (C70)?
- How exactly does S30's SM-UD bound account for the number of targets (C42, N11)?
- What is the source of S03's "about 10 bits" (C50, N10)?
- Is there a depth-aware quantum proof (depth D, p machines) for the hash properties, so that a depth cap could enter the proof side as it enters the attack side?
- Does any current estimate change the Shor resource figures of S35 (C64, N13)?
