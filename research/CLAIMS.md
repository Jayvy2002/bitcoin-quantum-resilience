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

## R02 additions (2026-12-06): sources S30–S36 and recomputed budget values

Added by the R02 task (AI research agent, claude-sonnet-5-5), same format and status meanings as above (verified / conditional / disputed / unknown). C01–C39 were **not** modified. Locations cite printed page numbers of the pinned PDFs (see the R02 records in [SOURCES.md](SOURCES.md)). The text of these PDFs lost superscripts and radical signs in some places (N9); each affected row says so. Rows tagged *derived* are recomputations in [R02-security-budgets.md](R02-security-budgets.md) with the command given there. They are conditional on the rows they use and are not security claims. **No row below has been independently reviewed.** Fix round 1 (2026-12-06, corrector claude-sonnet-5-5, after the independent review of `4939da6`) revised C50, C51, C60, C63 and C68–C71, and added C76–C79 and N16–N17. The threshold values in C69 and C70 are illustrative (Θ constants set to 1), not proof bounds. Fix round 2 (2026-12-07, corrector claude-sonnet-5-5, after the independent review of `3a7315a`) revised C69, C76, C77 and C79, and added C80–C84.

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
| C50 | §13, p.31 | With SLH-DSA parameters and a 2^(−n) bound for all hash properties plus a generic FORS bound, about 123 bits of security. With QROM bounds that, per the paper, "have factors up to 32" (the page image prints the ordinary numeral 32), the loss is about 10 bits, which would need about a 138-bit hash output. | unknown | Not reproduced. Parameter scripts are unpinned (U2). The text read does not show how 10 bits follow from the factors. | low | N10. **Correction (PR #19, fix round 1):** the first version of this row explained "32" as a lost exponent glyph. The page image of the pinned PDF shows the numeral 32, so that explanation was wrong. |
| C51 | §13.2, p.32 | Few-time requirement for FORS-type schemes. The PDF prints 2^(−λ) ≤ Σ_{r=1..q_s} (1−(1−1/t)^r)^k · C(q_s,r) · (1−2^(−h))^(q_s−r) · 2^(−hr), with t = 2^a (the paper's index is r; this register and the report write γ). The first version of this row attributed the reverse inequality, 2^(−λ) ≥ Σ …, to the paper. The report (B04, RC04) uses Σ ≤ 2^(−λ), a ceiling on a success probability, as **its interpretation** of the printed formula; the printed direction and this interpretation differ (UR02-11). | conditional | Page image of p.32 read in fix round 1. At the design limits the sum is 2^(−133.7) (128s, 2^64), 2^(−131.4) (128f, 2^64) and 2^(−128.6) (128-24, 2^24) [B04]. These satisfy Σ ≤ 2^(−128) and do not satisfy the printed 2^(−128) ≤ Σ. This supports the interpretation but does not prove it. | medium | N16. UR02-3 and UR02-11 in the report. |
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
| C60 | §1.5 p.4; Fig. 1.4 p.5; §2 p.6 | Quantum t-target preimage search on p small processors with a 2-D mesh needs roughly √(N/(p·√t)) steps; with free communication √(N/(p·t)); in the oracle model √(N/t). The mesh construction (§2 p.6) runs p/t instances of Grover's method, each on t small processors, so it requires p ≥ t (C78). Constants and logarithmic factors are suppressed (§1.6). The authors state that NIST's AES security claims need revision. | conditional | The radical signs were lost in extraction. They are reconstructed from §2 (s ≈ √(N/(p·t^(3/2))) steps of cost about √t each) and were checked on the page images of pp. 4–6 in fix round 1. | low | N9. Not a statement about SHA-256-based signatures. |
| C61 | §1.3, p.3–4 | Bernstein ([4] in S33) concluded that no known quantum collision-finding algorithm is faster than the classical parallel rho method once communication costs are counted; the N^(1/3) algorithm of Brassard–Høyer–Tapp is not faster in that model. | conditional | Secondary report of cited work. | medium | — |

## S34 — Amy et al., ePrint 2016/992

| ID | Location | Claim | Status | Assumptions / basis | Conf. | Open objections |
|---|---|---|---|---|---|---|
| C62 | Abstract, p.1 | A SHA-256 preimage circuit for Grover is about 2^153.8 surface-code cycles deep with about 2^12.6 logical qubits, for 2^166.4 logical-qubit-cycles. For SHA3-256: about 2^146.5 cycles, 2^20 qubits, 2^166.5 in total. Both need about 2^128 queries. | conditional | Surface-code, time-area cost model of 2016. | medium | — |
| C63 | derived [B06] | Per Grover iteration the cost is 2^26.15 surface-code cycles (S34) against 2^14.37 Toffoli depth (S03 C47), a ratio of 2^11.77 (about 3 500). | conditional (derived comparison) | Different circuits, metrics, units and years; **not like-for-like**. | low | Shows the spread across cost models, not an error in either. It is **not a multiplier** for depth-capped machine counts: a Toffoli-depth cap D and a surface-code cycle count are not in one unit, and no conversion is pinned (UR02-10, N17). |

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
| C68 | [B04], R02 §3.3 | With the C51 formula, one key (K = 1): the 128-24 set gives 128.6 bits at 2^24 signatures per key, 95.9 bits at 2^30 (a loss of 32.7 bits for 6 extra bits of signatures) and 36.1 bits at 2^40 (mean-field value). The λ = 128 threshold is 2^24.14. 128s gives 133.7 bits and 128f 131.4 bits at 2^64. The 2^30 and 2^40 values lie beyond S36's limit of 2^24 (C79) and show degradation only. | conditional (derived) | C51 reading, with the direction Σ ≤ 2^(−λ) (UR02-11); generic estimate of a conjectured property (C41). Single key: the multi-key adaptive case is C77. | medium | Not a proof; the best attack may differ. |
| C69 | [B05], R02 §4 | **Illustrative** (every Θ constant set to 1 except the printed 12): the summed linear terms of C40–C42 reach 1 at Q*_ill = 2^(n/2)/(12(w+2)) total queries: 2^56.25 (n=128, w=16), 2^57.83 (n=128, w=4), 2^88.25 (n=192, w=16), 2^120.25 (n=256, w=16). The distance to the cost of one generic Grover preimage search, counted in the same unit, queries to the function (2·(π/4)·2^(n/2): two queries per iteration, C80), is 6.8–8.4 bits with no depth cap, and up to 22.4 bits at a 2^64 cap for n=128. The earlier values (5.8–7.4 and 21.4) compared iterations with queries. These are not proof bounds, they do not locate where a guarantee stops, and they say nothing about the best attack on a whole signature scheme. The Q*_ill values are of the same magnitude as S07's "2^58.0–2^59.2" (C32): an order-of-magnitude comparison, not a validation. | conditional (derived, illustrative) | Θ constants unstated in the source and set to 1; the same Q taken in every game of Thm 3; classical challenge-oracle queries not counted separately (C41, C76). Ci from C47. | medium | N10: S03 prints about 10 bits for QROM bounds; no link to these values is established. UR02-3. |
| C70 | [B07-A], R02 §3.3 | A hybrid reduction from K keys to a single-key value multiplies it by K (log2 K bits). In the illustrative reading the crossing point of C69 moves to Q*_ill/K. No pinned source gives a multi-key bound, tighter or looser. | unknown (derived argument, no source) | Standard union/hybrid argument. | low | N12. |
| C71 | [B03], R02 §3.2 | Machines needed for a single-target preimage at per-machine Toffoli depth cap D: n=128: 2^76.1 (D=2^40), 2^28.1 (D=2^64), 1 (D=2^96). n=256: 2^204.1, 2^156.1, 2^92.1. Without per-target tweaks, T targets lower the oracle-model quantum exponent by log2(T)/2. In the mesh model (C60, C78), which needs P ≥ T small processors, the steps fall by 3·log2(T)/4 at P = T while the work P·steps rises by log2(T)/4; its depth-capped entries rest on AS-mesh (UR02-10). | conditional (derived) | Exponent-only for T>1 (C60). Ci from C47. The first version's mesh entries used P = 1 for T > 1 and were outside the construction; they are withdrawn (N17). | low–medium | Parameter grids, not forecasts. |
| C75 | [B06], R02 §4.1 | At a logical Toffoli-depth rate r, one 256-bit key takes 1.16·10^11 / r seconds (3.22 h at r = 10^7/s). A 600 s window needs r ≥ 1.93·10^8/s, a one-hour window r ≥ 3.2·10^7/s. | conditional (derived) | r is a free parameter, not a forecast. Logical depth only. C65 applies. | low | N13. |
| C76 | F5, [B08], R02 §3.4 | Accounting rule: the proof-side query budget of A-QC is Q_tot = Q_q + Q_c in queries to the function. Q_q = 2·p·D/Ci: p·D/Ci counts Grover iterations, and each costs two queries (C80). Each classical hash evaluation counts as one query (a quantum adversary simulates one classical evaluation with one oracle query). Under the Θ = 1 reading, Q_c = 2^64 alone exceeds Q*_ill = 2^56.25 (n=128, w=16), although a classical preimage search with 2^64 evaluations succeeds with probability about 2^−64. At p=1, D=2^40, Q_c=0 and K=2^30 the iteration count (2^25.625) is below the illustrative crossing point 2^26.245 and the query count (2^26.625) is above it. | conditional (derived rule) | C80 for the factor 2; assumption A11 (one reversible evaluation = one query; one circuit at a time per machine). Standard simulation argument for Q_c, not audited. S30 Table 1 counts the classical challenge-oracle queries p separately from the quantum queries q (C41). | low | UR02-9. A mixed classical/quantum bound is not derived. |
| C77 | [B09], R02 §3.5 | Synthetic counter-example to a bound that uses ε_F(s_max) alone (128f: h=66, k=33, a=6; K=2^30 keys with s_i=2^18 signatures each): ε_F(2^18) = 2^−246.00. A repeated hypertree leaf occurs under some key with probability 0.39347. Averaged over the revealed FORS indices, a fresh message succeeds against such a key with probability 2^−231.37 per trial, so the expected best-key success is at least 2^−232.72, that is 9 953 (2^13.28) times ε_F(s_max). A conservative bound in expectation is Σ_i ε_F(s_i) ≤ K·ε_F(s_max), here 2^−216.00. | conditional (derived; the example was proposed in an independent review and recomputed here) | C51 formula read as Σ ≤ 2^(−λ); Decimal arithmetic with 80 digits; one parameter set and one distribution of s_i; uniform and independent leaves and indices. | medium | Not a general bound. With the observations fixed use C81. UR02-11. |
| C78 | S33 §2 p.6; [B03], R02 §3.2 | S33's mesh construction uses t small processors per instance and runs p/t instances in parallel, so it requires p ≥ t. In that domain the steps are √(N/(p·√t)); at p = t the step exponent is n/2 − 3·log2(t)/4 and the work p·steps has exponent n/2 + log2(t)/4. | conditional (source statement read on the page image; exponents derived) | Asymptotic, constants suppressed (S33 §1.6). | medium | N9 for the radical signs. The p ≥ t condition is read in the text and on the page image. |
| C79 | S36 §3 lines 205–214; R02 §6.1 | S36 requires at most 2^24 signatures per key (C67). A policy of 2^30 signatures per key is a factor 2^6 = 64 above that limit, is above the limit of all six S36 parameter sets (three configurations, each in a SHA2 and a SHAKE variant), and fails RC04 (i) for every λ. The values of B04 for the 128-24 set beyond 2^24 only illustrate degradation. | verified (arithmetic on C67) | Draft S36 (IPD). | high | US02-4. |
| C80 | S03 §12.1–12.2, p.28; F5, R02 §3 | Each Grover iteration performs one call to the oracle that marks solutions, plus one diffusion operator. The iteration is priced as 2·cost(SHA-256) + cost(C^256NOT) + cost(C^266NOT). A marking-oracle call therefore uses two reversible SHA-256 evaluations, so p·D/Ci iterations are 2·p·D/Ci queries to the function. | verified (the statement, read on the page image); conditional (the use as a query count) | The conversion into S30's q rests on A11. It is for a predicate that evaluates the function once. | high (statement); medium (use) | Other predicates or parallel circuits change the factor. |
| C81 | F3, [B09], R02 §3 | With the observed signatures fixed, one fresh message hash can be used against a key with probability ε_key = 2^(−h)·Σ_ℓ Π_j (m_{ℓ,j}/t), where m_{ℓ,j} is the number of distinct FORS indices revealed in tree j at hypertree leaf ℓ. Its average over the revealed indices is 2^(−h)·Σ_ℓ (1−(1−1/t)^(γ_ℓ))^k, which is not the conditional probability: with h=66, t=64, k=33 and two signatures at one leaf showing two distinct indices in every tree, the leaf contributes 2^−231 against an average of 2^−231.3734. | conditional (derived, no source) | The message hash picks leaf and indices uniformly and independently (random-oracle model); signatures reveal uniform independent indices. Average identity checked exhaustively on a small case [B09]. | medium | Covers the few-time term only, not other forgery routes. |
| C82 | S02 §Motivation, §Benefits, §Rationale, lines 44–54, 76, 116–138; R02 §6.2 | Arguments the draft gives for restricting legacy spends: outputs with revealed public keys could be taken by an attacker with a powerful enough quantum computer; allowing quantum theft of lost coins redistributes them, to the benefit of those who reach the capability earliest; coins that never migrate stay unspendable and reduce supply; if rescue protocols cover most of the supply, the restriction is "at most mildly confiscatory". | conditional (attribution checked; arguments not tested) | Draft, informational. Its exposure percentage and timeline estimates are not adopted here. | medium | C06, C84. |
| C83 | S07 → "Quantum landmines and vulnerable-coin auctions", lines 242–262; R02 §6.2 | A reply reported in S07 holds that an auction of vulnerable coins without the owner's consent has confiscated them. The same reply prefers the discussed approach to another one ("Hourglass") but says it adds needless complexity and can force owners of legacy coins to reveal themselves. | unknown (secondary report) | The mailing-list posts are not pinned (U7). The remarks concern a specific proposed design, not BIP 361. | low | — |
| C84 | S02 lines 138 and 179; R02 §6.2 | The draft states that it "remains to be seen" how much of the legacy supply rescue protocols could cover, and that a rescue protocol is not currently believed possible for P2PK outputs, because no knowledge asymmetry is known. | conditional (attribution checked) | Draft statement. | medium | C07, C35. |

## R02 negative results and inconsistencies retained

- **N9** The text extraction of S30 Table 1, S31 (MAXDEPTH values), S33 Fig. 1.4 and S36 lost superscripts or radical signs. The affected values were reconstructed from context and cross-checked arithmetically (R02 §8). A human must compare them with the PDFs.
- **N10** S03 p.31 prints a QROM proof loss of about 10 bits (about a 138-bit output) for bounds that "have factors up to 32"; the page image shows the numeral 32 (the first version wrongly read a lost exponent glyph). Under the Θ = 1 reading of S30 the constant of the linear term is 12·(w+2) = 216 = 2^7.75 for w=16 (illustrative). The text read does not show how 10 bits follow, and no link between the two figures is established (C50, C69).
- **N11** S30 Lemma 3 and Table 1 give an SM-UD bound that, as extracted, does not depend on the number of targets p. How multi-target gain is accounted for was not verified (C42).
- **N12** No pinned source gives a multi-key (many-user) EUF-CMA bound for any hash-based scheme. The factor K in C70 is a derived hybrid, not a source result.
- **N13** No source pinned here gives Shor resources for secp256k1 specifically, or any estimate after 2017 (S35). The S34 and S03 cost models differ by about 2^11.8 for one Grover iteration (C63).
- **N14** SP 800-230 was unpinned in R01 (C39, U7). It is now S36, an Initial Public Draft. Its later status is unknown.
- **N15** Not covered by any pinned source: classical multi-target ECDLP gain over K keys, batching of Shor over K keys, collision attacks on adversary-chosen scripts (R02 UR02-4 to UR02-6).
- **N16** S03 §13.2 p.32 prints the few-time requirement as 2^(−λ) ≤ Σ …. The first version of C51 recorded the reverse inequality as the paper's. The report uses Σ ≤ 2^(−λ), a ceiling on a probability, as its own interpretation (C51, UR02-11). The printed direction was not resolved.
- **N17** In the first version of the R02 report the mesh entries of [B03] used one processor for T > 1 targets, outside S33 §2 (p ≥ t), and §5 stated a machine-count multiplier of 2^23.5 that mixed Toffoli depth with surface-code cycles. Both were withdrawn in fix round 1 (C63, C78).

## R02 open questions

- Is there a many-key EUF-CMA proof for SPHINCS+-like schemes with loss below K (C70)?
- How exactly does S30's SM-UD bound account for the number of targets (C42, N11)?
- What is the source of S03's "about 10 bits" (C50, N10), given that the page prints "factors up to 32" and does not show the derivation?
- Can a derivation with constants, a query budget per game and a mixed classical/quantum count turn the ILL values of C69 into a proof bound (C76, UR02-3, UR02-9)?
- Which direction does S03 §13.2 intend for its few-time inequality (N16, UR02-11)?
- How many queries per Grover iteration apply when the predicate evaluates the function more than once, and how does width enter a depth-capped query budget (C80, A11)?
- Is there a depth-aware quantum proof (depth D, p machines) for the hash properties, so that a depth cap could enter the proof side as it enters the attack side?
- Does any current estimate change the Shor resource figures of S35 (C64, N13)?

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

## Watch 2026-12-07

Added by an AI research agent (claude-sonnet-5-5) from sources S60–S68, read on 2026-12-09 (see the watch records in [SOURCES.md](SOURCES.md)). Each row is a paraphrase of **what the source says**, one per source. `verified` here means only that the statement was read in the pinned artifact at the stated location: it does **not** mean that the statement is true, reproduced or endorsed. `discovery` marks a statement about another work that was not checked against that work; it counts as unknown, not as a pass. C209–C219 are unused. **No row below has been independently reviewed**, and none is a security claim. Existing rows are unchanged.

| ID | Location | Claim | Status | Assumptions / basis | Conf. | Open objections |
|---|---|---|---|---|---|---|
| C200 | S60, section "Government-Industry Collaboration on Emerging Technologies and Cybersecurity", second paragraph | The statement says that the current assessment of its authors is that recent AI advances "do not present an immediate and widespread threat" to the cryptography in use. | verified | Attribution only. The page names no algorithm. | high | Context signal. No method or evidence is given, and no conclusion is drawn for any primitive. |
| C201 | S61, abstract p.1; "Limitations", "Parameter sets" and "Parameter families", pp.49–50 | The paper states that its quantum algorithms have asymptotic running-time bounds and are not practical for the parameter sets of ML-KEM and ML-DSA, and that the Module-SIS parameters of ML-DSA are not treated. | verified | Attribution only. Proofs and the Lean formalization were not checked. | high | **Open:** what the results imply for ML-DSA, including later improvements of the algorithms. A statement of impracticality today is not a security bound. |
| C202 | S62, paragraph "NIST structured-lattice PQC standards" | The assessment says that, applied to ML-KEM and ML-DSA, the attack of S61 needs vastly more computation than the best previously known attacks. | discovery | Secondary summary of S61, not compared with S61's bounds. | medium | Not usable as evidence about S61. |
| C203 | S63, post id `9417`, section "Conclusion" | The opening post proposes a new output type with two leaf kinds: an ECC-only leaf that can be disabled, and a PQC leaf that selects per public key between pure SHRINCS and a sequentially combined SHRINCS+ECC signature, with at least one PQC leaf expected in every output. | verified | Attribution only. | high | A proposal in a discussion. Later posts disagree, including on whether ECC should be disabled at all. No design is selected here. |
| C204 | S64, "Constants" table (lines 30–35) and "Output and leaf" (line 45) | The draft assigns P2MR leaf version `0xc4` to ML-DSA-65 (1,952-byte public key, 3,309-byte signature) and requires Merkle depth at least 1, giving as a reason that BIP 360 accepts a depth-zero path without running its leaf rule. | verified | Attribution only, at head `65722eaf`. Unmerged draft; sizes not rechecked against FIPS 204 here. | high | The stated reason matches S01 (version 0.12.1) but not S65 (version 0.13.0, line 239). |
| C205 | S65, merge commit `c1adae92`: algorithm steps ending at line 239; rationale line 169; changelog line 402 | BIP 360 version 0.13.0 removes the rule "If m = 0, succeed immediately" (S01 line 252), so a depth-zero leaf script is executed after the Merkle commitment check. | verified | Compared the pinned S01 file with the merged file. | high | BIP 360 remains a draft; this is not activated consensus. The updated spending vectors were not run here. |
| C206 | S66, lines 138–143 and 269–272 | The draft's exposure rules for P2MR rely on BIP 360 letting anyone spend a depth-zero tree without executing its script. | verified | Attribution only, at head `89b9ef8e`. Unmerged draft. | high | That premise no longer matches S65. A later head may change it. |
| C207 | S67, abstract, PDF p.1 | The paper estimates that the secp256k1 discrete logarithm could be solved in about 25.7 days with 19,397 physical qubits, with an estimated success probability of 63%, on its proposed trapped-ion architecture. | verified | Attribution only. A model-based resource estimate; nothing was recomputed. | high | **Not a demonstration.** Hardware assumptions are unchecked. Not compared with S35 or with the R02 budget values. |
| C208 | S68, abstract p.1 and p.5 | The paper states that threshold signing protocols for hash-based schemes such as XMSS and SLH-DSA must, beyond a certain number of signers, use the circuit representation of the hash function, and that W-OTS+ does not permit even two-party signing with black-box use of the hash without an unacceptable loss of concrete security. | verified | Attribution only. Fully distributed protocols, hash modelled as a random oracle; proofs not checked. | medium | Non-black-box protocols are not ruled out (p.5 says so). **No conclusion for this project** on multisig or self-custody until the paper is read and checked. |

### Dependency note on C103

C103 depends on the outcome of `bitcoin/bips` #2388, which restores script execution at depth zero. At retrieval that pull request was **merged** (2026-12-09T15:20:18Z, S65), so C103 should now be re-verified against the merged BIP 360 revision. **That re-verification was not done here.** The status of S01 and of C103 is unchanged: C103 stays `verified` against the pinned S01 revision only. At that revision a depth-zero tree succeeds without executing its script (S01 line 252), and C103 is a serialization size, not a statement about spend validity.

## R04 follow-up (ADR 0002)

| Claim | State | Evidence | Statement and scope |
|---|---|---|---|
| C220 | Verified | S08, S16–S17 and [fresh vector outputs](R04-followup-adr0002.md#reproduction-and-raw-evidence) | The origin FIPS 205 PDF matched the R01 pin. Two existing implementations regenerated equal complete keypairs and Pure signatures for fresh synthetic inputs on each SHA2 set, in deterministic and supplied-randomness modes. |
| C221 | Verified | C220, R04 harness | Both backends accepted the four fresh signatures and rejected their one-bit randomizer alterations. ACVP expected bytes were absent from the fresh-vector inputs and checks. |
| C222 | Verified with provenance limit | S82 vector, input generator and source pin | Botan publishes two selected SHA2 known answers generated independently of the ACVP JSON. The R04 backends matched published key bytes and deterministic signature digests. The exact Python revision used historically is unknown and the Python generator has shared contributor provenance with the slhdsa-c precursor. |
| C223 | Verified | S82 and [Botan run](R04-followup-adr0002.md#reproduction-and-raw-evidence) | Botan's separate C++ implementation and upstream KAT suite exercised the published known answers, including both signing modes. |
| C224 | Verified (attribution) | S80 and S81 Table 3, S08 Table 2 | The submission team published `n/h/d/a/k/w` tuples `16/63/7/12/14/16` and `16/66/22/6/33/16`. NIST retained these values and expressed `w` as `lg_w`. |
| C225 | Verified (derived) | S08 §§5, 7–9, 11 and [arithmetic](R04-followup-adr0002.md#reproduction-and-raw-evidence) | The two tuples yield XMSS heights 9 and 3, FORS tree sizes 4,096 and 64, WOTS+ length 35, message digest sizes 30 and 34, key sizes 32 and 64 bytes, and signature sizes 7,856 and 17,088 bytes. |
| C226 | Open | S80–S81 §7.1.2 and Appendix A | The printed search excludes both published FORS tree counts and the even hypertree height of 128f. Reproduction of the exact search and final choices remains open, as does justification of the cutoff factor 10. |
| C227 | Verified (attribution) | S08 §§4, 9–11, S81 §§2.7.3, 7.2, S85–S87 | The named documents define the shared SHA2 primitive constants, domain and address formats, message framing and function instantiations. SHA-256 initial and round words have public prime-root derivations. |
| C228 | Open | C227 and [parameter trace](R04-followup-adr0002.md#parameter-provenance) | Public assignment of a fixed value is documented separately from the reasons for selecting it. The trace did not recover a reproducible basis for every assignment or the precise parameter selection. |
| C229 | Open | S18–S24 and S83 | NIST's general data terms and project software notice do not establish the vector-specific redistribution terms for the six ACVP JSON files. U9 remains open. |
| C230 | Verified | C103–C104, S40, [raw timing samples](../benchmarks/r04-slh-dsa-raw.txt) | The input witness sizes are 7,897 and 17,129 bytes. The original benchmark's 11 warm verification calls per set have medians of 490,288 and 1,656,128 ns, respectively. |
| C231 | Conditional (derived) | C230 and [node-cost calculation](R04-followup-adr0002.md#node-cost-and-self-custody) | A witness-only allocation of 4,000,000 WU fits at most 506 or 233 inputs of those shapes. Multiplying by the corresponding measured medians gives 248,085,728 or 385,877,824 ns under serial, single-check, warm-path assumptions. Practical block capacity and worst-case time were not measured. |
| C232 | Open | C231, ADR 0002, G3–G4 | Signer recovery, direct spending, censorship resistance, fungibility, absence of privileged control, and ordinary-hardware node feasibility require integration evidence. Larger witnesses and slower checks could constrain validation and transaction access. |
| C233 | Open | S02, S41 and C180 | Theft prevention and access for holders of unmigrated coins remain competing concerns. The evidence leaves consent, rescue coverage and timelocks that outlast a cutoff unresolved. |
| C234 | Verified | S84 and [Debian run](R04-followup-adr0002.md#reproduction-and-raw-evidence) | Both libraries rebuilt on Debian 12.15 and reproduced the Ubuntu logs byte for byte, including 76 ACVP cases per implementation and 25 targeted mutants killed. |
| C235 | Open | C234 | The second userspace shares the same x86-64 machine and kernel. Cross-machine, cross-architecture, non-glibc and cross-kernel behavior are unverified. |
| C236 | Open (security assessment) | C226–C228, T4, G2/G5 | Public constants and local verification reduce certain sources of discretion and dependency. The tests do not establish resistance to concealed design weaknesses or the policy risks of a future integration. |

## C103 re-verification (#30)

Added by an AI research agent (claude-sonnet-5-5) on 2026-12-10 for [issue #30](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/30), against the merged BIP 360 0.13.0 text (S65) and BIP 341 / BIP 342 (S100, S101). See the [source records](SOURCES.md#c103-re-verification-30). Existing rows, including C103, are unchanged. C243–C259 are unused. **No row below has been independently reviewed**, and none is a security claim. No design or primitive is selected.

**Result: the C103 sizes are unchanged** (7,897 and 17,129 bytes). **C103 keeps the status `verified`**, now checked against S01 and S65, as a serialization size only. What changed is the context of the fixture: under S65 it would not be a valid spend (C241).

| ID | Location | Claim | Status | Assumptions / basis | Conf. | Open objections |
|---|---|---|---|---|---|---|
| C240 | Re-verifies C103. S65 lines 224–238 (witness elements, control block, commitment) | The C103 fixture serializes to 7,897 bytes (SHA2-128s) and 17,129 bytes (SHA2-128f) under the S65 witness layout, as under S01. Version 0.13.0 does not change the control block length rule (1 + 32·*m* bytes) or which stack elements are the script and control block. | verified | Recomputed twice: with the R04 serializer, and from the item lengths without repository code. Zero bytes stand in for signature and key, since only lengths affect the size. 41 bytes above the signature length; 2 more with marker and flag. | high | The native SLH-DSA libraries were not rebuilt. A size, not a statement about validity, fees or a future output type. |
| C241 | Qualifies C103. S01 line 252; S65 line 239; S101 lines 63, 93 and 132; S100 lines 139–144 | Under 0.13.0 the C103 fixture bytes would fail script validation: the depth-zero script is executed, and the raw signature (7,856 or 17,088 bytes) exceeds the 520-byte limit on initial stack elements. Under 0.12.1, a depth-zero spend whose commitment matched succeeded without reaching that rule. | verified | Read of the pinned text. Control byte `c1` gives leaf version `0xc0`, so S101 applies, and the script `ac` contains no `OP_SUCCESSx`. Independently of the limit, `OP_CHECKSIG` with a 32-byte key accepts only a 64- or 65-byte BIP 340 signature. | high | Not executed in any interpreter. The fixture builds no output or transaction. This says nothing against SLH-DSA itself or against a future opcode or leaf version with other rules. |
| C242 | S65 `p2mr_spending.json`; S65 line 263 | The one depth-zero accept vector (`OP_CHECKSIG` leaf) has a 103-byte witness, matching the figure in the BIP text. The invalid vector `p2mr_spend_depth_zero_missing_signature` has a 38-byte witness (script and control block only) and expects the error "missing signature". For both, the recomputed `TapLeaf` hash matches the spent `scriptPubKey`. | verified | Local parse, serialization and tagged-hash recomputation. | high | The expected accept and reject results are the vector authors' statements: the signature was not verified and no script was executed here. |

### Effect on C103 and related rows

- **C103** stays `verified` for the stated sizes. Its note "the script is illustrative" now matters more: the fixture is a size model, and R04 describes it as taking its shape from the S01 draft. It must not be read as a spend that BIP 360 0.13.0 accepts.
- The 520-byte limit applies to tapscript at any depth. In S01, the depth-zero shortcut was what kept this fixture from reaching it.
- **Not re-verified here:** other rows read from S01. The S01-to-S65 diff changes text that C02 (version string) and C03 (witness-size examples, heading and line numbers) refer to. Their statuses are unchanged and a follow-up is needed before citing them for 0.13.0.

### Commands and raw output

Run from the repository root, in the same shell as the [retrieval commands](SOURCES.md#c103-retrieval-commands-and-raw-output) (`$D` holds the downloaded files). Environment: Windows 11, Git Bash, Python 3.13.3; use `python3` where `python` is not available.

Rule locations (long lines are cut):

```sh
grep -n -e "m = 0'', succeed immediately" -e "Execute the script, according" "$D"/bip-0360-s01.mediawiki "$D"/bip-0360-s65.mediawiki | sed "s|$D/||" | cut -c1-119
grep -n -e "violates any resource limits" -e "Stack element size limit" -e "signature is validated against the public key" "$D/bip-0342.mediawiki" | cut -c1-160
grep -n -e "bytes long, return" -e "^\* Otherwise, fail" "$D/bip-0341.mediawiki" | cut -c1-60
```

```text
bip-0360-s01.mediawiki:252:** If ''m = 0'', succeed immediately.
bip-0360-s01.mediawiki:253:** Execute the script, according to the script rules specified in BIP 342, using the witness
bip-0360-s65.mediawiki:239:** Execute the script, according to the script rules specified in BIP 342, using the witness
63:# If the '''initial stack''' as defined in BIP341 (i.e., the witness stack after removing both the optional annex and the two last stack elements after that)
93:** If the signature is not the empty vector, the signature is validated against the public key (see the next subsection). Validation failure in this case imm
132:* '''Stack element size limit''' The existing limit of maximum 520 bytes per stack element remains, both in the initial stack and in push opcodes.
142:* If the ''sig'' is 64 bytes long, return ''Verify(q, ha
143:* If the ''sig'' is 65 bytes long, return ''sig[64] &ne;
144:* Otherwise, fail<ref>'''Why permit two signature length
```

C103 size, two derivations (C240, C241):

```sh
PYTHONPATH=cryptography python - <<'PY'
from slh_dsa_baseline.witness import serialize_witness
for name, n in (("SHA2-128s", 7856), ("SHA2-128f", 17088)):
    w = serialize_witness(bytes(n), bytes(32))
    print(name, "repo_serializer", len(w), "with_marker_flag", len(w) + 2, "above_signature", len(w) - n)
PY
python -I - <<'PY'
def cs(n): return 1 if n < 253 else 3 if n <= 0xffff else 5
for name, sig in (("SHA2-128s", 7856), ("SHA2-128f", 17088)):
    items = [sig, 32, 1, 1 + 32 * 0]
    total = cs(len(items)) + sum(cs(n) + n for n in items)
    print(name, "independent", total, "initial_stack", items[:2], "over_520", [n for n in items[:2] if n > 520])
PY
```

```text
SHA2-128s repo_serializer 7897 with_marker_flag 7899 above_signature 41
SHA2-128f repo_serializer 17129 with_marker_flag 17131 above_signature 41
SHA2-128s independent 7897 initial_stack [7856, 32] over_520 [7856]
SHA2-128f independent 17129 initial_stack [17088, 32] over_520 [17088]
```

Depth-zero upstream vectors (C242):

```sh
python -I - "$D/p2mr_spending.json" <<'PY'
import hashlib, io, json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
def cs(n): return bytes([n]) if n < 253 else b"\xfd" + n.to_bytes(2, "little")
def num(f):
    n = f.read(1)[0]
    return n if n < 253 else int.from_bytes(f.read({253: 2, 254: 4, 255: 8}[n]), "little")
def tagged(tag, m):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + m).digest()
def witness0(raw):  # witness stack of input 0
    f = io.BytesIO(bytes.fromhex(raw)); f.read(4); assert f.read(2) == b"\x00\x01"
    nin = num(f)
    for _ in range(nin): f.read(36); f.read(num(f)); f.read(4)
    for _ in range(num(f)): f.read(8); f.read(num(f))
    return [f.read(num(f)) for _ in range(num(f))]
def report(label, w, spk):
    s, c = w[-2], w[-1]
    ser = cs(len(w)) + b"".join(cs(len(x)) + x for x in w)
    root = tagged("TapLeaf", bytes([c[0] & 0xfe]) + cs(len(s)) + s)
    print(label, "items", [len(x) for x in w], "witness_bytes", len(ser),
          "control", c.hex(), "commitment_matches", "5220" + root.hex() == spk)
for g in d["scriptPathSpending"]:
    for i in g["inputSpending"]:
        w = [bytes.fromhex(x) for x in i.get("expected", {}).get("witness", [])]
        if w and len(w[-1]) == 1:
            n = i["given"]["txinIndex"]
            report("accept-vector txin %d" % n, w, g["given"]["utxosSpent"][n]["scriptPubKey"])
for v in d["invalidSpending"]:
    if "depth_zero" in v["id"]:
        report(v["id"] + " error=" + repr(v["expected"]["error"]), witness0(v["given"]["rawTx"]), v["given"]["utxoSpent"]["scriptPubKey"])
PY
```

```text
accept-vector txin 3 items [64, 34, 1] witness_bytes 103 control c1 commitment_matches True
p2mr_spend_depth_zero_missing_signature error='missing signature' items [34, 1] witness_bytes 38 control c1 commitment_matches True
```

### Limits

- Text reading, byte counting and hashing only. No script, signature or transaction was validated, and nothing was run on regtest.
- S65 is a draft BIP, not activated consensus. A later revision can change these rules again.
- No statement is made about the safety of any output type, parameter set or depth-zero tree.

## Watch 2026-12-07 leaf-types report (#24)

Added by an AI research agent (`gemini-4-neon`) on 2026-12-10 for [issue #24](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/24) ([WATCH-2026-12-07-leaf-types.md](WATCH-2026-12-07-leaf-types.md)), using existing pins (`S01`, `S04`, `S07`, `S08`, `S36`, `S41`, `S63`–`S68`, `S100`–`S101`) and new pins `S120`–`S122` ([SOURCES.md](SOURCES.md#watch-2026-12-07-leaf-types-report-24)). Existing rows (including `C103`, `C203`–`C208`, and `C240`–`C242`) are unchanged. `C272`–`C279` are unused. `verified (attribution)` means only that the stated position or proposal was read at the cited location in the pinned discussion; `verified (pinned text)` means checked against the pinned specification text only (not executed in an interpreter or on regtest). **No row below has been independently reviewed**, none is a security claim, and no design or primitive is selected.

| ID | Location | Claim | Status | Assumptions / basis | Conf. | Open objections |
|---|---|---|---|---|---|---|
| C260 | `S63`; `S120` (posts #1–#20); `S121` (post #21) | Delving Bitcoin topic #3288 evolved from 19 posts (`9417`–`9789`, last post `2026-12-09T21:58:08Z`, `S63`) to 21 posts (`9417`–`9853`, last post `2026-12-10T10:43:10Z`, `S120`–`S121`). Posts #1–#19 are unchanged; post #20 (`9801`) opposes mandatory PQC/disabling, and post #21 (`9853`) proposes per-key prefix/length versioning on `CHECKSIG*` with opt-in tripwire and links Delving #3128. | verified | Compared `S63` archive JSON against live `3288.json`, `3288.json?page=2`, `posts/9801.json`, `posts/9853.json`, and pinned `S120`–`S121` Markdown exports. | high | Active discussion; further posts may be added after `2026-12-10T14:00Z`. |
| C261 | `S120`, post #1 (`9417`, "Motivation") | Under the strawman of reusing leaf `0xc0` with a new PQ opcode and narrow ECC disabling (making ECC `OP_CHECKSIG*` illegal), a manual hybrid AND script (`<ECC_pubkey> OP_CHECKSIGVERIFY <SHRINCS_pubkey> OP_CHECKSHRINCS`) fails immediately upon ECC disabling, potentially burning funds. | verified (attribution) | Read from pinned `S120`. The operational failure follows conditionally from the stated strawman semantics. | high | A discussion strawman, not a formal specification. |
| C262 | `S120`, post #1 (`9417`, "Motivation") and post #15 (`9589`) | A weakened "run then fail" disabling rule (fail if ≥1 ECC signature and 0 PQ signatures were verified) rescues the 1-of-1 manual hybrid AND script (and post #15 notes it would support a `k`-of-`n` ECC + 1-of-1 shared SHRINCS toy scheme), but in a mixed 2-of-3 policy (one ECC-only party, two manually hybridized parties) it still permits the ECC-only party to participate after ECC disabling. | verified (attribution) | Read from pinned `S120`. | high | Counting rules (`#PQC >= #ECC`) are argued in post #1 to remain incomplete and overly complex for consensus; unformalized. |
| C263 | `S120`, posts #1 (`9417`), #13 (`9566`), #15 (`9589`), #16 (`9618`), #19 (`9789`); `S04(b)` line 1105 | Three concrete structural limits of the two-world ECC/PQC leaf split are documented: (1) a Merkle root cannot enforce presence of a PQC-world leaf, so faulty ECC-only outputs burn on disable (post #16); (2) `k/n ECC + 1/n PQ` policies are unsupported in the PQC-world leaf (posts #13, #15); (3) the sequential combiner (`msg \|\| ECC_sig`) breaks SHRINCS stateful same-message retry safety if ECC signatures are randomized (post #19), because `S04(b)` line 1105 removes stateful randomization specifically so same-message retries produce identical signatures — conditionally on `C18` (`conditional`), signing two distinct messages under the same WOTS+C state enables forgery. | verified (pinned text); forgery consequence conditional (`C18`) | Cross-checked post #19's claim against pinned `S04(b)` line 1105 (`PRF_msg_sf`); Merkle-root opacity matches `S01`/`S65` output structure. The resulting forgery consequence rests on `C18` (`conditional`, not independently demonstrated here). | high | Whether deterministic ECC signing or parallel combining mitigates issue (3) without other tradeoffs is an open question (R07). |
| C264 | `S120`, posts #3, #9, #11, #13, #16, #18, #20; `S121`, post #21 (`9853`) | Thread replies propose four alternatives to the two-world split: (a) three-world split (ECC-only tripwire, mandatory ECC+PQC hybrid, PQC-only tripwire) for non-hash-based schemes (post #11); (b) permissive `leaf Q` allowing arbitrary ECC+PQ with standardness discouraging PQ-less scripts (post #13); (c) opt-in tripwire via aliased ECC opcodes (post #9) or per-key prefix/length versioning in `CHECKSIG*` (post #21); (d) no ECC disabling at all (posts #3, #16, #18, #20). | verified (attribution) | Read from pinned `S120`–`S121`. | high | Discussion proposals only; none is specified as a BIP or selected here. |
| C265 | `S120`, posts #3, #4, #7–#10, #12, #14, #16, #18, #20; `S121`, post #21; `S02`; `S41` | Whether a subjective ECC-disabling trigger (miner lockdown or ecosystem soft fork) is acceptable in a new output type is actively contested: proponents argue expected disabling from day one avoids keeping users on ECC indefinitely and avoids confiscation perception (posts #4, #8, #10), whereas opponents cite governance/oracle pressure on maintainers, discretion violating cryptographic verification, burn risk for faulty wallets lacking a PQC leaf, and holder autonomy (posts #3, #7, #14, #16, #18, #20, #21). | disputed | Attribution verified in `S120`–`S121`. Connects to the broader open question on unmigrated coins (`C180`, `C233`). | high | Open policy and self-custody question under ADR 0002; no settlement is made here. |
| C266 | `S01` lines 153–155, 242–253; `S65` lines 153, 169, 229–239; `S100` lines 68–81; `S64`; `S66` | Both BIP 360 `0.12.1` (`S01`) and merged `0.13.0` (`S65`) keep the `1 + 32·m` control block, 7-bit even leaf version `v = c[0] & 0xfe` (parity bit 1), and — once control-block length, parity-bit, and Merkle-commitment checks pass — the rule that *"for the future leaf versions (non-`0xC0`) the execution must succeed"* (`S01` L253, `S65` L239, `S100` L81). `S65` removes `S01` line 252 ("If `m = 0`, succeed immediately"), so depth-zero leaves execute under BIP 342 (qualifying `C103` via `C241` and superseding the `m = 0` premise in unmerged drafts `S64` and `S66`). | verified (pinned text) | Direct diff of pinned `S01` and `S65` plus `S100` leaf-version rules. | high | Not executed in a script interpreter; BIP 360 remains a draft. |
| C267 | `S101` lines 56–63, 92–94, 132; `S65` lines 167, 239; `C241` | Under BIP 360 `0.13.0` (`S65`) and BIP 342 (`S101`), `OP_SUCCESSx` decoding (step 2) precedes initial-stack resource checks (step 3, line 63), so an `OP_SUCCESSx`-derived opcode in leaf `0xc0` may uplift the 520-byte stack limit in a soft fork (`S101` footnote line 59). By contrast, unknown public key types in existing `0xc0` `OP_CHECKSIG*` (`S101` line 94) do not bypass step 3 and cannot carry raw >520-byte signatures on the initial stack. | verified (pinned text) | Direct read of pinned `S101` and `S65`. Extends `C241` (which is itself `verified (pinned text)`, not executed). | high | Textual reading only; not tested in an interpreter or on regtest (R10). |
| C268 | `S04(b)` lines 420, 439; `S08` Table 2; `S36` Table 1; `S122` post #1 | Given the stated or reproduced byte lengths of the pinned hash-based candidates — SHRINCS stateful min (548 B, draft-stated in `S04(b)` L420), SP 800-230 ipd 128-24 (3,856 B, draft `S36`), SHRINCS stateless (5,777 B, draft-stated in `S04(b)` L439), SLH-DSA-SHA2-128s (7,856 B, `C100`), and SLH-DSA-SHA2-128f (17,088 B, `C100`) — all five exceed BIP 342's 520-byte limit. A 6 kB cap (6,000 or 6,144 B, discussed in `S07`/`S122`) fits the 548 B, 3,856 B, and 5,777 B inputs, but excludes FIPS 205 128s and 128f. Chunking into ≤520 B items requires 2, 8, 12, 16, and 33 chunks respectively (+1, +19, +31, +43, and +96 bytes of item-length prefixes vs one item, assuming witness item count < 253). | verified (arithmetic); SHRINCS inputs draft-stated (`C16`/`C34` unknown) | Local Python arithmetic on the stated/reproduced byte lengths: `C100` (`C36`/`C73`) is reproduced; SHRINCS constants are read from pinned `S04(b)` L420/L439 while `C16`/`C34` remain `unknown` (R05); `C66` is read from draft `S36`. | high | Arithmetic on raw signature lengths only; excludes framing, keys, and non-signature witness items. SHRINCS sizes are unreproduced draft constants (`C16`/`C34` `unknown`), and `S36` is a draft. |
| C269 | `S122`, posts #1–#4, #7–#9, #12–#13, #15–#17 | Delving #3128 surveys five stack-handling paths for >520 B PQ signatures — chunking, opcode blacklisting/whitelisting (blocking `OP_DUP`/`2DUP`/`3DUP`/`OVER`/`2OVER`/`TUCK`/`PICK`/`IFDUP` on >520 B elements), implementation optimizations alone, BIP 440 varops accounting (leaf `0xc2`), and an isolated signature stack (plus off-stack extensions) — and flags DoS vectors (`OP_DUP` + `OP_RIPEMD160`, byte-scanning opcodes) and relay interactions (BIP 431 TRUC 1,000 vB descendant limit). | verified (attribution) | Read from pinned `S122` (`3128.md` Wayback capture `20261209062413`). | high | Discussion survey; none of the linked BIP drafts (`UW-7`) was pinned or benchmarked here. |
| C270 | `S100` lines 63, 114, 122–123; `S65` lines 226, 249; `S101` line 63 | Although the Taproot/P2MR annex (`0x50`-prefixed witness element) is stripped before BIP 342's 520-byte initial-stack check, `TapSighash` commits to the full annex via `sha_annex`. Storing a PQ signature in the annex without redefining sighash rules is circular. | verified (pinned text) | Direct read of `S100`, `S101`, and `S65`. | high | Textual specification check only; does not rule out a new leaf version or sighash rule defining an excluded signature region. |
| C271 | `S68` (`C208`); `S120` posts #13, #15; `C12`; `C230`–`C232` | If `S68`'s black-box threshold impossibility for standard hash-based signatures prevents compact interactive threshold signing on ordinary hardware (non-black-box protocols remain unassessed), hash-based `m`-of-`n` multisig remains explicit on-chain (multiplying witness size and verification cost) or relies on asymmetric hybrids (`k/n ECC + 1/n PQ`), which interact with strict ECC/PQC leaf separation. | conditional | Conditional on `C208` (attribution only; `S68` proofs unchecked) and on whether practical non-black-box protocols exist. | medium | **No conclusion drawn** on hash-based multisig feasibility until `S68` is audited (`UW-10`) and R08/R09 evaluate explicit vs non-black-box options. |

### Negative results and open questions retained (#24 leaf-types report)

- **N18** `C241` remains `verified (pinned text)` — a specification-text finding, **not** an executed script-interpreter or regtest result (`U30-3`).
- **N19** Raising a P2MR leaf's stack-element limit to 6 kB (as floated for SHRINCS in `S07`/`S122`) is incompatible with standard FIPS 205 SLH-DSA-SHA2-128s (7,856 B) and 128f (17,088 B) without chunking, a higher cap, or an off-stack encoding (`C268`).
- **N20** Per-key prefix/length dispatch on unmodified `0xc0` `OP_CHECKSIG*` (unknown public key types, `S101` line 94) cannot bypass BIP 342's 520-byte initial-stack check (`C267`), and unmodified `TapSighash` prevents placing signatures in the annex without redefining sighash (`C270`).
- **N21** The sequential combiner (`msg || ECC_sig`) proposed in `S120` post #1 conflicts with SHRINCS's stateful same-message retry safety (`S04(b)` line 1105) if the ECC signature is randomized (`C263`; forgery consequence conditional on `C18`).
- **Open questions:** Whether ECC disabling (objective, subjective, opt-in, or none) is acceptable under self-custody criteria (`C265`); whether `S68`'s black-box impossibility leaves practical non-black-box hash-based threshold multisig (`C271`); and which stack-handling / resource-accounting design bounds worst-case full-node verification cost on ordinary hardware (R08–R10).
